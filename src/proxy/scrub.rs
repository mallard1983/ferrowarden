use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use regex::Regex;
use serde_json::Value;
use std::sync::OnceLock;
use zeroize::Zeroizing;

pub const REDACTED: &str = "[REDACTED]";

/// Credential values shorter than this are not exact-match scrubbed: a 1–3
/// character "secret" would shred ordinary response text. Such values offer
/// no real security anyway.
pub const MIN_SCRUB_LEN: usize = 4;

/// Patterns that match common credential shapes in response bodies.
/// These run against the raw response text before it is returned to the agent.
/// Conservative by design — false positives (redacting non-credentials) are
/// preferable to false negatives (leaking real credentials).
static SCRUB_PATTERNS: &[(&str, &str)] = &[
    // Generic Bearer tokens in JSON values or headers
    (
        r#"(?i)(bearer\s+)[A-Za-z0-9\-_\.~\+/]+=*"#,
        "${1}[REDACTED]",
    ),
    // Generic API key patterns in JSON (key/token/secret/password fields)
    (
        r#"(?i)("(?:api_?key|api_?token|secret|password|passwd|access_token|auth_token|private_key)"\s*:\s*")[^"]{8,}""#,
        r#"${1}[REDACTED]""#,
    ),
    // PVE API tokens (Proxmox)
    (r#"PVEAPIToken=[^\s"',]+"#, "PVEAPIToken=[REDACTED]"),
    // Basic auth in URLs
    (r#"(https?://)([^:@/\s]+:[^@/\s]+@)"#, "${1}[REDACTED]@"),
    // Private key blocks
    (
        r#"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"#,
        "[REDACTED PRIVATE KEY]",
    ),
];

fn compiled_patterns() -> &'static [(Regex, &'static str)] {
    static COMPILED: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    COMPILED.get_or_init(|| {
        SCRUB_PATTERNS
            .iter()
            .map(|(p, r)| (Regex::new(p).expect("scrub pattern compiles"), *r))
            .collect()
    })
}

/// Where a credential shape begins that the end of `bytes` cuts off. Three of
/// [`SCRUB_PATTERNS`] match only when their end is there: the closing quote of
/// a member's value, the `@` of a URL and the last line of a private key. Text
/// that stops before that holds the front of the value, and none of them finds
/// it. The others match a value that is cut off too.
pub(crate) fn cut_off_at(bytes: &[u8]) -> Option<usize> {
    static OPEN: OnceLock<regex::bytes::Regex> = OnceLock::new();
    OPEN.get_or_init(|| {
        // `(?-u:)`, for the value alone: a cut can also leave half a
        // character. The rest reads as in the patterns, Unicode spaces too.
        regex::bytes::Regex::new(concat!(
            r#"(?is)(?:"#,
            r#""(?:api_?key|api_?token|secret|password|passwd|access_token|auth_token|private_key)""#,
            // An escaped quote does not end the value.
            r#"\s*:\s*"(?-u:(?:\\.|[^"\\])*\\?)"#,
            r#"|https?://(?-u:[^:@/\s]+:[^@/\s]*)"#,
            r#")\z"#,
        ))
        .expect("the pattern compiles")
    })
    .find(bytes)
    .map(|m| m.start())
    .into_iter()
    .chain(open_private_key(bytes))
    .min()
}

/// Every whole match of [`SCRUB_PATTERNS`] in `bytes`. Text that ends inside
/// one has the front of a value that the pattern no longer finds.
pub(crate) fn whole_shapes(bytes: &[u8]) -> Vec<std::ops::Range<usize>> {
    static COMPILED: OnceLock<Vec<regex::bytes::Regex>> = OnceLock::new();
    COMPILED
        .get_or_init(|| {
            SCRUB_PATTERNS
                .iter()
                .map(|(p, _)| regex::bytes::Regex::new(p).expect("scrub pattern compiles"))
                .collect()
        })
        .iter()
        .flat_map(|re| re.find_iter(bytes).map(|m| m.range()))
        .collect()
}

/// Where the last private key block of `bytes` begins, when it has no end.
fn open_private_key(bytes: &[u8]) -> Option<usize> {
    static EDGE: OnceLock<regex::bytes::Regex> = OnceLock::new();
    let edge = EDGE.get_or_init(|| {
        regex::bytes::Regex::new(r"(?-u)-----(BEGIN|END) [A-Z ]*PRIVATE KEY-----")
            .expect("the pattern compiles")
    });
    let mut open = None;
    for found in edge.captures_iter(bytes) {
        let begins = found.get(1).is_some_and(|m| m.as_bytes() == b"BEGIN");
        open = match (begins, open) {
            (true, None) => found.get(0).map(|m| m.start()),
            (true, already) => already,
            (false, _) => None,
        };
    }
    open
}

/// `s` with the hex digits of every `%XX` escape in lower case (`%2F` ->
/// `%2f`): servers are not bound to the upper case `urlencoding` writes.
fn lower_percent_hex(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    // How many characters of an escape are still to come.
    let mut escape = 0;
    for c in s.chars() {
        if escape > 0 {
            out.push(c.to_ascii_lowercase());
            escape -= 1;
        } else {
            out.push(c);
            escape = if c == '%' { 2 } else { 0 };
        }
    }
    out
}

/// The ways `secret` is written in a URL, besides the one that escapes every
/// reserved character: as Ferrowarden sends it in a path and in a query (the
/// URL parser escapes a few characters only, and not the same ones in both),
/// as a form field, and what a target reads when the value itself holds an
/// escape.
fn url_forms(secret: &str) -> Vec<Zeroizing<String>> {
    // Parsed as a part of a URL, as the substituted one is. An `x` on each
    // side keeps a value of dots or with a space at its end as it is in the
    // middle of one. A value with a character that ends the part is not sent
    // there, and gives no form.
    let sent = |before: &str, part: fn(&reqwest::Url) -> Option<&str>, ends: &[char]| {
        if secret.contains(ends) {
            return None;
        }
        let text = Zeroizing::new(format!("{before}x{secret}x"));
        let url = reqwest::Url::parse(&text).ok()?;
        let form = part(&url)
            .and_then(|p| p.trim_start_matches('/').strip_prefix('x'))
            .and_then(|p| p.strip_suffix('x'))
            .map(|p| Zeroizing::new(p.to_string()));
        drop(Zeroizing::new(String::from(url)));
        form
    };
    let mut out: Vec<Zeroizing<String>> = Vec::new();
    out.extend(sent(
        "http://h/",
        |u| Some(u.path()),
        &['/', '\\', '?', '#'],
    ));
    out.extend(sent("http://h/?", |u| u.query(), &['#']));
    out.push(Zeroizing::new(
        form_urlencoded::byte_serialize(secret.as_bytes()).collect(),
    ));
    out.extend(
        urlencoding::decode(secret)
            .ok()
            .map(|d| Zeroizing::new(d.into_owned())),
    );
    out
}

/// Every encoding of a secret that a target might plausibly echo back:
/// raw, JSON-escaped, URL-encoded in the ways of [`url_forms`] and with every
/// reserved character escaped (upper and lower case hex), and the four common
/// base64 forms.
/// Longest first so a longer variant is replaced before a shorter one
/// that it contains.
pub(crate) fn variants(secret: &str) -> Vec<Zeroizing<String>> {
    if secret.chars().count() < MIN_SCRUB_LEN {
        return Vec::new();
    }
    // Display of a JSON string cannot fail: the escaped form, in quotes. Both
    // copies of the secret are wiped when they are dropped.
    let mut as_json = serde_json::Value::String(secret.to_string());
    let json = Zeroizing::new(as_json.to_string());
    crate::proxy::substitute::zeroize_json(&mut as_json);
    let json_inner = json
        .get(1..json.len().saturating_sub(1))
        .unwrap_or_default()
        .to_string();
    let mut out: Vec<Zeroizing<String>> = vec![
        Zeroizing::new(secret.to_string()),
        Zeroizing::new(json_inner),
        Zeroizing::new(urlencoding::encode(secret).into_owned()),
        Zeroizing::new(STANDARD.encode(secret)),
        Zeroizing::new(STANDARD_NO_PAD.encode(secret)),
        Zeroizing::new(URL_SAFE.encode(secret)),
        Zeroizing::new(URL_SAFE_NO_PAD.encode(secret)),
    ];
    out.extend(url_forms(secret));
    let lower: Vec<Zeroizing<String>> = out
        .iter()
        .filter(|v| v.contains('%'))
        .map(|v| Zeroizing::new(lower_percent_hex(v)))
        .collect();
    out.extend(lower);
    // An unescaped form can be shorter than the value.
    out.retain(|v| v.chars().count() >= MIN_SCRUB_LEN);
    out.sort_by(|a, b| (b.len(), a.as_str()).cmp(&(a.len(), b.as_str())));
    out.dedup_by(|a, b| a.as_str() == b.as_str());
    out
}

/// A value to remove from a response, and the text that takes its place.
/// Vault secrets are replaced with [`REDACTED`]; a captured session is
/// replaced with `[CAPTURED:name]` so the agent can tell what was there.
#[derive(Debug, Clone, Copy)]
pub struct Secret<'a> {
    pub value: &'a str,
    pub replacement: &'a str,
}

impl<'a> Secret<'a> {
    /// A secret that is replaced with [`REDACTED`].
    pub fn redacted(value: &'a str) -> Self {
        Self {
            value,
            replacement: REDACTED,
        }
    }
}

/// [`scrub_response_with`] for secrets that are all replaced with
/// [`REDACTED`] (the tests' shorthand).
#[cfg(test)]
pub fn scrub_response(body: &str, secrets: &[&str]) -> String {
    let secrets: Vec<Secret<'_>> = secrets.iter().map(|s| Secret::redacted(s)).collect();
    scrub_response_with(body, &ScrubSet::new(&secrets))
}

/// Every form ([`variants`]) of every value to remove from one answer, and
/// what takes its place. Made once for an answer, and used for every string
/// in it.
pub struct ScrubSet {
    /// Longest form first across all values. Of forms of one length a value's
    /// own text comes first (a session whose value is another one URL-encoded
    /// has that one as a decoded form), then the order of the values given.
    /// Where forms overlap in a text the first one here says what replaces
    /// them.
    forms: Vec<(Zeroizing<String>, String)>,
}

/// Never prints a value: the count only.
impl std::fmt::Debug for ScrubSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScrubSet")
            .field("forms", &self.forms.len())
            .finish()
    }
}

/// A stretch of a text to replace, and the form that says with what.
#[derive(Clone, Copy)]
struct Span {
    start: usize,
    end: usize,
    form: usize,
}

/// The most places to replace that one text may hold. Each is kept while the
/// text is scrubbed, so a text of many short values, one after another, would
/// take many times its own size: past this, the whole text is replaced. No
/// answer that is worth reading holds a credential this many times.
const MOST_PLACES: usize = 1 << 16;

/// Every place of `needle` in `text`, overlapping ones too (`aaaa` twice in
/// `aaaaa`), so that no part of a second one is left. One that overlaps the
/// last makes it longer: a text of one repeated character holds as many places
/// as characters, and they are one span.
///
/// In linear time: the fast search finds a place, and from there the
/// Knuth-Morris-Pratt automaton goes on while a part of the needle is matched
/// (a search started again one byte on would check a long needle again at
/// every place). Where nothing is matched, the fast search takes over again.
///
/// `None` when there are more than [`MOST_PLACES`].
fn places(text: &[u8], needle: &[u8], form: usize) -> Option<Vec<Span>> {
    let m = needle.len();
    let mut found: Vec<Span> = Vec::new();
    if m == 0 {
        return Some(found);
    }
    let note = |found: &mut Vec<Span>, start: usize, end: usize| match found.last_mut() {
        Some(last) if start < last.end => last.end = end,
        _ => found.push(Span { start, end, form }),
    };
    let finder = memchr::memmem::Finder::new(needle);
    let mut border: Option<Vec<usize>> = None;
    let mut from = 0;
    while let Some(at) = finder.find(&text[from..]) {
        if found.len() > MOST_PLACES {
            return None;
        }
        let start = from + at;
        let mut i = start + m;
        note(&mut found, start, i);
        let border = border.get_or_insert_with(|| borders(needle));
        let mut q = border[m - 1];
        while q > 0 && i < text.len() {
            while q > 0 && text[i] != needle[q] {
                q = border[q - 1];
            }
            if text[i] == needle[q] {
                q += 1;
            }
            i += 1;
            if q == m {
                note(&mut found, i - m, i);
                q = border[m - 1];
            }
        }
        from = i;
    }
    (found.len() <= MOST_PLACES).then_some(found)
}

/// For each prefix of `needle`, the length of its longest proper prefix that
/// is also its suffix.
fn borders(needle: &[u8]) -> Vec<usize> {
    let mut border = vec![0; needle.len()];
    let mut k = 0;
    for i in 1..needle.len() {
        while k > 0 && needle[i] != needle[k] {
            k = border[k - 1];
        }
        if needle[i] == needle[k] {
            k += 1;
        }
        border[i] = k;
    }
    border
}

/// Two lists of spans, each in order and without overlaps, as one such list:
/// spans that overlap become one, under the earlier form.
fn merge(a: Vec<Span>, b: Vec<Span>) -> Vec<Span> {
    let mut out: Vec<Span> = Vec::with_capacity(a.len() + b.len());
    let (mut a, mut b) = (a.into_iter().peekable(), b.into_iter().peekable());
    loop {
        let next = match (a.peek(), b.peek()) {
            (Some(x), Some(y)) if y.start < x.start => b.next(),
            (Some(_), _) => a.next(),
            (None, _) => b.next(),
        };
        let Some(next) = next else { return out };
        match out.last_mut() {
            Some(last) if next.start < last.end => {
                last.end = last.end.max(next.end);
                last.form = last.form.min(next.form);
            }
            _ => out.push(next),
        }
    }
}

impl ScrubSet {
    pub fn new(secrets: &[Secret<'_>]) -> Self {
        let mut forms: Vec<(Zeroizing<String>, String, bool)> = secrets
            .iter()
            .flat_map(|s| {
                variants(s.value).into_iter().map(|v| {
                    let own = v.as_str() == s.value;
                    (v, s.replacement.to_string(), own)
                })
            })
            .collect();
        forms.sort_by_key(|(v, _, own)| (std::cmp::Reverse(v.len()), !own));
        Self {
            forms: forms.into_iter().map(|(v, r, _)| (v, r)).collect(),
        }
    }

    /// The forms, longest first.
    pub(crate) fn forms(&self) -> impl Iterator<Item = &str> {
        self.forms.iter().map(|(form, _)| form.as_str())
    }

    /// Is any form in `text`?
    fn is_in(&self, text: &str) -> bool {
        self.forms()
            .any(|form| form.len() <= text.len() && text.contains(form))
    }

    /// `text` with every form replaced, or `None` when it holds none.
    ///
    /// Every form is looked for in the text **as it came**, never in what
    /// replaced another: a replacement can hold a session's name, which the
    /// agent chose, and would otherwise be replaced again and again, the text
    /// growing each time. Forms that overlap are removed together, so no part
    /// of one is left beside the other.
    fn replace(&self, text: &[u8]) -> Option<Vec<u8>> {
        let Some(spans) = self.spans(text) else {
            return Some(REDACTED.as_bytes().to_vec());
        };
        if spans.is_empty() {
            return None;
        }
        Some(self.write(text, &spans))
    }

    /// `text` with `spans` replaced.
    fn write(&self, text: &[u8], spans: &[Span]) -> Vec<u8> {
        // At its full size from the start, so that it is written once.
        let grown: usize = spans.iter().map(|s| self.forms[s.form].1.len()).sum();
        let gone: usize = spans.iter().map(|s| s.end - s.start).sum();
        let mut out = Vec::with_capacity(text.len() - gone + grown);
        let mut copied = 0;
        for span in spans {
            out.extend_from_slice(&text[copied..span.start]);
            out.extend_from_slice(self.forms[span.form].1.as_bytes());
            copied = span.end;
        }
        out.extend_from_slice(&text[copied..]);
        out
    }

    /// [`replace_str`](Self::replace_str) for a text in which this set has
    /// already replaced what it found: a form that lies wholly inside a
    /// replacement (`[CAPTURED:name]`, where a session's name is another's
    /// decoded form) is left, so that the replacement is not replaced again.
    /// Every other place of a form is replaced.
    fn replace_str_again(&self, text: &str) -> Option<String> {
        let bytes = text.as_bytes();
        let Some(mut spans) = self.spans(bytes) else {
            return Some(REDACTED.to_string());
        };
        if spans.is_empty() {
            return None;
        }
        let mut labels: Vec<Span> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for (form, (_, label)) in self.forms.iter().enumerate() {
            if seen.insert(label.as_str()) && label.len() <= bytes.len() {
                let Some(found) = places(bytes, label.as_bytes(), form) else {
                    return Some(REDACTED.to_string());
                };
                if !found.is_empty() {
                    labels = merge(labels, found);
                    if labels.len() > MOST_PLACES {
                        return Some(REDACTED.to_string());
                    }
                }
            }
        }
        spans.retain(|s| {
            let at = labels.partition_point(|l| l.end <= s.start);
            !labels
                .get(at)
                .is_some_and(|l| l.start <= s.start && s.end <= l.end)
        });
        if spans.is_empty() {
            return None;
        }
        Some(String::from_utf8(self.write(bytes, &spans)).unwrap_or_else(|_| REDACTED.to_string()))
    }

    /// Where the forms are in `text`, in order and without overlaps.
    ///
    /// `None` when there are more than [`MOST_PLACES`]: the caller replaces
    /// the whole text.
    fn spans(&self, text: &[u8]) -> Option<Vec<Span>> {
        let mut spans: Vec<Span> = Vec::new();
        for (form, (needle, _)) in self.forms.iter().enumerate() {
            if needle.len() > text.len() {
                continue;
            }
            let found = places(text, needle.as_bytes(), form)?;
            if !found.is_empty() {
                spans = merge(spans, found);
                if spans.len() > MOST_PLACES {
                    return None;
                }
            }
        }
        Some(spans)
    }

    /// [`replace`](Self::replace) for text.
    fn replace_str(&self, text: &str) -> Option<String> {
        // A form is text, and is found in text between whole characters only.
        self.replace(text.as_bytes())
            .map(|out| String::from_utf8(out).unwrap_or_else(|_| REDACTED.to_string()))
    }

    /// Whether `values`, with `between` between them, hold a form that none
    /// of them holds alone: each one is scrubbed by itself.
    pub fn is_made_by_joining(&self, values: &[&str], between: &str) -> bool {
        let scrubbed = |text: &str| self.replace_str(text).unwrap_or_else(|| text.to_string());
        let alone: Vec<String> = values.iter().map(|v| scrubbed(v)).collect();
        scrubbed(&values.join(between)) != alone.join(between)
    }
}

/// Scrub a response string: first every encoding of the credential values
/// substituted into this request (and of the captured sessions), then the
/// generic credential patterns.
pub fn scrub_response_with(body: &str, set: &ScrubSet) -> String {
    let mut result = replace_with_shapes(body, set);

    for (re, replacement) in compiled_patterns() {
        if re.is_match(&result) {
            result = re.replace_all(&result, *replacement).into_owned();
        }
    }

    result
}

/// `body` with every form of `set` replaced, where a form that overlaps a
/// credential shape ([`SCRUB_PATTERNS`]) is replaced together with what the
/// shape holds. Replacing the form alone could take the shape apart (a value
/// whose decoded form is `Bearer`, or `Bearer abcd` beside `abcdLONGTOKEN`),
/// and the patterns would no longer find the rest. So are shapes that overlap
/// each other (`Bearer PVEAPIToken=...`: one pattern's replacement would take
/// the other's apart). A shape that touches neither is left to the patterns.
fn replace_with_shapes(body: &str, set: &ScrubSet) -> String {
    let Some(exact) = set.spans(body.as_bytes()) else {
        return REDACTED.to_string();
    };
    // Each stretch to replace, and with what: `None` for what a shape holds.
    let mut parts: Vec<(usize, usize, Option<usize>)> = exact
        .iter()
        .map(|s| (s.start, s.end, Some(s.form)))
        .collect();
    // Every shape: the stretch it matches, and the part of it that it
    // replaces (all but the prefix it keeps, and the closing quote of a
    // member's value). The matches of one pattern are in order and apart, so
    // each pattern's are kept by their start, and each is taken once.
    let mut shapes: Vec<(usize, usize, usize, usize)> = Vec::new();
    let mut waiting: Vec<std::collections::BTreeMap<usize, usize>> = Vec::new();
    for (re, _) in compiled_patterns() {
        let mut of_this = std::collections::BTreeMap::new();
        for found in re.captures_iter(body) {
            let whole = found.get(0).expect("a match has its whole");
            let from = found.get(1).map_or(whole.start(), |kept| kept.end());
            let to = from + body[from..whole.end()].trim_end_matches('"').len();
            of_this.insert(whole.start(), shapes.len());
            shapes.push((whole.start(), whole.end(), from, to));
            if shapes.len() > MOST_PLACES {
                return REDACTED.to_string();
            }
        }
        waiting.push(of_this);
    }
    // A shape that overlaps what is replaced is replaced too, and what it
    // replaces can overlap another shape in turn (`Bearer` + a value + an
    // `API_TOKEN=`): until no other one does.
    let mut reach: Vec<(usize, usize)> = exact.iter().map(|s| (s.start, s.end)).collect();
    // Shapes that overlap one another start it too: what each holds is where
    // the others are looked for. By their start, each against the one that
    // reaches furthest so far.
    let mut order: Vec<usize> = (0..shapes.len()).collect();
    order.sort_by_key(|&i| shapes[i].0);
    let mut furthest: Option<usize> = None;
    let mut crossing: std::collections::BTreeSet<usize> = std::collections::BTreeSet::new();
    for i in order {
        if let Some(f) = furthest {
            if shapes[i].0 < shapes[f].1 {
                crossing.insert(f);
                crossing.insert(i);
            }
        }
        if furthest.is_none_or(|f| shapes[i].1 > shapes[f].1) {
            furthest = Some(i);
        }
    }
    for of_this in &mut waiting {
        of_this.retain(|_, i| !crossing.contains(i));
    }
    for &i in &crossing {
        let (_, _, from, to) = shapes[i];
        let within = exact.partition_point(|s| s.end <= from);
        if !exact
            .get(within)
            .is_some_and(|s| s.start <= from && to <= s.end)
        {
            parts.push((from, to, None));
            reach.push((from, to));
        }
    }
    if parts.is_empty() {
        return body.to_string();
    }
    while let Some((start, end)) = reach.pop() {
        for of_this in &mut waiting {
            // The one that starts at or before `start` may reach into it;
            // those that start inside it do.
            let before = of_this.range(..=start).next_back().map(|(&k, &i)| (k, i));
            let mut taken: Vec<(usize, usize)> = before
                .filter(|&(_, i)| shapes[i].1 > start)
                .into_iter()
                .collect();
            taken.extend(of_this.range(start + 1..end).map(|(&k, &i)| (k, i)));
            for (key, i) in taken {
                of_this.remove(&key);
                let (_, _, from, to) = shapes[i];
                // Held within one form, it goes with that form's text.
                let within = exact.partition_point(|s| s.end <= from);
                if !exact
                    .get(within)
                    .is_some_and(|s| s.start <= from && to <= s.end)
                {
                    parts.push((from, to, None));
                    reach.push((from, to));
                }
            }
        }
    }
    parts.sort_by_key(|&(start, end, _)| (start, std::cmp::Reverse(end)));
    let mut merged: Vec<(usize, usize, Option<usize>)> = Vec::with_capacity(parts.len());
    for (start, end, form) in parts {
        match merged.last_mut() {
            Some(last) if start < last.1 => {
                last.1 = last.1.max(end);
                last.2 = match (last.2, form) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    _ => None,
                };
            }
            _ => merged.push((start, end, form)),
        }
    }
    let mut out = String::with_capacity(body.len());
    let mut copied = 0;
    for (start, end, form) in merged {
        if start < copied || start == end {
            continue;
        }
        out.push_str(&body[copied..start]);
        out.push_str(form.map_or(REDACTED, |f| set.forms[f].1.as_str()));
        copied = end;
    }
    out.push_str(&body[copied..]);
    out
}

/// JSON member names whose string values are always removed from a JSON
/// body: the structural form of the generic credential-field pattern
/// (compared without regard to case).
const CREDENTIAL_MEMBERS: [&str; 12] = [
    "api_key",
    "apikey",
    "api_token",
    "apitoken",
    "secret",
    "password",
    "passwd",
    "access_token",
    "auth_token",
    "private_key",
    "privatekey",
    "client_secret",
];

/// A value under a credential-named member that is long enough to be one
/// (the generic pattern's 8 characters).
const CREDENTIAL_MIN_CHARS: usize = 8;

fn is_credential_member(name: &str) -> bool {
    CREDENTIAL_MEMBERS
        .iter()
        .any(|m| m.eq_ignore_ascii_case(name))
}

fn holds_credential(name: &str, value: &Value) -> bool {
    is_credential_member(name)
        && matches!(value, Value::String(s)
            if s.chars().count() >= CREDENTIAL_MIN_CHARS && s != REDACTED)
}

/// Does one decoded text (a string, a member name, a number's digits) hold
/// a secret or a credential shape?
fn text_needs_scrub(text: &str, set: &ScrubSet) -> bool {
    set.is_in(text) || compiled_patterns().iter().any(|(re, _)| re.is_match(text))
}

/// Walks a JSON text member by member, **duplicates included** (a parsed
/// `Value` keeps only the last of two members with one name), and says
/// whether anything in it needs scrubbing.
struct NeedsScrub<'a> {
    set: &'a ScrubSet,
    /// Count two members with one name as needing it: a text replacement
    /// that made two names alike would otherwise lose a member.
    no_duplicates: bool,
    /// This value sits directly under a credential-named member: a string
    /// long enough to be a credential needs scrubbing whatever it holds.
    under_credential: bool,
}

impl NeedsScrub<'_> {
    /// The same walk for a value one level down.
    fn child(&self, under_credential: bool) -> Self {
        Self {
            set: self.set,
            no_duplicates: self.no_duplicates,
            under_credential,
        }
    }
}

impl<'de> serde::de::DeserializeSeed<'de> for NeedsScrub<'_> {
    type Value = bool;
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<bool, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> serde::de::Visitor<'de> for NeedsScrub<'_> {
    type Value = bool;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JSON")
    }
    fn visit_bool<E>(self, _: bool) -> Result<bool, E> {
        Ok(false)
    }
    fn visit_i64<E>(self, v: i64) -> Result<bool, E> {
        Ok(text_needs_scrub(&v.to_string(), self.set))
    }
    fn visit_u64<E>(self, v: u64) -> Result<bool, E> {
        Ok(text_needs_scrub(&v.to_string(), self.set))
    }
    fn visit_f64<E>(self, v: f64) -> Result<bool, E> {
        Ok(text_needs_scrub(&v.to_string(), self.set))
    }
    fn visit_str<E>(self, v: &str) -> Result<bool, E> {
        let credential =
            self.under_credential && v.chars().count() >= CREDENTIAL_MIN_CHARS && v != REDACTED;
        Ok(credential || text_needs_scrub(v, self.set))
    }
    fn visit_unit<E>(self) -> Result<bool, E> {
        Ok(false)
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<bool, A::Error> {
        let mut any = false;
        while let Some(hit) = seq.next_element_seed(self.child(false))? {
            any |= hit;
        }
        Ok(any)
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<bool, A::Error> {
        let mut any = false;
        let mut names = std::collections::HashSet::new();
        while let Some(name) = map.next_key::<String>()? {
            any |= text_needs_scrub(&name, self.set);
            if self.no_duplicates && !names.insert(name.clone()) {
                any = true;
            }
            // Walked like any value, duplicates included, whatever is under
            // a credential name (an object, an array, a string).
            any |= map.next_value_seed(self.child(is_credential_member(&name)))?;
        }
        Ok(any)
    }
}

/// Names for the members of one object as it is written again: two names that
/// scrub to the same text keep both members.
#[derive(Default)]
struct FreeNames {
    /// The number to try next for a name that was taken. Without it every
    /// member would try every number again, and an answer with many names that
    /// scrub alike would take time that grows with their square.
    next: std::collections::HashMap<String, usize>,
}

impl FreeNames {
    /// A name that is not yet in `map`: `name`, or `name (2)`, `name (3)` and
    /// so on.
    fn take(&mut self, map: &serde_json::Map<String, Value>, name: String) -> String {
        if !map.contains_key(&name) {
            return name;
        }
        let next = self.next.entry(name.clone()).or_insert(2);
        loop {
            let candidate = format!("{name} ({next})");
            *next += 1;
            if !map.contains_key(&candidate) {
                return candidate;
            }
        }
    }
}

/// Scrub a parsed JSON value in place: every string and member name (exact
/// values and the generic patterns), every number whose digits hold a
/// secret (it becomes a string), and every value under a credential-named
/// member.
fn scrub_json_value(value: &mut Value, set: &ScrubSet) {
    use zeroize::Zeroize;
    match value {
        Value::String(s) => {
            let scrubbed = scrub_response_with(s, set);
            s.zeroize();
            *s = scrubbed;
        }
        Value::Number(n) => {
            let digits = n.to_string();
            let scrubbed = scrub_response_with(&digits, set);
            if scrubbed != digits {
                *value = Value::String(scrubbed);
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|v| scrub_json_value(v, set)),
        Value::Object(map) => {
            let mut names = FreeNames::default();
            for (mut name, mut v) in std::mem::take(map) {
                if holds_credential(&name, &v) {
                    crate::proxy::substitute::zeroize_json(&mut v);
                    v = Value::String(REDACTED.to_string());
                } else {
                    scrub_json_value(&mut v, set);
                }
                let scrubbed = names.take(map, scrub_response_with(&name, set));
                name.zeroize();
                map.insert(scrubbed, v);
            }
        }
        Value::Bool(_) | Value::Null => {}
    }
}

/// Does the JSON text need scrubbing anywhere, duplicate members included?
/// Text that does not parse as JSON does.
fn json_needs_scrub(text: &str, set: &ScrubSet, no_duplicates: bool) -> bool {
    let mut de = serde_json::Deserializer::from_str(text);
    let seed = NeedsScrub {
        set,
        no_duplicates,
        under_credential: false,
    };
    serde::de::DeserializeSeed::deserialize(seed, &mut de)
        .and_then(|needs| de.end().map(|()| needs))
        .unwrap_or(true)
}

/// Scrub a UTF-8 response body.
///
/// A body that is JSON is checked member by member, **duplicates included**
/// (a parsed value keeps only the last of two members with one name): every
/// string, member name and number, for the secrets and the generic
/// credential shapes. A body with nothing to remove keeps its exact bytes.
/// When an exact-value replacement alone leaves valid JSON that passes the
/// same check, that is returned, so an echoed value is replaced in place and
/// the formatting kept. Otherwise the parsed value is scrubbed member by
/// member and written again: a replacement never breaks an escape or leaves
/// a number unquoted. Last, every encoding of every secret is looked for in
/// the text that will be returned, so a value spread across JSON tokens is
/// removed too. Anything that is not JSON is scrubbed as text.
pub fn scrub_json_body(body: &str, set: &ScrubSet) -> String {
    let Ok(mut doc) = serde_json::from_str::<Value>(body) else {
        return scrub_response_with(body, set);
    };
    // A number is judged by its text as the target wrote it: a parsed number
    // can lose digits (a big integer or a long decimal held as an `f64`).
    // Every number token whose text holds a secret becomes a JSON string
    // first, and the rest works on that text.
    // A secret that runs from a number into the text around it is not
    // split: the body is replaced in place when that stays JSON, and
    // withheld when it does not (the parsed numbers may have lost the digits
    // that would let it be found again).
    let quoted = match quote_secret_numbers(body, set) {
        Quoted::Crossing => {
            crate::proxy::substitute::zeroize_json(&mut doc);
            return match set.replace_str(body) {
                Some(replaced)
                    if !json_needs_scrub(&replaced, set, true)
                        && !json_needs_scrub(body, &ScrubSet::new(&[]), false) =>
                {
                    replaced
                }
                other => {
                    drop(other.map(Zeroizing::new));
                    serde_json::Value::String(JSON_WITHHELD.to_string()).to_string()
                }
            };
        }
        Quoted::Changed(text) => Some(text),
        Quoted::Unchanged => None,
    };
    let body = match &quoted {
        Some(text) => {
            crate::proxy::substitute::zeroize_json(&mut doc);
            match serde_json::from_str::<Value>(text) {
                Ok(again) => doc = again,
                Err(_) => return scrub_response_with(body, set),
            }
            text.as_str()
        }
        None => body,
    };
    // The exact-value replacement on the text keeps the body's bytes and
    // formatting, and also finds a value spread across JSON tokens. Its
    // result is kept only when it is still JSON with nothing left to remove
    // in any member, and no two members it made alike.
    match set.replace_str(body) {
        None if !json_needs_scrub(body, set, false) => {
            crate::proxy::substitute::zeroize_json(&mut doc);
            return body.to_string();
        }
        // A replacement can rename a member (a value whose decoded form is
        // `password`): the members are judged by the names they came with.
        Some(replaced)
            if !json_needs_scrub(&replaced, set, true)
                && !json_needs_scrub(body, &ScrubSet::new(&[]), false) =>
        {
            crate::proxy::substitute::zeroize_json(&mut doc);
            return replaced;
        }
        Some(replaced) => drop(Zeroizing::new(replaced)),
        None => {}
    }
    let out = {
        scrub_json_value(&mut doc, set);
        serde_json::to_string(&doc).unwrap_or_else(|_| scrub_response_with(body, set))
    };
    crate::proxy::substitute::zeroize_json(&mut doc);
    match set.replace_str_again(&out) {
        None => out,
        // A value spread across JSON tokens: removing it keeps the JSON
        // valid only by luck. When it doesn't, the body is withheld (as a
        // JSON string) rather than returned broken or with the value.
        Some(safe) => {
            drop(Zeroizing::new(out));
            if serde_json::from_str::<serde::de::IgnoredAny>(&safe).is_ok() {
                safe
            } else {
                drop(Zeroizing::new(safe));
                serde_json::Value::String(JSON_WITHHELD.to_string()).to_string()
            }
        }
    }
}

/// What [`quote_secret_numbers`] made of a JSON text.
enum Quoted {
    /// No number token holds a secret.
    Unchanged,
    /// The text with each number token that holds a secret quoted.
    Changed(Zeroizing<String>),
    /// A secret (or a place to replace) starts or ends inside a number token
    /// and runs past it: quoting the number would split it.
    Crossing,
}

/// `text` (valid JSON) with every number token whose own text holds a secret
/// turned into a JSON string of that same text, for the rest of the scrub to
/// replace in.
fn quote_secret_numbers(text: &str, set: &ScrubSet) -> Quoted {
    // Too many places to list: the text is judged as a whole elsewhere.
    let spans = set.spans(text.as_bytes()).unwrap_or_default();
    let b = text.as_bytes();
    // First the number tokens to quote (only their places, no text), so the
    // copy below is made at its final size and never moves.
    let mut quote: Vec<(usize, usize)> = Vec::new();
    // The next span not yet looked at, and the furthest end of those that were.
    let (mut next, mut reach) = (0, 0);
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'"' => {
                // Skip the string: an escape takes the byte after it along.
                i += 1;
                while i < b.len() && b[i] != b'"' {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
                i += 1;
            }
            b'-' | b'0'..=b'9' => {
                let start = i;
                while i < b.len() && matches!(b[i], b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E')
                {
                    i += 1;
                }
                // The spans are in order of their start: each is looked at
                // once. One that starts before the token and reaches into it,
                // or starts in it and runs past it, crosses it.
                while next < spans.len() && spans[next].start < start {
                    reach = reach.max(spans[next].end);
                    next += 1;
                }
                if reach > start {
                    return Quoted::Crossing;
                }
                while next < spans.len() && spans[next].start < i {
                    if spans[next].end > i {
                        return Quoted::Crossing;
                    }
                    reach = reach.max(spans[next].end);
                    next += 1;
                }
                if text_needs_scrub(&text[start..i], set) {
                    quote.push((start, i));
                }
            }
            _ => i += 1,
        }
    }
    if quote.is_empty() {
        return Quoted::Unchanged;
    }
    let mut out = Zeroizing::new(String::with_capacity(text.len() + 2 * quote.len()));
    let mut copied = 0;
    for (start, end) in quote {
        out.push_str(&text[copied..start]);
        // The number's own text, quoted: the rest of the scrub replaces in it
        // once, as in any string (a number holds no character JSON would
        // escape).
        out.push('"');
        out.push_str(&text[start..end]);
        out.push('"');
        copied = end;
    }
    out.push_str(&text[copied..]);
    Quoted::Changed(out)
}

/// The body returned, as a JSON string, in place of a JSON body that held a
/// secret across its tokens and could not be scrubbed and stay JSON.
pub const JSON_WITHHELD: &str =
    "[WITHHELD: the response held a credential across its JSON structure]";

/// Does a header name hold a secret? Compared without regard to case:
/// header names are lower-cased in transit, so a secret echoed in one
/// arrives lower-cased.
pub fn name_holds_secret(name: &str, set: &ScrubSet) -> bool {
    let name = name.to_ascii_lowercase();
    set.forms()
        .filter(|form| form.len() <= name.len())
        .any(|form| name.contains(&*Zeroizing::new(form.to_ascii_lowercase())))
}

/// [`scrub_bytes_with`] for secrets that are all replaced with [`REDACTED`]
/// (the tests' shorthand).
#[cfg(test)]
pub fn scrub_bytes(body: &[u8], secrets: &[&str]) -> Vec<u8> {
    let secrets: Vec<Secret<'_>> = secrets.iter().map(|s| Secret::redacted(s)).collect();
    scrub_bytes_with(body, &ScrubSet::new(&secrets))
}

/// Scrub a non-UTF-8 (binary) body: exact-match replacement of every
/// encoding of each substituted value.
pub fn scrub_bytes_with(body: &[u8], set: &ScrubSet) -> Vec<u8> {
    set.replace(body).unwrap_or_else(|| body.to_vec())
}

pub mod cards;
pub mod pool;

#[cfg(test)]
mod tests;
