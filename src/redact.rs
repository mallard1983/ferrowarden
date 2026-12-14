//! Redaction rules for secrets Ferrowarden never knew (issue #101).
//!
//! Exact-value scrubbing removes what Ferrowarden itself put into a request.
//! A service also hands out secrets Ferrowarden never saw (an API key in an
//! `/initialize.json`, a token in a CI log). A vault item, or an SSH profile,
//! can name extra rules for what to remove from the output of a request that
//! uses it:
//!
//! * `json_fields`: member names. In a body that is JSON, the value of every
//!   member with one of these names (any depth, duplicates included, any type
//!   of value, names compared without regard to ASCII letter case) is replaced
//!   with the string `"[REDACTED]"`.
//! * `patterns`: regular expressions ([`regex`]: linear time, no
//!   backtracking). Every match is replaced with `[REDACTED]`.
//!
//! At most [`MAX_RULES`] rules (both lists together), each of at most
//! [`MAX_RULE_CHARS`] characters. A pattern is compiled with a size limit, and
//! a rule that is empty, too long, over the count, does not compile, or can
//! match the empty text refuses the item ([`ItemRedact::Invalid`], fail
//! closed) or the profile.
//!
//! In a vault item the rules are the reserved field `ferrowarden_redact` (a
//! custom field on a Vaultwarden item, a `custom_metadata` key on a KV
//! secret), holding a JSON object: `{"json_fields":["apiKey"],"patterns":["ghp_[A-Za-z0-9]{36}"]}`.
//! JSON, because a pattern can hold a semicolon, a comma, a quote or a new
//! line, so no line form is unambiguous.
//!
//! The JSON pass reads the text itself, token by token (never into a parsed
//! value, which keeps one member of two with the same name), and replaces the
//! byte range of each matching member's value, so everything else in the body
//! keeps its exact bytes. Nesting is not limited.

use std::sync::Arc;
use std::time::{Duration, Instant};

use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};

use crate::proxy::scrub::REDACTED;

/// The most pattern matches one text may have: past it the text is
/// withheld, so the matches held and sorted stay bounded (16 MiB of spans,
/// as much as the largest output; a log with a token on every line of a few
/// MiB has some 100,000).
pub const MAX_SPANS: usize = 1 << 20;

/// The name of the reserved custom field (a `custom_metadata` key on KV) that
/// holds an item's redaction rules.
pub const REDACT_FIELD: &str = "ferrowarden_redact";

/// Is a custom field named `name` the redaction field? Trimmed and in any
/// letter case, like the other reserved fields.
pub fn is_redact_field_name(name: &str) -> bool {
    name.trim().eq_ignore_ascii_case(REDACT_FIELD)
}

/// The most rules (`json_fields` and `patterns` together) of an item or a
/// profile.
pub const MAX_RULES: usize = 16;

/// The longest rule, in characters.
pub const MAX_RULE_CHARS: usize = 256;

/// Texts a pattern is also tried on for an empty match: a word, a space, a
/// symbol, a non-ASCII letter, line ends, and their combinations.
const PROBES: [&str; 6] = [
    "a b_1-\u{e9}.\n",
    "a",
    "a\n",
    " ",
    "\nab\n\ncd \n",
    "-a-\r\n",
];

/// The most time the patterns of a set may take on one text. A pattern that
/// matches a character at a time and looks far ahead for each can take time
/// that grows with the square of the text; the answer is then withheld.
const PATTERN_BUDGET: Duration = Duration::from_secs(5);

/// The compiled size a pattern may have, and the lazy DFA's cache.
const REGEX_SIZE_LIMIT: usize = 1 << 20;

/// The rules as someone writes them: `redact` of a profile in the target's
/// JSON, and the value of an item's `ferrowarden_redact`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactSpec {
    /// Member names whose values are replaced in a JSON body.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub json_fields: Vec<String>,
    /// Regular expressions whose matches are replaced in text.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub patterns: Vec<String>,
}

impl RedactSpec {
    /// No rules. A profile with none has no `redact` in its JSON (and so its
    /// target's `version` is what it was before the field existed).
    pub fn is_empty(&self) -> bool {
        self.json_fields.is_empty() && self.patterns.is_empty()
    }

    /// Check every rule and compile the patterns. The error says which rule
    /// and why, never what it holds.
    pub fn compile(&self) -> Result<RedactSet, String> {
        let total = self.json_fields.len() + self.patterns.len();
        if total > MAX_RULES {
            return Err(format!(
                "{total} rules, more than the {MAX_RULES} that json_fields and patterns may hold together"
            ));
        }
        for (i, name) in self.json_fields.iter().enumerate() {
            check_len(&format!("json_fields[{i}]"), name)?;
        }
        let mut patterns = Vec::with_capacity(self.patterns.len());
        for (i, pattern) in self.patterns.iter().enumerate() {
            let place = format!("patterns[{i}]");
            check_len(&place, pattern)?;
            let re = RegexBuilder::new(pattern)
                .size_limit(REGEX_SIZE_LIMIT)
                .dfa_size_limit(REGEX_SIZE_LIMIT)
                .build()
                .map_err(|e| match e {
                    regex::Error::CompiledTooBig(_) => {
                        format!("{place} compiles to more than the size a pattern may have")
                    }
                    _ => format!("{place} is not a valid regular expression"),
                })?;
            // A pattern that can match no characters (`a*`, `\b`) would be
            // put between the characters of the output. Tried on the empty
            // text and on a short probe with a word, a space, a symbol and a
            // non-ASCII letter.
            // The parsed pattern says it outright (its shortest match, over
            // every position and every assertion); the probes are a second
            // look at the compiled one.
            let shortest = regex_syntax::Parser::new()
                .parse(pattern)
                .map_err(|_| format!("{place} is not a valid regular expression"))?
                .properties()
                .minimum_len();
            if shortest == Some(0)
                || re.is_match("")
                || PROBES
                    .iter()
                    .any(|probe| re.find_iter(probe).any(|m| m.is_empty()))
            {
                return Err(format!("{place} matches the empty text"));
            }
            patterns.push(re);
        }
        Ok(RedactSet {
            fields: self.json_fields.clone(),
            patterns,
        })
    }
}

fn check_len(place: &str, rule: &str) -> Result<(), String> {
    if rule.is_empty() {
        return Err(format!("{place} is empty"));
    }
    if rule.chars().count() > MAX_RULE_CHARS {
        return Err(format!(
            "{place} is longer than {MAX_RULE_CHARS} characters"
        ));
    }
    Ok(())
}

/// Rules that passed [`RedactSpec::compile`], ready to apply. The default is
/// no rules.
#[derive(Debug, Clone, Default)]
pub struct RedactSet {
    fields: Vec<String>,
    patterns: Vec<Regex>,
}

impl PartialEq for RedactSet {
    fn eq(&self, other: &Self) -> bool {
        self.fields == other.fields
            && self.patterns.len() == other.patterns.len()
            && self
                .patterns
                .iter()
                .zip(&other.patterns)
                .all(|(a, b)| a.as_str() == b.as_str())
    }
}

impl Eq for RedactSet {}

impl RedactSet {
    /// No rules apply.
    pub fn is_empty(&self) -> bool {
        self.fields.is_empty() && self.patterns.is_empty()
    }

    /// How many rules there are (what an event records).
    pub fn rule_count(&self) -> usize {
        self.fields.len() + self.patterns.len()
    }

    /// The rules of every set given, each once: all of them apply.
    pub fn union<'a>(sets: impl IntoIterator<Item = &'a RedactSet>) -> RedactSet {
        let mut out = RedactSet::default();
        for set in sets {
            for f in &set.fields {
                if !out.fields.contains(f) {
                    out.fields.push(f.clone());
                }
            }
            for p in &set.patterns {
                if !out.patterns.iter().any(|q| q.as_str() == p.as_str()) {
                    out.patterns.push(p.clone());
                }
            }
        }
        out
    }

    /// Does any pattern match `text`?
    pub fn matches(&self, text: &str) -> bool {
        self.patterns.iter().any(|re| re.is_match(text))
    }

    /// The patterns applied to `text` (a header value, a plain text): every
    /// match is replaced with [`REDACTED`]. Every pattern is matched against
    /// `text` as it was given, and matches that overlap become one
    /// replacement, so no rule loses the context it needs because another
    /// one was applied first. `None`: the work would take more than
    /// [`PATTERN_BUDGET`], and the text is to be withheld.
    /// Also `None` when the patterns match more than [`MAX_SPANS`] times:
    /// the memory and the sort of that many matches are bounded by it.
    pub fn redact_patterns(&self, text: &str) -> Option<String> {
        self.redact_patterns_within(text, PATTERN_BUDGET)
    }

    fn redact_patterns_within(&self, text: &str, budget: Duration) -> Option<String> {
        self.redact_patterns_bounded(text, budget, MAX_SPANS)
    }

    fn redact_patterns_bounded(
        &self,
        text: &str,
        budget: Duration,
        max_spans: usize,
    ) -> Option<String> {
        if self.patterns.is_empty() {
            return Some(text.to_string());
        }
        let deadline = Instant::now() + budget;
        let mut spans: Vec<(usize, usize)> = Vec::new();
        for re in &self.patterns {
            for (n, m) in re.find_iter(text).enumerate() {
                // So many matches that holding and sorting them is the cost:
                // the text is withheld (a pattern like `.` on a large
                // output), never redacted in part.
                if spans.len() >= max_spans {
                    return None;
                }
                spans.push((m.start(), m.end()));
                if n % 64 == 0 && Instant::now() > deadline {
                    return None;
                }
            }
            if Instant::now() > deadline {
                return None;
            }
        }
        if spans.is_empty() {
            return Some(text.to_string());
        }
        spans.sort_unstable();
        let mut out = String::with_capacity(text.len());
        let mut at = 0;
        let mut open: Option<(usize, usize)> = None;
        let flush = |out: &mut String, at: &mut usize, (start, end): (usize, usize)| {
            out.push_str(&text[*at..start]);
            out.push_str(REDACTED);
            *at = end;
        };
        for (start, end) in spans {
            match open {
                Some((s, e)) if start < e => open = Some((s, e.max(end))),
                Some(done) => {
                    flush(&mut out, &mut at, done);
                    open = Some((start, end));
                }
                None => open = Some((start, end)),
            }
        }
        if let Some(done) = open {
            flush(&mut out, &mut at, done);
        }
        out.push_str(&text[at..]);
        Some(out)
    }

    /// Could the rules change `text`, the text that bytes which are not UTF-8
    /// make? A stream like that cannot be edited in place, so it is withheld
    /// when this says yes: a pattern matches it, it is JSON with such a
    /// member, or it holds the name of a `json_fields` rule at all (a name
    /// written with escapes is not found by that last test, but by the
    /// second). A false positive is preferred to a leak.
    pub fn would_change(&self, text: &str) -> bool {
        self.matches(text) || self.redact_members(text).is_some() || self.names_in(text)
    }

    /// Whether any `json_fields` name is in `text`, written out or as JSON
    /// escapes (`\u0043`), in any letter case. Fail closed: a hit does not
    /// need the text to be JSON.
    fn names_in(&self, text: &str) -> bool {
        if self.fields.is_empty() {
            return false;
        }
        let raw = text.to_ascii_lowercase();
        let decoded = unescape(text).to_ascii_lowercase();
        self.fields.iter().any(|f| {
            let f = f.to_ascii_lowercase();
            raw.contains(&f) || decoded.contains(&f)
        })
    }

    /// A body: first the `json_fields` (when `text` is JSON: one value, or
    /// several after one another, as JSON Lines), then the patterns on what
    /// is left. The members go first, so that a pattern's replacement can
    /// never turn a JSON body into text that is not JSON and so skip them.
    /// `None`: the text cannot be read as JSON but holds the name of a
    /// `json_fields` rule, so a member of that name could be in it in a form
    /// no scan sees; it is to be withheld, not passed on.
    #[cfg(test)]
    pub fn redact_body(&self, text: &str) -> Option<String> {
        self.redact_patterns(&self.redact_json(text)?)
    }

    /// The `json_fields` pass alone: `text` with the value of every named
    /// member replaced (all of `text` when it has none, or `json_fields` is
    /// empty), or `None` when `text` cannot be read as JSON but holds a name.
    /// It is run on a response **as the target sent it**, before the exact
    /// values are scrubbed: scrubbing can rename a member (a password that is
    /// `initCode`), and a name that was changed would not be found.
    pub fn redact_json(&self, text: &str) -> Option<String> {
        if self.fields.is_empty() {
            return Some(text.to_string());
        }
        match member_spans(text, &self.fields) {
            Some(_) => Some(
                self.redact_members(text)
                    .unwrap_or_else(|| text.to_string()),
            ),
            None if self.names_in(text) => None,
            None => Some(text.to_string()),
        }
    }

    /// `text` with the value of every member named in `json_fields` replaced
    /// with `"[REDACTED]"`. `None` when there are no such members, or `text`
    /// is not JSON.
    pub fn redact_members(&self, text: &str) -> Option<String> {
        if self.fields.is_empty() {
            return None;
        }
        let mut spans = member_spans(text, &self.fields)?;
        if spans.is_empty() {
            return None;
        }
        spans.sort_unstable();
        let replacement = format!("\"{REDACTED}\"");
        let mut out = String::with_capacity(text.len());
        let mut at = 0;
        for (start, end) in spans {
            // A member inside the value of another one is gone with it.
            if start < at {
                continue;
            }
            out.push_str(&text[at..start]);
            out.push_str(&replacement);
            at = end;
        }
        out.push_str(&text[at..]);
        Some(out)
    }
}

/// What an item's `ferrowarden_redact` says. Fail closed: a field that is
/// there but cannot be used, or is there twice, makes the item unusable
/// (`FerroError::CredentialRedactInvalid`), never unredacted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum ItemRedact {
    /// No such field: the item has no rules.
    #[default]
    Absent,
    /// Its rules.
    Set(Arc<RedactSet>),
    /// There, but it does not read, a rule is refused, or it is empty.
    Invalid,
}

impl ItemRedact {
    /// Read a field's value: a JSON object with `json_fields` and `patterns`
    /// (at least one rule).
    pub fn parse(value: &str) -> Self {
        let Ok(spec) = serde_json::from_str::<RedactSpec>(value) else {
            return ItemRedact::Invalid;
        };
        // A field that says nothing must not read as "no rules".
        if spec.is_empty() {
            return ItemRedact::Invalid;
        }
        spec.compile()
            .map_or(ItemRedact::Invalid, |set| ItemRedact::Set(Arc::new(set)))
    }

    /// A second field of the same name: ambiguous, so unusable.
    pub fn again(self, value: &str) -> Self {
        match self {
            ItemRedact::Absent => Self::parse(value),
            _ => ItemRedact::Invalid,
        }
    }

    /// The field is there but unusable.
    pub fn is_invalid(&self) -> bool {
        matches!(self, ItemRedact::Invalid)
    }

    /// The item's rules, if it has usable ones.
    pub fn rules(&self) -> Option<&RedactSet> {
        match self {
            ItemRedact::Set(set) => Some(set),
            _ => None,
        }
    }
}

/// The item `by` can be used only when its `ferrowarden_redact` can be read.
/// `by` names it (an item, or what it is the key of): never a value.
pub fn check_item(by: &str, redact: &ItemRedact) -> crate::error::FerroResult<()> {
    if redact.is_invalid() {
        return Err(crate::error::FerroError::CredentialRedactInvalid(
            by.to_string(),
        ));
    }
    Ok(())
}

// ── The member scan ───────────────────────────────────────────────────────────

/// One open container while the text is read.
struct Open {
    object: bool,
    /// The member being read has a name in the list: its value is a span.
    hit_pending: bool,
    /// Where the value of a member in the list started.
    hit_start: Option<usize>,
}

/// Where a value of a member named in `fields` starts and ends (byte
/// offsets), for every such member, duplicates and every depth included.
/// `None` when `text` is not JSON (strict: RFC 8259, one value, nothing after
/// it but white space).
///
/// Read by hand with a stack of its own, so that neither duplicate members nor
/// deep nesting changes what is found.
fn member_spans(text: &str, fields: &[String]) -> Option<Vec<(usize, usize)>> {
    let b = text.as_bytes();
    // A byte order mark is not part of the JSON text.
    let mut i = if b.starts_with("\u{feff}".as_bytes()) {
        3
    } else {
        0
    };
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let mut stack: Vec<Open> = Vec::new();
    // Called when a value ends: if it is the value of a member in the list,
    // that member's span is complete.
    fn done(stack: &mut [Open], spans: &mut Vec<(usize, usize)>, end: usize) {
        if let Some(top) = stack.last_mut() {
            if let Some(start) = top.hit_start.take() {
                spans.push((start, end));
            }
        }
    }
    // `true`: a value is expected next; `false`: what follows a value.
    let mut want_value = true;
    loop {
        i = skip_ws(b, i);
        if want_value {
            let start = i;
            let first = *b.get(i)?;
            if let Some(top) = stack.last_mut() {
                if top.hit_pending {
                    top.hit_pending = false;
                    top.hit_start = Some(start);
                }
            }
            match first {
                b'{' => {
                    i = skip_ws(b, i + 1);
                    if *b.get(i)? == b'}' {
                        i += 1;
                        done(&mut stack, &mut spans, i);
                        want_value = false;
                    } else {
                        stack.push(Open {
                            object: true,
                            hit_pending: false,
                            hit_start: None,
                        });
                        i = member_name(text, i, fields, &mut stack)?;
                    }
                }
                b'[' => {
                    i = skip_ws(b, i + 1);
                    if *b.get(i)? == b']' {
                        i += 1;
                        done(&mut stack, &mut spans, i);
                        want_value = false;
                    } else {
                        stack.push(Open {
                            object: false,
                            hit_pending: false,
                            hit_start: None,
                        });
                    }
                }
                b'"' => {
                    i = string_end(b, i)?;
                    done(&mut stack, &mut spans, i);
                    want_value = false;
                }
                b't' => {
                    i = literal(b, i, b"true")?;
                    done(&mut stack, &mut spans, i);
                    want_value = false;
                }
                b'f' => {
                    i = literal(b, i, b"false")?;
                    done(&mut stack, &mut spans, i);
                    want_value = false;
                }
                b'n' => {
                    i = literal(b, i, b"null")?;
                    done(&mut stack, &mut spans, i);
                    want_value = false;
                }
                b'-' | b'0'..=b'9' => {
                    i = number(b, i)?;
                    done(&mut stack, &mut spans, i);
                    want_value = false;
                }
                _ => return None,
            }
        } else {
            let Some(object) = stack.last().map(|top| top.object) else {
                // A value is complete. The end of the text ends it all;
                // anything else must be another top-level value (JSON
                // Lines), which is scanned as well.
                if i == b.len() {
                    return Some(spans);
                }
                want_value = true;
                continue;
            };
            match *b.get(i)? {
                b',' => {
                    i = skip_ws(b, i + 1);
                    if object {
                        i = member_name(text, i, fields, &mut stack)?;
                    }
                    want_value = true;
                }
                b'}' if object => {
                    i += 1;
                    stack.pop();
                    done(&mut stack, &mut spans, i);
                }
                b']' if !object => {
                    i += 1;
                    stack.pop();
                    done(&mut stack, &mut spans, i);
                }
                _ => return None,
            }
        }
    }
}

/// Read `"name" :` at `i` (an object member), mark the member as a hit when
/// its name is in `fields`, and return the position after the colon.
fn member_name(text: &str, i: usize, fields: &[String], stack: &mut [Open]) -> Option<usize> {
    let b = text.as_bytes();
    if *b.get(i)? != b'"' {
        return None;
    }
    let end = string_end(b, i)?;
    let name = unescape(&text[i + 1..end - 1]);
    let after = skip_ws(b, end);
    if *b.get(after)? != b':' {
        return None;
    }
    if let Some(top) = stack.last_mut() {
        top.hit_pending = fields.iter().any(|f| f.eq_ignore_ascii_case(&name));
    }
    Some(after + 1)
}

fn skip_ws(b: &[u8], mut i: usize) -> usize {
    while matches!(b.get(i), Some(b' ' | b'\t' | b'\n' | b'\r')) {
        i += 1;
    }
    i
}

fn literal(b: &[u8], i: usize, word: &[u8]) -> Option<usize> {
    b[i..].starts_with(word).then_some(i + word.len())
}

/// The end (after the closing quote) of the string starting at `i`.
fn string_end(b: &[u8], i: usize) -> Option<usize> {
    let mut j = i + 1;
    loop {
        match *b.get(j)? {
            b'"' => return Some(j + 1),
            b'\\' => match *b.get(j + 1)? {
                b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => j += 2,
                b'u' => {
                    let hex = b.get(j + 2..j + 6)?;
                    if !hex.iter().all(u8::is_ascii_hexdigit) {
                        return None;
                    }
                    j += 6;
                }
                _ => return None,
            },
            0..=0x1f => return None,
            _ => j += 1,
        }
    }
}

/// The end of the number starting at `i`: `-? (0 | [1-9][0-9]*) (. [0-9]+)?
/// ([eE] [+-]? [0-9]+)?`.
fn number(b: &[u8], mut i: usize) -> Option<usize> {
    let digits = |mut j: usize| {
        let from = j;
        while b.get(j).is_some_and(u8::is_ascii_digit) {
            j += 1;
        }
        (j > from).then_some(j)
    };
    if b.get(i) == Some(&b'-') {
        i += 1;
    }
    match *b.get(i)? {
        b'0' => i += 1,
        b'1'..=b'9' => i = digits(i)?,
        _ => return None,
    }
    if b.get(i) == Some(&b'.') {
        i = digits(i + 1)?;
    }
    if matches!(b.get(i), Some(b'e' | b'E')) {
        i += 1;
        if matches!(b.get(i), Some(b'+' | b'-')) {
            i += 1;
        }
        i = digits(i)?;
    }
    Some(i)
}

/// A member name with its escapes read. The text between the quotes has
/// been checked by [`string_end`]. A lone surrogate becomes U+FFFD (it cannot
/// match a name, and the body is still read as JSON).
fn unescape(s: &str) -> String {
    if !s.contains('\\') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    let hex4 = |chars: &mut std::str::Chars<'_>| -> u32 {
        (0..4).fold(0, |n, _| {
            n * 16 + chars.next().and_then(|c| c.to_digit(16)).unwrap_or(0)
        })
    };
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('b') => out.push('\u{8}'),
            Some('f') => out.push('\u{c}'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('u') => {
                let first = hex4(&mut chars);
                if (0xD800..0xDC00).contains(&first) {
                    // A pair, if the next escape is the low half.
                    let mut ahead = chars.clone();
                    let low = (ahead.next() == Some('\\') && ahead.next() == Some('u'))
                        .then(|| hex4(&mut ahead))
                        .filter(|l| (0xDC00..0xE000).contains(l));
                    if let Some(low) = low {
                        chars = ahead;
                        let code = 0x10000 + ((first - 0xD800) << 10) + (low - 0xDC00);
                        out.push(char::from_u32(code).unwrap_or('\u{FFFD}'));
                    } else {
                        out.push('\u{FFFD}');
                    }
                } else {
                    out.push(char::from_u32(first).unwrap_or('\u{FFFD}'));
                }
            }
            Some(other) => out.push(other),
            None => {}
        }
    }
    out
}

#[cfg(test)]
mod tests;
