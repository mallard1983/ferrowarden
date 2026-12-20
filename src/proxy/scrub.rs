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
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            out.push('%');
            out.push((b[i + 1] as char).to_ascii_lowercase());
            out.push((b[i + 2] as char).to_ascii_lowercase());
            i += 3;
        } else {
            out.push(b[i] as char);
            i += 1;
        }
    }
    out
}

/// Every encoding of a secret that a target might plausibly echo back:
/// raw, JSON-escaped, URL-encoded (upper and lower case hex), and the four
/// common base64 forms.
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
        Zeroizing::new(lower_percent_hex(&urlencoding::encode(secret))),
        Zeroizing::new(STANDARD.encode(secret)),
        Zeroizing::new(STANDARD_NO_PAD.encode(secret)),
        Zeroizing::new(URL_SAFE.encode(secret)),
        Zeroizing::new(URL_SAFE_NO_PAD.encode(secret)),
    ];
    out.sort_by_key(|v| std::cmp::Reverse(v.len()));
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
    scrub_response_with(body, &secrets)
}

/// Every (variant, replacement) pair of every secret, longest variant first
/// across all secrets, so a shorter secret that sits inside a longer one
/// cannot break the longer match. The sort is stable: ties keep the order of
/// the secrets given.
fn replacements<'a>(secrets: &[Secret<'a>]) -> Vec<(Zeroizing<String>, &'a str)> {
    let mut pairs: Vec<(Zeroizing<String>, &'a str)> = secrets
        .iter()
        .flat_map(|s| {
            variants(s.value)
                .into_iter()
                .map(move |v| (v, s.replacement))
        })
        .collect();
    pairs.sort_by_key(|(v, _)| std::cmp::Reverse(v.len()));
    pairs
}

/// Scrub a response string: first every encoding of the credential values
/// substituted into this request (and of the captured sessions), then the
/// generic credential patterns.
pub fn scrub_response_with(body: &str, secrets: &[Secret<'_>]) -> String {
    let mut result = body.to_string();

    for (v, replacement) in replacements(secrets) {
        if result.contains(v.as_str()) {
            let replaced = result.replace(v.as_str(), replacement);
            // Wipe the previous copy, which still contains the secret.
            drop(Zeroizing::new(std::mem::replace(&mut result, replaced)));
        }
    }

    for (re, replacement) in compiled_patterns() {
        if re.is_match(&result) {
            result = re.replace_all(&result, *replacement).into_owned();
        }
    }

    result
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
fn text_needs_scrub(text: &str, needles: &[Zeroizing<String>]) -> bool {
    needles.iter().any(|n| text.contains(n.as_str()))
        || compiled_patterns().iter().any(|(re, _)| re.is_match(text))
}

/// Walks a JSON text member by member, **duplicates included** (a parsed
/// `Value` keeps only the last of two members with one name), and says
/// whether anything in it needs scrubbing.
struct NeedsScrub<'a> {
    needles: &'a [Zeroizing<String>],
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
            needles: self.needles,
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
        Ok(text_needs_scrub(&v.to_string(), self.needles))
    }
    fn visit_u64<E>(self, v: u64) -> Result<bool, E> {
        Ok(text_needs_scrub(&v.to_string(), self.needles))
    }
    fn visit_f64<E>(self, v: f64) -> Result<bool, E> {
        Ok(text_needs_scrub(&v.to_string(), self.needles))
    }
    fn visit_str<E>(self, v: &str) -> Result<bool, E> {
        let credential =
            self.under_credential && v.chars().count() >= CREDENTIAL_MIN_CHARS && v != REDACTED;
        Ok(credential || text_needs_scrub(v, self.needles))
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
            any |= text_needs_scrub(&name, self.needles);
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

/// A member name that is not yet in `map`: `name`, or `name (2)`, `name (3)`
/// and so on. Two names that scrub to the same text keep both members.
fn free_name(map: &serde_json::Map<String, Value>, name: String) -> String {
    if !map.contains_key(&name) {
        return name;
    }
    (2..)
        .map(|n| format!("{name} ({n})"))
        .find(|candidate| !map.contains_key(candidate))
        .unwrap_or(name)
}

/// Scrub a parsed JSON value in place: every string and member name (exact
/// values and the generic patterns), every number whose digits hold a
/// secret (it becomes a string), and every value under a credential-named
/// member.
fn scrub_json_value(value: &mut Value, secrets: &[Secret<'_>]) {
    use zeroize::Zeroize;
    match value {
        Value::String(s) => {
            let scrubbed = scrub_response_with(s, secrets);
            s.zeroize();
            *s = scrubbed;
        }
        Value::Number(n) => {
            let digits = n.to_string();
            let scrubbed = scrub_response_with(&digits, secrets);
            if scrubbed != digits {
                *value = Value::String(scrubbed);
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|v| scrub_json_value(v, secrets)),
        Value::Object(map) => {
            for (mut name, mut v) in std::mem::take(map) {
                if holds_credential(&name, &v) {
                    crate::proxy::substitute::zeroize_json(&mut v);
                    v = Value::String(REDACTED.to_string());
                } else {
                    scrub_json_value(&mut v, secrets);
                }
                let scrubbed = free_name(map, scrub_response_with(&name, secrets));
                name.zeroize();
                map.insert(scrubbed, v);
            }
        }
        Value::Bool(_) | Value::Null => {}
    }
}

/// Every encoding of every secret replaced in `text`, and nothing else (no
/// pattern): the last pass over a body about to be returned. `None` when
/// nothing was found.
fn exact_pass(text: &str, secrets: &[Secret<'_>]) -> Option<String> {
    let mut out: Option<String> = None;
    for (v, replacement) in replacements(secrets) {
        let current = out.as_deref().unwrap_or(text);
        if current.contains(v.as_str()) {
            let replaced = current.replace(v.as_str(), replacement);
            if let Some(old) = out.replace(replaced) {
                drop(Zeroizing::new(old));
            }
        }
    }
    out
}

/// Does the JSON text need scrubbing anywhere, duplicate members included?
/// Text that does not parse as JSON does.
fn json_needs_scrub(text: &str, needles: &[Zeroizing<String>], no_duplicates: bool) -> bool {
    let mut de = serde_json::Deserializer::from_str(text);
    let seed = NeedsScrub {
        needles,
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
pub fn scrub_json_body(body: &str, secrets: &[Secret<'_>]) -> String {
    let Ok(mut doc) = serde_json::from_str::<Value>(body) else {
        return scrub_response_with(body, secrets);
    };
    let needles: Vec<Zeroizing<String>> = secrets.iter().flat_map(|s| variants(s.value)).collect();
    // The exact-value replacement on the text keeps the body's bytes and
    // formatting, and also finds a value spread across JSON tokens. Its
    // result is kept only when it is still JSON with nothing left to remove
    // in any member, and no two members it made alike.
    match exact_pass(body, secrets) {
        None if !json_needs_scrub(body, &needles, false) => {
            crate::proxy::substitute::zeroize_json(&mut doc);
            return body.to_string();
        }
        Some(replaced) if !json_needs_scrub(&replaced, &needles, true) => {
            crate::proxy::substitute::zeroize_json(&mut doc);
            return replaced;
        }
        Some(replaced) => drop(Zeroizing::new(replaced)),
        None => {}
    }
    let out = {
        scrub_json_value(&mut doc, secrets);
        serde_json::to_string(&doc).unwrap_or_else(|_| scrub_response_with(body, secrets))
    };
    crate::proxy::substitute::zeroize_json(&mut doc);
    match exact_pass(&out, secrets) {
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

/// The body returned, as a JSON string, in place of a JSON body that held a
/// secret across its tokens and could not be scrubbed and stay JSON.
pub const JSON_WITHHELD: &str =
    "[WITHHELD: the response held a credential across its JSON structure]";

/// Does a header name hold a secret? Compared without regard to case:
/// header names are lower-cased in transit, so a secret echoed in one
/// arrives lower-cased.
pub fn name_holds_secret(name: &str, secrets: &[Secret<'_>]) -> bool {
    let name = name.to_ascii_lowercase();
    secrets
        .iter()
        .flat_map(|s| variants(s.value))
        .any(|v| name.contains(&v.to_ascii_lowercase()))
}

/// [`scrub_bytes_with`] for secrets that are all replaced with [`REDACTED`]
/// (the tests' shorthand).
#[cfg(test)]
pub fn scrub_bytes(body: &[u8], secrets: &[&str]) -> Vec<u8> {
    let secrets: Vec<Secret<'_>> = secrets.iter().map(|s| Secret::redacted(s)).collect();
    scrub_bytes_with(body, &secrets)
}

/// Scrub a non-UTF-8 (binary) body: exact-match replacement of every
/// encoding of each substituted value.
pub fn scrub_bytes_with(body: &[u8], secrets: &[Secret<'_>]) -> Vec<u8> {
    let mut result = body.to_vec();
    for (v, replacement) in replacements(secrets) {
        result = replace_bytes(&result, v.as_bytes(), replacement.as_bytes());
    }
    result
}

fn replace_bytes(haystack: &[u8], needle: &[u8], replacement: &[u8]) -> Vec<u8> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return haystack.to_vec();
    }
    let mut out = Vec::with_capacity(haystack.len());
    let mut i = 0;
    while i < haystack.len() {
        if haystack[i..].starts_with(needle) {
            out.extend_from_slice(replacement);
            i += needle.len();
        } else {
            out.push(haystack[i]);
            i += 1;
        }
    }
    out
}

pub mod cards;

#[cfg(test)]
mod tests;
