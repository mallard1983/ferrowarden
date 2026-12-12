//! Scrubbing for a forward that used a payment card (docs/approvals.md,
//! "Cards: every use"; docs/security.md).
//!
//! A card number is scrubbed like a password, and in the other ways it is
//! written ([`card_number_forms`]). Its security code and expiry are too
//! short to scrub by value (`MIN_SCRUB_LEN`: a three-digit "secret" would
//! shred ordinary text), so a response to a request that used a card is also
//! scrubbed of the *shapes* in which such values come back:
//!
//! * a JSON member named like a security code (`cvv`, `cvc`, `cvv2`, `cvc2`,
//!   `security_code`, `card_code`), and `code` **only** inside an object that
//!   also has a card-number-like member;
//! * a JSON member named like an expiry (`exp_month`, `exp_year`, `expiry`,
//!   `expiration_date` and the like);
//! * a form-style `cvv=123`, and a quoted `"cvv": "123"` or `"cvv": 123` inside
//!   a text or inside a string (a target that echoes the request body as one);
//! * any 13 to 19 digit sequence that passes the Luhn check and starts like
//!   a card number (digits only, or in groups separated by one space or
//!   dash). Timestamps, ids and other digit runs that are not card numbers are
//!   left alone: see [`looks_like_card_number`].
//!
//! These run on the responses of card forwards only; nothing else changes.

use regex::Regex;
use serde_json::Value;
use std::sync::OnceLock;
use zeroize::Zeroizing;

use super::{MIN_SCRUB_LEN, REDACTED};

/// The fewest and most digits of a card number.
const MIN_PAN_DIGITS: usize = 13;
const MAX_PAN_DIGITS: usize = 19;
/// A chain of digit groups is looked at up to this many groups long (a
/// number of 19 digits has at most 19 groups).
const MAX_GROUPS: usize = MAX_PAN_DIGITS;

/// JSON member names that hold a security code, compared after lower-casing
/// and dropping `_`, `-` and spaces.
const CODE_MEMBERS: [&str; 7] = [
    "cvv",
    "cvv2",
    "cvc",
    "cvc2",
    "securitycode",
    "cardcode",
    "cardsecuritycode",
];

/// JSON member names that hold a card's expiry, compared the same way: the
/// month and year are too short to scrub by value, like the code.
const EXPIRY_MEMBERS: [&str; 12] = [
    "expmonth",
    "expyear",
    "expirymonth",
    "expiryyear",
    "expirationmonth",
    "expirationyear",
    "expiry",
    "expiration",
    "expdate",
    "expirydate",
    "expirationdate",
    "exp",
];

/// JSON member names that hold a card number, compared the same way.
const NUMBER_MEMBERS: [&str; 6] = [
    "cardnumber",
    "cardnum",
    "cardno",
    "ccnumber",
    "ccnum",
    "pan",
];

fn normalized(name: &str) -> String {
    name.chars()
        .filter(|c| !matches!(c, '_' | '-' | ' '))
        .flat_map(char::to_lowercase)
        .collect()
}

/// Every way a card number is likely to be written, for exact-value
/// scrubbing: as stored, digits only, digits in groups of four (Amex: 4-6-5)
/// separated by a space, a dash or a plus (a form-encoded space). Each is then
/// scrubbed in its escaped and encoded variants like any other value. The
/// forms are wiped when dropped.
pub fn card_number_forms(stored: &str) -> Vec<Zeroizing<String>> {
    let mut forms = vec![Zeroizing::new(stored.to_string())];
    let digits: Zeroizing<String> =
        Zeroizing::new(stored.chars().filter(char::is_ascii_digit).collect());
    if digits.len() < MIN_SCRUB_LEN {
        return forms;
    }
    if digits.as_str() != stored {
        forms.push(Zeroizing::new(digits.to_string()));
    }
    let amex = digits.len() == 15 && (digits.starts_with("34") || digits.starts_with("37"));
    let layouts: [&[usize]; 2] = if amex {
        [&[4, 6, 5], &[4, 4, 4, 3]]
    } else {
        [&[4], &[]]
    };
    for layout in layouts {
        for separator in [' ', '-', '+'] {
            let grouped = group(&digits, layout, separator);
            if grouped.as_str() != stored && !forms.iter().any(|f| f.as_str() == grouped.as_str()) {
                forms.push(grouped);
            }
        }
    }
    forms
}

/// `digits` cut into groups of the given sizes (the last size repeats until
/// the digits run out; no sizes: no grouping).
fn group(digits: &str, sizes: &[usize], separator: char) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(digits.len() + digits.len() / 3));
    if sizes.is_empty() {
        out.push_str(digits);
        return out;
    }
    let mut rest = digits;
    let mut i = 0;
    while !rest.is_empty() {
        let size = sizes[i.min(sizes.len() - 1)].min(rest.len());
        let (head, tail) = rest.split_at(size);
        if !out.is_empty() {
            out.push(separator);
        }
        out.push_str(head);
        rest = tail;
        i += 1;
    }
    out
}

/// The Luhn check of a string of ASCII digits.
pub fn luhn_valid(digits: &[u8]) -> bool {
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return false;
    }
    let sum: u32 = digits
        .iter()
        .rev()
        .enumerate()
        .map(|(i, d)| {
            let d = u32::from(d - b'0');
            if i % 2 == 1 {
                let d = d * 2;
                if d > 9 {
                    d - 9
                } else {
                    d
                }
            } else {
                d
            }
        })
        .sum();
    sum.is_multiple_of(10)
}

/// Could these digits be a card number: 13 to 19 of them, the Luhn check
/// passes, and the first digits are an issuer's (2 to 6 for the card networks
/// and `81` for UnionPay). The last test keeps millisecond and nanosecond
/// timestamps (which start with `1`) and most other numeric ids, which pass
/// the Luhn check one time in ten, from being taken for card numbers.
pub fn looks_like_card_number(digits: &[u8]) -> bool {
    (MIN_PAN_DIGITS..=MAX_PAN_DIGITS).contains(&digits.len())
        && matches!(digits[0], b'2'..=b'6' | b'8')
        && (digits[0] != b'8' || digits[1] == b'1')
        && luhn_valid(digits)
}

fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// A run of digits: where it starts and ends.
#[derive(Clone, Copy)]
struct Group {
    start: usize,
    end: usize,
}

/// The chain of digit groups that starts at `from` (a digit that does not
/// follow a word character): groups separated by exactly one space or dash.
/// A group that touches a letter or `_` on either side belongs to a longer
/// word (an id, a hex string) and ends the chain, and is not in it.
fn chain(input: &[u8], from: usize) -> Vec<Group> {
    let mut groups = Vec::new();
    let mut at = from;
    loop {
        let mut end = at;
        while end < input.len() && input[end].is_ascii_digit() {
            end += 1;
        }
        if input.get(end).is_some_and(|b| is_word(*b)) {
            break;
        }
        groups.push(Group { start: at, end });
        if groups.len() >= MAX_GROUPS {
            break;
        }
        match (input.get(end), input.get(end + 1)) {
            (Some(b' ' | b'-'), Some(next)) if next.is_ascii_digit() => at = end + 1,
            _ => break,
        }
    }
    groups
}

/// Are these group sizes how a card number is written in groups: all but the
/// last of four digits and the last of one to four (`4-4-4-4`, `4-4-4-3`,
/// `4-4-4-4-3`), or the 4-6-5 of an Amex and the 4-6-4 of a Diners Club. A
/// number in one group is any length. Groups of any other size (a date, a
/// phone number, a counter) are not part of a card number written in groups,
/// so a number is found next to them and they are never taken with it.
fn group_sizes_fit(sizes: &[usize]) -> bool {
    match sizes {
        [_] => true,
        [4, 6, 5] | [4, 6, 4] => true,
        [init @ .., last] => init.iter().all(|s| *s == 4) && (1..=4).contains(last),
        [] => false,
    }
}

/// The span of the longest card-number-like run of whole groups in `groups`
/// that starts at the first group where one does, as indexes into `groups`.
fn find_pan(input: &[u8], groups: &[Group]) -> Option<(usize, usize)> {
    for first in 0..groups.len() {
        let mut digits: Vec<u8> = Vec::with_capacity(MAX_PAN_DIGITS);
        let mut sizes: Vec<usize> = Vec::with_capacity(MAX_GROUPS);
        let mut best = None;
        for (last, g) in groups.iter().enumerate().skip(first) {
            digits.extend_from_slice(&input[g.start..g.end]);
            sizes.push(g.end - g.start);
            if digits.len() > MAX_PAN_DIGITS {
                break;
            }
            if group_sizes_fit(&sizes) && looks_like_card_number(&digits) {
                best = Some((first, last));
            }
        }
        if best.is_some() {
            return best;
        }
    }
    None
}

/// `input` with every card-number-like sequence replaced by [`REDACTED`], or
/// `None` when there was none.
fn redact_pans(input: &[u8]) -> Option<Vec<u8>> {
    let mut out: Option<Vec<u8>> = None;
    let mut copied = 0; // `input[..copied]` is already in `out`.
    let mut i = 0;
    while i < input.len() {
        if !input[i].is_ascii_digit() || (i > 0 && is_word(input[i - 1])) {
            i += 1;
            continue;
        }
        let groups = chain(input, i);
        let Some(first) = groups.first().copied() else {
            // A word-adjacent digit run: skip it whole.
            while i < input.len() && input[i].is_ascii_digit() {
                i += 1;
            }
            continue;
        };
        match find_pan(input, &groups) {
            Some((a, b)) => {
                let (start, end) = (groups[a].start, groups[b].end);
                let buf = out.get_or_insert_with(|| Vec::with_capacity(input.len()));
                buf.extend_from_slice(&input[copied..start]);
                buf.extend_from_slice(REDACTED.as_bytes());
                copied = end;
                i = end;
            }
            // Nothing in this chain from here: move past its first group.
            None => i = first.end,
        }
    }
    out.map(|mut buf| {
        buf.extend_from_slice(&input[copied..]);
        buf
    })
}

/// A security code written as a form field or a query parameter.
fn code_param() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)\b((?:cvv2?|cvc2?|security[_-]?code|card[_-]?code|card[_-]?security[_-]?code)=)[^&\s"'<>;]+"#,
        )
        .expect("card code pattern compiles")
    })
}

/// A security code written as a quoted member of a JSON text: `"cvv": "123"`
/// or `"cvv": 123`. Found in a text that is not JSON, and in a string that
/// holds JSON (a target that echoes the request body as one string).
fn code_member() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)("(?:cvv2?|cvc2?|security[_-]?code|card[_-]?code|card[_-]?security[_-]?code)"\s*:\s*)(?:"[^"]*"|[0-9]+)"#,
        )
        .expect("card code member pattern compiles")
    })
}

/// Text scrubbed of card-number-like sequences and of a security code written
/// as `cvv=...` or as a JSON member.
pub fn scrub_text(text: &str) -> String {
    let mut out = match redact_pans(text.as_bytes()) {
        // Only ASCII digits and separators are replaced, by ASCII text.
        Some(bytes) => String::from_utf8(bytes).unwrap_or_else(|_| text.to_string()),
        None => text.to_string(),
    };
    let re = code_param();
    if re.is_match(&out) {
        out = re.replace_all(&out, "${1}[REDACTED]").into_owned();
    }
    let re = code_member();
    if re.is_match(&out) {
        out = re.replace_all(&out, "${1}\"[REDACTED]\"").into_owned();
    }
    out
}

/// A member, parameter or field whose name is a card's security code, its
/// expiry, or a bare `code`, for [`scrub_card_run_text`].
fn is_card_run_field(name: &str) -> bool {
    let name = normalized(name);
    name == "code"
        || CODE_MEMBERS.contains(&name.as_str())
        || EXPIRY_MEMBERS.contains(&name.as_str())
}

/// A quoted member anywhere in a text, JSON-escaped or not: `"name": value`
/// or `\"name\": \"value\"`, the value a string or a number.
fn any_member() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(\\?"([^"\\]{1,64})\\?"\s*:\s*)(\\?"[^"]*?\\?"|-?[0-9][0-9.eE+-]*)"#)
            .expect("member pattern compiles")
    })
}

/// A field written as `name=value` or `name: value` (a form, a query, a log
/// line, YAML).
fn any_field() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"\b([A-Za-z][A-Za-z0-9_-]{0,63})(\s*[=:]\s*)([^\s&,;"'<>{}\[\]]+)"#)
            .expect("field pattern compiles")
    })
}

/// The output of a command run with a card, after [`scrub_body`]. A command's
/// output has no shape to go by: a JSON record may be one of several in a
/// stream (`{...}\n{...}`), inside a log line, or escaped in a string, where
/// the structural pass, which needs one JSON document, never sees it. So
/// every member or field named like a security code or an expiry, **and any
/// named `code`**, has its value redacted wherever it is in the text. That
/// takes out more than a card's values (an exit `code`, say); it is applied
/// only to the output of a run that used a card, where nothing less can be
/// checked.
pub fn scrub_card_run_text(text: &str) -> String {
    let members = any_member().replace_all(text, |c: &regex::Captures<'_>| {
        if !is_card_run_field(&c[2]) {
            return c[0].to_string();
        }
        let quote = if c[3].starts_with('\\') { "\\\"" } else { "\"" };
        format!("{}{quote}{REDACTED}{quote}", &c[1])
    });
    any_field()
        .replace_all(&members, |c: &regex::Captures<'_>| {
            if is_card_run_field(&c[1]) {
                format!("{}{}{REDACTED}", &c[1], &c[2])
            } else {
                c[0].to_string()
            }
        })
        .into_owned()
}

/// Does the text hold a card-number-like sequence: one the card scrub would
/// redact?
pub fn contains_card_number(text: &str) -> bool {
    redact_pans(text.as_bytes()).is_some()
}

/// Does the object have a member that holds a card number?
fn has_number_member(map: &serde_json::Map<String, Value>) -> bool {
    map.iter().any(|(name, value)| {
        let name = normalized(name);
        if NUMBER_MEMBERS.contains(&name.as_str()) {
            return true;
        }
        // A bare `number` counts only when its value is the length of a
        // card number: `{"number": 7, "code": 404}` is not a card. One
        // already replaced by the exact-value scrub (which runs first) still
        // counts, so the object's `code` is still removed.
        name == "number" && {
            let text = match value {
                Value::String(s) if s == REDACTED => return true,
                Value::String(s) => s.clone(),
                Value::Number(n) => n.to_string(),
                _ => String::new(),
            };
            text.chars().filter(char::is_ascii_digit).count() >= MIN_PAN_DIGITS - 1
        }
    })
}

/// Redact in place; returns whether anything changed.
fn scrub_value(value: &mut Value) -> bool {
    match value {
        Value::String(s) => match scrub_text_changed(s) {
            Some(scrubbed) => {
                *s = scrubbed;
                true
            }
            None => false,
        },
        Value::Number(n) => {
            // The digits before any fraction or exponent: a card number
            // written as `4111111111111111.0` is still one.
            let text = n.to_string();
            let digits: String = text
                .trim_start_matches('-')
                .chars()
                .take_while(char::is_ascii_digit)
                .collect();
            if !looks_like_card_number(digits.as_bytes()) {
                return false;
            }
            *value = Value::String(REDACTED.to_string());
            true
        }
        Value::Array(items) => items.iter_mut().fold(false, |any, v| scrub_value(v) | any),
        Value::Object(map) => {
            let card = has_number_member(map);
            let mut changed = false;
            // Every member's value first, in place: none can be skipped.
            for (name, v) in map.iter_mut() {
                let key = normalized(name);
                let is_code = CODE_MEMBERS.contains(&key.as_str())
                    || EXPIRY_MEMBERS.contains(&key.as_str())
                    || (card && key == "code");
                if is_code {
                    if *v != Value::String(REDACTED.to_string()) {
                        *v = Value::String(REDACTED.to_string());
                        changed = true;
                    }
                } else {
                    changed |= scrub_value(v);
                }
            }
            // Then a key that holds a card number is renamed, never over
            // another member with that name: the members that keep their name
            // go back first, the renamed ones after.
            if map.keys().any(|name| scrub_text_changed(name).is_some()) {
                let mut moved = Vec::new();
                for (name, v) in std::mem::take(map) {
                    match scrub_text_changed(&name) {
                        Some(scrubbed) => moved.push((scrubbed, v)),
                        None => {
                            map.insert(name, v);
                        }
                    }
                }
                for (scrubbed, v) in moved {
                    let free = if map.contains_key(&scrubbed) {
                        (2..)
                            .map(|n| format!("{scrubbed} ({n})"))
                            .find(|c| !map.contains_key(c))
                            .unwrap_or(scrubbed)
                    } else {
                        scrubbed
                    };
                    map.insert(free, v);
                }
                changed = true;
            }
            changed
        }
        _ => false,
    }
}

fn scrub_text_changed(text: &str) -> Option<String> {
    let scrubbed = scrub_text(text);
    (scrubbed != text).then_some(scrubbed)
}

/// A UTF-8 body scrubbed of the shapes above. A JSON body is scrubbed by
/// member and value, and written again only when something was redacted (so
/// an untouched body keeps its exact bytes); anything else is scrubbed as
/// text.
pub fn scrub_body(body: &str) -> String {
    if let Ok(mut json) = serde_json::from_str::<Value>(body) {
        let changed = scrub_value(&mut json);
        let out = if changed {
            serde_json::to_string(&json).unwrap_or_else(|_| scrub_text(body))
        } else {
            body.to_string()
        };
        // The text pass still looks at what will be returned, for numbers
        // split by escapes or written in odd places (an earlier duplicate
        // member, which the parsed value has dropped). It changes nothing
        // the structural pass already removed.
        let out = scrub_text(&out);
        crate::proxy::substitute::zeroize_json(&mut json);
        return out;
    }
    scrub_text(body)
}

#[cfg(test)]
mod tests;
