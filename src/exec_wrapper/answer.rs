//! The grammar of the answer of `ferrowarden-compose`, as the wrapper judges
//! it before it relays a byte (`compose.rs`).
//!
//! The answer is text of lines, each ended by a newline:
//!
//! ```text
//! ok | refused <reason>
//! removed <project> <service>            (any number, either answer)
//! service <name> <state> <health> <code> (any number, after ok only)
//! ```
//!
//! A reason is 1 to 64 of `a-z` and `_`. A word is 1 to 128 of `A-Za-z0-9._-`,
//! or exactly `?`, which is what the helper writes for a word that is not
//! plain (`word` in `src/compose/run.rs`). The code is an integer or `-`.
//! The exit code agrees with the first line: 0 for `ok`, 1 for `refused`.
//!
//! This file includes nothing, so a test of the helper can include it and
//! check the helper's own answers against it.

/// The longest a reason is.
const MAX_REASON_LEN: usize = 64;
/// The longest a word is.
const MAX_WORD_LEN: usize = 128;

/// Whether `text` is a reason: lowercase letters and `_`.
fn reason(text: &str) -> bool {
    (1..=MAX_REASON_LEN).contains(&text.len())
        && text.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
}

/// Whether `text` is a word of an answer.
fn word(text: &str) -> bool {
    text == "?"
        || ((1..=MAX_WORD_LEN).contains(&text.len())
            && text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')))
}

/// Whether `text` is a service's exit code: `-` for none, else an integer
/// (an optional minus sign and digits, as the helper writes an `i64`).
fn code(text: &str) -> bool {
    if text == "-" {
        return true;
    }
    let digits = text.strip_prefix('-').unwrap_or(text);
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) && text.parse::<i64>().is_ok()
}

/// Judges an answer and the exit code it came with. `Some(true)` for a valid
/// `ok`, `Some(false)` for a valid `refused`, None for anything else.
pub fn validate(stdout: &[u8], exit: Option<i32>) -> Option<bool> {
    let text = std::str::from_utf8(stdout).ok()?;
    // Every line, the last included, ends with a newline.
    let body = text.strip_suffix('\n')?;
    let mut lines = body.split('\n');
    let first = lines.next()?;
    let ok = if first == "ok" {
        true
    } else if first.strip_prefix("refused ").is_some_and(reason) {
        false
    } else {
        return None;
    };
    if exit != Some(if ok { 0 } else { 1 }) {
        return None;
    }
    for line in lines {
        let fields: Vec<&str> = line.split(' ').collect();
        let fine = match fields[..] {
            ["removed", project, service] => word(project) && word(service),
            ["service", name, state, health, exit_code] => {
                ok && word(name) && word(state) && word(health) && code(exit_code)
            }
            _ => false,
        };
        if !fine {
            return None;
        }
    }
    Some(ok)
}
