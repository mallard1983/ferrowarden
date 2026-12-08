//! The rule language: how the `allow` text of a rule is cut into words.
//!
//! A rule is **argv, not shell**. The text is split into words the way a
//! shell would split a plain command line, and nothing more: no variable, no
//! pipe, no redirection, no glob, no substitution. A rule that needs one of
//! those is refused when it is saved, instead of being read as something it
//! does not mean (a `;` an operator thought was a separator, say). Because
//! the result is a list of words compared with the request's argv one element
//! at a time, quoting in the agent's request cannot slip past a rule: there
//! is no string to quote around.
//!
//! * Words are separated by ASCII white space.
//! * `'...'` is literal: nothing inside it has a meaning (there is no way to
//!   write a `'` in it).
//! * `"..."` is literal too, except that `\"` is a `"` and `\\` is a `\`.
//!   Any other backslash in it is an error, so a rule never means something
//!   other than what it says.
//! * Quotes join with the text next to them, as in a shell: `--x="a b"` is
//!   one word, `--x=a b`.
//! * Unquoted `; | & < > $ \` ( ) { }` and a backslash outside double quotes
//!   are errors ("rules are argv, not shell"). Inside quotes they are text.
//! * An unquoted `*` alone is a wildcard for exactly one argument, and an
//!   unquoted `**` alone for any number of arguments, zero included, which
//!   is only allowed as the last word. Anything else is a literal, compared
//!   byte for byte: a quoted `"*"`, and a `*` inside a word (`/a/*/b`).
//! * No control character or NUL, quoted or not.

/// The most words a rule has (the program and its arguments).
pub const MAX_TOKENS: usize = 64;
/// The longest `allow` text, in bytes.
pub const MAX_ALLOW_BYTES: usize = 4096;

/// What one word of a rule matches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tok {
    /// This text exactly.
    Lit(String),
    /// Exactly one argument, whatever it is (`*`).
    One,
    /// Any number of arguments, none included; the last word only (`**`).
    Rest,
}

/// Characters a shell reads as syntax. Not allowed outside quotes.
const SHELL_SYNTAX: [char; 11] = [';', '|', '&', '<', '>', '$', '`', '(', ')', '{', '}'];

/// A word as written, before it is read as a literal or a wildcard.
struct Word {
    text: String,
    /// No quote was used in it: only such a word can be a wildcard.
    bare: bool,
}

/// The words of `allow`. Errors are sentences for the operator; they hold the
/// offending character at most, never a long piece of the text.
fn words(allow: &str) -> Result<Vec<Word>, String> {
    let mut words = Vec::new();
    let mut current: Option<Word> = None;
    let mut chars = allow.chars();
    let control = |c: char| c.is_control() && !c.is_ascii_whitespace();
    while let Some(c) = chars.next() {
        if control(c) {
            return Err("a rule holds a control character or NUL".to_string());
        }
        match c {
            c if c.is_ascii_whitespace() => words.extend(current.take()),
            '\'' | '"' => {
                let word = current.get_or_insert(Word {
                    text: String::new(),
                    bare: true,
                });
                word.bare = false;
                loop {
                    match chars.next() {
                        None => return Err("a quote in the rule is never closed".to_string()),
                        Some(q) if q == c => break,
                        Some('\\') if c == '"' => match chars.next() {
                            Some(e @ ('"' | '\\')) => word.text.push(e),
                            _ => {
                                return Err(
                                    "inside double quotes only \\\" and \\\\ may follow a backslash"
                                        .to_string(),
                                )
                            }
                        },
                        Some(q) if control(q) || q.is_ascii_whitespace() && q != ' ' => {
                            return Err("a rule holds a control character or NUL".to_string())
                        }
                        Some(q) => word.text.push(q),
                    }
                }
            }
            '\\' => {
                return Err(
                    "rules are argv, not shell: a backslash is only allowed inside double quotes (before \" or \\)"
                        .to_string(),
                )
            }
            c if SHELL_SYNTAX.contains(&c) => {
                return Err(format!(
                    "rules are argv, not shell: `{c}` is not allowed outside quotes (put it in quotes if it is part of an argument)"
                ))
            }
            c => current
                .get_or_insert(Word {
                    text: String::new(),
                    bare: true,
                })
                .text
                .push(c),
        }
    }
    words.extend(current);
    Ok(words)
}

/// Read `allow` as a list of words and wildcards.
pub fn tokenize(allow: &str) -> Result<Vec<Tok>, String> {
    if allow.len() > MAX_ALLOW_BYTES {
        return Err(format!("a rule is at most {MAX_ALLOW_BYTES} bytes"));
    }
    let words = words(allow)?;
    if words.is_empty() {
        return Err("a rule needs at least the program to allow".to_string());
    }
    if words.len() > MAX_TOKENS {
        return Err(format!("a rule has at most {MAX_TOKENS} words"));
    }
    let last = words.len() - 1;
    let mut toks = Vec::with_capacity(words.len());
    for (i, word) in words.into_iter().enumerate() {
        toks.push(match (word.bare, word.text.as_str()) {
            (true, "*") => Tok::One,
            (true, "**") if i == last => Tok::Rest,
            (true, "**") => {
                return Err("`**` (any number of arguments) may only be the last word".to_string())
            }
            _ => Tok::Lit(word.text),
        });
    }
    match toks.first() {
        Some(Tok::Lit(program)) if !program.is_empty() => Ok(toks),
        _ => Err(
            "the program, the first word, must be written out: not empty, not a wildcard"
                .to_string(),
        ),
    }
}

/// Does `pattern` allow exactly this `argv`? Element by element: a literal
/// matches an argument of the same bytes, `*` any one argument, a final `**`
/// the rest, however many.
pub fn matches(pattern: &[Tok], argv: &[String]) -> bool {
    for (i, tok) in pattern.iter().enumerate() {
        match tok {
            Tok::Lit(text) => {
                if argv.get(i).map(String::as_str) != Some(text.as_str()) {
                    return false;
                }
            }
            Tok::One => {
                if i >= argv.len() {
                    return false;
                }
            }
            // The last word, by construction: the rest is allowed.
            Tok::Rest => return argv.len() >= i,
        }
    }
    argv.len() == pattern.len()
}
