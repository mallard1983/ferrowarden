//! The grammar of a protected-path pattern, as the wrapper reads it.
//!
//! This must stay equal to the grammar of `src/ssh/rules/paths.rs`
//! (`PathPattern::parse`), which is what Ferrowarden checks a target's
//! patterns with: if the two ever read a pattern differently, the host would
//! protect something other than what the operator wrote. This file depends on
//! `std` only, so a test on the server side can include it with `#[path]` and
//! compare the two parsers on the same inputs.
//!
//! An absolute path of components separated by `/`. Empty components (`//`,
//! a trailing `/`) are dropped, as `paths.rs` does. A component is a literal
//! name, `*` (exactly one component, any name, dotfiles included) or `**`
//! (zero or more components, a whole component only). `.` and `..` and any
//! other use of `*` are refused, and so are control characters (NUL
//! included). Trailing `**` components add nothing (a pattern covers what is
//! under it) and are dropped; a pattern left with no component would cover
//! the whole file system and is refused.

/// The longest pattern, in bytes (the same as `MAX_PATTERN_BYTES` in
/// `paths.rs`).
pub const MAX_PATTERN_BYTES: usize = 4096;

/// One component of a pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Comp {
    /// A name, matched exactly.
    Lit(String),
    /// `*`: one component, whatever its name.
    One,
    /// `**`: zero or more components.
    Any,
}

/// A checked pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pattern {
    comps: Vec<Comp>,
}

impl Pattern {
    /// The components, in order. Never empty, and never ending in `**`.
    pub fn comps(&self) -> &[Comp] {
        &self.comps
    }
}

/// Read `pattern` as a pattern, or `None` when it is not a valid one. Text
/// that is not UTF-8 is not valid: `paths.rs` reads its patterns as `str`.
pub fn parse(pattern: &[u8]) -> Option<Pattern> {
    let text = std::str::from_utf8(pattern).ok()?;
    if text.is_empty() || text.len() > MAX_PATTERN_BYTES {
        return None;
    }
    if text.chars().any(char::is_control) {
        return None;
    }
    if !text.starts_with('/') {
        return None;
    }
    let mut comps = Vec::new();
    for part in text.split('/').filter(|p| !p.is_empty()) {
        comps.push(match part {
            "." | ".." => return None,
            "*" => Comp::One,
            "**" => Comp::Any,
            p if p.contains('*') => return None,
            p => Comp::Lit(p.to_string()),
        });
    }
    while comps.last() == Some(&Comp::Any) {
        comps.pop();
    }
    if comps.is_empty() {
        return None;
    }
    Some(Pattern { comps })
}
