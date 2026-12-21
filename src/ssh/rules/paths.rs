//! Protected paths, at the layer of arguments.
//!
//! A target lists `protected_paths`: absolute patterns for the files and
//! directories no command may be pointed at (the `.env` files of a compose
//! stack, a directory of secrets). A pattern protects the path it names **and
//! everything under it**. A request is refused when any argument after the
//! program names a protected path, whichever rule would have matched it.
//!
//! **This is the first of two layers, and the weaker.** It sees the argument
//! text and nothing else. It cannot see a symlink (Ferrowarden cannot look
//! at the host, so `ln -s /opt/stacks/a/.env /tmp/x` and `cat /tmp/x` pass
//! it), a command that reads a protected file without naming it (`grep -r .
//! /opt`), a path a program builds from parts, or a path inside a value the
//! program itself parses (a config file's `include`). Those are the second
//! layer's: the host owns protected files so that no run user can read them
//! (#98).
//!
//! # Patterns
//!
//! Absolute, with no `.` or `..` component. A component is a literal name, `*`
//! (exactly one component, any name, dotfiles included) or `**` (zero or more
//! components, as a whole component only; no other `*` is allowed in a
//! component, so a pattern never means something the operator did not
//! write). `/opt/stacks/*/.env` is every `.env` one level below
//! `/opt/stacks`; `/srv/**/secrets` is a `secrets` directory anywhere under
//! `/srv`. Trailing `**` components add nothing (a pattern already covers
//! what is under it) and are dropped. A pattern that is left with no
//! component, `/` or `/**`, would protect the whole file system and is
//! refused: say which paths are meant.
//!
//! # What is read as a path
//!
//! Each argument after the program gives candidates: the argument itself; the
//! text after each `=`, `:` and `,` (`--file=/x`, `host:/x`, `if=/x`,
//! `a,b=/x`); the pieces between those characters (`/x,/y`); and, for an
//! argument that starts with `-`, the text from its first `/` (`-f/x`). Of
//! each of these, the text after its first `@` or `<` too, which is how
//! `curl` is told to read a file (`-d @/x`, `-F f=@/x`, `-F f=</x`), and each
//! without a `"` in front and up to its first `;` or `"`
//! (`-F 'f=@"/x";type=text/plain'`). A path that holds an `@` is still read
//! whole as well, so what this adds is over-refusal: the `b/.env` of
//! `/srv/a@b/.env` is taken for a relative path. A
//! candidate longer than 4096 bytes, or an argument with more than 64 of
//! `=`, `:` and `,`, **is refused** when the target has any pattern: the
//! bounds keep the cost of a request in step with its size, and a protected
//! path padded past them (`/opt/x/./././.../.env`) must not go unchecked.
//! This over-refuses long arguments that merely hold many separators or are
//! longer than a path (a large JSON or CSV argument, say): such data goes in
//! stdin.
//!
//! * **An absolute candidate** is normalised lexically (`//` collapsed, `.`
//!   dropped, `..` resolved and never above `/`) and refused when a pattern
//!   matches it or one of its parents. `/opt/stacks/a/../b/.env` is
//!   `/opt/stacks/b/.env`.
//! * **A relative candidate** has no known working directory (a profile's
//!   `cwd` is the wrapper's to apply, and a rule may have none), so it is placed against the **end** of each pattern:
//!   refused when its first components could be the tail of a protected path
//!   (`.env`, `app/.env` and `./secrets/x` against `/opt/stacks/*/.env` and
//!   `/srv/**/secrets`). One that still starts with `..` after normalising
//!   cannot be placed at all and is refused, and so is one that starts with
//!   `~` (`~/x`, `~user/x`): a home directory is not known either. This
//!   over-refuses on purpose:
//!   the cost is a command that needs a rule with an absolute path, and a
//!   pattern that ends in `*` makes every one-word relative argument
//!   refused.
//!
//! The text of the request is never put in a message: the refusal says only
//! that a protected path was named.

/// The most patterns a target has.
pub const MAX_PATTERNS: usize = 256;
/// The longest pattern, in bytes.
pub const MAX_PATTERN_BYTES: usize = 4096;
/// The longest candidate that is looked at: the longest path the kernel opens.
const MAX_CANDIDATE_BYTES: usize = 4096;
/// How many separators (`=`, `:` and `,`) of an argument give a suffix.
const MAX_SUFFIXES: usize = 64;
/// The matching work one request may cost ([`names_protected_path`]):
/// candidate components times pattern components, summed.
pub const MATCH_BUDGET: usize = 1 << 20;

/// One component of a pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Comp {
    Lit(String),
    /// `*`: one component, whatever its name.
    One,
    /// `**`: zero or more components.
    Any,
}

impl Comp {
    /// Does this component stand for `name`? (`**` is handled by the caller.)
    fn matches(&self, name: &str) -> bool {
        match self {
            Comp::Lit(lit) => lit == name,
            Comp::One | Comp::Any => true,
        }
    }
}

/// A checked pattern, with the text it was written as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathPattern {
    text: String,
    comps: Vec<Comp>,
}

impl PathPattern {
    /// Check `text` and read it as a pattern. The error is a sentence.
    pub fn parse(text: &str) -> Result<Self, String> {
        if text.is_empty() {
            return Err("a pattern must not be empty".to_string());
        }
        if text.len() > MAX_PATTERN_BYTES {
            return Err(format!("a pattern is at most {MAX_PATTERN_BYTES} bytes"));
        }
        if text.chars().any(char::is_control) {
            return Err("a pattern must not hold a control character or NUL".to_string());
        }
        if !text.starts_with('/') {
            return Err("a pattern must be an absolute path (it starts with '/')".to_string());
        }
        let mut comps = Vec::new();
        for part in text.split('/').filter(|p| !p.is_empty()) {
            comps.push(match part {
                "." | ".." => {
                    return Err("a pattern must not hold a '.' or '..' component".to_string())
                }
                "*" => Comp::One,
                "**" => Comp::Any,
                p if p.contains('*') => {
                    return Err(
                        "'*' and '**' are components of their own: a name such as `a*` is not a pattern, so write the whole name"
                            .to_string(),
                    )
                }
                p => Comp::Lit(p.to_string()),
            });
        }
        // What is under a path is protected with it, so a tail of `**` says
        // nothing more.
        while comps.last() == Some(&Comp::Any) {
            comps.pop();
        }
        if comps.is_empty() {
            return Err(
                "a pattern that covers the whole file system (`/` or `/**`) is not allowed: name the paths to protect"
                    .to_string(),
            );
        }
        Ok(Self {
            text: text.to_string(),
            comps,
        })
    }

    /// The pattern as it was written.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// Is the absolute path with these components the pattern's, or under it?
    fn covers_absolute(&self, path: &[&str]) -> bool {
        self.run(path, false)
    }

    /// Could a relative path with these components start at the tail of a
    /// path this pattern protects?
    fn covers_relative(&self, path: &[&str]) -> bool {
        self.run(path, true)
    }

    /// The pattern as a machine over the components of `path`: `states[i]` is
    /// "the first `i` components of the pattern have been matched". The path
    /// is covered once every component of the pattern has been matched, and
    /// whatever follows is under it. With `floating`, the match may begin at
    /// any component of the pattern (a relative path starts somewhere under
    /// a directory the pattern's head names) and needs at least one component
    /// of the path. The cost is the product of the two lengths, which no
    /// `**` can make worse.
    fn run(&self, path: &[&str], floating: bool) -> bool {
        let m = self.comps.len();
        let spread = |states: &mut [bool]| {
            // `**` may match nothing: step over it.
            for i in 0..m {
                if states[i] && self.comps[i] == Comp::Any {
                    states[i + 1] = true;
                }
            }
        };
        let mut states = vec![false; m + 1];
        if floating {
            states[..m].fill(true);
        } else {
            states[0] = true;
        }
        spread(&mut states);
        if !floating && states[m] {
            return true;
        }
        for name in path {
            let mut next = vec![false; m + 1];
            for i in 0..m {
                if !states[i] {
                    continue;
                }
                if self.comps[i] == Comp::Any {
                    next[i] = true;
                } else if self.comps[i].matches(name) {
                    next[i + 1] = true;
                }
            }
            spread(&mut next);
            if next[m] {
                return true;
            }
            // No state can come back to life (a pattern never restarts), so
            // the rest of the path cannot match: stop here rather than walk
            // what may be thousands of components.
            if !next.contains(&true) {
                return false;
            }
            states = next;
        }
        false
    }
}

/// Check a list of patterns, naming the entry of one that fails.
pub fn parse_all(list: &[String]) -> Result<Vec<PathPattern>, String> {
    if list.len() > MAX_PATTERNS {
        return Err(format!(
            "protected_paths has more than {MAX_PATTERNS} patterns"
        ));
    }
    list.iter()
        .enumerate()
        .map(|(i, text)| PathPattern::parse(text).map_err(|e| format!("protected_paths[{i}]: {e}")))
        .collect()
}

/// A path as lexical components. `leading_dotdot` is set for a relative path
/// that still starts with `..` once the others are resolved.
struct Normalized<'a> {
    absolute: bool,
    comps: Vec<&'a str>,
    leading_dotdot: bool,
}

fn normalize(path: &str) -> Normalized<'_> {
    let absolute = path.starts_with('/');
    let mut comps: Vec<&str> = Vec::new();
    let mut leading_dotdot = false;
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => match comps.last() {
                Some(&"..") | None if !absolute => {
                    comps.push("..");
                    leading_dotdot = true;
                }
                // Above `/` is `/`.
                None => {}
                Some(_) => {
                    comps.pop();
                }
            },
            name => comps.push(name),
        }
    }
    Normalized {
        absolute,
        comps,
        leading_dotdot,
    }
}

/// The texts of one argument that may be a path (see the module comment).
///
/// `None` when the argument cannot be read as paths within the limits (a
/// candidate longer than [`MAX_CANDIDATE_BYTES`], or more than
/// [`MAX_SUFFIXES`] separators), or holds a quoted name with an escape in it
/// (`\"` or `\\`, which `curl` reads as one character of the name): the
/// caller refuses it, because padding a protected path past a limit, or
/// escaping it, must not get it unchecked.
fn candidates(arg: &str) -> Option<Vec<&str>> {
    let seps: Vec<usize> = arg
        .char_indices()
        .filter(|(_, c)| matches!(c, '=' | ':' | ','))
        .map(|(i, _)| i)
        .collect();
    let mut base: Vec<&str> = vec![arg];
    // The pieces between separators, the last of which is also what follows
    // the last separator.
    let mut start = 0;
    for &i in &seps {
        base.push(&arg[start..i]);
        start = i + 1;
    }
    base.push(&arg[start..]);
    if seps.len() > MAX_SUFFIXES {
        return None;
    }
    for &i in seps.iter().rev() {
        base.push(&arg[i + 1..]);
    }
    // `-f/x`: an option with its value stuck to it.
    let mut all = Vec::with_capacity(base.len() + 1);
    for c in base {
        if c.starts_with('-') {
            if let Some(slash) = c.find('/') {
                all.push(&c[slash..]);
            }
        }
        all.push(c);
    }
    // `-d @/x`, `-F f=@/x;type=text/plain`: a file `curl` reads.
    for i in 0..all.len() {
        let c = all[i];
        let file = c.find(['@', '<']).map(|at| &c[at + 1..]);
        all.extend(file);
        for c in [Some(c), file].into_iter().flatten() {
            // A quoted name ends at its quote only: `;` is in it then. In
            // one with an escape (`\"`, `\\`) `curl` reads a name that is not
            // a part of the argument: it is not read.
            let (bare, ends) = match c.strip_prefix('"') {
                Some(quoted) if quoted.contains("\\\"") || quoted.contains("\\\\") => return None,
                Some(quoted) => (quoted, &['"'][..]),
                None => (c, &[';', '"'][..]),
            };
            let end = bare.find(ends).unwrap_or(bare.len());
            if end != c.len() {
                all.push(&bare[..end]);
            }
        }
    }
    if all.iter().any(|c| c.len() > MAX_CANDIDATE_BYTES) {
        return None;
    }
    Some(all)
}

/// Is `cwd`, the working directory of a profile, a path that one of
/// `patterns` protects, or under one? `cwd` is absolute and has no `.`, `..`
/// or empty component (the profile's own check, [`super::super::profiles`]),
/// so its components are read as they stand. A directory *above* a protected
/// path is not refused here: what a command names under it is checked as
/// arguments are ([`names_protected_path`]).
pub fn cwd_is_protected(patterns: &[PathPattern], cwd: &str) -> bool {
    let comps: Vec<&str> = cwd.split('/').filter(|c| !c.is_empty()).collect();
    patterns.iter().any(|p| p.covers_absolute(&comps))
}

/// Does any argument after the program of `argv` name a path that one of
/// `patterns` protects?
pub fn names_protected_path(patterns: &[PathPattern], argv: &[String]) -> bool {
    if patterns.is_empty() {
        return false;
    }
    // The most work the matcher may do for one request: each component of
    // each candidate may step every component of every pattern. The limits
    // on argv and patterns bound each part, but not their product, so a
    // request whose product is over the budget is refused (as naming a
    // protected path, the closed side) before any matching, rather than
    // tying up the worker. Ordinary commands are far below it.
    let pattern_comps: usize = patterns.iter().map(|p| p.comps.len().max(1)).sum();
    let mut budget = MATCH_BUDGET;
    for arg in argv.iter().skip(1) {
        let Some(found) = candidates(arg) else {
            return true;
        };
        for candidate in &found {
            let cost = candidate.split('/').count().saturating_mul(pattern_comps);
            match budget.checked_sub(cost) {
                Some(left) => budget = left,
                None => return true,
            }
        }
        for candidate in found {
            let path = normalize(candidate);
            if path.leading_dotdot {
                // It starts above a directory this check does not know.
                return true;
            }
            if !path.absolute && path.comps.first().is_some_and(|c| c.starts_with('~')) {
                // A home directory (`~/x`, `~user/x`) this check does not
                // know, like a leading `..`.
                return true;
            }
            if path.comps.is_empty() {
                continue;
            }
            let hit = patterns.iter().any(|p| {
                if path.absolute {
                    p.covers_absolute(&path.comps)
                } else {
                    p.covers_relative(&path.comps)
                }
            });
            if hit {
                return true;
            }
        }
    }
    false
}
