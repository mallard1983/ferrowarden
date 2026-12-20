//! A read's definition, `/etc/ferrowarden-exec/reads/<name>.conf`: which
//! targets may run it, the one program it runs, the choices a caller makes
//! and the paths the program may open (#106; docs/design/root-reads-v0.6.0.md,
//! "The definition").
//!
//! One directive per line. A comment is a line whose first non-blank
//! character is `#`; blank lines are ignored. A `#` anywhere else in a line
//! is an error, not a guess at what was meant, and so is anything else
//! unknown (the read is not prepared), as in `install.conf`:
//!
//! ```text
//! target <name>                           (1 or more, each name once)
//! run <absolute program> [argument...]    (exactly one)
//! choice <name> <value>...                (0 to 16, each name once)
//! allow <absolute path>                   (0 to 64, each path once)
//! power sockets | kernel-log | firewall   (0 or 1)
//! ```
//!
//! An argument is one word, and may hold any number of `{choice}`
//! placeholders, also as part of a word (`--file={log}`). A caller's value
//! replaces a placeholder as it is, in the one word, and is never split or
//! looked at again, so a value cannot add an argument or another
//! placeholder. Any other `{` or `}` is an error, the program has none, every
//! placeholder names a declared choice and every declared choice is used.
//! The directives may come in any order, so these are checked at the end.
//!
//! Which paths `allow` may not name is for the caller to decide: this file
//! only checks that each one is a path.

use crate::ticket::{valid_path, MAX_TARGET};

use crate::read_ticket::valid_choice;

/// The most bytes of the file.
pub(crate) const MAX_DEFN: usize = 64 * 1024;
/// The most words after `run`, the program included.
const MAX_WORDS: usize = 64;
/// The most bytes of the words after `run`, as written.
const MAX_RUN: usize = 4096;
/// The most `choice` lines.
const MAX_CHOICES: usize = 16;
/// The most values of one choice.
const MAX_VALUES: usize = 64;
/// The most `allow` lines.
const MAX_ALLOWS: usize = 64;
/// The longest choice name, in bytes.
const MAX_CHOICE_NAME: usize = 32;

/// What a read may have besides its program: the one named power the helper
/// grants for it (the design lists what each means).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Power {
    Sockets,
    KernelLog,
    Firewall,
}

impl Power {
    fn parse(word: &str) -> Option<Power> {
        Some(match word {
            "sockets" => Self::Sockets,
            "kernel-log" => Self::KernelLog,
            "firewall" => Self::Firewall,
            _ => return None,
        })
    }
}

/// One `choice` line: a name and the values a caller may pick from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Choice {
    pub name: String,
    pub values: Vec<String>,
}

/// A piece of a word of `run`: text, or the value of the choice at an index
/// (in the order of the `choice` lines).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Piece {
    Text(String),
    Choice(usize),
}

type Word = Vec<Piece>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Definition {
    pub targets: Vec<String>,
    pub choices: Vec<Choice>,
    pub allows: Vec<String>,
    pub power: Option<Power>,
    /// The program first, then its arguments.
    run: Vec<Word>,
}

/// A target name, as `install.conf` and the compose configuration check it:
/// no control characters, and not `:`.
fn target_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_TARGET && s.chars().all(|c| !c.is_control() && c != ':')
}

/// A choice's name: a lower-case letter, then lower-case letters, digits and
/// `_`, 1 to [`MAX_CHOICE_NAME`] bytes.
fn choice_name_ok(s: &str) -> bool {
    let b = s.as_bytes();
    b.first().is_some_and(u8::is_ascii_lowercase)
        && b.len() <= MAX_CHOICE_NAME
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

/// A word of `run` split into text and the names of its placeholders.
fn split_word(word: &str) -> Result<Vec<Result<&str, &str>>, ()> {
    let mut out = Vec::new();
    let mut rest = word;
    while !rest.is_empty() {
        match rest.find(['{', '}']) {
            None => {
                out.push(Ok(rest));
                break;
            }
            Some(at) => {
                if rest.as_bytes()[at] == b'}' {
                    return Err(());
                }
                if at > 0 {
                    out.push(Ok(&rest[..at]));
                }
                let after = &rest[at + 1..];
                let end = after.find('}').ok_or(())?;
                let name = &after[..end];
                if !choice_name_ok(name) {
                    return Err(());
                }
                out.push(Err(name));
                rest = &after[end + 1..];
            }
        }
    }
    Ok(out)
}

impl Definition {
    /// Parses the file. `Err` carries nothing: any fault is the same
    /// refusal.
    pub(crate) fn parse(text: &str) -> Result<Self, ()> {
        if text.len() > MAX_DEFN {
            return Err(());
        }
        let mut targets: Vec<String> = Vec::new();
        let mut choices: Vec<Choice> = Vec::new();
        let mut allows: Vec<String> = Vec::new();
        let mut power = None;
        let mut run: Option<Vec<&str>> = None;
        for raw in text.lines() {
            if raw.trim_start().starts_with('#') {
                continue;
            }
            // Not a comment line: a `#` here is not understood, so it is
            // refused.
            if raw.contains('#') {
                return Err(());
            }
            let words: Vec<&str> = raw.split_whitespace().collect();
            match words.as_slice() {
                [] => {}
                ["target", name] => {
                    if !target_ok(name) || targets.iter().any(|t| t == name) {
                        return Err(());
                    }
                    targets.push((*name).to_owned());
                }
                ["run", rest @ ..] => {
                    if run.is_some() || rest.is_empty() || rest.len() > MAX_WORDS {
                        return Err(());
                    }
                    if rest.iter().map(|w| w.len()).sum::<usize>() > MAX_RUN {
                        return Err(());
                    }
                    // A NUL could not be passed on, and no other control
                    // character is there on purpose.
                    if rest.iter().any(|w| w.chars().any(char::is_control)) {
                        return Err(());
                    }
                    run = Some(rest.to_vec());
                }
                ["choice", name, values @ ..] => {
                    if !choice_name_ok(name)
                        || choices.len() >= MAX_CHOICES
                        || choices.iter().any(|c| c.name == *name)
                        || values.is_empty()
                        || values.len() > MAX_VALUES
                    {
                        return Err(());
                    }
                    for (i, v) in values.iter().enumerate() {
                        if !valid_choice(v) || values[..i].contains(v) {
                            return Err(());
                        }
                    }
                    choices.push(Choice {
                        name: (*name).to_owned(),
                        values: values.iter().map(|v| (*v).to_owned()).collect(),
                    });
                }
                ["allow", path] => {
                    if !valid_path(path)
                        || allows.len() >= MAX_ALLOWS
                        || allows.iter().any(|a| a == path)
                    {
                        return Err(());
                    }
                    allows.push((*path).to_owned());
                }
                ["power", word] => {
                    if power.is_some() {
                        return Err(());
                    }
                    power = Some(Power::parse(word).ok_or(())?);
                }
                _ => return Err(()),
            }
        }
        if targets.is_empty() {
            return Err(());
        }
        let words = run.ok_or(())?;
        // The program is text as it stands; it has no braces to resolve.
        let program = words[0];
        if !valid_path(program) || program.contains(['{', '}']) {
            return Err(());
        }
        let mut used = vec![false; choices.len()];
        let mut run: Vec<Word> = Vec::with_capacity(words.len());
        for word in &words {
            let mut pieces = Vec::new();
            for part in split_word(word)? {
                pieces.push(match part {
                    Ok(t) => Piece::Text(t.to_owned()),
                    Err(name) => {
                        let at = choices.iter().position(|c| c.name == name).ok_or(())?;
                        used[at] = true;
                        Piece::Choice(at)
                    }
                });
            }
            run.push(pieces);
        }
        if used.contains(&false) {
            return Err(());
        }
        Ok(Definition {
            targets,
            choices,
            allows,
            power,
            run,
        })
    }

    /// Whether a `target` line names this target, exactly.
    pub(crate) fn serves(&self, target: &str) -> bool {
        self.targets.iter().any(|t| t == target)
    }

    /// The program to run.
    pub(crate) fn program(&self) -> &str {
        match self.run[0].as_slice() {
            [Piece::Text(program)] => program,
            // `parse` makes the program one piece of text.
            _ => unreachable!("the program is plain text"),
        }
    }

    /// The whole argument vector, the program first as `argv[0]`, with the
    /// caller's values in place: exactly one value per choice, in the order of the `choice` lines, each one of
    /// the values that choice lists, by exact match.
    pub(crate) fn argv(&self, values: &[String]) -> Result<Vec<String>, ()> {
        if values.len() != self.choices.len()
            || self
                .choices
                .iter()
                .zip(values)
                .any(|(c, v)| !c.values.contains(v))
        {
            return Err(());
        }
        Ok(self
            .run
            .iter()
            .map(|word| {
                let mut arg = String::new();
                for piece in word {
                    match piece {
                        Piece::Text(t) => arg.push_str(t),
                        Piece::Choice(i) => arg.push_str(&values[*i]),
                    }
                }
                arg
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NGINX: &str = "\
# Tail a log of the web server.
target web-1
target web-2

run /usr/bin/tail -n {lines} {log}
choice log /var/log/nginx/access.log /var/log/nginx/error.log
choice lines 50 100 500
allow /var/log/nginx/access.log
allow /var/log/nginx/error.log
";

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_owned()).collect()
    }

    /// The examples an operator copies from the documents are valid.
    #[test]
    fn the_documented_definitions_parse() {
        let pages = [
            include_str!("../../docs/ferrowarden-read.md"),
            include_str!("../../docs/ssh-guide.md"),
        ];
        let (mut reads, mut hosts) = (0, 0);
        for page in pages {
            for block in page.split("\n```text\n").skip(1) {
                // Only a line that is the fence alone ends the example.
                let (text, _) = block.split_once("\n```\n").unwrap();
                if text.lines().any(|l| l.starts_with("run ")) {
                    assert!(Definition::parse(text).is_ok(), "{text}");
                    reads += 1;
                } else if text.starts_with("service ") {
                    assert!(
                        crate::read::vaults::HostReads::parse(text).is_ok(),
                        "{text}"
                    );
                    hosts += 1;
                }
            }
        }
        assert_eq!((reads, hosts), (3, 1));
    }

    #[test]
    fn a_control_character_in_run_is_an_error() {
        for bad in ["a\0b", "\u{1b}[m", "a\u{7f}"] {
            let text = format!("target t\nrun /usr/bin/tail {bad}\n");
            assert_eq!(Definition::parse(&text), Err(()));
        }
        assert!(Definition::parse("target t\nrun /usr/bin/tail a\tb\n").is_ok());
    }

    #[test]
    fn the_nginx_log_example() {
        let d = Definition::parse(NGINX).unwrap();
        assert_eq!(d.targets, s(&["web-1", "web-2"]));
        assert_eq!(d.program(), "/usr/bin/tail");
        assert_eq!(
            d.choices,
            [
                Choice {
                    name: "log".into(),
                    values: s(&["/var/log/nginx/access.log", "/var/log/nginx/error.log"]),
                },
                Choice {
                    name: "lines".into(),
                    values: s(&["50", "100", "500"]),
                },
            ]
        );
        assert_eq!(
            d.allows,
            s(&["/var/log/nginx/access.log", "/var/log/nginx/error.log"])
        );
        assert_eq!(d.power, None);
        assert!(d.serves("web-1") && d.serves("web-2"));
        assert!(!d.serves("web-3") && !d.serves("") && !d.serves("WEB-1"));
        // Values follow the order of the `choice` lines, not the order the
        // placeholders have in the command.
        assert_eq!(
            d.argv(&s(&["/var/log/nginx/error.log", "100"])).unwrap(),
            s(&["/usr/bin/tail", "-n", "100", "/var/log/nginx/error.log"])
        );
    }

    #[test]
    fn the_smallest_definition() {
        let d = Definition::parse("target t\nrun /usr/bin/uptime\n").unwrap();
        assert_eq!(d.program(), "/usr/bin/uptime");
        assert!(d.choices.is_empty() && d.allows.is_empty());
        assert_eq!(d.argv(&[]).unwrap(), s(&["/usr/bin/uptime"]));
        assert!(d.argv(&s(&["x"])).is_err());
    }

    #[test]
    fn directives_may_come_in_any_order_and_with_any_blanks() {
        let d = Definition::parse(
            "  run   /bin/x\t--a={c}  \n\n choice c  v1\tv2 \n\t# note\npower sockets\ntarget t\n",
        )
        .unwrap();
        assert_eq!(d.argv(&s(&["v2"])).unwrap(), s(&["/bin/x", "--a=v2"]));
        assert_eq!(d.power, Some(Power::Sockets));
        // The last line need not end in a newline, and CRLF is only blanks.
        assert!(Definition::parse("target t\nrun /bin/x").is_ok());
        assert!(Definition::parse("target t\r\nrun /bin/x\r\n").is_ok());
    }

    #[test]
    fn powers() {
        for (word, power) in [
            ("sockets", Power::Sockets),
            ("kernel-log", Power::KernelLog),
            ("firewall", Power::Firewall),
        ] {
            let d = Definition::parse(&format!("target t\nrun /bin/x\npower {word}\n")).unwrap();
            assert_eq!(d.power, Some(power));
        }
        for bad in [
            "power\n",
            "power Sockets\n",
            "power kernel_log\n",
            "power all\n",
            "power sockets firewall\n",
            "power sockets\npower sockets\n",
            "power sockets\npower firewall\n",
        ] {
            let text = format!("target t\nrun /bin/x\n{bad}");
            assert!(Definition::parse(&text).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn placeholders_inside_and_between_words() {
        let d = Definition::parse(
            "target t\nrun /bin/x --f={a} {a}{b} pre{a}mid{b}post {b} plain\nchoice a 1 2\nchoice b x y\n",
        )
        .unwrap();
        assert_eq!(
            d.argv(&s(&["2", "y"])).unwrap(),
            s(&["/bin/x", "--f=2", "2y", "pre2midypost", "y", "plain"])
        );
    }

    #[test]
    fn substitution_is_one_pass() {
        // `valid_choice` keeps braces out of a value, and the value that a
        // caller sends is not one of the listed ones anyway.
        let d =
            Definition::parse("target t\nrun /bin/x {a} {b}\nchoice a q\nchoice b w\n").unwrap();
        assert!(d.argv(&s(&["{b}", "w"])).is_err());
        assert!(d.argv(&s(&["q", "{a}"])).is_err());
        assert_eq!(d.argv(&s(&["q", "w"])).unwrap(), s(&["/bin/x", "q", "w"]));
        assert!(Definition::parse("target t\nrun /bin/x {a}\nchoice a {b}\nchoice b w\n").is_err());
    }

    #[test]
    fn argv_wants_exactly_the_listed_values() {
        let d = Definition::parse(NGINX).unwrap();
        let log = "/var/log/nginx/access.log";
        assert!(d.argv(&s(&[log, "50"])).is_ok());
        for bad in [
            s(&[]),
            s(&[log]),
            s(&[log, "50", "50"]),
            s(&["50", log]),
            s(&[log, "51"]),
            s(&[log, "5"]),
            s(&[log, " 50"]),
            s(&[log, "50 "]),
            s(&[log, ""]),
            s(&["", "50"]),
            s(&["/var/log/nginx/access.log2", "50"]),
            s(&["/var/log/nginx/", "50"]),
            s(&["/var/log/nginx/access.log/../error.log", "50"]),
            s(&["/var/log/NGINX/access.log", "50"]),
        ] {
            assert!(d.argv(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_value_is_one_argument_whatever_it_holds() {
        let d =
            Definition::parse("target t\nrun /bin/x {a}\nchoice a -rf;ls $(id) `x` a=b\n").unwrap();
        for v in ["-rf;ls", "$(id)", "`x`", "a=b"] {
            assert_eq!(d.argv(&s(&[v])).unwrap(), s(&["/bin/x", v]));
        }
    }

    #[test]
    fn target_lines() {
        let longest = "t".repeat(MAX_TARGET);
        let ok = format!("target {longest}\nrun /bin/x\n");
        assert!(Definition::parse(&ok).unwrap().serves(&longest));
        let too_long = format!("target {}\nrun /bin/x\n", "t".repeat(MAX_TARGET + 1));
        assert!(Definition::parse(&too_long).is_err());
        for bad in [
            // None.
            "run /bin/x\n",
            "# target t\nrun /bin/x\n",
            "target\nrun /bin/x\n",
            "target a b\nrun /bin/x\n",
            "target a:b\nrun /bin/x\n",
            "target a\u{7}b\nrun /bin/x\n",
            "target a\ntarget a\nrun /bin/x\n",
            "Target a\nrun /bin/x\n",
            "target a#b\nrun /bin/x\n",
        ] {
            assert!(Definition::parse(bad).is_err(), "{bad:?}");
        }
        let two = Definition::parse("target a\ntarget b\nrun /bin/x\n").unwrap();
        assert!(two.serves("a") && two.serves("b") && !two.serves("c"));
    }

    #[test]
    fn run_lines() {
        for bad in [
            // None, two, or nothing on it.
            "target t\n",
            "target t\nrun\n",
            "target t\nrun /bin/x\nrun /bin/y\n",
            // The program is an absolute, plain path.
            "target t\nrun x\n",
            "target t\nrun bin/x\n",
            "target t\nrun /\n",
            "target t\nrun /bin/\n",
            "target t\nrun /bin/../x\n",
            "target t\nrun /bin/./x\n",
            "target t\nrun /bin//x\n",
            "target t\nrun /bin/{a}\nchoice a x\n",
            "target t\nrun /bin/x{a}\nchoice a x\n",
            "target t\nrun {a} x\nchoice a x\n",
            "target t\nrun /bin/{\n",
            "target t\nrun /bin/}\n",
            // A brace that is not a whole placeholder.
            "target t\nrun /bin/x {\n",
            "target t\nrun /bin/x }\n",
            "target t\nrun /bin/x {}\n",
            "target t\nrun /bin/x {a\nchoice a x\n",
            "target t\nrun /bin/x a}\nchoice a x\n",
            "target t\nrun /bin/x {{a}}\nchoice a x\n",
            "target t\nrun /bin/x {{a}\nchoice a x\n",
            "target t\nrun /bin/x {a}}\nchoice a x\n",
            "target t\nrun /bin/x {a b}\nchoice a x\n",
            "target t\nrun /bin/x {A}\nchoice a x\n",
            "target t\nrun /bin/x {1a}\nchoice a x\n",
            "target t\nrun /bin/x { a }\nchoice a x\n",
            // A placeholder of no choice.
            "target t\nrun /bin/x {a}\n",
            "target t\nrun /bin/x {a}\nchoice b x\n",
            // A choice that is not used.
            "target t\nrun /bin/x\nchoice a x\n",
            "target t\nrun /bin/x {a}\nchoice a x\nchoice b y\n",
            // A comment after the command.
            "target t\nrun /bin/x -a # c\n",
            "target t\nrun /bin/x#y\n",
        ] {
            assert!(Definition::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn run_limits() {
        // 64 words: the program and 63 arguments.
        let words = |n: usize| format!("target t\nrun /bin/x{}\n", " a".repeat(n - 1));
        assert!(Definition::parse(&words(MAX_WORDS)).is_ok());
        assert!(Definition::parse(&words(MAX_WORDS + 1)).is_err());
        // 4096 bytes of words, spaces not counted.
        let program = "/bin/x";
        let arg = |n: usize| "a".repeat(n);
        let at = format!("target t\nrun {program} {}\n", arg(MAX_RUN - program.len()));
        assert!(Definition::parse(&at).is_ok());
        let over = format!(
            "target t\nrun {program} {}\n",
            arg(MAX_RUN - program.len() + 1)
        );
        assert!(Definition::parse(&over).is_err());
    }

    #[test]
    fn choice_lines() {
        let used = "target t\nrun /bin/x {a}\n";
        let ok = |line: &str| Definition::parse(&format!("{used}{line}\n")).is_ok();
        assert!(ok("choice a v"));
        assert!(ok("choice a v w"));
        let longest = format!("a{}", "b_9".repeat(10));
        assert!(longest.len() < MAX_CHOICE_NAME);
        let max_name = format!("a{}", "z".repeat(MAX_CHOICE_NAME - 1));
        assert_eq!(max_name.len(), MAX_CHOICE_NAME);
        let text = format!("target t\nrun /bin/x {{{max_name}}}\nchoice {max_name} v\n");
        assert!(Definition::parse(&text).is_ok());
        let too_long = format!("{max_name}z");
        let text = format!("target t\nrun /bin/x {{{too_long}}}\nchoice {too_long} v\n");
        assert!(Definition::parse(&text).is_err());
        let text = format!("target t\nrun /bin/x {{{longest}}}\nchoice {longest} v\n");
        assert!(Definition::parse(&text).is_ok());

        for bad in [
            // No values.
            "choice a",
            "choice",
            // Names.
            "choice A v",
            "choice 1a v",
            "choice _a v",
            "choice a-b v",
            "choice a.b v",
            // Twice.
            "choice a v\nchoice a w",
            // A repeated value.
            "choice a v v",
            "choice a v w v",
            // Values that are not values.
            "choice a v{b}",
            "choice a *",
            "choice a v*",
            "choice a v}",
            "choice a v#",
            "choice a v #x",
            "choice a é",
            // Not `choice`.
            "Choice a v",
            "choices a v",
        ] {
            assert!(
                Definition::parse(&format!("{used}{bad}\n")).is_err(),
                "{bad:?}"
            );
        }
        // A value may be like a name but is matched exactly.
        assert!(ok("choice a V v"));
        let d = Definition::parse(&format!("{used}choice a V v\n")).unwrap();
        assert!(d.argv(&s(&["V"])).is_ok() && d.argv(&s(&["x"])).is_err());
    }

    #[test]
    fn choice_counts() {
        let sixteen_used: String = (0..MAX_CHOICES).map(|i| format!(" {{c{i}}}")).collect();
        let lines = |n: usize| -> String { (0..n).map(|i| format!("choice c{i} v\n")).collect() };
        let ok = format!("target t\nrun /bin/x{sixteen_used}\n{}", lines(MAX_CHOICES));
        let d = Definition::parse(&ok).unwrap();
        assert_eq!(d.choices.len(), MAX_CHOICES);
        assert_eq!(
            d.argv(&vec!["v".to_owned(); MAX_CHOICES]).unwrap().len(),
            MAX_CHOICES + 1
        );
        let seventeen_used = format!("{sixteen_used} {{c16}}");
        let bad = format!(
            "target t\nrun /bin/x{seventeen_used}\n{}",
            lines(MAX_CHOICES + 1)
        );
        assert!(Definition::parse(&bad).is_err());

        let values = |n: usize| -> String { (0..n).map(|i| format!(" v{i}")).collect() };
        let text = |n| format!("target t\nrun /bin/x {{a}}\nchoice a{}\n", values(n));
        assert!(Definition::parse(&text(MAX_VALUES)).is_ok());
        assert!(Definition::parse(&text(MAX_VALUES + 1)).is_err());
    }

    #[test]
    fn allow_lines() {
        let base = "target t\nrun /bin/x\n";
        let ok = |lines: &str| Definition::parse(&format!("{base}{lines}")).unwrap();
        assert_eq!(ok("allow /var/log/x\nallow /proc\n").allows.len(), 2);
        // Any path, forbidden or not: that is decided elsewhere.
        assert_eq!(ok("allow /etc/shadow\n").allows, s(&["/etc/shadow"]));
        for bad in [
            "allow\n",
            "allow x\n",
            "allow /\n",
            "allow /a/\n",
            "allow /a/../b\n",
            "allow /a/./b\n",
            "allow /a//b\n",
            "allow /a b\n",
            "allow /a /b\n",
            "allow /a\nallow /a\n",
            "allow /a#b\n",
            "allow /a # c\n",
            "Allow /a\n",
            "allow /a/\0b\n",
        ] {
            assert!(
                Definition::parse(&format!("{base}{bad}")).is_err(),
                "{bad:?}"
            );
        }
        let many = |n: usize| -> String { (0..n).map(|i| format!("allow /p/{i}\n")).collect() };
        assert_eq!(ok(&many(MAX_ALLOWS)).allows.len(), MAX_ALLOWS);
        assert!(Definition::parse(&format!("{base}{}", many(MAX_ALLOWS + 1))).is_err());
    }

    #[test]
    fn comments_and_hashes() {
        assert!(Definition::parse("#\n# x\n  #y\n\t# z\ntarget t\nrun /bin/x\n").is_ok());
        for bad in [
            "target t # c\nrun /bin/x\n",
            "target t\nrun /bin/x # c\n",
            "target t\nrun /bin/x\nallow /a # c\n",
            "target t\nrun /bin/x\nchoice a v # c\n",
            "target t\nrun /bin/x\npower sockets # c\n",
            "target t\nrun /bin/x\n \t x#\n",
            "target t\nrun /bin/x\nx # c\n",
        ] {
            assert!(Definition::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn unknown_things_are_refused() {
        for bad in [
            "",
            "\n\n",
            "# only a comment\n",
            "target t\nrun /bin/x\nbogus\n",
            "target t\nrun /bin/x\nbogus line\n",
            "target t\nrun /bin/x\nuser root\n",
            "target t\nrun /bin/x\nenv A=b\n",
            "target t\nrun /bin/x\nRUN /bin/y\n",
            "target t\nrun /bin/x\ntarget\n",
            "target t\nrun /bin/x\nallow /a b\n",
            "target t\nrun /bin/x\n\u{a0}x\n",
        ] {
            assert!(Definition::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_file_size_limit() {
        let head = "target t\nrun /bin/x\n";
        let fill = |n: usize| format!("{head}#{}\n", "c".repeat(n - head.len() - 2));
        assert_eq!(fill(MAX_DEFN).len(), MAX_DEFN);
        assert!(Definition::parse(&fill(MAX_DEFN)).is_ok());
        assert!(Definition::parse(&fill(MAX_DEFN + 1)).is_err());
    }

    #[test]
    fn parsing_does_not_panic_on_odd_input() {
        for text in [
            "target\u{0}t\nrun /bin/x\n",
            "run /bin/x {é}\n",
            "run /bin/x {\u{0}}\n",
            "\u{feff}target t\nrun /bin/x\n",
            "target t\nrun /bin/x {a}{b}{c}\n",
            "target t\nrun /bin/x }{\n",
            "target t\nrun /bin/x {a{b}}\n",
        ] {
            assert!(Definition::parse(text).is_err(), "{text:?}");
        }
    }
}
