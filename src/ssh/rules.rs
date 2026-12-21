//! The one place that decides whether a command may run on a target
//! (docs/design/ssh-v0.5.0.md, "Rules and profiles"), issue #19.
//!
//! **A target allows nothing until a rule allows it.** A rule is the text of
//! one command written the way a shell would take it, compiled to a match on
//! argv, element by element ([`lang`]): no regex runs over a joined string, so
//! quoting in a request cannot slip past a rule. `*` stands for one argument
//! and a final `**` for the rest.
//!
//! [`match_rule`] decides, in this order, so that the answer is the first
//! thing wrong with the request:
//!
//! 0. **The container gate** ([`containers`], #97 layer 1): a command that
//!    would get inside Ferrowarden, the vault or a container of their
//!    deployment (`exec`, `attach`, `cp`, `export`, `commit`, `debug`, a
//!    `run` that shares their volumes or namespaces, `nsenter`), by name.
//!    Fixed and not configurable, checked **before everything else** so that
//!    no rule (`allow = "docker **"`), no profile and no approval can pass
//!    it: it never opens an approval. The refusal is `protected_container`.
//!    A rule that already names a protected container is refused when it is
//!    saved. IDs, PIDs and links are not resolved here: that is the
//!    wrapper's (#98).
//! 1. **The hard-coded refusals** ([`forbidden`]): shells with `-c`, program
//!    runners, `sudo`, `find -exec` and the like. They are not configurable,
//!    are checked on the concrete argv (so a wildcard cannot fill in a
//!    forbidden form), and are the same ones that refuse a rule when it is
//!    saved.
//! 2. **The protected paths** of the target ([`paths`]): an argument that
//!    names one is refused whichever rule would match. Only the argument
//!    layer is here; the file system layer is the wrapper's (#98).
//! 3. **The first rule that matches**, in the order the operator wrote them.
//!    None is "no rule": a target's default is deny, and the operator closes
//!    the gap by adding a rule. It is not held for approval.
//!
//! **A match is not yet a run.** Two layers stand between a rule and a host
//! besides it: the checks that hold whatever the rules say (layer 1, the
//! container gate above, is built here; layer 2 is the wrapper's, with a run
//! user that is uid 0 refused too), and the `ferrowarden-exec` wrapper (#98),
//! which enforces the same limits where the command runs. A rule names a
//! profile ([`super::profiles`]: environment, working directory), and the
//! handler decides, for a match, whether the request would be held for
//! approval ([`super::approval`]); the hold and the run come after
//! ([`crate::api::ssh_exec`]).
//!
//! Nothing here records or prints the request's argv. A placeholder in it
//! was refused before this point, but a literal secret an agent typed there
//! is not recognisable as one: a rule may match on it, and nothing may log it.
//! The refusals are fixed text; what the audit event learns of a match is the
//! rule (its index, the program as the rule names it, and its kind).

pub mod compose;
mod containers;
mod forbidden;
mod lang;
mod paths;
pub mod root_read;

use serde::{Deserialize, Serialize};

pub use paths::{cwd_is_protected, parse_all as parse_protected, PathPattern};

pub use compose::ComposeCall;
pub use containers::ProtectedNames;
use forbidden::{check_filled, check_request, check_rule};
use lang::{tokenize, Tok};
use paths::names_protected_path;

use super::targets::Target;
use crate::error::FerroError;
use crate::windows::WindowSet;

/// The most rules a target has.
pub const MAX_RULES: usize = 256;
/// The most paths a rule's `reads` has: the wire format's limit, so that no
/// rule can describe a request the wrapper would refuse.
pub const MAX_READS: usize = super::frame::MAX_READS;
/// The most `prepare` commands a rule has: the wire format's limit.
pub const MAX_PREPARE: usize = super::frame::MAX_PREPARE;

/// The arguments a connecting `terraform init` may have besides `-chdir=` and
/// `init`, apart from `-plugin-dir=X` (see [`may_connect`]).
const INIT_PLAIN_ARGS: [&str; 5] = [
    "-get=false",
    "-input=false",
    "-no-color",
    "-reconfigure",
    "-lockfile=readonly",
];

/// Whether a `prepare` command may open outgoing TCP connections. True only
/// for `terraform` in this exact shape, in order: `-chdir=DIR` (DIR not empty)
/// any number of times, then `init` once, then only `-get=false`,
/// `-plugin-dir=X` (X not empty), `-input=false`, `-no-color`, `-reconfigure`
/// and `-lockfile=readonly`, with `-get=false` and at least one `-plugin-dir=`
/// among them. Anything else is false: `-upgrade`, `-from-module=...`,
/// `-backend-config=...`, a second `init`, any other program.
///
/// Why this one: in this form `terraform init` fetches no module (`-get=false`)
/// and no provider (they come from a local `-plugin-dir`), so the only
/// thing left for it to reach is the remote state backend, and that needs a
/// connection. Letting it connect is what makes a read target usable with a
/// remote backend. Every other `prepare` command runs with no outgoing TCP: a
/// command that may fetch code from the network is code the run user did not
/// pin.
fn may_connect(argv: &[String]) -> bool {
    if argv.first().map(String::as_str) != Some("terraform") {
        return false;
    }
    let mut rest = &argv[1..];
    while rest
        .first()
        .and_then(|a| a.strip_prefix("-chdir="))
        .is_some_and(|dir| !dir.is_empty())
    {
        rest = &rest[1..];
    }
    if rest.first().map(String::as_str) != Some("init") {
        return false;
    }
    let (mut get_false, mut plugin_dir) = (false, false);
    for arg in &rest[1..] {
        if arg == "-get=false" {
            get_false = true;
        } else if arg
            .strip_prefix("-plugin-dir=")
            .is_some_and(|x| !x.is_empty())
        {
            plugin_dir = true;
        } else if !INIT_PLAIN_ARGS.contains(&arg.as_str()) {
            return false;
        }
    }
    get_false && plugin_dir
}

/// Checks one path of `reads` for a save. The sentence never holds the path.
fn check_reads(reads: &[String]) -> Result<(), String> {
    if reads.is_empty() || reads.len() > MAX_READS {
        return Err(format!("reads has 1 to {MAX_READS} entries"));
    }
    for (i, p) in reads.iter().enumerate() {
        if p.contains("{{") {
            return Err(format!(
                "reads[{i}] may not hold `{{{{`: a rule is policy, shown and recorded in full in change events"
            ));
        }
        if super::frame::validate_read_path(p.as_bytes()).is_err() {
            return Err(format!(
                "reads[{i}] must be an absolute path of at most {} bytes with no NUL and no empty, '.' or '..' component (no trailing '/'), and not '/' itself",
                super::frame::MAX_PROTECTED_LEN
            ));
        }
    }
    Ok(())
}

/// Compiles `prepare`: the commands as [`PrepareCommand`]s, and the sentence
/// for the first one the fixed lists refuse, if any. Anything else wrong is an
/// error, as for `allow`.
fn compile_prepare(lines: &[String]) -> Result<(Vec<PrepareCommand>, Option<String>), String> {
    if lines.len() > MAX_PREPARE {
        return Err(format!("prepare has more than {MAX_PREPARE} entries"));
    }
    let mut out = Vec::with_capacity(lines.len());
    let mut fixed: Option<String> = None;
    for (i, line) in lines.iter().enumerate() {
        if line.contains("{{") {
            return Err(format!(
                "prepare[{i}] may not hold `{{{{`: a rule is policy, shown and recorded in full in change events"
            ));
        }
        let pattern = tokenize(line).map_err(|e| format!("prepare[{i}]: {e}"))?;
        let mut argv = Vec::with_capacity(pattern.len());
        for tok in &pattern {
            match tok {
                Tok::Lit(word) => argv.push(word.clone()),
                Tok::One | Tok::Rest => {
                    return Err(format!(
                        "prepare[{i}] may not use a wildcard: a prepare command runs exactly as written"
                    ));
                }
            }
        }
        if fixed.is_none() {
            fixed = containers::check_rule(&pattern)
                .err()
                .map(|why| why.to_string())
                .or_else(|| {
                    forbidden::check_rule(&pattern, false)
                        .err()
                        .map(|why| why.to_string())
                })
                .or_else(|| {
                    compose::is_helper(&argv[0]).then(|| {
                        "ferrowarden-compose runs through its own rules, never as a prepare command"
                            .to_string()
                    })
                })
                .or_else(|| {
                    root_read::is_helper(&argv[0]).then(|| {
                        "ferrowarden-read runs through its own rules, never as a prepare command"
                            .to_string()
                    })
                })
                .map(|why| {
                    format!(
                        "this rule would run a command Ferrowarden never allows (prepare[{i}]): {why}"
                    )
                });
        }
        out.push(PrepareCommand {
            line: line.clone(),
            may_connect: may_connect(&argv),
            argv,
        });
    }
    Ok((out, fixed))
}

/// Whether `word` of a rule names `path` the way the wrapper substitutes it
/// (`bind::substitute` in `src/exec_wrapper/bind.rs`): equal to it, or with the part
/// after its first `=` equal to it.
fn word_names_path(word: &str, path: &str) -> bool {
    word == path || word.split_once('=').is_some_and(|(_, after)| after == path)
}

/// Checks `bind_file` and `makes_bind_file` of a rule for a save. The
/// sentences never hold the path.
fn check_bind_files(spec: &RuleSpec, pattern: &[Tok], kind: Kind) -> Result<(), String> {
    if spec.bind_file.is_some() && spec.makes_bind_file.is_some() {
        return Err(
            "a rule has bind_file or makes_bind_file, not both: a command either applies a plan or makes one"
                .to_string(),
        );
    }
    let (field, path) = match (&spec.bind_file, &spec.makes_bind_file) {
        (Some(path), _) => ("bind_file", path),
        (_, Some(path)) => ("makes_bind_file", path),
        _ => return Ok(()),
    };
    if super::frame::validate_read_path(path.as_bytes()).is_err() {
        return Err(format!(
            "{field} must be an absolute path of at most {} bytes with no NUL and no empty, '.' or '..' component (no trailing '/'), and not '/' itself",
            super::frame::MAX_PROTECTED_LEN
        ));
    }
    if field == "bind_file" && kind == Kind::Read {
        return Err(
            "a rule with bind_file applies an approved plan: it is a write rule, held for a one-shot approval"
                .to_string(),
        );
    }
    let named = |tok: &Tok| matches!(tok, Tok::Lit(word) if word_names_path(word, path));
    if named(&pattern[0]) || !pattern[1..].iter().any(named) {
        return Err(format!(
            "{field} must appear in allow, after the program, as a word written out in full (or after the first '=' of one, as in -out=PATH): a wildcard does not count, and the program is not a plan file"
        ));
    }
    Ok(())
}

/// Whether a rule only reads. **Every rule is a write unless the operator
/// marks it `read`**: a rule that says nothing is the stricter kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Read,
    #[default]
    Write,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Read => "read",
            Kind::Write => "write",
        }
    }
}

/// A rule as someone writes it: an entry of `[[ssh.targets.rules]]`, of the
/// `rules` list of the admin API, of the targets file. Nothing here is
/// trusted until [`Rule::compile`] has checked it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSpec {
    /// The command, as argv written like a shell line (see [`lang`]).
    pub allow: String,
    /// `read` or `write`; left out, `write`. `null` is rejected.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::policy::some_not_null"
    )]
    pub kind: Option<Kind>,
    /// Whether the command may be sent stdin. A request with stdin matches
    /// only a rule that says so. Shells and interpreters never take it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stdin: bool,
    /// The profile of the target the command runs with (its environment and
    /// working directory, [`super::profiles`]). Left out, none: an empty
    /// environment and no working directory. It must name a profile of the
    /// same target. `null` is rejected.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::policy::some_not_null"
    )]
    pub profile: Option<String>,
    /// The paths a **read** rule's run reads: the wrapper checks that the run
    /// user cannot change any of them, any directory above them, or the
    /// programs the run starts. 1 to [`MAX_READS`] absolute paths, each
    /// valid as in the wire format ([`super::frame::validate_read_path`]).
    /// Only a read rule has it: a write rule's runs are held for approval.
    /// Left out, the profile's `cwd` stands for it at run time, so a read rule
    /// without `reads` needs a profile with a `cwd`. `null` is rejected.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::policy::some_not_null"
    )]
    pub reads: Option<Vec<String>>,
    /// Commands the run executes, in order, before the command itself, in the
    /// same run: each a command line in the rule language with no wildcard.
    /// At most [`MAX_PREPARE`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prepare: Vec<String>,
    /// The file of an approved plan this rule applies (`terraform apply
    /// PLAN`): an absolute path, valid as in the wire format
    /// ([`super::frame::validate_read_path`]), that `allow` names as a
    /// literal word after the program (or after the first `=` of one, as in
    /// `-out=PATH`). The run is held for a one-shot approval that binds to
    /// the SHA-384 of the latest plan recorded for the path
    /// ([`super::plans`]), and the wrapper checks that the file is still that
    /// plan before the command runs. Only a write rule has it. Not together
    /// with `makes_bind_file`. `null` is rejected.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::policy::some_not_null"
    )]
    pub bind_file: Option<String>,
    /// The file this rule's command writes as the plan others apply (`terraform
    /// plan -out=PATH`): the same path rules as `bind_file`. The wrapper has
    /// the command write it in its private directory and, when the command
    /// exits with 0, copies it to the path and returns its SHA-384, which
    /// Ferrowarden records with the run's output. Not together with
    /// `bind_file`. `null` is rejected.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::policy::some_not_null"
    )]
    pub makes_bind_file: Option<String>,
    /// The windows the rule may run in (`"Mon-Fri 02:00-05:00"`, at most 16:
    /// see [`crate::windows`]), in the time zone `approval.time_zone`. Left
    /// out, no limit. Outside them a request that matches the rule is refused
    /// before anybody is asked. Only part of the target's `version` when there
    /// are some.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub windows: Vec<String>,
}

/// A command that runs before the command of a rule, in the same run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrepareCommand {
    /// The command line as the operator wrote it.
    pub line: String,
    /// The program and its arguments, as the line reads word by word.
    pub argv: Vec<String>,
    /// Whether the command may open outgoing TCP connections. True only for
    /// one exact form of `terraform init` (see [`may_connect`]); every other
    /// `prepare` command runs with none on a read target.
    pub may_connect: bool,
}

/// A rule that passed every check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// The rule as written: what the audit event and the API show.
    pub allow: String,
    pub kind: Kind,
    pub stdin: bool,
    /// The name of the target's profile the command runs with.
    pub profile: Option<String>,
    /// The paths of a read rule's run, if it names them (else its profile's
    /// `cwd` stands for them).
    pub reads: Option<Vec<String>>,
    /// The commands that run first, in order.
    pub prepare: Vec<PrepareCommand>,
    /// The file of the approved plan the command applies, if the rule has one.
    pub bind_file: Option<String>,
    /// The file the command writes as a plan, if the rule has one.
    pub makes_bind_file: Option<String>,
    /// The windows as written.
    pub windows: Vec<String>,
    /// The windows, read (empty: no limit).
    pub window_set: WindowSet,
    /// The call of the host's `ferrowarden-compose` the rule stands for, when
    /// that is its program.
    pub compose: Option<ComposeCall>,
    /// The name of the read, when the rule's program is the host's
    /// `ferrowarden-read`.
    pub root_read: Option<String>,
    pattern: Vec<Tok>,
}

impl Rule {
    /// Check `spec` and compile it. The error is a sentence for the operator.
    /// A rule the hard-coded list forbids is refused here (see [`forbidden`]).
    pub fn compile(spec: &RuleSpec) -> Result<Self, String> {
        match Self::compile_for_load(spec)? {
            (rule, None) => Ok(rule),
            (_, Some(why)) => Err(why),
        }
    }

    /// [`Self::compile`] for a rule that is **loaded** (the targets file, the
    /// configuration file) rather than saved: every check applies except that
    /// the fixed lists ([`containers`], [`forbidden`]) do not make it an
    /// error. The second member is then the sentence a save would have been
    /// refused with, and the caller must treat the rule's target as disabled
    /// ([`Target::disabled`]). Any other failure (syntax, `{{`, a bad
    /// profile name) is an error, as for a save.
    ///
    /// Why: a later build may add an entry to a fixed list, and a rule stored
    /// by an earlier one may now be refused. That must not stop Ferrowarden
    /// from starting. What stops is use of the target ([`match_rule`]), and
    /// the check of a request is not affected by this function at all.
    pub fn compile_for_load(spec: &RuleSpec) -> Result<(Self, Option<String>), String> {
        // A rule is policy: its text is shown by the admin API and recorded
        // in full in the event of every change to its target, as an audit of
        // policy must be. A secret has no place in it, and a placeholder
        // would put one in argv, which a request may not do either.
        if spec.allow.contains("{{") {
            return Err(
                "a rule may not hold `{{`: a rule is policy, shown and recorded in full in change events, and a secret goes in stdin as a {{vault:...}} placeholder, never in argv"
                    .to_string(),
            );
        }
        let pattern = tokenize(&spec.allow)?;
        let kind = spec.kind.unwrap_or_default();
        if let Some(reads) = &spec.reads {
            if kind != Kind::Read {
                return Err(
                    "reads is for read rules: a write rule's runs are held for approval"
                        .to_string(),
                );
            }
            check_reads(reads)?;
        }
        check_bind_files(spec, &pattern, kind)?;
        let window_set =
            WindowSet::parse_entries(&spec.windows).map_err(|e| format!("windows: {e}"))?;
        let (prepare, prepare_refused) = compile_prepare(&spec.prepare)?;
        let fixed = containers::check_rule(&pattern)
            .err()
            .map(|why| why.to_string())
            .or_else(|| {
                check_rule(&pattern, spec.stdin)
                    .err()
                    .map(|why| why.to_string())
            })
            .map(|why| format!("this rule would allow a command Ferrowarden never allows: {why}"))
            .or(prepare_refused);
        let (compose, fixed) = match compose::check_rule(&pattern, spec, kind) {
            Ok(call) => (call, fixed),
            Err(why) => (None, fixed.or_else(|| Some(why.to_string()))),
        };
        let (root_read, fixed) = match root_read::check_rule(&pattern, spec, kind) {
            Ok(name) => (name, fixed),
            Err(why) => (None, fixed.or_else(|| Some(why.to_string()))),
        };
        if let Some(profile) = &spec.profile {
            if !super::targets::valid_name(profile) {
                return Err(
                    "profile is the name of a profile of the target: 1 to 64 letters, digits, '-', '_' or '.'"
                        .to_string(),
                );
            }
        }
        Ok((
            Self {
                allow: spec.allow.clone(),
                kind,
                stdin: spec.stdin,
                profile: spec.profile.clone(),
                reads: spec.reads.clone(),
                prepare,
                bind_file: spec.bind_file.clone(),
                makes_bind_file: spec.makes_bind_file.clone(),
                windows: spec.windows.clone(),
                window_set,
                compose,
                root_read,
                pattern,
            },
            fixed,
        ))
    }

    /// The program as the rule names it.
    pub fn program(&self) -> &str {
        match self.pattern.first() {
            Some(Tok::Lit(program)) => program,
            // The tokenizer guarantees a literal program.
            _ => "",
        }
    }

    /// Does the rule allow this argv? `has_stdin` is whether the request
    /// carries stdin: it matches only a rule that takes it.
    pub fn matches(&self, argv: &[String], has_stdin: bool) -> bool {
        (self.stdin || !has_stdin)
            && lang::matches(&self.pattern, argv)
            && (self.root_read.is_none() || root_read::choices_fit(argv))
    }

    /// The rule as a spec, for a change to start from. The kind is written
    /// out.
    pub fn to_spec(&self) -> RuleSpec {
        RuleSpec {
            allow: self.allow.clone(),
            kind: Some(self.kind),
            stdin: self.stdin,
            profile: self.profile.clone(),
            reads: self.reads.clone(),
            prepare: self.prepare.iter().map(|p| p.line.clone()).collect(),
            bind_file: self.bind_file.clone(),
            makes_bind_file: self.makes_bind_file.clone(),
            windows: self.windows.clone(),
        }
    }
}

/// Compile a target's rules, naming the entry of one that fails.
pub fn compile_all(specs: &[RuleSpec]) -> Result<Vec<Rule>, String> {
    if specs.len() > MAX_RULES {
        return Err(format!("rules has more than {MAX_RULES} entries"));
    }
    specs
        .iter()
        .enumerate()
        .map(|(i, spec)| Rule::compile(spec).map_err(|e| format!("rules[{i}]: {e}")))
        .collect()
}

/// [`compile_all`] for rules that are loaded ([`Rule::compile_for_load`]): the
/// rules, and the sentence for the first one the fixed lists refuse (naming
/// its entry), if any.
pub fn compile_all_for_load(specs: &[RuleSpec]) -> Result<(Vec<Rule>, Option<String>), String> {
    if specs.len() > MAX_RULES {
        return Err(format!("rules has more than {MAX_RULES} entries"));
    }
    let mut rules = Vec::with_capacity(specs.len());
    let mut refused: Option<String> = None;
    for (i, spec) in specs.iter().enumerate() {
        let (rule, fixed) = Rule::compile_for_load(spec).map_err(|e| format!("rules[{i}]: {e}"))?;
        if refused.is_none() {
            refused = fixed.map(|why| format!("rules[{i}]: {why}"));
        }
        rules.push(rule);
    }
    Ok((rules, refused))
}

/// What a matching rule says about a command. What the audit records of a
/// command is only this: the operator's text, never the agent's argv.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleMatch {
    /// The place of the rule in the target's list, from 0.
    pub index: usize,
    /// The rule as the operator wrote it.
    pub allow: String,
    pub kind: Kind,
    /// The program as the rule names it.
    pub program: String,
    /// The profile of the target the rule names, if it names one.
    pub profile: Option<String>,
    /// The file of the approved plan the rule applies, if it has one.
    pub bind_file: Option<String>,
    /// The file the rule's command writes as a plan, if it has one.
    pub makes_bind_file: Option<String>,
    /// The call of `ferrowarden-compose` the rule stands for, if it is one.
    pub compose: Option<ComposeCall>,
    /// The name of the root read the rule stands for, if it is one.
    pub root_read: Option<String>,
}

/// Why a command may not run.
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    /// One of the hard-coded refusals: which one.
    Forbidden(&'static str),
    /// The command would reach inside Ferrowarden, the vault or their
    /// containers, or their data (the container gate, [`containers`]).
    ProtectedContainer,
    /// An argument names a protected path of the target.
    Protected,
    /// The target's policy is refused by this build ([`Target::disabled`]).
    Disabled,
    /// No rule of the target allows it.
    NoRule,
}

impl Refusal {
    /// The error an agent gets. None of them holds any of the argv.
    pub fn into_error(self, target: &Target) -> FerroError {
        match self {
            Refusal::Forbidden(why) => FerroError::SshCommandForbidden(why),
            Refusal::ProtectedContainer => FerroError::SshProtectedContainer,
            Refusal::Protected => FerroError::SshPathProtected,
            Refusal::Disabled => FerroError::SshTargetDisabled,
            Refusal::NoRule => FerroError::SshNoRule(target.name.clone()),
        }
    }
}

/// Whether an argument of `argv` names a path that write-file has put a
/// secret in on the target's host ([`Target::written`], looked up for the
/// request). The same check as for the operator's protected paths, the first
/// of the two layers; the second is the host's.
pub fn names_written_path(target: &Target, argv: &[String]) -> bool {
    names_protected_path(&target.written, argv)
}

/// Whether `argv` names a path the operator protects on `target` or one a
/// `write-file` has written on its host: what [`match_rule`] refuses first,
/// for a caller that checks it again against a newer lookup of the target.
pub fn names_protected_or_written(target: &Target, argv: &[String]) -> bool {
    names_protected_path(&target.protected, argv) || names_written_path(target, argv)
}

/// Which rule, if any, lets `argv` run on `target`.
///
/// `argv` is the command exactly as the agent sent it, and `has_stdin` says
/// whether it carries stdin. A placeholder in `argv` was refused before this
/// point, but a literal secret an agent typed there is not recognisable as
/// one, so `argv` may hold one: a rule may match on it, but nothing may
/// record or print any of it, the program included.
pub fn match_rule(
    target: &Target,
    argv: &[String],
    has_stdin: bool,
    names: &ProtectedNames,
) -> Result<RuleMatch, Refusal> {
    // A target whose policy this build refuses matches nothing, whatever the
    // rules it holds. (The handler refuses it earlier still; this keeps the
    // rule engine from ever matching one if it is called another way.)
    if target.disabled.is_some() {
        return Err(Refusal::Disabled);
    }
    containers::check_request(argv, names).map_err(|_| Refusal::ProtectedContainer)?;
    check_request(argv, has_stdin).map_err(Refusal::Forbidden)?;
    if names_protected_or_written(target, argv) {
        return Err(Refusal::Protected);
    }
    let mut none = Refusal::NoRule;
    for (index, rule) in target.rules.iter().enumerate() {
        if !rule.matches(argv, has_stdin) {
            continue;
        }
        // Not this rule, but a later one may write the words out.
        if let Err(why) = check_filled(&rule.pattern, argv) {
            none = Refusal::Forbidden(why);
            continue;
        }
        return Ok(RuleMatch {
            index,
            allow: rule.allow.clone(),
            kind: rule.kind,
            program: rule.program().to_string(),
            profile: rule.profile.clone(),
            bind_file: rule.bind_file.clone(),
            makes_bind_file: rule.makes_bind_file.clone(),
            compose: rule.compose.clone(),
            root_read: rule.root_read.clone(),
        });
    }
    Err(none)
}

#[cfg(test)]
mod tests;
