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
//! **Even a match runs nothing yet.** `POST /v1/ssh/exec` is in the API so
//! that agents and tools can be written against it, but the handler still
//! ends in `ssh_not_available` for a command a rule allows, and has no code
//! that calls the run path (`ssh::exec::run`). Two things stand between a
//! rule and a host: the hard gate (#97), the checks that hold whatever the
//! rules say (layer 1, the container gate above, is built; layer 2 is the
//! wrapper's, with a run user that is uid 0 refused too), and the
//! `ferrowarden-exec` wrapper (#98), which enforces the same limits where
//! the command runs. A rule names a profile
//! ([`super::profiles`]: environment, working directory), and the handler
//! decides, for a match, whether the request would be held for approval
//! ([`super::approval`]); the hold itself and the run come after. There
//! is no setting that turns the refusal off, on purpose: a switch an operator
//! could flip would let a build without the gate reach a host.
//!
//! Nothing here records or prints the request's argv. A placeholder in it
//! was refused before this point, but a literal secret an agent typed there
//! is not recognisable as one: a rule may match on it, and nothing may log it.
//! The refusals are fixed text; what the audit event learns of a match is the
//! rule (its index, the program as the rule names it, and its kind).

mod containers;
mod forbidden;
mod lang;
mod paths;

use serde::{Deserialize, Serialize};

pub use paths::{cwd_is_protected, parse_all as parse_protected, PathPattern};

pub use containers::ProtectedNames;
use forbidden::{check_request, check_rule};
use lang::{tokenize, Tok};
use paths::names_protected_path;

use super::targets::Target;
use crate::error::FerroError;

/// The most rules a target has.
pub const MAX_RULES: usize = 256;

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
        let fixed = containers::check_rule(&pattern)
            .err()
            .map(|why| why.to_string())
            .or_else(|| {
                check_rule(&pattern, spec.stdin)
                    .err()
                    .map(|why| why.to_string())
            })
            .map(|why| format!("this rule would allow a command Ferrowarden never allows: {why}"));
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
                kind: spec.kind.unwrap_or_default(),
                stdin: spec.stdin,
                profile: spec.profile.clone(),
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
        (self.stdin || !has_stdin) && lang::matches(&self.pattern, argv)
    }

    /// The rule as a spec, for a change to start from. The kind is written
    /// out.
    pub fn to_spec(&self) -> RuleSpec {
        RuleSpec {
            allow: self.allow.clone(),
            kind: Some(self.kind),
            stdin: self.stdin,
            profile: self.profile.clone(),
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
    if names_protected_path(&target.protected, argv) {
        return Err(Refusal::Protected);
    }
    target
        .rules
        .iter()
        .enumerate()
        .find(|(_, rule)| rule.matches(argv, has_stdin))
        .map(|(index, rule)| RuleMatch {
            index,
            allow: rule.allow.clone(),
            kind: rule.kind,
            program: rule.program().to_string(),
            profile: rule.profile.clone(),
        })
        .ok_or(Refusal::NoRule)
}

#[cfg(test)]
mod tests;
