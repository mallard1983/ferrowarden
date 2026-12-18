//! A rule for `ferrowarden-compose`, the host's root helper that runs
//! registered Compose projects (#98, docs/ferrowarden-compose.md).
//!
//! `ferrowarden-compose <project> <action>` is the one command that the
//! wrapper does not start as the run user: it hands the call, with a ticket
//! Ferrowarden signs, to the helper through `sudo`. So a rule for it says one
//! exact call and nothing else: no path to the program, no wildcard, no
//! profile, stdin or file. `--recheck` is not a rule's: Ferrowarden sends it
//! by itself when the protected paths of the host change.

use super::containers::PROTECTED_WORDS;
use super::forbidden::base_name;
use super::lang::Tok;
use super::{Kind, RuleSpec};
use crate::ssh::compose_ticket::{self, Action};
use crate::ssh::frame::COMPOSE_STATUS;

/// The helper's name, as a rule and a request write it.
pub const PROGRAM: &str = "ferrowarden-compose";

const SHAPE: &str = "a rule for ferrowarden-compose is `ferrowarden-compose PROJECT ACTION` written out in full, with no path and no wildcard: PROJECT is the registered name (lower-case letters, digits and '-', without ferrowarden, vaultwarden, openbao, bao or vault in it) and ACTION is up, down, pull, start, stop, restart or status";
const ALONE: &str = "a rule for ferrowarden-compose has no profile, stdin, reads, prepare, bind_file or makes_bind_file: the helper takes nothing but the project and the action";
const CHANGES: &str = "a rule for ferrowarden-compose is a write rule, unless its action is status";

/// The call a rule stands for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComposeCall {
    pub project: String,
    /// What to do; `None` is `status`, which changes nothing and needs no
    /// approval (its ticket names none).
    pub change: Option<Action>,
}

impl ComposeCall {
    pub fn action(&self) -> &'static str {
        self.change.map_or(COMPOSE_STATUS, Action::as_str)
    }
}

/// Whether `program` is the helper, whatever path it is written with.
pub fn is_helper(program: &str) -> bool {
    base_name(program) == PROGRAM
}

/// The call of a rule whose program is the helper (`Ok(None)`: it is another
/// program), or the sentence that refuses the rule.
pub fn check_rule(
    pattern: &[Tok],
    spec: &RuleSpec,
    kind: Kind,
) -> Result<Option<ComposeCall>, &'static str> {
    match pattern.first() {
        Some(Tok::Lit(program)) if is_helper(program) => {}
        _ => return Ok(None),
    }
    let [Tok::Lit(program), Tok::Lit(project), Tok::Lit(action)] = pattern else {
        return Err(SHAPE);
    };
    let change = match action.as_str() {
        COMPOSE_STATUS => None,
        word => match Action::parse(word) {
            None | Some(Action::Recheck) => return Err(SHAPE),
            known => known,
        },
    };
    // The names the helper refuses to register, too.
    if program != PROGRAM
        || !compose_ticket::valid_project(project)
        || PROTECTED_WORDS.iter().any(|w| project.contains(w))
    {
        return Err(SHAPE);
    }
    if spec.profile.is_some()
        || spec.stdin
        || spec.reads.is_some()
        || !spec.prepare.is_empty()
        || spec.bind_file.is_some()
        || spec.makes_bind_file.is_some()
    {
        return Err(ALONE);
    }
    if change.is_some() && kind != Kind::Write {
        return Err(CHANGES);
    }
    Ok(Some(ComposeCall {
        project: project.clone(),
        change,
    }))
}
