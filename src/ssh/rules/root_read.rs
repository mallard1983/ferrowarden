//! A rule for `ferrowarden-read`, the host's root helper that runs the reads
//! root has named (#106, docs/design/root-reads-v0.6.0.md).
//!
//! `ferrowarden-read <name> [choice ...]` is, like `ferrowarden-compose`, a
//! command the wrapper does not start as the run user: it hands the call, with
//! a ticket Ferrowarden signs, to the helper through `sudo`. What the read
//! runs, and what each choice may be, is written by root on the host. A rule
//! names the read in full and says for each choice either its value or `*`,
//! so it can allow less than the host offers and never more.

use super::forbidden::base_name;
use super::lang::Tok;
use super::{Kind, RuleSpec};
use crate::ssh::read_ticket::{valid_choice, valid_name, MAX_CHOICES};

/// The helper's name, as a rule and a request write it.
pub const PROGRAM: &str = "ferrowarden-read";

const SHAPE: &str = "a rule for ferrowarden-read is `ferrowarden-read NAME` and then one word for each choice of the read, with no path to the program: NAME is the read's name on the host, written out (1 to 63 lower-case letters, digits and '-', not '-' at either end), and a choice is its value (printable ASCII without spaces, '{', '}', '#' or '*') or `*` for any one the host offers; `**` is not allowed";
const ALONE: &str = "a rule for ferrowarden-read has no profile, stdin, reads, prepare, bind_file or makes_bind_file: the helper takes nothing but the name and the choices";
const READS: &str =
    "a rule for ferrowarden-read has kind = \"read\": it can change nothing on the host";

/// Whether `program` is the helper, whatever path it is written with.
pub fn is_helper(program: &str) -> bool {
    base_name(program) == PROGRAM
}

/// The name of the read of a rule whose program is the helper (`Ok(None)`: it
/// is another program), or the sentence that refuses the rule.
pub fn check_rule(
    pattern: &[Tok],
    spec: &RuleSpec,
    kind: Kind,
) -> Result<Option<String>, &'static str> {
    match pattern.first() {
        Some(Tok::Lit(program)) if is_helper(program) => {}
        _ => return Ok(None),
    }
    let [Tok::Lit(program), Tok::Lit(name), choices @ ..] = pattern else {
        return Err(SHAPE);
    };
    let choice = |tok: &Tok| match tok {
        Tok::Lit(value) => valid_choice(value),
        Tok::One => true,
        Tok::Rest => false,
    };
    if program != PROGRAM
        || !valid_name(name)
        || choices.len() > MAX_CHOICES
        || !choices.iter().all(choice)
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
    if kind != Kind::Read {
        return Err(READS);
    }
    Ok(Some(name.clone()))
}

/// Whether the choices of a request that fits the rule's words are ones a
/// ticket can carry. What fills a `*` is the agent's; whether the host offers
/// it is the helper's to say.
pub fn choices_fit(argv: &[String]) -> bool {
    argv.iter().skip(2).all(|value| valid_choice(value))
}
