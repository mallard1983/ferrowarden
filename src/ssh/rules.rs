//! The one place that decides whether a command may run on a target
//! (docs/design/ssh-v0.5.0.md, "Rules and profiles").
//!
//! **Today it decides "no" for every command.** `POST /v1/ssh/exec` is in the
//! API so that agents and tools can be written against it, but nothing on
//! `main` may reach a host through it until three things exist:
//!
//! - the rule engine (#19): the allow-list of commands per target, which says
//!   what an agent may run and what it needs approval for;
//! - the hard gate (#97): the checks that hold whatever the rules say (a
//!   command that would enter a protected container, a run user that is
//!   uid 0, and so on);
//! - the `ferrowarden-exec` wrapper (#98): the forced command on the far side
//!   that enforces the same limits where the command runs.
//!
//! Until then [`match_rule`] returns [`Refusal::NotAvailable`] without
//! looking at its arguments, and the handler cannot call the run path
//! (`ssh::exec::run`) at all: it has no code that does. #19 replaces the body
//! of this function with the real matching and adds the call to the run path
//! after it. There is no setting that turns the refusal off, on purpose: a
//! switch an operator could flip would let a build without the gate reach a
//! host.

use super::targets::Target;
use crate::error::FerroError;

/// What a matching rule says about a command. Until #19 it holds only the
/// rule's name: it will carry what the audit records of a command and what
/// the rule asks for (an approval, a stricter profile, the redaction rules of
/// its output).
///
/// The event of a request takes the program from the rule (`program`, as the
/// operator wrote it), never from the agent's `argv`: an agent can put a
/// secret there, and nothing of what it typed may reach the log.
// Never built today, because `match_rule` never matches (#19).
#[allow(dead_code)]
#[derive(Debug)]
pub struct RuleMatch {
    pub rule: String,
    /// The program as the rule names it.
    pub program: String,
}

/// Why a command may not run.
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    /// There is no rule engine yet (#19, #97, #98), so no command may run.
    NotAvailable,
}

impl From<Refusal> for FerroError {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::NotAvailable => FerroError::SshNotAvailable,
        }
    }
}

/// Which rule, if any, lets `argv` run on `target`.
///
/// `argv` is the command exactly as the agent sent it. A placeholder in it
/// was refused before this point, but a literal secret an agent typed there
/// is not recognisable as one, so `argv` may hold one: a rule may match on
/// it, but nothing may record or print any of it, the program included (the
/// audit event holds only how many arguments followed the program, and, once
/// a rule matches, the rule's name and the program as the rule names it).
pub fn match_rule(_target: &Target, _argv: &[String]) -> Result<RuleMatch, Refusal> {
    Err(Refusal::NotAvailable)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh::targets::{Source, TargetSpec};
    use crate::tls::Profile;
    use russh::keys::{Algorithm, PrivateKey};

    fn target() -> Target {
        let pin = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let spec = TargetSpec {
            name: "t".into(),
            host: "t.lab".into(),
            port: 22,
            user: "agent".into(),
            key: "t_ssh".into(),
            host_keys: vec![pin.public_key().to_openssh().unwrap()],
            profile: None,
        };
        Target::from_spec(&spec, Profile::Compatible, Source::Api, None).unwrap()
    }

    #[test]
    fn no_command_matches_a_rule_until_the_rule_engine_exists() {
        for argv in [
            vec!["true".to_string()],
            vec!["ls".to_string(), "-l".to_string(), "/".to_string()],
            vec!["terraform".to_string(), "plan".to_string()],
        ] {
            assert_eq!(
                match_rule(&target(), &argv).unwrap_err(),
                Refusal::NotAvailable
            );
        }
    }

    #[test]
    fn the_refusal_is_the_ssh_not_available_error() {
        let e = FerroError::from(Refusal::NotAvailable);
        assert!(matches!(e, FerroError::SshNotAvailable));
    }
}
