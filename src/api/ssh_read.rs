//! The calls of a host's `ferrowarden-read` (#106;
//! docs/design/root-reads-v0.6.0.md), for `POST /v1/ssh/exec`
//! ([`super::ssh_exec`]): the ticket of a matched rule, and what the helper's
//! refusal means. Its output is handled as any run's.

use std::sync::Arc;

use super::ssh_compose::host_list;
use crate::error::{FerroError, FerroResult};
use crate::ssh::exec::{ExecError, ExecOutcome};
use crate::ssh::frame::RootRead;
use crate::ssh::root_read::{signed_call, NOT_ADOPTED, REASONS};
use crate::ssh::targets::Target;
use crate::state::AppState;

fn no_key() -> FerroError {
    FerroError::SshReadUnavailable(
        "Ferrowarden has no key to sign tickets with (the install key)".to_string(),
    )
}

/// Whether Ferrowarden can make a ticket for `target`, asked before a person
/// is.
pub(super) async fn ready(state: &Arc<AppState>, target: &Target) -> FerroResult<()> {
    if state.install_key().is_none() {
        return Err(no_key());
    }
    host_list(state, target, FerroError::SshReadUnavailable)
        .await
        .map(|_| ())
}

/// The call of the read `name`, with a ticket made now. `argv` is the
/// request's, which fits the rule: after the program and the name come the
/// choices.
pub(super) async fn call(
    state: &Arc<AppState>,
    target: &Target,
    name: &str,
    argv: &[String],
    approval_id: Option<String>,
) -> FerroResult<RootRead> {
    let key = state.install_key().ok_or_else(no_key)?;
    let list = host_list(state, target, FerroError::SshReadUnavailable).await?;
    let choices = argv.get(2..).unwrap_or_default();
    Ok(signed_call(
        target,
        name,
        choices,
        approval_id,
        list,
        key.pair(),
    ))
}

/// What the helper said of the call, for the event.
#[derive(Debug, Default)]
pub(super) struct Said {
    /// `ok`, or its reason for a refusal. `None`: it gave no answer.
    pub result: Option<String>,
    /// The hash (hex) of the definition it ran.
    pub definition: Option<String>,
}

/// The outcome of the run, with the helper's refusal as its own error. It
/// also notes what the answer says of the list that was sent.
pub(super) fn answer(
    state: &AppState,
    target: &Target,
    said: &mut Said,
    result: Result<ExecOutcome, ExecError>,
) -> FerroResult<ExecOutcome> {
    match result {
        Ok(outcome) => {
            said.definition = outcome.definition_sha384.map(|h| crate::digest::hex(&h));
            // The wrapper's last word always has the hash. There is none when
            // the run was cut off before that word.
            if outcome.exit.is_some() && said.definition.is_none() {
                return Err(FerroError::SshFailed(
                    "the answer of the host does not name the definition that ran".to_string(),
                ));
            }
            if said.definition.is_some() {
                said.result = Some("ok".to_string());
                state.ssh_compose.adopted(&target.name);
            }
            Ok(outcome)
        }
        Err(ExecError::Refused { reason, message }) if reason == "read_refused" => {
            let word = if REASONS.contains(&message.as_str()) {
                message
            } else {
                "unknown".to_string()
            };
            // The next list gets a higher revision, so trying again helps.
            if word == NOT_ADOPTED {
                state.ssh_compose.not_adopted(&target.name);
            }
            said.result = Some(word.clone());
            Err(FerroError::SshReadRefused(word))
        }
        Err(other) => Err(FerroError::from(other)),
    }
}
