//! What Ferrowarden sends to `ferrowarden-read`, the host's root helper for
//! the reads root has named (#106; docs/design/root-reads-v0.6.0.md), and the
//! words it refuses with.
//!
//! The protected paths that go with a ticket are those of
//! [`super::compose::HostLists`]: one list for the host, whichever helper it
//! goes to. Each helper keeps its own copy on the host.

use aws_lc_rs::signature::PqdsaKeyPair;
use chrono::Utc;
use rand::RngExt;

use super::compose::HostList;
use super::frame::RootRead;
use super::read_ticket::ReadTicket;
use super::targets::Target;

/// How long a ticket is valid, from the moment it is made: the wait for the
/// run user's lock and for the helper's own has to fit in it.
const TICKET_SECS: u64 = 300;

/// The helper's word for a list that is not newer than the one it has.
pub const NOT_ADOPTED: &str = "list_not_adopted";

/// Every reason the helper refuses with (`src/read/mod.rs`, the ticket's own
/// in `read_ticket.rs`, and the installer's `lock_busy`). Another word is not
/// passed on.
pub const REASONS: [&str; 33] = [
    "usage",
    "not_root",
    "not_run_user",
    "host_not_prepared",
    "bad_input",
    "list_mismatch",
    "wrong_target",
    "not_defined",
    "definition_invalid",
    "choice_not_offered",
    "containers_unknown",
    "vault_not_named",
    "ticket_expired",
    "ticket_spent",
    "list_not_adopted",
    "state_failed",
    "program_unsafe",
    "allow_forbidden",
    "allow_unusable",
    "file_protected",
    "file_linked",
    "file_movable",
    "tree_too_big",
    "host_unreadable",
    "firewall_changing",
    "firewall_not_copied",
    "view_failed",
    "command_not_started",
    "internal",
    "bad_ticket",
    "bad_signature",
    "ticket_not_yet_valid",
    "lock_busy",
];

/// The read `name` with `choices`, as the wrapper gets it, with its ticket.
/// `approval_id` is there when a person approved the call.
pub fn signed_call(
    target: &Target,
    name: &str,
    choices: &[String],
    approval_id: Option<String>,
    list: HostList,
    key: &PqdsaKeyPair,
) -> RootRead {
    let now = u64::try_from(Utc::now().timestamp()).unwrap_or(0);
    let ticket = ReadTicket {
        target: target.name.clone(),
        // As in a compose ticket: the helper looks for them among the
        // installer's `target` lines.
        host: target.host.clone(),
        port: target.port,
        name: name.to_string(),
        choices: choices.to_vec(),
        list_sha384: list.sha384,
        list_size: list.json.len() as u64,
        list_rev: list.rev,
        ticket_id: rand::rng().random(),
        not_before: now,
        expires: now + TICKET_SECS,
        approval_id,
    };
    RootRead {
        ticket: ticket.encode_signed(key),
        list: list.json,
    }
}

#[cfg(test)]
mod tests;
