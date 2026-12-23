//! docs/events.md says, for every event, whether the audit journal has it and,
//! when it does not, why that is enough (#136). A new action does not compile
//! here until that is decided, and fails until the page says it.

use crate::events::{Action, Reason};
use std::collections::BTreeSet;

const EVENTS: &str = include_str!("../../docs/events.md");

/// The guarantees of an action, as the table names them. Two when it depends
/// on the case (a sign-in or a refused one).
fn guarantees(action: Action) -> &'static [&'static str] {
    match action {
        // A change: an intent before it and an outcome before its answer.
        Action::KeyCreate
        | Action::KeyRevoke
        | Action::KeyPolicyChange
        | Action::VaultUnlock
        | Action::VaultLock
        | Action::ApprovalGranted
        | Action::ApprovalDenied
        | Action::CredentialCreate
        | Action::CredentialRotateStart
        | Action::CredentialRotateCommit
        | Action::CredentialRotateAbort
        | Action::ApproverEnrol
        | Action::ApproverRemove
        | Action::ApproverUnlocked
        | Action::SshTargetCreate
        | Action::SshTargetChange
        | Action::SshTargetDelete
        | Action::SshExec
        | Action::SshWriteFile
        | Action::SshComposeRecheck => &["written ahead"],
        // By a person, or following from another change.
        Action::GrantRevoked => &["written ahead", "recorded"],
        // One record, no intent.
        Action::SessionExpire
        | Action::SessionDelete
        | Action::ApprovalRequested
        | Action::ApprovalExpired
        | Action::GrantExpired
        | Action::UiLogout
        | Action::Startup
        | Action::Shutdown
        | Action::EventsDropped
        | Action::ApproverLocked
        | Action::JournalOutcomeUnknown => &["recorded"],
        // Recorded when a credential went out, a session was stored, or
        // somebody signed in.
        Action::Forward | Action::SessionCapture | Action::UiLogin => &["recorded", "best effort"],
        Action::CredentialsList
        | Action::AgentAuth
        | Action::AdminAuth
        | Action::MetricsAuth
        | Action::RateLimited
        | Action::RequestRejected
        | Action::KeyList
        | Action::PolicyPreview
        | Action::AuditRead
        | Action::StatusRead
        | Action::OpenapiRead
        | Action::VaultSync
        | Action::UiSessionExpired
        | Action::UiTwoFactorEmailSent
        | Action::NotifyTest
        | Action::SessionUse
        | Action::RotationDue
        | Action::RotationOverdue
        | Action::RotationPending
        | Action::RotationCheck
        | Action::SshTargetLoaded
        | Action::JournalFailed
        | Action::AuditUploadFailed => &["best effort"],
    }
}

/// The rows of "Event by event": the events, the guarantee and the reason.
fn rows() -> Vec<(String, String, String)> {
    let text = EVENTS.replace("\r\n", "\n");
    let start = text.find("### Event by event").expect("the section");
    let section = &text[start..];
    let end = section.find("\n## ").unwrap_or(section.len());
    section[..end]
        .lines()
        .filter(|l| l.starts_with("| `"))
        .map(|l| {
            let cells: Vec<&str> = l.trim_matches('|').split(" | ").map(str::trim).collect();
            assert_eq!(cells.len(), 4, "four columns: {l}");
            (
                cells[0].to_string(),
                cells[2].trim_matches('*').to_lowercase(),
                cells[3].to_string(),
            )
        })
        .collect()
}

#[test]
fn every_event_has_its_guarantee_in_the_table() {
    let rows = rows();
    for action in Action::ALL {
        let name = format!("`{}`", action.as_str());
        let said: BTreeSet<&str> = rows
            .iter()
            .filter(|(events, _, _)| events.contains(&name))
            .map(|(_, guarantee, _)| guarantee.as_str())
            .collect();
        let want: BTreeSet<&str> = guarantees(action).iter().copied().collect();
        assert_eq!(said, want, "docs/events.md, \"Event by event\": {name}");
    }
}

#[test]
fn every_best_effort_row_gives_its_reason() {
    for (events, guarantee, reason) in rows() {
        if guarantee == "best effort" {
            assert!(reason.len() > 20, "no reason for {events}");
        }
    }
}

/// The "Reason codes" table says `event.reason` is always one of its rows.
#[test]
fn the_reason_table_has_every_reason_and_no_other() {
    let text = EVENTS.replace("\r\n", "\n");
    let start = text.find("\n## Reason codes").expect("the section") + 1;
    let section = &text[start..];
    let end = section.find("\n## ").unwrap_or(section.len());
    let said: Vec<&str> = section[..end]
        .lines()
        .filter_map(|l| l.strip_prefix("| `")?.split('`').next())
        .collect();
    let unique: BTreeSet<&str> = said.iter().copied().collect();
    assert_eq!(said.len(), unique.len(), "a reason has two rows");
    let want: BTreeSet<&str> = Reason::ALL.iter().map(|r| r.as_str()).collect();
    assert_eq!(unique, want, "docs/events.md, \"Reason codes\"");
}
