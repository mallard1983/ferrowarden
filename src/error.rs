use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use chrono::{DateTime, FixedOffset, SecondsFormat};
use serde_json::json;
use thiserror::Error;

use crate::vault::model::ManagedProblem;

#[derive(Debug, Error)]
pub enum FerroError {
    // Vault errors
    #[error("Vault is locked")]
    VaultLocked,

    #[error("Vault unlock failed: {0}")]
    UnlockFailed(String),

    #[error("Credential not found: {0}")]
    CredentialNotFound(String),

    #[error("Vault backend is unreachable")]
    VaultUnavailable,

    #[error(
        "Credential name is ambiguous — {0} matches more than one vault item; rename one of them"
    )]
    AmbiguousCredential(String),

    #[error("Credential {name} may not be sent to {host}: {reason}")]
    CredentialHostNotAllowed {
        name: String,
        host: String,
        reason: String,
    },

    // Auth errors
    #[error("Missing or invalid agent API key")]
    Unauthorized,

    #[error("Agent key not found")]
    AgentKeyNotFound,

    // Per-key policy. The credential message is the same whether or not the
    // credential exists, so it cannot be used to probe the vault.
    #[error("Credential {0} is not available to this agent key")]
    CredentialOutOfScope(String),

    #[error("Method {0} is not allowed for this agent key")]
    MethodNotAllowed(String),

    // Proxy errors
    #[error("Forward request failed: {0}")]
    ForwardFailed(String),

    #[error("Invalid target URL: {0}")]
    InvalidTargetUrl(String),

    #[error("Target not allowed: {0}")]
    TargetBlocked(String),

    // A forwarded header that is, or carries, a Ferrowarden credential
    // (docs/security.md, property 9). Stable `code` `forbidden_header`; the
    // text names the header, never its value.
    #[error("Header not allowed: {0}")]
    ForbiddenHeader(String),

    #[error("Target response exceeds the {0}-byte limit")]
    ResponseTooLarge(usize),

    // Placeholder errors
    #[error("Placeholder references an unknown credential or field: {0}")]
    UnknownPlaceholder(String),

    #[error("Malformed placeholder: {0}")]
    MalformedPlaceholder(String),

    #[error("Field {field} of credential {item} is ambiguous: the vault item has more than one field with that name")]
    AmbiguousField { item: String, field: String },

    #[error("Credential {0} was changed in the vault after Ferrowarden last read it (its host binding or its approval setting). Nothing was sent. Ferrowarden is refreshing: send the request again")]
    CredentialChanged(String),

    #[error("Credential {0} has master password re-prompt enabled; it is not available to agents, with or without approval")]
    RepromptRequired(String),

    // Captured-session errors (docs/sessions.md). `UnknownSession` is the one
    // answer for a name that is absent, expired or another key's, so it cannot
    // be used to find out what other keys hold.
    #[error("Session {0} is unknown or expired; log in again")]
    UnknownSession(String),

    #[error("Session {name} may not be sent to {host}: it was captured from another origin")]
    SessionHostNotAllowed { name: String, host: String },

    #[error("Captured sessions are disabled (sessions.enabled = false)")]
    SessionsDisabled,

    // Human approval (docs/approvals.md). Each has a stable `code` in the
    // response body, and `ApprovalPending` carries the approval id.
    //
    // `runs_after` is set when the approval was given **for a later time**
    // ("not before"): the request is not run until then, whatever is asked, so
    // the agent retries after it. RFC 3339, in the configured time zone.
    #[error("{}", approval_pending_text(.id, .runs_after))]
    ApprovalPending {
        id: String,
        runs_after: Option<DateTime<FixedOffset>>,
    },

    // A vault item whose `ferrowarden_windows` cannot be read is unusable
    // (fail closed). The text names the item (or what it is the key of), never
    // a value.
    #[error("{0} has a ferrowarden_windows field that cannot be read, so it cannot be used until the field is fixed in the vault. Nothing was sent")]
    CredentialWindowsInvalid(String),

    // A vault item whose `ferrowarden_redact` cannot be used (it does not
    // read, or a rule is empty, too long, over the count or not a pattern the
    // engine accepts) is unusable: fail closed, as for the windows. The text
    // names the item (or what it is the key of), never a value.
    #[error("{0} has a ferrowarden_redact field that cannot be used, so it cannot be used until the field is fixed in the vault. Nothing was sent")]
    CredentialRedactInvalid(String),

    // Time windows (docs/approvals.md, "Time conditions"): the request is
    // outside a window of something it uses. Nothing ran (before the approval decision nobody was asked; after it, an approver may have been).
    // `by` names what restricts it (an item, a rule or a profile: never a
    // value); `runs_after` is the next time it may run, when one opens within
    // eight days.
    #[error("{}", outside_window_text(.by, .runs_after))]
    OutsideWindow {
        by: String,
        runs_after: Option<DateTime<FixedOffset>>,
    },

    #[error("Approval denied: a human denied this request. Do not retry it; tell your human what was refused.")]
    ApprovalDenied,

    // Deciding: only the admin API and the admin UI reach these.
    #[error("That approval is no longer pending: it was decided, has expired or was cleared. Nothing was changed.")]
    ApprovalNotPending,

    #[error("{}", grant_too_long_text(.max))]
    GrantTooLong { max: u32 },

    #[error("An approval needs an approver's one-time code: send `approver` (the approver's name) and `code` (the six digits from the authenticator app). Nothing was changed.")]
    ApproverCodeRequired,

    #[error("That approver code was not accepted: it is wrong, it has been used, or the approver is not enrolled. Nothing was changed.")]
    ApproverCodeInvalid,

    #[error("Too many wrong approver codes. Try again later. Nothing was changed.")]
    ApproverLocked,

    #[error("There is no such live grant: it was revoked, has expired or was cleared. Nothing was changed.")]
    GrantNotFound,

    #[error("Too many approval requests from this agent key. Wait for the pending ones to be decided or to expire, then retry.")]
    ApprovalLimitReached,

    // Creating credentials (docs/managed-credentials.md). Each has a stable
    // `code` in the response body.
    #[error("Creating and rotating credentials is switched off: no managed collection is configured (vault.managed.collection, or vault.kv.managed_prefix with the KV backend)")]
    CredentialCreateDisabled,

    #[error("This agent key may not create a credential called {0}")]
    CredentialCreateOutOfScope(String),

    #[error("A credential called {0} already exists; choose another name")]
    CredentialExists(String),

    #[error("The managed collection cannot be written to right now: {}", .0.describe())]
    ManagedCollectionUnavailable(ManagedProblem),

    // The vault refused the credentials before doing anything, or the write
    // was never sent: true that nothing was created or changed.
    #[error("The vault refused the write before anything was written; nothing was created or changed. Try again later.")]
    VaultWriteFailed,

    // A timeout, a lost connection or a server error: the write may have been
    // applied, and saying otherwise would be a guess.
    #[error(
        "The write may have been applied: read the credential again (GET /v1/credentials?detail=true) before retrying."
    )]
    VaultWriteUnknown,

    // A create on the KV backend wrote the data and could not (or may not
    // have been able to) write the binding: the secret may exist, unbound.
    #[error("The credential {0} may exist in the KV store, possibly without its binding. A person must look at it and finish it (`ferrowarden_approval` first if approval was asked for, then `ferrowarden_uris`) or delete its metadata before this name can be created again (docs/kv-backend.md).")]
    CredentialCreateUnfinished(String),

    // Rotating credentials (docs/managed-credentials.md). Each has a stable
    // `code` in the response body.
    #[error("This agent key may not rotate a credential called {0}")]
    CredentialRotateOutOfScope(String),

    // One answer for "exists elsewhere" and "does not exist", so that it is
    // not an existence oracle for names outside the key's scope.
    #[error(
        "There is no credential called {0} in the managed collection, so it cannot be rotated"
    )]
    CredentialNotManaged(String),

    #[error("The credential {0} cannot be rotated: only a login with a password and without master password re-prompt can")]
    CredentialNotRotatable(String),

    #[error("A rotation of {0} is already in progress: commit it or abort it first")]
    RotationInProgress(String),

    #[error("No rotation of {0} is pending: start one first")]
    NoRotationPending(String),

    #[error("Someone changed the item in the vault while it was being rotated, or it needs a person to fix it. Nothing was overwritten: re-read the credential and try again.")]
    VaultConflict,

    // The item was deleted from the vault (or is no longer ours to see). Stable
    // code `vault_conflict`: it is a change made by someone else.
    #[error("The password was changed after the rotation started. Nothing was changed: abort the rotation, or ask a person to look at the item.")]
    VaultPasswordChanged,

    #[error("The item no longer exists in the vault. Nothing was changed: re-read the credential (GET /v1/credentials?detail=true).")]
    VaultItemGone,

    #[error("The item was replaced in the vault while the approval was pending. Nothing was written: start the rotation again.")]
    VaultItemReplaced,

    #[error("The pending value of {0} is not the one this request names (the rotation was finished, or replaced, since). Nothing was written: read the credential again (GET /v1/credentials?detail=true) for its current rotation_id.")]
    RotationMismatch(String),

    // A policy save that names the policy it was based on, and the stored
    // policy is no longer that one. Stable code `policy_changed`.
    #[error("This key's policy was changed by someone else after it was read. Nothing was saved: read the current policy and save again.")]
    PolicyChanged,

    // SSH targets (docs/design/ssh-v0.5.0.md). Stable codes
    // `ssh_target_not_found`, `ssh_target_conflict`, `ssh_target_read_only`,
    // `ssh_target_changed`.
    #[error("No SSH target has that name")]
    SshTargetNotFound,

    #[error("SSH target conflict: {0}. Nothing was changed.")]
    SshTargetConflict(String),

    #[error("The SSH target store is busy; try again shortly. Nothing was changed.")]
    SshTargetsBusy,

    #[error("That SSH target is defined in the configuration file ([[ssh.targets]]) and cannot be changed through the API. Change it there. Nothing was changed.")]
    SshTargetReadOnly,

    #[error("The SSH target is no longer the version this change was based on: it was changed, or deleted and made again, after it was read. Nothing was changed: read it again and send the change again.")]
    SshTargetChanged,

    // A command on an SSH target was checked against a version of the target
    // that has since changed or been deleted, before its approval was asked
    // for or while it waited. Stable code `ssh_target_changed` (the code of
    // `SshTargetChanged`, which is the admin API's: both mean "the target is
    // not the version you read").
    #[error("The SSH target changed while the request was being checked; send the request again.")]
    SshTargetSuperseded,

    // A command on an SSH target whose policy this build refuses (a rule or a
    // profile that a fixed list of this build forbids, loaded disabled).
    // Stable code `ssh_target_disabled`, 409. Nothing of the request, and not
    // which rule, is in it: the operator sees that in the target.
    #[error("This SSH target's policy is refused by this version of Ferrowarden; an administrator must change its rules. Nothing was run and nothing was sent to the target.")]
    SshTargetDisabled,

    // The agent key was revoked, or its policy changed, after the request
    // authenticated and before its approval was opened or used (approval
    // lifecycle generations, `approvals::Gens`). Nothing was opened or run.
    // Stable code `key_changed`.
    #[error("The agent key changed while the request was being checked; send the request again.")]
    AgentKeyChanged,

    // The process is stopping, and the request's approval was not decided
    // (and is not open). Nothing was opened, written or run: the request can
    // be sent again once Ferrowarden is back. Stable code `shutting_down`.
    #[error(
        "Ferrowarden is shutting down. Nothing was run; send the request again once it is back."
    )]
    ShuttingDown,

    // The audit journal (#35) could not record the intent of a change that
    // grants or widens access, so the change was refused. Nothing was
    // changed. Stable code `journal_unavailable`.
    #[error("The audit journal could not record this change, so it was refused. Nothing was changed. The journal_failed event and the status say why.")]
    JournalUnavailable,

    // SSH execution (`POST /v1/ssh/exec`, issue #17). Stable codes
    // `ssh_placeholder_in_argv`, `ssh_refused` and `ssh_failed`.
    // The rule engine (#19). Stable codes `ssh_command_forbidden`,
    // `ssh_path_protected`, `protected_container` and `ssh_no_rule`, all 403. None of the messages
    // holds any text of the request's argv: it may hold a secret an agent
    // typed, and a refusal is logged and shown.
    #[error("That command is one Ferrowarden never allows, whatever the rules of the target say ({0}). Nothing was run and nothing was sent to the target.")]
    SshCommandForbidden(&'static str),

    #[error("An argument of the command names a path that the target protects. Nothing was run and nothing was sent to the target.")]
    SshPathProtected,

    // The container gate (#97, layer 1): the command would reach inside
    // Ferrowarden, the vault or a container of their deployment, or its
    // data. Code `protected_container`, 403. Nothing of the request is in it.
    #[error("That command would reach inside a protected container or its data (Ferrowarden, the vault, or the containers of their deployment), which Ferrowarden never allows, whatever the rules of the target say and whatever anyone approves. Nothing was run and nothing was sent to the target.")]
    SshProtectedContainer,

    #[error("No rule of SSH target {0} allows this command: a target allows only what one of its rules names. Ask the operator to add a rule. Nothing was run and nothing was sent to the target.")]
    SshNoRule(String),

    // A request that matches a rule with `bind_file` (#99) when no plan of
    // that file was recorded, or the target that made it has changed. Stable
    // code `ssh_no_plan`, 409. The message names the target and never the
    // path, which is operator text, like the rule.
    #[error("No plan has been recorded for the bind file of this rule of SSH target {0}: run the rule that makes it first. Nothing was run and nothing was sent to the target.")]
    SshNoPlan(String),

    // A write rule on a target whose SSH key is a read key. Stable code
    // `ssh_rule_needs_write_key`, 409. The message names the target and never
    // the key item or the rule.
    #[error("The rule that matched is a write rule, and the key of SSH target {0} is a read key: ask the operator to give the target a write key, or to mark the rule a read rule. Nothing was run and nothing was sent to the target.")]
    SshRuleNeedsWriteKey(String),

    #[error("A {{{{vault:...}}}} placeholder is not allowed in argv: the arguments of a command are visible to ps, to process auditing and to logs on the target. Put the secret in stdin instead. Nothing was run.")]
    SshPlaceholderInArgv,

    // The wrapper on the target ran nothing (`ferrowarden-exec` sent a
    // `refused` frame). `reason` is its fixed code, `message` its text.
    #[error("The target refused to run the command ({reason}): {message}")]
    SshRefused { reason: String, message: String },

    // The run could not be made or finished: no connection, a host key that
    // is not pinned, a user key the server declined, a broken answer.
    #[error("The SSH run failed: {0}")]
    SshFailed(String),

    // `POST /v1/ssh/write-file` (#18, part b). Each has a stable code and
    // names the target, never the path, the template or any value.
    //
    // Ferrowarden's own side: there is no key to sign install tickets with, or
    // the paths a write leaves protected cannot be recorded. Nothing was sent.
    // (An installer that is missing or ends without an answer is not this: it
    // may have written the file, so it is `ssh_write_unknown`.) Code
    // `ssh_write_unavailable`, 503.
    #[error("Writing a file on an SSH target is not available: {0}. Nothing was written and nothing was sent to the target.")]
    SshWriteUnavailable(String),

    // The target has no `write_paths` entry that covers the path. Code
    // `ssh_write_not_allowed`, 403.
    #[error("SSH target {0} does not allow writing a file at that path: a target allows only the directories of its write_paths. Ask the operator to add one. Nothing was written and nothing was sent to the target.")]
    SshWriteNotAllowed(String),

    // The target's key is a read key. Code `ssh_write_needs_write_key`, 409.
    #[error("The key of SSH target {0} is a read key, and a file can only be written through a write target: ask the operator to give the target a write key. Nothing was written and nothing was sent to the target.")]
    SshWriteNeedsWriteKey(String),

    // The host has as many written paths as it may. Code `ssh_write_limit`,
    // 409.
    #[error("{0}. Nothing was written and nothing was sent to the target.")]
    SshWriteLimit(String),

    // The host's installer refused the file; the text is its reason code (a
    // fixed token). Code `ssh_write_refused`, 409. Nothing was written.
    #[error("The host's installer refused the file ({0}). Nothing was written.")]
    SshWriteRefused(String),

    // Whether the file was written is not known: a timeout, a lost
    // connection, no answer, an installer that is missing or that sudo refused,
    // or the installer could not sync it. Code
    // `ssh_write_unknown`, 502. The path is protected all the same.
    #[error("Whether the file was written is not known ({0}): it may have been written. Ferrowarden treats the path as holding a secret either way.")]
    SshWriteUnknown(String),

    // A call of the host's `ferrowarden-compose` that Ferrowarden cannot make:
    // there is no key to sign its ticket with, or the host's protected paths
    // do not fit in a list. Checked before anybody is asked and again after
    // the approval; nothing is sent either way. Code
    // `ssh_compose_unavailable`, 503.
    #[error("Running a Compose project on an SSH target is not available: {0}. Nothing was sent to the target.")]
    SshComposeUnavailable(String),

    // Whether the helper did it is not known: a timeout, a lost connection, or
    // no answer. Code `ssh_compose_unknown`, 502.
    #[error("What ferrowarden-compose did is not known ({0}): the project may have changed. Ask for its status.")]
    SshComposeUnknown(String),

    // A call of the host's `ferrowarden-read` that Ferrowarden cannot make, for
    // the same reasons. Code `ssh_read_unavailable`, 503.
    #[error("Running a root read on an SSH target is not available: {0}. Nothing was sent to the target.")]
    SshReadUnavailable(String),

    // The host's `ferrowarden-read` refused the read. The text is its reason
    // code, one of a fixed list. Code `ssh_read_refused`, 409.
    #[error("The host's ferrowarden-read refused the read ({0}). No command ran.")]
    SshReadRefused(String),

    // Config errors
    #[error("Configuration error: {0}")]
    Config(String),

    // Unlock mode errors — POST /v1/unlock called but mode is file-based
    #[error("Manual unlock endpoint is disabled in file unlock mode")]
    UnlockEndpointDisabled,

    #[error("Invalid request: {0}")]
    InvalidRequest(String),

    #[error("Invalid JSON: {0}")]
    InvalidJson(String),

    // Internal errors
    #[error("Internal error: {0}")]
    Internal(String),
}

/// The text of `approval_pending`.
fn approval_pending_text(id: &str, runs_after: &Option<DateTime<FixedOffset>>) -> String {
    match runs_after {
        None => format!("Approval required: a human has to approve this request. Ask your human to approve approval {id} in the Ferrowarden admin UI, then retry the same request."),
        Some(t) => format!(
            "Approval {id} was given for a later time: this request may not run before {}. Nothing was run. Retry the same request after that time; nobody needs to be asked again.",
            t.to_rfc3339_opts(SecondsFormat::Secs, false)
        ),
    }
}

/// The text of `outside_window`: what restricts the request and when it may
/// run. Never a value.
fn outside_window_text(by: &str, runs_after: &Option<DateTime<FixedOffset>>) -> String {
    match runs_after {
        Some(t) => format!(
            "Outside the time window of {by}: this request may not run now. It may run after {}. Nothing was run.",
            t.to_rfc3339_opts(SecondsFormat::Secs, false)
        ),
        None => format!(
            "Outside the time window of {by}: this request may not run now, and no window opens within the next 8 days. Nothing was run."
        ),
    }
}

/// The text of `grant_too_long`: it names the longest grant this approval may
/// give (the smallest `ferrowarden_approval_max_minutes` among its credentials,
/// at most `approval.max_grant_minutes`). Nothing is cut to fit.
fn grant_too_long_text(max: &u32) -> String {
    let max = *max;
    if max == 0 {
        "That grant is too long: this approval covers one request and has no duration (a credential it covers needs approval for every use). Nothing was changed.".to_string()
    } else {
        format!(
            "That grant is too long: the longest this approval may give is {max} minutes (the smallest cap among its credentials, at most approval.max_grant_minutes). Choose {max} minutes or fewer. Nothing was changed."
        )
    }
}

impl FerroError {
    /// The HTTP status code this error is returned with.
    pub fn status_code(&self) -> StatusCode {
        self.status_and_message().0
    }

    /// The stable code of the approval errors, which carry it in the response
    /// body next to the message (`None` for every other error).
    pub fn approval_code(&self) -> Option<&'static str> {
        match self {
            FerroError::ApprovalPending { .. } => Some("approval_pending"),
            FerroError::ApprovalDenied => Some("approval_denied"),
            FerroError::ApprovalLimitReached => Some("approval_limit_reached"),
            FerroError::OutsideWindow { .. } => Some("outside_window"),
            FerroError::CredentialWindowsInvalid(_) => Some("credential_windows_invalid"),
            FerroError::CredentialRedactInvalid(_) => Some("credential_redact_invalid"),
            FerroError::GrantTooLong { .. } => Some("grant_too_long"),
            FerroError::ApproverCodeRequired => Some("approver_code_required"),
            FerroError::ApproverCodeInvalid => Some("approver_code_invalid"),
            FerroError::ApproverLocked => Some("approver_locked"),
            FerroError::ForbiddenHeader(_) => Some("forbidden_header"),
            _ => None,
        }
    }

    /// The stable code of the errors of creating and rotating a credential
    /// (`None` for every other error).
    pub fn create_code(&self) -> Option<&'static str> {
        match self {
            FerroError::CredentialCreateDisabled => Some("credential_create_disabled"),
            FerroError::CredentialCreateOutOfScope(_) => Some("credential_create_out_of_scope"),
            FerroError::CredentialExists(_) => Some("credential_exists"),
            FerroError::ManagedCollectionUnavailable(_) => Some("managed_collection_unavailable"),
            FerroError::VaultWriteFailed => Some("vault_write_failed"),
            FerroError::VaultWriteUnknown => Some("vault_write_unknown"),
            FerroError::CredentialCreateUnfinished(_) => Some("credential_create_unfinished"),
            FerroError::CredentialRotateOutOfScope(_) => Some("credential_rotate_out_of_scope"),
            FerroError::CredentialNotManaged(_) => Some("credential_not_managed"),
            FerroError::CredentialNotRotatable(_) => Some("credential_not_rotatable"),
            FerroError::RotationInProgress(_) => Some("rotation_in_progress"),
            FerroError::NoRotationPending(_) => Some("no_rotation_pending"),
            FerroError::VaultConflict
            | FerroError::VaultItemGone
            | FerroError::VaultItemReplaced
            | FerroError::VaultPasswordChanged => Some("vault_conflict"),
            FerroError::RotationMismatch(_) => Some("rotation_mismatch"),
            FerroError::PolicyChanged => Some("policy_changed"),
            FerroError::CredentialChanged(_) => Some("credential_changed"),
            FerroError::SshTargetNotFound => Some("ssh_target_not_found"),
            FerroError::SshTargetConflict(_) => Some("ssh_target_conflict"),
            FerroError::SshTargetReadOnly => Some("ssh_target_read_only"),
            FerroError::SshTargetChanged | FerroError::SshTargetSuperseded => {
                Some("ssh_target_changed")
            }
            FerroError::SshTargetDisabled => Some("ssh_target_disabled"),
            FerroError::AgentKeyChanged => Some("key_changed"),
            FerroError::ShuttingDown => Some("shutting_down"),
            FerroError::JournalUnavailable => Some("journal_unavailable"),
            FerroError::SshTargetsBusy => Some("ssh_targets_busy"),
            FerroError::SshCommandForbidden(_) => Some("ssh_command_forbidden"),
            FerroError::SshPathProtected => Some("ssh_path_protected"),
            FerroError::SshProtectedContainer => Some("protected_container"),
            FerroError::SshNoRule(_) => Some("ssh_no_rule"),
            FerroError::SshNoPlan(_) => Some("ssh_no_plan"),
            FerroError::SshRuleNeedsWriteKey(_) => Some("ssh_rule_needs_write_key"),
            FerroError::SshPlaceholderInArgv => Some("ssh_placeholder_in_argv"),
            FerroError::SshWriteUnavailable(_) => Some("ssh_write_unavailable"),
            FerroError::SshWriteNotAllowed(_) => Some("ssh_write_not_allowed"),
            FerroError::SshWriteNeedsWriteKey(_) => Some("ssh_write_needs_write_key"),
            FerroError::SshWriteLimit(_) => Some("ssh_write_limit"),
            FerroError::SshWriteRefused(_) => Some("ssh_write_refused"),
            FerroError::SshWriteUnknown(_) => Some("ssh_write_unknown"),
            FerroError::SshComposeUnavailable(_) => Some("ssh_compose_unavailable"),
            FerroError::SshComposeUnknown(_) => Some("ssh_compose_unknown"),
            FerroError::SshReadUnavailable(_) => Some("ssh_read_unavailable"),
            FerroError::SshReadRefused(_) => Some("ssh_read_refused"),
            FerroError::SshRefused { .. } => Some("ssh_refused"),
            FerroError::SshFailed(_) => Some("ssh_failed"),
            _ => None,
        }
    }

    fn status_and_message(&self) -> (StatusCode, String) {
        match self {
            FerroError::VaultLocked => (StatusCode::SERVICE_UNAVAILABLE, self.to_string()),
            FerroError::UnlockFailed(_) => (StatusCode::UNAUTHORIZED, self.to_string()),
            FerroError::CredentialNotFound(_) => (StatusCode::NOT_FOUND, self.to_string()),
            FerroError::VaultUnavailable
            | FerroError::SshTargetsBusy
            | FerroError::SshWriteUnavailable(_)
            | FerroError::SshComposeUnavailable(_)
            | FerroError::SshReadUnavailable(_)
            | FerroError::ShuttingDown
            | FerroError::JournalUnavailable => (StatusCode::SERVICE_UNAVAILABLE, self.to_string()),
            FerroError::AmbiguousCredential(_) => (StatusCode::CONFLICT, self.to_string()),
            FerroError::CredentialHostNotAllowed { .. } => {
                (StatusCode::FORBIDDEN, self.to_string())
            }
            FerroError::TargetBlocked(_) => (StatusCode::FORBIDDEN, self.to_string()),
            FerroError::ForbiddenHeader(_) => (StatusCode::BAD_REQUEST, self.to_string()),
            FerroError::ResponseTooLarge(_) => (StatusCode::BAD_GATEWAY, self.to_string()),
            FerroError::Unauthorized => (StatusCode::UNAUTHORIZED, self.to_string()),
            FerroError::AgentKeyNotFound | FerroError::SshTargetNotFound => {
                (StatusCode::NOT_FOUND, self.to_string())
            }
            FerroError::CredentialOutOfScope(_)
            | FerroError::MethodNotAllowed(_)
            | FerroError::SshCommandForbidden(_)
            | FerroError::SshPathProtected
            | FerroError::SshProtectedContainer
            | FerroError::SshWriteNotAllowed(_)
            | FerroError::SshNoRule(_) => (StatusCode::FORBIDDEN, self.to_string()),
            FerroError::ForwardFailed(_) => (StatusCode::BAD_GATEWAY, self.to_string()),
            FerroError::InvalidTargetUrl(_) => (StatusCode::BAD_REQUEST, self.to_string()),
            FerroError::UnknownPlaceholder(_)
            | FerroError::MalformedPlaceholder(_)
            | FerroError::SshPlaceholderInArgv
            | FerroError::UnknownSession(_) => (StatusCode::UNPROCESSABLE_ENTITY, self.to_string()),
            // 501: the server does not (yet) do this at all, whatever the
            // key or the request. Not a 403, which would invite a retry with
            // another key or another target.
            FerroError::SshRefused { reason, .. } => (
                match reason.as_str() {
                    // The target is busy or not settled: try again later.
                    "target_busy" | "unsettled" => StatusCode::CONFLICT,
                    // A rule of the wrapper said no.
                    "protected_container" | "uid0" => StatusCode::FORBIDDEN,
                    // Anything else is a failure of the exchange, not of the
                    // agent: `bad_request` (a request the wrapper could not
                    // read), `host_not_prepared`, `unsupported_os`,
                    // `program_not_found`, `exec_failed`, `cwd_unavailable`
                    // (docs/ferrowarden-exec.md), and any reason a newer
                    // wrapper adds.
                    _ => StatusCode::BAD_GATEWAY,
                },
                self.to_string(),
            ),
            FerroError::SshFailed(_)
            | FerroError::SshWriteUnknown(_)
            | FerroError::SshComposeUnknown(_) => (StatusCode::BAD_GATEWAY, self.to_string()),
            FerroError::SessionHostNotAllowed { .. } => (StatusCode::FORBIDDEN, self.to_string()),
            FerroError::SessionsDisabled => (StatusCode::BAD_REQUEST, self.to_string()),
            FerroError::ApprovalPending { .. } | FerroError::ApprovalDenied => {
                (StatusCode::FORBIDDEN, self.to_string())
            }
            FerroError::ApprovalLimitReached => (StatusCode::TOO_MANY_REQUESTS, self.to_string()),
            FerroError::ApprovalNotPending => (StatusCode::CONFLICT, self.to_string()),
            FerroError::GrantTooLong { .. } => (StatusCode::BAD_REQUEST, self.to_string()),
            FerroError::ApproverCodeRequired => (StatusCode::BAD_REQUEST, self.to_string()),
            FerroError::ApproverCodeInvalid => (StatusCode::FORBIDDEN, self.to_string()),
            FerroError::ApproverLocked => (StatusCode::TOO_MANY_REQUESTS, self.to_string()),
            FerroError::GrantNotFound => (StatusCode::NOT_FOUND, self.to_string()),
            FerroError::AmbiguousField { .. } | FerroError::CredentialChanged(_) => {
                (StatusCode::CONFLICT, self.to_string())
            }
            FerroError::RepromptRequired(_)
            | FerroError::CredentialWindowsInvalid(_)
            | FerroError::CredentialRedactInvalid(_) => (StatusCode::FORBIDDEN, self.to_string()),
            FerroError::CredentialCreateDisabled | FerroError::CredentialCreateOutOfScope(_) => {
                (StatusCode::FORBIDDEN, self.to_string())
            }
            FerroError::CredentialExists(_) => (StatusCode::CONFLICT, self.to_string()),
            FerroError::ManagedCollectionUnavailable(_) => {
                (StatusCode::SERVICE_UNAVAILABLE, self.to_string())
            }
            FerroError::VaultWriteFailed
            | FerroError::VaultWriteUnknown
            | FerroError::CredentialCreateUnfinished(_) => {
                (StatusCode::BAD_GATEWAY, self.to_string())
            }
            FerroError::CredentialRotateOutOfScope(_) | FerroError::CredentialNotManaged(_) => {
                (StatusCode::FORBIDDEN, self.to_string())
            }
            FerroError::CredentialNotRotatable(_) => {
                (StatusCode::UNPROCESSABLE_ENTITY, self.to_string())
            }
            FerroError::RotationInProgress(_)
            | FerroError::NoRotationPending(_)
            | FerroError::VaultConflict
            | FerroError::VaultItemGone
            | FerroError::VaultItemReplaced
            | FerroError::VaultPasswordChanged
            | FerroError::RotationMismatch(_)
            | FerroError::PolicyChanged
            | FerroError::SshTargetConflict(_)
            | FerroError::SshTargetReadOnly
            | FerroError::SshTargetChanged
            | FerroError::SshTargetSuperseded
            | FerroError::SshTargetDisabled
            | FerroError::SshNoPlan(_)
            | FerroError::SshRuleNeedsWriteKey(_)
            | FerroError::SshWriteNeedsWriteKey(_)
            | FerroError::SshWriteLimit(_)
            | FerroError::SshWriteRefused(_)
            | FerroError::SshReadRefused(_)
            | FerroError::OutsideWindow { .. }
            | FerroError::AgentKeyChanged => (StatusCode::CONFLICT, self.to_string()),
            FerroError::Config(_) => (StatusCode::INTERNAL_SERVER_ERROR, self.to_string()),
            FerroError::UnlockEndpointDisabled => (StatusCode::NOT_FOUND, self.to_string()),
            FerroError::InvalidRequest(_) => (StatusCode::BAD_REQUEST, self.to_string()),
            FerroError::InvalidJson(_) => (StatusCode::BAD_REQUEST, self.to_string()),
            FerroError::Internal(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Internal server error".to_string(),
            ),
        }
    }
}

// Map FerroError to HTTP responses. Credential values are never included in
// error responses — only the error category and a safe message.
impl IntoResponse for FerroError {
    fn into_response(self) -> Response {
        let (status, message) = self.status_and_message();
        let mut body = json!({ "error": message });
        if let Some(code) = self.approval_code().or_else(|| self.create_code()) {
            body["code"] = json!(code);
        }
        if let FerroError::ManagedCollectionUnavailable(problem) = &self {
            body["reason"] = json!(problem.code());
        }
        if let FerroError::SshRefused { reason, .. } = &self {
            body["reason"] = json!(reason);
        }
        if let FerroError::ApprovalPending { id, runs_after } = &self {
            body["approval_id"] = json!(id);
            if let Some(t) = runs_after {
                body["runs_after"] = json!(t.to_rfc3339_opts(SecondsFormat::Secs, false));
            }
        }
        if let FerroError::OutsideWindow {
            runs_after: Some(t),
            ..
        } = &self
        {
            body["runs_after"] = json!(t.to_rfc3339_opts(SecondsFormat::Secs, false));
        }
        (status, Json(body)).into_response()
    }
}

pub type FerroResult<T> = Result<T, FerroError>;
