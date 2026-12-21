//! Deciding approvals: approve, deny, and end a grant early.
//!
//! The admin API handlers below and the admin web UI call the same three
//! functions, so validation, the one-decision-wins rule and the events behave
//! identically whichever door the operator came through. They are the **only**
//! code that decides, and no agent route reaches them: the agent API has no
//! decision route, the admin routes need the admin key (which an agent key is
//! not), and the UI needs a signed-in session and a recent sign-in.
//!
//! Nothing here reads a credential value. Events carry the key, the
//! credential names, the host, the approver and the ids.

use axum::{
    extract::{Path, State},
    http::HeaderMap,
    Json,
};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

use crate::api::admin::authenticate_admin;
use crate::api::key_service::{Caller, Via};
use crate::api::strict_json::OptionalStrictJson;
use crate::approvals::{self, GrantView, PendingView};
use crate::error::{FerroError, FerroResult};
use crate::events::{emit_rejected, Action, SecurityEvent};
use crate::journal::{Effect, Op};
use crate::middleware::request_context::RequestContext;
use crate::state::AppState;

/// The approver recorded for a decision made with the admin key.
pub const API_APPROVER: &str = "admin_api";

fn rfc3339(t: chrono::DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// Check the length of a grant against the longest this approval may give,
/// `max` minutes (the smallest `ferrowarden_approval_max_minutes` among its
/// credentials, at most `approval.max_grant_minutes`: `PendingView::max_minutes`).
/// Nothing is cut to fit: zero is [`FerroError::InvalidRequest`], and a length
/// above `max` is [`FerroError::GrantTooLong`], which names `max`.
pub fn check_minutes(max: u32, minutes: u64) -> FerroResult<u32> {
    if minutes == 0 {
        return Err(FerroError::InvalidRequest(format!(
            "`minutes` must be a whole number from 1 to {max}"
        )));
    }
    match u32::try_from(minutes) {
        Ok(m) if m <= max => Ok(m),
        _ => Err(FerroError::GrantTooLong { max }),
    }
}

/// The "not before" of a decision made now: `None` when none was chosen (or
/// it is no later than now), else the time. Refused, with a message that says
/// why, when it is more than 24 hours ahead or more than a minute in the past
/// (`crate::windows::check_not_before`).
pub fn check_not_before(
    not_before: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> FerroResult<Option<DateTime<Utc>>> {
    match not_before {
        None => Ok(None),
        Some(nb) => crate::windows::check_not_before(nb, now).map_err(FerroError::InvalidRequest),
    }
}

/// Read the `not_before` of a request body: an RFC 3339 time with its offset.
pub fn parse_not_before(text: &str) -> FerroResult<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(text)
        .map(|t| t.with_timezone(&Utc))
        .map_err(|_| {
            FerroError::InvalidRequest(
                "`not_before` must be an RFC 3339 time with its offset, such as 2026-12-14T02:30:00-06:00"
                    .to_string(),
            )
        })
}

/// The store's refusal to approve, as the error the caller sees.
fn approve_error(e: approvals::ApproveError) -> FerroError {
    match e {
        approvals::ApproveError::NotPending => FerroError::ApprovalNotPending,
        approvals::ApproveError::TooLong { max } => FerroError::GrantTooLong { max },
    }
}

// ── The decisions ─────────────────────────────────────────────────────────────

/// The pending approval `id`, as it is before the decision (none: it is not
/// open, and the decision is refused without a journal record).
fn pending_before(state: &AppState, id: &str) -> Option<PendingView> {
    if approvals::valid_id(id) {
        state.approvals.get(id, Utc::now())
    } else {
        None
    }
}

/// Write the intent of a decision, when there is an event for one (none: the
/// decision is refused before it starts, and nothing is written). `Err`: the
/// decision widens access and the journal cannot be written.
async fn open_op(
    state: &AppState,
    effect: Effect,
    intent: Option<SecurityEvent>,
) -> FerroResult<Option<Op>> {
    match intent {
        Some(event) => state.journal.intent(effect, &event).await.map(Some),
        None => Ok(None),
    }
}

/// The intent of an approval of `pending`, as far as it is known before the
/// decision.
fn approve_intent(
    caller: Caller<'_>,
    pending: &PendingView,
    approver: &str,
    minutes: Option<u32>,
) -> SecurityEvent {
    let mut event = caller
        .event(Action::ApprovalGranted)
        .key_named(&pending.key_id, &pending.key_name)
        .credentials(pending.item_names())
        .detail("kind", pending.kind.as_str())
        .detail("approval_id", pending.id.as_str())
        .detail("host", pending.host.as_str())
        .detail_str("approver", approver);
    if let Some(m) = minutes {
        event = event.detail("minutes", m);
    }
    event
}

/// Approve the pending approval `id` for `minutes` (already checked with
/// [`check_minutes`]), from `not_before` when one was chosen (already checked
/// with [`check_not_before`]: the grant's minutes count from it). Creates the
/// grant, wakes the held requests and emits `approval_granted`. A second
/// decision on the same approval is [`FerroError::ApprovalNotPending`] and
/// changes nothing.
pub async fn approve(
    state: &AppState,
    caller: Caller<'_>,
    id: &str,
    minutes: u32,
    not_before: Option<DateTime<Utc>>,
    approver: &str,
) -> FerroResult<(PendingView, GrantView)> {
    // The intent, before the grant exists: approving is access.
    let intent =
        pending_before(state, id).map(|p| approve_intent(caller, &p, approver, Some(minutes)));
    let (op, result) = match open_op(state, Effect::Widens, intent).await {
        Ok(op) => (
            op,
            approve_inner(state, id, minutes, not_before, &decider(caller, approver)),
        ),
        Err(e) => (None, Err(e)),
    };
    match &result {
        Ok((pending, grant)) => {
            let mut event = caller
                .event(Action::ApprovalGranted)
                .status(200)
                .key_named(&pending.key_id, &pending.key_name)
                .credentials(pending.item_names())
                .detail("kind", pending.kind.as_str())
                .detail("approval_id", pending.id.as_str())
                .detail("grant_id", grant.id.as_str())
                .detail("item_ids", grant.item_ids.clone())
                .detail("host", pending.host.as_str())
                .detail_str("approver", approver)
                .detail("minutes", minutes)
                // The most this approval could give: the smallest cap among
                // its credentials, and the credential that set it.
                .detail("max_minutes", pending.max_minutes)
                .detail(
                    "max_minutes_credential",
                    pending.max_item.clone().map_or(Value::Null, Value::from),
                )
                .detail("grant_expires_at", rfc3339(grant.expires));
            // The time it was approved for, only when the approver chose one.
            if let Some(nb) = grant.not_before {
                event = event.detail("not_before", rfc3339(nb));
            }
            state.journal.finish(op, &event).await;
            state.events.emit(event);
        }
        Err(e) => {
            let event = caller
                .event(Action::ApprovalGranted)
                .failed_with(e)
                .status(e.status_code().as_u16())
                .detail_str("approver", approver);
            state.journal.finish(op, &event).await;
            state.events.emit(event);
        }
    }
    result
}

/// Who is deciding and through which door, for the store to keep with the
/// decision.
fn decider<'a>(caller: Caller<'_>, approver: &'a str) -> approvals::Decider<'a> {
    approvals::Decider {
        approver,
        via: caller.via.as_str(),
    }
}

fn approve_inner(
    state: &AppState,
    id: &str,
    minutes: u32,
    not_before: Option<DateTime<Utc>>,
    by: &approvals::Decider<'_>,
) -> FerroResult<(PendingView, GrantView)> {
    if !approvals::valid_id(id) {
        return Err(FerroError::ApprovalNotPending);
    }
    let grant_id = approvals::new_id()
        .ok_or_else(|| FerroError::Internal("no random id for a grant".to_string()))?;
    state
        .approvals
        .approve_not_before(id, grant_id, minutes, not_before, by, Utc::now())
        .map_err(approve_error)
}

/// Approve the pending **create**, **rotate**, **card use** or **every-use
/// forward** approval `id` (a forward with a credential whose cap is `0`):
/// exactly one operation, the one it was opened for, may proceed. There is no
/// duration and no grant: the approval is used up by the first request that
/// matches it (the held one, or a retry within `approval.pending_ttl_secs`).
/// Wakes the held requests and emits `approval_granted` with `kind` `create`,
/// `rotate`, `card_use` or `forward` (with `one_shot` true and `max_minutes`
/// 0).
pub async fn approve_create(
    state: &AppState,
    caller: Caller<'_>,
    id: &str,
    not_before: Option<DateTime<Utc>>,
    approver: &str,
) -> FerroResult<PendingView> {
    let ttl = Duration::from_secs(state.config.approval.pending_ttl_secs);
    // The intent, before the approval is given: approving is access.
    let intent = pending_before(state, id).map(|p| approve_intent(caller, &p, approver, None));
    let (op, result) = match open_op(state, Effect::Widens, intent).await {
        Ok(op) => (
            op,
            if approvals::valid_id(id) {
                state
                    .approvals
                    .approve_create_not_before(
                        id,
                        ttl,
                        not_before,
                        &decider(caller, approver),
                        Utc::now(),
                    )
                    .map_err(|_| FerroError::ApprovalNotPending)
            } else {
                Err(FerroError::ApprovalNotPending)
            },
        ),
        Err(e) => (None, Err(e)),
    };
    match &result {
        Ok(pending) => {
            let mut event = caller
                .event(Action::ApprovalGranted)
                .status(200)
                .key_named(&pending.key_id, &pending.key_name)
                .credentials(pending.item_names())
                .detail("kind", pending.kind.as_str())
                .detail("approval_id", pending.id.as_str())
                .detail("one_shot", true)
                .detail("max_minutes", 0)
                .detail(
                    "max_minutes_credential",
                    pending.max_item.clone().map_or(Value::Null, Value::from),
                )
                .detail_str("approver", approver);
            // The time it was approved for, only when the approver chose one.
            if let Some(nb) = pending.not_before {
                event = event.detail("not_before", rfc3339(nb));
            }
            // An SSH one-shot names its target, as an SSH grant's approval
            // does (`host` is the target's name).
            if pending.ssh.is_some() {
                event = event.detail("host", pending.host.as_str());
            }
            state.journal.finish(op, &event).await;
            state.events.emit(event);
        }
        Err(e) => {
            let event = caller
                .event(Action::ApprovalGranted)
                .failed_with(e)
                .status(e.status_code().as_u16())
                .detail_str("approver", approver);
            state.journal.finish(op, &event).await;
            state.events.emit(event);
        }
    }
    result
}

/// Deny the pending approval `id`: its credentials are refused for the key
/// and origin for `approval.pending_ttl_secs` (a create: that one operation).
/// Emits `approval_denied`.
pub async fn deny(
    state: &AppState,
    caller: Caller<'_>,
    id: &str,
    approver: &str,
) -> FerroResult<PendingView> {
    let ttl = Duration::from_secs(state.config.approval.pending_ttl_secs);
    // The intent. A denial only takes access away: it is made whatever the
    // journal does.
    let intent = pending_before(state, id).map(|p| {
        caller
            .event(Action::ApprovalDenied)
            .key_named(&p.key_id, &p.key_name)
            .credentials(p.item_names())
            .detail("kind", p.kind.as_str())
            .detail("approval_id", p.id.as_str())
            .detail("host", p.host.as_str())
            .detail_str("approver", approver)
    });
    let op = open_op(state, Effect::Reduces, intent).await.ok().flatten();
    let result = if approvals::valid_id(id) {
        state
            .approvals
            .deny(id, ttl, Utc::now())
            .map_err(|_| FerroError::ApprovalNotPending)
    } else {
        Err(FerroError::ApprovalNotPending)
    };
    let event = match &result {
        Ok(pending) => caller
            .event(Action::ApprovalDenied)
            .status(200)
            .key_named(&pending.key_id, &pending.key_name)
            .credentials(pending.item_names())
            .detail("kind", pending.kind.as_str())
            .detail("approval_id", pending.id.as_str())
            .detail("host", pending.host.as_str())
            .detail_str("approver", approver),
        Err(e) => caller
            .event(Action::ApprovalDenied)
            .failed_with(e)
            .status(e.status_code().as_u16())
            .detail_str("approver", approver),
    };
    state.journal.finish(op, &event).await;
    state.events.emit(event);
    result
}

/// End a live grant early. Emits `grant_revoked`. The next request that needs
/// the credential asks again.
pub async fn revoke_grant(
    state: &AppState,
    caller: Caller<'_>,
    id: &str,
    approver: &str,
) -> FerroResult<GrantView> {
    // The intent. Ending a grant only takes access away: it is made whatever
    // the journal does.
    let intent = approvals::valid_id(id).then(|| {
        caller
            .event(Action::GrantRevoked)
            .detail("grant_id", id)
            .detail_str("approver", approver)
    });
    let op = open_op(state, Effect::Reduces, intent).await.ok().flatten();
    let result = if approvals::valid_id(id) {
        state
            .approvals
            .revoke_grant(id, Utc::now())
            .map_err(|_| FerroError::GrantNotFound)
    } else {
        Err(FerroError::GrantNotFound)
    };
    let event = match &result {
        Ok(grant) => caller
            .event(Action::GrantRevoked)
            .status(200)
            .key_named(&grant.key_id, &grant.key_name)
            .credentials(&grant.items)
            .detail("item_ids", grant.item_ids.clone())
            .detail("grant_id", grant.id.as_str())
            .detail("approval_id", grant.approval_id.as_str())
            .detail("host", grant.host.as_str())
            .detail_str("approver", approver),
        Err(e) => caller
            .event(Action::GrantRevoked)
            .failed_with(e)
            .status(e.status_code().as_u16())
            .detail_str("approver", approver),
    };
    state.journal.finish(op, &event).await;
    state.events.emit(event);
    result
}

// ── The admin API ─────────────────────────────────────────────────────────────

/// The body of `POST /v1/admin/approvals/{id}/approve`: a JSON object with
/// the approver's name and one-time code (`approver`, `code`), which **every**
/// approval needs, and, for a forward, `minutes`. `minutes` is required to
/// approve a **forward** (it is the length of the grant, at most the
/// approval's `max_minutes`) and refused for a **create**, **rotate** or
/// **card use**, which allow one operation once and have no duration. A
/// forward whose `max_minutes` is `0` (a credential it covers needs approval
/// for every use) takes no `minutes`, or `0`. `null` is refused, like
/// everywhere in the API. The code is wiped when the body is dropped, and
/// `Debug` shows neither field.
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApproveBody {
    #[serde(default, deserialize_with = "crate::policy::some_not_null")]
    pub minutes: Option<u64>,
    /// "Not before": an RFC 3339 time, at most 24 hours ahead. Forwards and
    /// SSH commands only.
    #[serde(default, deserialize_with = "crate::policy::some_not_null")]
    pub not_before: Option<String>,
    #[serde(default, deserialize_with = "crate::policy::some_not_null")]
    pub approver: Option<String>,
    #[serde(default, deserialize_with = "crate::policy::some_not_null")]
    pub code: Option<Zeroizing<String>>,
}

impl std::fmt::Debug for ApproveBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApproveBody")
            .field("minutes", &self.minutes)
            .field("not_before", &self.not_before)
            .finish_non_exhaustive()
    }
}

// ── The approver's code ───────────────────────────────────────────────────────

/// Why a code was refused, beyond the error the caller sees.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Refusal {
    /// Nothing more to say (a wrong code, or no refusal).
    None,
    /// This wrong code was the one that locked the approver.
    JustLocked,
    /// The approver was locked already: the code was not checked.
    Locked,
}

/// Check an approver's one-time code for a decision on approval `id`, and use
/// it up. The admin API and the page behind a notification link both call
/// this before they decide anything; the admin UI does not (its approver is
/// the signed-in account).
///
/// The lockout of wrong codes (the same limits as the sign-in: 5 per client
/// address and 10 in all, in 15 minutes) is checked first and counts every
/// failure; the lock is held while the code is checked, so a burst of requests
/// cannot all pass the check before the first failure is counted. Nothing is
/// said that tells whether the approver exists. A failure is an
/// `approval_granted` event (outcome failure) naming the approval and the
/// name that was given, if it can be one; never the code.
pub async fn verify_approver_code(
    state: &AppState,
    caller: Caller<'_>,
    id: &str,
    name: &str,
    code: &str,
) -> FerroResult<()> {
    let ip = caller.ctx.client_ip;
    let now = std::time::Instant::now();
    let (lockouts, approvers) = (state.approver_lockouts.clone(), state.approvers.clone());
    let (name_owned, code_owned) = (name.to_string(), Zeroizing::new(code.to_string()));
    // The file-backed store is read and written under a file lock: off the
    // async workers. The lockout is held throughout, as before.
    let checked = tokio::task::spawn_blocking(move || {
        let mut lockouts = lockouts.lock().unwrap_or_else(|e| e.into_inner());
        if lockouts.check_password(ip, now).is_err() {
            (Err(FerroError::ApproverLocked), Refusal::None)
        } else {
            match approvers.verify(&name_owned, &code_owned, crate::approvers::unix_now()) {
                Ok(()) => {
                    lockouts.record_success(ip);
                    (Ok(()), Refusal::None)
                }
                Err(crate::approvers::VerifyError::Unavailable) => {
                    // Not a wrong code: nothing is counted, nothing accepted.
                    tracing::error!("the approver store could not be read or written");
                    (
                        Err(FerroError::Internal(
                            "the approver store is not available".to_string(),
                        )),
                        Refusal::None,
                    )
                }
                // A locked approver, and the code that locks one, are
                // answered like any wrong code: a guesser learns nothing.
                Err(e) => {
                    lockouts.record_failure(ip, now);
                    (
                        Err(FerroError::ApproverCodeInvalid),
                        match e {
                            crate::approvers::VerifyError::JustLocked => Refusal::JustLocked,
                            crate::approvers::VerifyError::Locked => Refusal::Locked,
                            _ => Refusal::None,
                        },
                    )
                }
            }
        }
    })
    .await;
    let (result, refusal) = checked.unwrap_or_else(|_| {
        (
            Err(FerroError::Internal(
                "the approver check did not finish".to_string(),
            )),
            Refusal::None,
        )
    });
    if refusal == Refusal::JustLocked {
        // The one event that says an approver now refuses every code until a
        // person resets it or enrols it again.
        tracing::warn!("an approver was locked after repeated wrong codes");
        let event = caller
            .event(Action::ApproverLocked)
            .status(403)
            .detail_str("approver", crate::approvers::name_for_event(name))
            .detail("failed_codes", crate::approvers::MAX_FAILED_CODES)
            .detail(
                "window_days",
                crate::approvers::FAILURE_WINDOW_SECS / 86_400,
            );
        // The lock is saved: a record of it, best effort (a failure is
        // counted and alarmed by the journal itself).
        state.journal.record_reduced(&event).await;
        state.events.emit(event);
    }
    if let Err(e) = &result {
        let mut event = caller
            .event(Action::ApprovalGranted)
            .failed_with(e)
            .status(e.status_code().as_u16())
            .detail_str("approver", crate::approvers::name_for_event(name));
        if refusal == Refusal::Locked {
            // The code was not checked: the approver was locked already.
            // The caller is told what it is told for a wrong code; the
            // event says why, so that a lock is visible in the log of
            // refusals even if the event that made it was lost.
            event = event.detail_str("approver_state", "locked");
        }
        if approvals::valid_id(id) {
            event = event.detail("approval_id", id);
        }
        state.events.emit(event);
    }
    result
}

/// At start: say, in a warning and one `approver_locked` event for each, which
/// approvers are locked already, so that a lock is visible even if the event
/// that made it was lost (a restart, a sink that was down). Returns how many.
/// If the approver store cannot be read or written (listing it can save a
/// pruned history), that is logged as an error, not reported as no locks.
pub fn report_locked_at_startup(state: &AppState) -> usize {
    report_locked(state, state.approvers.locked_names())
}

/// [`report_locked_at_startup`] for a listing already made.
pub(crate) fn report_locked(state: &AppState, listed: std::io::Result<Vec<String>>) -> usize {
    let names = match listed {
        Ok(names) => names,
        Err(e) => {
            tracing::error!(
                error = %e,
                "could not list the approvers at start, so locked approvers are not reported; a locked approver still refuses every code"
            );
            return 0;
        }
    };
    for name in &names {
        tracing::warn!(
            approver = crate::approvers::name_for_event(name),
            "an approver is locked by wrong codes (reset the lock in the admin UI, or run `ferrowarden approver unlock NAME` in the container)"
        );
        state.events.emit(
            SecurityEvent::new(Action::ApproverLocked)
                .detail_str("approver", crate::approvers::name_for_event(name))
                .detail("failed_codes", crate::approvers::MAX_FAILED_CODES)
                .detail(
                    "window_days",
                    crate::approvers::FAILURE_WINDOW_SECS / 86_400,
                )
                .detail("found_at_startup", true),
        );
    }
    names.len()
}

/// GET /v1/admin/approvals
///
/// The pending approvals and the live grants. Admin auth required.
pub async fn list_approvals(
    State(state): State<Arc<AppState>>,
    ctx: RequestContext,
    headers: HeaderMap,
) -> FerroResult<Json<Value>> {
    authenticate_admin(&state, &ctx, &headers, "/v1/admin/approvals")?;
    let (pending, grants) = state.approvals.list(Utc::now());
    Ok(Json(json!({
        "pending": pending.iter().map(PendingView::to_json).collect::<Vec<_>>(),
        "grants": grants.iter().map(GrantView::to_json).collect::<Vec<_>>(),
    })))
}

/// POST /v1/admin/approvals/{id}/approve
///
/// Approve a pending approval. **Every kind needs an approver's code**: the
/// body carries `approver` (the approver's name) and `code` (the six digits
/// from their authenticator app) next to what the kind takes, and the admin
/// key alone approves nothing. Without them the answer is `400`
/// `approver_code_required`; a wrong, used or unknown one is `403`
/// `approver_code_invalid` (the same answer whichever it is) and counts
/// towards the lockout, whose limit is `429` `approver_locked`. With no
/// approver enrolled nothing is accepted. The body depends on the `kind`:
///
/// * `forward`: `{ "minutes": N, ... }`. Creates a grant for `minutes`; held
///   requests proceed at once, and a request retried within the grant passes.
///   `minutes` may be up to the approval's `max_minutes` (the smallest
///   `ferrowarden_approval_max_minutes` among its credentials, at most
///   `approval.max_grant_minutes`); a longer one is `400 grant_too_long`,
///   which names the maximum, and nothing is cut to fit. The answer is
///   `{ "status": "approved", "kind": "forward", "minutes": N, "max_minutes":
///   M, "grant": {...} }`.
/// * `forward` with `max_minutes` 0 (**every use** needs approval): no
///   `minutes`, or `{"minutes": 0}`. Allows exactly the held request, plus one
///   identical retry if it was not held; no grant is made, and the answer is
///   `{ "status": "approved", "kind": "forward", "one_shot": true,
///   "max_minutes": 0 }`. Any `minutes` above 0 is `400 grant_too_long`.
/// * `ssh_exec`: a **one-shot** (a write rule, or a credential whose cap is
///   `0`) is approved like a forward with `max_minutes` 0: no `minutes`, or
///   `0`; it allows exactly the held command, once, and the answer is
///   `{ "status": "approved", "kind": "ssh_exec", "one_shot": true,
///   "max_minutes": 0 }`. Any other `ssh_exec` approval is approved like a
///   forward: `minutes` up to `max_minutes`, a grant for this key, these
///   credentials, this target and this profile, and the answer has `"kind":
///   "ssh_exec"`. The command runs once it passes the gate, which uses a
///   one-shot approval up; a timed grant is not used up and covers later
///   matching requests.
/// * `create`, `rotate` and `card_use`: no `minutes`. Allows exactly one
///   operation, once (for a card: this one request, as the agent sent it);
///   there is no duration, and a `minutes` is refused (`400`). The answer is
///   `{ "status": "approved", "kind": "create" }` (or `"rotate"`,
///   `"card_use"`).
///
/// The code is checked after the body is, and used up only when everything
/// else about the request is right, so a mistyped length costs no code. The
/// approver recorded is the name of the approver whose code was accepted.
/// Admin auth required.
pub async fn approve_approval(
    State(state): State<Arc<AppState>>,
    ctx: RequestContext,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Result<OptionalStrictJson<ApproveBody>, FerroError>,
) -> FerroResult<Json<Value>> {
    const ENDPOINT: &str = "/v1/admin/approvals/{id}/approve";
    authenticate_admin(&state, &ctx, &headers, ENDPOINT)?;
    let caller = Caller {
        ctx: &ctx,
        via: Via::Api,
    };
    // The kind decides what the body may be. An approval that is not open
    // takes the ordinary 409 path below, whatever was sent.
    let open = if approvals::valid_id(&id) {
        state.approvals.get(&id, Utc::now())
    } else {
        None
    };
    let kind = open.as_ref().map(|v| v.kind);
    let reject = |e: FerroError| {
        emit_rejected(&state.events, &ctx, None, ENDPOINT, &e);
        e
    };
    let OptionalStrictJson(body) = body.map_err(reject)?;
    // No approver or no code: nothing else is looked at.
    let (Some(approver), Some(code)) = (body.approver.as_deref(), body.code.as_deref()) else {
        return Err(reject(FerroError::ApproverCodeRequired));
    };
    // "Not before": a forward, a card use or an SSH command may be approved
    // for a later time; creating or rotating a credential may not. Checked
    // with the rest of the body, before the code is used.
    let not_before = match body.not_before.as_deref() {
        None => None,
        Some(_)
            if matches!(
                kind,
                Some(approvals::ApprovalKind::Create | approvals::ApprovalKind::Rotate)
            ) =>
        {
            return Err(reject(FerroError::InvalidRequest(
                "an approval to create or rotate a credential cannot wait for a later time: \
                 send no `not_before`"
                    .to_string(),
            )));
        }
        // An approval that is not open fails as not pending, whatever was sent.
        Some(_) if kind.is_none() => None,
        Some(text) => check_not_before(Some(parse_not_before(text).map_err(reject)?), Utc::now())
            .map_err(reject)?,
    };
    let plan = match kind {
        Some(
            one_shot @ (approvals::ApprovalKind::Create
            | approvals::ApprovalKind::Rotate
            | approvals::ApprovalKind::CardUse),
        ) => {
            if body.minutes.is_some() {
                let message = if one_shot == approvals::ApprovalKind::CardUse {
                    "an approval to use a card has no duration: it covers this one request. \
                     Send no `minutes`"
                        .to_string()
                } else {
                    format!(
                        "an approval to {} a credential has no duration: send no `minutes`",
                        one_shot.as_str()
                    )
                };
                return Err(reject(FerroError::InvalidRequest(message)));
            }
            Plan::Once(one_shot)
        }
        // A forward that needs approval for every use, or an SSH command that
        // needs approval of exactly that command (a write rule, or a
        // credential whose cap is 0): this one request, no grant. `minutes`
        // may be left out, or 0; anything longer is too long.
        Some(once @ (approvals::ApprovalKind::Forward | approvals::ApprovalKind::SshExec))
            if open.as_ref().is_some_and(|v| v.is_one_shot()) =>
        {
            if body.minutes.is_some_and(|m| m > 0) {
                return Err(reject(FerroError::GrantTooLong { max: 0 }));
            }
            Plan::Once(once)
        }
        Some(approvals::ApprovalKind::Forward | approvals::ApprovalKind::SshExec) | None => {
            let max = open.as_ref().map_or(1, |v| v.max_minutes);
            let minutes = if kind.is_some() {
                let minutes = body.minutes.ok_or_else(|| {
                    // Names what is being approved: a grant for an SSH
                    // command is not a forward.
                    let what = match kind {
                        Some(approvals::ApprovalKind::SshExec) => "an SSH grant",
                        _ => "a forward",
                    };
                    reject(FerroError::InvalidRequest(format!(
                        "`minutes` is required to approve {what}: the grant lasts that many minutes"
                    )))
                })?;
                check_minutes(max, minutes).map_err(reject)?
            } else {
                // Not open: the decision fails as not pending.
                1
            };
            Plan::Grant { minutes }
        }
    };
    // The body is right: now the code, which is used up by this.
    verify_approver_code(&state, caller, &id, approver, code).await?;
    // `not_before` is in the answer only when the approver chose one.
    let with_when = |mut body: serde_json::Value, when: Option<String>| {
        if let (Some(when), Some(map)) = (when, body.as_object_mut()) {
            map.insert("not_before".to_string(), json!(when));
        }
        body
    };
    match plan {
        Plan::Once(kind) => {
            let pending = approve_create(&state, caller, &id, not_before, approver).await?;
            // From the stored decision: a start that passed while the code
            // was verified is no wait, and is not reported as one.
            let when = pending.not_before.map(rfc3339);
            Ok(Json(with_when(
                match kind {
                    approvals::ApprovalKind::Forward => json!({
                        "status": "approved",
                        "kind": "forward",
                        "one_shot": true,
                        "max_minutes": 0,
                    }),
                    approvals::ApprovalKind::SshExec => json!({
                        "status": "approved",
                        "kind": "ssh_exec",
                        "one_shot": true,
                        "max_minutes": 0,
                    }),
                    approvals::ApprovalKind::CardUse => json!({
                        "status": "approved",
                        "kind": "card_use",
                    }),
                    other => json!({ "status": "approved", "kind": other.as_str() }),
                },
                when,
            )))
        }
        Plan::Grant { minutes } => {
            let (pending, grant) =
                approve(&state, caller, &id, minutes, not_before, approver).await?;
            let when = grant.not_before.map(rfc3339);
            Ok(Json(with_when(
                json!({
                    "status": "approved",
                    "kind": pending.kind.as_str(),
                    "minutes": minutes,
                    // The cap the store applied, as the approval stood when it was
                    // decided (a request that came in while the code was verified
                    // can have lowered it), not the one read before.
                    "max_minutes": pending.max_minutes,
                    "grant": grant.to_json(),
                }),
                when,
            )))
        }
    }
}

/// What an approve call will do once the code is accepted.
enum Plan {
    /// One operation, once: a create, a rotate, a card use, or a forward
    /// whose credentials need approval for every use.
    Once(approvals::ApprovalKind),
    /// A grant of `minutes`. The most it may be is the store's to decide
    /// ([`approve`] refuses a longer one), and its answer reports it.
    Grant { minutes: u32 },
}

/// POST /v1/admin/approvals/{id}/deny
///
/// Deny a pending approval. Held requests are answered `approval_denied`, and
/// so is a retry for `approval.pending_ttl_secs`. Admin auth required.
pub async fn deny_approval(
    State(state): State<Arc<AppState>>,
    ctx: RequestContext,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> FerroResult<Json<Value>> {
    authenticate_admin(&state, &ctx, &headers, "/v1/admin/approvals/{id}/deny")?;
    let caller = Caller {
        ctx: &ctx,
        via: Via::Api,
    };
    deny(&state, caller, &id, API_APPROVER).await?;
    Ok(Json(json!({ "status": "denied", "id": id })))
}

/// DELETE /v1/admin/grants/{id}
///
/// End a grant early. Admin auth required.
pub async fn revoke_grant_route(
    State(state): State<Arc<AppState>>,
    ctx: RequestContext,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> FerroResult<Json<Value>> {
    authenticate_admin(&state, &ctx, &headers, "/v1/admin/grants/{id}")?;
    let caller = Caller {
        ctx: &ctx,
        via: Via::Api,
    };
    revoke_grant(&state, caller, &id, API_APPROVER).await?;
    Ok(Json(json!({ "status": "revoked", "id": id })))
}

#[cfg(test)]
mod tests;
