//! The one implementation of every agent-key operation.
//!
//! The JSON admin API (`api::admin`) and the admin web UI (`ui`) both call the
//! functions here, so validation, the key-file lock, persist-before-memory
//! ordering and the security events behave identically whichever door the
//! operator came through. The only difference an event carries is
//! `ferrowarden.details.via` (`"api"` or `"ui"`), so a SIEM can tell them apart.
//!
//! Nothing here reads a credential value, and no event or log line ever
//! contains a token: [`create_key`] hands the token back to the caller, which
//! must show it once and drop it.

use axum::http::StatusCode;
use chrono::Utc;
use rand::RngExt;
use serde::Serialize;
use serde_json::{json, Value};
use std::net::IpAddr;
use std::sync::Arc;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::api::credentials::{visible_details, CredentialDetail};
use crate::api::forward::check_only;
use crate::approvals::{self, ApprovalNeed, ClearCause, Reasons};
use crate::durability::Durability;
use crate::error::{FerroError, FerroResult};
use crate::events::{Action, Outcome, Reason, SecurityEvent};
use crate::journal::{Effect, Op};
use crate::keys::{hash_token, load, save, StoredKey};
use crate::middleware::request_context::RequestContext;
use crate::policy::{KeyPolicy, Patch};
use crate::proxy::forward::ProxyRequest;
use crate::state::{AgentKey, AppState};

/// Which front door an operation came through. Recorded on every event as
/// `ferrowarden.details.via`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Via {
    Api,
    Ui,
    /// The page behind a link in a notification: no sign-in, an approver's
    /// code instead.
    Link,
}

impl Via {
    pub fn as_str(self) -> &'static str {
        match self {
            Via::Api => "api",
            Via::Ui => "ui",
            Via::Link => "link",
        }
    }
}

/// Who is asking: the request (for the request id and source IP on events)
/// and the front door.
#[derive(Clone, Copy)]
pub struct Caller<'a> {
    pub ctx: &'a RequestContext,
    pub via: Via,
}

impl Caller<'_> {
    /// A new event of `action` with the request context and `via` attached.
    pub(crate) fn event(&self, action: Action) -> SecurityEvent {
        SecurityEvent::new(action)
            .request(self.ctx)
            .detail("via", self.via.as_str())
    }
}

// ── Types ─────────────────────────────────────────────────────────────────────

#[derive(Serialize)]
pub struct CreateKeyResponse {
    pub id: String,
    pub name: String,
    /// The token value — shown only once at creation, never stored in plaintext,
    /// and wiped from our memory when this response has been written.
    pub token: Zeroizing<String>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub credentials: Vec<String>,
    pub methods: Vec<String>,
    /// Credential patterns that need a human's approval for this key.
    pub approval: Vec<String>,
    /// Credential name patterns the key may create in the managed collection.
    pub create: Vec<String>,
    /// Credential name patterns the key may rotate in the managed collection.
    pub rotate: Vec<String>,
    /// `"uncertain"` when the key file's save is not confirmed on disk (the
    /// key works, but after a power failure it may be gone); left out when it
    /// is confirmed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub durability: Option<&'static str>,
}

#[derive(Serialize)]
pub struct KeySummary {
    pub id: String,
    pub name: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
    /// Credential patterns the key may use (`["*"]` = all, `[]` = none).
    pub credentials: Vec<String>,
    /// Methods the key may use (`["*"]` = all, `[]` = none).
    pub methods: Vec<String>,
    /// Credential patterns that need a human's approval for this key
    /// (`["*"]` = every credential, `[]` = no extra requirement).
    pub approval: Vec<String>,
    /// Credential name patterns the key may create in the managed collection
    /// (`["*"]` = any name, `[]` = none).
    pub create: Vec<String>,
    /// Credential name patterns the key may rotate in the managed collection
    /// (`["*"]` = any name, `[]` = none).
    pub rotate: Vec<String>,
    /// Fingerprint of the policy as saved ([`KeyPolicy::fingerprint`]). Send it
    /// back as `base` in a PATCH to make the save fail with `409
    /// policy_changed` when the policy was changed in the meantime.
    pub policy_version: String,
}

impl KeySummary {
    fn new(k: &AgentKey) -> Self {
        Self {
            id: k.id.clone(),
            name: k.name.clone(),
            created_at: k.created_at,
            credentials: k.policy.credentials.clone(),
            methods: k.policy.methods.clone(),
            approval: k.policy.approval.clone(),
            create: k.policy.create.clone(),
            rotate: k.policy.rotate.clone(),
            policy_version: k.policy.fingerprint(),
        }
    }
}

/// What a policy save is bound to.
#[derive(Clone, Copy)]
pub enum SaveBase<'a> {
    /// No base: the save replaces whatever is stored (the admin API without a
    /// `base`). It is the caller's own judgment that the change is wanted.
    Unchecked,
    /// The save was reviewed against the policy with this fingerprint
    /// ([`KeySummary::policy_version`]). Under the file lock the stored policy
    /// must still have it, or nothing is saved (`policy_changed`). When
    /// `confirmed` is false the save must also not widen access, checked
    /// against the stored policy under the same lock; `confirmed` is true only
    /// for a save the operator confirmed after seeing exactly this base.
    Reviewed { version: &'a str, confirmed: bool },
}

/// What a policy change did, for the response and the audit event.
pub struct PolicyChange {
    pub summary: KeySummary,
    pub name: String,
    pub before: KeyPolicy,
    pub after: KeyPolicy,
    /// Whether the key file's save is confirmed on disk.
    pub durability: Durability,
}

/// The answer of a policy preview.
pub struct Preview {
    pub key: KeySummary,
    pub saved: KeyPolicy,
    pub draft: KeyPolicy,
    /// What the draft reaches, with ready-made placeholders (never values).
    pub credentials: Vec<CredentialDetail>,
    pub gained: Vec<String>,
    pub lost: Vec<String>,
    /// The credentials the draft reaches that would need a human's approval,
    /// and why (the vault item's field, the draft's `approval` patterns, or
    /// both).
    pub approval_required: Vec<ApprovalNeed>,
    /// Present only if a request was supplied.
    pub request_check: Option<RequestCheck>,
}

/// The verdict on one request checked against a draft policy.
pub struct RequestCheck {
    pub allowed: bool,
    pub status: Option<u16>,
    pub reason: Option<Reason>,
    pub message: Option<String>,
    /// When allowed: the request's credentials that would need approval. A
    /// preview never asks for one.
    pub approval: Vec<ApprovalNeed>,
}

/// The one check a preview cannot run: it never resolves or connects.
pub const DNS_NOTE: &str = "The target host is checked against the outbound policy by name and IP literal only; private-address checks on resolved DNS names happen when a request is actually forwarded.";

impl Preview {
    /// The JSON body of `POST /v1/admin/keys/{id}/preview`.
    pub fn to_json(&self) -> Value {
        let mut body = json!({
            "key": { "id": self.key.id, "name": self.key.name },
            "saved_policy": self.saved.to_json(),
            "draft_policy": self.draft.to_json(),
            "credentials": self.credentials,
            "gained": self.gained,
            "lost": self.lost,
            "approval_required": self
                .approval_required
                .iter()
                .map(ApprovalNeed::to_json)
                .collect::<Vec<_>>(),
        });
        if let Some(check) = &self.request_check {
            body["request_check"] = if check.allowed {
                json!({
                    "allowed": true,
                    "approval": check.approval.iter().map(ApprovalNeed::to_json).collect::<Vec<_>>(),
                    "note": DNS_NOTE,
                })
            } else {
                json!({
                    "allowed": false,
                    "status": check.status,
                    "reason": check.reason,
                    "message": check.message,
                    "note": DNS_NOTE,
                })
            };
        }
        body
    }

    /// Does saving the draft give the key more access than it has now? True
    /// if it reaches credentials the saved policy does not, allows more
    /// methods, or has a pattern the saved patterns do not cover (which could
    /// reach credentials added to the vault later).
    pub fn widens(&self) -> bool {
        !self.gained.is_empty() || self.saved.is_widened_by(&self.draft)
    }
}

// ── Create ────────────────────────────────────────────────────────────────────

/// Create a key. Emits `key_create`. The returned token is the only copy.
#[allow(clippy::too_many_arguments)] // the caller, the name or id and the five policy lists
pub async fn create_key(
    state: &Arc<AppState>,
    caller: Caller<'_>,
    name: &str,
    credentials: Vec<String>,
    methods: Vec<String>,
    approval: Vec<String>,
    create: Vec<String>,
    rotate: Vec<String>,
) -> FerroResult<CreateKeyResponse> {
    let mut op = None;
    match create_key_inner(
        state,
        caller,
        &mut op,
        name,
        credentials,
        methods,
        approval,
        create,
        rotate,
    )
    .await
    {
        Ok(created) => {
            // The token itself never leaves the response: only id + name.
            let event = caller
                .event(Action::KeyCreate)
                .status(StatusCode::CREATED.as_u16())
                .detail("key_id", created.id.as_str())
                .detail_str("key_name", &created.name)
                .detail("credentials", created.credentials.clone())
                .detail("methods", created.methods.clone())
                .detail("approval", created.approval.clone())
                .detail("create", created.create.clone())
                .detail("rotate", created.rotate.clone());
            let event = match created.durability {
                Some(label) => event.detail_str("durability", label),
                None => event,
            };
            state.journal.finish(op, &event).await;
            state.events.emit(event);
            Ok(created)
        }
        Err(e) => {
            let event = caller
                .event(Action::KeyCreate)
                .failed_with(&e)
                .status(e.status_code().as_u16());
            state.journal.finish(op, &event).await;
            state.events.emit(event);
            Err(e)
        }
    }
}

#[allow(clippy::too_many_arguments)] // the caller, the op slot, the name and the five policy lists
async fn create_key_inner(
    state: &Arc<AppState>,
    caller: Caller<'_>,
    op: &mut Option<Op>,
    name: &str,
    credentials: Vec<String>,
    methods: Vec<String>,
    approval: Vec<String>,
    create: Vec<String>,
    rotate: Vec<String>,
) -> FerroResult<CreateKeyResponse> {
    let id = Uuid::new_v4().to_string();
    let token = generate_token();
    let token_hash = hash_token(&token);
    let now = Utc::now();

    let name = name.trim().to_string();
    if name.is_empty() || name.len() > 128 {
        return Err(FerroError::InvalidRequest(
            "name must be 1-128 characters".to_string(),
        ));
    }

    let policy = KeyPolicy::from_raw(credentials, methods, approval, create, rotate)?;

    // Serialize key-file updates: without this, two concurrent creates (or a
    // create and a revoke) can each read the old file and drop the other's change.
    let _guard = state.keys_file_lock.lock().await;

    // The intent, before anything changes: a key is access, so with no
    // journal to say so it is not made.
    let intent = caller
        .event(Action::KeyCreate)
        .detail("key_id", id.as_str())
        .detail_str("key_name", &name)
        .detail("credentials", policy.credentials.clone())
        .detail("methods", policy.methods.clone())
        .detail("approval", policy.approval.clone())
        .detail("create", policy.create.clone())
        .detail("rotate", policy.rotate.clone());
    *op = Some(state.journal.intent(Effect::Widens, &intent).await?);

    // Persist first. If the write fails, the key is never activated, so the
    // caller is not left with an error response for a token that still works.
    let mut durability = Durability::Confirmed;
    if let Some(ref path) = state.config.keys_file {
        let mut stored = load(path)
            .map_err(|e| FerroError::Internal(format!("Failed to read key file: {e}")))?;
        stored.push(StoredKey::new(
            id.clone(),
            name.clone(),
            token_hash.clone(),
            now,
            &policy,
        ));
        durability = save(path, &stored)
            .map_err(|e| FerroError::Internal(format!("Failed to write key file: {e}")))?;
    }

    // Insert into in-memory map keyed by hash — plaintext never stored
    state.agent_keys.write().await.insert(
        token_hash,
        AgentKey {
            id: id.clone(),
            name: name.clone(),
            created_at: now,
            policy: policy.clone(),
            gens: crate::approvals::Gens::default(),
            session_generation: 0,
        },
    );

    tracing::info!(agent_id = %id, agent_name = %name, "Agent key created");

    Ok(CreateKeyResponse {
        id,
        name,
        // Return the raw token once — the caller must store it
        token,
        created_at: now,
        credentials: policy.credentials,
        methods: policy.methods,
        approval: policy.approval,
        create: policy.create,
        rotate: policy.rotate,
        durability: durability.uncertain_label(),
    })
}

// ── List and get ──────────────────────────────────────────────────────────────

/// Every key, unsorted. Emits `key_list`. Token values are never returned.
pub async fn list_keys(state: &Arc<AppState>, caller: Caller<'_>) -> Vec<KeySummary> {
    let keys = state.agent_keys.read().await;
    let summaries: Vec<KeySummary> = keys.values().map(KeySummary::new).collect();
    drop(keys);
    state.events.emit(
        caller
            .event(Action::KeyList)
            .status(200)
            .detail("count", summaries.len()),
    );
    summaries
}

/// One key by id (no event: reading it reveals nothing `list_keys` does not).
pub async fn get_key(state: &Arc<AppState>, id: &str) -> FerroResult<KeySummary> {
    state
        .agent_keys
        .read()
        .await
        .values()
        .find(|k| k.id == id)
        .map(KeySummary::new)
        .ok_or(FerroError::AgentKeyNotFound)
}

// ── Revoke ────────────────────────────────────────────────────────────────────

/// Revoke the key; returns its name and whether the key file's save is
/// confirmed on disk (when it is not, the key is revoked now, but may come
/// back after a power failure). Emits `key_revoke`.
pub async fn revoke_key(
    state: &Arc<AppState>,
    caller: Caller<'_>,
    id: &str,
) -> FerroResult<(String, Durability)> {
    let mut op = None;
    match revoke_key_inner(state, caller, &mut op, id).await {
        Ok((name, durability)) => {
            let event = durability.on_event(
                caller
                    .event(Action::KeyRevoke)
                    .status(200)
                    .detail_str("key_id", id)
                    .detail_str("key_name", &name),
            );
            state.journal.finish(op, &event).await;
            state.events.emit(event);
            Ok((name, durability))
        }
        Err(e) => {
            let event = caller
                .event(Action::KeyRevoke)
                // AgentKeyNotFound maps to reason `key_not_found`.
                .failed_with(&e)
                .status(e.status_code().as_u16())
                .detail_str("key_id", id);
            state.journal.finish(op, &event).await;
            state.events.emit(event);
            Err(e)
        }
    }
}

async fn revoke_key_inner(
    state: &Arc<AppState>,
    caller: Caller<'_>,
    op: &mut Option<Op>,
    id: &str,
) -> FerroResult<(String, Durability)> {
    let _guard = state.keys_file_lock.lock().await;

    let name = state
        .agent_keys
        .read()
        .await
        .values()
        .find(|k| k.id == id)
        .map(|k| k.name.clone())
        .ok_or(FerroError::AgentKeyNotFound)?;

    // Revoking only takes access away: it is made even when the journal
    // cannot be written.
    let intent = caller
        .event(Action::KeyRevoke)
        .detail_str("key_id", id)
        .detail_str("key_name", &name);
    *op = Some(state.journal.intent(Effect::Reduces, &intent).await?);

    // Rewrite the key file without the revoked entry first, so a failed write
    // is reported before the in-memory state diverges from disk.
    let mut durability = Durability::Confirmed;
    if let Some(ref path) = state.config.keys_file {
        let stored = load(path)
            .map_err(|e| FerroError::Internal(format!("Failed to read key file: {e}")))?;
        let remaining: Vec<_> = stored.into_iter().filter(|k| k.id != id).collect();
        durability = save(path, &remaining)
            .map_err(|e| FerroError::Internal(format!("Failed to write key file: {e}")))?;
    }

    // Revoke in memory — takes effect for the very next request. The key's
    // captured sessions go with it, and so do its open approvals and grants,
    // with the ring held: a request that has the key also has the
    // generations from before the clearing ([`AppState::snapshot`]).
    let mut keys = state.agent_keys.write().await;
    keys.retain(|_, k| k.id != id);
    crate::sessions::clear_key(state, id, crate::sessions::DeleteCause::KeyRevoke);
    approvals::clear_key(state, id, ClearCause::KeyRevoke);
    drop(keys);

    tracing::info!(agent_id = %id, "Agent key revoked");

    Ok((name, durability))
}

// ── Patch ─────────────────────────────────────────────────────────────────────

/// Replace the policy fields that are present; fields left out are unchanged.
/// Emits `key_policy_change`.
#[allow(clippy::too_many_arguments)] // the caller, the name or id and the five policy lists
pub async fn patch_key(
    state: &Arc<AppState>,
    caller: Caller<'_>,
    id: &str,
    credentials: Patch<Vec<String>>,
    methods: Patch<Vec<String>>,
    approval: Patch<Vec<String>>,
    create: Patch<Vec<String>>,
    rotate: Patch<Vec<String>>,
    base: SaveBase<'_>,
) -> FerroResult<PolicyChange> {
    let mut op = None;
    match patch_key_inner(
        state,
        caller,
        &mut op,
        id,
        credentials,
        methods,
        approval,
        create,
        rotate,
        base,
    )
    .await
    {
        Ok(change) => {
            let event = change.durability.on_event(
                caller
                    .event(Action::KeyPolicyChange)
                    .status(200)
                    .detail_str("key_id", id)
                    .detail_str("key_name", &change.name)
                    .detail("before", change.before.to_json())
                    .detail("after", change.after.to_json()),
            );
            state.journal.finish(op, &event).await;
            state.events.emit(event);
            Ok(change)
        }
        Err(e) => {
            let event = caller
                .event(Action::KeyPolicyChange)
                .failed_with(&e)
                .status(e.status_code().as_u16())
                .detail_str("key_id", id);
            state.journal.finish(op, &event).await;
            state.events.emit(event);
            Err(e)
        }
    }
}

#[allow(clippy::too_many_arguments)] // the caller, the op slot, the id, the five policy lists and the base
async fn patch_key_inner(
    state: &Arc<AppState>,
    caller: Caller<'_>,
    op: &mut Option<Op>,
    id: &str,
    credentials: Patch<Vec<String>>,
    methods: Patch<Vec<String>>,
    approval: Patch<Vec<String>>,
    create: Patch<Vec<String>>,
    rotate: Patch<Vec<String>>,
    base: SaveBase<'_>,
) -> FerroResult<PolicyChange> {
    if credentials.is_absent()
        && methods.is_absent()
        && approval.is_absent()
        && create.is_absent()
        && rotate.is_absent()
    {
        return Err(FerroError::InvalidRequest(
            "nothing to change: send `credentials`, `methods`, `approval`, `create` and/or `rotate`"
                .to_string(),
        ));
    }

    let _guard = state.keys_file_lock.lock().await;

    let (name, before) = state
        .agent_keys
        .read()
        .await
        .values()
        .find(|k| k.id == id)
        .map(|k| (k.name.clone(), k.policy.clone()))
        .ok_or(FerroError::AgentKeyNotFound)?;
    // Bound to what the operator reviewed: the stored policy must be exactly
    // the base, so a confirmation cannot be replayed onto another policy and
    // a concurrent change is never overwritten without notice.
    if let SaveBase::Reviewed { version, .. } = base {
        if !before.has_fingerprint(version) {
            return Err(FerroError::PolicyChanged);
        }
    }
    // Absent fields keep the current value.
    let after = before.patched(credentials, methods, approval, create, rotate)?;
    // The widening test again, against the stored policy under the lock: an
    // unconfirmed save never gives the key more access.
    if let SaveBase::Reviewed {
        confirmed: false, ..
    } = base
    {
        if before.is_widened_by(&after) {
            return Err(FerroError::PolicyChanged);
        }
    }

    // The intent, before anything changes. A change that gives the key more
    // access in any of the five lists widens (refused with no journal); one
    // that only narrows it is made whatever the journal does.
    let effect = if before.is_widened_by(&after) {
        Effect::Widens
    } else {
        Effect::Reduces
    };
    let intent = caller
        .event(Action::KeyPolicyChange)
        .detail_str("key_id", id)
        .detail_str("key_name", &name)
        .detail("before", before.to_json())
        .detail("after", after.to_json());
    *op = Some(state.journal.intent(effect, &intent).await?);

    // Persist first, so a failed write leaves memory and disk consistent. The
    // entry is saved with all five lists explicit.
    let mut durability = Durability::Confirmed;
    if let Some(ref path) = state.config.keys_file {
        let mut stored = load(path)
            .map_err(|e| FerroError::Internal(format!("Failed to read key file: {e}")))?;
        let entry = stored
            .iter_mut()
            .find(|k| k.id == id)
            // The key is in memory but not on disk: the two have diverged
            // (e.g. the file was edited by hand). Fail loudly rather than
            // report "not found" for a key that is in use.
            .ok_or_else(|| {
                FerroError::Internal("Agent key is loaded but missing from the key file".into())
            })?;
        entry.set_policy(&after);
        durability = save(path, &stored)
            .map_err(|e| FerroError::Internal(format!("Failed to write key file: {e}")))?;
    }

    let mut keys = state.agent_keys.write().await;
    let mut summary = None;
    for key in keys.values_mut().filter(|k| k.id == id) {
        key.policy = after.clone();
        summary.get_or_insert_with(|| KeySummary::new(key));
    }
    // A policy change ends the key's captured sessions: what was captured
    // under the old policy is not carried into the new one. So do the key's
    // open approvals and grants: what a human allowed under the old policy is
    // asked again under the new one. With the ring held, so that a request
    // has the new policy only with the generations after the clearing.
    crate::sessions::clear_key(state, id, crate::sessions::DeleteCause::KeyPolicyChange);
    approvals::clear_key(state, id, ClearCause::KeyPolicyChange);
    drop(keys);

    tracing::info!(agent_id = %id, "Agent key policy changed");

    Ok(PolicyChange {
        summary: summary.ok_or(FerroError::AgentKeyNotFound)?,
        name,
        before,
        after,
        durability,
    })
}

// ── Preview ───────────────────────────────────────────────────────────────────

/// Show what a draft policy would allow, without saving anything, reading any
/// credential value or sending anything. Emits `policy_preview`.
#[allow(clippy::too_many_arguments)] // the id, the five policy lists and the request
pub async fn preview_key(
    state: &Arc<AppState>,
    caller: Caller<'_>,
    id: &str,
    credentials: Patch<Vec<String>>,
    methods: Patch<Vec<String>>,
    approval: Patch<Vec<String>>,
    create: Patch<Vec<String>>,
    rotate: Patch<Vec<String>>,
    request: Option<&ProxyRequest>,
) -> FerroResult<Preview> {
    match compute_preview(
        state,
        id,
        credentials,
        methods,
        approval,
        create,
        rotate,
        request,
    )
    .await
    {
        Ok(preview) => {
            state.events.emit(
                caller
                    .event(Action::PolicyPreview)
                    .status(200)
                    .detail_str("key_id", id)
                    .detail_str("key_name", &preview.key.name)
                    .detail("request_checked", request.is_some()),
            );
            Ok(preview)
        }
        Err(e) => {
            state.events.emit(
                caller
                    .event(Action::PolicyPreview)
                    .failed_with(&e)
                    .status(e.status_code().as_u16())
                    .detail_str("key_id", id),
            );
            Err(e)
        }
    }
}

/// [`preview_key`] without the event: for callers that need the diff as a
/// step of another operation (the UI's "confirm a widening save" page).
#[allow(clippy::too_many_arguments)] // the caller, the name or id and the five policy lists
pub async fn compute_preview(
    state: &Arc<AppState>,
    id: &str,
    credentials: Patch<Vec<String>>,
    methods: Patch<Vec<String>>,
    approval: Patch<Vec<String>>,
    create: Patch<Vec<String>>,
    rotate: Patch<Vec<String>>,
    request: Option<&ProxyRequest>,
) -> FerroResult<Preview> {
    let key = state
        .agent_keys
        .read()
        .await
        .values()
        .find(|k| k.id == id)
        .cloned()
        .ok_or(FerroError::AgentKeyNotFound)?;
    let saved = key.policy.clone();
    // Absent fields fall back to the saved value.
    let draft = saved.patched(credentials, methods, approval, create, rotate)?;

    // Like GET /v1/credentials, but a locked vault is fine while a credential
    // cache exists: only names and metadata are used, never values.
    if state.is_locked().await
        && state.credentials.read().await.is_empty()
        && !crate::vault::refresh::reunlock_if_possible(state).await
    {
        return Err(FerroError::VaultLocked);
    }
    let credentials = state.credentials.read().await.clone();

    let details = visible_details(&credentials, &draft, chrono::Utc::now().date_naive());
    let mut gained = Vec::new();
    let mut lost = Vec::new();
    for name in credentials.keys() {
        match (saved.allows_credential(name), draft.allows_credential(name)) {
            (false, true) => gained.push(name.clone()),
            (true, false) => lost.push(name.clone()),
            _ => {}
        }
    }

    // The credentials the draft reaches that would need approval: the vault
    // item's field, the draft's patterns, or both.
    let approval_required: Vec<ApprovalNeed> = credentials
        .iter()
        .filter(|(name, _)| draft.allows_credential(name))
        .filter_map(|(name, entries)| {
            let reasons = Reasons {
                vault_field: entries.iter().any(|e| e.approval_required),
                key_policy: draft.requires_approval(name),
                // A card needs approval on every use, whatever the policy says.
                every_use: entries
                    .iter()
                    .any(|e| e.kind == crate::vault::model::ItemKind::Card),
            };
            reasons.any().then(|| ApprovalNeed {
                item: name.clone(),
                reasons,
            })
        })
        .collect();

    let request_check = match request {
        None => None,
        Some(request) => Some(match check_only(state, &draft, request).await {
            Ok(approval) => RequestCheck {
                allowed: true,
                status: None,
                reason: None,
                message: None,
                approval,
            },
            Err(e) => RequestCheck {
                allowed: false,
                status: Some(e.status_code().as_u16()),
                reason: Some(Reason::from(&e)),
                message: Some(e.to_string()),
                approval: Vec::new(),
            },
        }),
    };

    Ok(Preview {
        key: KeySummary::new(&key),
        saved,
        draft,
        credentials: details,
        gained,
        lost,
        approval_required,
        request_check,
    })
}

// ── Audit ─────────────────────────────────────────────────────────────────────

/// Which events to return from the ring buffer. All set fields must match.
#[derive(Debug, Default, Clone)]
pub struct AuditFilter {
    pub action: Option<Action>,
    pub outcome: Option<Outcome>,
    /// A key id or name, exact.
    pub key: Option<String>,
    pub ip: Option<IpAddr>,
}

impl AuditFilter {
    pub fn is_empty(&self) -> bool {
        self.action.is_none() && self.outcome.is_none() && self.key.is_none() && self.ip.is_none()
    }

    fn matches(&self, e: &SecurityEvent) -> bool {
        self.action.is_none_or(|a| e.event.action == a)
            && self.outcome.is_none_or(|o| e.event.outcome == o)
            && self.key.as_ref().is_none_or(|k| {
                e.ferrowarden
                    .key
                    .as_ref()
                    .is_some_and(|ki| &ki.id == k || &ki.name == k)
            })
            && self
                .ip
                .is_none_or(|ip| e.source.as_ref().is_some_and(|s| s.ip == ip))
    }
}

/// The newest `limit` events that match `filter`, newest first. Emits
/// `audit_read` after the snapshot, so a read does not list itself.
pub fn read_audit(
    state: &Arc<AppState>,
    caller: Caller<'_>,
    limit: usize,
    filter: &AuditFilter,
) -> Vec<Arc<SecurityEvent>> {
    let events: Vec<Arc<SecurityEvent>> = if filter.is_empty() {
        state.events.recent(limit)
    } else {
        state
            .events
            .recent(state.events.capacity())
            .into_iter()
            .filter(|e| filter.matches(e))
            .take(limit)
            .collect()
    };
    let mut event = caller
        .event(Action::AuditRead)
        .status(200)
        .detail("limit", limit)
        .detail("count", events.len());
    if !filter.is_empty() {
        event = event.detail("filtered", true);
    }
    state.events.emit(event);
    events
}

/// Generate a cryptographically random 48-character alphanumeric token, in a
/// string that is wiped on drop (and never grows, so is never moved).
fn generate_token() -> Zeroizing<String> {
    const CHARSET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = rand::rng();
    let mut token = Zeroizing::new(String::with_capacity(48));
    for _ in 0..48 {
        let idx = rng.random_range(0..CHARSET.len());
        token.push(CHARSET[idx] as char);
    }
    token
}
