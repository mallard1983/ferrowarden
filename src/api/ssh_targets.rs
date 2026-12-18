//! The admin API for SSH targets (docs/design/ssh-v0.5.0.md, "Targets"):
//! `GET` and `POST /v1/admin/ssh/targets`, `PATCH` and `DELETE`
//! `/v1/admin/ssh/targets/{name}`.
//!
//! The service functions ([`create`], [`change`], [`delete`], [`list`]) are
//! separate from the handlers, as the key service is, so that the admin UI
//! (#19) can call the same code and the same events come out whichever door
//! the operator used. Every change is one event naming who made it (`by`),
//! the target, and what changed: pins appear as SHA-256 fingerprints.
//!
//! A target holds nothing secret (names, a host, a vault item's name, public
//! keys). Reading the list is not an event, as reading one key is not.
//!
//! These calls manage targets; commands run on them through
//! `POST /v1/ssh/exec` ([`super::ssh_exec`]).

use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use crate::api::admin::authenticate_admin;
use crate::api::key_service::Caller;
use crate::api::key_service::Via;
use crate::api::strict_json::StrictJson;
use crate::approvals;
use crate::durability::Durability;
use crate::error::{FerroError, FerroResult};
use crate::events::{emit_rejected, Action, SecurityEvent};
use crate::journal::Effect;
use crate::middleware::request_context::RequestContext;
use crate::ssh::profiles::ProfileSpec;
use crate::ssh::rules::RuleSpec;
use crate::ssh::targets::{
    self, name_for_event, StoreError, Target, TargetPatch, TargetSpec, TargetStore,
};
use crate::state::AppState;
use crate::tls::Profile;
use crate::vault::ssh_key::{ssh_key_access, KeyClass, SshKeyError};

/// Who `by` names on an event made through the admin API: the holder of the
/// admin key, which is all the API knows of a caller. It is the name the
/// approval events use for the same door.
pub const BY_ADMIN_API: &str = "admin_api";

/// `PATCH /v1/admin/ssh/targets/{name}`: a field that is left out is
/// unchanged, one that is present replaces the old value. `null` is rejected
/// for every field but `profile`, where it removes the target's own profile
/// (the class's applies again): there is no other way to say that.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatchTargetRequest {
    #[serde(default, deserialize_with = "crate::policy::some_not_null")]
    pub host: Option<String>,
    #[serde(default, deserialize_with = "crate::policy::some_not_null")]
    pub port: Option<u16>,
    #[serde(default, deserialize_with = "crate::policy::some_not_null")]
    pub user: Option<String>,
    #[serde(default, deserialize_with = "crate::policy::some_not_null")]
    pub key: Option<String>,
    #[serde(default, deserialize_with = "crate::policy::some_not_null")]
    pub host_keys: Option<Vec<String>>,
    #[serde(default, deserialize_with = "profile_or_null")]
    pub profile: Option<Option<Profile>>,
    /// Replaces the whole list of rules; `[]` removes them all.
    #[serde(default, deserialize_with = "crate::policy::some_not_null")]
    pub rules: Option<Vec<RuleSpec>>,
    /// Replaces the whole list of protected path patterns.
    #[serde(default, deserialize_with = "crate::policy::some_not_null")]
    pub protected_paths: Option<Vec<String>>,
    /// Replaces the whole map of profiles; `{}` removes them all (a rule
    /// that names one must be changed in the same request).
    #[serde(default, deserialize_with = "crate::policy::some_not_null")]
    pub profiles: Option<BTreeMap<String, ProfileSpec>>,
    /// Replaces the whole list of write paths; `[]` removes them all (and
    /// with them what `POST /v1/ssh/write-file` may do on the target).
    #[serde(default, deserialize_with = "crate::policy::some_not_null")]
    pub write_paths: Option<Vec<crate::ssh::targets::WritePath>>,
    /// Optional: the target's `version` as the caller read it. When present
    /// and the target is no longer that version, nothing is changed and the
    /// answer is `409 ssh_target_changed`. Absent: no check. `null` is
    /// rejected.
    #[serde(default, deserialize_with = "base_not_null")]
    pub base: Option<String>,
}

/// `base`: a string; `null` is an error naming the field, not another way of
/// leaving the check out.
fn base_not_null<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    match Option::<String>::deserialize(d)? {
        Some(base) => Ok(Some(base)),
        None => Err(serde::de::Error::custom(
            "`base` must be the target's version string, not null",
        )),
    }
}

/// `profile`: absent is "unchanged" (`None`), a name is "set it"
/// (`Some(Some)`), `null` is "remove it" (`Some(None)`).
fn profile_or_null<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<Option<Profile>>, D::Error> {
    Option::<Profile>::deserialize(d).map(Some)
}

impl PatchTargetRequest {
    fn into_patch(self) -> (TargetPatch, Option<String>) {
        let patch = TargetPatch {
            host: self.host,
            port: self.port,
            user: self.user,
            key: self.key,
            host_keys: self.host_keys,
            profile: self.profile,
            rules: self.rules,
            protected_paths: self.protected_paths,
            profiles: self.profiles,
            write_paths: self.write_paths,
        };
        (patch, self.base)
    }
}

// ── What a caller sees ────────────────────────────────────────────────────────

/// What the vault says about a target's key item right now, without reading
/// the key: `(key_state, class)`. The class is the approval marker of the item
/// (a write key is held for approval), derived each time and never stored.
async fn key_status(state: &AppState, key: &str) -> (&'static str, Option<&'static str>) {
    if state.is_locked().await {
        return ("unknown", None);
    }
    let map = state.credentials.read().await;
    match ssh_key_access(&map, key) {
        Ok(access) => (
            "ssh_key",
            Some(match access.class() {
                KeyClass::Read => "read",
                KeyClass::Write => "write",
            }),
        ),
        Err(SshKeyError::NotFound(_)) => ("not_found", None),
        Err(SshKeyError::NotSshKey(_)) => ("not_ssh_key", None),
        Err(SshKeyError::Ambiguous(_)) => ("ambiguous", None),
        Err(SshKeyError::Reprompt(_)) => ("reprompt", None),
        Err(_) => ("unusable", None),
    }
}

/// The JSON of a target for the API.
async fn view(state: &AppState, t: &Target) -> Value {
    let (key_state, class) = key_status(state, &t.key).await;
    let mut view = json!({
        "name": t.name,
        "host": t.host,
        "port": t.port,
        "user": t.user,
        "key": t.key,
        "host_keys": t.host_key_lines(),
        "host_key_fingerprints": t.fingerprints(),
        "profile": t.profile.map(Profile::name),
        "rules": t.rule_specs(),
        "protected_paths": t.protected_path_lines(),
        "profiles": t.profile_specs(),
        "write_paths": t.write_paths,
        "effective_profile": t.effective_profile(state.ssh_targets.class_profile()).name(),
        "source": t.source.name(),
        "created_at": t.created_at,
        // Send it back as `base` to change or delete only this version.
        "version": t.version(),
        // Whether the vault has the key item and it is an SSH key, and, if
        // so, whether using it is read (free) or write (held for approval).
        // `unknown`: the vault is locked, so nothing is known yet.
        "key_state": key_state,
        "class": class,
    });
    // Present only for a target this build refuses to use: the sentence says
    // which entry, and what to change (its rules, or its profiles).
    if let Some(why) = &t.disabled {
        view["disabled"] = json!(why);
    }
    // Present only for a target with a rule for `ferrowarden-compose`: whether
    // its host has the protected paths as they are now.
    if let Some(recheck) = state.ssh_compose.view(t) {
        view["compose_recheck"] = recheck;
    }
    view
}

/// What an event says about a target: no key, only fingerprints.
fn event_shape(t: &Target) -> Value {
    json!({
        "host": t.host,
        "port": t.port,
        "user": t.user,
        "key": t.key,
        "host_keys": t.fingerprints(),
        "profile": t.profile.map(Profile::name),
        // What the operator wrote: command patterns, path patterns and
        // profiles (variable names and values as written, which are literal
        // text or `{{vault:...}}` placeholders, never a secret's value),
        // never anything an agent sent.
        "rules": t.rule_specs(),
        "protected_paths": t.protected_path_lines(),
        "profiles": t.profile_specs(),
        "write_paths": t.write_paths,
        // What an `ssh_exec` event names as `target_version`: the policy
        // that decided a request is the one of this snapshot.
        "version": t.version(),
    })
}

/// One `ssh_target_loaded` event for each target of the configuration file,
/// at start: the configuration's targets never pass through the admin API,
/// so this is what puts their policy (rules, protected paths) and version in
/// the audit stream, for an `ssh_exec` event's `target_version` to be
/// matched against after the file changes. Each event has the same shape as
/// a change event's `after`, so it fits one datagram for the same reason
/// ([`targets::MAX_POLICY_BYTES`]). Returns how many were reported.
pub fn report_config_targets_at_startup(state: &AppState) -> usize {
    let class = state.ssh_targets.class_profile();
    let listed = match state.ssh_targets.list() {
        Ok(all) => all,
        // The start checked the store just before; if it fails now, the
        // targets cannot be used either, and the log says why.
        Err(e) => {
            log_unavailable(&e);
            return 0;
        }
    };
    let mut reported = 0;
    for t in listed
        .iter()
        .filter(|t| t.source == targets::Source::Config)
    {
        let mut event = SecurityEvent::new(Action::SshTargetLoaded)
            .detail_str("by", "config")
            .detail_str("target", &t.name)
            .detail("effective_profile", t.effective_profile(class).name())
            .detail("after", event_shape(t));
        if let Some(why) = &t.disabled {
            // This build refuses the target's policy: it is loaded, and
            // nothing may run on it. Fixed text naming the entry.
            event = event
                .detail("disabled", true)
                .detail_str("disabled_reason", why);
        }
        state.events.emit(event);
        reported += 1;
    }
    reported
}

/// The names of the targets that this build loaded disabled (see
/// [`Target::disabled`]), sorted. Empty when there are none. `None` when the
/// store cannot be read (the log says why, as for any call on it): "could not
/// be checked" is not "none", and must not read as the all-clear.
pub async fn disabled_names(state: &Arc<AppState>) -> Option<Vec<String>> {
    match targets::blocking_admin(&state.ssh_targets, |s| s.list()).await {
        Ok(all) => Some(
            all.into_iter()
                .filter(|t| t.disabled.is_some())
                .map(|t| t.name)
                .collect(),
        ),
        Err(e) => {
            log_unavailable(&e);
            None
        }
    }
}

/// At start: one warning for each target that is loaded disabled, naming it
/// and saying why (fixed text: the entry and the refusal, never a request).
/// The start goes on; requests to the target are refused until its policy is
/// changed. Returns how many there are.
pub fn warn_disabled_at_startup(state: &AppState) -> usize {
    let listed = match state.ssh_targets.list() {
        Ok(all) => all,
        Err(e) => {
            log_unavailable(&e);
            return 0;
        }
    };
    let mut disabled = 0;
    for t in listed {
        if let Some(why) = &t.disabled {
            tracing::warn!(
                "SSH target {} is disabled, and every request to it is refused: {why}. Change its rules or profiles through the admin API (or the configuration file, for a configured target) so that this version of Ferrowarden allows them (docs/operations.md)",
                name_for_event(&t.name)
            );
            disabled += 1;
        }
    }
    disabled
}

/// A store failure as the error a caller gets. The log has the detail of an
/// unavailable store; the caller does not.
pub(crate) fn api_error(e: StoreError) -> FerroError {
    log_unavailable(&e);
    to_ferro(e)
}

fn log_unavailable(e: &StoreError) {
    if let StoreError::Unavailable(why) = e {
        tracing::error!("SSH targets: {why}");
    }
}

fn to_ferro(e: StoreError) -> FerroError {
    match e {
        StoreError::Invalid(why) => FerroError::InvalidRequest(why),
        StoreError::NotFound => FerroError::SshTargetNotFound,
        StoreError::Exists(why) => FerroError::SshTargetConflict(why),
        StoreError::ReadOnly => FerroError::SshTargetReadOnly,
        StoreError::Full => FerroError::InvalidRequest(format!(
            "there are as many SSH targets as the store holds ({})",
            targets::MAX_TARGETS
        )),
        StoreError::Busy => FerroError::SshTargetsBusy,
        StoreError::Changed => FerroError::SshTargetChanged,
        StoreError::Unavailable(why) => FerroError::Internal(format!("SSH target store: {why}")),
    }
}

// ── The service ───────────────────────────────────────────────────────────────

/// Every target, by name. No event.
pub async fn list(state: &Arc<AppState>) -> FerroResult<Vec<Value>> {
    let all = targets::blocking_admin(&state.ssh_targets, |s| s.list())
        .await
        .map_err(api_error)?;
    let mut out = Vec::with_capacity(all.len());
    for t in &all {
        out.push(view(state, t).await);
    }
    Ok(out)
}

/// Run `op`, a change, on the store, and record its event in the same
/// blocking task, success or failure. The task runs to its end even if the
/// request that started it is cancelled (the client went away): a change
/// that is committed is then still recorded, which it would not be if the
/// handler, which is what gets cancelled, wrote the event. `event` is the
/// event as far as the request knows it; `name` is the target asked for;
/// `success` completes the event from what `op` returned; the event gets
/// `durability: "uncertain"` when the save was not confirmed on disk, and the
/// caller gets the [`Durability`] to say so in its answer. A call that never
/// reached the store (too many waiting, or the task lost) is recorded here.
///
/// `settled` runs in the same task, right after a change that was committed
/// and recorded, and never for one that failed: it is where the approvals of
/// the version the change retired are removed ([`target_changed`]), so that
/// the removal cannot be skipped by a client that went away, and is done
/// before the task lets go of the change.
///
/// The journal (`crate::journal`) takes the change's intent first (`effect`:
/// a change that widens is refused, with nothing changed, when it cannot be
/// written) and its outcome, the same event, in the task that made the
/// change, before the event is emitted: a request that went away cannot skip
/// it either.
pub(super) async fn change_and_record<T: Send + 'static>(
    state: &Arc<AppState>,
    event: SecurityEvent,
    effect: Effect,
    name: &str,
    op: impl FnOnce(&TargetStore) -> Result<(T, Durability), StoreError> + Send + 'static,
    success: impl FnOnce(SecurityEvent, &T, Profile) -> SecurityEvent + Send + 'static,
    settled: impl FnOnce(&AppState, &T) + Send + 'static,
) -> FerroResult<(T, Durability)> {
    // The intent, before anything changes; it names the target, so a change
    // whose outcome is lost is still known by its target.
    let event = event.detail_str("target", name_for_event(name));
    let journal_op = match state.journal.intent(effect, &event).await {
        Ok(op) => op,
        Err(e) => {
            state.events.emit(failure(event, &e, name));
            return Err(e);
        }
    };
    let recorded = Arc::new(AtomicBool::new(false));
    // The intent's op: the task writes its outcome, or this function does
    // when the task never ran.
    let journal_op = Arc::new(std::sync::Mutex::new(Some(journal_op)));
    let result = {
        let (events, recorded, event) = (state.events.clone(), recorded.clone(), event.clone());
        let task_op = journal_op.clone();
        let name = name.to_string();
        let state = state.clone();
        targets::blocking_admin(&state.ssh_targets.clone(), move |s| {
            // One change at a time, from the commit to its settlement: the
            // approvals of a retired version are removed in the order the
            // versions were retired (see `TargetStore::mutation_order`).
            let _in_order = s.mutation_order();
            // Marked before the target store changes: the version it makes
            // is visible to requests before the settlement below records it
            // as live, and none may pass the gate in between. Cleared by the
            // settlement, or here when the change failed.
            let _changing = state.approvals.ssh_target_in_transition(&name);
            let result = op(s);
            let done = match &result {
                Ok((value, durability)) => {
                    durability.on_event(success(event, value, s.class_profile()))
                }
                Err(e) => {
                    log_unavailable(e);
                    failure(event, &to_ferro(e.clone()), &name)
                }
            };
            if let Some(op) = task_op.lock().unwrap_or_else(|e| e.into_inner()).take() {
                state.journal.outcome_blocking(op, &done);
            }
            events.emit(done);
            if let Ok((value, _)) = &result {
                settled(&state, value);
                // What the hosts' Compose projects are checked against may
                // have changed.
                state.ssh_compose.targets_changed();
            }
            recorded.store(true, Ordering::SeqCst);
            result
        })
        .await
    };
    match result {
        Ok(ok) => Ok(ok),
        Err(e) if recorded.load(Ordering::SeqCst) => Err(to_ferro(e)),
        Err(e) => {
            let e = api_error(e);
            let done = failure(event, &e, name);
            let op = journal_op.lock().unwrap_or_else(|e| e.into_inner()).take();
            state.journal.finish(op, &done).await;
            state.events.emit(done);
            Err(e)
        }
    }
}

fn failure(event: SecurityEvent, e: &FerroError, name: &str) -> SecurityEvent {
    event
        .failed_with(e)
        .status(e.status_code().as_u16())
        .detail_str("target", name_for_event(name))
}

/// Add a target. Emits `ssh_target_create`. The answer has
/// `"durability": "uncertain"` when the save is not confirmed on disk.
pub async fn create(
    state: &Arc<AppState>,
    caller: Caller<'_>,
    by: &str,
    spec: TargetSpec,
) -> FerroResult<Value> {
    let event = caller.event(Action::SshTargetCreate).detail_str("by", by);
    let name = spec.name.clone();
    let (made, durability) = change_and_record(
        state,
        event,
        Effect::Widens,
        &name,
        move |s| s.create_saved(&spec, Utc::now()),
        |event, t: &Target, class| {
            event
                .status(StatusCode::CREATED.as_u16())
                .detail_str("target", &t.name)
                .detail("effective_profile", t.effective_profile(class).name())
                .detail("after", event_shape(t))
        },
        // A target made again with the content of one that was retired has
        // that version live again.
        |state, t: &Target| {
            approvals::ssh_target_changed(
                state,
                &t.name,
                None,
                Some(&t.version()),
                approvals::ClearCause::SshTargetChange,
            )
        },
    )
    .await?;
    let mut body = view(state, &made).await;
    durability.tag(&mut body);
    Ok(body)
}

/// Change a target. Emits `ssh_target_change`, with the fields that changed
/// and the target before and after; a change that makes another version also
/// clears the target's approvals and grants (`ssh_target_change`). The answer has `"durability":
/// "uncertain"` when the save is not confirmed on disk.
pub async fn change(
    state: &Arc<AppState>,
    caller: Caller<'_>,
    by: &str,
    name: &str,
    patch: TargetPatch,
    base: Option<String>,
) -> FerroResult<Value> {
    let event = caller.event(Action::SshTargetChange).detail_str("by", by);
    let target = name.to_string();
    // A change that only empties the rules or the write paths takes access
    // away; anything else may give some.
    let effect = if patch.only_empties_access() {
        Effect::Reduces
    } else {
        Effect::Widens
    };
    let ((_, after), durability) = change_and_record(
        state,
        event,
        effect,
        name,
        move |s| s.update_if(&target, &patch, base.as_deref()),
        |event, (before, after): &(Target, Target), class| {
            event
                .status(StatusCode::OK.as_u16())
                .detail_str("target", &after.name)
                .detail("changed", before.changed_fields(after))
                .detail("effective_profile", after.effective_profile(class).name())
                .detail("before", event_shape(before))
                .detail("after", event_shape(after))
        },
        // What a person approved for this target was approved against its old
        // version: a change that makes another version retires the old one,
        // which clears every approval still open and every grant for exactly
        // that version (and records each). A change that leaves the version
        // as it was (nothing changed) retires nothing.
        |state, (before, after): &(Target, Target)| {
            // Its host still gets the list as this change leaves it.
            if crate::ssh::compose::has_helper(before) && !crate::ssh::compose::has_helper(after) {
                state.ssh_compose.retire(&after.name);
            }
            let (old, new) = (before.version(), after.version());
            if old != new {
                approvals::ssh_target_changed(
                    state,
                    &after.name,
                    Some(&old),
                    Some(&new),
                    approvals::ClearCause::SshTargetChange,
                );
            }
        },
    )
    .await?;
    let mut body = view(state, &after).await;
    durability.tag(&mut body);
    Ok(body)
}

/// Remove a target; returns its name and the [`Durability`] of the save. Emits
/// `ssh_target_delete`.
pub async fn delete(
    state: &Arc<AppState>,
    caller: Caller<'_>,
    by: &str,
    name: &str,
    base: Option<String>,
) -> FerroResult<(String, Durability)> {
    let event = caller.event(Action::SshTargetDelete).detail_str("by", by);
    let target = name.to_string();
    let (gone, durability) = change_and_record(
        state,
        event,
        Effect::Reduces,
        name,
        move |s| s.delete_if(&target, base.as_deref()),
        |event, t: &Target, _| {
            event
                .status(StatusCode::OK.as_u16())
                .detail_str("target", &t.name)
                .detail("before", event_shape(t))
        },
        // Its approvals and grants go with it (those of the version it had),
        // so a target made again under the same name starts with none.
        |state, t: &Target| {
            approvals::ssh_target_changed(
                state,
                &t.name,
                Some(&t.version()),
                None,
                approvals::ClearCause::SshTargetDelete,
            )
        },
    )
    .await?;
    Ok((gone.name, durability))
}

// ── The handlers ──────────────────────────────────────────────────────────────

const ENDPOINT: &str = "/v1/admin/ssh/targets";
const ENDPOINT_ONE: &str = "/v1/admin/ssh/targets/{name}";

/// GET /v1/admin/ssh/targets
///
/// Every SSH target, by name: those of the configuration file and those made
/// through the API. Admin auth required.
pub async fn list_targets(
    State(state): State<Arc<AppState>>,
    ctx: RequestContext,
    headers: HeaderMap,
) -> FerroResult<Json<Vec<Value>>> {
    authenticate_admin(&state, &ctx, &headers, ENDPOINT)?;
    Ok(Json(list(&state).await?))
}

/// POST /v1/admin/ssh/targets
///
/// Make a target. Admin auth required.
pub async fn create_target(
    State(state): State<Arc<AppState>>,
    ctx: RequestContext,
    headers: HeaderMap,
    body: Result<StrictJson<TargetSpec>, FerroError>,
) -> FerroResult<(StatusCode, Json<Value>)> {
    // Authenticate before looking at the body, so an unauthenticated caller
    // learns nothing from parse errors.
    authenticate_admin(&state, &ctx, &headers, ENDPOINT)?;
    let spec = match body {
        Ok(StrictJson(spec)) => spec,
        Err(e) => {
            emit_rejected(&state.events, &ctx, None, ENDPOINT, &e);
            return Err(e);
        }
    };
    let caller = Caller {
        ctx: &ctx,
        via: Via::Api,
    };
    let made = create(&state, caller, BY_ADMIN_API, spec).await?;
    Ok((StatusCode::CREATED, Json(made)))
}

/// PATCH /v1/admin/ssh/targets/{name}
///
/// Replace the fields that are present; the rest are unchanged. `{}` is
/// rejected. Admin auth required.
pub async fn patch_target(
    State(state): State<Arc<AppState>>,
    ctx: RequestContext,
    headers: HeaderMap,
    Path(name): Path<String>,
    body: Result<StrictJson<PatchTargetRequest>, FerroError>,
) -> FerroResult<Json<Value>> {
    authenticate_admin(&state, &ctx, &headers, ENDPOINT_ONE)?;
    let (patch, base) = match body {
        Ok(StrictJson(req)) => req.into_patch(),
        Err(e) => {
            emit_rejected(&state.events, &ctx, None, ENDPOINT_ONE, &e);
            return Err(e);
        }
    };
    if patch.is_empty() {
        let e = FerroError::InvalidRequest(
            "nothing to change: send at least one of host, port, user, key, host_keys, profile, rules, protected_paths, profiles, write_paths"
                .to_string(),
        );
        emit_rejected(&state.events, &ctx, None, ENDPOINT_ONE, &e);
        return Err(e);
    }
    let caller = Caller {
        ctx: &ctx,
        via: Via::Api,
    };
    Ok(Json(
        change(&state, caller, BY_ADMIN_API, &name, patch, base).await?,
    ))
}

/// DELETE /v1/admin/ssh/targets/{name}
///
/// Remove a target. `?base=VERSION` (optional) removes it only if it is still
/// that version. Admin auth required.
pub async fn delete_target(
    State(state): State<Arc<AppState>>,
    ctx: RequestContext,
    headers: HeaderMap,
    Path(name): Path<String>,
    Query(params): Query<Vec<(String, String)>>,
) -> FerroResult<Json<Value>> {
    authenticate_admin(&state, &ctx, &headers, ENDPOINT_ONE)?;
    let base = match delete_base(&params) {
        Ok(base) => base,
        Err(e) => {
            emit_rejected(&state.events, &ctx, None, ENDPOINT_ONE, &e);
            return Err(e);
        }
    };
    let caller = Caller {
        ctx: &ctx,
        via: Via::Api,
    };
    let (name, durability) = delete(&state, caller, BY_ADMIN_API, &name, base).await?;
    let mut body = json!({ "status": "deleted", "name": name });
    durability.tag(&mut body);
    Ok(Json(body))
}

/// The query of a `DELETE`: nothing, or `base` once. Anything else is a `400`,
/// as an unknown field of a body is: a misspelt `base` must not mean "no
/// check".
fn delete_base(params: &[(String, String)]) -> FerroResult<Option<String>> {
    match params {
        [] => Ok(None),
        [(k, v)] if k == "base" => Ok(Some(v.clone())),
        _ => Err(FerroError::InvalidRequest(
            "the only query parameter is base, given once: the target's version".to_string(),
        )),
    }
}
