//! Credential cache refresh and lock-state tracking.
//!
//! The native backend holds its own copy of the vault and locks itself when
//! the account's key changes. The refresher periodically syncs, reloads the
//! credential cache and keeps ferrowarden's lock state honest. In file unlock
//! mode it also re-unlocks the vault after it was locked by re-reading the
//! password file. With the KV backend "unlock" is signing in with its own
//! credential files, and "re-unlock" is signing in again.

use std::sync::Arc;
use std::time::Duration;

use crate::config::UnlockMode;
use crate::error::{FerroError, FerroResult};
use crate::events::{Action, Outcome, Reason, SecurityEvent};
use crate::journal::Effect;
use crate::state::AppState;
use crate::vault::model::{ExclusionReport, ManagedState};
use crate::vault::{read_password_file, Vault};

/// Sync the vault backend with Vaultwarden and reload the credential cache.
/// A failed sync (e.g. Vaultwarden briefly down) is logged and the backend's
/// cached copy is used instead. Marks the state locked if the backend reports
/// the vault locked.
///
/// Emits `vault_sync`: always on failure, and on success when the credential
/// count changed or the sync left items out (the native backend, with counts
/// by reason).
pub async fn refresh_credentials(state: &AppState) -> FerroResult<()> {
    refresh_synced(state).await.map(|_| ())
}

/// [`refresh_credentials`], also saying whether the sync with the server
/// worked (`false`: the cache was rebuilt from the backend's older copy). The
/// daily rotation check wants a fresh vault, or none.
pub async fn refresh_synced(state: &AppState) -> FerroResult<bool> {
    let vault = &*state.vault;

    let mut synced = true;
    if let Err(e) = vault.sync().await {
        if matches!(e, FerroError::VaultLocked) {
            state.set_locked(vault.lock_cause()).await;
            return Err(e);
        }
        synced = false;
        tracing::warn!(error = %e, backend = vault.name(), "Vault sync failed; using the cached vault copy");
        emit_sync_failed(state, "sync");
    }

    let listed = vault.list_credentials().await;

    match listed {
        Ok(listing) => {
            // "Last successful sync" for the metrics: the sync and the listing
            // both worked, so the cache is as fresh as the server.
            if synced {
                state.sync_stats.record_success(listing.excluded_count);
            }
            let map = listing.map;
            let count = map.len();
            // Items whose `ferrowarden_approval` value is not `required`
            // still need approval (fail closed). A warning, reported when the
            // number changes, so the operator can fix the spelling.
            let approval_invalid = map
                .values()
                .flatten()
                .filter(|e| e.approval_field_invalid)
                .count();
            let warn_approval = state.sync_stats.swap_approval_invalid(approval_invalid)
                != approval_invalid as u64
                && approval_invalid > 0;
            // Items whose `ferrowarden_approval_max_minutes` cannot be used (not
            // a whole number, given twice, or above `approval.max_grant_minutes`)
            // are treated as `0` (every use needs its own approval), and an item
            // with a cap but no `ferrowarden_approval` field is not made to need
            // approval by it. Both reported when the number changes.
            let global_max = state.config.approval.max_grant_minutes;
            let cap_invalid = map
                .values()
                .flatten()
                .filter(|e| e.approval_cap.unusable(global_max))
                .count();
            let warn_cap_invalid = state.sync_stats.swap_cap_invalid(cap_invalid)
                != cap_invalid as u64
                && cap_invalid > 0;
            let cap_orphan = map
                .values()
                .flatten()
                .filter(|e| {
                    e.approval_cap != crate::vault::model::ApprovalCap::Absent
                        && !e.approval_required
                })
                .count();
            let warn_cap_orphan =
                state.sync_stats.swap_cap_orphan(cap_orphan) != cap_orphan as u64 && cap_orphan > 0;
            // Items whose `ferrowarden_windows` cannot be read: they cannot be
            // used at all (fail closed). Reported when the number changes.
            let windows_invalid = map
                .values()
                .flatten()
                .filter(|e| e.windows.is_invalid())
                .count();
            let warn_windows = state.sync_stats.swap_windows_invalid(windows_invalid)
                != windows_invalid as u64
                && windows_invalid > 0;
            // Items with a rotation reminder field that cannot be used (a
            // value that does not parse, a repeated field): reported when the
            // number changes, so the operator can fix it. The item is simply
            // not tracked by that field.
            let rotation_invalid_ids: Vec<&str> = map
                .values()
                .flatten()
                .filter(|e| e.rotation_field_invalid)
                .map(|e| e.id.as_str())
                .collect();
            let rotation_invalid = rotation_invalid_ids.len();
            let warn_rotation = state.sync_stats.swap_rotation_invalid(rotation_invalid)
                != rotation_invalid as u64
                && rotation_invalid > 0;
            let rotation_invalid_ids: Vec<String> = rotation_invalid_ids
                .into_iter()
                .take(ExclusionReport::MAX_IDS)
                .map(str::to_string)
                .collect();
            let previous = std::mem::replace(&mut *state.credentials.write().await, map).len();
            report_managed(state).await;
            // A session never outlives its source being allowed: the vault
            // just changed, so the ones whose source item is gone, replaced,
            // unbound or hidden from the key are dropped now.
            crate::sessions::sources::prune(state).await;
            tracing::debug!(credential_count = count, "Credential cache refreshed");
            let excluded = listing.excluded.filter(|r| !r.is_empty());
            if count != previous
                || excluded.is_some()
                || warn_approval
                || warn_rotation
                || warn_cap_invalid
                || warn_cap_orphan
                || warn_windows
            {
                let mut event = SecurityEvent::new(Action::VaultSync)
                    .detail("credential_count", count)
                    .detail("previous", previous);
                if let Some(report) = &excluded {
                    // Counts by reason and the (random) ids of the items; never
                    // names or values.
                    tracing::warn!(
                        excluded = report.total(),
                        "Vault items were left out (not readable safely, or their collection hides the password)"
                    );
                    event = event
                        .detail("excluded", report.total())
                        .detail("excluded_reasons", serde_json::json!(report.counts))
                        .detail("excluded_ids", serde_json::json!(report.ids));
                }
                let mut warnings = serde_json::Map::new();
                if warn_approval {
                    tracing::warn!(
                        items = approval_invalid,
                        "Vault items have a ferrowarden_approval field whose value is not \"required\"; they still need approval"
                    );
                    warnings.insert(
                        "approval_field_invalid".to_string(),
                        approval_invalid.into(),
                    );
                }
                if warn_cap_invalid {
                    tracing::warn!(
                        items = cap_invalid,
                        "Vault items have a ferrowarden_approval_max_minutes that is not a whole number from 0 to approval.max_grant_minutes; it is treated as 0 (every use needs its own approval)"
                    );
                    warnings.insert(
                        "approval_max_minutes_invalid".to_string(),
                        cap_invalid.into(),
                    );
                }
                if warn_cap_orphan {
                    tracing::warn!(
                        items = cap_orphan,
                        "Vault items have a ferrowarden_approval_max_minutes but no ferrowarden_approval field; the cap does not make them need approval"
                    );
                    warnings.insert(
                        "approval_max_minutes_without_approval".to_string(),
                        cap_orphan.into(),
                    );
                }
                if warn_windows {
                    tracing::warn!(
                        items = windows_invalid,
                        "Vault items have a ferrowarden_windows field that cannot be read (entries like \"Mon-Fri 02:00-05:00\", separated by semicolons or new lines, at most 16); they cannot be used until it is fixed"
                    );
                    warnings.insert("windows_invalid".to_string(), windows_invalid.into());
                }
                if warn_rotation {
                    tracing::warn!(
                        items = rotation_invalid,
                        "Vault items have a ferrowarden_rotate_days or ferrowarden_rotate_date field that cannot be used (days: a whole number from 1 to 3650; date: YYYY-MM-DD, once); they are not tracked by it"
                    );
                    warnings.insert(
                        "rotation_field_invalid".to_string(),
                        rotation_invalid.into(),
                    );
                    // The random item ids, like the excluded ones: never names.
                    event = event.detail(
                        "rotation_field_invalid_ids",
                        serde_json::json!(rotation_invalid_ids),
                    );
                }
                if !warnings.is_empty() {
                    event = event.detail("warnings", serde_json::Value::Object(warnings));
                }
                state.events.emit(event);
            }
            Ok(synced)
        }
        Err(e) => {
            if matches!(e, FerroError::VaultLocked) {
                state.set_locked(vault.lock_cause()).await;
            } else {
                emit_sync_failed(state, "list");
            }
            Err(e)
        }
    }
}

/// Where the managed collection stands after this sync. When it has become
/// unusable (or its problem changed) say so once: a log line and a `vault_sync`
/// event with a warning, so the operator hears about it before an agent's
/// create request is refused. Creating never falls back to anything else.
async fn report_managed(state: &AppState) {
    let problem = match state.vault.managed_collection().await {
        Ok(ManagedState::Unavailable { problem, .. }) => Some(problem),
        Ok(_) => None,
        // Locked: nothing to say about it.
        Err(_) => return,
    };
    let previous = state
        .sync_stats
        .swap_managed_problem(problem.map(|p| p.code()));
    match problem {
        Some(p) if previous != Some(p.code()) => {
            tracing::warn!(
                reason = p.code(),
                "The managed collection cannot be written to: {}; creating credentials is refused until it is fixed",
                p.describe()
            );
            state
                .events
                .emit(SecurityEvent::new(Action::VaultSync).detail(
                    "warnings",
                    serde_json::json!({ "managed_collection": p.code() }),
                ));
        }
        None if previous.is_some() => {
            tracing::info!("The managed collection can be written to again");
        }
        _ => {}
    }
}

/// The startup rule for the managed collection: when one is configured, it
/// has to be usable, or Ferrowarden does not start (fail closed). `Ok` when
/// none is configured.
pub fn check_managed_at_startup(managed: &ManagedState) -> Result<(), String> {
    match managed {
        ManagedState::Off | ManagedState::Usable(_) => Ok(()),
        ManagedState::Unavailable { problem, .. } => Err(format!(
            "vault.managed.collection is set, but {}. Fix the collection or the account's access to it in Vaultwarden, or unset vault.managed.collection to switch creating off",
            problem.describe()
        )),
    }
}

fn emit_sync_failed(state: &AppState, stage: &'static str) {
    state.events.emit(
        SecurityEvent::new(Action::VaultSync)
            .outcome(Outcome::Failure)
            .reason(Reason::SyncFailed)
            .detail("stage", stage),
    );
}

/// Unlock the vault using the configured password file (file mode only),
/// then refresh the cache and mark the state unlocked. Emits `vault_unlock`
/// with the given `mode` (`"file"` at startup, `"reunlock"` afterwards). A
/// backend that signs in with its own credentials (KV) reports the method
/// instead (`approle` or `token`), at startup and afterwards alike.
pub async fn unlock_from_file(state: &AppState, mode: &'static str) -> FerroResult<()> {
    let mode = state.vault.self_unlock_mode().unwrap_or(mode);
    let event = SecurityEvent::new(Action::VaultUnlock).detail("mode", mode);
    // The intent, before the vault is opened: an unlocked vault is access, so
    // with no journal to say so it stays locked.
    let op = match state.journal.intent(Effect::Widens, &event).await {
        Ok(op) => op,
        Err(e) => {
            state
                .events
                .emit(event.failed_with(&e).status(e.status_code().as_u16()));
            return Err(e);
        }
    };
    let result = unlock_from_file_inner(state).await;
    let event = match &result {
        Ok(()) => event,
        Err(_) => event.outcome(Outcome::Failure).reason(Reason::UnlockFailed),
    };
    state.journal.outcome(op, &event).await;
    state.events.emit(event);
    result
}

async fn unlock_from_file_inner(state: &AppState) -> FerroResult<()> {
    if state.vault.self_unlock_mode().is_some() {
        state.vault.self_unlock().await?;
        // A first sync that did not work is not an unlock: with no listing
        // the vault would be "unlocked" and empty, and no success event
        // would be true. Lock the backend again (its token is dropped) and
        // fail, so that the next attempt (the refresher, or the next
        // request) signs in and tries again.
        match refresh_synced(state).await {
            Ok(true) => {}
            Ok(false) => {
                state.set_locked("vault_locked").await;
                return Err(FerroError::VaultUnavailable);
            }
            Err(e) => {
                state.set_locked("vault_locked").await;
                return Err(e);
            }
        }
        state.set_unlocked().await;
        return Ok(());
    }
    // `Config::validate` refuses file unlock without `unlock_file`, so this
    // error is for a config that skipped validation; it is returned, not
    // assumed away with `expect`.
    let path = state
        .config
        .unlock_file
        .as_ref()
        .ok_or_else(|| FerroError::Config("unlock_file is not set".to_string()))?;
    let password = read_password_file(path)?;
    state.vault.unlock(password).await?;
    // As for the KV sign-in above: a first sync that did not work is not an
    // unlock, so the backend is locked again and the failure is what the
    // event and the lock state both say.
    if let Err(e) = refresh_credentials(state).await {
        state.set_locked("vault_locked").await;
        return Err(e);
    }
    state.set_unlocked().await;
    Ok(())
}

/// File mode only: unlock the vault again right away, instead of waiting for
/// the next refresh — e.g. when a request finds the vault locked. Attempts
/// are serialized, and a caller that waited while another task re-unlocked
/// simply sees the vault unlocked. Returns true when the vault is unlocked
/// afterwards.
pub async fn reunlock_if_possible(state: &AppState) -> bool {
    if state.config.unlock_mode != UnlockMode::File {
        return false;
    }
    let _guard = state.unlock_lock.lock().await;
    if !state.is_locked().await {
        return true;
    }
    match unlock_from_file(state, "reunlock").await {
        Ok(()) => {
            tracing::info!("Vault re-unlocked from password file");
            true
        }
        Err(e) => {
            tracing::warn!(error = %e, "Vault re-unlock failed");
            false
        }
    }
}

/// Spawn the periodic refresher. Does nothing when the interval is 0.
pub fn spawn_refresher(state: Arc<AppState>) {
    let secs = state.config.refresh_interval_secs;
    if secs == 0 {
        tracing::info!("Credential refresh disabled (refresh_interval_secs = 0)");
        return;
    }
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(secs));
        ticker.tick().await; // first tick fires immediately; startup already refreshed
        loop {
            ticker.tick().await;
            if state.is_locked().await {
                reunlock_if_possible(&state).await;
                continue;
            }
            match refresh_credentials(&state).await {
                Ok(()) => {}
                Err(FerroError::VaultLocked) => {
                    tracing::warn!(
                        backend = state.vault.name(),
                        "The vault is locked; marking it locked"
                    );
                    reunlock_if_possible(&state).await;
                }
                Err(e) => tracing::warn!(error = %e, "Credential refresh failed"),
            }
        }
    });
}

#[cfg(test)]
mod tests;
