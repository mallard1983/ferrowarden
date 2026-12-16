use axum::{extract::State, http::HeaderMap, Json};
use serde::Deserialize;
use std::sync::Arc;
use zeroize::Zeroizing;

use crate::api::admin::authenticate_admin;
use crate::api::strict_json::StrictJson;
use crate::config::UnlockMode;
use crate::error::{FerroError, FerroResult};
use crate::events::{emit_rejected, Action, Outcome, Reason, SecurityEvent};
use crate::journal::Effect;
use crate::middleware::request_context::RequestContext;
use crate::state::AppState;
use crate::vault::refresh::refresh_credentials;
use crate::vault::Vault;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnlockPayload {
    /// The vault master password. Consumed and zeroed immediately after use.
    pub password: Zeroizing<String>,
}

/// POST /v1/unlock
///
/// Manual unlock mode only. The operator POSTs the master password once after
/// boot. The password is zeroed immediately after the vault confirms unlock.
/// Returns 404 in file unlock mode — the endpoint does not exist.
pub async fn unlock(
    State(state): State<Arc<AppState>>,
    ctx: RequestContext,
    headers: HeaderMap,
    body: Result<StrictJson<UnlockPayload>, FerroError>,
) -> FerroResult<Json<serde_json::Value>> {
    const ENDPOINT: &str = "/v1/unlock";

    // Wrap the password in Zeroizing immediately so it's wiped even if we
    // return early (including when authentication fails below).
    let body = body.map(|StrictJson(payload)| payload.password);

    // Only the admin can call this endpoint — and only after that is the body
    // looked at, so an unauthenticated caller learns nothing from parse errors.
    authenticate_admin(&state, &ctx, &headers, ENDPOINT)?;
    let password = match body {
        Ok(password) => password,
        Err(e) => {
            emit_rejected(&state.events, &ctx, None, ENDPOINT, &e);
            return Err(e);
        }
    };

    let event = SecurityEvent::new(Action::VaultUnlock)
        .request(&ctx)
        .detail("mode", "manual");

    // Endpoint disabled in file mode
    if state.config.unlock_mode == UnlockMode::File {
        let e = FerroError::UnlockEndpointDisabled;
        state
            .events
            .emit(event.failed_with(&e).status(e.status_code().as_u16()));
        return Err(e);
    }

    // One unlock at a time (the file mode's re-unlock takes the same lock):
    // a second unlock whose first sync fails, and locks the backend again,
    // cannot do so under one that has just succeeded.
    let _one_at_a_time = state.unlock_lock.lock().await;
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
    let result = async {
        state.vault.unlock(password).await?;
        // Sync and refresh the credential cache now that the vault is
        // unlocked. A first sync that did not work is not an unlock: the
        // backend is locked again, so that what the event says (failed) and
        // what the server is (locked) agree, and the next attempt starts
        // from the beginning (#136).
        if let Err(e) = refresh_credentials(&state).await {
            state.set_locked("vault_locked").await;
            return Err(e);
        }
        Ok(())
    }
    .await;

    match result {
        Ok(()) => {
            state.set_unlocked().await;
            tracing::info!("Vault unlocked via manual endpoint");
            let event = event.status(200);
            state.journal.outcome(op, &event).await;
            state.events.emit(event);
            Ok(Json(serde_json::json!({ "status": "unlocked" })))
        }
        Err(e) => {
            let event = event
                .outcome(Outcome::Failure)
                .reason(Reason::UnlockFailed)
                .status(e.status_code().as_u16());
            state.journal.outcome(op, &event).await;
            state.events.emit(event);
            Err(e)
        }
    }
}
