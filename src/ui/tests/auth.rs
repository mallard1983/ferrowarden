//! Branches of the UI's state and gate that the other UI tests left unrun
//! (issue #102): failures at start, who is recorded as the actor, and the
//! gate's answer to a request that carries no context.

use super::*;
use crate::ui::session::Method;

/// The UI state for `config` with the harness's vault fake.
fn ui_for(config: Config) -> Result<Arc<UiState>, String> {
    let app = AppState::new(config, Arc::new(EventLog::buffer_only(10)));
    UiState::new(Arc::new(app))
}

#[tokio::test]
async fn the_ui_does_not_start_with_a_kv_login_it_cannot_build() {
    let h = harness(Opts::default()).await;
    let dir = tempfile::tempdir().unwrap();
    let mut config = h.app.config.clone();
    config.vault.backend = crate::config::VaultBackend::Kv;
    config.vault.kv.address = "https://127.0.0.1:1".to_string();
    config.vault.kv.ca_file = dir.path().join("no-such-ca.pem").display().to_string();
    assert!(ui_for(config).is_err());
}

#[tokio::test]
async fn the_ui_does_not_start_when_the_local_account_store_is_not_valid() {
    let h = harness(Opts::default()).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ui_accounts.json");
    std::fs::write(&path, "not json").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let mut config = h.app.config.clone();
    config.ui.local_accounts = true;
    config.ui.local_accounts_file = Some(path);
    let Err(message) = ui_for(config) else {
        panic!("a store that is not valid stops the start");
    };
    assert!(message.starts_with("local accounts store:"), "{message}");
}

/// A live session of `method` signed in as `account`.
fn view(h: &Harness, method: Method, account: Option<&str>) -> crate::ui::session::SessionView {
    let now = h.ui.now();
    let mut sessions = crate::ui::lock(&h.ui.sessions);
    let (id, _) = sessions
        .create_for(now, method, account.map(str::to_string))
        .unwrap();
    let crate::ui::session::Lookup::Valid(view) = sessions.lookup(&id, now) else {
        panic!("valid")
    };
    view
}

#[tokio::test]
async fn the_actor_of_a_decision_names_the_way_of_signing_in() {
    let h = harness(Opts::default()).await;
    let kv = view(&h, Method::KvUserpass, Some("alice"));
    let local = view(&h, Method::Local, Some("alice"));
    let vw = view(&h, Method::Vaultwarden, Some(EMAIL));
    assert_eq!(h.ui.session_actor_or(&kv, "x").await, "alice (kv)");
    assert_eq!(h.ui.session_actor_or(&local, "x").await, "alice (local)");
    // A Vaultwarden session keeps the vault account as it is.
    assert_eq!(h.ui.session_actor_or(&vw, "x").await, EMAIL);
}

#[tokio::test]
async fn the_fallback_is_used_only_when_no_account_is_known() {
    let h = harness(Opts::default()).await;
    // The vault reports no account and the session names none.
    fake_vault(&h.app).set_email(None);
    let nameless = view(&h, Method::Vaultwarden, None);
    assert_eq!(h.ui.session_account(&nameless).await, "");
    assert_eq!(
        h.ui.session_account_or(&nameless, "fallback").await,
        "fallback"
    );
    assert_eq!(
        h.ui.session_actor_or(&nameless, "fallback").await,
        "fallback"
    );
    // A session with an account never uses it.
    let named = view(&h, Method::Local, Some("alice"));
    assert_eq!(h.ui.session_account_or(&named, "fallback").await, "alice");
}

#[tokio::test]
async fn the_gate_treats_a_request_without_context_as_loopback_and_still_answers() {
    // Without the request-context layer: the gate has to cope on its own.
    let h = harness(Opts::default()).await;
    let app = Router::new()
        .route("/ui/login", axum::routing::get(|| async { "ok" }))
        .layer(axum::middleware::from_fn_with_state(
            h.ui.clone(),
            crate::ui::gate,
        ));
    let response = app
        .oneshot(
            Request::builder()
                .uri("/ui/login")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    // The listener is TLS in this harness, so the request counts as secure.
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().contains_key("content-security-policy"));
}
