//! The admin UI with the KV backend: its sign-in uses the Vaultwarden master
//! password, which a KV store does not have, so it refuses clearly. Signing
//! in through the store is part 2 of #75.

use super::*;
use crate::config::{KvConfig, VaultBackend};

/// The UI over an `AppState` whose backend is KV (never contacted: nothing
/// here unlocks it).
async fn kv_harness() -> Harness {
    let h = harness(Opts::default()).await;
    let mut config = h.app.config.clone();
    config.vault.backend = VaultBackend::Kv;
    config.vault.kv = KvConfig {
        address: "https://127.0.0.1:9".to_string(),
        role_id_file: "/nonexistent/role_id".to_string(),
        secret_id_file: "/nonexistent/secret_id".to_string(),
        ..Default::default()
    };
    let app = Arc::new(AppState::try_new(config, h.app.events.clone()).unwrap());
    assert_eq!(crate::vault::Vault::name(&*app.vault), "kv");
    let ui = UiState::new(app.clone()).unwrap();
    Harness {
        router: router(ui.clone()),
        ui,
        app,
        ..h
    }
}

#[tokio::test]
async fn the_sign_in_page_says_it_is_not_available_with_the_kv_backend() {
    let h = kv_harness().await;
    let mut b = Browser::new();
    for path in ["/ui/login", "/ui/login?next=%2Fui%2Fapprovals", "/ui/"] {
        let r = b.get(&h, path).await;
        let r = if r.status == StatusCode::SEE_OTHER {
            b.get(&h, r.location()).await
        } else {
            r
        };
        assert_eq!(r.status, StatusCode::NOT_IMPLEMENTED, "{path}");
        assert!(r.body.contains("Sign-in is not available"), "{path}");
        assert!(
            r.body.contains("KV backend") && r.body.contains("part 2"),
            "{path}"
        );
        // No form: nothing to type a password into.
        assert!(!r.body.contains("name=\"password\""), "{path}");
        assert!(r.set_cookies().is_empty(), "{path}");
    }
}

#[tokio::test]
async fn a_posted_password_is_refused_unread_and_nothing_goes_to_vaultwarden() {
    let h = kv_harness().await;
    let mut b = Browser::new();
    let pw = crate::test_values::random_secret();
    let r = b
        .post(
            &h,
            "/ui/login",
            &[("csrf", "whatever"), ("password", &pw), ("next", "/ui/")],
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_IMPLEMENTED);
    assert!(r.body.contains("Sign-in is not available"));
    assert!(r.set_cookies().is_empty());
    assert_eq!(h.mock.token_calls(), 0);
    assert_eq!(h.mock.with(|m| m.prelogin_calls), 0);
    // The attempt is on record, as a failure, and the password is nowhere.
    let event = h.last_login_event();
    assert_eq!(event["event"]["outcome"], "failure");
    assert_eq!(event["http"]["response"]["status_code"], 501);
    h.assert_not_logged(&[&pw]);
    assert!(!r.body.contains(&pw));
    // No session was started, whatever the second page says.
    assert_eq!(h.ui.live_sessions(), 0);
}

#[tokio::test]
async fn a_forged_second_factor_post_does_not_start_a_session_either() {
    let h = kv_harness().await;
    let mut b = Browser::new();
    let r = b
        .post(
            &h,
            "/ui/login/2fa",
            &[
                ("csrf", "x"),
                ("provider", "authenticator"),
                ("action", "verify"),
                ("code", "123456"),
            ],
        )
        .await;
    assert_ne!(r.status, StatusCode::OK);
    assert_eq!(h.ui.live_sessions(), 0);
    assert!(b.cookies.iter().all(|(n, _)| !n.contains("session")));
    assert_eq!(h.mock.token_calls(), 0);
}
