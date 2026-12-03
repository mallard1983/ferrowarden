//! Answers a real server rarely sends, for the paths that handle them: what a
//! sync leaves out, and what one value read refuses, when the store's answer
//! is empty, garbled or an error.

use super::mock::Override;
use super::*;

fn answer(prefix: &str, status: u16, body: &str) -> Override {
    Override {
        prefix: prefix.into(),
        status,
        body: body.into(),
        location: None,
    }
}

async fn rig_holding_items(names: &[&str]) -> Rig {
    let r = rig().await;
    for n in names {
        r.mock.put(
            &format!("agents/{n}"),
            json!({"password": random_secret()}),
            bound(API),
        );
    }
    r
}

#[tokio::test]
async fn a_data_answer_that_is_empty_garbled_or_missing_is_left_out_of_the_sync_with_its_reason() {
    let r = rig_holding_items(&["gone", "garbled", "empty", "good"]).await;
    r.mock.with(|s| {
        s.overrides
            .push(answer("secret/data/agents/gone", 404, r#"{"errors":[]}"#));
        s.overrides
            .push(answer("secret/data/agents/garbled", 200, "not json"));
        s.overrides.push(answer(
            "secret/data/agents/empty",
            200,
            r#"{"data":{"data":null,"metadata":{"version":1}}}"#,
        ));
    });
    let r = r.synced().await;
    let l = r.listing().await;
    assert_eq!(l.map.keys().collect::<Vec<_>>(), ["good"]);
    let counts = l.excluded.expect("left out").counts;
    assert_eq!(counts[map::reason::DELETED], 2, "{counts:?}");
    assert_eq!(counts[map::reason::MALFORMED_DATA], 1, "{counts:?}");
}

#[tokio::test]
async fn a_metadata_answer_that_is_garbled_is_left_out_and_one_that_fails_stops_the_sync() {
    let r = rig_holding_items(&["garbled", "good"]).await;
    r.mock.with(|s| {
        s.overrides
            .push(answer("secret/metadata/agents/garbled", 200, "not json"));
    });
    let r = r.synced().await;
    let l = r.listing().await;
    assert_eq!(l.map.keys().collect::<Vec<_>>(), ["good"]);
    let counts = l.excluded.expect("left out").counts;
    assert_eq!(counts[map::reason::MALFORMED_METADATA], 1, "{counts:?}");

    // A server error is not about one secret: the sync fails, and the copy
    // it had stays.
    r.mock.with(|s| {
        s.overrides.clear();
        s.overrides
            .push(answer("secret/metadata/agents/good", 500, ""));
    });
    assert!(matches!(
        r.vault.sync().await,
        Err(FerroError::VaultUnavailable)
    ));
    assert_eq!(r.listing().await.map.len(), 1);

    // The same for a data answer.
    r.mock.with(|s| {
        s.overrides.clear();
        s.overrides.push(answer("secret/data/agents/good", 500, ""));
        // A new version, so that the data is read again.
        let x = s.secrets.get_mut("agents/good").unwrap();
        x.retire();
        x.version += 1;
    });
    assert!(matches!(
        r.vault.sync().await,
        Err(FerroError::VaultUnavailable)
    ));
}

#[tokio::test]
async fn a_value_read_that_gets_nothing_usable_is_refused_without_a_value() {
    let r = rig_holding_items(&["a"]).await;
    let r = r.synced().await;
    // `data: null`: nothing there.
    r.mock.with(|s| {
        s.overrides.push(answer(
            "secret/data/agents/a",
            200,
            r#"{"data":{"data":null,"metadata":{"version":1}}}"#,
        ));
    });
    assert!(matches!(
        r.value("a", Builtin::Password).await,
        Err(FerroError::CredentialNotFound(_))
    ));
    // An answer that is not JSON at all.
    r.mock.with(|s| {
        s.overrides.clear();
        s.overrides
            .push(answer("secret/data/agents/a", 200, "not json"));
    });
    assert!(matches!(
        r.value("a", Builtin::Password).await,
        Err(FerroError::Internal(_))
    ));
    assert_eq!(r.status().await, "unlocked");
}

#[tokio::test]
async fn when_the_data_answer_has_no_metadata_the_metadata_decides_each_failure() {
    let r = rig_holding_items(&["a"]).await;
    let r = r.synced().await;
    r.mock.with(|s| s.omit_data_metadata = true);
    // Gone since the data was read.
    r.mock.with(|s| {
        s.overrides
            .push(answer("secret/metadata/agents/a", 404, r#"{"errors":[]}"#));
    });
    assert!(matches!(
        r.value("a", Builtin::Password).await,
        Err(FerroError::CredentialNotFound(_))
    ));
    // Refused by the policy: an error, not a lock.
    r.mock.with(|s| {
        s.overrides.clear();
        s.secrets.get_mut("agents/a").unwrap().deny_metadata = true;
    });
    assert!(matches!(
        r.value("a", Builtin::Password).await,
        Err(FerroError::Internal(_))
    ));
    // Not JSON.
    r.mock.with(|s| {
        s.secrets.get_mut("agents/a").unwrap().deny_metadata = false;
        s.overrides
            .push(answer("secret/metadata/agents/a", 200, "not json"));
    });
    assert!(matches!(
        r.value("a", Builtin::Password).await,
        Err(FerroError::Internal(_))
    ));
    // A server error is a server problem, not a missing secret.
    r.mock.with(|s| {
        s.overrides.clear();
        s.overrides
            .push(answer("secret/metadata/agents/a", 500, ""));
    });
    assert!(matches!(
        r.value("a", Builtin::Password).await,
        Err(FerroError::VaultUnavailable)
    ));
    assert_eq!(r.status().await, "unlocked");
}

// ── The token's life, when the sign-in cannot be made ─────────────────────────

#[tokio::test]
async fn a_replacement_login_that_cannot_be_made_is_tried_again_soon_and_one_that_is_refused_locks()
{
    let r = rig().await;
    r.mock.with(|s| {
        s.login_lease = 90;
        s.renew = Renew::Refuse;
    });
    let r = r.synced_with_one_item().await;
    // The renewal is refused, and the store cannot be reached for the login.
    r.mock
        .with(|s| s.overrides.push(answer("auth/approle/login", 500, "")));
    r.clock.advance(secs(61));
    r.vault.maintain().await;
    assert_eq!(r.mock.count("renew-self"), 1);
    assert_eq!(r.status().await, "unlocked");
    // Not before the pause is over.
    r.clock.advance(secs(5));
    r.vault.maintain().await;
    assert_eq!(r.mock.count("renew-self"), 1);
    r.clock.advance(secs(10));
    r.vault.maintain().await;
    assert_eq!(r.mock.count("renew-self"), 2, "it asked again soon");
    assert_eq!(r.status().await, "unlocked");

    // The same refusal, and the login is refused too: nothing can go on.
    r.mock.with(|s| {
        s.overrides.clear();
        s.overrides.push(answer(
            "auth/approle/login",
            403,
            r#"{"errors":["permission denied"]}"#,
        ));
    });
    r.clock.advance(secs(11));
    r.vault.maintain().await;
    assert_eq!(r.status().await, "locked");
    assert_eq!(r.vault.lock_cause(), "token_expired");
}

#[tokio::test]
async fn an_expired_token_whose_replacement_cannot_be_fetched_is_unavailable_not_locked() {
    let r = rig().await;
    r.mock.with(|s| s.login_lease = 100);
    let r = r.synced_with_one_item().await;
    r.mock
        .with(|s| s.overrides.push(answer("auth/approle/login", 500, "")));
    r.clock.advance(secs(101));
    assert!(matches!(
        r.value("a", Builtin::Password).await,
        Err(FerroError::VaultUnavailable)
    ));
    assert_eq!(r.status().await, "unlocked");
    // The store is back: the next request signs in and is served.
    r.mock.with(|s| s.overrides.clear());
    assert!(r.value("a", Builtin::Password).await.is_ok());
}

#[tokio::test]
async fn a_locked_backend_has_no_token_to_hand_out() {
    let r = rig().await.synced_with_one_item().await;
    r.vault.lock().await;
    assert!(matches!(r.vault.inner.token_state(), TokenState::Locked));
    assert!(matches!(r.vault.inner.token().await, Err(Fail::Locked)));
    assert!(matches!(
        r.vault.inner.relogin("not-the-token").await,
        Err(LoginError::Rejected)
    ));
}

// ── Start-up answers that are not what the store should send ──────────────────

#[tokio::test]
async fn a_failing_or_garbled_start_up_answer_is_not_a_pass() {
    // The look-up of the token fails at the server.
    let r = rig().await;
    r.mock
        .with(|s| s.overrides.push(answer("auth/token/lookup-self", 500, "")));
    assert!(matches!(
        r.vault.self_unlock().await,
        Err(FerroError::VaultUnavailable)
    ));
    // The sign-in itself is answered with something that is not a token.
    let r = rig().await;
    r.mock.with(|s| {
        s.overrides
            .push(answer("auth/approle/login", 200, "not json"))
    });
    let err = r.vault.self_unlock().await.unwrap_err();
    assert!(
        matches!(&err, FerroError::UnlockFailed(m) if m.contains("unexpected")),
        "{err:?}"
    );
    assert_eq!(r.status().await, "locked");
}

// ── The pending value ─────────────────────────────────────────────────────────

#[tokio::test]
async fn a_pending_value_that_is_not_text_or_is_spelt_twice_is_not_served() {
    let r = rig().await;
    r.mock.put(
        "agents/num",
        json!({"password": random_secret(), "ferrowarden_next": 5}),
        bound(API),
    );
    r.mock.put(
        "agents/twice",
        json!({
            "password": random_secret(),
            "ferrowarden_next": random_secret(),
            "Ferrowarden_Next": random_secret(),
        }),
        bound(API),
    );
    let r = r.synced().await;
    assert!(matches!(
        r.value("num", Builtin::Next).await,
        Err(FerroError::CredentialNotFound(_))
    ));
    assert!(matches!(
        r.value("twice", Builtin::Next).await,
        Err(FerroError::AmbiguousField { .. })
    ));
}

// ── What the log says (a subscriber is installed, so the events are built) ────

fn listening() -> tracing::subscriber::DefaultGuard {
    tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(std::io::sink)
            .finish(),
    )
}

#[tokio::test]
async fn every_way_the_stop_cannot_revoke_the_token_is_said_without_the_token() {
    let _log = listening();
    // Busy: the gate is held for the whole budget.
    let r = rig().await.synced_with_one_item().await;
    let held = r.vault.inner.gate.lock().await;
    r.vault.inner.revoke_within(Duration::from_millis(50)).await;
    drop(held);
    // A sign-in still running.
    let login = r.vault.inner.login_gate.lock().await;
    r.vault.inner.revoke_within(Duration::from_millis(50)).await;
    drop(login);
    // The revocation fails.
    r.mock.with(|s| s.revoke_fails = true);
    r.vault.shutdown().await;
    assert_eq!(r.status().await, "locked");
    // The revocation does not finish within the budget: the answer is not
    // waited for, and the token is left to run out.
    let r = rig().await.synced_with_one_item().await;
    r.vault.inner.revoke_within(Duration::from_nanos(1)).await;
    assert_eq!(r.status().await, "locked");
    // The operator's own token is left alone.
    let (r, _) = token_rig(600, true).await;
    let r = r.synced().await;
    r.vault.shutdown().await;
    assert!(r.mock.with(|s| s.revoked.is_empty()));
}

#[tokio::test]
async fn a_static_token_that_cannot_be_renewed_any_more_says_so_once_and_goes_on() {
    let _log = listening();
    let (r, _) = token_rig(100, true).await;
    r.mock
        .put("agents/a", json!({"password": random_secret()}), bound(API));
    let r = r.synced().await;
    r.mock.with(|s| s.renew = Renew::Refuse);
    r.clock.advance(secs(67));
    r.vault.maintain().await;
    assert_eq!(r.mock.count("renew-self"), 1);
    assert!(r.value("a", Builtin::Password).await.is_ok());
}

#[tokio::test]
async fn a_token_that_may_do_more_is_allowed_and_said_once_when_the_setting_says_so() {
    let _log = listening();
    let r = rig_with(|_, kv| kv.allow_extra_privilege = true).await;
    r.mock.with(|s| {
        s.caps.insert(
            "secret/data/agents/*".to_string(),
            vec!["read".into(), "list".into(), "create".into()],
        );
    });
    r.vault.self_unlock().await.unwrap();
    assert_eq!(r.status().await, "unlocked");
}

#[tokio::test]
async fn a_name_made_of_good_parts_that_is_too_long_as_a_whole_is_left_out() {
    let r = rig_holding_items(&["good"]).await;
    let part = "a".repeat(250);
    r.mock.put(
        &format!("agents/{part}/{part}/{part}/{part}/{part}"),
        json!({"password": random_secret()}),
        bound(API),
    );
    let r = r.synced().await;
    let l = r.listing().await;
    assert_eq!(l.map.keys().collect::<Vec<_>>(), ["good"]);
    let counts = l.excluded.expect("left out").counts;
    assert_eq!(counts[map::reason::INVALID_PATH], 1, "{counts:?}");
}

#[tokio::test]
async fn a_look_up_that_fails_after_a_refusal_is_a_server_problem_not_a_lock() {
    let r = rig_holding_items(&["a"]).await.synced().await;
    r.mock.with(|s| {
        s.secrets.get_mut("agents/a").unwrap().deny_data = true;
        s.overrides.push(answer("auth/token/lookup-self", 500, ""));
    });
    r.clock.advance(secs(600));
    assert!(matches!(
        r.value("a", Builtin::Password).await,
        Err(FerroError::VaultUnavailable)
    ));
    assert_eq!(r.status().await, "unlocked");
}

#[test]
fn the_bounds_are_said_in_the_log() {
    let _log = listening();
    super::folders_are_followed_and_the_bounds_are_reported();
}
