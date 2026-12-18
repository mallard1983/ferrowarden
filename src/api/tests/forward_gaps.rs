//! Corners of `POST /v1/forward` that the other tests do not reach: the
//! retry after an unlock, a placeholder that changes the URL, the content
//! type of a JSON body.

use super::*;
use crate::vault::fake::FakeVault;

fn fake(state: &AppState) -> &FakeVault {
    match &*state.vault {
        crate::vault::ActiveVault::Fake(f) => f,
        _ => unreachable!("the test state uses the fake vault"),
    }
}

// ── The retry after the vault was found locked ───────────────────────────────

/// An app in file unlock mode whose vault is locked, a key `k`, and a
/// forward by that key that is waiting for the re-unlock: it has been
/// refused as locked, and cannot go on until the returned guard is dropped.
async fn forward_waiting_for_the_unlock() -> (
    Router,
    String,
    tokio::sync::OwnedMutexGuard<()>,
    tokio::task::JoinHandle<(StatusCode, serde_json::Value)>,
    tempfile::TempDir,
) {
    let dir = tempfile::tempdir().unwrap();
    let pw = dir.path().join("unlock");
    std::fs::write(&pw, crate::test_values::random_secret()).unwrap();
    let (app, state) = build_configured("", 1000, None, |c| {
        c.unlock_mode = UnlockMode::File;
        c.unlock_file = Some(pw.clone());
    });
    let (id, token) = make_agent(&app, "k").await;
    assert!(state.is_locked().await);
    // Hold the lock the re-unlock takes, so the request stops there.
    let guard = state.unlock_lock.clone().lock_owned().await;
    let (app2, tok) = (app.clone(), token);
    let held =
        tokio::spawn(async move { forward_as(&app2, &tok, "GET", "http://127.0.0.1:1/x").await });
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(!held.is_finished(), "the forward waits for the unlock");
    (app, id, guard, held, dir)
}

#[tokio::test]
async fn a_key_revoked_while_the_vault_unlocked_is_refused_on_the_retry() {
    let (app, id, guard, held, _dir) = forward_waiting_for_the_unlock().await;
    let (s, _) = admin(&app, "DELETE", &format!("/v1/admin/keys/{id}"), None).await;
    assert_eq!(s, StatusCode::OK);
    drop(guard);
    let (s, j) = held.await.unwrap();
    assert_eq!(s, StatusCode::UNAUTHORIZED, "{j}");
}

#[tokio::test]
async fn a_policy_narrowed_while_the_vault_unlocked_applies_to_the_retry() {
    let (app, id, guard, held, _dir) = forward_waiting_for_the_unlock().await;
    let (s, _) = admin(
        &app,
        "PATCH",
        &format!("/v1/admin/keys/{id}"),
        Some(r#"{"methods":["POST"]}"#),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    drop(guard);
    let (s, j) = held.await.unwrap();
    assert_eq!(s, StatusCode::FORBIDDEN, "{j}");
}

// ── A placeholder that would change where the request goes ───────────────────

/// A local upstream, a login item `nas` bound to it with `value` as its
/// password, and a key. The URL puts the placeholder in the user info.
async fn forward_with_credential_in_url(
    value: &str,
) -> (StatusCode, serde_json::Value, Upstream, Arc<AppState>) {
    let up = upstream(|_, _| http(200, &[], r#"{"ok":true}"#)).await;
    let (app, state) = local_app(|_| {}).await;
    state.credentials.write().await.insert(
        "nas".into(),
        vec![CredentialEntry::login("n1", &[&up.base()])],
    );
    fake(&state).set_password("n1", value);
    fake(&state).show(&state.credentials.read().await.clone());
    let (_, token) = make_agent(&app, "agent-a").await;
    let url = format!("http://user:{{{{vault:nas}}}}@{}/x", up.addr);
    let (s, r) = fwd(
        &app,
        &token,
        json!({"request": {"method": "GET", "url": url}}),
    )
    .await;
    (s, r, up, state)
}

#[tokio::test]
async fn a_value_that_moves_the_host_is_refused_and_nothing_is_sent() {
    // The value ends the user info early and names another host.
    let value = format!("{}@evil.example/z", crate::test_values::random_secret());
    let (s, r, up, state) = forward_with_credential_in_url(&value).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{r}");
    assert!(
        r["error"].as_str().unwrap().contains("may not change"),
        "{r}"
    );
    assert_eq!(up.hits(), 0, "nothing was sent");
    assert!(!r.to_string().contains(&value));
    assert!(!all_events_text(&state).contains(&value));
}

#[tokio::test]
async fn a_value_that_makes_the_url_invalid_is_refused_and_nothing_is_sent() {
    // A slash in the user info: the "host" becomes the user, and the "port"
    // is not a number.
    let value = format!("{}/b", crate::test_values::random_secret());
    let (s, r, up, state) = forward_with_credential_in_url(&value).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{r}");
    assert!(
        r["error"].as_str().unwrap().contains("invalid after"),
        "{r}"
    );
    assert_eq!(up.hits(), 0, "nothing was sent");
    assert!(!r.to_string().contains(&value));
    assert!(!all_events_text(&state).contains(&value));
}

// ── Bodies ───────────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_json_array_body_is_substituted_and_keeps_the_content_type_the_agent_set() {
    let up = upstream(|_, _| http(200, &[], r#"{"ok":true}"#)).await;
    let (app, state) = local_app(|_| {}).await;
    state.credentials.write().await.insert(
        "nas".into(),
        vec![CredentialEntry::login("n1", &[&up.base()])],
    );
    let value = crate::test_values::random_secret();
    fake(&state).set_password("n1", &value);
    fake(&state).show(&state.credentials.read().await.clone());
    let (_, token) = make_agent(&app, "agent-a").await;
    let send = |headers: serde_json::Value| {
        let (app, token, base) = (app.clone(), token.clone(), up.base());
        async move {
            fwd(
                &app,
                &token,
                json!({"request": {
                    "method": "POST",
                    "url": format!("{base}/x"),
                    "headers": headers,
                    "body": ["{{vault:nas}}", {"k": ["{{vault:nas}}"]}, 5]
                }}),
            )
            .await
        }
    };
    // The agent names its own content type: it is sent, and no other.
    let (s, r) = send(json!({"Content-Type": "application/vnd.test+json"})).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    let seen = up.requests().remove(0);
    let lower = seen.to_ascii_lowercase();
    assert!(
        lower.contains("content-type: application/vnd.test+json"),
        "{seen}"
    );
    assert_eq!(lower.matches("content-type:").count(), 1, "{seen}");
    assert!(seen.contains(&format!(r#"["{value}",{{"k":["{value}"]}},5]"#)));
    // It names none: JSON is the default.
    let (s, r) = send(json!({})).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    let seen = up.requests().remove(1).to_ascii_lowercase();
    assert!(seen.contains("content-type: application/json"), "{seen}");
}

// ── The key header ───────────────────────────────────────────────────────────

#[tokio::test]
async fn an_agent_key_header_that_is_not_text_is_an_invalid_key() {
    let (app, state) = app_with_state("");
    state.set_unlocked().await;
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/credentials")
                .header(
                    "x-agent-key",
                    axum::http::HeaderValue::from_bytes(&[0xff, 0xfe, 0xfd]).unwrap(),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let events = events_of(&state, "agent_auth");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["event"]["reason"], "invalid_key");
}
