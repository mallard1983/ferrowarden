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

/// A target that repeats the request line and the `Authorization` header: the
/// value comes back as the URL parser wrote it, and as the token the HTTP
/// client made of the URL's password.
#[tokio::test]
async fn a_value_echoed_in_the_form_it_was_sent_is_scrubbed() {
    let up = upstream(|path, headers| {
        let auth = headers.get("authorization").cloned().unwrap_or_default();
        http(
            200,
            &[("X-Auth", &auth)],
            &format!("you sent {path} {auth}"),
        )
    })
    .await;
    let (app, state) = local_app(|_| {}).await;
    let value = format!("p!a \"s<{}>", crate::test_values::random_secret());
    {
        let mut creds = state.credentials.write().await;
        creds.insert(
            "odd".to_string(),
            vec![CredentialEntry::login("id_odd", &[&up.base()])],
        );
        let crate::vault::ActiveVault::Fake(fake) = &*state.vault else {
            unreachable!("the test state uses the fake vault")
        };
        fake.show(&creds);
        fake.set_password("id_odd", &value);
    }
    let (_, token) = make_agent(&app, "agent-a").await;
    let host = up.base().replace("http://", "");
    for url in [
        format!("http://{host}/q?k={{{{vault:odd}}}}&z=1"),
        format!("http://{host}/a/{{{{vault:odd}}}}/b"),
        format!("http://user:{{{{vault:odd}}}}@{host}/"),
    ] {
        let payload = json!({"request": {"method": "GET", "url": url}});
        let (status, body) = fwd(&app, &token, payload).await;
        assert_eq!(status, StatusCode::OK);
        let text = body["body"].as_str().unwrap();
        // The echo with the value gone, and nothing more taken out of it.
        let expected = if url.contains("user:") {
            "you sent / Basic [REDACTED]"
        } else if url.contains("/q?") {
            "you sent /q?k=[REDACTED]&z=1 "
        } else {
            "you sent /a/[REDACTED]/b "
        };
        assert!(text == expected, "the value or a form of it came back");
        if url.contains("user:") {
            assert!(body["headers"]["x-auth"] == "Basic [REDACTED]");
        }
    }
}

/// The key's policy changes while the login is at the target: the session the
/// answer holds is not kept for the new policy.
#[tokio::test]
async fn a_login_that_was_out_during_a_policy_change_stores_no_session() {
    let held: Arc<std::sync::OnceLock<(Arc<AppState>, String)>> = Arc::default();
    let changing = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let ticket = crate::test_values::random_secret();
    let (during, sent, now) = (held.clone(), ticket.clone(), changing.clone());
    let up = upstream(move |_, _| {
        let changes = now.load(std::sync::atomic::Ordering::SeqCst);
        if let Some((state, key_id)) = during.get().filter(|_| changes) {
            let cause = crate::sessions::DeleteCause::KeyPolicyChange;
            crate::sessions::clear_key(state, key_id, cause);
        }
        http(200, &[], &format!(r#"{{"ticket":"{sent}"}}"#))
    })
    .await;
    let (app, state) = local_app(|_| {}).await;
    let (id, token) = make_agent(&app, "agent-a").await;
    let login = json!({
        "request": {"method": "POST", "url": format!("{}/login", up.base())},
        "capture": [{"from": "json:/ticket", "as": "t"}]
    });
    let (_, body) = fwd(&app, &token, login.clone()).await;
    assert_eq!(body["captures"][0]["status"], "captured");
    // From now on the change happens while the request is out.
    assert!(held.set((state.clone(), id.clone())).is_ok());
    let (status, body) = fwd(&app, &token, login.clone()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["captures"][0]["status"], "key_changed");
    assert!(body["body"] == r#"{"ticket":"[REDACTED]"}"#);
    assert!(state.sessions.values_for_key(&id).is_empty());
    // A login made after the change is under the new policy, and is kept.
    changing.store(false, std::sync::atomic::Ordering::SeqCst);
    let (_, body) = fwd(&app, &token, login).await;
    assert_eq!(body["captures"][0]["status"], "captured");
    assert_eq!(state.sessions.values_for_key(&id).len(), 1);
}

// ── A session removed between its capture and the scrub set ──────────────────

/// A login whose answer carries the ticket in its body and in a header, and
/// whose stored session `hook` changes right after the capture, before the
/// answer is scrubbed.
async fn login_changed_after_capture(
    hook: impl FnOnce(&crate::sessions::SessionStore, &str) + Send + 'static,
) -> (serde_json::Value, String, Arc<AppState>) {
    let ticket = crate::test_values::random_secret();
    let sent = ticket.clone();
    let up = upstream(move |_, _| {
        http(
            200,
            &[("X-Ticket", sent.as_str())],
            &format!(r#"{{"ticket":"{sent}"}}"#),
        )
    })
    .await;
    let (app, state) = local_app(|_| {}).await;
    let (id, token) = make_agent(&app, "agent-a").await;
    state
        .sessions
        .after_next_insert(move |store| hook(store, &id));
    let login = json!({
        "request": {"method": "POST", "url": format!("{}/login", up.base())},
        "capture": [{"from": "json:/ticket", "as": "t"}]
    });
    let (status, body) = fwd(&app, &token, login).await;
    assert_eq!(status, StatusCode::OK);
    (body, ticket, state)
}

fn assert_ticket_captured(body: &serde_json::Value, ticket: &str) {
    assert_eq!(body["captures"][0]["status"], "captured");
    assert!(!body.to_string().contains(ticket), "the ticket is hidden");
    assert!(body["body"] == r#"{"ticket":"[CAPTURED:t]"}"#);
    assert!(body["headers"]["x-ticket"] == "[CAPTURED:t]");
}

#[tokio::test]
async fn a_session_deleted_right_after_its_capture_is_still_hidden() {
    let (body, ticket, state) = login_changed_after_capture(|store, id| {
        assert!(store.remove(id, "t", chrono::Utc::now()));
    })
    .await;
    assert_ticket_captured(&body, &ticket);
    assert_eq!(state.sessions.active(chrono::Utc::now()), 0);
}

#[tokio::test]
async fn a_session_cleared_right_after_its_capture_is_still_hidden() {
    let (body, ticket, _state) = login_changed_after_capture(|store, _| {
        store.clear_all(chrono::Utc::now());
    })
    .await;
    assert_ticket_captured(&body, &ticket);
}

#[tokio::test]
async fn a_session_replaced_right_after_its_capture_is_still_hidden() {
    let (body, ticket, _state) = login_changed_after_capture(|store, id| {
        // Another login of the same key stores a new value under the name.
        let origin = crate::sessions::Origin::of(&"http://127.0.0.1:1/".parse().unwrap()).unwrap();
        let owner = crate::sessions::Owner {
            key_id: id,
            key_name: "agent-a",
            origin: &origin,
            generation: store.generation(),
            key_generation: store.key_generation(id),
            sources: &[],
            bound: &[],
        };
        let now = chrono::Utc::now();
        let other = zeroize::Zeroizing::new(crate::test_values::random_secret());
        let later = now + chrono::Duration::minutes(5);
        assert!(store.insert(&owner, "t", other, later, now, 8).is_ok());
    })
    .await;
    assert_ticket_captured(&body, &ticket);
}
