//! The KV backend inside the whole service: the API router over a real
//! `AppState`, an upstream that echoes what it was sent, and the mock store.

use super::*;

async fn call(
    app: &axum::Router,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> (axum::http::StatusCode, Json) {
    use tower::ServiceExt;
    let mut req = axum::http::Request::builder().method(method).uri(path);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let body = match body {
        Some(b) => {
            req = req.header("content-type", "application/json");
            axum::body::Body::from(b.to_string())
        }
        None => axum::body::Body::empty(),
    };
    let resp = app.clone().oneshot(req.body(body).unwrap()).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Json::Null))
}

const ADMIN: [(&str, &str); 1] = [("x-admin-key", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")];

/// An upstream on the loopback that records the `Authorization` header it got
/// and answers with it, as an API that echoes would.
async fn echo_upstream() -> (std::net::SocketAddr, Arc<Mutex<Vec<String>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    let app = axum::Router::new().fallback(move |headers: axum::http::HeaderMap| {
        let log = log.clone();
        async move {
            let auth = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            log.lock().unwrap().push(auth.clone());
            axum::Json(json!({ "you_sent": auth }))
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (addr, seen)
}

#[tokio::test]
async fn a_forwarded_request_gets_the_secret_and_a_lost_token_locks_with_its_cause() {
    let (upstream, seen) = echo_upstream().await;
    let r = rig().await;
    let pw = random_secret();
    r.mock.put(
        "agents/svc/api",
        json!({"password": pw}),
        bound(&format!("http://{upstream}")),
    );
    let state = state_with(
        &r,
        json!({"allow_private_targets": true, "allow_http_credentials": true}),
    );
    crate::vault::refresh::unlock_from_file(&state, "file")
        .await
        .unwrap();
    let app = crate::api::router(state.clone());
    let (status, key) = call(
        &app,
        "POST",
        "/v1/admin/keys",
        &ADMIN,
        Some(r#"{"name":"agent","credentials":["*"],"methods":["*"]}"#),
    )
    .await;
    assert_eq!(status, 201);
    let token = key["token"].as_str().unwrap().to_string();
    let agent = [("x-agent-key", token.as_str())];

    // The agent lists the credential by its path, with no value.
    let (status, list) = call(&app, "GET", "/v1/credentials?detail=true", &agent, None).await;
    assert_eq!(status, 200);
    let text = list.to_string();
    assert!(
        text.contains("svc/api") && !text.contains(&pw),
        "the listing names it and holds no value"
    );

    // The proxy puts the secret into the request, and scrubs it from the answer.
    let body = format!(
        r#"{{"request":{{"method":"GET","url":"http://{upstream}/x","headers":{{"Authorization":"Bearer {{{{vault:'svc/api'}}}}"}}}}}}"#
    );
    let (status, answer) = call(&app, "POST", "/v1/forward", &agent, Some(&body)).await;
    assert_eq!(status, 200, "the forward went through");
    assert_eq!(seen.lock().unwrap().as_slice(), [format!("Bearer {pw}")]);
    assert!(!answer.to_string().contains(&pw), "the answer is scrubbed");

    // The secret changes in the store: the very next request uses it.
    let new = random_secret();
    r.mock.bump("agents/svc/api", json!({"password": new}));
    let (status, _) = call(&app, "POST", "/v1/forward", &agent, Some(&body)).await;
    assert_eq!(status, 200);
    assert_eq!(
        seen.lock().unwrap().last().unwrap(),
        &format!("Bearer {new}")
    );

    // The token is revoked and cannot be replaced: the request fails, and the
    // vault locks with the reason.
    r.mock.revoke_all();
    r.mock.with(|s| s.secret_id = random_secret());
    let (status, _) = call(&app, "POST", "/v1/forward", &agent, Some(&body)).await;
    assert_eq!(status, 503, "the vault is locked");
    assert!(state.is_locked().await);
    let locks = actions(&state, "vault_lock");
    assert_eq!(locks.len(), 1);
    assert_eq!(locks[0]["ferrowarden"]["details"]["cause"], "token_revoked");
    assert_eq!(
        seen.lock().unwrap().len(),
        2,
        "nothing more reached the upstream"
    );
    for t in [&pw, &new] {
        assert!(!events_text(&state).contains(t.as_str()));
    }

    // Put right, the next request signs in again and goes through.
    let secret_id = random_secret();
    std::fs::write(&r.kv.secret_id_file, &secret_id).unwrap();
    r.mock.with(|s| s.secret_id = secret_id);
    let (status, _) = call(&app, "POST", "/v1/forward", &agent, Some(&body)).await;
    assert_eq!(status, 200);
    assert!(!state.is_locked().await);
    assert_eq!(
        seen.lock().unwrap().last().unwrap(),
        &format!("Bearer {new}")
    );
}

#[tokio::test]
async fn the_admin_status_shows_the_kv_block_and_no_secret() {
    let r = rig().await;
    r.mock
        .put("agents/a", json!({"password": random_secret()}), bound(API));
    let state = state_for(&r);
    let app = crate::api::router(state.clone());

    // Locked: no time left to show.
    let (status, s) = call(&app, "GET", "/v1/admin/status", &ADMIN, None).await;
    assert_eq!(status, 200);
    assert_eq!(s["vault_backend"], "kv");
    assert_eq!(s["locked"], true);
    assert_eq!(s["kv"]["mount"], "secret");
    assert_eq!(s["kv"]["auth"], "approle");
    assert_eq!(s["kv"]["token_ttl_secs"], Json::Null);
    assert_eq!(s["cards_enabled"], false);
    assert_eq!(s["managed_collection"]["configured"], false);

    crate::vault::refresh::unlock_from_file(&state, "file")
        .await
        .unwrap();
    let (_, s) = call(&app, "GET", "/v1/admin/status", &ADMIN, None).await;
    assert_eq!(s["locked"], false);
    assert_eq!(s["credential_count"], 1);
    assert!(s["kv"]["token_ttl_secs"].as_u64().unwrap() > 3500);
    assert_eq!(s["kv"]["flavour"], "openbao");
    let text = s.to_string();
    for t in r.every_token() {
        assert!(!text.contains(&t));
    }
    assert!(!text.contains(&r.mock.address()) && !text.contains("agents"));
    // Only these members, so nothing else slips in.
    let mut keys: Vec<&str> = s["kv"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort();
    assert_eq!(keys, ["auth", "flavour", "mount", "token_ttl_secs"]);
}

#[tokio::test]
async fn the_unlock_endpoint_is_off_for_a_backend_without_a_password() {
    let r = rig().await;
    let state = state_for(&r);
    let app = crate::api::router(state.clone());
    let body = format!(r#"{{"password":"{}"}}"#, random_secret());
    let (status, _) = call(&app, "POST", "/v1/unlock", &ADMIN, Some(&body)).await;
    // The unlock mode is `file` here, so the endpoint is the one that is off.
    assert_eq!(status, 404, "the endpoint is off");
    assert!(state.is_locked().await);
    assert_eq!(r.mock.log().len(), 0, "nothing was asked of the store");
}

#[tokio::test]
async fn the_operator_finds_an_excluded_secret_by_its_id_and_the_list_is_bounded() {
    let r = rig().await;
    let secret_name = format!("hr/{}", random_secret());
    r.mock.put(
        &format!("agents/{secret_name}"),
        json!({"password": random_secret()}),
        json!({}),
    );
    // More than the list holds.
    for i in 0..25 {
        r.mock.put(
            &format!("agents/bulk/n{i:02}"),
            json!({"password": random_secret()}),
            json!({}),
        );
    }
    let state = state_for(&r);
    crate::vault::refresh::unlock_from_file(&state, "file")
        .await
        .unwrap();
    let app = crate::api::router(state.clone());

    let (status, list) = call(&app, "GET", "/v1/admin/vault/excluded", &ADMIN, None).await;
    assert_eq!(status, 200);
    let items = list.as_array().unwrap();
    assert_eq!(items.len(), 20, "bounded like excluded_ids");
    for i in items {
        assert_eq!(i["reason"], "no_binding");
        assert!(i["id"].as_str().unwrap().starts_with("kv_"));
        assert_eq!(i["id"], id_in(&r, &state, i["name"].as_str().unwrap()));
    }
    // The ids of the event are the ids of the list, and the event has no name.
    let sync = &actions(&state, "vault_sync")[0]["ferrowarden"]["details"];
    assert_eq!(sync["excluded"], 26);
    assert_eq!(sync["excluded_ids"].as_array().unwrap().len(), 20);
    assert!(!events_text(&state).contains("bulk/"));
    let reads = actions(&state, "status_read");
    let e = &reads[0]["ferrowarden"]["details"];
    assert_eq!(
        (e["view"].clone(), e["count"].clone()),
        (json!("excluded"), json!(20))
    );
    for i in items {
        assert!(!events_text(&state).contains(i["name"].as_str().unwrap()));
    }

    // A locked vault answers 503, with nothing to look up.
    state.set_locked("vault_locked").await;
    let (status, _) = call(&app, "GET", "/v1/admin/vault/excluded", &ADMIN, None).await;
    assert_eq!(status, 503);
    let _ = secret_name;
}

#[tokio::test]
async fn the_ids_are_the_same_after_a_restart_with_a_keys_file() {
    let r = rig().await;
    r.mock
        .put("agents/a", json!({"password": random_secret()}), json!({}));
    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("keys.json");
    let mut ids = Vec::new();
    for _ in 0..2 {
        let state = state_with(&r, json!({"keys_file": keys.to_str().unwrap()}));
        crate::vault::refresh::unlock_from_file(&state, "file")
            .await
            .unwrap();
        let items = state.vault.excluded_items().await.unwrap();
        ids.push(items[0].id.clone());
    }
    assert_eq!(ids[0], ids[1]);
    assert!(dir.path().join(map::ID_KEY_FILE).exists());
    // A corrupt key file stops the start with its name, and is not replaced.
    std::fs::write(dir.path().join(map::ID_KEY_FILE), b"short").unwrap();
    let err = state_result(&r, json!({"keys_file": keys.to_str().unwrap()}))
        .err()
        .unwrap();
    assert!(err.to_string().contains(map::ID_KEY_FILE));
    assert_eq!(
        std::fs::read(dir.path().join(map::ID_KEY_FILE)).unwrap(),
        b"short"
    );
}

#[tokio::test]
async fn a_binding_narrowed_in_the_store_sends_nothing_and_the_cache_catches_up() {
    let (upstream, seen) = echo_upstream().await;
    let (other, other_seen) = echo_upstream().await;
    let r = rig().await;
    let pw = random_secret();
    r.mock.put(
        "agents/svc/api",
        json!({"password": pw}),
        bound(&format!("http://{upstream} http://{other}")),
    );
    let state = state_with(
        &r,
        json!({"allow_private_targets": true, "allow_http_credentials": true}),
    );
    crate::vault::refresh::unlock_from_file(&state, "file")
        .await
        .unwrap();
    let app = crate::api::router(state.clone());
    let (_, key) = call(
        &app,
        "POST",
        "/v1/admin/keys",
        &ADMIN,
        Some(r#"{"name":"agent","credentials":["*"],"methods":["*"]}"#),
    )
    .await;
    let token = key["token"].as_str().unwrap().to_string();
    let agent = [("x-agent-key", token.as_str())];
    let body = |host: std::net::SocketAddr| {
        format!(
            r#"{{"request":{{"method":"GET","url":"http://{host}/x","headers":{{"Authorization":"Bearer {{{{vault:'svc/api'}}}}"}}}}}}"#
        )
    };
    let (status, _) = call(&app, "POST", "/v1/forward", &agent, Some(&body(other))).await;
    assert_eq!(status, 200, "the second host is bound");
    assert_eq!(other_seen.lock().unwrap().len(), 1);

    // The operator narrows the binding to the first host. The cache of the
    // service still says both: the request is checked against it, and the
    // value is about to go to the second host.
    r.mock.with(|s| {
        s.secrets.get_mut("agents/svc/api").unwrap().custom =
            Some(bound(&format!("http://{upstream}")));
    });
    let (status, answer) = call(&app, "POST", "/v1/forward", &agent, Some(&body(other))).await;
    assert_eq!(status, 409);
    assert_eq!(answer["code"], "credential_changed");
    assert_eq!(
        other_seen.lock().unwrap().len(),
        1,
        "nothing was sent to the host that is no longer bound"
    );
    let e = &actions(&state, "forward")[0];
    assert_eq!(e["event"]["reason"], "credential_changed");

    // The refresh the refusal started brings the cache up to date: until it
    // has, the same request is refused again; after it, by the binding.
    until_changed(&state).await;
    let (status, _) = call(&app, "POST", "/v1/forward", &agent, Some(&body(other))).await;
    assert_eq!(status, 403, "the host binding refuses it now");
    assert_eq!(other_seen.lock().unwrap().len(), 1);
    // The host that is still bound works, with the value read live.
    let (status, _) = call(&app, "POST", "/v1/forward", &agent, Some(&body(upstream))).await;
    assert_eq!(status, 200);
    assert_eq!(
        seen.lock().unwrap().last().unwrap(),
        &format!("Bearer {pw}")
    );
}

/// Wait until the service's credential cache has one URI.
async fn until_changed(state: &crate::state::AppState) {
    for _ in 0..500 {
        let one = state
            .credentials
            .read()
            .await
            .get("svc/api")
            .is_some_and(|e| e[0].uris.len() == 1);
        if one {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the cache was not refreshed within five seconds");
}

/// Approve `id` through the admin API, as a fresh approver (a code works once
/// per approver).
async fn approve(app: &axum::Router, state: &crate::state::AppState, id: &str, minutes: u32) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let name = format!("kv-approver{}", NEXT.fetch_add(1, Ordering::Relaxed));
    let enrolment = state
        .approvers
        .enrol_unbounded(&name, chrono::Utc::now())
        .unwrap();
    let code = crate::vault::totp::code(&enrolment.secret, crate::approvers::unix_now()).unwrap();
    let body = format!(
        r#"{{"approver":"{name}","code":"{}","minutes":{minutes}}}"#,
        *code
    );
    let (status, answer) = call(
        app,
        "POST",
        &format!("/v1/admin/approvals/{id}/approve"),
        &ADMIN,
        Some(&body),
    )
    .await;
    assert_eq!(status, 200, "{answer}");
}

#[tokio::test]
async fn a_grant_for_a_kv_secret_does_not_cover_one_made_again_at_its_path() {
    let (upstream, seen) = echo_upstream().await;
    let r = rig().await;
    let approved = || {
        json!({"ferrowarden_uris": format!("http://{upstream}"),
            "ferrowarden_approval": "required"})
    };
    let old = random_secret();
    r.mock
        .put("agents/svc/api", json!({"password": old}), approved());
    let state = state_with(
        &r,
        json!({"allow_private_targets": true, "allow_http_credentials": true,
            "approval": {"wait_secs": 1, "pending_ttl_secs": 30}}),
    );
    crate::vault::refresh::unlock_from_file(&state, "file")
        .await
        .unwrap();
    let app = crate::api::router(state.clone());
    let (status, key) = call(
        &app,
        "POST",
        "/v1/admin/keys",
        &ADMIN,
        Some(r#"{"name":"agent","credentials":["*"],"methods":["*"]}"#),
    )
    .await;
    assert_eq!(status, 201);
    let token = key["token"].as_str().unwrap().to_string();
    let agent = [("x-agent-key", token.as_str())];
    let body = format!(
        r#"{{"request":{{"method":"GET","url":"http://{upstream}/x","headers":{{"Authorization":"Bearer {{{{vault:'svc/api'}}}}"}}}}}}"#
    );

    // Asked, approved for a while, and then let through.
    let (status, held) = call(&app, "POST", "/v1/forward", &agent, Some(&body)).await;
    assert_eq!(status, 403, "{held}");
    assert_eq!(held["code"], "approval_pending");
    approve(&app, &state, held["approval_id"].as_str().unwrap(), 30).await;
    let (status, _) = call(&app, "POST", "/v1/forward", &agent, Some(&body)).await;
    assert_eq!(status, 200, "the grant covers the secret");
    assert_eq!(seen.lock().unwrap().as_slice(), [format!("Bearer {old}")]);

    // The secret is deleted and made again at the same path, and a sync
    // finds it: another item, which the grant does not cover.
    let new = random_secret();
    r.mock
        .remake("agents/svc/api", json!({"password": new}), approved());
    crate::vault::refresh::refresh_credentials(&state)
        .await
        .unwrap();
    let (status, again) = call(&app, "POST", "/v1/forward", &agent, Some(&body)).await;
    assert_eq!(status, 403, "{again}");
    assert_eq!(again["code"], "approval_pending", "a new approval is asked");
    assert_ne!(again["approval_id"], held["approval_id"]);
    assert_eq!(seen.lock().unwrap().len(), 1, "nothing more was sent");
    assert!(!events_text(&state).contains(new.as_str()));
}
