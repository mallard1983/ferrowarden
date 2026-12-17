//! The audit journal at the API (#35): a change that widens access is written
//! ahead of the change and refused when it cannot be, one that takes access
//! away is made anyway, and the outcome is the event that was emitted.

use super::*;

const KEYS: &str = "/v1/admin/keys";
const NEW_KEY: &str = r#"{"name":"agent","credentials":["*"],"methods":["*"]}"#;

/// Every record of every segment of `dir`, oldest first.
fn records(dir: &std::path::Path) -> Vec<serde_json::Value> {
    let mut paths: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "jsonl"))
        .collect();
    paths.sort();
    let mut out = Vec::new();
    for path in paths {
        for line in std::fs::read_to_string(path).unwrap().lines() {
            out.push(serde_json::from_str(line).unwrap());
        }
    }
    out
}

fn of_kind<'a>(
    all: &'a [serde_json::Value],
    kind: &str,
    action: &str,
) -> Vec<&'a serde_json::Value> {
    all.iter()
        .filter(|r| r["kind"] == kind && r["event"]["event"]["action"] == action)
        .collect()
}

#[tokio::test]
async fn a_key_is_journaled_ahead_and_the_outcome_is_the_emitted_event() {
    let dir = tempfile::tempdir().unwrap();
    let (app, state) = build_journaled("", 1000, None, |_| {}, Some(dir.path()));
    let (status, created) = admin(&app, "POST", KEYS, Some(NEW_KEY)).await;
    assert_eq!(status, StatusCode::CREATED);

    let all = records(dir.path());
    let intent = of_kind(&all, "intent", "key_create");
    let outcome = of_kind(&all, "outcome", "key_create");
    assert_eq!(intent.len(), 1);
    assert_eq!(outcome.len(), 1);
    assert!(intent[0]["op"].is_string());
    assert!(intent[0]["op"] == outcome[0]["op"]);
    // The intent is the event as it was known before the change: no outcome
    // yet. The outcome is the event the stream got.
    assert!(intent[0]["event"]["ferrowarden"]["details"]["key_id"] == created["id"]);
    let emitted = &events_of(&state, "key_create")[0];
    assert_eq!(
        outcome[0]["event"]["event"]["outcome"],
        emitted["event"]["outcome"]
    );
    assert!(
        outcome[0]["event"]["ferrowarden"]["details"]["key_id"]
            == emitted["ferrowarden"]["details"]["key_id"]
    );
    assert_eq!(outcome[0]["event"]["event"]["outcome"], "success");
}

#[tokio::test]
async fn a_key_is_refused_and_not_made_when_the_journal_cannot_be_written() {
    let dir = tempfile::tempdir().unwrap();
    let (app, state) = build_journaled("", 1000, None, |_| {}, Some(dir.path()));
    state.journal.fail_writes(true);

    let (status, body) = admin(&app, "POST", KEYS, Some(NEW_KEY)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["code"], "journal_unavailable");
    assert!(state.agent_keys.read().await.is_empty(), "no key was made");
    let failed = events_of(&state, "key_create");
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0]["event"]["outcome"], "failure");
    assert!(!events_of(&state, "journal_failed").is_empty());
    // The write was refused: nothing of the key reached the journal.
    assert!(of_kind(&records(dir.path()), "intent", "key_create").is_empty());

    // Once the journal can be written, the same request is made.
    state.journal.fail_writes(false);
    let (status, _) = admin(&app, "POST", KEYS, Some(NEW_KEY)).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(state.agent_keys.read().await.len(), 1);
}

#[tokio::test]
async fn a_key_is_revoked_when_the_journal_cannot_be_written() {
    let dir = tempfile::tempdir().unwrap();
    let (app, state) = build_journaled("", 1000, None, |_| {}, Some(dir.path()));
    let (_, created) = admin(&app, "POST", KEYS, Some(NEW_KEY)).await;
    let id = created["id"].as_str().unwrap().to_string();

    state.journal.fail_writes(true);
    let (status, _) = admin(&app, "DELETE", &format!("{KEYS}/{id}"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        state.agent_keys.read().await.is_empty(),
        "the key is revoked"
    );
    let revoked = events_of(&state, "key_revoke");
    assert_eq!(revoked.len(), 1);
    assert_eq!(revoked[0]["event"]["outcome"], "success");
    assert!(!events_of(&state, "journal_failed").is_empty());
    assert!(state.journal.is_failing());
}

#[tokio::test]
async fn the_status_reports_the_journal() {
    let dir = tempfile::tempdir().unwrap();
    let (app, state) = build_journaled("", 1000, None, |_| {}, Some(dir.path()));
    let (_, status) = admin(&app, "GET", "/v1/admin/status", None).await;
    assert_eq!(status["journal"]["on"], true);
    assert_eq!(status["journal"]["failing"], false);
    assert_eq!(status["journal"]["over_limit"], false);
    assert!(status["journal"]["bytes"].as_u64().unwrap() > 0);

    state.journal.fail_writes(true);
    let _ = admin(&app, "POST", KEYS, Some(NEW_KEY)).await;
    let (_, status) = admin(&app, "GET", "/v1/admin/status", None).await;
    assert_eq!(status["journal"]["failing"], true);
    assert!(status["journal"]["failures"].as_u64().unwrap() >= 1);

    let (app, _) = app_with_state("");
    let (_, status) = admin(&app, "GET", "/v1/admin/status", None).await;
    assert_eq!(status["journal"]["on"], false);
}

// ── What is recorded with no intent (#136) ────────────────────────────────────

/// An app with a journal, an unlocked vault holding the login `svc` bound to
/// `up`, and an agent's id and token.
async fn forwarding(
    dir: &std::path::Path,
    up: &Upstream,
) -> (Router, Arc<AppState>, String, String) {
    let (app, state) = build_journaled(
        "",
        1000,
        None,
        |c| {
            c.allowed_targets = "127.0.0.1".to_string();
            c.agent_rate_limit_burst = 1000;
            c.approval.wait_secs = 1;
        },
        Some(dir),
    );
    state.set_unlocked().await;
    {
        let mut creds = state.credentials.write().await;
        creds.insert(
            "svc".to_string(),
            vec![CredentialEntry::login("id_svc", &[&up.base()])],
        );
        match &*state.vault {
            crate::vault::ActiveVault::Fake(f) => {
                f.show(&creds);
                f.set_password("id_svc", &crate::test_values::random_secret());
            }
            _ => unreachable!("the test state uses the fake vault"),
        }
    }
    let (id, token) = make_agent(&app, "agent-a").await;
    (app, state, id, token)
}

async fn service() -> Upstream {
    upstream(|_, _| {
        let ticket = crate::test_values::random_secret();
        http(200, &[], &json!({ "ticket": ticket }).to_string())
    })
    .await
}

fn with_credential(up: &Upstream) -> serde_json::Value {
    json!({"request": {
        "method": "GET",
        "url": format!("{}/login", up.base()),
        "headers": {"Authorization": "Bearer {{vault:svc}}"}
    }})
}

#[tokio::test]
async fn a_forward_is_journaled_when_it_sent_a_credential_and_only_then() {
    let dir = tempfile::tempdir().unwrap();
    let up = service().await;
    let (app, state, _, token) = forwarding(dir.path(), &up).await;

    // No credential in it, and one that is refused before anything is sent.
    let plain = json!({"request": {"method": "GET", "url": format!("{}/x", up.base())}});
    assert_eq!(fwd(&app, &token, plain).await.0, StatusCode::OK);
    let mut unknown = with_credential(&up);
    unknown["request"]["headers"]["Authorization"] = json!("{{vault:nothing}}");
    assert_ne!(fwd(&app, &token, unknown).await.0, StatusCode::OK);
    assert!(of_kind(&records(dir.path()), "event", "forward").is_empty());

    let (status, _) = fwd(&app, &token, with_credential(&up)).await;
    assert_eq!(status, StatusCode::OK);
    // On the disk when the answer is here, and the event the stream got.
    let all = records(dir.path());
    let journaled = of_kind(&all, "event", "forward");
    assert_eq!(journaled.len(), 1);
    let emitted = events_of(&state, "forward");
    assert_eq!(emitted.len(), 3);
    assert!(emitted.iter().any(|e| *e == journaled[0]["event"]));
}

/// A captured session is a credential: a forward with nothing else in it is
/// recorded.
#[tokio::test]
async fn a_forward_with_only_a_session_is_journaled() {
    let dir = tempfile::tempdir().unwrap();
    let up = service().await;
    let (app, _, _, token) = forwarding(dir.path(), &up).await;
    let mut login = with_credential(&up);
    login["capture"] = json!([{"from": "json:/ticket", "as": "one"}]);
    assert_eq!(fwd(&app, &token, login).await.0, StatusCode::OK);
    let mut body = with_credential(&up);
    body["request"]["url"] = json!(format!("{}/with-session", up.base()));
    body["request"]["headers"] = json!({"X-Ticket": "{{session:one}}"});
    assert_eq!(fwd(&app, &token, body).await.0, StatusCode::OK);
    let all = records(dir.path());
    let journaled = of_kind(&all, "event", "forward");
    assert_eq!(journaled.len(), 2);
    assert!(journaled[1].to_string().contains("/with-session"));
}

#[tokio::test]
async fn a_forward_whose_target_does_not_answer_is_journaled_too() {
    let dir = tempfile::tempdir().unwrap();
    let up = service().await;
    let (app, state, _, token) = forwarding(dir.path(), &up).await;
    // A target the credential is good for, which hangs up on every caller.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gone = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((caller, _)) = listener.accept().await {
            drop(caller);
        }
    });
    {
        let mut creds = state.credentials.write().await;
        creds.insert(
            "svc".to_string(),
            vec![CredentialEntry::login("id_svc", &[&gone])],
        );
        if let crate::vault::ActiveVault::Fake(f) = &*state.vault {
            f.show(&creds);
        }
    }
    let mut body = with_credential(&up);
    body["request"]["url"] = json!(format!("{gone}/login"));
    let (status, _) = fwd(&app, &token, body).await;
    assert_ne!(status, StatusCode::OK);
    let all = records(dir.path());
    let journaled = of_kind(&all, "event", "forward");
    assert_eq!(journaled.len(), 1);
    assert_eq!(journaled[0]["event"]["event"]["outcome"], "failure");
}

/// A placeholder in a part that is not sent on: no credential went out.
#[tokio::test]
async fn a_placeholder_that_is_not_sent_is_not_journaled() {
    let dir = tempfile::tempdir().unwrap();
    let up = service().await;
    let (app, _, _, token) = forwarding(dir.path(), &up).await;
    for headers in [
        json!({"X-FW-Test": "{{vault:svc}}"}),
        json!({"Range": "{{vault:svc}}"}),
        json!({"Connection": "X-Mine", "X-Mine": "{{vault:svc}}"}),
    ] {
        let mut body = with_credential(&up);
        body["request"]["headers"] = headers;
        assert_eq!(fwd(&app, &token, body).await.0, StatusCode::OK);
    }
    assert!(of_kind(&records(dir.path()), "event", "forward").is_empty());
    // With one that is sent beside it, it is.
    let mut body = with_credential(&up);
    body["request"]["headers"]["X-FW-Test"] = json!("{{vault:svc}}");
    assert_eq!(fwd(&app, &token, body).await.0, StatusCode::OK);
    assert_eq!(of_kind(&records(dir.path()), "event", "forward").len(), 1);
}

#[test]
fn a_credential_is_sent_in_the_url_the_body_or_a_header_that_goes_out() {
    use crate::proxy::forward::{sends_a_credential, ProxyRequest, ZeroizingHeaders};
    let sends = |request: serde_json::Value| {
        let req: ProxyRequest = serde_json::from_value(request).unwrap();
        let headers: ZeroizingHeaders = req
            .headers
            .iter()
            .map(|(k, v)| (k.clone(), v.clone().into()))
            .collect();
        sends_a_credential(&req, &headers)
    };
    let get = |url: &str| json!({"method": "GET", "url": url});
    assert!(!sends(get("https://a.example.com/x#y")));
    assert!(sends(get("https://a.example.com/{{vault:svc}}")));
    assert!(sends(get("https://a.example.com/?q={{vault:svc}}#y")));
    assert!(sends(get(
        "https://a.example.com/{{vault:svc}}#{{vault:svc}}"
    )));
    assert!(!sends(get("https://a.example.com/#{{vault:svc}}")));
    let post = |body: serde_json::Value| json!({"method": "POST", "url": "https://a.example.com/", "body": body});
    assert!(sends(post(json!("x={{session:one}}"))));
    assert!(sends(post(json!({"a": ["{{vault:svc}}"]}))));
    assert!(!sends(post(json!({"a": "b"}))));
}

#[tokio::test]
async fn a_forward_goes_on_when_the_journal_cannot_be_written() {
    let dir = tempfile::tempdir().unwrap();
    let up = service().await;
    let (app, state, _, token) = forwarding(dir.path(), &up).await;
    state.journal.fail_writes(true);
    for _ in 0..2 {
        let (status, _) = fwd(&app, &token, with_credential(&up)).await;
        assert_eq!(status, StatusCode::OK);
    }
    assert!(state.journal.is_failing());
    assert!(state.journal.failures() >= 1);
    assert_eq!(events_of(&state, "forward").len(), 2);
}

/// A session's whole life is in the journal, and the sessions a revoked key
/// leaves are recorded before the revocation's outcome.
#[tokio::test]
async fn a_sessions_capture_and_its_end_are_journaled() {
    let dir = tempfile::tempdir().unwrap();
    let up = service().await;
    let (app, _, id, token) = forwarding(dir.path(), &up).await;
    let mut body = with_credential(&up);
    body["capture"] = json!([
        {"from": "json:/ticket", "as": "one"},
        {"from": "json:/absent", "as": "two"}
    ]);
    let (status, _) = fwd(&app, &token, body).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = admin(&app, "DELETE", &format!("{KEYS}/{id}"), None).await;
    assert_eq!(status, StatusCode::OK);

    let all = records(dir.path());
    // The capture that failed stored nothing and has no record.
    let captured = of_kind(&all, "event", "session_capture");
    assert_eq!(captured.len(), 1);
    assert_eq!(
        captured[0]["event"]["ferrowarden"]["details"]["session"],
        "one"
    );
    let ended = of_kind(&all, "event", "session_delete");
    let revoked = of_kind(&all, "outcome", "key_revoke");
    assert_eq!((ended.len(), revoked.len()), (1, 1));
    assert!(ended[0]["seq"].as_u64() < revoked[0]["seq"].as_u64());
}

#[tokio::test]
async fn an_approval_request_and_its_expiry_are_journaled() {
    let dir = tempfile::tempdir().unwrap();
    let up = service().await;
    let (app, state, _, token) = forwarding(dir.path(), &up).await;
    {
        let mut creds = state.credentials.write().await;
        creds.get_mut("svc").unwrap()[0].approval_required = true;
        if let crate::vault::ActiveVault::Fake(f) = &*state.vault {
            f.show(&creds);
        }
    }
    let (status, body) = fwd(&app, &token, with_credential(&up)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["code"], "approval_pending");
    crate::approvals::sweep_once(&state, chrono::Utc::now() + chrono::Duration::days(2));
    // A job behind the notes: once it is answered they are on the disk.
    state.journal.seal().await.unwrap();
    let all = records(dir.path());
    let asked = of_kind(&all, "event", "approval_requested");
    let expired = of_kind(&all, "event", "approval_expired");
    assert_eq!((asked.len(), expired.len()), (1, 1));
    // The prompt's link carries a token: it is in no record.
    assert!(asked[0]["event"]["ferrowarden"]["details"]["link"].is_null());
    assert!(
        of_kind(&all, "event", "forward").is_empty(),
        "nothing was sent"
    );
}
