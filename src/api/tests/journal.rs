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
