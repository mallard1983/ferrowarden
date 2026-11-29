//! `POST /v1/admin/reminders/run` and the rotation fields of the credential
//! listing, through the real router with the in-memory vault.

use super::*;
use crate::vault::fake::FakeVault;
use crate::vault::rotation::{RotationDue, RotationRule};

fn fake(state: &AppState) -> &FakeVault {
    match &*state.vault {
        crate::vault::ActiveVault::Fake(f) => f,
        _ => unreachable!("the test state uses the fake vault"),
    }
}

fn today() -> chrono::NaiveDate {
    chrono::Utc::now().date_naive()
}

/// An item due `days` from now (negative: that many days ago).
fn add_due(state: &AppState, name: &str, days: i64) {
    fake(state).add_item_with(name, |e| {
        e.due = Some(RotationDue {
            date: today() + chrono::Duration::days(days),
            rule: RotationRule::Date,
        });
    });
}

async fn setup() -> (Router, Arc<AppState>) {
    local_app(|_| {}).await
}

const RUN: &str = "/v1/admin/reminders/run";

#[tokio::test]
async fn running_a_check_needs_the_admin_key() {
    let (app, state) = setup().await;
    add_due(&state, "svc", -1);
    let (s, _, _) = call(&app, "POST", RUN, &[], None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _, _) = call(&app, "POST", RUN, &[("x-admin-key", "wrong")], None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // An agent key is not an admin key.
    assert!(events_of(&state, "rotation_check").is_empty());
    assert_eq!(events_of(&state, "admin_auth").len(), 2);
}

#[tokio::test]
async fn a_manual_check_reports_and_says_how_many() {
    let (app, state) = setup().await;
    add_due(&state, "due_soon", 3);
    add_due(&state, "overdue", -2);
    add_due(&state, "far", 90);
    let (s, body) = admin(&app, "POST", RUN, None).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(body["date"], today().to_string());
    assert_eq!(body["tracked"], 3);
    assert_eq!(body["due"], 1);
    assert_eq!(body["overdue"], 1);
    assert_eq!(body["pending"], 0);
    assert_eq!(body["gap_days"], 1);

    assert_eq!(events_of(&state, "rotation_due").len(), 1);
    assert_eq!(events_of(&state, "rotation_overdue").len(), 1);
    let check = events_of(&state, "rotation_check");
    assert_eq!(check.len(), 1);
    assert_eq!(check[0]["ferrowarden"]["details"]["trigger"], "api");
}

#[tokio::test]
async fn with_a_key_store_a_second_run_the_same_day_has_a_gap_of_zero() {
    let dir = tempfile::tempdir().unwrap();
    let (app, state) = {
        let keys = dir.path().join("agent_keys.json");
        let (app, state) = build_configured("", 1000, Some(keys), |_| {});
        state.set_unlocked().await;
        (app, state)
    };
    add_due(&state, "due_soon", 3);
    add_due(&state, "overdue", -2);
    let (_, first) = admin(&app, "POST", RUN, None).await;
    assert_eq!(
        (first["gap_days"].as_i64(), first["due"].as_i64()),
        (Some(1), Some(1))
    );
    // The same day again: no stage repeats, the overdue is reported again.
    let (_, second) = admin(&app, "POST", RUN, None).await;
    assert_eq!(second["gap_days"], 0);
    assert_eq!(second["due"], 0);
    assert_eq!(second["overdue"], 1);
    // The run recorded the day like the scheduled one does.
    assert_eq!(
        std::fs::read_to_string(dir.path().join("reminders_state.json")).unwrap(),
        format!(r#"{{"last_check":"{}"}}"#, today())
    );
    // Replay reports today's stages again; `replay=false` is the default.
    let (_, replay) = admin(&app, "POST", &format!("{RUN}?replay=true"), None).await;
    assert_eq!(
        (replay["gap_days"].as_i64(), replay["due"].as_i64()),
        (Some(1), Some(1))
    );
    let (_, plain) = admin(&app, "POST", &format!("{RUN}?replay=false"), None).await;
    assert_eq!(plain["gap_days"], 0);
}

#[tokio::test]
async fn the_query_string_is_checked() {
    let (app, state) = setup().await;
    add_due(&state, "svc", 1);
    for query in [
        "?replay=yes",
        "?replay=",
        "?replay=true&replay=true",
        "?x=1",
        "?Replay=true",
    ] {
        let (s, body) = admin(&app, "POST", &format!("{RUN}{query}"), None).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{query}: {body}");
    }
    assert!(events_of(&state, "rotation_check").is_empty());
}

#[tokio::test]
async fn a_locked_vault_answers_503_and_emits_nothing() {
    let (app, state) = setup().await;
    add_due(&state, "svc", 1);
    fake(&state).set_locked(true);
    let (s, body) = admin(&app, "POST", RUN, None).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(events_of(&state, "rotation_check").is_empty());
    assert!(events_of(&state, "rotation_due").is_empty());
}

#[tokio::test]
async fn a_sync_that_fails_answers_503_and_emits_nothing() {
    let (app, state) = setup().await;
    add_due(&state, "svc", 1);
    fake(&state).fail_sync(true);
    let (s, body) = admin(&app, "POST", RUN, None).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(events_of(&state, "rotation_check").is_empty());
}

// ── The listing ───────────────────────────────────────────────────────────────

async fn listing_for(app: &Router, token: &str) -> serde_json::Value {
    let (s, _, body) = call(
        app,
        "GET",
        "/v1/credentials?detail=true",
        &[("x-agent-key", token)],
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{body}");
    body
}

fn entry<'a>(listing: &'a serde_json::Value, name: &str) -> &'a serde_json::Value {
    listing
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["name"] == name)
        .unwrap_or_else(|| panic!("{name} is not listed"))
}

#[tokio::test]
async fn the_listing_shows_the_due_date_and_whether_to_rotate() {
    let (app, state) = setup().await;
    add_due(&state, "far", 30);
    add_due(&state, "in_8", 8);
    add_due(&state, "in_7", 7);
    add_due(&state, "today", 0);
    add_due(&state, "late", -3);
    fake(&state).add_item("untracked", &["https://a.example"]);
    crate::vault::refresh::refresh_credentials(&state)
        .await
        .unwrap();
    let (_, token) = key(&app, r#"{"name":"k","credentials":["*"],"methods":["*"]}"#).await;
    let listing = listing_for(&app, &token).await;

    let day = |n: i64| (today() + chrono::Duration::days(n)).to_string();
    for (name, days, due, overdue) in [
        ("far", 30, false, false),
        ("in_8", 8, false, false),
        ("in_7", 7, true, false),
        ("today", 0, true, false),
        ("late", -3, true, true),
    ] {
        let e = entry(&listing, name);
        assert_eq!(e["due_date"], day(days), "{name}");
        assert_eq!(e.get("rotation_due").is_some(), due, "{name}");
        assert_eq!(e.get("rotation_overdue").is_some(), overdue, "{name}");
        if due {
            assert_eq!(e["rotation_due"], true);
        }
    }
    // Absent, not false, when the item has no due date.
    let plain = entry(&listing, "untracked");
    for key in ["due_date", "rotation_due", "rotation_overdue"] {
        assert!(plain.get(key).is_none(), "{key}");
    }
}

#[tokio::test]
async fn the_listing_uses_the_current_date_not_the_last_check() {
    let (app, state) = setup().await;
    add_due(&state, "tomorrow", 1);
    crate::vault::refresh::refresh_credentials(&state)
        .await
        .unwrap();
    let (_, token) = key(&app, r#"{"name":"k","credentials":["*"],"methods":["*"]}"#).await;
    // No check has run at all, and the item is already due.
    assert!(events_of(&state, "rotation_check").is_empty());
    assert_eq!(
        entry(&listing_for(&app, &token).await, "tomorrow")["rotation_due"],
        true
    );
}

/// A key through the admin API; returns (id, token).
async fn key(app: &Router, body: &str) -> (String, String) {
    let (s, j) = admin(app, "POST", "/v1/admin/keys", Some(body)).await;
    assert_eq!(s, StatusCode::CREATED, "{j}");
    (
        j["id"].as_str().unwrap().to_string(),
        j["token"].as_str().unwrap().to_string(),
    )
}
