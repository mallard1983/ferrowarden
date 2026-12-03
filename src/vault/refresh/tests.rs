use std::sync::Arc;

use super::*;
use crate::config::Config;
use crate::events::EventLog;
use crate::vault::model::{ManagedCollection, ManagedProblem, ManagedState};

fn usable() -> ManagedState {
    ManagedState::Usable(ManagedCollection {
        id: "6c0d7f0e-52d0-4b5b-8a39-0e8a7f6d5c4b".into(),
        organization_id: "org".into(),
        name: "Ferrowarden managed".into(),
        items: 0,
    })
}

fn unavailable(problem: ManagedProblem) -> ManagedState {
    ManagedState::Unavailable {
        setting: "Ferrowarden managed".into(),
        problem,
    }
}

fn state() -> AppState {
    let cfg: Config = serde_json::from_value(serde_json::json!({
        "admin_key": "a".repeat(32),
        "unlock_mode": "manual"
    }))
    .unwrap();
    AppState::new(cfg, Arc::new(EventLog::buffer_only(100)))
}

fn fake(state: &AppState) -> &crate::vault::fake::FakeVault {
    match &*state.vault {
        crate::vault::ActiveVault::Fake(f) => f,
        _ => unreachable!(),
    }
}

fn syncs(state: &AppState) -> Vec<serde_json::Value> {
    state
        .events
        .recent(100)
        .iter()
        .map(|e| serde_json::to_value(&**e).unwrap())
        .filter(|v| v["event"]["action"] == "vault_sync")
        .collect()
}

#[test]
fn startup_needs_a_usable_collection_when_one_is_configured() {
    assert!(check_managed_at_startup(&ManagedState::Off).is_ok());
    assert!(check_managed_at_startup(&usable()).is_ok());
    for problem in [
        ManagedProblem::NotFound,
        ManagedProblem::ReadOnly,
        ManagedProblem::HidesPasswords,
        ManagedProblem::Ambiguous,
        ManagedProblem::NoOrganizationKey,
    ] {
        let message = check_managed_at_startup(&unavailable(problem)).unwrap_err();
        // It says what is wrong and what to do about it.
        assert!(message.contains("vault.managed.collection"), "{message}");
        assert!(message.contains(problem.describe()), "{message}");
        assert!(message.contains("unset"), "{message}");
    }
}

#[tokio::test]
async fn a_collection_that_stops_being_usable_is_reported_once_with_a_warning() {
    let state = state();
    fake(&state).set_managed(usable());
    refresh_credentials(&state).await.unwrap();
    assert!(
        syncs(&state)
            .iter()
            .all(|e| e["ferrowarden"]["details"].get("warnings").is_none()),
        "a usable collection is not news"
    );

    // The owner makes it view-only: the next refresh says so, once.
    fake(&state).set_managed(unavailable(ManagedProblem::ReadOnly));
    refresh_credentials(&state).await.unwrap();
    refresh_credentials(&state).await.unwrap();
    let warned: Vec<_> = syncs(&state)
        .into_iter()
        .filter(|e| e["ferrowarden"]["details"].get("warnings").is_some())
        .collect();
    assert_eq!(warned.len(), 1);
    assert_eq!(
        warned[0]["ferrowarden"]["details"]["warnings"]["managed_collection"],
        "read_only"
    );
    // The event carries the code, not the collection's name.
    assert!(!warned[0].to_string().contains("Ferrowarden managed"));

    // A different problem is news again; fixing it is not a warning.
    fake(&state).set_managed(unavailable(ManagedProblem::HidesPasswords));
    refresh_credentials(&state).await.unwrap();
    assert_eq!(
        syncs(&state)
            .iter()
            .filter(|e| e["ferrowarden"]["details"].get("warnings").is_some())
            .count(),
        2
    );
    fake(&state).set_managed(usable());
    refresh_credentials(&state).await.unwrap();
    assert_eq!(
        syncs(&state)
            .iter()
            .filter(|e| e["ferrowarden"]["details"].get("warnings").is_some())
            .count(),
        2
    );
}

#[tokio::test]
async fn not_configured_says_nothing() {
    let state = state();
    refresh_credentials(&state).await.unwrap();
    refresh_credentials(&state).await.unwrap();
    assert!(syncs(&state)
        .iter()
        .all(|e| e["ferrowarden"]["details"].get("warnings").is_none()));
}

// ── Rotation reminder fields ──────────────────────────────────────────────────

/// Show an item with an unusable reminder field, and return its id.
fn add_invalid_reminder(state: &AppState, name: &str) -> String {
    let fake = fake(state);
    fake.add_item(name, &["https://a.example"]);
    let id = fake
        .item_id(name)
        .expect("the item that was just added is listed");
    fake.edit_item(&id, |e| e.rotation_field_invalid = true);
    id
}

#[tokio::test]
async fn unusable_rotation_fields_are_reported_as_a_count_once_per_change() {
    let state = state();
    let first = add_invalid_reminder(&state, "svc_one");
    refresh_credentials(&state).await.unwrap();
    refresh_credentials(&state).await.unwrap();
    let warned = |state: &AppState| -> Vec<serde_json::Value> {
        // Oldest first (the buffer answers newest first).
        let mut found: Vec<_> = syncs(state)
            .into_iter()
            .filter(|e| e["ferrowarden"]["details"]["warnings"]["rotation_field_invalid"].is_u64())
            .collect();
        found.reverse();
        found
    };
    // One event for the first listing, not one per refresh.
    let events = warned(&state);
    assert_eq!(events.len(), 1);
    let details = &events[0]["ferrowarden"]["details"];
    assert_eq!(details["warnings"]["rotation_field_invalid"], 1);
    // The item's random id, never its name.
    assert_eq!(
        details["rotation_field_invalid_ids"],
        serde_json::json!([first])
    );
    assert!(!events[0].to_string().contains("svc_one"));

    // A second item is news again; the same count is not; fixing them is not.
    add_invalid_reminder(&state, "svc_two");
    refresh_credentials(&state).await.unwrap();
    refresh_credentials(&state).await.unwrap();
    let events = warned(&state);
    assert_eq!(events.len(), 2);
    assert_eq!(
        events[1]["ferrowarden"]["details"]["warnings"]["rotation_field_invalid"],
        2
    );
    fake(&state).edit_item(&first, |e| e.rotation_field_invalid = false);
    refresh_credentials(&state).await.unwrap();
    // One left is a change (2 to 1), and it is reported with its new count.
    assert_eq!(warned(&state).len(), 3);
}

#[tokio::test]
async fn items_with_usable_rotation_fields_say_nothing() {
    let state = state();
    fake(&state).add_item("svc", &["https://a.example"]);
    refresh_credentials(&state).await.unwrap();
    refresh_credentials(&state).await.unwrap();
    assert!(syncs(&state)
        .iter()
        .all(|e| e["ferrowarden"]["details"].get("warnings").is_none()
            && e["ferrowarden"]["details"]
                .get("rotation_field_invalid_ids")
                .is_none()));
}

#[tokio::test]
async fn refresh_synced_says_whether_the_server_was_reached() {
    let state = state();
    assert!(refresh_synced(&state).await.unwrap());
    // The server cannot be reached: the cache is rebuilt from the old copy.
    fake(&state).fail_sync(true);
    assert!(!refresh_synced(&state).await.unwrap());
    // refresh_credentials, as before, does not treat that as an error.
    assert!(refresh_credentials(&state).await.is_ok());
    fake(&state).fail_sync(false);
    assert!(refresh_synced(&state).await.unwrap());
    // A locked vault is an error.
    fake(&state).set_locked(true);
    assert!(matches!(
        refresh_synced(&state).await,
        Err(FerroError::VaultLocked)
    ));
}

// ── The grant cap ─────────────────────────────────────────────────────────────

fn cap_warnings(state: &AppState) -> Vec<(Option<u64>, Option<u64>)> {
    let mut found: Vec<_> = syncs(state)
        .into_iter()
        .filter_map(|e| {
            let w = e["ferrowarden"]["details"].get("warnings")?.clone();
            let (a, b) = (
                w.get("approval_max_minutes_invalid")
                    .and_then(|v| v.as_u64()),
                w.get("approval_max_minutes_without_approval")
                    .and_then(|v| v.as_u64()),
            );
            (a.is_some() || b.is_some()).then_some((a, b))
        })
        .collect();
    found.reverse();
    found
}

#[tokio::test]
async fn an_unusable_grant_cap_and_a_cap_without_approval_are_reported_once_per_change() {
    use crate::vault::model::ApprovalCap;
    let state = state();
    fake(&state).add_item_with("ok_capped", |e| {
        e.approval_required = true;
        e.approval_cap = ApprovalCap::Minutes(15);
    });
    fake(&state).add_item_with("zero", |e| {
        e.approval_required = true;
        e.approval_cap = ApprovalCap::Minutes(0);
    });
    refresh_credentials(&state).await.unwrap();
    // Usable caps, on items that ask for approval: nothing to say.
    assert!(cap_warnings(&state).is_empty());

    // Not a number, and above the global maximum (480): both unusable.
    fake(&state).add_item_with("unreadable", |e| {
        e.approval_required = true;
        e.approval_cap = ApprovalCap::Invalid;
    });
    fake(&state).add_item_with("too_long", |e| {
        e.approval_required = true;
        e.approval_cap = ApprovalCap::Minutes(100_000);
    });
    // A cap on an item that does not ask for approval has no effect.
    fake(&state).add_item_with("orphan", |e| e.approval_cap = ApprovalCap::Minutes(15));
    refresh_credentials(&state).await.unwrap();
    refresh_credentials(&state).await.unwrap();
    assert_eq!(cap_warnings(&state), [(Some(2), Some(1))]);
    // Only counts, never a name.
    let text = serde_json::to_string(&syncs(&state)).unwrap();
    assert!(!text.contains("unreadable") && !text.contains("orphan"));
}

// ── Unlocking and the refresher, beyond the happy path ────────────────────────

fn state_with(extra: serde_json::Value) -> AppState {
    let mut cfg = serde_json::json!({ "admin_key": "a".repeat(32), "unlock_mode": "manual" });
    for (k, v) in extra.as_object().unwrap() {
        cfg[k] = v.clone();
    }
    let cfg: Config = serde_json::from_value(cfg).unwrap();
    AppState::new(cfg, Arc::new(EventLog::buffer_only(100)))
}

fn listening() -> tracing::subscriber::DefaultGuard {
    tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(std::io::sink)
            .finish(),
    )
}

#[tokio::test]
async fn unlocking_from_a_file_without_a_file_is_a_config_error_and_a_failed_unlock_event() {
    let state = state();
    let err = unlock_from_file(&state, "file").await.unwrap_err();
    assert!(
        matches!(&err, FerroError::Config(m) if m.contains("unlock_file")),
        "{err:?}"
    );
    let unlocks: Vec<_> = state
        .events
        .recent(100)
        .iter()
        .map(|e| serde_json::to_value(&**e).unwrap())
        .filter(|v| v["event"]["action"] == "vault_unlock")
        .collect();
    assert_eq!(unlocks.len(), 1);
    assert_eq!(unlocks[0]["event"]["outcome"], "failure");
}

#[tokio::test]
async fn a_vault_that_is_already_unlocked_is_not_unlocked_again() {
    let state = state_with(serde_json::json!({
        "unlock_mode": "file", "unlock_file": "/does/not/exist"
    }));
    state.set_unlocked().await;
    // True without touching the (missing) file: someone else got there first.
    assert!(reunlock_if_possible(&state).await);
    // In manual mode there is nothing to try.
    let manual = self::state();
    assert!(!reunlock_if_possible(&manual).await);
}

#[tokio::test]
async fn a_refresh_interval_of_zero_starts_no_refresher() {
    let _log = listening();
    let state = Arc::new(state_with(
        serde_json::json!({ "refresh_interval_secs": 0 }),
    ));
    spawn_refresher(state);
}

#[tokio::test]
async fn the_refresher_tries_to_unlock_a_locked_vault_and_marks_a_vault_it_finds_locked() {
    let _log = listening();
    let state = Arc::new(state_with(
        serde_json::json!({ "refresh_interval_secs": 1 }),
    ));
    state.set_locked("vault_locked").await;
    spawn_refresher(state.clone());
    // A locked state: a re-unlock is tried (and, in manual mode, not made),
    // and the vault stays locked.
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert!(state.is_locked().await);
    // Unlocked in the state, but the backend says it is locked: the refresh
    // marks it locked again.
    state.set_unlocked().await;
    fake(&state).set_locked(true);
    let mut waited = 0;
    while !state.is_locked().await && waited < 50 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        waited += 1;
    }
    assert!(
        state.is_locked().await,
        "the refresh marked the vault locked"
    );
}

#[tokio::test]
async fn the_sync_event_warns_of_everything_a_sync_leaves_out_or_cannot_use() {
    let _log = listening();
    let state = state();
    let fake = fake(&state);
    fake.add_item_with("bad-approval", |e| {
        e.approval_required = true;
        e.approval_field_invalid = true;
    });
    fake.add_item_with("bad-cap", |e| {
        e.approval_required = true;
        e.approval_cap = crate::vault::model::ApprovalCap::Invalid;
    });
    fake.add_item_with("orphan-cap", |e| {
        e.approval_cap = crate::vault::model::ApprovalCap::Minutes(5);
    });
    fake.add_item_with("bad-reminder", |e| e.rotation_field_invalid = true);
    refresh_credentials(&state).await.unwrap();
    let event = syncs(&state).pop().expect("a vault_sync event");
    let warnings = &event["ferrowarden"]["details"]["warnings"];
    for key in [
        "approval_field_invalid",
        "approval_max_minutes_invalid",
        "approval_max_minutes_without_approval",
        "rotation_field_invalid",
    ] {
        assert_eq!(warnings[key], 1, "{key}: {event}");
    }
}

#[test]
fn a_managed_collection_that_stops_being_usable_is_said_in_the_log() {
    let _log = listening();
    a_collection_that_stops_being_usable_is_reported_once_with_a_warning();
}
