//! `GET /v1/admin/vault/excluded`: what the last sync left out, for the
//! operator who has to find it. The vault is the in-memory fake.

use super::*;
use crate::vault::fake::FakeVault;
use crate::vault::ExcludedItem;

fn fake(state: &AppState) -> &FakeVault {
    match &*state.vault {
        crate::vault::ActiveVault::Fake(f) => f,
        _ => unreachable!("the test state uses the fake vault"),
    }
}

fn item(id: &str, reason: &'static str, name: Option<&str>) -> ExcludedItem {
    ExcludedItem {
        id: id.to_string(),
        reason,
        name: name.map(str::to_string),
    }
}

const PATH: &str = "/v1/admin/vault/excluded";

#[tokio::test]
async fn only_the_admin_key_may_ask() {
    let (app, state) = app_with_state("");
    state.set_unlocked().await;
    let (_, agent) = make_agent(&app, "a").await;
    let (s, _, _) = call(&app, "GET", PATH, &[], None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // An agent key is not an admin key, whichever header carries it.
    let (s, _, _) = call(&app, "GET", PATH, &[("x-agent-key", &agent)], None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _, _) = call(&app, "GET", PATH, &[("x-admin-key", &agent)], None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _, body) = call(&app, "GET", PATH, &[("x-admin-key", ADMIN_KEY)], None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(body, serde_json::json!([]));
}

#[tokio::test]
async fn it_lists_ids_and_reasons_and_a_name_only_where_the_backend_gave_one() {
    let (app, state) = app_with_state("");
    state.set_unlocked().await;
    fake(&state).set_excluded(vec![
        item("kv_aaaaaaaaaaaaaaaa", "no_binding", Some("apps/proxmox")),
        item("6c0d7f0e-52d0-4b5b-8a39-0e8a7f6d5c4b", "mac_failure", None),
    ]);
    let (s, _, body) = call(&app, "GET", PATH, &[("x-admin-key", ADMIN_KEY)], None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        body,
        serde_json::json!([
            {"id": "kv_aaaaaaaaaaaaaaaa", "reason": "no_binding", "name": "apps/proxmox"},
            {"id": "6c0d7f0e-52d0-4b5b-8a39-0e8a7f6d5c4b", "reason": "mac_failure"},
        ])
    );
    // The second has no `name` member at all.
    assert!(body[1].get("name").is_none());
}

#[tokio::test]
async fn the_event_has_a_count_and_never_a_name() {
    let (app, state) = app_with_state("");
    state.set_unlocked().await;
    let secret_name = format!("hr/{}", crate::test_values::random_secret());
    fake(&state).set_excluded(vec![item(
        "kv_bbbbbbbbbbbbbbbb",
        "deleted",
        Some(&secret_name),
    )]);
    let (s, _, _) = call(&app, "GET", PATH, &[("x-admin-key", ADMIN_KEY)], None).await;
    assert_eq!(s, StatusCode::OK);
    let e = &events_of(&state, "status_read")[0];
    assert_eq!(e["ferrowarden"]["details"]["view"], "excluded");
    assert_eq!(e["ferrowarden"]["details"]["count"], 1);
    assert!(!all_events_text(&state).contains(&secret_name));
}

#[tokio::test]
async fn a_locked_vault_has_nothing_to_list() {
    let (app, state) = app_with_state("");
    fake(&state).set_locked(true);
    let (s, _, body) = call(&app, "GET", PATH, &[("x-admin-key", ADMIN_KEY)], None).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    assert!(body.to_string().contains("locked"));
}
