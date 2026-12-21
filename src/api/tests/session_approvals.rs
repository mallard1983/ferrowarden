//! A captured session inherits the approval of the request that produced it,
//! and an item's cap bounds the grants (docs/sessions.md, docs/approvals.md),
//! through the real router.
//!
//! The vault is the in-memory fake. The login service issues one ticket (a
//! value made at run time); a test that says "nothing leaks" looks for it.

use super::*;
use crate::approvals::PendingView;
use crate::error::FerroError;
use crate::vault::fake::FakeVault;
use crate::vault::model::ApprovalCap;

/// The ticket the login service issues: made once at run time.
fn ticket() -> &'static str {
    static SLOT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    SLOT.get_or_init(crate::test_values::random_secret)
}

fn fake(state: &AppState) -> &FakeVault {
    match &*state.vault {
        crate::vault::ActiveVault::Fake(f) => f,
        _ => unreachable!("the test state uses the fake vault"),
    }
}

struct S {
    app: Router,
    state: Arc<AppState>,
    up: Upstream,
    token: String,
}

/// `(item, approval field, cap)` of every test item. Every item is a login
/// bound to the test upstream.
const ITEMS: [(&str, bool, ApprovalCap); 7] = [
    ("write_login", true, ApprovalCap::Absent),
    ("write_short", true, ApprovalCap::Minutes(15)),
    ("write_once", true, ApprovalCap::Minutes(0)),
    ("write_bad", true, ApprovalCap::Invalid),
    ("write_over", true, ApprovalCap::Minutes(100_000)),
    ("write_loose", true, ApprovalCap::Minutes(480)),
    ("plain", false, ApprovalCap::Absent),
];

async fn setup(tweak: impl FnOnce(&mut Config)) -> S {
    let up = upstream(|path, _| {
        let route = path.split('?').next().unwrap_or("/");
        match route {
            "/login" => http(200, &[], &format!(r#"{{"ticket":"{}"}}"#, ticket())),
            _ => http(200, &[], r#"{"ok":true}"#),
        }
    })
    .await;
    let (app, state) = local_app(|c| {
        c.approval.wait_secs = 1;
        c.approval.pending_ttl_secs = 30;
        tweak(c);
    })
    .await;
    let base = up.base();
    {
        let mut creds = state.credentials.write().await;
        for (name, approval, cap) in ITEMS {
            let mut e = CredentialEntry::login(&format!("id_{name}"), &[&base]);
            e.approval_required = approval;
            e.approval_cap = cap;
            creds.insert(name.to_string(), vec![e]);
        }
        fake(&state).show(&creds);
    }
    for (name, _, _) in ITEMS {
        fake(&state).set_password(&format!("id_{name}"), &crate::test_values::random_secret());
    }
    let (_, token) = make_agent(&app, "agent-a").await;
    S {
        app,
        state,
        up,
        token,
    }
}

impl S {
    /// A login that captures the ticket as `pve_ticket`, using `item`.
    fn login(&self, item: &str) -> serde_json::Value {
        json!({
            "request": {
                "method": "POST",
                "url": format!("{}/login", self.up.base()),
                "headers": {"Authorization": format!("Bearer {{{{vault:{item}}}}}")}
            },
            "capture": [{"from": "json:/ticket", "as": "pve_ticket"}]
        })
    }

    /// A request that uses only the session, no vault placeholder.
    fn use_session(&self) -> serde_json::Value {
        json!({"request": {
            "method": "GET",
            "url": format!("{}/me", self.up.base()),
            "headers": {"Cookie": "PVEAuthCookie={{session:pve_ticket}}"}
        }})
    }

    async fn send(&self, payload: serde_json::Value) -> (StatusCode, serde_json::Value) {
        fwd(&self.app, &self.token, payload).await
    }

    fn pending(&self) -> Vec<PendingView> {
        self.state.approvals.list(chrono::Utc::now()).0
    }

    async fn approve(&self, id: &str, body: Option<&str>) -> (StatusCode, serde_json::Value) {
        decide_as_approver(&self.state, &self.app, id, "approve", body).await
    }

    /// Send `payload`, expect it to be held (`approval_pending`), and return
    /// the open approval.
    async fn held(&self, payload: serde_json::Value) -> PendingView {
        let (st, body) = self.send(payload).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["code"], "approval_pending", "{body}");
        let open = self.pending();
        assert_eq!(open.len(), 1, "one approval is open");
        open.into_iter().next().unwrap()
    }

    /// Hold `payload`, approve it for `minutes`, and send it again.
    async fn approved(&self, payload: serde_json::Value, minutes: u32) -> serde_json::Value {
        let view = self.held(payload.clone()).await;
        let (st, body) = self
            .approve(&view.id, Some(&format!(r#"{{"minutes":{minutes}}}"#)))
            .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        let (st, body) = self.send(payload).await;
        assert_eq!(st, StatusCode::OK, "{body}");
        body
    }

    fn grants(&self) -> Vec<crate::approvals::GrantView> {
        self.state.approvals.list(chrono::Utc::now()).1
    }

    async fn sessions(&self) -> Vec<String> {
        let (st, _, list) = call(
            &self.app,
            "GET",
            "/v1/sessions",
            &[("x-agent-key", &self.token)],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        list.as_array()
            .unwrap()
            .iter()
            .map(|s| s["name"].as_str().unwrap().to_string())
            .collect()
    }

    async fn edit_item(&self, name: &str, f: impl FnOnce(&mut CredentialEntry)) {
        let mut creds = self.state.credentials.write().await;
        f(&mut creds.get_mut(name).unwrap()[0]);
        // A change made in the vault and published by a sync: the vault holds
        // it too.
        fake(&self.state).show(&creds);
    }
}

/// The test key, as the store holds it.
fn agent_of(s: &S) -> crate::state::AgentKey {
    s.state
        .agent_keys
        .try_read()
        .unwrap()
        .values()
        .next()
        .cloned()
        .unwrap()
}

// ── A session inherits the approval of what produced it ──────────────────────

#[tokio::test]
async fn a_session_from_an_approved_login_needs_the_grant_every_time() {
    let s = setup(|_| {}).await;
    // The login itself is held, then approved for 15 minutes.
    let login = s.approved(s.login("write_login"), 15).await;
    assert_eq!(login["captures"][0]["status"], "captured");

    // With the grant, the session is used with no further approval.
    let (st, body) = s.send(s.use_session()).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let used = events_of(&s.state, "session_use");
    assert_eq!(used.len(), 1);
    assert_eq!(
        used[0]["ferrowarden"]["details"]["source_items"],
        json!(["write_login"])
    );

    // The grant is revoked: the same session request is held again, and the
    // prompt says which session it came in through and from which credential.
    let grant = s.grants().remove(0);
    let (st, _) = admin(
        &s.app,
        "DELETE",
        &format!("/v1/admin/grants/{}", grant.id),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let view = s.held(s.use_session()).await;
    assert_eq!(view.items[0].item, "write_login");
    assert!(view.items[0].reasons.vault_field);
    assert_eq!(view.via.len(), 1);
    assert_eq!(
        (view.via[0].session.as_str(), view.via[0].item.as_str()),
        ("pve_ticket", "write_login")
    );
    let json = view.to_json();
    assert_eq!(
        json["sessions"],
        json!([{"session": "pve_ticket", "credential": "write_login"}])
    );

    // Approved again, it passes; and when the grant has expired it is held
    // again.
    let (st, body) = s.approve(&view.id, Some(r#"{"minutes":5}"#)).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(s.send(s.use_session()).await.0, StatusCode::OK);
    s.state
        .approvals
        .sweep(chrono::Utc::now() + chrono::Duration::minutes(6));
    s.held(s.use_session()).await;
}

#[tokio::test]
async fn a_session_from_a_request_that_needed_no_approval_behaves_as_before() {
    let s = setup(|_| {}).await;
    let (st, body) = s.send(s.login("plain")).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["captures"][0]["status"], "captured");
    let (st, body) = s.send(s.use_session()).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert!(s.pending().is_empty());
    assert!(
        events_of(&s.state, "session_use")[0]["ferrowarden"]["details"]
            .get("source_items")
            .is_none()
    );
}

#[tokio::test]
async fn a_session_keeps_its_approval_when_the_items_field_is_removed_later() {
    let s = setup(|_| {}).await;
    s.approved(s.login("write_login"), 5).await;
    let grant = s.grants().remove(0);
    // Someone takes the field off the item. The session still needs approval
    // for what it was captured from: the reasons are the union.
    s.edit_item("write_login", |e| e.approval_required = false)
        .await;
    // (A grant that is still live allows it, as it should.)
    assert_eq!(s.send(s.use_session()).await.0, StatusCode::OK);
    s.state
        .approvals
        .revoke_grant(&grant.id, chrono::Utc::now())
        .unwrap();
    let view = s.held(s.use_session()).await;
    assert_eq!(view.items[0].item, "write_login");
    assert!(
        view.items[0].reasons.vault_field,
        "the stored reason stands"
    );
}

#[tokio::test]
async fn a_key_policy_cannot_remove_what_a_session_needs() {
    // Another key with a policy that names nothing: the item's own field and
    // the session's stored reasons still decide.
    let s = setup(|_| {}).await;
    s.approved(s.login("write_login"), 5).await;
    let grant = s.grants().remove(0);
    s.state
        .approvals
        .revoke_grant(&grant.id, chrono::Utc::now())
        .unwrap();
    // The key's `approval` list is empty (it was created with none): that
    // cannot switch the requirement off.
    s.held(s.use_session()).await;
}

#[tokio::test]
async fn a_session_is_dropped_when_its_source_item_is_gone_unbound_or_replaced() {
    for what in ["gone", "unbound", "replaced"] {
        let s = setup(|_| {}).await;
        s.approved(s.login("write_login"), 30).await;
        assert_eq!(s.sessions().await, ["pve_ticket"], "{what}");
        match what {
            "gone" => {
                s.state.credentials.write().await.remove("write_login");
            }
            "unbound" => {
                s.edit_item("write_login", |e| {
                    e.uris = vec!["https://elsewhere.example".to_string()]
                })
                .await;
            }
            _ => {
                s.edit_item("write_login", |e| e.id = "another_item".to_string())
                    .await;
            }
        }
        // At the sync: the session goes, with a recorded cause.
        crate::sessions::sources::prune(&s.state).await;
        assert!(s.sessions().await.is_empty(), "{what}");
        let deleted = events_of(&s.state, "session_delete");
        assert_eq!(
            deleted[0]["ferrowarden"]["details"]["cause"], "source_changed",
            "{what}"
        );
        // And used afterwards, it is simply unknown.
        let (st, body) = s.send(s.use_session()).await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{what}: {body}");
    }
}

#[tokio::test]
async fn a_session_replaced_during_the_check_is_not_dropped_with_the_old_one() {
    // The use reads the session's sources, a fresh login stores a session of
    // the same name from the same item, and only then is the first judged: the
    // item is gone, so the old capture is dropped, but the new one is not
    // touched by this call.
    let s = setup(|_| {}).await;
    s.approved(s.login("write_login"), 30).await;
    let origin = crate::sessions::Origin::of(&reqwest::Url::parse(&s.up.base()).unwrap()).unwrap();
    let names: std::collections::BTreeSet<String> = ["pve_ticket".to_string()].into();
    let (_, old_sources) = s
        .state
        .sessions
        .resolve_with_sources(&agent_of(&s).id, &names, &origin, chrono::Utc::now())
        .unwrap();
    // The replacement (the grant covers its login).
    let (st, body) = s.send(s.login("write_login")).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    s.state.credentials.write().await.remove("write_login");
    let agent = agent_of(&s);
    let target = reqwest::Url::parse(&format!("{}/me", s.up.base())).unwrap();
    let err = super::super::forward::inherit_sessions(&s.state, &agent, &target, &old_sources)
        .await
        .unwrap_err();
    assert!(matches!(err, FerroError::UnknownSession(_)));
    assert_eq!(s.sessions().await, ["pve_ticket"], "the replacement stays");
    assert!(events_of(&s.state, "session_delete").is_empty());
    // Judged on its own sources, the replacement is dropped.
    let (_, new_sources) = s
        .state
        .sessions
        .resolve_with_sources(&agent.id, &names, &origin, chrono::Utc::now())
        .unwrap();
    assert_ne!(new_sources[0].revision, old_sources[0].revision);
    let err = super::super::forward::inherit_sessions(&s.state, &agent, &target, &new_sources)
        .await
        .unwrap_err();
    assert!(matches!(err, FerroError::UnknownSession(_)));
    assert!(s.sessions().await.is_empty());
    assert_eq!(events_of(&s.state, "session_delete").len(), 1);
}

#[tokio::test]
async fn an_item_replaced_while_the_login_waited_is_not_sent_on_the_old_items_approval() {
    // The login waits for approval; meanwhile the item is replaced by another
    // under the same name. The approval was for the item that was asked
    // about: the new one is not sent on it, and no session is captured. A
    // new request asks about the new item.
    let s = Arc::new(setup(|c| c.approval.wait_secs = 10).await);
    let waiting = {
        let s = s.clone();
        tokio::spawn(async move { s.send(s.login("write_login")).await })
    };
    let mut open = Vec::new();
    for _ in 0..100 {
        open = s.pending();
        if !open.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(open.len(), 1, "the login is held");
    fake(&s.state).set_password("id_replaced", &crate::test_values::random_secret());
    s.edit_item("write_login", |e| e.id = "id_replaced".to_string())
        .await;
    let (st, body) = s.approve(&open[0].id, Some(r#"{"minutes":15}"#)).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let (st, body) = waiting.await.unwrap();
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("is another vault item"),
        "{body}"
    );
    assert_eq!(s.up.hits(), 0, "nothing was sent");
    assert!(s.sessions().await.is_empty(), "no session was captured");
    // The grant is for the old item: the request again is asked about anew.
    let again = {
        let s = s.clone();
        tokio::spawn(async move { s.send(s.login("write_login")).await })
    };
    let mut open = Vec::new();
    for _ in 0..100 {
        open = s.pending();
        if !open.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(open.len(), 1, "the new item is asked about");
    let (st, body) = s.approve(&open[0].id, Some(r#"{"minutes":15}"#)).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let (st, body) = again.await.unwrap();
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["captures"][0]["status"], "captured", "{body}");
    // The session it captured is bound to the item that was approved and sent.
    let origin = crate::sessions::Origin::of(&reqwest::Url::parse(&s.up.base()).unwrap()).unwrap();
    let names: std::collections::BTreeSet<String> = ["pve_ticket".to_string()].into();
    let (_, sources) = s
        .state
        .sessions
        .resolve_with_sources(&agent_of(&s).id, &names, &origin, chrono::Utc::now())
        .unwrap();
    assert_eq!(sources[0].source.item, "write_login");
    assert_eq!(sources[0].source.item_id, "id_replaced");
}

#[tokio::test]
async fn a_session_whose_source_changed_is_dropped_at_use_too() {
    // Without a sync in between: the use itself checks the source.
    let s = setup(|_| {}).await;
    s.approved(s.login("write_login"), 30).await;
    s.state.credentials.write().await.remove("write_login");
    let (st, body) = s.send(s.use_session()).await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(s.sessions().await.is_empty());
    assert!(
        s.pending().is_empty(),
        "nobody is asked about a dead session"
    );
}

#[tokio::test]
async fn a_request_that_uses_only_a_session_is_still_gated() {
    let s = setup(|_| {}).await;
    s.approved(s.login("write_login"), 30).await;
    // No vault placeholder in this request at all, and a grant is live: it
    // goes through the gate, and the grant lets it pass.
    let payload = s.use_session();
    assert!(!payload.to_string().contains("vault:"));
    let (st, _) = s.send(payload).await;
    assert_eq!(st, StatusCode::OK);
    let forwards = events_of(&s.state, "forward");
    let by_grant = forwards
        .iter()
        .find(|e| e["ferrowarden"]["details"]["approval"] == "granted_by_grant")
        .expect("the session request passed the gate by the grant");
    // It names the grant of the session's source, which the request inherits.
    let granted = &events_of(&s.state, "approval_granted")[0];
    assert_names_decision(by_grant, granted);
    assert!(by_grant["ferrowarden"]["details"]["grant_id"].is_string());
}

#[tokio::test]
async fn a_session_only_request_approved_while_it_waits_passes_unless_its_source_changed() {
    for replace in [false, true] {
        let s = setup(|c| c.approval.wait_secs = 20).await;
        s.approved(s.login("write_login"), 15).await;
        let grant = s.grants().remove(0);
        let (st, _) = admin(
            &s.app,
            "DELETE",
            &format!("/v1/admin/grants/{}", grant.id),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let hits = s.up.hits();
        let (app, token, payload) = (s.app.clone(), s.token.clone(), s.use_session());
        assert!(!payload.to_string().contains("vault:"));
        let held = tokio::spawn(async move { fwd(&app, &token, payload).await });
        for _ in 0..500 {
            if !s.pending().is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let view = s.pending().remove(0);
        if replace {
            s.edit_item("write_login", |e| e.id = "another_item".to_string())
                .await;
        }
        let (st, body) = s.approve(&view.id, Some(r#"{"minutes":10}"#)).await;
        assert_eq!(st, StatusCode::OK, "replace={replace}: {body}");
        let (st, body) = held.await.unwrap();
        if replace {
            assert_ne!(st, StatusCode::OK, "{body}");
            assert_eq!(s.up.hits(), hits, "nothing was sent");
        } else {
            assert_eq!(st, StatusCode::OK, "{body}");
            assert_eq!(s.up.hits(), hits + 1);
        }
    }
}

#[tokio::test]
async fn a_session_made_from_a_session_inherits_the_same_approval() {
    let s = setup(|_| {}).await;
    s.approved(s.login("write_login"), 5).await;
    // A request that uses the first session and captures another one.
    let chained = json!({
        "request": {
            "method": "POST",
            "url": format!("{}/login", s.up.base()),
            "headers": {"Cookie": "PVEAuthCookie={{session:pve_ticket}}"}
        },
        "capture": [{"from": "json:/ticket", "as": "second"}]
    });
    assert_eq!(s.send(chained).await.0, StatusCode::OK);
    let grant = s.grants().remove(0);
    s.state
        .approvals
        .revoke_grant(&grant.id, chrono::Utc::now())
        .unwrap();
    let second = json!({"request": {
        "method": "GET",
        "url": format!("{}/me", s.up.base()),
        "headers": {"Cookie": "C={{session:second}}"}
    }});
    let view = s.held(second).await;
    assert_eq!(view.items[0].item, "write_login");
    assert_eq!(view.via[0].session, "second");
}

// ── One-shot approval ────────────────────────────────────────────────────────

#[tokio::test]
async fn a_cap_zero_approval_does_not_cover_another_item_put_under_the_name_and_is_kept() {
    let s = setup(|_| {}).await;
    let view = s.held(s.login("write_once")).await;
    assert!(view.is_one_shot());
    let (st, body) = s.approve(&view.id, None).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let hits = s.up.hits();

    // Another item now has the name: the identical request is a new
    // question, and nothing is sent.
    s.edit_item("write_once", |e| e.id = "id_other".to_string())
        .await;
    let again = s.held(s.login("write_once")).await;
    assert_ne!(again.id, view.id);
    assert_eq!(s.up.hits(), hits, "nothing was sent");

    // The approval for the first item was not used up by that request: with
    // the first item back, the identical request goes through on it.
    s.edit_item("write_once", |e| e.id = "id_write_once".to_string())
        .await;
    let (st, body) = s.send(s.login("write_once")).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(s.up.hits(), hits + 1);
    let forwards = events_of(&s.state, "forward");
    assert_eq!(
        forwards[0]["ferrowarden"]["details"]["approval_id"],
        view.id.as_str(),
        "the first approval"
    );
}

#[tokio::test]
async fn an_item_with_a_cap_of_zero_is_approved_one_request_at_a_time() {
    let s = setup(|_| {}).await;
    let view = s.held(s.login("write_once")).await;
    assert_eq!(view.max_minutes, 0);
    assert!(view.is_one_shot());
    assert_eq!(view.max_item.as_deref(), Some("write_once"));
    let json = view.to_json();
    assert_eq!(json["one_shot"], true);
    assert_eq!(json["max_minutes"], 0);
    assert_eq!(json["max_minutes_credential"], "write_once");

    // Any length is too long, naming the maximum, and the approval stays open.
    let (st, body) = s.approve(&view.id, Some(r#"{"minutes":5}"#)).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "grant_too_long");
    assert!(body["error"].as_str().unwrap().contains("one request"));
    assert_eq!(s.pending().len(), 1);

    // No body, or `minutes` of 0: approved, and no grant is made.
    let (st, body) = s.approve(&view.id, Some(r#"{"minutes":0}"#)).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["one_shot"], true);
    assert_eq!(body["max_minutes"], 0);
    assert!(s.grants().is_empty());

    // The one retry passes; the next identical request is held again.
    let (st, body) = s.send(s.login("write_once")).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["captures"][0]["status"], "captured");
    s.held(s.login("write_once")).await;
}

#[tokio::test]
async fn a_one_shot_approval_does_not_carry_over_to_the_session() {
    let s = setup(|_| {}).await;
    let view = s.held(s.login("write_once")).await;
    assert_eq!(s.approve(&view.id, None).await.0, StatusCode::OK);
    assert_eq!(s.send(s.login("write_once")).await.0, StatusCode::OK);
    // The session came from an item that needs approval for every use, so
    // the session does too: held, one request at a time, with no grant.
    let view = s.held(s.use_session()).await;
    assert_eq!(view.max_minutes, 0);
    assert_eq!(view.via[0].item, "write_once");
    assert_eq!(s.approve(&view.id, None).await.0, StatusCode::OK);
    assert_eq!(s.send(s.use_session()).await.0, StatusCode::OK);
    assert!(s.grants().is_empty());
    s.held(s.use_session()).await;

    // Each request that got through names the approval of that one request,
    // and no grant; the one that was only held names none.
    let granted = events_of(&s.state, "approval_granted");
    let forwards = events_of(&s.state, "forward");
    let once: Vec<_> = forwards
        .iter()
        .filter(|e| e["ferrowarden"]["details"]["approval"] == "one_shot")
        .collect();
    assert_eq!((once.len(), granted.len()), (2, 2));
    assert_names_decision(once[0], &granted[0]);
    assert_names_decision(once[1], &granted[1]);
    for held in forwards
        .iter()
        .filter(|e| e["ferrowarden"]["details"]["approval"] == "pending")
    {
        assert_names_no_decision(held);
    }
}

#[tokio::test]
async fn an_unreadable_or_out_of_range_cap_is_treated_as_zero() {
    let s = setup(|_| {}).await;
    for item in ["write_bad", "write_over"] {
        let view = s.held(s.login(item)).await;
        assert_eq!(view.max_minutes, 0, "{item}");
        assert_eq!(view.max_item.as_deref(), Some(item));
        let (st, _) = s.approve(&view.id, None).await;
        assert_eq!(st, StatusCode::OK, "{item}");
        // Used up (and not used): clear the retry before the next item.
        s.state.approvals.clear_all();
    }
}

// ── Caps ──────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_grant_longer_than_the_cap_is_refused_naming_the_maximum() {
    let s = setup(|_| {}).await;
    let view = s.held(s.login("write_short")).await;
    assert_eq!(view.max_minutes, 15);
    assert_eq!(view.max_item.as_deref(), Some("write_short"));
    let (st, body) = s.approve(&view.id, Some(r#"{"minutes":16}"#)).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "grant_too_long");
    assert!(body["error"].as_str().unwrap().contains("15 minutes"));
    // Nothing was cut to fit and nothing was decided.
    assert_eq!(s.pending().len(), 1);
    assert!(s.grants().is_empty());
    // Zero is not a length; the cap itself is.
    let (st, body) = s.approve(&view.id, Some(r#"{"minutes":0}"#)).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    let (st, body) = s.approve(&view.id, Some(r#"{"minutes":15}"#)).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["max_minutes"], 15);
    assert_eq!(body["minutes"], 15);
    // The event says what was chosen and what the most was.
    let granted = events_of(&s.state, "approval_granted");
    let ok = granted
        .iter()
        .find(|e| e["event"]["outcome"] == "success")
        .unwrap();
    assert_eq!(ok["ferrowarden"]["details"]["minutes"], 15);
    assert_eq!(ok["ferrowarden"]["details"]["max_minutes"], 15);
    assert_eq!(
        ok["ferrowarden"]["details"]["max_minutes_credential"],
        "write_short"
    );
}

#[tokio::test]
async fn the_smallest_cap_among_the_covered_items_wins() {
    let s = setup(|_| {}).await;
    let both = json!({"request": {
        "method": "GET",
        "url": format!("{}/me", s.up.base()),
        "headers": {
            "A": "{{vault:write_login}}",
            "B": "{{vault:write_short}}",
            "C": "{{vault:write_loose}}"
        }
    }});
    let view = s.held(both).await;
    assert_eq!(view.max_minutes, 15);
    assert_eq!(view.max_item.as_deref(), Some("write_short"));
    // A cap above the global maximum counts as the global maximum.
    let (st, _) = s.approve(&view.id, Some(r#"{"minutes":15}"#)).await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn a_session_takes_the_cap_of_its_source() {
    let s = setup(|_| {}).await;
    s.approved(s.login("write_short"), 10).await;
    let grant = s.grants().remove(0);
    s.state
        .approvals
        .revoke_grant(&grant.id, chrono::Utc::now())
        .unwrap();
    let view = s.held(s.use_session()).await;
    assert_eq!(view.max_minutes, 15);
    assert_eq!(view.max_item.as_deref(), Some("write_short"));
    let (st, body) = s.approve(&view.id, Some(r#"{"minutes":60}"#)).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(body["code"], "grant_too_long");
}

#[tokio::test]
async fn a_cap_that_came_down_while_the_request_waited_is_refused() {
    let s = setup(|c| c.approval.wait_secs = 20).await;
    let payload = s.login("write_short");
    let (app, token, p2) = (s.app.clone(), s.token.clone(), payload.clone());
    let held = tokio::spawn(async move { fwd(&app, &token, p2).await });
    for _ in 0..200 {
        if !s.pending().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let view = s.pending().remove(0);
    // The operator sets the cap to 0 while it waits; the approver approves
    // the grant the prompt offered. The request is not let through on a grant
    // that the item no longer allows.
    s.edit_item("write_short", |e| e.approval_cap = ApprovalCap::Minutes(0))
        .await;
    assert_eq!(
        s.approve(&view.id, Some(r#"{"minutes":10}"#)).await.0,
        StatusCode::OK
    );
    let (st, body) = held.await.unwrap();
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(s.up.hits(), 0, "nothing was sent");
}

// ── Nothing leaks ─────────────────────────────────────────────────────────────

#[tokio::test]
async fn no_value_appears_in_an_event_a_prompt_or_the_listing() {
    let s = setup(|_| {}).await;
    s.approved(s.login("write_short"), 10).await;
    let grant = s.grants().remove(0);
    s.state
        .approvals
        .revoke_grant(&grant.id, chrono::Utc::now())
        .unwrap();
    let view = s.held(s.use_session()).await;
    let (_, body) = s.approve(&view.id, Some(r#"{"minutes":5}"#)).await;
    assert!(!body.to_string().contains(ticket()));
    assert!(!view.to_json().to_string().contains(ticket()));
    let (_, listing) = admin(&s.app, "GET", "/v1/admin/approvals", None).await;
    assert!(!listing.to_string().contains(ticket()));
    assert!(
        !all_events_text(&s.state).contains(ticket()),
        "an event holds the ticket"
    );
}

#[tokio::test]
async fn a_session_from_a_credential_that_needs_no_approval_ends_with_it_too() {
    for what in ["gone", "unbound", "replaced", "reprompt", "unrelated"] {
        let s = setup(|_| {}).await;
        // `plain` needs no approval: no human is involved, no approval source.
        let (st, body) = s.send(s.login("plain")).await;
        assert_eq!(st, StatusCode::OK, "{what}: {body}");
        assert_eq!(body["captures"][0]["status"], "captured", "{what}: {body}");
        assert_eq!(s.sessions().await, ["pve_ticket"], "{what}");
        match what {
            "gone" => {
                s.state.credentials.write().await.remove("plain");
            }
            "unbound" => {
                s.edit_item("plain", |e| {
                    e.uris = vec!["https://elsewhere.example".to_string()]
                })
                .await;
            }
            "replaced" => {
                s.edit_item("plain", |e| e.id = "another_item".to_string())
                    .await;
            }
            "reprompt" => {
                s.edit_item("plain", |e| e.reprompt = true).await;
            }
            // Another item changing is not a reason.
            _ => {
                s.edit_item("write_login", |e| {
                    e.uris = vec!["https://x.example".to_string()]
                })
                .await;
            }
        }
        crate::sessions::sources::prune(&s.state).await;
        let deleted = events_of(&s.state, "session_delete");
        if what == "unrelated" {
            assert_eq!(s.sessions().await, ["pve_ticket"], "{what}");
            assert!(deleted.is_empty(), "{what}");
            continue;
        }
        assert!(s.sessions().await.is_empty(), "{what}");
        assert_eq!(deleted.len(), 1, "{what}");
        assert_eq!(
            deleted[0]["ferrowarden"]["details"]["cause"], "source_changed",
            "{what}"
        );
        let (st, body) = s.send(s.use_session()).await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{what}: {body}");
    }
}

#[tokio::test]
async fn a_session_made_through_another_ends_with_the_credential_of_the_first() {
    for what in ["gone", "unbound"] {
        let s = setup(|_| {}).await;
        // A: captured with `plain`, which needs no approval.
        let (st, body) = s.send(s.login("plain")).await;
        assert_eq!(st, StatusCode::OK, "{what}: {body}");
        // B: captured by a request that uses only session A (no vault
        // placeholder), so its own credentials are none.
        let (st, body) = s
            .send(json!({
                "request": {
                    "method": "POST",
                    "url": format!("{}/login", s.up.base()),
                    "headers": {"Cookie": "PVEAuthCookie={{session:pve_ticket}}"}
                },
                "capture": [{"from": "json:/ticket", "as": "second_ticket"}]
            }))
            .await;
        assert_eq!(st, StatusCode::OK, "{what}: {body}");
        assert_eq!(body["captures"][0]["status"], "captured", "{what}: {body}");
        let mut names = s.sessions().await;
        names.sort();
        assert_eq!(names, ["pve_ticket", "second_ticket"], "{what}");

        if what == "gone" {
            s.state.credentials.write().await.remove("plain");
        } else {
            s.edit_item("plain", |e| {
                e.uris = vec!["https://elsewhere.example".to_string()]
            })
            .await;
        }
        crate::sessions::sources::prune(&s.state).await;
        assert!(s.sessions().await.is_empty(), "{what}");
        let deleted = events_of(&s.state, "session_delete");
        assert_eq!(deleted.len(), 2, "{what}");
        for d in &deleted {
            assert_eq!(
                d["ferrowarden"]["details"]["cause"], "source_changed",
                "{what}"
            );
        }
    }
}

// ── Corners ──────────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_session_whose_key_is_gone_is_dropped_at_the_sync() {
    // Revoking a key clears its sessions; this is the one that a key that
    // vanished some other way would leave behind.
    let s = setup(|_| {}).await;
    s.approved(s.login("write_login"), 30).await;
    assert_eq!(s.sessions().await, ["pve_ticket"]);
    s.state.agent_keys.write().await.clear();
    crate::sessions::sources::prune(&s.state).await;
    assert!(s.state.sessions.snapshot_sources().is_empty());
    let deleted = events_of(&s.state, "session_delete");
    assert_eq!(deleted.len(), 1);
    assert_eq!(
        deleted[0]["ferrowarden"]["details"]["cause"],
        "source_changed"
    );
}

#[tokio::test]
async fn a_session_replaced_while_the_request_waited_for_approval_is_not_sent() {
    let s = setup(|c| c.approval.wait_secs = 20).await;
    // A session made through an approved login, then the grant is revoked, so
    // that using it is held.
    s.approved(s.login("write_login"), 15).await;
    let grant = s.grants().remove(0);
    let (st, _) = admin(
        &s.app,
        "DELETE",
        &format!("/v1/admin/grants/{}", grant.id),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let hits_before = s.up.hits();
    let (app, token, payload) = (s.app.clone(), s.token.clone(), s.use_session());
    let held = tokio::spawn(async move { fwd(&app, &token, payload).await });
    for _ in 0..200 {
        if !s.pending().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let view = s.pending().remove(0);
    // While it waits, the session is made again from a login that needs no
    // approval: the same name, another source.
    let (st, body) = s.send(s.login("plain")).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(
        s.approve(&view.id, Some(r#"{"minutes":10}"#)).await.0,
        StatusCode::OK
    );
    let (st, body) = held.await.unwrap();
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("a session changed while the request waited"),
        "{body}"
    );
    // The login of `plain` was the only request that reached the upstream.
    assert_eq!(s.up.hits(), hits_before + 1);
}

#[tokio::test]
async fn a_session_is_used_only_within_the_windows_of_every_credential_it_was_captured_with() {
    let s = setup(|_| {}).await;
    // `plain` needs no approval, so it is no approval source of the session.
    let (st, body) = s.send(s.login("plain")).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["captures"][0]["status"], "captured", "{body}");
    let closed = {
        let at = |h: i64| (chrono::Utc::now() + chrono::Duration::hours(h)).format("%H:%M");
        format!("{}-{}", at(2), at(3))
    };
    s.edit_item("plain", |e| {
        e.windows = crate::windows::ItemWindows::parse(&closed)
    })
    .await;
    let (st, body) = s.send(s.use_session()).await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "outside_window");
    assert!(body["error"].as_str().unwrap().contains("credential plain"));
    // An unreadable field fails closed as well.
    s.edit_item("plain", |e| {
        e.windows = crate::windows::ItemWindows::Invalid
    })
    .await;
    let (st, body) = s.send(s.use_session()).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["code"], "credential_windows_invalid");
    // Open again: the session works.
    s.edit_item("plain", |e| e.windows = crate::windows::ItemWindows::Absent)
        .await;
    let (st, body) = s.send(s.use_session()).await;
    assert_eq!(st, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn a_window_that_closed_on_a_session_item_while_the_request_waited_stops_it_before_any_fetch()
{
    let s = setup(|c| c.approval.wait_secs = 20).await;
    // The session was captured with `plain`, which needs no approval: it is
    // no approval source, but its windows bind the session.
    let (st, body) = s.send(s.login("plain")).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    // The request also uses `write_login`, which needs approval: it is held.
    let payload = json!({"request": {
        "method": "GET",
        "url": format!("{}/me", s.up.base()),
        "headers": {
            "Cookie": "PVEAuthCookie={{session:pve_ticket}}",
            "X-Other": "{{vault:write_login}}"
        }
    }});
    let hits_before = s.up.hits();
    let (app, token, held_payload) = (s.app.clone(), s.token.clone(), payload);
    let held = tokio::spawn(async move { fwd(&app, &token, held_payload).await });
    for _ in 0..200 {
        if !s.pending().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let view = s.pending().remove(0);
    let reads_before = fake(&s.state).value_reads();
    // While it waits, the window of `plain` closes.
    let closed = {
        let at = |h: i64| (chrono::Utc::now() + chrono::Duration::hours(h)).format("%H:%M");
        format!("{}-{}", at(2), at(3))
    };
    s.edit_item("plain", |e| {
        e.windows = crate::windows::ItemWindows::parse(&closed)
    })
    .await;
    assert_eq!(
        s.approve(&view.id, Some(r#"{"minutes":10}"#)).await.0,
        StatusCode::OK
    );
    let (st, body) = held.await.unwrap();
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "outside_window");
    assert!(body["error"].as_str().unwrap().contains("credential plain"));
    assert_eq!(fake(&s.state).value_reads(), reads_before, "no value read");
    assert_eq!(s.up.hits(), hits_before, "nothing sent");
}

#[tokio::test]
async fn a_window_added_to_a_session_item_while_values_are_fetched_stops_the_send() {
    let s = setup(|_| {}).await;
    // The session is captured with `plain`, and the next request uses both
    // the session and `plain`'s value.
    let (st, body) = s.send(s.login("plain")).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let hits = s.up.hits();
    let closed = {
        let at = |h: i64| (chrono::Utc::now() + chrono::Duration::hours(h)).format("%H:%M");
        format!("{}-{}", at(2), at(3))
    };
    // While the value is read, the item gets a window that is closed now (in
    // the credential map only, as a sync would publish it).
    let state = s.state.clone();
    fake(&s.state).on_next_read(move || {
        let mut creds = state.credentials.try_write().unwrap();
        creds.get_mut("plain").unwrap()[0].windows = crate::windows::ItemWindows::parse(&closed);
    });
    let payload = json!({"request": {
        "method": "GET",
        "url": format!("{}/me", s.up.base()),
        "headers": {
            "Cookie": "PVEAuthCookie={{session:pve_ticket}}",
            "X-Other": "{{vault:plain}}"
        }
    }});
    let (st, body) = s.send(payload).await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "outside_window");
    assert_eq!(s.up.hits(), hits, "nothing was sent");
}
