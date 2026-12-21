//! Human approval through the real router: the hold, the three outcomes, the
//! grants, the limits, the clearing, and the admin routes that decide.
//!
//! The vault is the in-memory fake, which counts the value reads: a test that
//! says "no value was fetched" asserts that count is zero, and one that says
//! "nothing was sent" asserts the upstream saw no request.

use super::*;
use crate::approvals::PendingView;
use crate::vault::fake::FakeVault;
use std::time::Duration;

/// The password of the item that needs approval: made once at run time (see `crate::test_values`), the same for the
/// whole test process.
fn sensitive_value() -> &'static str {
    static SLOT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    SLOT.get_or_init(crate::test_values::random_secret)
}

/// The password of an item that needs none: made once at run time (see `crate::test_values`), the same for the
/// whole test process.
fn ordinary_value() -> &'static str {
    static SLOT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    SLOT.get_or_init(crate::test_values::random_secret)
}

/// The password of an item held by the key policy: made once at run time (see `crate::test_values`), the same for the
/// whole test process.
fn policy_value() -> &'static str {
    static SLOT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    SLOT.get_or_init(crate::test_values::random_secret)
}

/// The tests that must not be held configure `wait_secs = 20` (or 30); half of
/// that is the proof. (Not a tighter bound: resolving the vault host for the
/// outbound policy can itself take seconds on some machines.)
const HELD_FOR_20: Duration = Duration::from_secs(10);

fn fake(state: &AppState) -> &FakeVault {
    match &*state.vault {
        crate::vault::ActiveVault::Fake(f) => f,
        _ => unreachable!("the test state uses the fake vault"),
    }
}

struct Setup {
    app: Router,
    state: Arc<AppState>,
    up: Upstream,
}

impl Setup {
    /// `{base}/x`, with the vault item `item` as a bearer token.
    fn payload(&self, item: &str) -> serde_json::Value {
        self.payload_at(item, "/x")
    }

    fn payload_at(&self, item: &str, path: &str) -> serde_json::Value {
        json!({"request": {
            "method": "GET",
            "url": format!("{}{path}", self.up.base()),
            "headers": {"Authorization": format!("Bearer {{{{vault:{item}}}}}")}
        }})
    }

    async fn key(&self, name: &str, approval: &str) -> (String, String) {
        let (s, _, body) = call(
            &self.app,
            "POST",
            "/v1/admin/keys",
            &[("x-admin-key", ADMIN_KEY)],
            Some(&format!(
                r#"{{"name":"{name}","credentials":["*"],"methods":["*"],"approval":{approval}}}"#
            )),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{body}");
        (
            body["id"].as_str().unwrap().to_string(),
            body["token"].as_str().unwrap().to_string(),
        )
    }

    fn pending(&self) -> Vec<PendingView> {
        self.state.approvals.list(chrono::Utc::now()).0
    }

    /// Wait (briefly) until `n` approvals are open.
    async fn wait_for_pending(&self, n: usize) -> Vec<PendingView> {
        for _ in 0..200 {
            let p = self.pending();
            if p.len() >= n {
                return p;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("no approval was opened");
    }

    async fn decide(
        &self,
        id: &str,
        action: &str,
        body: Option<&str>,
    ) -> (StatusCode, serde_json::Value) {
        decide_as_approver(&self.state, &self.app, id, action, body).await
    }

    async fn approve(&self, id: &str, minutes: u32) -> (StatusCode, serde_json::Value) {
        self.decide(id, "approve", Some(&format!(r#"{{"minutes":{minutes}}}"#)))
            .await
    }

    fn sent_values(&self) -> usize {
        self.up
            .requests()
            .iter()
            .filter(|r| r.contains(sensitive_value()) || r.contains(policy_value()))
            .count()
    }
}

async fn setup(tweak: impl FnOnce(&mut Config)) -> Setup {
    let up = upstream(|_, _| http(200, &[], r#"{"ok":true}"#)).await;
    let (app, state) = local_app(|c| {
        c.approval.wait_secs = 1;
        c.approval.pending_ttl_secs = 30;
        tweak(c);
    })
    .await;
    let base = up.base();
    let mut creds = state.credentials.write().await;
    // `sensitive`: the vault item itself asks for approval.
    let mut sensitive = CredentialEntry::login("s1", &[&base]);
    sensitive.approval_required = true;
    sensitive.has_username = true;
    creds.insert("sensitive".into(), vec![sensitive]);
    // Two plain items; one of them is made sensitive by a key policy.
    creds.insert(
        "ordinary".into(),
        vec![CredentialEntry::login("o1", &[&base])],
    );
    creds.insert(
        "policy_item".into(),
        vec![CredentialEntry::login("p1", &[&base])],
    );
    for n in ["a", "b", "c", "d"] {
        creds.insert(
            format!("lim_{n}"),
            vec![CredentialEntry::login(&format!("l_{n}"), &[&base])],
        );
    }
    fake(&state).show(&creds);
    drop(creds);
    fake(&state).set_password("s1", sensitive_value());
    fake(&state).set_password("o1", ordinary_value());
    fake(&state).set_password("p1", policy_value());
    for n in ["a", "b", "c", "d"] {
        fake(&state).set_password(&format!("l_{n}"), &crate::test_values::random_secret());
    }
    Setup { app, state, up }
}

fn spawn_forward(
    s: &Setup,
    token: &str,
    payload: serde_json::Value,
) -> tokio::task::JoinHandle<(StatusCode, serde_json::Value)> {
    let (app, token) = (s.app.clone(), token.to_string());
    tokio::spawn(async move { fwd(&app, &token, payload).await })
}

fn forward_events(s: &Setup) -> Vec<serde_json::Value> {
    events_of(&s.state, "forward")
}

// ── The three outcomes ────────────────────────────────────────────────────────

#[tokio::test]
async fn a_request_is_held_and_goes_through_when_it_is_approved_while_waiting() {
    let s = setup(|c| c.approval.wait_secs = 20).await;
    let (_, token) = s.key("agent-a", "[]").await;
    let held = spawn_forward(&s, &token, s.payload("sensitive"));

    // Held: an approval is open, and nothing was fetched or sent.
    let open = s.wait_for_pending(1).await;
    assert_eq!(open[0].key_name, "agent-a");
    assert_eq!(open[0].items[0].item, "sensitive");
    assert!(open[0].items[0].reasons.vault_field && !open[0].items[0].reasons.key_policy);
    assert_eq!(open[0].method, "GET");
    assert_eq!(fake(&s.state).value_reads(), 0);
    assert_eq!(s.up.hits(), 0);
    assert!(!held.is_finished());

    let (st, body) = s.approve(&open[0].id, 15).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "approved");
    // The approver recorded is the one whose code was accepted.
    assert!(body["grant"]["approver"]
        .as_str()
        .unwrap()
        .starts_with("tester"));
    assert_eq!(body["grant"]["credentials"], json!(["sensitive"]));

    let (st, resp) = held.await.unwrap();
    assert_eq!(st, StatusCode::OK, "{resp}");
    assert_eq!(s.up.hits(), 1);
    assert_eq!(s.sent_values(), 1, "the value reached the target");
    assert_eq!(fake(&s.state).value_reads(), 1);
    // The agent's answer never has the value (the scrubber).
    assert!(!resp.to_string().contains(sensitive_value()));

    // The forward event records the gate; the other events name the ids.
    let ev = &forward_events(&s)[0];
    assert_eq!(
        ev["ferrowarden"]["details"]["approval"],
        "approved_while_waiting"
    );
    assert_eq!(events_of(&s.state, "approval_requested").len(), 1);
    let granted = &events_of(&s.state, "approval_granted")[0];
    assert!(granted["ferrowarden"]["details"]["approver"]
        .as_str()
        .unwrap()
        .starts_with("tester"));
    assert_eq!(granted["ferrowarden"]["details"]["minutes"], 15);
    assert_eq!(granted["ferrowarden"]["details"]["via"], "api");
    // The request that waited names the decision it got through on, grant
    // included.
    assert_names_decision(ev, granted);
    assert!(ev["ferrowarden"]["details"]["grant_id"].is_string());

    // The grant covers the next requests with no hold at all.
    let started = std::time::Instant::now();
    let (st, _) = fwd(&s.app, &token, s.payload_at("sensitive", "/y")).await;
    assert_eq!(st, StatusCode::OK);
    assert!(started.elapsed() < HELD_FOR_20, "not held");
    assert_eq!(
        forward_events(&s)[0]["ferrowarden"]["details"]["approval"],
        "granted_by_grant"
    );
    // A later request on the grant names the same decision.
    assert_names_decision(&forward_events(&s)[0], granted);
    assert_eq!(events_of(&s.state, "approval_requested").len(), 1);

    // No event carries a value.
    assert!(!all_events_text(&s.state).contains(sensitive_value()));
}

#[tokio::test]
async fn a_denial_answers_the_held_request_and_every_retry_without_a_new_prompt() {
    let s = setup(|c| c.approval.wait_secs = 20).await;
    let (_, token) = s.key("agent-a", "[]").await;
    let held = spawn_forward(&s, &token, s.payload("sensitive"));
    let open = s.wait_for_pending(1).await;

    let (st, body) = s.decide(&open[0].id, "deny", None).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let (st, resp) = held.await.unwrap();
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(resp["code"], "approval_denied");
    assert!(resp.get("approval_id").is_none());
    assert_eq!(s.up.hits(), 0, "nothing was sent");
    assert_eq!(fake(&s.state).value_reads(), 0, "no value was fetched");

    // A retry is refused at once, and nobody is asked again.
    let started = std::time::Instant::now();
    let (st, resp) = fwd(&s.app, &token, s.payload("sensitive")).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(resp["code"], "approval_denied");
    assert!(started.elapsed() < HELD_FOR_20, "answered without a hold");
    assert_eq!(events_of(&s.state, "approval_requested").len(), 1);
    assert_eq!(s.up.hits(), 0);
    assert_eq!(fake(&s.state).value_reads(), 0);
    let ev = &forward_events(&s)[0];
    assert_eq!(ev["ferrowarden"]["details"]["approval"], "denied");
    assert_eq!(ev["event"]["reason"], "approval_denied");
    assert_names_no_decision(ev);
    let denied = &events_of(&s.state, "approval_denied")[0];
    assert_eq!(denied["ferrowarden"]["details"]["approver"], "admin_api");
}

#[tokio::test]
async fn an_undecided_request_is_answered_pending_and_a_late_approval_lets_the_retry_pass() {
    let s = setup(|_| {}).await;
    let (_, token) = s.key("agent-a", "[]").await;

    let started = std::time::Instant::now();
    let (st, resp) = fwd(&s.app, &token, s.payload("sensitive")).await;
    // Held for `wait_secs` (1), then told to retry.
    assert!(started.elapsed() >= Duration::from_millis(900));
    assert_eq!(st, StatusCode::FORBIDDEN, "{resp}");
    assert_eq!(resp["code"], "approval_pending");
    let id = resp["approval_id"].as_str().unwrap().to_string();
    assert!(id.len() >= 22);
    let msg = resp["error"].as_str().unwrap();
    assert!(
        msg.contains("admin UI") && msg.contains("retry the same request"),
        "{msg}"
    );
    assert_eq!(s.up.hits(), 0);
    assert_eq!(fake(&s.state).value_reads(), 0);
    assert_eq!(
        forward_events(&s)[0]["ferrowarden"]["details"]["approval"],
        "pending"
    );
    assert_eq!(forward_events(&s)[0]["event"]["reason"], "approval_pending");
    // Not approved: no decision is named.
    assert_names_no_decision(&forward_events(&s)[0]);

    // The approval stays open, and a retry finds it: no second prompt.
    assert_eq!(s.pending().len(), 1);
    let (st, again) = fwd(&s.app, &token, s.payload("sensitive")).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(again["approval_id"], id.as_str());
    assert_eq!(events_of(&s.state, "approval_requested").len(), 1);

    // Approved afterwards: the retry of the same request passes.
    let (st, body) = s.approve(&id, 5).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let (st, resp) = fwd(&s.app, &token, s.payload("sensitive")).await;
    assert_eq!(st, StatusCode::OK, "{resp}");
    assert_eq!(s.sent_values(), 1);
    assert_eq!(
        forward_events(&s)[0]["ferrowarden"]["details"]["approval"],
        "granted_by_grant"
    );
    // The retry names the approval it passed on, which is the one it was
    // refused for.
    let granted = &events_of(&s.state, "approval_granted")[0];
    assert_names_decision(&forward_events(&s)[0], granted);
    assert_eq!(
        forward_events(&s)[0]["ferrowarden"]["details"]["approval_id"],
        id.as_str()
    );
}

#[tokio::test]
async fn the_client_going_away_leaves_the_approval_open_for_the_retry() {
    let s = setup(|c| c.approval.wait_secs = 30).await;
    let (_, token) = s.key("agent-a", "[]").await;
    let held = spawn_forward(&s, &token, s.payload("sensitive"));
    let open = s.wait_for_pending(1).await;
    held.abort();
    let _ = held.await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(s.pending().len(), 1, "the approval stays");
    assert_eq!(s.pending()[0].id, open[0].id);
    // The request ended when its client left, and says so (#136): before,
    // it was dropped with no event at all.
    let gone = forward_events(&s);
    assert_eq!(gone.len(), 1, "{gone:?}");
    assert_eq!(gone[0]["ferrowarden"]["details"]["approval"], "pending");
    assert_eq!(s.up.hits(), 0, "nothing was sent");
    // The held request was counted and is not any more: the key can hold again.
    let (st, _) = s.approve(&open[0].id, 5).await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = fwd(&s.app, &token, s.payload("sensitive")).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(s.up.hits(), 1);
}

#[tokio::test]
async fn stopping_the_process_answers_held_requests_instead_of_waiting() {
    let s = setup(|c| c.approval.wait_secs = 30).await;
    let (_, token) = s.key("agent-a", "[]").await;
    let held = spawn_forward(&s, &token, s.payload("sensitive"));
    s.wait_for_pending(1).await;
    s.state.approvals.shutdown();
    let (st, resp) = tokio::time::timeout(Duration::from_secs(5), held)
        .await
        .expect("the held request was answered")
        .unwrap();
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(resp["code"], "approval_pending");
    assert_eq!(s.up.hits(), 0);
}

// ── The two sources ───────────────────────────────────────────────────────────

#[tokio::test]
async fn the_key_policy_can_require_approval_and_the_vault_field_cannot_be_exempted() {
    let s = setup(|_| {}).await;
    // `policy_item` has no field: only this key's patterns make it sensitive.
    let (_, with_policy) = s.key("with-policy", r#"["policy_*"]"#).await;
    let (_, without) = s.key("without", "[]").await;

    let (st, r) = fwd(&s.app, &with_policy, s.payload("policy_item")).await;
    assert_eq!(
        (st, r["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("approval_pending"))
    );
    let open = &s.pending()[0];
    assert!(open.items[0].reasons.key_policy && !open.items[0].reasons.vault_field);
    assert_eq!(s.up.hits(), 0);
    assert_eq!(fake(&s.state).value_reads(), 0);

    // Another key, without the pattern, uses the same item freely.
    let (st, _) = fwd(&s.app, &without, s.payload("policy_item")).await;
    assert_eq!(st, StatusCode::OK);
    // A plain item needs nothing for either key.
    let (st, _) = fwd(&s.app, &with_policy, s.payload("ordinary")).await;
    assert_eq!(st, StatusCode::OK);
    // Requests that needed no approval name no decision.
    let plain = forward_events(&s);
    assert_eq!(plain.len(), 3);
    for ev in plain
        .iter()
        .filter(|e| e["ferrowarden"]["details"].get("approval").is_none())
    {
        assert_names_no_decision(ev);
    }
    assert_eq!(
        plain
            .iter()
            .filter(|e| e["ferrowarden"]["details"].get("approval").is_none())
            .count(),
        2
    );

    // The vault field asks whatever the key's list says (here: nothing).
    let (st, r) = fwd(&s.app, &without, s.payload("sensitive")).await;
    assert_eq!(
        (st, r["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("approval_pending"))
    );
    // An item with both reasons says so.
    let (_, both) = s.key("both", r#"["sensitive"]"#).await;
    let (st, _) = fwd(&s.app, &both, s.payload("sensitive")).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let both_open: Vec<_> = s
        .pending()
        .into_iter()
        .filter(|p| p.key_name == "both")
        .collect();
    assert!(both_open[0].items[0].reasons.vault_field && both_open[0].items[0].reasons.key_policy);
    // Only what needed no approval was sent: the plain item for `without`, and
    // `policy_item` for the key that has no pattern for it.
    let sent = s.up.requests();
    assert!(sent.iter().all(|r| !r.contains(sensitive_value())));
    assert_eq!(
        sent.iter().filter(|r| r.contains(policy_value())).count(),
        1
    );
    assert_eq!(
        sent.iter().filter(|r| r.contains(ordinary_value())).count(),
        1
    );
}

#[tokio::test]
async fn approving_one_item_covers_every_selector_of_it() {
    let s = setup(|_| {}).await;
    let (_, token) = s.key("agent-a", "[]").await;
    let username = json!({"request": {"method": "GET", "url": format!("{}/x", s.up.base()),
        "headers": {"X-User": "{{vault:sensitive:username}}"}}});
    let (st, r1) = fwd(&s.app, &token, username).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    // The password placeholder of the same item is the same approval.
    let (st, r2) = fwd(&s.app, &token, s.payload("sensitive")).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(r1["approval_id"], r2["approval_id"]);
    assert_eq!(s.pending().len(), 1);
    let (st, _) = s.approve(r1["approval_id"].as_str().unwrap(), 5).await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = fwd(&s.app, &token, s.payload("sensitive")).await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn the_grant_is_bound_to_the_key_and_the_origin() {
    let s = setup(|_| {}).await;
    let (_, a) = s.key("agent-a", "[]").await;
    let (_, b) = s.key("agent-b", "[]").await;
    let (_, r) = fwd(&s.app, &a, s.payload("sensitive")).await;
    s.approve(r["approval_id"].as_str().unwrap(), 5).await;
    assert_eq!(
        fwd(&s.app, &a, s.payload("sensitive")).await.0,
        StatusCode::OK
    );
    // Another key needs its own approval.
    let (st, r) = fwd(&s.app, &b, s.payload("sensitive")).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(r["code"], "approval_pending");
}

// ── Order of the checks ───────────────────────────────────────────────────────

#[tokio::test]
async fn nobody_is_asked_about_a_request_that_is_refused_anyway() {
    let s = setup(|_| {}).await;
    // Key policy: `sensitive` is out of scope for this key.
    let (_, narrow) = {
        let (st, _, body) = call(
            &s.app,
            "POST",
            "/v1/admin/keys",
            &[("x-admin-key", ADMIN_KEY)],
            Some(r#"{"name":"narrow","credentials":["ordinary"],"methods":["GET"]}"#),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        (
            body["id"].as_str().unwrap().to_string(),
            body["token"].as_str().unwrap().to_string(),
        )
    };
    let (st, r) = fwd(&s.app, &narrow, s.payload("sensitive")).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert!(r.get("code").is_none(), "{r}");
    // Method not allowed.
    let post = json!({"request": {"method": "POST", "url": format!("{}/x", s.up.base()),
        "headers": {"Authorization": "Bearer {{vault:ordinary}}"}}});
    assert_eq!(fwd(&s.app, &narrow, post).await.0, StatusCode::FORBIDDEN);

    let (_, token) = s.key("agent-a", "[]").await;
    // Not bound to the target host.
    let elsewhere = json!({"request": {"method": "GET", "url": "http://127.0.0.1:9/x",
        "headers": {"Authorization": "Bearer {{vault:sensitive}}"}}});
    let (st, r) = fwd(&s.app, &token, elsewhere).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert!(
        r["error"].as_str().unwrap().contains("not be sent to"),
        "{r}"
    );
    // Unknown credential, and an unknown field of a sensitive one.
    let (st, _) = fwd(&s.app, &token, s.payload("nope")).await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
    let field = json!({"request": {"method": "GET", "url": format!("{}/x", s.up.base()),
        "headers": {"A": "{{vault:sensitive:field:ferrowarden_approval}}"}}});
    assert_eq!(
        fwd(&s.app, &token, field).await.0,
        StatusCode::UNPROCESSABLE_ENTITY
    );

    assert!(s.pending().is_empty(), "no approval was opened");
    assert!(events_of(&s.state, "approval_requested").is_empty());
    assert_eq!(s.up.hits(), 0);
    assert_eq!(fake(&s.state).value_reads(), 0);
}

#[tokio::test]
async fn a_locked_vault_refuses_before_any_approval() {
    let s = setup(|_| {}).await;
    let (_, token) = s.key("agent-a", "[]").await;
    s.state.set_locked("vault_locked").await;
    // set_locked clears the credential cache: re-add the sensitive one.
    let mut e = CredentialEntry::login("s1", &[&s.up.base()]);
    e.approval_required = true;
    s.state
        .credentials
        .write()
        .await
        .insert("sensitive".into(), vec![e]);
    let (st, r) = fwd(&s.app, &token, s.payload("sensitive")).await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "{r}");
    assert!(s.pending().is_empty());
}

#[tokio::test]
async fn captured_sessions_never_need_approval_themselves() {
    let up = login_service().await;
    let (app, state) = local_app(|c| c.approval.wait_secs = 1).await;
    // Everything asks for approval for this key, but sessions are not
    // credentials: the request that uses one has no vault placeholder.
    let (_, _, body) = call(
        &app,
        "POST",
        "/v1/admin/keys",
        &[("x-admin-key", ADMIN_KEY)],
        Some(r#"{"name":"sess","credentials":["*"],"methods":["*"],"approval":["*"]}"#),
    )
    .await;
    let token = body["token"].as_str().unwrap().to_string();
    login_all(&app, &token, &up.base()).await;
    let (st, used) = fwd(&app, &token, use_payload(&up.base(), bearer("jwt"))).await;
    assert_eq!(st, StatusCode::OK, "{used}");
    assert!(state.approvals.list(chrono::Utc::now()).0.is_empty());
}

// ── Limits ────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn an_agent_cannot_open_more_approvals_than_the_limit() {
    let s = setup(|c| {
        c.approval.wait_secs = 20;
        c.approval.max_pending_per_key = 3;
    })
    .await;
    let (_, token) = s.key("flood", r#"["lim_*"]"#).await;
    let held: Vec<_> = ["a", "b", "c"]
        .iter()
        .map(|n| spawn_forward(&s, &token, s.payload(&format!("lim_{n}"))))
        .collect();
    s.wait_for_pending(3).await;

    // A fourth distinct approval is refused at once, with its own code.
    let started = std::time::Instant::now();
    let (st, r) = fwd(&s.app, &token, s.payload("lim_d")).await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS, "{r}");
    assert_eq!(r["code"], "approval_limit_reached");
    assert!(started.elapsed() < HELD_FOR_20, "answered without a hold");
    assert_eq!(s.pending().len(), 3);
    assert_eq!(events_of(&s.state, "approval_requested").len(), 3);
    assert_eq!(
        forward_events(&s)[0]["event"]["reason"],
        "approval_limit_reached"
    );
    assert_eq!(s.up.hits(), 0);
    for h in held {
        h.abort();
    }
}

#[tokio::test]
async fn held_requests_per_key_are_limited_and_the_rest_answer_pending_at_once() {
    let s = setup(|c| {
        c.approval.wait_secs = 20;
        c.approval.max_waiters_per_key = 1;
    })
    .await;
    let (_, token) = s.key("agent-a", "[]").await;
    let held = spawn_forward(&s, &token, s.payload("sensitive"));
    let open = s.wait_for_pending(1).await;
    let started = std::time::Instant::now();
    let (st, r) = fwd(&s.app, &token, s.payload("sensitive")).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(r["code"], "approval_pending");
    assert_eq!(r["approval_id"], open[0].id.as_str());
    assert!(started.elapsed() < HELD_FOR_20, "not held");
    held.abort();
}

// ── Clearing ──────────────────────────────────────────────────────────────────

#[tokio::test]
async fn revoking_a_key_or_changing_its_policy_clears_its_approvals_and_grants() {
    let s = setup(|_| {}).await;
    let (id, token) = s.key("agent-a", r#"["policy_*"]"#).await;
    // A grant for `policy_item` and an open approval for `sensitive`.
    let (_, r) = fwd(&s.app, &token, s.payload("policy_item")).await;
    assert_eq!(
        s.approve(r["approval_id"].as_str().unwrap(), 30).await.0,
        StatusCode::OK
    );
    assert_eq!(
        fwd(&s.app, &token, s.payload("policy_item")).await.0,
        StatusCode::OK
    );
    let (_, r) = fwd(&s.app, &token, s.payload("sensitive")).await;
    let first_open = r["approval_id"].as_str().unwrap().to_string();
    assert_eq!(s.state.approvals.counts(chrono::Utc::now()), (1, 1));

    // Any policy change ends both: the key asks again.
    let (st, _) = admin(
        &s.app,
        "PATCH",
        &format!("/v1/admin/keys/{id}"),
        Some(r#"{"methods":["GET"]}"#),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(s.state.approvals.counts(chrono::Utc::now()), (0, 0));
    assert_eq!(s.approve(&first_open, 5).await.0, StatusCode::CONFLICT);
    let (st, r) = fwd(&s.app, &token, s.payload("policy_item")).await;
    assert_eq!(
        (st, r["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("approval_pending"))
    );
    assert_ne!(r["approval_id"], first_open.as_str());
    let causes = |action: &str| -> Vec<String> {
        events_of(&s.state, action)
            .iter()
            .map(|e| {
                e["ferrowarden"]["details"]["cause"]
                    .as_str()
                    .unwrap()
                    .to_string()
            })
            .collect()
    };
    assert_eq!(causes("grant_revoked"), ["key_policy_change"]);
    assert_eq!(causes("approval_expired"), ["key_policy_change"]);

    // Revoking the key clears what is open, and a late decision is a 409.
    let open_id = r["approval_id"].as_str().unwrap().to_string();
    let (st, _) = admin(&s.app, "DELETE", &format!("/v1/admin/keys/{id}"), None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(s.pending().is_empty());
    let (st, body) = s.approve(&open_id, 5).await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    assert_eq!(
        causes("approval_expired"),
        ["key_revoke", "key_policy_change"]
    );
}

#[tokio::test]
async fn locking_the_vault_clears_every_approval_and_grant() {
    let s = setup(|_| {}).await;
    let (_, token) = s.key("agent-a", "[]").await;
    let (_, r) = fwd(&s.app, &token, s.payload("sensitive")).await;
    let id = r["approval_id"].as_str().unwrap().to_string();
    s.approve(&id, 30).await;
    // One grant, and one approval still open for another key.
    let (_, other) = s.key("agent-b", "[]").await;
    let (_, r) = fwd(&s.app, &other, s.payload("sensitive")).await;
    assert_eq!(r["code"], "approval_pending");
    assert_eq!(s.state.approvals.counts(chrono::Utc::now()), (1, 1));
    s.state.set_locked("vault_locked").await;
    assert_eq!(s.state.approvals.counts(chrono::Utc::now()), (0, 0));
    assert!(events_of(&s.state, "grant_revoked")
        .iter()
        .any(|e| e["ferrowarden"]["details"]["cause"] == "vault_lock"));
}

#[tokio::test]
async fn the_sweep_expires_open_approvals_and_grants_and_records_them() {
    let s = setup(|_| {}).await;
    let (_, token) = s.key("agent-a", "[]").await;
    let (_, r) = fwd(&s.app, &token, s.payload("sensitive")).await;
    let id = r["approval_id"].as_str().unwrap().to_string();
    s.approve(&id, 1).await;
    // A second key leaves an approval open.
    let (_, other) = s.key("agent-b", "[]").await;
    let (_, r) = fwd(&s.app, &other, s.payload("sensitive")).await;
    assert_eq!(r["code"], "approval_pending");
    assert_eq!(s.state.approvals.counts(chrono::Utc::now()), (1, 1));

    // Past both ends: the sweep removes them and records each once.
    let later = chrono::Utc::now() + chrono::Duration::hours(1);
    crate::approvals::sweep_once(&s.state, later);
    assert_eq!(s.state.approvals.counts(later), (0, 0));
    let grants = events_of(&s.state, "grant_expired");
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0]["ferrowarden"]["key"]["name"], "agent-a");
    let expired = events_of(&s.state, "approval_expired");
    assert_eq!(expired.len(), 1);
    assert_eq!(expired[0]["ferrowarden"]["details"]["cause"], "timeout");
    // Swept once: a second sweep records nothing more.
    crate::approvals::sweep_once(&s.state, later);
    assert_eq!(events_of(&s.state, "grant_expired").len(), 1);
}

// ── The admin routes ──────────────────────────────────────────────────────────

#[tokio::test]
async fn the_agent_key_cannot_decide_or_list_anything() {
    let s = setup(|_| {}).await;
    let (_, token) = s.key("agent-a", "[]").await;
    let (_, r) = fwd(&s.app, &token, s.payload("sensitive")).await;
    let id = r["approval_id"].as_str().unwrap().to_string();
    let (st, _) = s.approve(&id, 5).await;
    assert_eq!(st, StatusCode::OK);
    let grant_id = s.state.approvals.list(chrono::Utc::now()).1[0].id.clone();
    // An open approval to try to decide.
    let (_, _, body) = call(
        &s.app,
        "POST",
        "/v1/admin/keys",
        &[("x-admin-key", ADMIN_KEY)],
        Some(r#"{"name":"b","credentials":["*"],"methods":["*"],"approval":["policy_*"]}"#),
    )
    .await;
    let b_token = body["token"].as_str().unwrap().to_string();
    let (_, r) = fwd(&s.app, &b_token, s.payload("policy_item")).await;
    let open = r["approval_id"].as_str().unwrap().to_string();

    // The agent key, in either header an admin could use, is refused on every
    // route that decides or lists, and nothing changes.
    let routes: [(&str, String, Option<&str>); 4] = [
        ("GET", "/v1/admin/approvals".into(), None),
        (
            "POST",
            format!("/v1/admin/approvals/{open}/approve"),
            Some(r#"{"minutes":5}"#),
        ),
        ("POST", format!("/v1/admin/approvals/{open}/deny"), None),
        ("DELETE", format!("/v1/admin/grants/{grant_id}"), None),
    ];
    for (method, path, body) in &routes {
        for header in ["x-agent-key", "x-admin-key", "authorization"] {
            let value = if header == "authorization" {
                format!("Bearer {token}")
            } else {
                token.clone()
            };
            let (st, _, _) = call(&s.app, method, path, &[(header, &value)], *body).await;
            assert_eq!(
                st,
                StatusCode::UNAUTHORIZED,
                "{method} {path} with {header}"
            );
        }
        let (st, _, _) = call(&s.app, method, path, &[], *body).await;
        assert_eq!(
            st,
            StatusCode::UNAUTHORIZED,
            "{method} {path} without a key"
        );
    }
    assert_eq!(s.pending().len(), 1, "the approval is still open");
    assert_eq!(s.state.approvals.counts(chrono::Utc::now()).1, 1);
    assert!(events_of(&s.state, "approval_granted").len() == 1);
    assert!(events_of(&s.state, "approval_denied").is_empty());
    assert!(events_of(&s.state, "grant_revoked").is_empty());
    // The failures are `admin_auth` events, with no key value in them.
    assert!(!all_events_text(&s.state).contains(&token));

    // The agent API has no route that decides at all.
    for path in ["/v1/approvals", "/v1/approvals/x/approve", "/v1/grants/x"] {
        let (st, _, _) = call(&s.app, "POST", path, &[("x-agent-key", &token)], Some("{}")).await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{path}");
    }
}

#[tokio::test]
async fn approving_needs_a_valid_length_and_a_strict_body() {
    let s = setup(|c| c.approval.max_grant_minutes = 60).await;
    let (_, token) = s.key("agent-a", "[]").await;
    let (_, r) = fwd(&s.app, &token, s.payload("sensitive")).await;
    let id = r["approval_id"].as_str().unwrap().to_string();
    let path = format!("/v1/admin/approvals/{id}/approve");
    for body in [
        None,
        Some("{}"),
        Some(r#"{"minutes":0}"#),
        Some(r#"{"minutes":61}"#),
        Some(r#"{"minutes":-5}"#),
        Some(r#"{"minutes":1.5}"#),
        Some(r#"{"minutes":"15"}"#),
        Some(r#"{"minutes":null}"#),
        Some(r#"{"minutes":99999999999}"#),
        Some(r#"{"minutes":5,"extra":1}"#),
        Some(r#"{"minutes":5,"minutes":6}"#),
        Some("[15]"),
    ] {
        let body = approver_body(&s.state, body);
        let (st, resp) = admin(&s.app, "POST", &path, body.as_deref()).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{body:?}: {resp}");
    }
    assert_eq!(s.pending().len(), 1, "a bad request decides nothing");
    // The bounds themselves are fine.
    let (st, _) =
        decide_as_approver(&s.state, &s.app, &id, "approve", Some(r#"{"minutes":60}"#)).await;
    assert_eq!(st, StatusCode::OK);
    let grant = &s.state.approvals.list(chrono::Utc::now()).1[0];
    assert!(grant.expires - grant.created == chrono::Duration::minutes(60));
}

#[tokio::test]
async fn deciding_an_approval_that_is_not_pending_is_a_409_and_changes_nothing() {
    let s = setup(|_| {}).await;
    let (_, token) = s.key("agent-a", "[]").await;
    let (_, r) = fwd(&s.app, &token, s.payload("sensitive")).await;
    let id = r["approval_id"].as_str().unwrap().to_string();
    assert_eq!(s.approve(&id, 5).await.0, StatusCode::OK);
    // Decided: neither another approval nor a denial.
    let (st, body) = s.approve(&id, 5).await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    assert!(body["error"]
        .as_str()
        .unwrap()
        .contains("no longer pending"));
    assert_eq!(s.decide(&id, "deny", None).await.0, StatusCode::CONFLICT);
    assert_eq!(s.state.approvals.counts(chrono::Utc::now()), (0, 1));
    // Unknown and malformed ids are the same answer.
    for bad in ["nope", "x".repeat(60).as_str(), "..%2F..", "a.b"] {
        assert_eq!(s.approve(bad, 5).await.0, StatusCode::CONFLICT, "{bad}");
        assert_eq!(
            s.decide(bad, "deny", None).await.0,
            StatusCode::CONFLICT,
            "{bad}"
        );
    }
    // The failed attempts are recorded, as failures.
    assert!(events_of(&s.state, "approval_granted")
        .iter()
        .any(|e| e["event"]["outcome"] == "failure"));
}

#[tokio::test]
async fn the_list_and_the_grant_revocation_work_through_the_admin_api() {
    let s = setup(|_| {}).await;
    let (_, token) = s.key("agent-a", "[]").await;
    let (_, r) = fwd(&s.app, &token, s.payload_at("sensitive", "/a?secret=1")).await;
    let id = r["approval_id"].as_str().unwrap().to_string();

    let (st, list) = admin(&s.app, "GET", "/v1/admin/approvals", None).await;
    assert_eq!(st, StatusCode::OK);
    let p = &list["pending"][0];
    assert_eq!(p["id"], id.as_str());
    assert_eq!(p["key"]["name"], "agent-a");
    assert_eq!(p["credentials"][0]["credential"], "sensitive");
    assert_eq!(p["credentials"][0]["reasons"], json!(["vault_field"]));
    assert_eq!(p["method"], "GET");
    assert_eq!(p["origin"]["scheme"], "http");
    assert!(p["url"].as_str().unwrap().contains("/a?secret=1"));
    assert!(list["grants"].as_array().unwrap().is_empty());
    assert!(!list.to_string().contains(sensitive_value()));

    s.approve(&id, 5).await;
    let (_, list) = admin(&s.app, "GET", "/v1/admin/approvals", None).await;
    assert!(list["pending"].as_array().unwrap().is_empty());
    let grant = &list["grants"][0];
    assert_eq!(grant["credentials"], json!(["sensitive"]));
    let grant_id = grant["id"].as_str().unwrap().to_string();

    // Revoke early: the next request asks again.
    let (st, body) = admin(
        &s.app,
        "DELETE",
        &format!("/v1/admin/grants/{grant_id}"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "revoked");
    let (st, r) = fwd(&s.app, &token, s.payload("sensitive")).await;
    assert_eq!(
        (st, r["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("approval_pending"))
    );
    let revoked = &events_of(&s.state, "grant_revoked")[0];
    assert_eq!(revoked["ferrowarden"]["details"]["approver"], "admin_api");
    // Again, or an unknown id: 404.
    for id in [grant_id.as_str(), "nope"] {
        let (st, _) = admin(&s.app, "DELETE", &format!("/v1/admin/grants/{id}"), None).await;
        assert_eq!(st, StatusCode::NOT_FOUND);
    }
}

#[tokio::test]
async fn a_request_that_got_through_on_two_decisions_names_both() {
    let s = setup(|c| c.approval.wait_secs = 20).await;
    let (_, token) = s.key("agent-a", r#"["policy_*"]"#).await;
    // The first decision covers `sensitive` alone.
    let held = spawn_forward(&s, &token, s.payload("sensitive"));
    let open = s.wait_for_pending(1).await;
    assert_eq!(s.approve(&open[0].id, 15).await.0, StatusCode::OK);
    assert_eq!(held.await.unwrap().0, StatusCode::OK);

    // A request that uses both is asked about `policy_item` only; it passes
    // on the first grant and the one it waited for.
    let both = json!({"request": {
        "method": "GET",
        "url": format!("{}/x", s.up.base()),
        "headers": {"A": "{{vault:sensitive}}", "B": "{{vault:policy_item}}"}
    }});
    let held = spawn_forward(&s, &token, both);
    let open = s.wait_for_pending(1).await;
    assert_eq!(open[0].item_names(), ["policy_item"]);
    assert_eq!(s.approve(&open[0].id, 15).await.0, StatusCode::OK);
    assert_eq!(held.await.unwrap().0, StatusCode::OK);

    let ev = &forward_events(&s)[0]["ferrowarden"]["details"];
    assert_eq!(ev["approval"], "approved_while_waiting");
    for flat in ["approval_id", "grant_id", "approver", "via"] {
        assert!(ev.get(flat).is_none(), "{flat} is in `approvals`");
    }
    let named = ev["approvals"].as_array().unwrap();
    let granted = events_of(&s.state, "approval_granted");
    assert_eq!((named.len(), granted.len()), (2, 2));
    for g in &granted {
        let g = &g["ferrowarden"]["details"];
        assert!(
            named
                .iter()
                .any(|n| ["approval_id", "grant_id", "approver", "via"]
                    .iter()
                    .all(|k| n[*k] == g[*k])),
            "{g} is named in {named:?}"
        );
    }
}

#[tokio::test]
async fn a_revoked_grant_stays_named_by_the_requests_it_let_through() {
    let s = setup(|c| c.approval.wait_secs = 20).await;
    let (_, token) = s.key("agent-a", "[]").await;
    let held = spawn_forward(&s, &token, s.payload("sensitive"));
    let open = s.wait_for_pending(1).await;
    assert_eq!(s.approve(&open[0].id, 15).await.0, StatusCode::OK);
    assert_eq!(held.await.unwrap().0, StatusCode::OK);
    let grant_id = s.state.approvals.list(chrono::Utc::now()).1[0].id.clone();
    let (st, _) = admin(
        &s.app,
        "DELETE",
        &format!("/v1/admin/grants/{grant_id}"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let granted = &events_of(&s.state, "approval_granted")[0];
    assert_names_decision(&forward_events(&s)[0], granted);
    assert_eq!(
        forward_events(&s)[0]["ferrowarden"]["details"]["grant_id"],
        grant_id.as_str()
    );
}

// ── Preview and key policy ────────────────────────────────────────────────────

#[tokio::test]
async fn the_preview_says_what_would_need_approval_and_asks_for_nothing() {
    let s = setup(|_| {}).await;
    let (id, _) = s.key("agent-a", "[]").await;
    let body = json!({
        "approval": ["policy_*"],
        "request": {"method": "GET", "url": format!("{}/x", s.up.base()),
            "headers": {"A": "{{vault:sensitive}}", "B": "{{vault:policy_item}}", "C": "{{vault:ordinary}}"}}
    })
    .to_string();
    let (st, j) = admin(
        &s.app,
        "POST",
        &format!("/v1/admin/keys/{id}/preview"),
        Some(&body),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{j}");
    let need: Vec<(&str, Vec<&str>)> = j["approval_required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| {
            (
                n["credential"].as_str().unwrap(),
                n["reasons"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|r| r.as_str().unwrap())
                    .collect(),
            )
        })
        .collect();
    assert_eq!(
        need,
        [
            ("policy_item", vec!["key_policy"]),
            ("sensitive", vec!["vault_field"])
        ]
    );
    assert_eq!(j["draft_policy"]["approval"], json!(["policy_*"]));
    assert_eq!(j["saved_policy"]["approval"], json!([]));
    let check = &j["request_check"];
    assert_eq!(check["allowed"], true);
    assert_eq!(check["approval"].as_array().unwrap().len(), 2);
    // Nothing was asked, held, fetched or sent.
    assert!(s.pending().is_empty());
    assert!(events_of(&s.state, "approval_requested").is_empty());
    assert_eq!(fake(&s.state).value_reads(), 0);
    assert_eq!(s.up.hits(), 0);
}

/// The preview's `request_check` for one request by key `id` that uses `item`.
async fn preview_check(s: &Setup, id: &str, item: &str) -> serde_json::Value {
    let body = json!({ "request": s.payload(item)["request"] }).to_string();
    let path = format!("/v1/admin/keys/{id}/preview");
    let (st, j) = admin(&s.app, "POST", &path, Some(&body)).await;
    assert_eq!(st, StatusCode::OK, "{j}");
    j["request_check"].clone()
}

#[tokio::test]
async fn the_preview_refuses_outside_a_window_and_for_unusable_redaction_rules_as_a_forward_does() {
    let s = setup(|_| {}).await;
    let (id, token) = s.key("agent-a", "[]").await;
    set_windows(&s, "ordinary", item_windows(&closed_window())).await;
    let check = preview_check(&s, &id, "ordinary").await;
    let (st, resp) = fwd(&s.app, &token, s.payload("ordinary")).await;
    assert_eq!(check["allowed"], false, "{check}");
    assert_eq!(check["status"], st.as_u16(), "{check}");
    assert_eq!(check["reason"], resp["code"], "{check}");
    assert_eq!(check["reason"], "outside_window", "{check}");

    set_windows(&s, "ordinary", crate::windows::ItemWindows::Invalid).await;
    let check = preview_check(&s, &id, "ordinary").await;
    assert_eq!(check["status"], 403, "{check}");
    assert_eq!(check["reason"], "credential_windows_invalid", "{check}");

    set_windows(&s, "ordinary", item_windows(&open_window())).await;
    {
        let mut creds = s.state.credentials.write().await;
        creds.get_mut("ordinary").unwrap()[0].redact = crate::redact::ItemRedact::Invalid;
        fake(&s.state).show(&creds);
    }
    let check = preview_check(&s, &id, "ordinary").await;
    let (st, resp) = fwd(&s.app, &token, s.payload("ordinary")).await;
    assert_eq!(check["allowed"], false, "{check}");
    assert_eq!(check["status"], st.as_u16(), "{check}");
    assert_eq!(check["reason"], resp["code"], "{check}");
    assert_eq!(check["reason"], "credential_redact_invalid", "{check}");
    assert_eq!(fake(&s.state).value_reads(), 0);
    assert_eq!(s.up.hits(), 0);
}

#[tokio::test]
async fn the_preview_reports_an_every_use_cap_as_every_use() {
    let s = setup(|_| {}).await;
    let (id, _) = s.key("agent-a", "[]").await;
    let reasons = |check: &serde_json::Value| check["approval"][0]["reasons"].clone();
    let check = preview_check(&s, &id, "sensitive").await;
    assert_eq!(reasons(&check), json!(["vault_field"]), "{check}");
    {
        let mut creds = s.state.credentials.write().await;
        creds.get_mut("sensitive").unwrap()[0].approval_cap =
            crate::vault::model::ApprovalCap::Minutes(0);
        fake(&s.state).show(&creds);
    }
    let check = preview_check(&s, &id, "sensitive").await;
    assert_eq!(check["allowed"], true, "{check}");
    assert_eq!(check["approval"][0]["credential"], "sensitive");
    assert_eq!(
        reasons(&check),
        json!(["vault_field", "every_use"]),
        "{check}"
    );
    // A zero cap on an item that needs no approval does nothing.
    {
        let mut creds = s.state.credentials.write().await;
        creds.get_mut("ordinary").unwrap()[0].approval_cap =
            crate::vault::model::ApprovalCap::Minutes(0);
        fake(&s.state).show(&creds);
    }
    let check = preview_check(&s, &id, "ordinary").await;
    assert_eq!(check["approval"], json!([]), "{check}");
    assert!(s.pending().is_empty());
}

#[tokio::test]
async fn the_approval_list_of_a_key_is_validated_patched_and_never_null() {
    let s = setup(|_| {}).await;
    let (id, _) = s.key("agent-a", r#"["a_*","b"]"#).await;
    let path = format!("/v1/admin/keys/{id}");
    // Absent is unchanged; present replaces; null and wrong types are errors.
    let (st, j) = admin(&s.app, "PATCH", &path, Some(r#"{"methods":["GET"]}"#)).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(j["approval"], json!(["a_*", "b"]));
    let (_, j) = admin(&s.app, "PATCH", &path, Some(r#"{"approval":["c"]}"#)).await;
    assert_eq!(j["approval"], json!(["c"]));
    for (body, needle) in [
        (
            r#"{"approval":null}"#,
            "must be an array of strings, not null",
        ),
        (r#"{"approval":"*"}"#, "`approval`"),
        (r#"{"approval":[""]}"#, "approval[0]"),
        (r#"{"approval":["a\u0001"]}"#, "control characters"),
    ] {
        let (st, j) = admin(&s.app, "PATCH", &path, Some(body)).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
        assert!(j["error"].as_str().unwrap().contains(needle), "{body}: {j}");
    }
    let (_, j) = admin(&s.app, "PATCH", &path, Some(r#"{"approval":["x","*"]}"#)).await;
    assert_eq!(j["approval"], json!(["*"]));
    let (_, j) = admin(&s.app, "PATCH", &path, Some(r#"{"approval":[]}"#)).await;
    assert_eq!(j["approval"], json!([]));
    // Creating: optional, but never null.
    let (st, _, j) = call(
        &s.app,
        "POST",
        "/v1/admin/keys",
        &[("x-admin-key", ADMIN_KEY)],
        Some(r#"{"name":"n","credentials":["*"],"methods":["*"],"approval":null}"#),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{j}");
    let (st, _, j) = call(
        &s.app,
        "POST",
        "/v1/admin/keys",
        &[("x-admin-key", ADMIN_KEY)],
        Some(r#"{"name":"n","credentials":["*"],"methods":["*"]}"#),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(j["approval"], json!([]));
    // The list shows it.
    let (_, list) = admin(&s.app, "GET", "/v1/admin/keys", None).await;
    assert!(list
        .as_array()
        .unwrap()
        .iter()
        .all(|k| k["approval"].is_array()));
}

#[tokio::test]
async fn the_approval_decisions_never_leave_a_value_in_an_event() {
    let s = setup(|c| c.approval.wait_secs = 20).await;
    let (_, token) = s.key("agent-a", "[]").await;
    let held = spawn_forward(&s, &token, s.payload("sensitive"));
    let open = s.wait_for_pending(1).await;
    s.approve(&open[0].id, 5).await;
    held.await.unwrap();
    let text = all_events_text(&s.state);
    for value in [sensitive_value(), ordinary_value(), policy_value(), &token] {
        assert!(!text.contains(value));
    }
    // The prompt event has the names, the host and the path, not the query.
    let req = &events_of(&s.state, "approval_requested")[0];
    let d = &req["ferrowarden"]["details"];
    assert_eq!(d["path"], "/x");
    assert_eq!(d["approval_id"], open[0].id.as_str());
    assert_eq!(d["reasons"]["sensitive"], json!(["vault_field"]));
    assert_eq!(req["ferrowarden"]["credentials"], json!(["sensitive"]));
    assert!(d["host"].as_str().unwrap().starts_with("127.0.0.1:"));
}

// ── What changed while the request waited ─────────────────────────────────────

#[tokio::test]
async fn a_credential_that_came_to_need_approval_while_the_request_waited_is_not_sent() {
    let s = setup(|c| c.approval.wait_secs = 20).await;
    let (_, token) = s.key("agent-a", "[]").await;
    // `sensitive` needs approval; `ordinary` does not, when the request is held.
    let payload = json!({"request": {
        "method": "GET",
        "url": format!("{}/x", s.up.base()),
        "headers": {
            "Authorization": "Bearer {{vault:sensitive}}",
            "X-Other": "{{vault:ordinary}}"
        }
    }});
    let held = spawn_forward(&s, &token, payload);
    let open = s.wait_for_pending(1).await;
    assert_eq!(open[0].items.len(), 1, "only `sensitive` is asked about");

    // While it waits, `ordinary` is marked as needing approval too.
    let base = s.up.base();
    let mut now_sensitive = CredentialEntry::login("o1", &[&base]);
    now_sensitive.approval_required = true;
    s.state
        .credentials
        .write()
        .await
        .insert("ordinary".into(), vec![now_sensitive]);
    let (st, _) = s.approve(&open[0].id, 5).await;
    assert_eq!(st, StatusCode::OK);

    let (st, r) = held.await.unwrap();
    assert_eq!(st, StatusCode::BAD_REQUEST, "{r}");
    assert!(
        r["error"]
            .as_str()
            .unwrap()
            .contains("came to need approval"),
        "{r}"
    );
    assert_eq!(s.up.hits(), 0, "nothing was sent");
    assert_eq!(fake(&s.state).value_reads(), 0, "no value was read");
}

#[tokio::test]
async fn a_key_revoked_or_narrowed_while_the_request_waited_sends_nothing() {
    for change in ["revoke", "narrow"] {
        let s = setup(|c| c.approval.wait_secs = 20).await;
        let (key_id, token) = s.key("agent-a", "[]").await;
        let held = spawn_forward(&s, &token, s.payload("sensitive"));
        let open = s.wait_for_pending(1).await;
        // Approve first: revoking or changing the policy also clears open
        // approvals, and the held request must still not be sent. Both are
        // made here, in this task, with no wait in between: the request is
        // woken by the approval and runs only after the key changed. (Through
        // the router each call runs in a task of its own, and the woken
        // request could run first: then it was approved and not yet revoked,
        // and sending would be right.)
        s.state
            .approvals
            .approve(
                &open[0].id,
                "grant-test".to_string(),
                5,
                &crate::approvals::Decider {
                    approver: "tester",
                    via: "api",
                },
                chrono::Utc::now(),
            )
            .expect("approved");
        let ctx =
            crate::middleware::request_context::RequestContext::new("10.0.0.2".parse().unwrap());
        let caller = crate::api::key_service::Caller {
            ctx: &ctx,
            via: crate::api::key_service::Via::Api,
        };
        match change {
            "revoke" => {
                let _ = crate::api::key_service::revoke_key(&s.state, caller, &key_id)
                    .await
                    .expect("revoked");
            }
            _ => {
                let narrow = crate::policy::Patch::Value(vec!["lim_*".to_string()]);
                crate::api::key_service::patch_key(
                    &s.state,
                    caller,
                    &key_id,
                    narrow,
                    crate::policy::Patch::Absent,
                    crate::policy::Patch::Absent,
                    crate::policy::Patch::Absent,
                    crate::policy::Patch::Absent,
                    crate::api::key_service::SaveBase::Unchecked,
                )
                .await
                .expect("narrowed");
            }
        }
        let (st, r) = held.await.unwrap();
        assert!(st.is_client_error(), "{change}: {st} {r}");
        assert_eq!(s.up.hits(), 0, "{change}: nothing was sent");
        assert_eq!(
            fake(&s.state).value_reads(),
            0,
            "{change}: no value was read"
        );
    }
}

#[tokio::test]
async fn a_session_deleted_while_the_request_waited_is_not_sent() {
    let up = login_service().await;
    let (app, state) = local_app(|c| {
        c.approval.wait_secs = 20;
        c.approval.pending_ttl_secs = 30;
    })
    .await;
    let base = up.base();
    let mut sensitive = CredentialEntry::login("s1", &[&base]);
    sensitive.approval_required = true;
    state
        .credentials
        .write()
        .await
        .insert("sensitive".into(), vec![sensitive]);
    fake(&state).set_password("s1", &crate::test_values::random_secret());
    let (_, _, body) = call(
        &app,
        "POST",
        "/v1/admin/keys",
        &[("x-admin-key", ADMIN_KEY)],
        Some(r#"{"name":"sess","credentials":["*"],"methods":["*"],"approval":[]}"#),
    )
    .await;
    let token = body["token"].as_str().unwrap().to_string();
    login_all(&app, &token, &base).await;
    let before = up.hits();

    let payload = use_payload(
        &base,
        json!({
            "Authorization": "Bearer {{session:jwt}}",
            "X-Extra": "{{vault:sensitive}}"
        }),
    );
    let held = {
        let (app, token) = (app.clone(), token.clone());
        tokio::spawn(async move { fwd(&app, &token, payload).await })
    };
    let mut open = Vec::new();
    for _ in 0..300 {
        open = state.approvals.list(chrono::Utc::now()).0;
        if !open.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let id = open.first().expect("an approval was opened").id.clone();

    // The agent deletes the session while the request waits.
    let (st, _, _) = call(
        &app,
        "DELETE",
        "/v1/sessions/jwt",
        &[("x-agent-key", &token)],
        None,
    )
    .await;
    assert!(st.is_success(), "{st}");
    let (st, r) = decide_as_approver(&state, &app, &id, "approve", Some(r#"{"minutes":5}"#)).await;
    assert_eq!(st, StatusCode::OK, "{r}");

    let (st, r) = held.await.unwrap();
    assert!(st.is_client_error(), "{st} {r}");
    assert_eq!(up.hits(), before, "nothing was sent");
}

// ── The approver's code ───────────────────────────────────────────────────────

/// An approver that stays (the tests below use it more than once): its secret.
fn enrol(state: &AppState, name: &str) -> String {
    state
        .approvers
        .enrol(name, chrono::Utc::now())
        .unwrap()
        .secret
        .to_string()
}

/// The code `secret` shows now.
fn code_now(secret: &str) -> String {
    crate::vault::totp::code(secret, crate::approvers::unix_now())
        .unwrap()
        .to_string()
}

fn with_code(name: &str, code: &str, minutes: u32) -> String {
    format!(r#"{{"approver":"{name}","code":"{code}","minutes":{minutes}}}"#)
}

/// A forward held for approval, for a key called `agent`: the approval's id.
async fn held_forward(s: &Setup, agent: &str) -> String {
    let (_, token) = s.key(agent, "[]").await;
    let (_, r) = fwd(&s.app, &token, s.payload("sensitive")).await;
    r["approval_id"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn the_admin_key_alone_approves_nothing() {
    let s = setup(|_| {}).await;
    let id = held_forward(&s, "agent-a").await;
    // Even with an approver enrolled, and whatever else the body has right.
    let _ = enrol(&s.state, "alice");
    let path = format!("/v1/admin/approvals/{id}/approve");
    for body in [
        None,
        Some("{}"),
        Some(r#"{"minutes":5}"#),
        Some(r#"{"minutes":5,"approver":"alice"}"#),
        Some(r#"{"minutes":5,"code":"123456"}"#),
    ] {
        let (st, resp) = admin(&s.app, "POST", &path, body).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{body:?}: {resp}");
        assert_eq!(resp["code"], "approver_code_required", "{body:?}");
    }
    // `null` and non-strings are refused as well, and are not a code.
    for body in [
        r#"{"minutes":5,"approver":null,"code":null}"#,
        r#"{"minutes":5,"approver":"alice","code":123456}"#,
        r#"{"minutes":5,"approver":["alice"],"code":"123456"}"#,
    ] {
        let (st, _) = admin(&s.app, "POST", &path, Some(body)).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    }
    assert_eq!(s.pending().len(), 1, "nothing was decided");
    assert_eq!(
        s.state.approvals.counts(chrono::Utc::now()).1,
        0,
        "no grant"
    );
    // Nothing was counted against anyone: a missing code is not a wrong one.
    assert!(events_of(&s.state, "approval_granted").is_empty());
}

#[tokio::test]
async fn with_no_approver_enrolled_nothing_can_be_approved() {
    let s = setup(|_| {}).await;
    let id = held_forward(&s, "agent-a").await;
    let path = format!("/v1/admin/approvals/{id}/approve");
    let (st, resp) = admin(
        &s.app,
        "POST",
        &path,
        Some(&with_code("alice", "123456", 5)),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{resp}");
    assert_eq!(resp["code"], "approver_code_invalid");
    assert_eq!(s.pending().len(), 1);
}

#[tokio::test]
async fn a_wrong_code_is_refused_the_same_whoever_it_is_for_and_is_counted() {
    let s = setup(|_| {}).await;
    let id = held_forward(&s, "agent-a").await;
    let secret = enrol(&s.state, "alice");
    let right = code_now(&secret);
    // Not the code of any step near now: it can never be accepted.
    let wrong = crate::approvers::wrong_code_for(&secret, crate::approvers::unix_now());
    let path = format!("/v1/admin/approvals/{id}/approve");

    // A wrong code for a real approver, a right code under another name, and
    // a name nobody has: one answer, to the byte.
    let (st1, r1) = admin(&s.app, "POST", &path, Some(&with_code("alice", &wrong, 5))).await;
    let (st2, r2) = admin(&s.app, "POST", &path, Some(&with_code("bob", &right, 5))).await;
    let (st3, r3) = admin(&s.app, "POST", &path, Some(&with_code("nobody", &wrong, 5))).await;
    assert_eq!(st1, StatusCode::FORBIDDEN, "{r1}");
    assert_eq!((st1, &r1), (st2, &r2));
    assert_eq!((st1, &r1), (st3, &r3));
    assert_eq!(r1["code"], "approver_code_invalid");
    assert_eq!(s.pending().len(), 1, "nothing was decided");

    // Each one is a failed `approval_granted` event, naming the approval and
    // the name that was given, and never a code.
    let events = events_of(&s.state, "approval_granted");
    assert_eq!(events.len(), 3);
    assert!(events.iter().all(|e| e["event"]["outcome"] == "failure"));
    assert!(events
        .iter()
        .all(|e| e["ferrowarden"]["details"]["approval_id"] == id.as_str()));
    let text = all_events_text(&s.state);
    assert!(!text.contains(&wrong) && !text.contains(&right) && !text.contains(&secret));

    // And they count towards the lockout: two more reach five, and then even
    // the right code is refused, as 429, for this client.
    for _ in 0..2 {
        let (st, _) = admin(&s.app, "POST", &path, Some(&with_code("alice", &wrong, 5))).await;
        assert_eq!(st, StatusCode::FORBIDDEN);
    }
    let (st, resp) = admin(&s.app, "POST", &path, Some(&with_code("alice", &right, 5))).await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS, "{resp}");
    assert_eq!(resp["code"], "approver_locked");
    assert_eq!(s.pending().len(), 1, "still undecided");
    assert!(!all_events_text(&s.state).contains(&right));
}

#[tokio::test]
async fn a_good_code_approves_once_and_the_event_names_the_approver() {
    let s = setup(|_| {}).await;
    let id = held_forward(&s, "agent-a").await;
    let secret = enrol(&s.state, "alice");
    let code = code_now(&secret);
    let path = format!("/v1/admin/approvals/{id}/approve");
    let (st, resp) = admin(&s.app, "POST", &path, Some(&with_code("alice", &code, 5))).await;
    assert_eq!(st, StatusCode::OK, "{resp}");
    assert_eq!(resp["grant"]["approver"], "alice");
    let granted = events_of(&s.state, "approval_granted");
    assert_eq!(granted.len(), 1);
    assert_eq!(granted[0]["event"]["outcome"], "success");
    assert_eq!(granted[0]["ferrowarden"]["details"]["approver"], "alice");
    assert_eq!(granted[0]["ferrowarden"]["details"]["via"], "api");
    // The code and the secret are in no event.
    let text = all_events_text(&s.state);
    assert!(!text.contains(&code) && !text.contains(&secret));

    // The same code does not approve a second approval.
    let id2 = held_forward(&s, "agent-b").await;
    let (st, resp) = admin(
        &s.app,
        "POST",
        &format!("/v1/admin/approvals/{id2}/approve"),
        Some(&with_code("alice", &code, 5)),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{resp}");
    assert_eq!(resp["code"], "approver_code_invalid");
    assert!(s.pending().iter().any(|p| p.id == id2), "still open");
}

#[tokio::test]
async fn a_mistyped_length_costs_no_code() {
    let s = setup(|c| c.approval.max_grant_minutes = 60).await;
    let id = held_forward(&s, "agent-a").await;
    let secret = enrol(&s.state, "alice");
    let code = code_now(&secret);
    let path = format!("/v1/admin/approvals/{id}/approve");
    let (st, resp) = admin(&s.app, "POST", &path, Some(&with_code("alice", &code, 61))).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{resp}");
    assert_eq!(resp["code"], "grant_too_long");
    // The same code still works for the right length.
    let (st, resp) = admin(&s.app, "POST", &path, Some(&with_code("alice", &code, 60))).await;
    assert_eq!(st, StatusCode::OK, "{resp}");
}

#[tokio::test]
async fn deny_and_revoke_need_no_code() {
    let s = setup(|_| {}).await;
    let id = held_forward(&s, "agent-a").await;
    let (st, _) = admin(
        &s.app,
        "POST",
        &format!("/v1/admin/approvals/{id}/deny"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    // A grant, made with a code, is revoked without one.
    let id2 = held_forward(&s, "agent-b").await;
    let secret = enrol(&s.state, "alice");
    let (st, _) = admin(
        &s.app,
        "POST",
        &format!("/v1/admin/approvals/{id2}/approve"),
        Some(&with_code("alice", &code_now(&secret), 5)),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let grant = s.state.approvals.list(chrono::Utc::now()).1[0].id.clone();
    let (st, _) = admin(&s.app, "DELETE", &format!("/v1/admin/grants/{grant}"), None).await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn an_approval_that_is_gone_is_a_409_only_after_a_good_code() {
    let s = setup(|_| {}).await;
    let secret = enrol(&s.state, "alice");
    let path = "/v1/admin/approvals/nope/approve";
    let (st, resp) = admin(
        &s.app,
        "POST",
        path,
        Some(&with_code(
            "alice",
            &crate::approvers::wrong_code_for(&secret, crate::approvers::unix_now()),
            5,
        )),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{resp}");
    let (st, _) = admin(
        &s.app,
        "POST",
        path,
        Some(&with_code("alice", &code_now(&secret), 5)),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
}

#[tokio::test]
async fn no_approver_secret_or_code_is_in_an_event_a_response_or_a_debug_line() {
    let s = setup(|_| {}).await;
    let id = held_forward(&s, "agent-a").await;
    let secret = enrol(&s.state, "alice");
    let code = code_now(&secret);
    let body = with_code("alice", &code, 5);
    let (st, resp) = admin(
        &s.app,
        "POST",
        &format!("/v1/admin/approvals/{id}/approve"),
        Some(&body),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "the approval must succeed first");
    assert_eq!(resp["grant"]["approver"], "alice");
    assert!(!resp.to_string().contains(&code) && !resp.to_string().contains(&secret));
    let (st, listing) = admin(&s.app, "GET", "/v1/admin/approvals", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(listing["grants"].as_array().unwrap().len(), 1);
    assert!(!listing.to_string().contains(&code) && !listing.to_string().contains(&secret));
    let text = all_events_text(&s.state);
    assert!(!text.contains(&code) && !text.contains(&secret));
    // The parsed body shows neither.
    let parsed: crate::api::approval_service::ApproveBody = serde_json::from_str(&body).unwrap();
    let shown = format!("{parsed:?}");
    assert!(!shown.contains(&code) && !shown.contains("alice"));
    // Nor does the store.
    assert!(!format!("{:?}", s.state.approvers).contains(&secret));
    // The admin API has no route that enrols, lists or reveals an approver.
    for (method, path) in [
        ("POST", "/v1/admin/approvers"),
        ("GET", "/v1/admin/approvers"),
        ("GET", "/v1/admin/approvers/alice"),
        ("DELETE", "/v1/admin/approvers/alice"),
    ] {
        let (st, _) = admin(&s.app, method, path, Some("{}")).await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{method} {path}");
    }
}

#[tokio::test]
async fn ten_wrong_codes_lock_the_approver_with_one_event_and_the_same_answer() {
    let s = setup(|_| {}).await;
    let id = held_forward(&s, "agent-a").await;
    let secret = enrol(&s.state, "alice");
    let right = code_now(&secret);
    let wrong = crate::approvers::wrong_code_for(&secret, crate::approvers::unix_now());
    let path = format!("/v1/admin/approvals/{id}/approve");

    // The sign-in's limits (5 per address) are cleared between batches, as if
    // the guesses came over days: only the approver's own count is left.
    let mut answers = Vec::new();
    for i in 0..crate::approvers::MAX_FAILED_CODES {
        if i % 4 == 0 {
            *s.state.approver_lockouts.lock().unwrap() = crate::ui::lockout::Lockouts::new();
        }
        let (st, resp) = admin(&s.app, "POST", &path, Some(&with_code("alice", &wrong, 5))).await;
        answers.push((st, resp));
    }
    // Every answer is the one for a wrong code, the tenth too.
    assert!(answers.iter().all(|a| a == &answers[0]), "{answers:?}");
    assert_eq!(answers[0].0, StatusCode::FORBIDDEN);
    assert_eq!(answers[0].1["code"], "approver_code_invalid");

    // One event says the approver is locked: its name, never a code.
    let locked = events_of(&s.state, "approver_locked");
    assert_eq!(locked.len(), 1, "{locked:?}");
    assert_eq!(locked[0]["ferrowarden"]["details"]["approver"], "alice");
    assert_eq!(locked[0]["event"]["category"][0], "iam");

    // The right code now gets the same answer, and no second lock event.
    *s.state.approver_lockouts.lock().unwrap() = crate::ui::lockout::Lockouts::new();
    let (st, resp) = admin(&s.app, "POST", &path, Some(&with_code("alice", &right, 5))).await;
    assert_eq!((st, &resp), (answers[0].0, &answers[0].1));
    assert_eq!(events_of(&s.state, "approver_locked").len(), 1);
    // The refusal is an event of its own that says why: the code was not
    // checked, the approver was locked already. Only the ones after the lock
    // say so; the ten before it do not.
    let refused = events_of(&s.state, "approval_granted");
    let locked_refusals: Vec<_> = refused
        .iter()
        .filter(|e| e["ferrowarden"]["details"]["approver_state"] == "locked")
        .collect();
    assert_eq!(locked_refusals.len(), 1, "{refused:?}");
    assert_eq!(locked_refusals[0]["event"]["outcome"], "failure");
    assert_eq!(
        locked_refusals[0]["ferrowarden"]["details"]["approver"],
        "alice"
    );
    assert_eq!(
        refused.len(),
        crate::approvers::MAX_FAILED_CODES as usize + 1
    );
    assert_eq!(s.pending().len(), 1, "nothing was approved");
    let text = all_events_text(&s.state);
    assert!(!text.contains(&wrong) && !text.contains(&right) && !text.contains(&secret));

    // Enrolling the approver again is what lets codes in.
    assert!(s.state.approvers.remove("alice").unwrap());
    let fresh = enrol(&s.state, "alice");
    let (st, resp) = admin(
        &s.app,
        "POST",
        &path,
        Some(&with_code("alice", &code_now(&fresh), 5)),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{resp}");
}

#[tokio::test]
async fn a_right_code_in_between_does_not_give_the_guesser_a_fresh_count() {
    let s = setup(|_| {}).await;
    let first = held_forward(&s, "agent-a").await;
    let second = held_forward(&s, "agent-b").await;
    let secret = enrol(&s.state, "alice");
    let now = crate::approvers::unix_now();
    let wrong = crate::approvers::wrong_code_for(&secret, now);
    let wrong_path = format!("/v1/admin/approvals/{first}/approve");
    // Nine wrong codes, spread so that the sign-in's own limits never bind.
    for i in 0..crate::approvers::MAX_FAILED_CODES - 1 {
        if i % 4 == 0 {
            *s.state.approver_lockouts.lock().unwrap() = crate::ui::lockout::Lockouts::new();
        }
        let (st, _) = admin(
            &s.app,
            "POST",
            &wrong_path,
            Some(&with_code("alice", &wrong, 5)),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
    }
    // The real approver approves the other one with a right code.
    *s.state.approver_lockouts.lock().unwrap() = crate::ui::lockout::Lockouts::new();
    let right_path = format!("/v1/admin/approvals/{second}/approve");
    let (st, resp) = admin(
        &s.app,
        "POST",
        &right_path,
        Some(&with_code("alice", &code_now(&secret), 5)),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{resp}");
    // That did not clear the nine: one more wrong code locks the approver.
    assert!(events_of(&s.state, "approver_locked").is_empty());
    let (st, _) = admin(
        &s.app,
        "POST",
        &wrong_path,
        Some(&with_code("alice", &wrong, 5)),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(events_of(&s.state, "approver_locked").len(), 1);
    assert!(s.state.approvers.list().unwrap()[0].locked);
}

#[test]
fn the_route_table_has_nothing_that_clears_an_approvers_lock() {
    // The admin key must not be able to clear the count and keep guessing: the
    // reset exists in the admin UI (signed in, in the sudo window) and in the
    // container's command line only. Every route of the API is in this
    // table, so none of them may touch approvers; the one `unlock` is the
    // vault's.
    for r in crate::api::ROUTES.iter() {
        let path = r.path.to_ascii_lowercase();
        assert!(!path.contains("approver"), "{} {}", r.method, r.path);
        assert!(
            !path.contains("unlock") || r.path == "/v1/unlock",
            "{} {}",
            r.method,
            r.path
        );
        assert!(!path.contains("reset"), "{} {}", r.method, r.path);
    }
}

#[tokio::test]
async fn no_admin_or_agent_request_clears_an_approvers_lock() {
    let s = setup(|_| {}).await;
    let secret = enrol(&s.state, "alice");
    let now = crate::approvers::unix_now();
    for _ in 0..crate::approvers::MAX_FAILED_CODES {
        let wrong = crate::approvers::wrong_code_for(&secret, now);
        let _ = s.state.approvers.verify("alice", &wrong, now);
    }
    assert!(s.state.approvers.list().unwrap()[0].locked);
    let id = held_forward(&s, "agent-a").await;
    for (method, path) in [
        ("POST", "/v1/admin/approvers/alice/unlock"),
        ("POST", "/v1/admin/approvers/alice/reset"),
        ("PATCH", "/v1/admin/approvers/alice"),
        ("DELETE", "/v1/admin/approvers/alice"),
        ("POST", "/v1/admin/approvers/unlock"),
        ("POST", "/ui/approvers/alice/unlock"),
        ("POST", "/v1/approvers/alice/unlock"),
    ] {
        let (st, _) = admin(&s.app, method, path, Some("{}")).await;
        assert!(
            st == StatusCode::NOT_FOUND || st == StatusCode::METHOD_NOT_ALLOWED,
            "{method} {path}: {st}"
        );
    }
    // The approval with the right code is still refused, and so the lock
    // stands.
    let path = format!("/v1/admin/approvals/{id}/approve");
    let (st, _) = admin(
        &s.app,
        "POST",
        &path,
        Some(&with_code("alice", &code_now(&secret), 5)),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert!(s.state.approvers.list().unwrap()[0].locked);
}

#[tokio::test]
async fn a_lock_found_at_startup_is_reported_once_for_each_locked_approver() {
    let s = setup(|_| {}).await;
    let locked = enrol(&s.state, "alice");
    let _fine = enrol(&s.state, "bob");
    let now = crate::approvers::unix_now();
    // Nothing is locked: nothing is said.
    assert_eq!(
        crate::api::approval_service::report_locked_at_startup(&s.state),
        0
    );
    assert!(events_of(&s.state, "approver_locked").is_empty());
    for _ in 0..crate::approvers::MAX_FAILED_CODES {
        let wrong = crate::approvers::wrong_code_for(&locked, now);
        let _ = s.state.approvers.verify("alice", &wrong, now);
    }
    assert_eq!(
        crate::api::approval_service::report_locked_at_startup(&s.state),
        1
    );
    let events = events_of(&s.state, "approver_locked");
    assert_eq!(events.len(), 1, "{events:?}");
    let details = &events[0]["ferrowarden"]["details"];
    assert_eq!(details["approver"], "alice");
    assert_eq!(details["found_at_startup"], true);
    assert!(!all_events_text(&s.state).contains(&locked));
}

#[tokio::test]
async fn the_prompts_link_carries_the_approvals_token_and_nothing_else_has_it() {
    let s = setup(|c| c.ui.public_url = "https://fw.example.com".into()).await;
    // The notifier is the one reader of the link.
    let (feed, mut prompts) = crate::notify::test_feed();
    s.state.events.attach_notifier(feed);
    let (_, token) = s.key("agent-a", "[]").await;
    let (st, resp) = fwd(&s.app, &token, s.payload("sensitive")).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{resp}");
    let id = resp["approval_id"].as_str().unwrap().to_string();

    // One prompt, with the link `<public_url>/approvals/<id>?k=<token>`.
    let prompt = prompts.try_recv().expect("the prompt reached the notifier");
    assert!(prompts.try_recv().is_err(), "one prompt");
    let link = prompt.ferrowarden.details.as_ref().unwrap()["link"]
        .as_str()
        .unwrap()
        .to_string();
    let prefix = format!("https://fw.example.com/approvals/{id}?k=");
    let link_token = link.strip_prefix(&prefix).expect("the link has its token");
    assert_eq!(link_token.len(), 43, "256 bits as URL-safe base64");
    // It is the token the page behind the link needs, and no other is.
    assert!(s
        .state
        .approvals
        .get_with_link(&id, link_token, chrono::Utc::now())
        .is_some());
    assert!(s
        .state
        .approvals
        .get_with_link(&id, "x", chrono::Utc::now())
        .is_none());

    // It is nowhere the agent, the admin API, an event, a log of events or a
    // `Debug` line can see: not in what the agent was told, not in the admin
    // listing, not in the events of the buffer.
    let (st, listing) = admin(&s.app, "GET", "/v1/admin/approvals", None).await;
    assert_eq!(st, StatusCode::OK);
    let events = all_events_text(&s.state);
    let views = format!("{:?}", s.state.approvals.list(chrono::Utc::now()));
    for (what, text) in [
        ("the forward response", resp.to_string()),
        ("the admin listing", listing.to_string()),
        ("the events", events.clone()),
        ("a view", views),
    ] {
        assert!(!text.contains(link_token), "{what}");
        assert!(!text.contains("?k="), "{what}");
        assert!(!text.contains("fw.example.com/approvals"), "{what}");
    }
    // The requested event is there, without a link.
    let requested = events_of(&s.state, "approval_requested");
    assert_eq!(requested.len(), 1);
    assert!(requested[0]["ferrowarden"]["details"].get("link").is_none());

    // A retry reuses the open approval: no second prompt, no second token.
    let (st, again) = fwd(&s.app, &token, s.payload("sensitive")).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(again["approval_id"], id.as_str());
    assert!(prompts.try_recv().is_err());
    assert!(!again.to_string().contains(link_token));
}

#[tokio::test]
async fn a_store_that_cannot_be_read_at_startup_is_not_reported_as_no_locks() {
    let s = setup(|_| {}).await;
    // A listing that failed (a pruned history that could not be saved): no
    // event, and the count is 0. The error is logged rather than passed off
    // as an empty list.
    let failed = Err(std::io::Error::other("the store could not be written"));
    assert_eq!(
        crate::api::approval_service::report_locked(&s.state, failed),
        0
    );
    assert!(events_of(&s.state, "approver_locked").is_empty());
}

#[tokio::test]
async fn a_new_approval_over_the_held_limit_is_announced_and_answers_pending_at_once() {
    let s = setup(|c| {
        c.approval.wait_secs = 20;
        c.approval.max_waiters_per_key = 1;
    })
    .await;
    let (_, token) = s.key("agent-a", r#"["policy_*"]"#).await;
    let held = spawn_forward(&s, &token, s.payload("sensitive"));
    let open = s.wait_for_pending(1).await;
    // A different item opens its own approval, but the key already holds its
    // one request: this one is not held, and the approval is announced all the same.
    let started = std::time::Instant::now();
    let (st, r) = fwd(&s.app, &token, s.payload("policy_item")).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(r["code"], "approval_pending");
    assert_ne!(r["approval_id"], open[0].id.as_str());
    assert!(started.elapsed() < HELD_FOR_20, "not held");
    assert_eq!(s.pending().len(), 2);
    assert_eq!(events_of(&s.state, "approval_requested").len(), 2);
    held.abort();
}

// ── The decisions the service refuses ─────────────────────────────────────────

fn api_caller(
    ctx: &crate::middleware::request_context::RequestContext,
) -> crate::api::key_service::Caller<'_> {
    crate::api::key_service::Caller {
        ctx,
        via: crate::api::key_service::Via::Api,
    }
}

#[tokio::test]
async fn an_id_that_cannot_be_one_is_not_pending_to_approve_deny_or_revoke() {
    use crate::api::approval_service as svc;
    let s = setup(|_| {}).await;
    let ctx = crate::middleware::request_context::RequestContext::new([127, 0, 0, 1].into());
    for bad in ["", "has space", "../x", &"a".repeat(65)] {
        assert!(matches!(
            svc::approve_create(&s.state, api_caller(&ctx), bad, None, "tester").await,
            Err(crate::error::FerroError::ApprovalNotPending)
        ));
        assert!(matches!(
            svc::deny(&s.state, api_caller(&ctx), bad, "tester").await,
            Err(crate::error::FerroError::ApprovalNotPending)
        ));
        assert!(matches!(
            svc::revoke_grant(&s.state, api_caller(&ctx), bad, "tester").await,
            Err(crate::error::FerroError::GrantNotFound)
        ));
    }
    // Each refusal is an event, none is a success.
    let granted = events_of(&s.state, "approval_granted");
    assert_eq!(granted.len(), 4);
    assert!(granted.iter().all(|e| e["event"]["outcome"] == "failure"));
}

#[tokio::test]
async fn a_well_formed_id_that_is_not_pending_is_a_recorded_refusal_to_approve() {
    use crate::api::approval_service as svc;
    let s = setup(|_| {}).await;
    let ctx = crate::middleware::request_context::RequestContext::new([127, 0, 0, 1].into());
    // An approval that is not there, decided with a well-formed id: the
    // failure is recorded as an approval_granted event naming the approver.
    let by = "tester";
    let id = "a".repeat(22);
    let r = svc::approve(&s.state, api_caller(&ctx), &id, 5, None, by).await;
    assert!(matches!(
        r,
        Err(crate::error::FerroError::ApprovalNotPending)
    ));
    let ev = &events_of(&s.state, "approval_granted")[0];
    assert_eq!(ev["event"]["outcome"], "failure");
    assert_eq!(ev["ferrowarden"]["details"]["approver"], by);
}

#[tokio::test]
async fn an_approver_store_that_cannot_be_read_refuses_the_decision_and_counts_no_wrong_code() {
    use crate::api::approval_service as svc;
    let dir = tempfile::tempdir().unwrap();
    // A directory where the store's file should be.
    let broken = dir.path().join("approvers.json");
    std::fs::create_dir(&broken).unwrap();
    let s = setup(|c| c.approvers_file = Some(broken.clone())).await;
    let ctx = crate::middleware::request_context::RequestContext::new([127, 0, 0, 1].into());
    let held = held_forward(&s, "agent-a").await;
    let r = svc::verify_approver_code(&s.state, api_caller(&ctx), &held, "alice", "000000").await;
    assert!(
        matches!(r, Err(crate::error::FerroError::Internal(_))),
        "{r:?}"
    );
    // The failure names the approval; nothing was approved.
    let ev = &events_of(&s.state, "approval_granted")[0];
    assert_eq!(ev["event"]["outcome"], "failure");
    assert_eq!(ev["ferrowarden"]["details"]["approval_id"], held.as_str());
    assert_eq!(s.pending().len(), 1);
}

// ── A held request is never handed the id of an approval that is gone ────────

#[tokio::test]
async fn a_held_request_whose_approval_is_cleared_undecided_is_told_why() {
    // The key revoked, its policy changed: `key_changed`; the vault locked:
    // `vault_locked`. Neither offers an id to approve.
    for change in ["revoke", "policy", "lock"] {
        let s = setup(|c| c.approval.wait_secs = 20).await;
        let (id, token) = s.key("agent-a", "[]").await;
        let held = spawn_forward(&s, &token, s.payload("sensitive"));
        s.wait_for_pending(1).await;
        match change {
            "revoke" => {
                let (st, _) = admin(&s.app, "DELETE", &format!("/v1/admin/keys/{id}"), None).await;
                assert_eq!(st, StatusCode::OK);
            }
            "policy" => {
                let (st, _) = admin(
                    &s.app,
                    "PATCH",
                    &format!("/v1/admin/keys/{id}"),
                    Some(r#"{"methods":["GET"]}"#),
                )
                .await;
                assert_eq!(st, StatusCode::OK);
            }
            _ => s.state.set_locked("vault_locked").await,
        }
        let (st, resp) = held.await.unwrap();
        // A locked vault is answered `503` (its body has no code).
        if change == "lock" {
            assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "{resp}");
            assert_eq!(resp["error"], "Vault is locked");
        } else {
            assert_eq!(
                (st, resp["code"].as_str()),
                (StatusCode::CONFLICT, Some("key_changed")),
                "{change}: {resp}"
            );
        }
        assert!(resp.get("approval_id").is_none(), "{change}: {resp}");
        assert!(s.pending().is_empty());
        assert_eq!(s.up.hits(), 0);
    }
}

#[tokio::test]
async fn a_held_request_whose_approval_expired_is_asked_again_with_the_new_id() {
    let s = setup(|c| c.approval.wait_secs = 20).await;
    let (_, token) = s.key("agent-a", "[]").await;
    let held = spawn_forward(&s, &token, s.payload("sensitive"));
    let old = s.wait_for_pending(1).await[0].id.clone();
    // The sweep removes the approval (as its time to live ending does).
    crate::approvals::sweep_once(&s.state, chrono::Utc::now() + chrono::Duration::hours(1));
    assert!(s.pending().is_empty());
    let (st, resp) = held.await.unwrap();
    assert_eq!(
        (st, resp["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("approval_pending")),
        "{resp}"
    );
    let new = resp["approval_id"].as_str().unwrap();
    assert_ne!(new, old, "the id of an approval that is gone");
    let open = s.pending();
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].id, new, "the answer names the open approval");
    assert_eq!(events_of(&s.state, "approval_requested").len(), 2);
}

#[tokio::test]
async fn a_wait_that_ends_undecided_keeps_the_id_of_the_approval_still_open() {
    let s = setup(|_| {}).await;
    let (_, token) = s.key("agent-a", "[]").await;
    // `wait_secs` is 1: the wait ends with the approval undecided.
    let (st, resp) = fwd(&s.app, &token, s.payload("sensitive")).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{resp}");
    let open = s.pending();
    assert_eq!(open.len(), 1);
    assert_eq!(resp["approval_id"], open[0].id.as_str());
}

#[tokio::test]
async fn a_grant_revoked_before_the_woken_request_uses_it_asks_again_with_the_new_id() {
    // The runtime runs one task at a time: nothing but this test runs between
    // the approval and the revocation, so the waiter is woken by the approval
    // and finds the grant gone.
    let s = setup(|c| c.approval.wait_secs = 20).await;
    let (_, token) = s.key("agent-a", "[]").await;
    let held = spawn_forward(&s, &token, s.payload("sensitive"));
    let old = s.wait_for_pending(1).await[0].id.clone();
    let by = crate::approvals::Decider {
        approver: "tester",
        via: "api",
    };
    let now = chrono::Utc::now();
    let (_, grant) = s
        .state
        .approvals
        .approve(&old, crate::approvals::new_id().unwrap(), 5, &by, now)
        .unwrap();
    s.state.approvals.revoke_grant(&grant.id, now).unwrap();
    let (st, resp) = held.await.unwrap();
    assert_eq!(
        (st, resp["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("approval_pending")),
        "{resp}"
    );
    let new = resp["approval_id"].as_str().unwrap();
    assert_ne!(new, old, "the id of an approval that is used up");
    let open = s.pending();
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].id, new);
    assert_eq!(s.up.hits(), 0, "nothing was sent");
}

// ── Time conditions: windows and "not before" (#100) ─────────────────────────

/// A window (in UTC, the default zone) of one hour from `from_hours` hours
/// from now to `to_hours`: no weekday, so it may cross midnight.
fn window_from_now(from_hours: i64, to_hours: i64) -> String {
    let at = |h: i64| (chrono::Utc::now() + chrono::Duration::hours(h)).format("%H:%M");
    format!("{}-{}", at(from_hours), at(to_hours))
}

/// A window that is open now, and one that is not (and will not be for hours).
fn open_window() -> String {
    window_from_now(-1, 1)
}

fn closed_window() -> String {
    window_from_now(2, 3)
}

/// Give the vault item `name` these windows, as the vault now says.
async fn set_windows(s: &Setup, name: &str, windows: crate::windows::ItemWindows) {
    let mut creds = s.state.credentials.write().await;
    creds.get_mut(name).unwrap()[0].windows = windows;
    fake(&s.state).show(&creds);
}

fn item_windows(text: &str) -> crate::windows::ItemWindows {
    let w = crate::windows::ItemWindows::parse(text);
    assert!(!w.is_invalid(), "{text}");
    w
}

fn approve_body(minutes: u32, not_before: &str) -> String {
    format!(r#"{{"minutes":{minutes},"not_before":"{not_before}"}}"#)
}

fn at_offset(secs: i64) -> String {
    (chrono::Utc::now() + chrono::Duration::seconds(secs))
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

#[tokio::test]
async fn a_forward_outside_an_items_window_is_refused_before_anyone_is_asked_or_a_value_fetched() {
    let s = setup(|c| c.approval.wait_secs = 20).await;
    let (_, token) = s.key("agent-a", "[]").await;
    // An item that needs approval, and one that does not.
    for item in ["sensitive", "ordinary"] {
        set_windows(&s, item, item_windows(&closed_window())).await;
        let started = std::time::Instant::now();
        let (st, resp) = fwd(&s.app, &token, s.payload(item)).await;
        assert!(started.elapsed() < HELD_FOR_20, "not held: {item}");
        assert_eq!(st, StatusCode::CONFLICT, "{item}: {resp}");
        assert_eq!(resp["code"], "outside_window", "{resp}");
        let msg = resp["error"].as_str().unwrap();
        assert!(msg.contains(&format!("credential {item}")), "{msg}");
        // When it may run: an RFC 3339 time in the zone, the same in the
        // message and in `runs_after`, and later than now.
        let runs_after = resp["runs_after"].as_str().unwrap();
        assert!(msg.contains(runs_after), "{msg}");
        let at = chrono::DateTime::parse_from_rfc3339(runs_after).unwrap();
        assert!(at > chrono::Utc::now());
        assert!(at < chrono::Utc::now() + chrono::Duration::hours(3));
        assert!(!resp.to_string().contains(sensitive_value()));
    }
    // Nobody was asked, nothing was opened, fetched or sent.
    assert!(s.pending().is_empty());
    assert!(events_of(&s.state, "approval_requested").is_empty());
    assert_eq!(fake(&s.state).value_reads(), 0);
    assert_eq!(s.up.hits(), 0);
    let ev = forward_events(&s);
    assert_eq!(ev[0]["event"]["reason"], "outside_window");
    // Open now: an item with no approval passes; one that needs it is asked.
    set_windows(&s, "ordinary", item_windows(&open_window())).await;
    let (st, resp) = fwd(&s.app, &token, s.payload("ordinary")).await;
    assert_eq!(st, StatusCode::OK, "{resp}");
    assert_eq!(s.up.hits(), 1);
}

#[tokio::test]
async fn every_set_that_applies_must_allow_and_an_unreadable_field_makes_the_item_unusable() {
    let s = setup(|_| {}).await;
    let (_, token) = s.key("agent-a", "[]").await;
    // Two items in one request: one open, one closed: refused, naming the
    // closed one only.
    set_windows(&s, "ordinary", item_windows(&open_window())).await;
    set_windows(&s, "policy_item", item_windows(&closed_window())).await;
    let both = json!({"request": {"method": "GET", "url": format!("{}/x", s.up.base()),
        "headers": {"A": "Bearer {{vault:ordinary}}", "B": "{{vault:policy_item}}"}}});
    let (st, resp) = fwd(&s.app, &token, both).await;
    assert_eq!(st, StatusCode::CONFLICT, "{resp}");
    let msg = resp["error"].as_str().unwrap();
    assert!(msg.contains("credential policy_item") && !msg.contains("credential ordinary"));

    // A field that cannot be read: the item cannot be used, at any time.
    set_windows(&s, "ordinary", crate::windows::ItemWindows::Invalid).await;
    let (st, resp) = fwd(&s.app, &token, s.payload("ordinary")).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{resp}");
    assert_eq!(resp["code"], "credential_windows_invalid");
    let msg = resp["error"].as_str().unwrap();
    assert!(msg.contains("ordinary"), "{msg}");
    assert!(!resp.to_string().contains(ordinary_value()));
    assert_eq!(
        forward_events(&s)[0]["event"]["reason"],
        "credential_windows_invalid"
    );
    assert!(s.pending().is_empty());
    assert_eq!(fake(&s.state).value_reads(), 0);
    assert_eq!(s.up.hits(), 0);
}

#[tokio::test]
async fn a_held_request_whose_window_closed_while_it_waited_is_refused_after_the_gate() {
    let s = setup(|c| c.approval.wait_secs = 20).await;
    let (_, token) = s.key("agent-a", "[]").await;
    set_windows(&s, "sensitive", item_windows(&open_window())).await;
    let held = spawn_forward(&s, &token, s.payload("sensitive"));
    let open = s.wait_for_pending(1).await;
    // The vault now says the item's window is not open (what the clock does
    // to a request that waits past a window's end, without a wait of
    // minutes): the check after the gate, before any fetch, sees it.
    set_windows(&s, "sensitive", item_windows(&closed_window())).await;
    let (st, body) = s.approve(&open[0].id, 15).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let (st, resp) = held.await.unwrap();
    assert_eq!(st, StatusCode::CONFLICT, "{resp}");
    assert_eq!(resp["code"], "outside_window");
    assert_eq!(fake(&s.state).value_reads(), 0, "nothing was fetched");
    assert_eq!(s.up.hits(), 0, "nothing was sent");
}

#[tokio::test]
async fn approved_for_later_the_held_request_and_its_retries_wait_and_then_run() {
    let s = setup(|c| {
        c.approval.wait_secs = 20;
        c.approval.time_zone = "America/Chicago".to_string();
    })
    .await;
    let (_, token) = s.key("agent-a", "[]").await;
    let held = spawn_forward(&s, &token, s.payload("sensitive"));
    let open = s.wait_for_pending(1).await;
    // An hour ahead: nothing before the rewind can race it.
    let nb = at_offset(3600);
    let (st, body) = s
        .decide(&open[0].id, "approve", Some(&approve_body(15, &nb)))
        .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert!(body["not_before"].is_string(), "{body}");
    assert!(body["grant"]["not_before"].is_string(), "{body}");

    // The held request is released at once with the time, and is not run.
    let started = std::time::Instant::now();
    let (st, resp) = held.await.unwrap();
    assert!(started.elapsed() < HELD_FOR_20);
    assert_eq!(st, StatusCode::FORBIDDEN, "{resp}");
    assert_eq!(resp["code"], "approval_pending");
    assert_eq!(resp["approval_id"], open[0].id.as_str());
    // In the configured zone, with its offset: not "Z".
    let runs_after = resp["runs_after"].as_str().unwrap();
    assert!(
        runs_after.ends_with("-06:00") || runs_after.ends_with("-05:00"),
        "{runs_after}"
    );
    let wanted = chrono::DateTime::parse_from_rfc3339(&nb).unwrap();
    let got = chrono::DateTime::parse_from_rfc3339(runs_after).unwrap();
    assert!(
        (got - wanted).num_milliseconds().abs() < 1000,
        "{runs_after} {nb}"
    );
    assert!(resp["error"].as_str().unwrap().contains(runs_after));
    assert_eq!(s.up.hits(), 0);
    assert_eq!(fake(&s.state).value_reads(), 0);

    // A retry before the time: the same, no new approval, nobody asked.
    let (st, again) = fwd(&s.app, &token, s.payload("sensitive")).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{again}");
    assert_eq!(again["code"], "approval_pending");
    assert_eq!(again["approval_id"], open[0].id.as_str());
    assert_eq!(again["runs_after"], resp["runs_after"]);
    assert!(s.pending().is_empty(), "no new approval is open");
    assert_eq!(events_of(&s.state, "approval_requested").len(), 1);
    assert_eq!(s.up.hits(), 0);

    // The event of the decision names the time.
    let granted = &events_of(&s.state, "approval_granted")[0];
    assert!(granted["ferrowarden"]["details"]["not_before"].is_string());

    // After it (the time moved by the test hook, not waited for) the retry
    // runs, on the grant and with no new prompt.
    s.state
        .approvals
        .rewind_not_before(chrono::Duration::seconds(3601));
    let (st, ok) = fwd(&s.app, &token, s.payload("sensitive")).await;
    assert_eq!(st, StatusCode::OK, "{ok}");
    assert_eq!(s.up.hits(), 1);
    assert_eq!(events_of(&s.state, "approval_requested").len(), 1);
    let ev = &forward_events(&s)[0];
    assert!(ev["ferrowarden"]["details"]["approval_id"].is_string());
}

#[tokio::test]
async fn a_grants_minutes_count_from_its_not_before_and_the_views_show_it() {
    let s = setup(|_| {}).await;
    let id = held_forward(&s, "agent-b").await;
    let start = chrono::Utc::now() + chrono::Duration::hours(3);
    let nb = start.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let (st, body) = s.decide(&id, "approve", Some(&approve_body(30, &nb))).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let grant = &s.state.approvals.list(chrono::Utc::now()).1[0];
    let start = chrono::DateTime::parse_from_rfc3339(&nb)
        .unwrap()
        .with_timezone(&chrono::Utc);
    assert_eq!(grant.not_before, Some(start));
    assert_eq!(grant.expires, start + chrono::Duration::minutes(30));
    // The admin list shows both the start and the end.
    let (st, _, list) = call(
        &s.app,
        "GET",
        "/v1/admin/approvals",
        &[("x-admin-key", ADMIN_KEY)],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(list["grants"][0]["not_before"], nb.as_str());
    assert_eq!(
        list["grants"][0]["expires_at"],
        grant
            .expires
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
            .as_str()
    );
    // A pending approval shows the field, empty: it is chosen with the decision.
    let (_, other) = s.key("agent-c", "[]").await;
    let _ = fwd(&s.app, &other, s.payload("sensitive")).await;
    let (_, _, list) = call(
        &s.app,
        "GET",
        "/v1/admin/approvals",
        &[("x-admin-key", ADMIN_KEY)],
        None,
    )
    .await;
    assert!(list["pending"][0]["not_before"].is_null(), "{list}");
}

#[tokio::test]
async fn a_not_before_more_than_a_day_ahead_or_in_the_past_or_malformed_is_refused() {
    let s = setup(|_| {}).await;
    let id = held_forward(&s, "agent-a").await;
    let day = chrono::Duration::hours(24);
    let at = |d: chrono::Duration| {
        (chrono::Utc::now() + d).to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
    };
    for bad in [
        at(day + chrono::Duration::minutes(2)),
        at(-chrono::Duration::minutes(5)),
        "tomorrow".to_string(),
        "2026-12-14 02:30".to_string(),
        "2026-12-14T02:30:00".to_string(),
        String::new(),
    ] {
        let (st, resp) = s.decide(&id, "approve", Some(&approve_body(5, &bad))).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{bad:?}: {resp}");
        assert!(
            resp["error"].as_str().unwrap().contains("not_before"),
            "{resp}"
        );
    }
    assert_eq!(s.pending().len(), 1, "a refused time decides nothing");
    assert!(s.state.approvals.list(chrono::Utc::now()).1.is_empty());
    // A time a few seconds ago is now (no wait); one within the day is fine.
    let (st, body) = s
        .decide(
            &id,
            "approve",
            Some(&approve_body(5, &at(-chrono::Duration::seconds(20)))),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert!(body["not_before"].is_null(), "{body}");
    let grant = &s.state.approvals.list(chrono::Utc::now()).1[0];
    assert_eq!(grant.not_before, None);
    let id2 = held_forward(&s, "agent-b").await;
    let (st, body) = s
        .decide(
            &id2,
            "approve",
            Some(&approve_body(5, &at(day - chrono::Duration::minutes(1)))),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn the_grant_events_of_many_items_pair_each_id_with_its_name_and_stay_bounded() {
    use crate::events::schema::MAX_CREDENTIAL_LABELS;
    let s = setup(|_| {}).await;
    let n = MAX_CREDENTIAL_LABELS + 6;
    {
        let base = s.up.base();
        let mut creds = s.state.credentials.write().await;
        for i in 0..n {
            let mut e = CredentialEntry::login(&format!("m_{i:03}"), &[&base]);
            e.approval_required = true;
            creds.insert(format!("many_{i:03}"), vec![e]);
        }
        fake(&s.state).show(&creds);
    }
    for i in 0..n {
        fake(&s.state).set_password(&format!("m_{i:03}"), &crate::test_values::random_secret());
    }
    let (_, token) = s.key("agent-a", "[]").await;
    let body: serde_json::Map<String, serde_json::Value> = (0..n)
        .map(|i| {
            (
                format!("f{i:03}"),
                json!(format!("{{{{vault:many_{i:03}}}}}")),
            )
        })
        .collect();
    let payload = json!({"request": {
        "method": "POST",
        "url": format!("{}/x", s.up.base()),
        "body": body,
    }});
    let (st, resp) = fwd(&s.app, &token, payload).await;
    assert_eq!(resp["code"], "approval_pending", "{st} {resp}");
    let id = resp["approval_id"].as_str().unwrap().to_string();
    let (st, body) = s.approve(&id, 5).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    // The grant and the admin API keep every item.
    let grant_id = body["grant"]["id"].as_str().unwrap().to_string();
    assert_eq!(body["grant"]["item_ids"].as_array().unwrap().len(), n);
    let (st, _, _) = call(
        &s.app,
        "DELETE",
        &format!("/v1/admin/grants/{grant_id}"),
        &[("x-admin-key", ADMIN_KEY)],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    for action in ["approval_granted", "grant_revoked"] {
        let events = events_of(&s.state, action);
        let e = &events[0];
        let names = e["ferrowarden"]["credentials"].as_array().unwrap();
        let ids = e["ferrowarden"]["details"]["item_ids"].as_array().unwrap();
        assert_eq!(names.len(), MAX_CREDENTIAL_LABELS, "{action}");
        assert_eq!(ids.len(), names.len(), "{action}: one id per name");
        for (name, id) in names.iter().zip(ids) {
            assert_eq!(
                name.as_str().unwrap().replace("many_", "m_"),
                id.as_str().unwrap(),
                "{action}: item_ids[i] is the item of credentials[i]"
            );
        }
    }
}

#[tokio::test]
async fn a_held_request_whose_item_was_replaced_by_one_that_needs_no_approval_goes_on() {
    let s = setup(|c| c.approval.wait_secs = 20).await;
    let (_, token) = s.key("agent-a", "[]").await;
    let held = spawn_forward(&s, &token, s.payload("sensitive"));
    let open = s.wait_for_pending(1).await;
    // While it waits, another item takes the name, one that needs no
    // approval: nothing to approve for it.
    let base = s.up.base();
    let other = crate::test_values::random_secret();
    s.state.credentials.write().await.insert(
        "sensitive".into(),
        vec![CredentialEntry::login("s9", &[&base])],
    );
    fake(&s.state).show(&s.state.credentials.read().await.clone());
    fake(&s.state).set_password("s9", &other);
    let (st, body) = s.approve(&open[0].id, 5).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let (st, resp) = held.await.unwrap();
    assert_eq!(st, StatusCode::OK, "{resp}");
    let sent = s.up.requests();
    assert_eq!(sent.len(), 1);
    assert!(sent[0].contains(&other), "the item the name means now");
    assert!(!sent[0].contains(sensitive_value()), "not the first item");
}
