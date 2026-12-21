//! Payment cards through the real router: every use needs a human's approval
//! of that exact request, the approval is used up by it, no grant covers a
//! card, and no card value reaches the agent, an event or a metric.
//!
//! The vault is the in-memory fake, which counts the value reads. Every card
//! value is made at run time (`crate::test_values`).

use super::*;
use crate::approvals::{ApprovalKind, PendingView};
use crate::test_values::{card_number_where, random_card_code, random_card_number};
use crate::vault::fake::FakeVault;
use std::time::Duration;

/// Does `code` appear in `text` as a token of its own, not as part of a
/// longer run of letters and digits? A card code is four digits, so a plain
/// substring check would also match inside a timestamp, a duration or an id
/// (it did, now and then). A leaked code is a value of its own: in a JSON
/// string, a query or a header, bounded by something that is not a letter or
/// a digit.
fn has_code_token(text: &str, code: &str) -> bool {
    text.match_indices(code).any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let after = text[at + code.len()..].chars().next();
        !before.is_some_and(|c| c.is_ascii_alphanumeric())
            && !after.is_some_and(|c| c.is_ascii_alphanumeric())
    })
}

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
    number: String,
    code: String,
    plain: String,
    sensitive: String,
}

impl Setup {
    /// A forward request that sends the card's number and code in the body,
    /// to `path` of the upstream.
    fn pay_at(&self, path: &str) -> serde_json::Value {
        json!({"request": {
            "method": "POST",
            "url": format!("{}{path}", self.up.base()),
            "headers": {"X-Order": "1"},
            "body": {
                "card": "{{vault:Visa:number}}",
                "cvv": "{{vault:Visa:code}}",
                "amount": 5
            }
        }})
    }

    fn pay(&self) -> serde_json::Value {
        self.pay_at("/pay")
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

    async fn wait_for_pending(&self, n: usize) -> Vec<PendingView> {
        for _ in 0..300 {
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

    async fn approve(&self, id: &str) -> (StatusCode, serde_json::Value) {
        self.decide(id, "approve", None).await
    }

    /// How many requests the upstream received that carry the number and the
    /// code.
    fn requests_with_card(&self) -> Vec<String> {
        self.up
            .requests()
            .into_iter()
            .filter(|r| r.contains(&self.number) && r.contains(&self.code))
            .collect()
    }
}

async fn setup(tweak: impl FnOnce(&mut Config)) -> Setup {
    setup_with(tweak, |_, _| http(200, &[], r#"{"ok":true}"#)).await
}

async fn setup_with(
    tweak: impl FnOnce(&mut Config),
    respond: impl Fn(&str, &HashMap<String, String>) -> String + Send + Sync + 'static,
) -> Setup {
    // A card is only sent over https.
    let (up, ca_file) = upstream_tls(respond).await;
    let (app, state) = local_app(|c| {
        c.forward_ca_file = ca_file;
        c.approval.wait_secs = 1;
        c.approval.pending_ttl_secs = 30;
        c.vault.allow_cards = true;
        tweak(c);
    })
    .await;
    let base = up.base();
    let (number, code) = (random_card_number(), random_card_code());
    let (plain, sensitive) = (
        crate::test_values::random_secret(),
        crate::test_values::random_secret(),
    );
    let mut creds = state.credentials.write().await;
    creds.insert("Visa".into(), vec![CredentialEntry::card("c1", &[&base])]);
    creds.insert("Visa2".into(), vec![CredentialEntry::card("c2", &[&base])]);
    creds.insert(
        "ordinary".into(),
        vec![CredentialEntry::login("o1", &[&base])],
    );
    let mut sens = CredentialEntry::login("s1", &[&base]);
    sens.approval_required = true;
    creds.insert("sensitive".into(), vec![sens]);
    fake(&state).show(&creds);
    drop(creds);
    let vault = fake(&state);
    vault.set_value("c1", "number", &number);
    vault.set_value("c1", "code", &code);
    vault.set_value(
        "c2",
        "number",
        &card_number_where(16, |n| n.starts_with("5")),
    );
    vault.set_value("c2", "code", &random_card_code());
    vault.set_password("o1", &plain);
    vault.set_password("s1", &sensitive);
    Setup {
        app,
        state,
        up,
        number,
        code,
        plain,
        sensitive,
    }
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

// ── The hold ──────────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_request_that_uses_a_card_is_held_whatever_the_policy_and_no_value_is_read() {
    // The key has no `approval` pattern at all.
    let s = setup(|c| c.approval.wait_secs = 20).await;
    let (_, token) = s.key("agent-a", "[]").await;
    let held = spawn_forward(&s, &token, s.pay());

    let open = s.wait_for_pending(1).await;
    let view = &open[0];
    assert_eq!(view.kind, ApprovalKind::CardUse);
    assert_eq!(view.key_name, "agent-a");
    assert_eq!(view.items.len(), 1);
    assert_eq!(view.items[0].item, "Visa");
    assert!(view.items[0].reasons.every_use);
    assert_eq!(
        view.card.as_ref().unwrap().uses["Visa"],
        ["code", "number"],
        "which values the request uses, never the values"
    );
    assert_eq!(view.method, "POST");
    assert_eq!(view.path(), "/pay");
    assert_eq!(fake(&s.state).value_reads(), 0, "no card value was read");
    assert_eq!(s.up.hits(), 0, "nothing was sent");
    assert!(!held.is_finished());

    // The approval as the admin API lists it: no value and no digits.
    let (st, listing) = admin(&s.app, "GET", "/v1/admin/approvals", None).await;
    assert_eq!(st, StatusCode::OK);
    let item = &listing["pending"][0];
    assert_eq!(item["kind"], "card_use");
    assert_eq!(item["key"]["name"], "agent-a");
    assert_eq!(item["credentials"][0]["credential"], "Visa");
    assert_eq!(item["credentials"][0]["reasons"], json!(["every_use"]));
    assert_eq!(item["method"], "POST");
    assert_eq!(
        item["origin"]["host"],
        s.up.base().trim_start_matches("https://")
    );
    assert_eq!(item["path"], "/pay");
    assert_eq!(item["card_use"]["credentials"][0]["credential"], "Visa");
    assert_eq!(
        item["card_use"]["credentials"][0]["values"],
        json!(["code", "number"])
    );
    assert!(item.get("url").is_none(), "no full URL, so no query");
    assert!(item["request_id"].is_string());
    let text = listing.to_string();
    assert!(!text.contains(&s.number) && !has_code_token(&text, &s.code));

    // Deny, to finish: nothing is sent.
    let (st, _) = s.decide(&view.id, "deny", None).await;
    assert_eq!(st, StatusCode::OK);
    let (st, resp) = held.await.unwrap();
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(resp["code"], "approval_denied");
    assert_eq!(s.up.hits(), 0);
    assert_eq!(fake(&s.state).value_reads(), 0);
}

#[tokio::test]
async fn a_card_use_approved_for_later_is_not_used_before_then_and_is_kept_until_it_is() {
    let s = setup(|c| c.approval.wait_secs = 20).await;
    let (_, token) = s.key("agent-a", "[]").await;
    let held = spawn_forward(&s, &token, s.pay());
    let open = s.wait_for_pending(1).await;
    let nb = (chrono::Utc::now() + chrono::Duration::seconds(3600))
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let (st, body) = s
        .decide(
            &open[0].id,
            "approve",
            Some(&format!(r#"{{"not_before":"{nb}"}}"#)),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert!(body["not_before"].is_string(), "{body}");
    // The held request is not run by the approval: it is told when.
    let (st, resp) = held.await.unwrap();
    assert_eq!(st, StatusCode::FORBIDDEN, "{resp}");
    assert_eq!(resp["code"], "approval_pending");
    assert!(resp["runs_after"].is_string(), "{resp}");
    assert_eq!(s.up.hits(), 0);
    // So is the identical retry: not run, not used up, nobody asked again.
    let (st, again) = fwd(&s.app, &token, s.pay()).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{again}");
    assert_eq!(again["approval_id"], open[0].id.as_str());
    assert_eq!(s.up.hits(), 0);
    assert_eq!(events_of(&s.state, "approval_requested").len(), 1);
    assert_eq!(fake(&s.state).value_reads(), 0);
    // Once the time has come it runs, once.
    s.state
        .approvals
        .rewind_not_before(chrono::Duration::seconds(3601));
    let (st, resp) = fwd(&s.app, &token, s.pay()).await;
    assert_eq!(st, StatusCode::OK, "{resp}");
    assert_eq!(s.up.hits(), 1);
    // Used up: the next identical request asks again.
    let held = spawn_forward(&s, &token, s.pay());
    let open2 = s.wait_for_pending(1).await;
    assert_ne!(open2[0].id, open[0].id);
    let (st, _) = s.decide(&open2[0].id, "deny", None).await;
    assert_eq!(st, StatusCode::OK);
    let _ = held.await.unwrap();
}

#[tokio::test]
async fn an_approved_request_reaches_the_target_with_the_values_and_is_used_up() {
    let s = setup(|c| c.approval.wait_secs = 20).await;
    let (_, token) = s.key("agent-a", "[]").await;
    let held = spawn_forward(&s, &token, s.pay());
    let open = s.wait_for_pending(1).await;

    let (st, body) = s.approve(&open[0].id).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body, json!({"status": "approved", "kind": "card_use"}));
    let (st, resp) = held.await.unwrap();
    assert_eq!(st, StatusCode::OK, "{resp}");

    // The target received exactly the values; the agent's answer has none.
    let seen = s.requests_with_card();
    assert_eq!(seen.len(), 1, "one request carried the number and the code");
    assert!(seen[0].contains(&format!(r#""card":"{}""#, s.number)));
    assert!(seen[0].contains(&format!(r#""cvv":"{}""#, s.code)));
    assert!(!resp.to_string().contains(&s.number));
    assert_eq!(fake(&s.state).value_reads(), 2);

    // No grant was made.
    let (_, listing) = admin(&s.app, "GET", "/v1/admin/approvals", None).await;
    assert_eq!(listing["grants"], json!([]));

    // The identical request again is held again: a new approval is asked for.
    let held = spawn_forward(&s, &token, s.pay());
    let open = s.wait_for_pending(1).await;
    assert_eq!(open.len(), 1);
    assert_eq!(events_of(&s.state, "approval_requested").len(), 2);
    assert_eq!(s.up.hits(), 1, "the second request was not sent");
    assert_eq!(fake(&s.state).value_reads(), 2, "no value was read for it");

    // And a denial answers it with nothing sent.
    let (st, _) = s.decide(&open[0].id, "deny", None).await;
    assert_eq!(st, StatusCode::OK);
    let (st, resp) = held.await.unwrap();
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(resp["code"], "approval_denied");
    assert_eq!(s.up.hits(), 1);
    assert_eq!(s.requests_with_card().len(), 1);

    // The forward events: how the first got through, how the second ended.
    let events = forward_events(&s);
    assert_eq!(events[0]["ferrowarden"]["details"]["approval"], "denied");
    assert_eq!(events[0]["ferrowarden"]["details"]["card_use"], true);
    assert_eq!(events[1]["ferrowarden"]["details"]["approval"], "card_use");
    assert_eq!(events[1]["ferrowarden"]["details"]["card_use"], true);
    assert_eq!(
        events[1]["ferrowarden"]["credentials"],
        json!(["Visa:number", "Visa:code"]),
        "placeholders by label"
    );
    // The requested event says it is a card use and names values, not them.
    let requested = events_of(&s.state, "approval_requested");
    assert_eq!(requested[0]["ferrowarden"]["details"]["kind"], "card_use");
    assert_eq!(
        requested[0]["ferrowarden"]["details"]["card_use"]["credentials"][0]["values"],
        json!(["code", "number"])
    );
    assert_eq!(requested[0]["ferrowarden"]["details"]["path"], "/pay");
    let granted = &events_of(&s.state, "approval_granted")[0];
    assert_eq!(granted["ferrowarden"]["details"]["kind"], "card_use");
    // The request that used the card names the approval of that one request
    // (no grant); the one that was denied names none.
    assert_names_decision(&events[1], granted);
    assert_names_no_decision(&events[0]);
}

#[tokio::test]
async fn a_retry_after_the_approval_uses_it_up_and_the_next_one_asks_again() {
    let s = setup(|_| {}).await;
    let (_, token) = s.key("agent-a", "[]").await;

    // Not decided within the hold: answered pending, with the id to approve.
    let (st, resp) = fwd(&s.app, &token, s.pay()).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{resp}");
    assert_eq!(resp["code"], "approval_pending");
    let id = resp["approval_id"].as_str().unwrap().to_string();
    assert_eq!(
        forward_events(&s)[0]["ferrowarden"]["details"]["approval"],
        "pending"
    );

    // The retry finds the open approval: no second prompt.
    let (_, again) = fwd(&s.app, &token, s.pay()).await;
    assert_eq!(again["approval_id"], id.as_str());
    assert_eq!(events_of(&s.state, "approval_requested").len(), 1);

    // Approved afterwards, the identical retry passes ...
    let (st, body) = s.approve(&id).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let (st, resp) = fwd(&s.app, &token, s.pay()).await;
    assert_eq!(st, StatusCode::OK, "{resp}");
    assert_eq!(s.requests_with_card().len(), 1);
    assert_eq!(
        forward_events(&s)[0]["ferrowarden"]["details"]["approval"],
        "card_use"
    );

    // ... and once only: the very next identical request is a new question.
    let (st, resp) = fwd(&s.app, &token, s.pay()).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(resp["code"], "approval_pending");
    assert_ne!(resp["approval_id"], id.as_str());
    assert_eq!(s.requests_with_card().len(), 1, "not sent again");
    assert_eq!(events_of(&s.state, "approval_requested").len(), 2);
}

#[tokio::test]
async fn an_approval_covers_only_the_request_it_was_given_for() {
    let s = setup(|_| {}).await;
    let (_, token) = s.key("agent-a", "[]").await;
    let (_, resp) = fwd(&s.app, &token, s.pay()).await;
    let id = resp["approval_id"].as_str().unwrap().to_string();
    let (st, _) = s.approve(&id).await;
    assert_eq!(st, StatusCode::OK);

    // A different path, a different header, a different body, a different
    // card, a different method: none of them is the approved request.
    let mut variants = Vec::new();
    variants.push(s.pay_at("/other"));
    let mut v = s.pay();
    v["request"]["headers"]["X-Order"] = json!("2");
    variants.push(v);
    let mut v = s.pay();
    v["request"]["body"]["amount"] = json!(6);
    variants.push(v);
    let mut v = s.pay();
    v["request"]["method"] = json!("PUT");
    variants.push(v);
    let mut v = s.pay();
    v["request"]["url"] = json!(format!("{}/pay?x=1", s.up.base()));
    variants.push(v);
    let mut v = s.pay();
    v["request"]["body"]["card"] = json!("{{vault:Visa2:number}}");
    variants.push(v);
    for (i, variant) in variants.into_iter().enumerate() {
        // Each is asked about (the key may have three open at once).
        for open in s.pending() {
            let _ = s.decide(&open.id, "deny", None).await;
        }
        let (st, resp) = fwd(&s.app, &token, variant).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "variant {i}: {resp}");
        assert_ne!(resp["approval_id"], id.as_str(), "variant {i}");
        assert_eq!(s.up.hits(), 0, "variant {i} was not sent");
    }
    assert_eq!(fake(&s.state).value_reads(), 0);

    // The approved request itself still passes.
    for open in s.pending() {
        let _ = s.decide(&open.id, "deny", None).await;
    }
    let (st, resp) = fwd(&s.app, &token, s.pay()).await;
    assert_eq!(st, StatusCode::OK, "{resp}");
}

#[tokio::test]
async fn an_approval_is_the_asking_keys_alone() {
    let s = setup(|_| {}).await;
    let (_, token_a) = s.key("agent-a", "[]").await;
    let (_, token_b) = s.key("agent-b", "[]").await;
    let (_, resp) = fwd(&s.app, &token_a, s.pay()).await;
    let id = resp["approval_id"].as_str().unwrap().to_string();
    s.approve(&id).await;
    // The same request from another key is not covered.
    let (st, resp) = fwd(&s.app, &token_b, s.pay()).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(resp["code"], "approval_pending");
    assert_ne!(resp["approval_id"], id.as_str());
    assert_eq!(s.up.hits(), 0);
}

// ── Decisions ─────────────────────────────────────────────────────────────────

#[tokio::test]
async fn approving_a_card_use_takes_no_duration() {
    let s = setup(|_| {}).await;
    let (_, token) = s.key("agent-a", "[]").await;
    let (_, resp) = fwd(&s.app, &token, s.pay()).await;
    let id = resp["approval_id"].as_str().unwrap().to_string();

    for body in [r#"{"minutes":5}"#, r#"{"minutes":0}"#] {
        let (st, resp) = s.decide(&id, "approve", Some(body)).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{resp}");
        assert!(
            resp["error"].as_str().unwrap().contains("no duration"),
            "{resp}"
        );
    }
    assert_eq!(s.pending().len(), 1, "still open");
    for body in [None, Some("{}")] {
        // (Only the first can succeed: the approval is then decided.)
        if s.pending().is_empty() {
            break;
        }
        let (st, resp) = s.decide(&id, "approve", body).await;
        assert_eq!(st, StatusCode::OK, "{resp}");
        assert_eq!(resp["kind"], "card_use");
    }
    // A second decision changes nothing.
    let (st, _) = s.decide(&id, "approve", None).await;
    assert_eq!(st, StatusCode::CONFLICT);
}

#[tokio::test]
async fn an_agent_key_cannot_decide_a_card_approval() {
    let s = setup(|_| {}).await;
    let (_, token) = s.key("agent-a", "[]").await;
    let (_, resp) = fwd(&s.app, &token, s.pay()).await;
    let id = resp["approval_id"].as_str().unwrap().to_string();
    for action in ["approve", "deny"] {
        let (st, _, _) = call(
            &s.app,
            "POST",
            &format!("/v1/admin/approvals/{id}/{action}"),
            &[("x-agent-key", &token)],
            Some("{}"),
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "{action}");
    }
    assert_eq!(s.pending().len(), 1, "undecided");
    let (st, _) = fwd(&s.app, &token, s.pay()).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(s.up.hits(), 0);
}

#[tokio::test]
async fn a_denial_stands_for_a_while_and_only_for_that_request() {
    let s = setup(|c| c.approval.wait_secs = 20).await;
    let (_, token) = s.key("agent-a", "[]").await;
    let held = spawn_forward(&s, &token, s.pay());
    let open = s.wait_for_pending(1).await;
    let (st, _) = s.decide(&open[0].id, "deny", None).await;
    assert_eq!(st, StatusCode::OK);
    let (st, resp) = held.await.unwrap();
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(resp["code"], "approval_denied");

    // The identical request is refused at once, without a new prompt.
    let started = std::time::Instant::now();
    let (st, resp) = fwd(&s.app, &token, s.pay()).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(resp["code"], "approval_denied");
    assert!(started.elapsed() < Duration::from_secs(10), "not held");
    assert_eq!(events_of(&s.state, "approval_requested").len(), 1);

    // Another request is a new question.
    let held = spawn_forward(&s, &token, s.pay_at("/elsewhere"));
    let open = s.wait_for_pending(1).await;
    assert_eq!(open.len(), 1);
    assert_eq!(events_of(&s.state, "approval_requested").len(), 2);
    let (st, _) = s.decide(&open[0].id, "deny", None).await;
    assert_eq!(st, StatusCode::OK);
    let _ = held.await.unwrap();
    assert_eq!(s.up.hits(), 0);
    assert_eq!(fake(&s.state).value_reads(), 0);
}

// ── Grants never cover a card ─────────────────────────────────────────────────

#[tokio::test]
async fn no_grant_covers_a_card_even_one_for_the_same_name() {
    let s = setup(|_| {}).await;
    let (key_id, token) = s.key("agent-a", "[]").await;
    // A grant for the item named `Visa` at this target, as a forward approval
    // gives it.
    let origin = crate::sessions::Origin::of(&reqwest::Url::parse(&s.up.base()).unwrap()).unwrap();
    let required: crate::approvals::Required = std::iter::once((
        "Visa".to_string(),
        crate::approvals::Reasons {
            vault_field: true,
            ..Default::default()
        },
    ))
    .collect();
    // The vault item the name is, as a forward that names it is checked with.
    let visa_id = s.state.credentials.read().await["Visa"][0].id.clone();
    let limits = crate::approvals::Limits {
        ids: std::iter::once(("Visa".to_string(), visa_id)).collect(),
        ..Default::default()
    };
    let ask = crate::approvals::AskFor {
        key_id: &key_id,
        gens: crate::approvals::Gens::default(),
        key_name: "agent-a",
        origin: &origin,
        method: "GET",
        url: "http://x/",
        request_id: "r",
        limits: &limits,
    };
    let check = s
        .state
        .approvals
        .check(
            &ask,
            &required,
            &s.state.config.approval,
            chrono::Utc::now(),
            &crate::approvals::quiet,
        )
        .unwrap();
    let crate::approvals::Check::Wait { view, .. } = check else {
        panic!("a new approval is opened");
    };
    s.state
        .approvals
        .approve(
            &view.id,
            "g1".into(),
            30,
            &crate::approvals::Decider {
                approver: "test",
                via: "api",
            },
            chrono::Utc::now(),
        )
        .unwrap();
    assert!(s
        .state
        .approvals
        .grants_covering(
            &key_id,
            &crate::approvals::Scope::Http(origin.clone()),
            (&required, &limits.ids),
            chrono::Utc::now()
        )
        .is_some());

    // The card is still asked about, and nothing is sent.
    let (st, resp) = fwd(&s.app, &token, s.pay()).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{resp}");
    assert_eq!(resp["code"], "approval_pending");
    assert_eq!(s.up.hits(), 0);
    assert_eq!(fake(&s.state).value_reads(), 0);
}

#[tokio::test]
async fn approving_a_card_makes_no_grant_for_the_other_items_of_the_request() {
    let s = setup(|_| {}).await;
    let (_, token) = s.key("agent-a", "[]").await;
    let both = || {
        json!({"request": {
            "method": "POST",
            "url": format!("{}/pay", s.up.base()),
            "headers": {"Authorization": "Bearer {{vault:sensitive}}"},
            "body": {"card": "{{vault:Visa:number}}"}
        }})
    };
    let (_, resp) = fwd(&s.app, &token, both()).await;
    assert_eq!(resp["code"], "approval_pending");
    let open = s.pending();
    assert_eq!(open.len(), 1, "one approval for the whole request");
    assert_eq!(open[0].kind, ApprovalKind::CardUse);
    assert_eq!(open[0].items.len(), 1, "the card is what is asked about");
    assert_eq!(
        open[0].card.as_ref().unwrap().others,
        ["sensitive"],
        "and the other credential is named"
    );
    let id = open[0].id.clone();
    s.approve(&id).await;
    let (st, resp) = fwd(&s.app, &token, both()).await;
    assert_eq!(st, StatusCode::OK, "{resp}");
    assert!(s.up.requests()[0].contains(&s.sensitive));

    // No grant: the sensitive item alone still needs its own approval.
    let (_, listing) = admin(&s.app, "GET", "/v1/admin/approvals", None).await;
    assert_eq!(listing["grants"], json!([]));
    let alone = json!({"request": {
        "method": "GET",
        "url": format!("{}/x", s.up.base()),
        "headers": {"Authorization": "Bearer {{vault:sensitive}}"}
    }});
    let (_, resp) = fwd(&s.app, &token, alone).await;
    assert_eq!(resp["code"], "approval_pending");
    assert_eq!(s.up.hits(), 1);
    assert_ne!(
        s.pending().last().map(|p| p.kind),
        Some(ApprovalKind::CardUse)
    );
}

// ── Limits and clearing ──────────────────────────────────────────────────────

#[tokio::test]
async fn the_per_key_limits_apply_to_card_requests() {
    let s = setup(|c| c.approval.max_pending_per_key = 1).await;
    let (_, token) = s.key("agent-a", "[]").await;
    let (_, resp) = fwd(&s.app, &token, s.pay()).await;
    assert_eq!(resp["code"], "approval_pending");
    // A different request would need a second open approval.
    let (st, resp) = fwd(&s.app, &token, s.pay_at("/two")).await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS, "{resp}");
    assert_eq!(resp["code"], "approval_limit_reached");
    assert_eq!(s.up.hits(), 0);
    assert_eq!(fake(&s.state).value_reads(), 0);
    assert_eq!(
        forward_events(&s)[0]["ferrowarden"]["details"]["approval"],
        "limit_reached"
    );
    assert_eq!(
        forward_events(&s)[0]["ferrowarden"]["details"]["card_use"],
        true
    );
}

#[tokio::test]
async fn revoking_the_key_or_changing_its_policy_clears_an_approval_not_yet_used() {
    let s = setup(|_| {}).await;
    let (key_id, token) = s.key("agent-a", "[]").await;
    let (_, resp) = fwd(&s.app, &token, s.pay()).await;
    let id = resp["approval_id"].as_str().unwrap().to_string();
    s.approve(&id).await;

    // A policy change clears it: the retry is a new question.
    let (st, body) = admin(
        &s.app,
        "PATCH",
        &format!("/v1/admin/keys/{key_id}"),
        Some(r#"{"methods":["POST","GET"]}"#),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let (st, resp) = fwd(&s.app, &token, s.pay()).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{resp}");
    assert_eq!(resp["code"], "approval_pending");
    assert_eq!(s.up.hits(), 0);

    // So does a vault lock.
    let id = resp["approval_id"].as_str().unwrap().to_string();
    s.approve(&id).await;
    crate::approvals::clear_all(&s.state, crate::approvals::ClearCause::VaultLock);
    let (st, resp) = fwd(&s.app, &token, s.pay()).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{resp}");
    assert_eq!(resp["code"], "approval_pending");
    assert_eq!(s.up.hits(), 0);
}

// ── Placeholders, listing, preview ───────────────────────────────────────────

#[tokio::test]
async fn the_password_selector_and_missing_values_are_unknown_placeholders_on_a_card() {
    let s = setup(|_| {}).await;
    let (_, token) = s.key("agent-a", "[]").await;
    for placeholder in [
        "{{vault:Visa}}",
        "{{vault:Visa:password}}",
        "{{vault:Visa:username}}",
        "{{vault:Visa:totp}}",
        "{{vault:Visa:next}}",
        "{{vault:Visa:field:nothing}}",
    ] {
        let payload = json!({"request": {
            "method": "POST",
            "url": format!("{}/pay", s.up.base()),
            "body": {"x": placeholder}
        }});
        let (st, resp) = fwd(&s.app, &token, payload).await;
        assert_eq!(
            st,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{placeholder}: {resp}"
        );
        assert!(
            resp["error"]
                .as_str()
                .unwrap()
                .contains("unknown credential or field"),
            "{placeholder}"
        );
    }
    assert!(s.pending().is_empty(), "nobody was asked about these");
    assert_eq!(s.up.hits(), 0);
    assert_eq!(fake(&s.state).value_reads(), 0);
}

#[tokio::test]
async fn a_card_is_listed_with_placeholders_and_never_a_value() {
    let s = setup(|_| {}).await;
    let (_, token) = s.key("agent-a", "[]").await;
    let (st, _, list) = call(
        &s.app,
        "GET",
        "/v1/credentials?detail=true",
        &[("x-agent-key", &token)],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let visa = list
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "Visa")
        .unwrap();
    assert_eq!(visa["type"], "card");
    assert_eq!(visa["approval"], "every_use");
    assert_eq!(visa["bound_to"], json!([s.up.base()]));
    assert_eq!(visa["card"]["number"], "{{vault:Visa:number}}");
    assert_eq!(visa["card"]["code"], "{{vault:Visa:code}}");
    assert_eq!(visa["card"]["exp_month"], "{{vault:Visa:exp_month}}");
    assert_eq!(visa["card"]["exp_year"], "{{vault:Visa:exp_year}}");
    assert_eq!(visa["card"]["cardholder"], "{{vault:Visa:cardholder}}");
    assert_eq!(visa["card"]["brand"], "{{vault:Visa:brand}}");
    assert!(visa.get("placeholder").is_none(), "no password selector");
    assert!(visa.get("username").is_none());
    // Nothing else in the listing says "every_use".
    let ordinary = list
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "ordinary")
        .unwrap();
    assert!(ordinary.get("approval").is_none() && ordinary.get("card").is_none());
    let text = list.to_string();
    assert!(!text.contains(&s.number) && !has_code_token(&text, &s.code));
    assert!(
        !text.contains(&s.number[s.number.len() - 4..]),
        "not even the last four digits"
    );
    assert_eq!(fake(&s.state).value_reads(), 0);
}

#[tokio::test]
async fn the_policy_preview_says_a_card_needs_approval_on_every_use() {
    let s = setup(|_| {}).await;
    let (key_id, _) = s.key("agent-a", "[]").await;
    let body = json!({"request": {
        "method": "POST",
        "url": format!("{}/pay", s.up.base()),
        "body": {"n": "{{vault:Visa:number}}"}
    }});
    let (st, resp) = admin(
        &s.app,
        "POST",
        &format!("/v1/admin/keys/{key_id}/preview"),
        Some(&body.to_string()),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{resp}");
    let required: Vec<&serde_json::Value> = resp["approval_required"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|n| n["credential"] == "Visa" || n["credential"] == "Visa2")
        .collect();
    assert_eq!(required.len(), 2);
    for need in required {
        assert_eq!(need["reasons"], json!(["every_use"]));
    }
    let check = &resp["request_check"];
    assert_eq!(check["allowed"], true, "{resp}");
    assert_eq!(check["approval"][0]["credential"], "Visa");
    assert_eq!(check["approval"][0]["reasons"], json!(["every_use"]));
    // A preview never asks.
    assert!(s.pending().is_empty());
    assert_eq!(fake(&s.state).value_reads(), 0);
}

// ── Scrubbing ─────────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_target_that_echoes_the_card_gets_it_scrubbed_in_every_form() {
    // The target reflects the number, written the ways a careless one does,
    // and a code under a telling name.
    let number_for_echo = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let echo = number_for_echo.clone();
    let s = setup_with(
        |c| c.approval.wait_secs = 20,
        move |_path, headers| {
            let pan = headers.get("x-pan").cloned().unwrap_or_default();
            *echo.lock().unwrap() = pan.clone();
            let grouped: Vec<String> = pan
                .as_bytes()
                .chunks(4)
                .map(|c| String::from_utf8_lossy(c).to_string())
                .collect();
            let other = crate::test_values::card_number_where(16, |n| n.starts_with("5"));
            http(
                200,
                &[("X-Seen", &grouped.join("-"))],
                &json!({
                    "number": pan,
                    "spaced": grouped.join(" "),
                    "dashed": grouped.join("-"),
                    "cvv": headers.get("x-code").cloned().unwrap_or_default(),
                    "someone_else": other,
                    "id": 1_700_000_000_000_u64,
                    "status": "ok"
                })
                .to_string(),
            )
        },
    )
    .await;
    let (_, token) = s.key("agent-a", "[]").await;
    let payload = json!({"request": {
        "method": "GET",
        "url": format!("{}/me", s.up.base()),
        "headers": {"X-Pan": "{{vault:Visa:number}}", "X-Code": "{{vault:Visa:code}}"}
    }});
    let held = spawn_forward(&s, &token, payload);
    let open = s.wait_for_pending(1).await;
    s.approve(&open[0].id).await;
    let (st, resp) = held.await.unwrap();
    assert_eq!(st, StatusCode::OK, "{resp}");
    assert_eq!(*number_for_echo.lock().unwrap(), s.number, "it received it");

    let text = resp.to_string();
    assert!(!text.contains(&s.number), "the number is gone");
    assert!(!text.contains(&s.number[..8]) && !text.contains(&s.number[8..]));
    let body: serde_json::Value = serde_json::from_str(resp["body"].as_str().unwrap()).unwrap();
    assert_eq!(body["number"], "[REDACTED]");
    assert_eq!(body["spaced"], "[REDACTED]");
    assert_eq!(body["dashed"], "[REDACTED]");
    assert_eq!(body["cvv"], "[REDACTED]", "a security code, by its name");
    assert_eq!(
        body["someone_else"], "[REDACTED]",
        "a card number that is not ours, by its shape"
    );
    assert_eq!(
        body["id"], 1_700_000_000_000_u64,
        "a timestamp is left alone"
    );
    assert_eq!(body["status"], "ok");
    assert!(
        !resp["headers"].to_string().contains(&s.number[..8]),
        "the header form is scrubbed too"
    );
}

#[tokio::test]
async fn a_forward_without_a_card_is_not_given_the_card_scrub() {
    // The same shapes in a request that uses no card come back as they are.
    let pan = random_card_number();
    let sent = pan.clone();
    let s = setup_with(
        |_| {},
        move |_, _| http(200, &[], &json!({"cvv": "123", "n": sent}).to_string()),
    )
    .await;
    let (_, token) = s.key("agent-a", "[]").await;
    let payload = json!({"request": {
        "method": "GET",
        "url": format!("{}/me", s.up.base()),
        "headers": {"Authorization": "Bearer {{vault:ordinary}}"}
    }});
    let (st, resp) = fwd(&s.app, &token, payload).await;
    assert_eq!(st, StatusCode::OK, "{resp}");
    let body = resp["body"].as_str().unwrap();
    assert!(body.contains(&pan) && body.contains("123"));
    let _ = &s.plain;
}

// ── Nothing leaves ───────────────────────────────────────────────────────────

#[tokio::test]
async fn no_event_and_no_metric_carries_a_card_value() {
    let s = setup(|c| c.approval.wait_secs = 20).await;
    let (_, token) = s.key("agent-a", "[]").await;
    let held = spawn_forward(&s, &token, s.pay());
    let open = s.wait_for_pending(1).await;
    s.approve(&open[0].id).await;
    let (st, _) = held.await.unwrap();
    assert_eq!(st, StatusCode::OK);
    let (st, _) = fwd(&s.app, &token, s.pay_at("/again")).await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let all = all_events_text(&s.state);
    assert!(!all.contains(&s.number), "no event has the number");
    assert!(!has_code_token(&all, &s.code), "no event has the code");
    assert!(all.contains("Visa:number"), "labels are there");
    // Neither does an error the agent can read.
    let (_, resp) = fwd(&s.app, &token, s.pay_at("/third")).await;
    assert!(!resp.to_string().contains(&s.number));
}

#[tokio::test]
async fn the_admin_status_says_whether_cards_are_on() {
    let s = setup(|_| {}).await;
    let (st, status) = admin(&s.app, "GET", "/v1/admin/status", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(status["cards_enabled"], true);
    let (app, _) = local_app(|_| {}).await;
    let (_, status) = admin(&app, "GET", "/v1/admin/status", None).await;
    assert_eq!(status["cards_enabled"], false, "off by default");
}

#[tokio::test]
async fn the_startup_event_records_whether_cards_are_on() {
    let (_app, state) = app_with_state("");
    let e = serde_json::to_value(crate::startup_event(&state.config, 0)).unwrap();
    assert_eq!(e["ferrowarden"]["details"]["cards_enabled"], false);
    let mut config = state.config.clone();
    config.vault.allow_cards = true;
    let e = serde_json::to_value(crate::startup_event(&config, 0)).unwrap();
    assert_eq!(e["ferrowarden"]["details"]["cards_enabled"], true);
}

// ── Sessions and the wait ─────────────────────────────────────────────────────

#[tokio::test]
async fn a_request_that_uses_a_card_cannot_capture_a_session() {
    let s = setup(|_| {}).await;
    let (_, token) = s.key("agent-a", "[]").await;
    let mut payload = s.pay();
    payload["capture"] = json!([{"from": "json:/ok", "as": "after_pay"}]);
    let (st, resp) = fwd(&s.app, &token, payload).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{resp}");
    assert!(
        resp["error"].as_str().unwrap().contains("cannot capture"),
        "{resp}"
    );
    assert!(s.pending().is_empty(), "refused before anyone is asked");
    assert_eq!(s.up.hits(), 0);
    assert_eq!(fake(&s.state).value_reads(), 0);
}

#[tokio::test]
async fn a_binding_removed_while_the_approval_waits_stops_the_request_before_a_value_is_read() {
    let s = setup(|c| c.approval.wait_secs = 20).await;
    let (_, token) = s.key("agent-a", "[]").await;
    let held = spawn_forward(&s, &token, s.pay());
    let open = s.wait_for_pending(1).await;

    // The card is now bound to another host only.
    s.state.credentials.write().await.insert(
        "Visa".into(),
        vec![CredentialEntry::card("c1", &["https://elsewhere.example"])],
    );
    let (st, _) = s.approve(&open[0].id).await;
    assert_eq!(st, StatusCode::OK);

    let (st, resp) = held.await.unwrap();
    assert_eq!(st, StatusCode::FORBIDDEN, "{resp}");
    assert_eq!(s.up.hits(), 0, "nothing was sent");
    assert_eq!(fake(&s.state).value_reads(), 0, "no value was read");
}

#[tokio::test]
async fn an_item_that_became_a_card_while_a_forward_waited_is_not_sent() {
    let s = setup(|c| c.approval.wait_secs = 20).await;
    let (_, token) = s.key("agent-a", "[]").await;
    let base = s.up.base();
    // A login that needs an ordinary approval, used through its notes.
    let mut login = CredentialEntry::login("s9", &[&base]);
    login.approval_required = true;
    login.has_notes = true;
    s.state
        .credentials
        .write()
        .await
        .insert("swapped".into(), vec![login]);
    let payload = json!({"request": {
        "method": "POST",
        "url": format!("{base}/login"),
        "body": {"n": "{{vault:swapped:notes}}"}
    }});
    let held = spawn_forward(&s, &token, payload);
    let open = s.wait_for_pending(1).await;
    assert_eq!(open[0].kind, ApprovalKind::Forward);

    // While it waits, the name now holds a card (with notes): approving the
    // forward never approved a card.
    let mut card = CredentialEntry::card("c9", &[&base]);
    card.has_notes = true;
    s.state
        .credentials
        .write()
        .await
        .insert("swapped".into(), vec![card]);
    let (st, body) = s
        .decide(&open[0].id, "approve", Some(r#"{"minutes":5}"#))
        .await;
    assert_eq!(st, StatusCode::OK, "{body}");

    let (st, resp) = held.await.unwrap();
    assert_eq!(st, StatusCode::BAD_REQUEST, "{resp}");
    assert!(
        resp["error"]
            .as_str()
            .unwrap()
            .contains("payment cards changed"),
        "{resp}"
    );
    assert_eq!(s.up.hits(), 0, "nothing was sent");
    assert_eq!(fake(&s.state).value_reads(), 0, "no value was read");
}

#[tokio::test]
async fn an_approval_does_not_cover_another_card_put_under_the_same_name() {
    let s = setup(|_| {}).await;
    let (_, token) = s.key("agent-a", "[]").await;
    // Held, answered pending (wait_secs is 1), then approved.
    let (_, resp) = fwd(&s.app, &token, s.pay()).await;
    assert_eq!(resp["code"], "approval_pending");
    let id = resp["approval_id"].as_str().unwrap().to_string();
    let (st, _) = s.approve(&id).await;
    assert_eq!(st, StatusCode::OK);

    // Another card now has the name.
    let base = s.up.base();
    let first = s
        .state
        .credentials
        .write()
        .await
        .insert("Visa".into(), vec![CredentialEntry::card("c9", &[&base])])
        .unwrap();
    let vault = fake(&s.state);
    vault.set_value("c9", "number", &random_card_number());
    vault.set_value("c9", "code", &random_card_code());

    // The identical retry is a new question: the approval was for c1.
    let (st, resp) = fwd(&s.app, &token, s.pay()).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{resp}");
    assert_eq!(resp["code"], "approval_pending");
    assert_ne!(resp["approval_id"].as_str().unwrap(), id);
    assert_eq!(s.up.hits(), 0, "nothing was sent");
    assert_eq!(vault.value_reads(), 0, "no value was read");

    // The approval for c1 was not used up: with c1 back under the name, the
    // identical request goes through on it.
    s.state
        .credentials
        .write()
        .await
        .insert("Visa".into(), first);
    let (st, resp) = fwd(&s.app, &token, s.pay()).await;
    assert_eq!(st, StatusCode::OK, "{resp}");
    assert_eq!(s.requests_with_card().len(), 1);
    assert_eq!(
        forward_events(&s)[0]["ferrowarden"]["details"]["approval_id"],
        id.as_str(),
        "the approval for c1"
    );
}

#[test]
fn the_code_token_check_finds_a_code_on_its_own_and_not_inside_other_numbers() {
    let code = random_card_code();
    for (i, (text, leaked)) in [
        (format!(r#"{{"cvv":"{code}"}}"#), true),
        (format!("/pay?cvv={code}&x=1"), true),
        (code.clone(), true),
        (format!(r#"{{"duration_ms":7{code}}}"#), false),
        (format!(r#"{{"id":"a{code}b"}}"#), false),
        (format!("{code}9"), false),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(has_code_token(&text, &code), leaked, "case {i}");
    }
}

#[tokio::test]
async fn approving_a_card_use_needs_an_approvers_code() {
    let s = setup(|_| {}).await;
    let (_, token) = s.key("agent-a", "[]").await;
    let (_, resp) = fwd(&s.app, &token, s.pay()).await;
    let id = resp["approval_id"].as_str().unwrap().to_string();
    let path = format!("/v1/admin/approvals/{id}/approve");
    // The admin key alone: refused.
    for body in [None, Some("{}")] {
        let (st, j) = admin(&s.app, "POST", &path, body).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{j}");
        assert_eq!(j["code"], "approver_code_required");
    }
    let (st, j) = admin(
        &s.app,
        "POST",
        &path,
        Some(r#"{"approver":"nobody","code":"000000"}"#),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{j}");
    assert_eq!(j["code"], "approver_code_invalid");
    assert_eq!(s.pending().len(), 1, "still open");
    // With a code (the helper makes an approver and its code) it goes through.
    let (st, j) = s.decide(&id, "approve", None).await;
    assert_eq!(st, StatusCode::OK, "{j}");
}

// ── What the approver is shown ────────────────────────────────────────────────

#[tokio::test]
async fn the_approver_gets_the_whole_request_and_no_event_holds_its_headers_or_body() {
    let s = setup(|_| {}).await;
    let (_, token) = s.key("agent-a", "[]").await;
    let mut pay = s.pay();
    pay["request"]["headers"]["X-Order"] = json!("HEADER_MARK");
    pay["request"]["body"]["note"] = json!("BODY_MARK");
    let (st, resp) = fwd(&s.app, &token, pay).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{resp}");
    assert!(!resp.to_string().contains("BODY_MARK"), "not echoed");

    let (st, _, list) = call(
        &s.app,
        "GET",
        "/v1/admin/approvals",
        &[("x-admin-key", ADMIN_KEY)],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let request = &list["pending"][0]["request"];
    assert_eq!(
        request["headers"],
        json!([{ "name": "X-Order", "value": "HEADER_MARK" }])
    );
    let body = request["body"]["text"].as_str().unwrap();
    assert!(body.contains("BODY_MARK") && body.contains("{{vault:Visa:number}}"));
    assert_eq!(request["body"]["cut"], false);
    assert!(request["url"]["text"].as_str().unwrap().ends_with("/pay"));
    assert_eq!(request["capture"], json!([]));

    let asked = events_of(&s.state, "approval_requested");
    assert_eq!(asked.len(), 1);
    for action in ["approval_requested", "forward"] {
        for event in events_of(&s.state, action) {
            let text = event.to_string();
            assert!(!text.contains("HEADER_MARK") && !text.contains("BODY_MARK"));
        }
    }
}
