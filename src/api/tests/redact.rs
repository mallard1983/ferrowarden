//! Redaction rules (#101) through the real router: a forward that uses an item
//! with `ferrowarden_redact` gets what the rules name taken out of its
//! response, body and headers, also when the item was only used to capture the
//! session the request sends. The vault is the in-memory fake; every value
//! and every secret-shaped text is made when a test runs.

use super::*;
use crate::redact::ItemRedact;
use crate::test_values::random_secret;
use crate::vault::fake::FakeVault;

fn fake(state: &AppState) -> &FakeVault {
    match &*state.vault {
        crate::vault::ActiveVault::Fake(f) => f,
        _ => unreachable!("the test state uses the fake vault"),
    }
}

/// What the upstream hands out that Ferrowarden never saw.
struct Unknown {
    /// The value of the member `initCode`, which the rules name.
    member: String,
    /// The text of a header and of the body that the pattern matches.
    token: String,
    /// The ticket of the login.
    ticket: String,
}

struct S {
    app: Router,
    state: Arc<AppState>,
    up: Upstream,
    token: String,
    unknown: Arc<Unknown>,
}

/// The rules of `ruled`: a member name and a pattern.
const RULES: &str = r#"{"json_fields":["initCode"],"patterns":["tok_[0-9a-f]{32}"]}"#;

async fn setup() -> S {
    let unknown = Arc::new(Unknown {
        member: random_secret(),
        token: format!("tok_{}", random_secret()),
        ticket: random_secret(),
    });
    let u = unknown.clone();
    let up = upstream(move |path, _| {
        let route = path.split('?').next().unwrap_or("/");
        let echo = [("X-Echo", u.token.as_str())];
        match route {
            "/login" => http(200, &echo, &format!(r#"{{"ticket":"{}"}}"#, u.ticket)),
            // The member twice, once deeper, a number, and the token in text.
            "/init" => http(
                200,
                &echo,
                &format!(
                    r#"{{"initCode":"{m}","list":[{{"initCode":"{m}"}}],"initCode":7,"note":"see {t}"}}"#,
                    m = u.member,
                    t = u.token
                ),
            ),
            _ => http(200, &echo, r#"{"ok":true}"#),
        }
    })
    .await;
    let (app, state) = local_app(|_| {}).await;
    let base = up.base();
    {
        let mut creds = state.credentials.write().await;
        for (name, redact) in [
            ("ruled", ItemRedact::parse(RULES)),
            ("plain", ItemRedact::Absent),
            ("broken", ItemRedact::Invalid),
        ] {
            let mut e = CredentialEntry::login(&format!("id_{name}"), &[&base]);
            e.redact = redact;
            creds.insert(name.to_string(), vec![e]);
        }
        fake(&state).show(&creds);
    }
    for name in ["ruled", "plain", "broken"] {
        fake(&state).set_password(&format!("id_{name}"), &random_secret());
    }
    let (_, token) = make_agent(&app, "agent-a").await;
    S {
        app,
        state,
        up,
        token,
        unknown,
    }
}

impl S {
    fn init(&self, item: &str) -> serde_json::Value {
        json!({"request": {
            "method": "GET",
            "url": format!("{}/init", self.up.base()),
            "headers": {"Authorization": format!("Bearer {{{{vault:{item}}}}}")}
        }})
    }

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
    fn init_with_session(&self) -> serde_json::Value {
        json!({"request": {
            "method": "GET",
            "url": format!("{}/init", self.up.base()),
            "headers": {"Cookie": "PVEAuthCookie={{session:pve_ticket}}"}
        }})
    }

    async fn send(&self, payload: serde_json::Value) -> (StatusCode, serde_json::Value) {
        fwd(&self.app, &self.token, payload).await
    }

    async fn edit_item(&self, name: &str, f: impl FnOnce(&mut CredentialEntry)) {
        let mut creds = self.state.credentials.write().await;
        f(&mut creds.get_mut(name).unwrap()[0]);
        fake(&self.state).show(&creds);
    }

    /// The `redact_rules` of the latest forward event.
    fn redact_rules(&self) -> serde_json::Value {
        let events = events_of(&self.state, "forward");
        events.first().unwrap()["ferrowarden"]["details"]["redact_rules"].clone()
    }
}

/// Neither the unknown member value nor the token is in `resp`.
fn assert_redacted(s: &S, resp: &serde_json::Value) {
    let text = resp.to_string();
    assert!(!text.contains(&s.unknown.member), "a member value is left");
    assert!(!text.contains(&s.unknown.token), "a token is left");
    assert_eq!(resp["headers"]["x-echo"], "[REDACTED]", "{resp}");
}

#[tokio::test]
async fn a_forward_that_uses_an_item_with_rules_gets_its_response_redacted() {
    let s = setup().await;
    let (st, resp) = s.send(s.init("ruled")).await;
    assert_eq!(st, StatusCode::OK, "{resp}");
    assert_redacted(&s, &resp);
    // Every member of that name, at any depth, whatever its type, and the
    // token in the text: the rest is left as it was.
    assert_eq!(
        resp["body"],
        r#"{"initCode":"[REDACTED]","list":[{"initCode":"[REDACTED]"}],"initCode":"[REDACTED]","note":"see [REDACTED]"}"#
    );
    // The event says how many rules applied, not what they were.
    assert_eq!(s.redact_rules(), 2);
    let events = events_of(&s.state, "forward").first().unwrap().to_string();
    assert!(
        !events.contains("initCode") && !events.contains("tok_"),
        "{events}"
    );
}

#[tokio::test]
async fn a_forward_with_no_rules_is_not_redacted() {
    let s = setup().await;
    let (st, resp) = s.send(s.init("plain")).await;
    assert_eq!(st, StatusCode::OK, "{resp}");
    assert!(resp["body"].as_str().unwrap().contains(&s.unknown.member));
    assert_eq!(resp["headers"]["x-echo"], s.unknown.token.as_str());
    assert!(s.redact_rules().is_null());
}

#[tokio::test]
async fn the_rules_of_every_item_the_request_uses_all_apply() {
    let s = setup().await;
    s.edit_item("plain", |e| {
        e.redact = ItemRedact::parse(r#"{"json_fields":["list"]}"#);
    })
    .await;
    let both = json!({"request": {
        "method": "GET",
        "url": format!("{}/init", s.up.base()),
        "headers": {"A": "{{vault:ruled}}", "B": "{{vault:plain}}"}
    }});
    let (st, resp) = s.send(both).await;
    assert_eq!(st, StatusCode::OK, "{resp}");
    assert_redacted(&s, &resp);
    assert!(resp["body"]
        .as_str()
        .unwrap()
        .contains(r#""list":"[REDACTED]""#));
    assert_eq!(s.redact_rules(), 3);
}

#[tokio::test]
async fn a_session_captured_with_an_item_with_rules_is_redacted_when_used_alone() {
    let s = setup().await;
    let (st, body) = s.send(s.login("ruled")).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["captures"][0]["status"], "captured", "{body}");
    // The login's own answer was redacted too.
    assert_eq!(body["headers"]["x-echo"], "[REDACTED]", "{body}");
    // The request that sends the session names no item: the rules come with
    // the credentials the session was captured with.
    let (st, resp) = s.send(s.init_with_session()).await;
    assert_eq!(st, StatusCode::OK, "{resp}");
    assert_redacted(&s, &resp);
    assert_eq!(s.redact_rules(), 2);
    // A session captured with an item that has none is not redacted.
    let (st, body) = s.send(s.login("plain")).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let (st, resp) = s.send(s.init_with_session()).await;
    assert_eq!(st, StatusCode::OK, "{resp}");
    assert!(resp["body"].as_str().unwrap().contains(&s.unknown.member));
}

#[tokio::test]
async fn an_item_whose_rules_cannot_be_used_is_refused_before_anything_is_fetched_or_sent() {
    let s = setup().await;
    let (st, resp) = s.send(s.init("broken")).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{resp}");
    assert_eq!(resp["code"], "credential_redact_invalid", "{resp}");
    let msg = resp["error"].as_str().unwrap();
    assert!(msg.contains("credential broken"), "{msg}");
    assert_eq!(fake(&s.state).value_reads(), 0, "nothing was fetched");
    assert_eq!(s.up.hits(), 0, "nothing was sent");
    let ev = events_of(&s.state, "forward");
    assert_eq!(ev[0]["event"]["reason"], "credential_redact_invalid");
    // The same through a session captured with the item before its field was
    // broken: refused, nothing sent.
    let (st, body) = s.send(s.login("plain")).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let hits = s.up.hits();
    s.edit_item("plain", |e| e.redact = ItemRedact::Invalid)
        .await;
    let (st, resp) = s.send(s.init_with_session()).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{resp}");
    assert_eq!(resp["code"], "credential_redact_invalid", "{resp}");
    assert_eq!(s.up.hits(), hits, "nothing was sent");
}

#[tokio::test]
async fn rules_that_changed_in_the_vault_since_the_map_was_read_refuse_the_request() {
    let s = setup().await;
    // The vault gets rules for `plain` between the check and the read: the
    // value is not released under the old reading, and the request is refused
    // as any change of an item's settings is.
    // The fake serves what it lists: change what it lists, not the map.
    {
        let creds = s.state.credentials.read().await;
        let mut shown = creds.clone();
        shown.get_mut("plain").unwrap()[0].redact = ItemRedact::parse(RULES);
        fake(&s.state).show(&shown);
    }
    let (st, resp) = s.send(s.init("plain")).await;
    assert_eq!(st, StatusCode::CONFLICT, "{resp}");
    assert_eq!(s.up.hits(), 0, "nothing was sent");
}

#[tokio::test]
async fn a_session_whose_captured_with_item_is_gone_is_not_sent() {
    let s = setup().await;
    let (st, body) = s.send(s.login("ruled")).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let hits = s.up.hits();
    // The item is removed from the credential map after the capture: what
    // its rules would remove from the answer is no longer known.
    {
        let mut creds = s.state.credentials.write().await;
        creds.remove("ruled");
        fake(&s.state).show(&creds);
    }
    let (st, resp) = s.send(s.init_with_session()).await;
    assert_ne!(st, StatusCode::OK, "{resp}");
    assert_eq!(s.up.hits(), hits, "nothing was sent");
}

#[tokio::test]
async fn rules_added_to_a_direct_item_while_its_value_is_fetched_apply() {
    let s = setup().await;
    // The map gets rules for `plain` after the request was planned, while
    // its value is read: the answer is redacted with them.
    let state = s.state.clone();
    fake(&s.state).on_next_read(move || {
        let mut creds = state.credentials.try_write().unwrap();
        creds.get_mut("plain").unwrap()[0].redact = ItemRedact::parse(RULES);
    });
    let (st, resp) = s.send(s.init("plain")).await;
    assert_eq!(st, StatusCode::OK, "{resp}");
    assert_redacted(&s, &resp);
    // An item that is gone from the map at the last look is not sent.
    let state = s.state.clone();
    fake(&s.state).on_next_read(move || {
        state.credentials.try_write().unwrap().remove("plain");
    });
    let hits = s.up.hits();
    let (st, resp) = s.send(s.init("plain")).await;
    assert_eq!(st, StatusCode::CONFLICT, "{resp}");
    assert_eq!(resp["code"], "credential_changed", "{resp}");
    assert_eq!(s.up.hits(), hits, "nothing was sent");
}
