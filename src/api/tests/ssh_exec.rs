//! `POST /v1/ssh/exec` through the real router. The endpoint refuses every
//! request until the rule engine (#19), the hard gate (#97) and the wrapper
//! (#98) exist: these tests pin the order of the checks before that refusal,
//! the refusal itself, and the event of each, and show that no secret is read
//! and no connection is made on the way.

use super::*;
use crate::test_values::random_secret;
use crate::vault::fake::FakeVault;
use crate::vault::model::CredentialEntry;
use russh::keys::{Algorithm, PrivateKey};

const PATH: &str = "/v1/ssh/exec";
const KEY_ITEM: &str = "docker1_ssh";

fn fake(state: &AppState) -> &FakeVault {
    match &*state.vault {
        crate::vault::ActiveVault::Fake(f) => f,
        _ => unreachable!("the test state uses the fake vault"),
    }
}

struct Setup {
    app: Router,
    state: Arc<AppState>,
    token: String,
}

/// A router with an SSH key item `docker1_ssh`, a login item `registry_token`
/// whose value the fake vault would give, a target `docker1-ro` that uses the
/// key, and an agent key that may use everything.
async fn setup() -> Setup {
    let (app, state) = local_app(|_| {}).await;
    let (_, token) = make_agent(&app, "agent-a").await;
    {
        let mut creds = state.credentials.write().await;
        creds.insert(KEY_ITEM.into(), vec![CredentialEntry::ssh_key("k1")]);
        creds.insert(
            "registry_token".into(),
            vec![CredentialEntry::login("r1", &["https://registry.lab"])],
        );
    }
    // Were either asked for, the fake would count it.
    fake(&state).set_password("r1", &random_secret());
    let pin = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let body = json!({
        "name": "docker1-ro",
        "host": "docker1.lab",
        "user": "agent-ro",
        "key": KEY_ITEM,
        "host_keys": [pin.public_key().to_openssh().unwrap()],
    });
    let (status, made) = admin(
        &app,
        "POST",
        "/v1/admin/ssh/targets",
        Some(&body.to_string()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{made}");
    Setup { app, state, token }
}

async fn exec(s: &Setup, payload: serde_json::Value) -> (StatusCode, serde_json::Value) {
    exec_as(&s.app, &s.token, payload).await
}

async fn exec_as(
    app: &Router,
    token: &str,
    payload: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let (status, _, body) = call(
        app,
        "POST",
        PATH,
        &[("x-agent-key", token)],
        Some(&payload.to_string()),
    )
    .await;
    (status, body)
}

fn valid() -> serde_json::Value {
    json!({ "target": "docker1-ro", "argv": ["docker", "ps"] })
}

fn one_event(state: &AppState) -> serde_json::Value {
    let mut events = events_of(state, "ssh_exec");
    assert_eq!(events.len(), 1, "one ssh_exec event: {events:?}");
    events.remove(0)
}

/// Nothing was read from the vault (no value, and not the SSH key either).
fn assert_vault_untouched(s: &Setup) {
    assert_eq!(fake(&s.state).value_reads(), 0, "a value was read");
    assert_eq!(fake(&s.state).ssh_key_reads(), 0, "the SSH key was read");
}

// ── Who may call, and what the body may be ────────────────────────────────────

#[tokio::test]
async fn it_needs_an_agent_key_before_it_looks_at_the_body() {
    let s = setup().await;
    for (headers, body) in [
        (vec![], valid().to_string()),
        (vec![], "{not json".to_string()),
        (vec![("x-agent-key", "wrong")], valid().to_string()),
        (vec![("x-admin-key", ADMIN_KEY)], valid().to_string()),
    ] {
        let (status, _, j) = call(&s.app, "POST", PATH, &headers, Some(&body)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(j["error"], "Missing or invalid agent API key");
    }
    assert!(events_of(&s.state, "ssh_exec").is_empty());
    assert!(events_of(&s.state, "request_rejected").is_empty());
    assert!(!events_of(&s.state, "agent_auth").is_empty());
}

#[tokio::test]
async fn a_body_that_is_not_strict_json_is_a_rejected_request_and_not_a_command() {
    let s = setup().await;
    for body in [
        json!({ "target": "docker1-ro" }),
        json!({ "argv": ["ls"] }),
        json!({ "target": "docker1-ro", "argv": "ls" }),
        json!({ "target": "docker1-ro", "argv": ["ls"], "env": {"A": "b"} }),
        json!({ "target": "docker1-ro", "argv": ["ls"], "stdin": null }),
        json!({ "target": "docker1-ro", "argv": ["ls"], "timeout_secs": null }),
        json!({ "target": "docker1-ro", "argv": ["ls"], "timeout_secs": -1 }),
        json!({ "target": "docker1-ro", "argv": ["ls"], "timeout_secs": "9" }),
    ] {
        let (status, j) = exec(&s, body.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {j}");
    }
    // A duplicate member, and a body that is not JSON at all.
    for raw in [r#"{"target":"a","target":"b","argv":["ls"]}"#, "not json"] {
        let (status, _, _) = call(
            &s.app,
            "POST",
            PATH,
            &[("x-agent-key", &s.token)],
            Some(raw),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{raw}");
    }
    assert!(events_of(&s.state, "ssh_exec").is_empty());
    assert_eq!(events_of(&s.state, "request_rejected").len(), 10);
    assert_vault_untouched(&s);
}

// ── The command ───────────────────────────────────────────────────────────────

#[tokio::test]
async fn every_command_that_is_not_one_is_refused_with_its_own_event() {
    let s = setup().await;
    let many: Vec<String> = (0..1025).map(|_| "a".to_string()).collect();
    let big = vec!["x".repeat(100 * 1024); 3];
    let cases = [
        ("no program", json!({ "target": "docker1-ro", "argv": [] })),
        (
            "empty program",
            json!({ "target": "docker1-ro", "argv": [""] }),
        ),
        (
            "NUL",
            json!({ "target": "docker1-ro", "argv": ["ls", "a\u{0}b"] }),
        ),
        ("too many", json!({ "target": "docker1-ro", "argv": many })),
        ("too big", json!({ "target": "docker1-ro", "argv": big })),
        (
            "stdin too big",
            json!({ "target": "docker1-ro", "argv": ["cat"], "stdin": "s".repeat(1024 * 1024 + 1) }),
        ),
        (
            "no time",
            json!({ "target": "docker1-ro", "argv": ["ls"], "timeout_secs": 0 }),
        ),
        (
            "too long",
            json!({ "target": "docker1-ro", "argv": ["ls"], "timeout_secs": 3601 }),
        ),
    ];
    let n = cases.len();
    for (what, body) in cases {
        let (status, j) = exec(&s, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{what}: {j}");
        assert!(
            j["error"].as_str().unwrap().starts_with("Invalid request"),
            "{what}: {j}"
        );
    }
    let events = events_of(&s.state, "ssh_exec");
    assert_eq!(events.len(), n);
    for e in &events {
        assert_eq!(e["event"]["outcome"], "failure");
        assert_eq!(e["event"]["reason"], "invalid_request");
        assert_eq!(e["http"]["response"]["status_code"], 400);
    }
    // The limits are inclusive.
    for ok in [
        json!({ "target": "docker1-ro", "argv": ["ls"], "timeout_secs": 1 }),
        json!({ "target": "docker1-ro", "argv": ["ls"], "timeout_secs": 3600 }),
        json!({ "target": "docker1-ro", "argv": vec!["a"; 1024] }),
    ] {
        let (status, j) = exec(&s, ok).await;
        assert_eq!(status, StatusCode::NOT_IMPLEMENTED, "{j}");
    }
    assert_vault_untouched(&s);
}

#[tokio::test]
async fn a_placeholder_in_argv_is_refused_with_422_and_nothing_is_fetched() {
    let s = setup().await;
    for arg in [
        "{{vault:registry_token}}",
        "--password={{vault:registry_token}}",
        "{{vault:registry_token:username}}",
        "{{vault:'a b':field:'c d'}}",
        "{{vault:",
        "{{session:login}}",
        "x{{vault:docker1_ssh}}y",
    ] {
        let (status, j) = exec(
            &s,
            json!({ "target": "docker1-ro", "argv": ["login", arg] }),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{arg}: {j}");
        assert_eq!(j["code"], "ssh_placeholder_in_argv", "{arg}");
        assert!(!j["error"].as_str().unwrap().contains("registry_token"));
    }
    // The first argument is checked too, and the refusal does not wait for a
    // target that exists.
    let (status, j) = exec(
        &s,
        json!({ "target": "nope", "argv": ["{{vault:registry_token}}"] }),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{j}");
    let events = events_of(&s.state, "ssh_exec");
    assert_eq!(events.len(), 8);
    for e in &events {
        assert_eq!(e["event"]["reason"], "invalid_request");
        assert_eq!(e["http"]["response"]["status_code"], 422);
        // A placeholder is a name, not a value, and it was not used.
        assert!(e["ferrowarden"].get("credentials").is_none());
    }
    assert_vault_untouched(&s);
}

#[tokio::test]
async fn stdin_placeholders_are_checked_for_form_but_not_fetched() {
    let s = setup().await;
    for stdin in ["{{vault:", "{{vault:}}", "{{vault:a:b:c:d}}"] {
        let (status, j) = exec(
            &s,
            json!({ "target": "docker1-ro", "argv": ["cat"], "stdin": stdin }),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{stdin}: {j}");
    }
    // Sessions belong to HTTP origins.
    let (status, j) = exec(
        &s,
        json!({ "target": "docker1-ro", "argv": ["cat"], "stdin": "{{session:login}}" }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{j}");
    // A well-formed one for a credential that exists is not fetched either.
    let (status, j) = exec(
        &s,
        json!({ "target": "docker1-ro", "argv": ["cat"], "stdin": "{{vault:registry_token}}\n" }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED, "{j}");
    assert_vault_untouched(&s);
}

// ── The target and the key's policy ───────────────────────────────────────────

#[tokio::test]
async fn an_unknown_target_is_404() {
    let s = setup().await;
    for name in ["nope", "DOCKER1-RO-X", "../x", ""] {
        let (status, j) = exec(&s, json!({ "target": name, "argv": ["ls"] })).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{name}: {j}");
        assert_eq!(j["code"], "ssh_target_not_found");
    }
    let events = events_of(&s.state, "ssh_exec");
    assert_eq!(events.len(), 4);
    for e in &events {
        assert_eq!(e["event"]["reason"], "ssh_target_not_found");
        // What was typed does not reach the event unless it is a name.
        let target = e["ferrowarden"]["details"]["target"].as_str().unwrap();
        assert!(
            ["nope", "invalid", "DOCKER1-RO-X"].contains(&target),
            "{target}"
        );
    }
    assert_vault_untouched(&s);
}

#[tokio::test]
async fn a_key_whose_policy_does_not_cover_the_ssh_key_item_is_refused_like_a_forward() {
    let s = setup().await;
    let (_, narrow) = make_agent_with(&s.app, "narrow", r#"["registry_*"]"#, r#"["GET"]"#).await;
    let (status, j) = exec_as(&s.app, &narrow, valid()).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{j}");
    let message = j["error"].as_str().unwrap();
    // It names the target the agent sent, not the vault item it did not.
    assert!(
        message.contains("docker1-ro") && !message.contains(KEY_ITEM),
        "{message}"
    );

    // A key that covers the SSH key but not a credential in stdin.
    let (_, partial) = make_agent_with(&s.app, "partial", r#"["docker1_*"]"#, r#"["GET"]"#).await;
    let (status, j) = exec_as(
        &s.app,
        &partial,
        json!({ "target": "docker1-ro", "argv": ["login"], "stdin": "{{vault:registry_token}}" }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{j}");
    assert!(j["error"].as_str().unwrap().contains("registry_token"));

    let events = events_of(&s.state, "ssh_exec");
    assert_eq!(events.len(), 2);
    for e in &events {
        assert_eq!(e["event"]["reason"], "credential_out_of_scope");
        assert_eq!(e["event"]["type"], json!(["access", "denied"]));
    }
    // The operator's event names the key item the agent was refused.
    assert_eq!(events[1]["ferrowarden"]["credentials"], json!([KEY_ITEM]));
    assert_vault_untouched(&s);
}

// ── The refusal ───────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_valid_request_is_refused_with_ssh_not_available_and_recorded() {
    let s = setup().await;
    let stdin_marker = random_secret();
    let (status, headers, j) = call(
        &s.app,
        "POST",
        PATH,
        &[("x-agent-key", &s.token)],
        Some(
            &json!({
                "target": "docker1-ro",
                "argv": ["docker", "login", "--password-stdin"],
                "stdin": format!("{{{{vault:registry_token}}}}\n{stdin_marker}"),
                "timeout_secs": 30,
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
    assert_eq!(j["code"], "ssh_not_available");
    assert!(j["error"].as_str().unwrap().contains("not available yet"));
    assert!(headers.contains_key("x-request-id"));

    let e = one_event(&s.state);
    assert_eq!(e["event"]["action"], "ssh_exec");
    assert_eq!(e["event"]["category"], json!(["process"]));
    assert_eq!(e["event"]["type"], json!(["access", "denied"]));
    assert_eq!(e["event"]["outcome"], "failure");
    assert_eq!(e["event"]["reason"], "ssh_not_available");
    assert_eq!(e["http"]["response"]["status_code"], 501);
    assert_eq!(e["ferrowarden"]["key"]["name"], "agent-a");
    assert_eq!(
        e["ferrowarden"]["request_id"],
        headers["x-request-id"].to_str().unwrap()
    );
    assert_eq!(
        e["ferrowarden"]["credentials"],
        json!([KEY_ITEM, "registry_token"]),
        "the key item, then the names in stdin"
    );
    let d = &e["ferrowarden"]["details"];
    assert_eq!(d["target"], "docker1-ro");
    assert_eq!(d["argv"], json!(["docker", "login", "--password-stdin"]));
    assert_eq!(d["timeout_secs"], 30);
    // A refusal ran nothing: none of what a run adds.
    for member in [
        "exit_code",
        "bytes_in",
        "bytes_out",
        "timed_out",
        "ended_cleanly",
    ] {
        assert!(d.get(member).is_none(), "{member}");
    }
    assert!(e["event"]["duration"].is_u64());
    // Never stdin, in any event.
    assert!(!all_events_text(&s.state).contains(&stdin_marker));

    // Nothing was fetched, and the vault was not asked for the SSH key.
    assert_vault_untouched(&s);
}

#[tokio::test]
async fn the_refusal_does_not_depend_on_the_key_the_target_or_the_command() {
    let s = setup().await;
    let (_, other) = make_agent(&s.app, "agent-b").await;
    let mut n = 0;
    for token in [&s.token, &other] {
        for argv in [
            json!(["true"]),
            json!(["terraform", "plan"]),
            json!(["/bin/sh", "-c", "id"]),
        ] {
            let (status, j) = exec_as(
                &s.app,
                token,
                json!({ "target": "docker1-ro", "argv": argv }),
            )
            .await;
            assert_eq!(status, StatusCode::NOT_IMPLEMENTED, "{j}");
            assert_eq!(j["code"], "ssh_not_available");
            n += 1;
        }
    }
    assert_eq!(events_of(&s.state, "ssh_exec").len(), n);
    assert_vault_untouched(&s);
}

#[tokio::test]
async fn a_locked_vault_changes_nothing_because_nothing_is_read() {
    let s = setup().await;
    s.state.set_locked("vault_locked").await;
    let (status, j) = exec(&s, valid()).await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED, "{j}");
    assert_eq!(j["code"], "ssh_not_available");
}

#[tokio::test]
async fn the_default_timeout_and_a_long_command_are_recorded_cut() {
    let s = setup().await;
    let argv: Vec<String> = (0..100)
        .map(|i| format!("{i}-{}", "y".repeat(300)))
        .collect();
    let (status, _) = exec(&s, json!({ "target": "docker1-ro", "argv": argv })).await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
    let e = one_event(&s.state);
    let d = &e["ferrowarden"]["details"];
    assert_eq!(d["timeout_secs"], 120);
    assert_eq!(d["argv"].as_array().unwrap().len(), 64);
    assert_eq!(d["argv_truncated"], true);
    assert!(d["argv"][0].as_str().unwrap().chars().count() <= 256);
}

// A literal secret in argv is not something Ferrowarden can know about, but
// the shapes the HTTP path scrubs from responses are redacted in the event.
#[tokio::test]
async fn a_credential_shaped_argument_is_redacted_in_the_event() {
    let s = setup().await;
    let token = random_secret();
    let (status, _) = exec(
        &s,
        json!({
            "target": "docker1-ro",
            "argv": [
                "curl",
                "-H",
                format!("Authorization: Bearer {token}"),
                format!("https://user:{token}@registry.lab/v2/"),
                "https://registry.lab/v2/",
            ],
        }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
    let e = one_event(&s.state);
    let argv = &e["ferrowarden"]["details"]["argv"];
    assert_eq!(argv[2], "Authorization: Bearer [REDACTED]");
    assert_eq!(argv[3], "https://[REDACTED]@registry.lab/v2/");
    // The rest is as sent.
    assert_eq!(argv[0], "curl");
    assert_eq!(argv[4], "https://registry.lab/v2/");
    assert!(e["ferrowarden"]["details"].get("argv_truncated").is_none());
    assert!(!all_events_text(&s.state).contains(&token));
}

// The redaction runs before the cut, so a token that straddles the 256
// character limit does not leave its first half in the event.
#[tokio::test]
async fn a_token_cut_by_the_length_limit_is_redacted_before_the_cut() {
    let s = setup().await;
    let token = random_secret();
    let arg = format!("Bearer {token}{}", "z".repeat(300));
    let (status, _) = exec(&s, json!({ "target": "docker1-ro", "argv": ["x", arg] })).await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
    let e = one_event(&s.state);
    assert_eq!(e["ferrowarden"]["details"]["argv"][1], "Bearer [REDACTED]");
    assert!(!all_events_text(&s.state).contains(&token));
}

// An argument cut to the length limit is as incomplete as an argument left
// out, so the event says so; one at the limit is whole.
#[tokio::test]
async fn an_argument_cut_to_the_length_limit_sets_argv_truncated() {
    let s = setup().await;
    let (status, _) = exec(
        &s,
        json!({ "target": "docker1-ro", "argv": ["ls", "a".repeat(257)] }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
    let d = one_event(&s.state)["ferrowarden"]["details"].clone();
    assert_eq!(d["argv"][1].as_str().unwrap().len(), 256);
    assert_eq!(d["argv_truncated"], true);

    let s = setup().await;
    let (status, _) = exec(
        &s,
        json!({ "target": "docker1-ro", "argv": ["ls", "a".repeat(256)] }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
    let d = one_event(&s.state)["ferrowarden"]["details"].clone();
    assert_eq!(d["argv"][1].as_str().unwrap().len(), 256);
    assert!(d.get("argv_truncated").is_none());
}

// Many placeholders in stdin: the event lists the key item first, then the
// names in the order they appear, capped at the event's label limit; the
// request is still judged on every one of them, not only the recorded ones.
#[tokio::test]
async fn many_placeholders_are_listed_in_order_up_to_the_event_limit_and_all_checked() {
    let s = setup().await;
    let stdin: String = (0..100)
        .map(|i| format!("{{{{vault:item_{i:03}}}}}"))
        .collect();
    let (status, _) = exec(
        &s,
        json!({ "target": "docker1-ro", "argv": ["cat"], "stdin": stdin }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
    let e = one_event(&s.state);
    let listed = e["ferrowarden"]["credentials"].as_array().unwrap();
    assert_eq!(listed.len(), 64);
    assert_eq!(listed[0], KEY_ITEM);
    assert_eq!(listed[1], "item_000");

    // A key that may use only item_00x is refused on item_099, which
    // the event does not list.
    let (_, narrow) = make_agent_with(
        &s.app,
        "narrow",
        r#"["docker1_*","item_00*"]"#,
        r#"["GET"]"#,
    )
    .await;
    let (status, j) = exec_as(
        &s.app,
        &narrow,
        json!({ "target": "docker1-ro", "argv": ["cat"], "stdin": "{{vault:item_001}}{{vault:item_099}}" }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{j}");
    assert!(j["error"].as_str().unwrap().contains("item_099"));
}

#[tokio::test]
async fn every_refusal_answer_carries_the_documented_status_and_code() {
    let s = setup().await;
    let cases = [
        (json!({ "target": "docker1-ro", "argv": [] }), 400, None),
        (
            json!({ "target": "docker1-ro", "argv": ["{{vault:x}}"] }),
            422,
            Some("ssh_placeholder_in_argv"),
        ),
        (
            json!({ "target": "nope", "argv": ["ls"] }),
            404,
            Some("ssh_target_not_found"),
        ),
        (valid(), 501, Some("ssh_not_available")),
    ];
    for (body, status, code) in cases {
        let (got, j) = exec(&s, body.clone()).await;
        assert_eq!(got.as_u16(), status, "{body}: {j}");
        match code {
            Some(code) => assert_eq!(j["code"], code, "{body}"),
            None => assert!(j.get("code").is_none(), "{body}"),
        }
    }
}
