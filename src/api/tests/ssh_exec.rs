//! `POST /v1/ssh/exec` through the real router. The endpoint runs nothing
//! until the hard gate (#97) and the wrapper (#98) exist: a command the rules
//! refuse gets its own answer, and one a rule allows still gets
//! `ssh_not_available`. These tests pin the order of the checks before that,
//! the answers, and the event of each, and show that no secret is read, no
//! connection is made and no text of argv reaches an event on the way. They
//! also pin what a match adds: the credentials of the rule's profile, and the
//! approval decision, which is recorded and never acted on yet.

use super::*;
use crate::test_values::random_secret;
use crate::vault::fake::FakeVault;
use crate::vault::model::CredentialEntry;
use russh::keys::{Algorithm, PrivateKey};

const PATH: &str = "/v1/ssh/exec";
const KEY_ITEM: &str = "docker1_ssh";
/// The key item of the write target: it carries `ferrowarden_approval`.
const WRITE_KEY_ITEM: &str = "docker1_ssh_rw";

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
/// key (rules for the commands the tests send, profiles for some of them, and
/// one protected path pattern), a write target `docker1-rw` whose key item
/// carries `ferrowarden_approval`, and an agent key that may use everything.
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
        let mut write_key = CredentialEntry::ssh_key("k2");
        write_key.approval_required = true;
        creds.insert(WRITE_KEY_ITEM.into(), vec![write_key]);
        // Items the profiles use: two that are free, one that is held.
        for (name, id, held) in [
            ("vault_ro", "v1", false),
            ("vault_ro2", "v2", false),
            ("vault_rw", "v3", true),
        ] {
            let mut entry = CredentialEntry::login(id, &["https://vault.lab"]);
            entry.approval_required = held;
            creds.insert(name.into(), vec![entry]);
        }
        let mut held_stdin = CredentialEntry::login("r2", &["https://registry.lab"]);
        held_stdin.approval_required = true;
        creds.insert("registry_rw".into(), vec![held_stdin]);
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
        "rules": [
            { "allow": "docker **", "stdin": true },
            { "allow": "cat **", "stdin": true },
            { "allow": "ls **", "kind": "read" },
            { "allow": "mysql **" },
            { "allow": "true" },
            { "allow": "terraform plan" },
            // Profiles: a read rule with a free item, a write rule, a read
            // rule with a held item, one with two items (one repeated), and
            // one whose item the vault does not hold.
            { "allow": "tf plan", "kind": "read", "profile": "free" },
            { "allow": "tf apply", "profile": "free" },
            { "allow": "tf show", "kind": "read", "profile": "held" },
            { "allow": "tf two", "kind": "read", "profile": "two" },
            { "allow": "tf ghost", "kind": "read", "profile": "ghost" },
            { "allow": "tf bare", "kind": "read", "profile": "bare" },
            { "allow": "tf in", "kind": "read", "stdin": true },
        ],
        "profiles": {
            "free": {
                "env": { "VAULT_TOKEN": "{{vault:vault_ro}}", "TF_IN_AUTOMATION": "1" },
                "cwd": "/srv/iac",
                "pin_env": { "set": { "TF_LOG": "" }, "unset": ["TF_VAR_x"] },
            },
            "held": { "env": { "VAULT_TOKEN": "{{vault:vault_rw}}" } },
            "two": {
                "env": {
                    "A": "{{vault:vault_ro}}",
                    "B": "{{vault:vault_ro2:username}}",
                    "C": "x-{{vault:vault_ro}}-y",
                },
            },
            "ghost": { "env": { "A": "{{vault:not_in_the_vault}}" } },
            "bare": {},
        },
        "protected_paths": ["/opt/stacks/*/.env"],
    });
    let (status, made) = admin(
        &app,
        "POST",
        "/v1/admin/ssh/targets",
        Some(&body.to_string()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{made}");
    // The same host as another user, with the write key: a write target.
    let pin = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let write = json!({
        "name": "docker1-rw",
        "host": "docker1.lab",
        "user": "agent-rw",
        "key": WRITE_KEY_ITEM,
        "host_keys": [pin.public_key().to_openssh().unwrap()],
        "rules": [
            { "allow": "ls **", "kind": "read" },
            { "allow": "systemctl restart app" },
        ],
    });
    let (status, made) = admin(
        &app,
        "POST",
        "/v1/admin/ssh/targets",
        Some(&write.to_string()),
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
    let ls_and_many_arguments = [vec!["ls"], vec!["a"; 1023]].concat();
    for ok in [
        json!({ "target": "docker1-ro", "argv": ["ls"], "timeout_secs": 1 }),
        json!({ "target": "docker1-ro", "argv": ["ls"], "timeout_secs": 3600 }),
        json!({ "target": "docker1-ro", "argv": ls_and_many_arguments }),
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
async fn a_command_a_rule_allows_is_still_refused_with_ssh_not_available_and_recorded() {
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
    assert!(d.get("program").is_none(), "the program is not recorded");
    assert_eq!(d["args"], 2);
    assert!(d.get("argv").is_none(), "the arguments are never recorded");
    assert_eq!(d["timeout_secs"], 30);
    // The rule that allowed it: the operator's text, its place and its kind.
    assert_eq!(d["rule_index"], 0);
    assert_eq!(d["rule_program"], "docker");
    assert!(d.get("rule").is_none(), "the rule's text is not recorded");
    assert_eq!(d["rule_kind"], "write");
    // Which version of the target decided, whatever it is changed to later.
    let version = s.state.ssh_targets.get("docker1-ro").unwrap().version();
    assert_eq!(d["target_version"], version.as_str());
    assert!(version.starts_with("sha384:"), "{version}");
    let text = all_events_text(&s.state);
    assert!(!text.contains("--password-stdin"), "{text}");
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
async fn the_answer_does_not_depend_on_the_key_only_on_the_command() {
    let s = setup().await;
    let (_, other) = make_agent(&s.app, "agent-b").await;
    let mut n = 0;
    for token in [&s.token, &other] {
        for (argv, status, code) in [
            (json!(["true"]), 501, "ssh_not_available"),
            (json!(["terraform", "plan"]), 501, "ssh_not_available"),
            (json!(["terraform", "apply"]), 403, "ssh_no_rule"),
            (json!(["/bin/sh", "-c", "id"]), 403, "ssh_command_forbidden"),
        ] {
            let (got, j) = exec_as(
                &s.app,
                token,
                json!({ "target": "docker1-ro", "argv": argv }),
            )
            .await;
            assert_eq!(got.as_u16(), status, "{argv}: {j}");
            assert_eq!(j["code"], code, "{argv}");
            n += 1;
        }
    }
    assert_eq!(events_of(&s.state, "ssh_exec").len(), n);
    assert_vault_untouched(&s);
}

#[tokio::test]
async fn a_command_no_rule_allows_is_403_ssh_no_rule_and_recorded_as_a_denial() {
    let s = setup().await;
    let secret = random_secret();
    let (status, j) = exec(
        &s,
        json!({ "target": "docker1-ro", "argv": ["terraform", "apply", secret] }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{j}");
    assert_eq!(j["code"], "ssh_no_rule");
    let message = j["error"].as_str().unwrap();
    assert!(message.contains("docker1-ro"), "{message}");
    assert!(!message.contains(&secret) && !message.contains("terraform"));
    let e = one_event(&s.state);
    assert_eq!(e["event"]["reason"], "ssh_no_rule");
    assert_eq!(e["event"]["type"], json!(["access", "denied"]));
    assert_eq!(e["http"]["response"]["status_code"], 403);
    let d = &e["ferrowarden"]["details"];
    assert_eq!(d["args"], 2);
    for member in [
        "rule",
        "rule_index",
        "rule_kind",
        "rule_program",
        "program",
        "argv",
    ] {
        assert!(d.get(member).is_none(), "{member}");
    }
    assert!(!all_events_text(&s.state).contains(&secret));
    assert_vault_untouched(&s);
}

#[tokio::test]
async fn a_request_with_stdin_matches_only_a_rule_that_takes_stdin() {
    let s = setup().await;
    // `ls **` does not take stdin; `cat **` does.
    let (status, j) = exec(
        &s,
        json!({ "target": "docker1-ro", "argv": ["ls"], "stdin": "x" }),
    )
    .await;
    assert_eq!(
        (status, j["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("ssh_no_rule"))
    );
    let (status, j) = exec(
        &s,
        json!({ "target": "docker1-ro", "argv": ["cat"], "stdin": "x" }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED, "{j}");
}

#[tokio::test]
async fn a_hard_coded_refusal_is_403_whatever_the_rules_say_and_holds_no_argv() {
    let s = setup().await;
    let secret = random_secret();
    let mut n = 0;
    for argv in [
        json!(["/bin/sh", "-c", secret]),
        json!(["sudo", secret]),
        json!(["env", secret]),
        json!(["bash", "-"]),
        json!(["python3.12", "-c", secret]),
        json!(["find", "/srv", "-exec", secret]),
        json!(["docker", "exec", secret]),
        json!(["git", "-c", secret, "log"]),
    ] {
        let (status, j) = exec(&s, json!({ "target": "docker1-ro", "argv": argv })).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{argv}: {j}");
        assert_eq!(j["code"], "ssh_command_forbidden", "{argv}");
        assert!(!j.to_string().contains(&secret), "{j}");
        n += 1;
    }
    let events = events_of(&s.state, "ssh_exec");
    assert_eq!(events.len(), n);
    for e in &events {
        assert_eq!(e["event"]["reason"], "ssh_command_forbidden");
        assert_eq!(e["event"]["type"], json!(["access", "denied"]));
        assert_eq!(e["http"]["response"]["status_code"], 403);
        assert!(e["ferrowarden"]["details"].get("rule_program").is_none());
    }
    assert!(!all_events_text(&s.state).contains(&secret));
    assert_vault_untouched(&s);
}

#[tokio::test]
async fn a_protected_path_in_any_argument_is_403_even_for_a_command_a_rule_allows() {
    let s = setup().await;
    let mut n = 0;
    for argv in [
        json!(["cat", "/opt/stacks/a/.env"]),
        json!(["cat", "--file=/opt/stacks/a/.env"]),
        json!(["ls", "-f/opt/stacks/a/.env"]),
        json!(["cat", "/opt/stacks/a/../b/.env"]),
        json!(["cat", ".env"]),
        json!(["cat", "../x"]),
        json!(["docker", "cp", "x:/opt/stacks/a/.env"]),
    ] {
        let (status, j) = exec(&s, json!({ "target": "docker1-ro", "argv": argv })).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{argv}: {j}");
        // `docker cp` is a hard-coded refusal and is reported first.
        let code = if argv[0] == "docker" {
            "ssh_command_forbidden"
        } else {
            "ssh_path_protected"
        };
        assert_eq!(j["code"], code, "{argv}");
        assert!(!j.to_string().contains(".env"), "{j}");
        n += 1;
    }
    let events = events_of(&s.state, "ssh_exec");
    assert_eq!(events.len(), n);
    let reasons = |wanted: &str| {
        events
            .iter()
            .filter(|e| e["event"]["reason"] == wanted)
            .count()
    };
    assert_eq!(reasons("ssh_path_protected"), n - 1);
    assert_eq!(reasons("ssh_command_forbidden"), 1);
    for e in &events {
        assert_eq!(e["event"]["type"], json!(["access", "denied"]));
    }
    // The pattern is the operator's and is in the event of its creation; what
    // the agent sent is in none.
    assert!(!all_events_text(&s.state).contains("/opt/stacks/a"));
    // A neighbour is not protected.
    let (status, j) = exec(
        &s,
        json!({ "target": "docker1-ro", "argv": ["cat", "/opt/stacks/a/.envrc"] }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED, "{j}");
    assert_vault_untouched(&s);
}

#[tokio::test]
async fn the_event_of_a_match_records_the_first_rule_that_matched() {
    let s = setup().await;
    let (status, _) = exec(&s, json!({ "target": "docker1-ro", "argv": ["ls", "-l"] })).await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
    let e = one_event(&s.state);
    let d = &e["ferrowarden"]["details"];
    assert_eq!(d["rule_index"], 2);
    assert_eq!(d["rule_program"], "ls");
    assert_eq!(d["rule_kind"], "read");
    assert_eq!(e["event"]["reason"], "ssh_not_available");
}

/// A locked vault has no credential map, so a matched request cannot be
/// decided: it is refused as a forward is. A request that no rule allows is
/// refused before that, and what is wrong with it never depends on the vault.
#[tokio::test]
async fn a_locked_vault_cannot_decide_a_match_but_changes_no_other_answer() {
    let s = setup().await;
    s.state.set_locked("vault_locked").await;
    let (status, j) = exec(&s, valid()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{j}");
    assert_eq!(j["error"], "Vault is locked");
    for (argv, code) in [
        (json!(["terraform", "apply"]), "ssh_no_rule"),
        (json!(["sh", "-c", "id"]), "ssh_command_forbidden"),
        (json!(["cat", "/opt/stacks/a/.env"]), "ssh_path_protected"),
    ] {
        let (_, j) = exec(&s, json!({ "target": "docker1-ro", "argv": argv })).await;
        assert_eq!(j["code"], code);
    }
    // The events are newest first: the matched request is the oldest.
    let events = events_of(&s.state, "ssh_exec");
    let e = events.last().unwrap();
    assert_eq!(e["event"]["reason"], "vault_locked");
    assert!(e["ferrowarden"]["details"]
        .get("approval_required")
        .is_none());
}

#[tokio::test]
async fn the_default_timeout_is_recorded_and_no_long_argument_is() {
    let s = setup().await;
    let mut argv: Vec<String> = vec!["p".repeat(300)];
    argv.extend((0..99).map(|i| format!("{i}-{}", "y".repeat(300))));
    let (status, _) = exec(&s, json!({ "target": "docker1-ro", "argv": argv })).await;
    // No rule names a program like that: refused for want of one, and what
    // was sent reaches no event.
    assert_eq!(status, StatusCode::FORBIDDEN);
    let e = one_event(&s.state);
    let d = &e["ferrowarden"]["details"];
    assert_eq!(d["timeout_secs"], 120);
    assert_eq!(d["args"], 99);
    assert!(d.get("program").is_none() && d.get("program_truncated").is_none());
    let text = all_events_text(&s.state);
    assert!(!text.contains("yyyy") && !text.contains("pppp"));
}

// A literal secret in argv can't be recognised: a bare password, a token in
// an argument of its own, or one split across two arguments. None of them
// reaches the event, because the arguments are counted, not recorded.
#[tokio::test]
async fn no_argument_reaches_the_event_whatever_it_holds() {
    let s = setup().await;
    let bare = random_secret();
    let token = random_secret();
    let (status, _) = exec(
        &s,
        json!({
            "target": "docker1-ro",
            "argv": [
                "mysql",
                "--password",
                bare,
                "-H",
                "Authorization:",
                format!("Bearer {token}"),
                "Bearer",
                token,
            ],
        }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
    let e = one_event(&s.state);
    let d = &e["ferrowarden"]["details"];
    assert!(d.get("program").is_none());
    assert_eq!(d["args"], 7);
    let text = all_events_text(&s.state);
    assert!(!text.contains(&bare));
    assert!(!text.contains(&token));
    assert!(!text.contains("--password"));
}

// The program is no more recordable than the arguments: an agent can type a
// secret there as easily, and a bare one matches no credential pattern. It
// reaches no event, on a refused request either.
#[tokio::test]
async fn the_program_reaches_no_event_either_whatever_it_holds() {
    for refuse_early in [false, true] {
        let s = setup().await;
        let bare = random_secret();
        let other = random_secret();
        // One request that is refused for want of a rule, and one that is
        // refused before that, for an unknown target.
        let target = if refuse_early {
            "no-such-target"
        } else {
            "docker1-ro"
        };
        let (status, _) = exec(
            &s,
            json!({ "target": target, "argv": [bare, "--flag", other] }),
        )
        .await;
        assert!(
            status == StatusCode::FORBIDDEN || status == StatusCode::NOT_FOUND,
            "{status}"
        );
        let e = one_event(&s.state);
        let d = &e["ferrowarden"]["details"];
        assert!(d.get("program").is_none() && d.get("program_truncated").is_none());
        assert_eq!(d["args"], 2);
        let text = all_events_text(&s.state);
        assert!(!text.contains(&bare), "{text}");
        assert!(!text.contains(&other), "{text}");
        assert!(!text.contains("--flag"), "{text}");
    }
}

// Many placeholders in stdin: the event lists the key item first, then the
// names in the order they appear, capped at the event's label limit; the
// request is still judged on every one of them, not only the recorded ones.
#[tokio::test]
async fn the_approval_list_of_an_event_is_bounded_and_counts_what_it_left_out() {
    // 100 items in stdin that each need approval: the decision is of all of
    // them, and the event lists 64 and says how many it left out, so that it
    // still fits one syslog datagram.
    let s = setup().await;
    {
        let mut creds = s.state.credentials.write().await;
        for i in 0..100 {
            let mut entry = CredentialEntry::login(&format!("i{i}"), &["https://x.lab"]);
            entry.approval_required = true;
            creds.insert(format!("held_{i:03}"), vec![entry]);
        }
    }
    let stdin: String = (0..100)
        .map(|i| format!("{{{{vault:held_{i:03}}}}}"))
        .collect();
    let (status, _) = exec(
        &s,
        json!({ "target": "docker1-ro", "argv": ["cat"], "stdin": stdin }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
    let e = one_event(&s.state);
    let d = &e["ferrowarden"]["details"];
    assert_eq!(d["approval_required"], true);
    assert_eq!(d["approval"].as_array().unwrap().len(), 64);
    assert_eq!(d["approval"][0]["credential"], "held_000");
    assert_eq!(d["approval_omitted"], 36);
}
#[tokio::test]
async fn the_largest_event_of_a_matched_request_fits_one_datagram() {
    // The worst case for size: 100 items in stdin that each need approval,
    // with names of 128 four-byte characters (the most an event keeps of a
    // name), so both the credential list and the approval list are full.
    // The approval list gives way, and the event still fits one UDP
    // datagram with room for the syslog header.
    let s = setup().await;
    let names: Vec<String> = (0..100)
        .map(|i| format!("{i:03}{}", "\u{1F511}".repeat(125)))
        .collect();
    {
        let mut creds = s.state.credentials.write().await;
        for (i, name) in names.iter().enumerate() {
            let mut entry = CredentialEntry::login(&format!("i{i}"), &["https://x.lab"]);
            entry.approval_required = true;
            creds.insert(name.clone(), vec![entry]);
        }
    }
    let stdin: String = names
        .iter()
        .map(|n| format!("{{{{vault:'{n}'}}}}"))
        .collect();
    let (status, j) = exec(
        &s,
        json!({ "target": "docker1-ro", "argv": ["cat"], "stdin": stdin }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED, "{j}");
    let e = one_event(&s.state);
    let d = &e["ferrowarden"]["details"];
    assert_eq!(d["approval_required"], true);
    let listed = d["approval"].as_array().unwrap().len();
    assert!(listed < 64, "{listed}");
    assert_eq!(
        d["approval_omitted"].as_u64().unwrap() as usize + listed,
        100
    );
    assert_eq!(
        e["ferrowarden"]["credentials"].as_array().unwrap().len(),
        64
    );
    // The RFC 5424 header with a hostname of 255 bytes is under 512.
    let len = e.to_string().len();
    assert!(len + 512 <= crate::events::sinks::MAX_UDP_DATAGRAM, "{len}");
}

#[tokio::test]
async fn many_placeholders_are_listed_in_order_up_to_the_event_limit_and_all_checked() {
    let s = setup().await;
    {
        let mut creds = s.state.credentials.write().await;
        for i in 0..100 {
            creds.insert(
                format!("item_{i:03}"),
                vec![CredentialEntry::login(&format!("i{i}"), &["https://x.lab"])],
            );
        }
    }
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

    // The same with more permitted names before the refused one than the
    // event can list: the refusal is on a credential past the 64th.
    let (_, wide) =
        make_agent_with(&s.app, "wide", r#"["docker1_*","item_*"]"#, r#"["GET"]"#).await;
    let mut many: String = (0..70)
        .map(|i| format!("{{{{vault:item_{i:03}}}}}"))
        .collect();
    many.push_str("{{vault:zz_forbidden}}");
    let (status, j) = exec_as(
        &s.app,
        &wide,
        json!({ "target": "docker1-ro", "argv": ["cat"], "stdin": many }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{j}");
    assert!(j["error"].as_str().unwrap().contains("zz_forbidden"));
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
        (
            json!({ "target": "docker1-ro", "argv": ["sh", "-c", "id"] }),
            403,
            Some("ssh_command_forbidden"),
        ),
        (
            json!({ "target": "docker1-ro", "argv": ["cat", "/opt/stacks/a/.env"] }),
            403,
            Some("ssh_path_protected"),
        ),
        (
            json!({ "target": "docker1-ro", "argv": ["whoami"] }),
            403,
            Some("ssh_no_rule"),
        ),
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

// ── Profiles and the approval decision ────────────────────────────────────────

/// An agent key that may use everything, with `approval` patterns of its own.
async fn agent_approving(s: &Setup, name: &str, approval: &str) -> String {
    let (status, _, body) = call(
        &s.app,
        "POST",
        "/v1/admin/keys",
        &[("x-admin-key", ADMIN_KEY)],
        Some(&format!(
            r#"{{"name":"{name}","credentials":["*"],"methods":["*"],"approval":{approval}}}"#
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    body["token"].as_str().unwrap().to_string()
}

/// The decision a matched request's event records.
fn decision_of(e: &serde_json::Value) -> (bool, bool, serde_json::Value) {
    let d = &e["ferrowarden"]["details"];
    (
        d["approval_required"].as_bool().unwrap(),
        d["write_rule"].as_bool().unwrap(),
        d["approval"].clone(),
    )
}

/// Every matched request ends in 501 whatever the decision, and records it:
/// read rule with read credentials, read rule on a write target, a read rule
/// whose profile item is held by the vault field or by the key's policy, one
/// whose stdin item is, a write rule.
#[tokio::test]
async fn the_decision_is_recorded_for_every_match_and_the_answer_is_always_501() {
    let s = setup().await;
    let patterns = agent_approving(&s, "approving", r#"["vault_ro","docker1_ssh"]"#).await;
    let item_only = agent_approving(&s, "item-only", r#"["vault_ro"]"#).await;
    let held =
        |item: &str, reasons: serde_json::Value| json!({ "credential": item, "reasons": reasons });
    let cases = [
        // (what, target, argv, stdin, token, required, write_rule, needs, credentials)
        (
            "a read rule, a read key, no profile",
            "docker1-ro",
            json!(["ls", "-l"]),
            None,
            &s.token,
            false,
            false,
            json!([]),
            json!([KEY_ITEM]),
        ),
        (
            "a read rule with a profile of free items",
            "docker1-ro",
            json!(["tf", "plan"]),
            None,
            &s.token,
            false,
            false,
            json!([]),
            json!([KEY_ITEM, "vault_ro"]),
        ),
        (
            "a read rule with a profile that has no items",
            "docker1-ro",
            json!(["tf", "bare"]),
            None,
            &s.token,
            false,
            false,
            json!([]),
            json!([KEY_ITEM]),
        ),
        (
            "a read rule with free stdin items",
            "docker1-ro",
            json!(["tf", "in"]),
            Some("{{vault:registry_token}}"),
            &s.token,
            false,
            false,
            json!([]),
            json!([KEY_ITEM, "registry_token"]),
        ),
        (
            "a write rule is held whatever it uses",
            "docker1-ro",
            json!(["tf", "apply"]),
            None,
            &s.token,
            true,
            true,
            json!([]),
            json!([KEY_ITEM, "vault_ro"]),
        ),
        (
            "a write rule with no kind and no profile",
            "docker1-ro",
            json!(["mysql", "x"]),
            None,
            &s.token,
            true,
            true,
            json!([]),
            json!([KEY_ITEM]),
        ),
        (
            "a read rule on a write target is held through its key",
            "docker1-rw",
            json!(["ls", "/srv"]),
            None,
            &s.token,
            true,
            false,
            json!([held(WRITE_KEY_ITEM, json!(["vault_field"]))]),
            json!([WRITE_KEY_ITEM]),
        ),
        (
            "a write rule on a write target",
            "docker1-rw",
            json!(["systemctl", "restart", "app"]),
            None,
            &s.token,
            true,
            true,
            json!([held(WRITE_KEY_ITEM, json!(["vault_field"]))]),
            json!([WRITE_KEY_ITEM]),
        ),
        (
            "a read rule whose profile item has the vault field",
            "docker1-ro",
            json!(["tf", "show"]),
            None,
            &s.token,
            true,
            false,
            json!([held("vault_rw", json!(["vault_field"]))]),
            json!([KEY_ITEM, "vault_rw"]),
        ),
        (
            "a read rule whose profile item the key's policy holds",
            "docker1-ro",
            json!(["tf", "plan"]),
            None,
            &item_only,
            true,
            false,
            json!([held("vault_ro", json!(["key_policy"]))]),
            json!([KEY_ITEM, "vault_ro"]),
        ),
        (
            "a read rule whose key item the key's policy holds",
            "docker1-ro",
            json!(["ls"]),
            None,
            &patterns,
            true,
            false,
            json!([held(KEY_ITEM, json!(["key_policy"]))]),
            json!([KEY_ITEM]),
        ),
        (
            "a read rule whose stdin item has the vault field",
            "docker1-ro",
            json!(["tf", "in"]),
            Some("{{vault:registry_rw}}"),
            &s.token,
            true,
            false,
            json!([held("registry_rw", json!(["vault_field"]))]),
            json!([KEY_ITEM, "registry_rw"]),
        ),
        (
            "a policy that holds the key item and a profile item names both",
            "docker1-ro",
            json!(["tf", "plan"]),
            None,
            &patterns,
            true,
            false,
            json!([
                held(KEY_ITEM, json!(["key_policy"])),
                held("vault_ro", json!(["key_policy"]))
            ]),
            json!([KEY_ITEM, "vault_ro"]),
        ),
        (
            "an item twice in a profile is listed once",
            "docker1-ro",
            json!(["tf", "two"]),
            None,
            &s.token,
            false,
            false,
            json!([]),
            json!([KEY_ITEM, "vault_ro", "vault_ro2:username"]),
        ),
    ];
    let n = cases.len();
    for (what, target, argv, stdin, token, required, write_rule, needs, credentials) in cases {
        let mut body = json!({ "target": target, "argv": argv });
        if let Some(stdin) = stdin {
            body["stdin"] = json!(stdin);
        }
        let (status, j) = exec_as(&s.app, token, body).await;
        assert_eq!(status, StatusCode::NOT_IMPLEMENTED, "{what}: {j}");
        assert_eq!(j["code"], "ssh_not_available", "{what}");
        let events = events_of(&s.state, "ssh_exec");
        let e = &events[0];
        assert_eq!(e["event"]["reason"], "ssh_not_available", "{what}");
        assert_eq!(
            decision_of(e),
            (required, write_rule, needs),
            "{what}: {}",
            e["ferrowarden"]["details"]
        );
        assert_eq!(e["ferrowarden"]["credentials"], credentials, "{what}");
        assert_eq!(events.len(), events_of(&s.state, "ssh_exec").len());
    }
    assert_eq!(events_of(&s.state, "ssh_exec").len(), n);
    assert_vault_untouched(&s);
}

#[tokio::test]
async fn a_request_that_is_refused_before_the_decision_records_none() {
    let s = setup().await;
    for body in [
        json!({ "target": "docker1-ro", "argv": ["terraform", "apply"] }),
        json!({ "target": "docker1-ro", "argv": ["sh", "-c", "id"] }),
        json!({ "target": "docker1-ro", "argv": ["cat", "/opt/stacks/a/.env"] }),
        json!({ "target": "nope", "argv": ["ls"] }),
    ] {
        exec(&s, body).await;
    }
    for e in events_of(&s.state, "ssh_exec") {
        let d = &e["ferrowarden"]["details"];
        for member in ["approval_required", "approval", "write_rule", "profile"] {
            assert!(d.get(member).is_none(), "{member}: {d}");
        }
    }
}

#[tokio::test]
async fn the_event_names_the_rules_profile_and_not_its_variables() {
    let s = setup().await;
    let (status, _) = exec(
        &s,
        json!({ "target": "docker1-ro", "argv": ["tf", "plan"] }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
    let e = one_event(&s.state);
    let d = &e["ferrowarden"]["details"];
    assert_eq!(d["profile"], "free");
    assert_eq!(d["rule_kind"], "read");
    let text = e.to_string();
    for forbidden in [
        "TF_IN_AUTOMATION",
        "VAULT_TOKEN",
        "TF_LOG",
        "TF_VAR_x",
        "/srv/iac",
        "{{vault:",
        "pin_env",
        "\"env\"",
        "cwd",
    ] {
        assert!(!text.contains(forbidden), "{forbidden}: {text}");
    }
    // A rule with no profile records none.
    let (_, _) = exec(&s, json!({ "target": "docker1-ro", "argv": ["ls"] })).await;
    let events = events_of(&s.state, "ssh_exec");
    assert!(events[0]["ferrowarden"]["details"].get("profile").is_none());
    // Only the change events hold what the operator wrote, in full.
    let created = events_of(&s.state, "ssh_target_create");
    assert!(created
        .iter()
        .any(|c| c.to_string().contains("TF_IN_AUTOMATION")));
    for e in events_of(&s.state, "ssh_exec") {
        assert!(!e.to_string().contains("TF_IN_AUTOMATION"));
    }
}

/// A credential of the profile that the key's policy does not cover is
/// refused after the rule matched, and the answer names the profile, not
/// the item (the agent never sent it).
#[tokio::test]
async fn a_profile_credential_out_of_policy_is_403_naming_the_profile_and_not_the_item() {
    let s = setup().await;
    let (_, narrow) = make_agent_with(
        &s.app,
        "narrow",
        r#"["docker1_*","registry_*"]"#,
        r#"["*"]"#,
    )
    .await;
    let (status, j) = exec_as(
        &s.app,
        &narrow,
        json!({ "target": "docker1-ro", "argv": ["tf", "plan"] }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{j}");
    let message = j["error"].as_str().unwrap();
    assert!(
        message.contains("profile free") && message.contains("SSH target docker1-ro"),
        "{message}"
    );
    assert!(!message.contains("vault_ro"), "{message}");
    let e = one_event(&s.state);
    assert_eq!(e["event"]["reason"], "credential_out_of_scope");
    assert_eq!(e["event"]["type"], json!(["access", "denied"]));
    // The operator's event names the item, and the rule and profile that led
    // to it; there is no decision yet.
    assert_eq!(
        e["ferrowarden"]["credentials"],
        json!([KEY_ITEM, "vault_ro"])
    );
    let d = &e["ferrowarden"]["details"];
    assert_eq!(d["profile"], "free");
    assert_eq!(d["rule_program"], "tf");
    assert!(d.get("approval_required").is_none());

    // The same key may run a rule that has no profile, and one whose profile
    // has no items.
    for argv in [json!(["ls"]), json!(["tf", "bare"])] {
        let (status, j) = exec_as(
            &s.app,
            &narrow,
            json!({ "target": "docker1-ro", "argv": argv }),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_IMPLEMENTED, "{argv}: {j}");
    }
    // The key's policy on stdin is checked first, and names the item sent.
    let (status, j) = exec_as(
        &s.app,
        &narrow,
        json!({ "target": "docker1-ro", "argv": ["tf", "in"], "stdin": "{{vault:other_item}}" }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(j["error"].as_str().unwrap().contains("other_item"));
    // A request no rule allows never reaches the profile.
    let (status, j) = exec_as(
        &s.app,
        &narrow,
        json!({ "target": "docker1-ro", "argv": ["terraform", "apply"] }),
    )
    .await;
    assert_eq!(
        (status, j["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("ssh_no_rule"))
    );
    assert_vault_untouched(&s);
}

/// A credential the vault does not give is refused as a forward refuses it,
/// for the key item, an item of stdin and an item of the profile alike, and
/// what the agent did not send is not named.
#[tokio::test]
async fn an_item_the_credential_map_does_not_give_is_refused_like_a_forward() {
    let s = setup().await;
    // An item of stdin that does not exist: the placeholder the agent sent.
    let (status, j) = exec(
        &s,
        json!({ "target": "docker1-ro", "argv": ["tf", "in"], "stdin": "{{vault:no_such_item}}" }),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{j}");
    assert!(j["error"].as_str().unwrap().contains("no_such_item"), "{j}");
    // An item of the profile: the profile and target, not the item.
    let (status, j) = exec(
        &s,
        json!({ "target": "docker1-ro", "argv": ["tf", "ghost"] }),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{j}");
    let message = j["error"].as_str().unwrap();
    assert!(
        message.contains("profile ghost of SSH target docker1-ro"),
        "{message}"
    );
    assert!(!message.contains("not_in_the_vault"), "{message}");
    // Other ways an item is no use as an env value or in stdin.
    {
        let mut creds = s.state.credentials.write().await;
        let mut reprompt = CredentialEntry::login("rp", &["https://x.lab"]);
        reprompt.reprompt = true;
        creds.insert("vault_ro2".into(), vec![reprompt]);
        creds.insert(
            "registry_token".into(),
            vec![
                CredentialEntry::login("a", &["https://x.lab"]),
                CredentialEntry::login("b", &["https://x.lab"]),
            ],
        );
        creds.insert("vault_rw".into(), vec![CredentialEntry::ssh_key("sk")]);
    }
    for (body, status, why) in [
        (
            json!({ "target": "docker1-ro", "argv": ["tf", "two"] }),
            StatusCode::FORBIDDEN,
            "re-prompt",
        ),
        (
            json!({ "target": "docker1-ro", "argv": ["tf", "in"], "stdin": "{{vault:registry_token}}" }),
            StatusCode::CONFLICT,
            "ambiguous",
        ),
        (
            json!({ "target": "docker1-ro", "argv": ["tf", "show"] }),
            StatusCode::FORBIDDEN,
            "SSH key",
        ),
    ] {
        let (got, j) = exec(&s, body.clone()).await;
        assert_eq!(got, status, "{body}: {j}");
        let message = j["error"].as_str().unwrap();
        assert!(
            message.contains(why) || message.contains("not available"),
            "{message}"
        );
    }
    // Every one is an ssh_exec event of its own, and none ran anything.
    assert_eq!(events_of(&s.state, "ssh_exec").len(), 5);
    assert_vault_untouched(&s);
}

/// The target's key item: missing, not an SSH key, ambiguous, or with
/// re-prompt on. The answer names the target, never the item.
#[tokio::test]
async fn a_key_item_the_credential_map_does_not_give_is_refused_naming_the_target() {
    let s = setup().await;
    let target = json!({ "target": "docker1-ro", "argv": ["ls"] });
    let swap = |entries: Option<Vec<CredentialEntry>>| {
        let state = s.state.clone();
        async move {
            let mut creds = state.credentials.write().await;
            match entries {
                Some(e) => creds.insert(KEY_ITEM.into(), e),
                None => creds.remove(KEY_ITEM),
            };
        }
    };
    swap(None).await;
    let (status, j) = exec(&s, target.clone()).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{j}");
    swap(Some(vec![CredentialEntry::login("l", &[])])).await;
    let (status, j) = exec(&s, target.clone()).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{j}");
    swap(Some(vec![
        CredentialEntry::ssh_key("a"),
        CredentialEntry::ssh_key("b"),
    ]))
    .await;
    let (status, j) = exec(&s, target.clone()).await;
    assert_eq!(status, StatusCode::CONFLICT, "{j}");
    let mut reprompt = CredentialEntry::ssh_key("c");
    reprompt.reprompt = true;
    swap(Some(vec![reprompt])).await;
    let (status, j) = exec(&s, target.clone()).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{j}");
    for e in events_of(&s.state, "ssh_exec") {
        assert_eq!(e["event"]["outcome"], "failure");
    }
    // The answers name the target the agent sent, never the key item.
    swap(None).await;
    let (_, j) = exec(&s, target).await;
    let message = j["error"].as_str().unwrap();
    assert!(
        message.contains("docker1-ro") && !message.contains(KEY_ITEM),
        "{message}"
    );
    assert_vault_untouched(&s);
}
