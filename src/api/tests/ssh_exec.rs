//! `POST /v1/ssh/exec` through the real router. A command the rules refuse
//! gets its own answer; one a rule allows is run once the approval gate has
//! let it through. Most of these tests pin the order of the checks before
//! the run, the answers, and the event of each, and show that no secret is
//! read, no connection is made and no text of argv reaches an event on the
//! way. They also pin what a match adds: the credentials of the rule's
//! profile, and the approval gate: a request that needs approval is held
//! (kind `ssh_exec`) and only goes on once a person approved it. Tests whose
//! subject is something else send a request that the gate holds through
//! [`exec_approved`], which approves it as an approver would. What a run
//! does is tested at the end (`mod run`), against an in-process SSH server
//! that plays the wrapper.

use super::*;
use crate::approvals::PendingView;
use crate::test_values::random_secret;
use crate::vault::fake::FakeVault;
use crate::vault::model::CredentialEntry;
use russh::keys::{Algorithm, PrivateKey};
use std::time::Duration;

const PATH: &str = "/v1/ssh/exec";
/// The answer of a request that passed every check and the approval gate, in
/// the tests whose subject is those checks and not the run. The key items of
/// [`setup`] hold no private key in the fake vault, so the run stops where
/// the key is read, before any value is fetched and any connection is made:
/// `502` `ssh_failed`. The run itself is tested in `mod run`.
const PASSED: StatusCode = StatusCode::BAD_GATEWAY;
const PASSED_CODE: &str = "ssh_failed";
/// The key of `docker1-ro`, which holds most of the rules and nearly all of
/// them write rules: a write key, since a write rule on a read key is refused.
/// (The name is kept: it is in the events of nearly every test.)
const KEY_ITEM: &str = "docker1_ssh";
/// The free read key of `docker1-read`, the target that has the read rules'
/// cases: a read rule on a read key is never held.
const READ_KEY_ITEM: &str = "docker1_ssh_free";

/// The map's entry of [`KEY_ITEM`].
fn main_key() -> CredentialEntry {
    let mut key = CredentialEntry::ssh_key("k1");
    key.approval_required = true;
    key
}
/// The key item of the write target: it carries `ferrowarden_approval`.
const WRITE_KEY_ITEM: &str = "docker1_ssh_rw";
/// The git key items of the profiles `git` and `githeld`; the second carries
/// `ferrowarden_approval`.
const GIT_KEY_ITEM: &str = "git_deploy_key";
const GIT_KEY_HELD_ITEM: &str = "git_deploy_key_held";
/// The plan file of the rules `docker1-ro` makes it with and `docker1-rw`
/// applies it from.
const PLAN_PATH: &str = "/srv/plans/main.tfplan";

/// Every target of these tests that takes stdin. An item the agent puts in
/// stdin must hold `ssh://<target name>` among its URIs, so the items of the
/// setups are bound to all of them; the tests of the binding drop it.
const STDIN_TARGETS: &[&str] = &[
    "docker1-ro",
    "docker1-rw",
    "docker1-read",
    "docker1-rw-2222",
    "clash",
    "win-stdin",
    "lab-ro",
    "lab-rw",
    "lab-redact",
];

/// `entry`, bound to every target of [`STDIN_TARGETS`].
fn bound(mut entry: CredentialEntry) -> CredentialEntry {
    bind(&mut entry);
    entry
}

fn bind(entry: &mut CredentialEntry) {
    if entry.kind != crate::vault::model::ItemKind::SshKey {
        for t in STDIN_TARGETS {
            entry.uris.push(format!("ssh://{t}"));
        }
    }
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
    token: String,
}

/// A router with an SSH key item `docker1_ssh`, a login item `registry_token`
/// whose value the fake vault would give, a target `docker1-ro` that uses the
/// key (rules for the commands the tests send, profiles for some of them, and
/// one protected path pattern), a write target `docker1-rw` whose key item
/// carries `ferrowarden_approval`, and an agent key that may use everything.
async fn setup() -> Setup {
    setup_waiting(WAIT_LONG).await
}

/// How long a request waits for a decision in the tests that decide while it
/// is held: longer than any test takes to get its decision in, so that a slow
/// machine cannot turn "decided while waiting" into "the wait ran out first".
const WAIT_LONG: u64 = 30;
/// How long it waits in the tests that expect `approval_pending`: the
/// request is answered as soon as the wait ends, so it is short.
const WAIT_SHORT: u64 = 1;

/// [`setup`] for the tests whose requests are meant to be answered
/// `approval_pending` (see [`held`]): the wait is short.
async fn setup_short() -> Setup {
    setup_waiting(WAIT_SHORT).await
}

async fn setup_waiting(wait_secs: u64) -> Setup {
    let (app, state) = local_app(move |c| {
        c.approval.wait_secs = wait_secs;
        c.approval.pending_ttl_secs = 60;
        // The test that gives 64 grants to 64 credentials needs room.
        c.approval.max_requests_per_key_per_hour = 1000;
    })
    .await;
    let (_, token) = make_agent(&app, "agent-a").await;
    {
        let mut creds = state.credentials.write().await;
        creds.insert(KEY_ITEM.into(), vec![main_key()]);
        creds.insert(READ_KEY_ITEM.into(), vec![CredentialEntry::ssh_key("k0")]);
        creds.insert(
            "registry_token".into(),
            vec![CredentialEntry::login("r1", &["https://registry.lab"])],
        );
        let mut write_key = CredentialEntry::ssh_key("k2");
        write_key.approval_required = true;
        creds.insert(WRITE_KEY_ITEM.into(), vec![write_key]);
        // The git keys of two profiles: an SSH key item that is free and one
        // that carries `ferrowarden_approval`.
        creds.insert(GIT_KEY_ITEM.into(), vec![CredentialEntry::ssh_key("g1")]);
        let mut held_git_key = CredentialEntry::ssh_key("g2");
        held_git_key.approval_required = true;
        creds.insert(GIT_KEY_HELD_ITEM.into(), vec![held_git_key]);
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
        // A payment card: every use needs a person's approval.
        creds.insert("visa_card".into(), vec![CredentialEntry::card("c1", &[])]);
        let mut held_stdin = CredentialEntry::login("r2", &["https://registry.lab"]);
        held_stdin.approval_required = true;
        creds.insert("registry_rw".into(), vec![held_stdin]);
    }
    // The names a request may select a value of.
    {
        let mut creds = state.credentials.write().await;
        for entry in creds.values_mut().flatten() {
            entry.has_username = entry.kind == crate::vault::model::ItemKind::Login;
            bind(entry);
        }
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
            { "allow": "ls **", "kind": "read", "reads": ["/srv"] },
            { "allow": "dbtool **" },
            { "allow": "true" },
            { "allow": "terraform plan" },
            // Profiles: a read rule with a free item, a write rule, a read
            // rule with a held item, one with two items (one repeated), and
            // one whose item the vault does not hold.
            { "allow": "tf plan", "kind": "read", "reads": ["/srv"], "profile": "free" },
            { "allow": "tf apply", "profile": "free" },
            { "allow": "tf show", "kind": "read", "reads": ["/srv"], "profile": "held" },
            { "allow": "tf two", "kind": "read", "reads": ["/srv"], "profile": "two" },
            { "allow": "tf ghost", "kind": "read", "reads": ["/srv"], "profile": "ghost" },
            { "allow": "tf bare", "kind": "read", "reads": ["/srv"], "profile": "bare" },
            { "allow": "tf in", "kind": "read", "reads": ["/srv"], "stdin": true },
            // Read rules that a held credential makes wait for a grant, with
            // any arguments, under two profiles (a grant is per profile).
            { "allow": "tf state **", "kind": "read", "reads": ["/srv"], "profile": "held" },
            { "allow": "tf out **", "kind": "read", "reads": ["/srv"], "profile": "held2" },
            { "allow": "tf git", "kind": "read", "reads": ["/srv"], "profile": "git" },
            { "allow": "tf card", "kind": "read", "reads": ["/srv"], "profile": "card" },
            { "allow": "tf githeld", "kind": "read", "reads": ["/srv"], "profile": "githeld" },
            // The command that makes the plan the write target applies.
            { "allow": "tf make /srv/plans/main.tfplan", "kind": "read", "reads": ["/srv"],
              "makes_bind_file": PLAN_PATH },
        ],
        "profiles": {
            "free": {
                "env": { "VAULT_TOKEN": "{{vault:vault_ro}}", "TF_IN_AUTOMATION": "1" },
                "cwd": "/srv/iac",
                "pin_env": { "set": { "TF_LOG": "" }, "unset": ["TF_VAR_x"] },
            },
            "held": { "env": { "VAULT_TOKEN": "{{vault:vault_rw}}" } },
            "card": { "env": { "CARD_NUMBER": "{{vault:visa_card:number}}" } },
            "held2": { "env": { "VAULT_TOKEN": "{{vault:vault_rw}}" } },
            "two": {
                "env": {
                    "A": "{{vault:vault_ro}}",
                    "B": "{{vault:vault_ro2:username}}",
                    "C": "x-{{vault:vault_ro}}-y",
                },
            },
            "ghost": { "env": { "A": "{{vault:not_in_the_vault}}" } },
            "bare": {},
            "git": { "env": { "A": "{{vault:vault_ro}}" }, "git_key": GIT_KEY_ITEM },
            "githeld": { "git_key": GIT_KEY_HELD_ITEM },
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
    // The same rules and profiles on a target with a free read key.
    let mut read_body = body.clone();
    read_body["name"] = json!("docker1-read");
    read_body["user"] = json!("agent-read");
    read_body["key"] = json!(READ_KEY_ITEM);
    let (status, made) = admin(
        &app,
        "POST",
        "/v1/admin/ssh/targets",
        Some(&read_body.to_string()),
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
            { "allow": "ls **", "kind": "read", "reads": ["/srv"] },
            { "allow": "systemctl restart app" },
            // Applies the plan the read target made.
            { "allow": "tf apply /srv/plans/main.tfplan", "bind_file": PLAN_PATH },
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

/// How long a test waits for something to happen.
const PATIENCE: Duration = Duration::from_secs(10);

/// Wait until `n` approvals are open.
async fn wait_for_pending(state: &AppState, n: usize) -> Vec<PendingView> {
    let deadline = std::time::Instant::now() + PATIENCE;
    loop {
        let open = state.approvals.list(chrono::Utc::now()).0;
        if open.len() >= n {
            return open;
        }
        assert!(std::time::Instant::now() < deadline, "no approval opened");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Approve the open approval `view` the way an approver does through the
/// admin API: a one-shot with no duration, a grant for 5 minutes.
async fn approve_view(s: &Setup, view: &PendingView) -> (StatusCode, serde_json::Value) {
    let body = (!view.is_one_shot()).then_some(r#"{"minutes":5}"#);
    decide_as_approver(&s.state, &s.app, &view.id, "approve", body).await
}

/// Send `payload` as `token` and, when the approval gate holds the request,
/// approve it as an approver would, so that the request goes on to its
/// answer. A request the gate does not hold is simply answered.
async fn call_approved(
    s: &Setup,
    token: &str,
    payload: serde_json::Value,
) -> (StatusCode, axum::http::HeaderMap, serde_json::Value) {
    let (app, token) = (s.app.clone(), token.to_string());
    let sent = tokio::spawn(async move {
        call(
            &app,
            "POST",
            PATH,
            &[("x-agent-key", &token)],
            Some(&payload.to_string()),
        )
        .await
    });
    let deadline = std::time::Instant::now() + PATIENCE;
    while !sent.is_finished() {
        if let Some(view) = s.state.approvals.list(chrono::Utc::now()).0.first() {
            let (status, j) = approve_view(s, view).await;
            assert_eq!(status, StatusCode::OK, "{j}");
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "never held or answered"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    sent.await.unwrap()
}

/// [`exec`] through [`call_approved`], as the setup's agent key.
async fn exec_approved(s: &Setup, payload: serde_json::Value) -> (StatusCode, serde_json::Value) {
    exec_approved_as(s, &s.token, payload).await
}

async fn exec_approved_as(
    s: &Setup,
    token: &str,
    payload: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let (status, _, body) = call_approved(s, token, payload).await;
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

/// No value was read, and the SSH key was read once for each of `n` requests:
/// the ones that passed every check and the gate, which [`PASSED`] stops at
/// that read.
fn assert_key_read_only_by(s: &Setup, n: usize) {
    assert_eq!(fake(&s.state).value_reads(), 0, "a value was read");
    assert_eq!(fake(&s.state).ssh_key_reads(), n, "the SSH key was read");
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
        json!({ "target": "docker1-read", "argv": ["ls"], "timeout_secs": 1 }),
        json!({ "target": "docker1-read", "argv": ["ls"], "timeout_secs": 3600 }),
        json!({ "target": "docker1-read", "argv": ls_and_many_arguments }),
    ] {
        let (status, j) = exec(&s, ok).await;
        assert_eq!(status, PASSED, "{j}");
    }
    assert_key_read_only_by(&s, 3);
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
    let (status, j) = exec_approved(
        &s,
        json!({ "target": "docker1-ro", "argv": ["cat"], "stdin": "{{vault:registry_token}}\n" }),
    )
    .await;
    assert_eq!(status, PASSED, "{j}");
    assert_key_read_only_by(&s, 1);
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
async fn a_command_a_rule_allows_that_cannot_get_its_key_is_refused_and_recorded() {
    let s = setup().await;
    let stdin_marker = random_secret();
    let (status, headers, j) = call_approved(
        &s,
        &s.token,
        json!({
            "target": "docker1-ro",
            "argv": ["docker", "login", "--password-stdin"],
            "stdin": format!("{{{{vault:registry_token}}}}\n{stdin_marker}"),
            "timeout_secs": 30,
        }),
    )
    .await;
    assert_eq!(status, PASSED);
    assert_eq!(j["code"], PASSED_CODE);
    assert!(
        j["error"].as_str().unwrap().contains("not an SSH key"),
        "{j}"
    );
    assert!(headers.contains_key("x-request-id"));

    let e = one_event(&s.state);
    assert_eq!(e["event"]["action"], "ssh_exec");
    assert_eq!(e["event"]["category"], json!(["process"]));
    assert_eq!(e["event"]["type"], json!(["access"]));
    assert_eq!(e["event"]["outcome"], "failure");
    assert_eq!(e["event"]["reason"], PASSED_CODE);
    assert_eq!(e["http"]["response"]["status_code"], 502);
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
    assert_key_read_only_by(&s, 1);
}

#[tokio::test]
async fn the_answer_does_not_depend_on_the_key_only_on_the_command() {
    let s = setup().await;
    let (_, other) = make_agent(&s.app, "agent-b").await;
    let mut n = 0;
    for token in [&s.token, &other] {
        for (argv, status, code) in [
            (json!(["true"]), 502, PASSED_CODE),
            (json!(["terraform", "plan"]), 502, PASSED_CODE),
            (json!(["terraform", "apply"]), 403, "ssh_no_rule"),
            (json!(["/bin/sh", "-c", "id"]), 403, "ssh_command_forbidden"),
        ] {
            let (got, j) =
                exec_approved_as(&s, token, json!({ "target": "docker1-ro", "argv": argv })).await;
            assert_eq!(got.as_u16(), status, "{argv}: {j}");
            assert_eq!(j["code"], code, "{argv}");
            n += 1;
        }
    }
    assert_eq!(events_of(&s.state, "ssh_exec").len(), n);
    assert_key_read_only_by(&s, 4);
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
    let (status, j) = exec_approved(
        &s,
        json!({ "target": "docker1-ro", "argv": ["cat"], "stdin": "x" }),
    )
    .await;
    assert_eq!(status, PASSED, "{j}");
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
        json!(["kubectl", "exec", secret]),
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
    for e in &events {
        assert_eq!(e["event"]["type"], json!(["access", "denied"]));
    }
    // The pattern is the operator's and is in the event of its creation; what
    // the agent sent is in none.
    assert!(!all_events_text(&s.state).contains("/opt/stacks/a"));
    // A neighbour is not protected.
    let (status, j) = exec_approved(
        &s,
        json!({ "target": "docker1-ro", "argv": ["cat", "/opt/stacks/a/.envrc"] }),
    )
    .await;
    assert_eq!(status, PASSED, "{j}");
    assert_key_read_only_by(&s, 1);
}

#[tokio::test]
async fn the_event_of_a_match_records_the_first_rule_that_matched() {
    let s = setup().await;
    let (status, _) = exec(
        &s,
        json!({ "target": "docker1-read", "argv": ["ls", "-l"] }),
    )
    .await;
    assert_eq!(status, PASSED);
    let e = one_event(&s.state);
    let d = &e["ferrowarden"]["details"];
    assert_eq!(d["rule_index"], 2);
    assert_eq!(d["rule_program"], "ls");
    assert_eq!(d["rule_kind"], "read");
    assert_eq!(e["event"]["reason"], PASSED_CODE);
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
    let (status, _) = exec_approved(
        &s,
        json!({
            "target": "docker1-ro",
            "argv": [
                "dbtool",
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
    assert_eq!(status, PASSED);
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
            let mut entry = bound(CredentialEntry::login(&format!("i{i}"), &["https://x.lab"]));
            entry.approval_required = true;
            creds.insert(format!("held_{i:03}"), vec![entry]);
        }
    }
    let stdin: String = (0..100)
        .map(|i| format!("{{{{vault:held_{i:03}}}}}"))
        .collect();
    let (status, _) = exec_approved(
        &s,
        json!({ "target": "docker1-ro", "argv": ["cat"], "stdin": stdin }),
    )
    .await;
    assert_eq!(status, PASSED);
    let e = one_event(&s.state);
    let d = &e["ferrowarden"]["details"];
    assert_eq!(d["approval_required"], true);
    assert_eq!(d["approval"].as_array().unwrap().len(), 64);
    // The target's write key is held too, and sorts first.
    assert_eq!(d["approval"][0]["credential"], KEY_ITEM);
    assert_eq!(d["approval"][1]["credential"], "held_000");
    assert_eq!(d["approval_omitted"], 37);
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
            let mut entry = bound(CredentialEntry::login(&format!("i{i}"), &["https://x.lab"]));
            entry.approval_required = true;
            creds.insert(name.clone(), vec![entry]);
        }
    }
    let stdin: String = names
        .iter()
        .map(|n| format!("{{{{vault:'{n}'}}}}"))
        .collect();
    // Approved by an approver with the longest name there is, so that the
    // attribution (`approval_id`, `approver`, `via`, the result and the
    // shape) is at its largest too.
    let (app, token) = (s.app.clone(), s.token.clone());
    let payload = json!({ "target": "docker1-ro", "argv": ["cat"], "stdin": stdin });
    let sent = tokio::spawn(async move { exec_as(&app, &token, payload).await });
    let open = wait_for_pending(&s.state, 1).await;
    let approver = "a".repeat(64);
    let enrolment = s
        .state
        .approvers
        .enrol_unbounded(&approver, chrono::Utc::now())
        .unwrap();
    let code = crate::vault::totp::code(&enrolment.secret, crate::approvers::unix_now()).unwrap();
    let (status, _, j) = call(
        &s.app,
        "POST",
        &format!("/v1/admin/approvals/{}/approve", open[0].id),
        &ADMIN,
        Some(&json!({ "approver": approver, "code": code.to_string() }).to_string()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{j}");
    let (status, j) = sent.await.unwrap();
    assert_eq!(status, PASSED, "{j}");
    let e = one_event(&s.state);
    let d = &e["ferrowarden"]["details"];
    assert_eq!(d["approval_required"], true);
    assert_eq!(d["approval_id"], open[0].id.as_str());
    assert_eq!(d["approver"], approver.as_str());
    assert_eq!(d["approval_result"], "one_shot");
    let listed = d["approval"].as_array().unwrap().len();
    assert!(listed < 64, "{listed}");
    assert_eq!(
        d["approval_omitted"].as_u64().unwrap() as usize + listed,
        101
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
                vec![bound(CredentialEntry::login(
                    &format!("i{i}"),
                    &["https://x.lab"],
                ))],
            );
        }
    }
    let stdin: String = (0..100)
        .map(|i| format!("{{{{vault:item_{i:03}}}}}"))
        .collect();
    let (status, _) = exec_approved(
        &s,
        json!({ "target": "docker1-ro", "argv": ["cat"], "stdin": stdin }),
    )
    .await;
    assert_eq!(status, PASSED);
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
    let s = setup_short().await;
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
        // `docker ps` is a write rule: the gate holds it first.
        (valid(), 403, Some("approval_pending")),
        (
            json!({ "target": "docker1-read", "argv": ["ls"] }),
            502,
            Some(PASSED_CODE),
        ),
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

/// Every matched request ends the same whatever the decision, and records it:
/// read rule with read credentials, read rule on a write target, a read rule
/// whose profile item is held by the vault field or by the key's policy, one
/// whose stdin item is, a write rule.
#[tokio::test]
async fn the_decision_is_recorded_for_every_match_and_the_answer_is_always_the_same() {
    let s = setup().await;
    let patterns = agent_approving(&s, "approving", r#"["vault_ro","docker1_ssh_free"]"#).await;
    let item_only = agent_approving(&s, "item-only", r#"["vault_ro"]"#).await;
    let held =
        |item: &str, reasons: serde_json::Value| json!({ "credential": item, "reasons": reasons });
    let cases = [
        // (what, target, argv, stdin, token, required, write_rule, needs, credentials)
        (
            "a read rule, a read key, no profile",
            "docker1-read",
            json!(["ls", "-l"]),
            None,
            &s.token,
            false,
            false,
            json!([]),
            json!([READ_KEY_ITEM]),
        ),
        (
            "a read rule with a profile of free items",
            "docker1-read",
            json!(["tf", "plan"]),
            None,
            &s.token,
            false,
            false,
            json!([]),
            json!([READ_KEY_ITEM, "vault_ro"]),
        ),
        (
            "a read rule with a profile that has no items",
            "docker1-read",
            json!(["tf", "bare"]),
            None,
            &s.token,
            false,
            false,
            json!([]),
            json!([READ_KEY_ITEM]),
        ),
        (
            "a read rule with free stdin items",
            "docker1-read",
            json!(["tf", "in"]),
            Some("{{vault:registry_token}}"),
            &s.token,
            false,
            false,
            json!([]),
            json!([READ_KEY_ITEM, "registry_token"]),
        ),
        (
            "a write rule is held whatever it uses",
            "docker1-ro",
            json!(["tf", "apply"]),
            None,
            &s.token,
            true,
            true,
            json!([held(KEY_ITEM, json!(["vault_field"]))]),
            json!([KEY_ITEM, "vault_ro"]),
        ),
        (
            "a write rule with no kind and no profile",
            "docker1-ro",
            json!(["dbtool", "x"]),
            None,
            &s.token,
            true,
            true,
            json!([held(KEY_ITEM, json!(["vault_field"]))]),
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
            "docker1-read",
            json!(["tf", "show"]),
            None,
            &s.token,
            true,
            false,
            json!([held("vault_rw", json!(["vault_field"]))]),
            json!([READ_KEY_ITEM, "vault_rw"]),
        ),
        (
            "a read rule whose profile item the key's policy holds",
            "docker1-read",
            json!(["tf", "plan"]),
            None,
            &item_only,
            true,
            false,
            json!([held("vault_ro", json!(["key_policy"]))]),
            json!([READ_KEY_ITEM, "vault_ro"]),
        ),
        (
            "a read rule whose key item the key's policy holds",
            "docker1-read",
            json!(["ls"]),
            None,
            &patterns,
            true,
            false,
            json!([held(READ_KEY_ITEM, json!(["key_policy"]))]),
            json!([READ_KEY_ITEM]),
        ),
        (
            "a read rule whose stdin item has the vault field",
            "docker1-read",
            json!(["tf", "in"]),
            Some("{{vault:registry_rw}}"),
            &s.token,
            true,
            false,
            json!([held("registry_rw", json!(["vault_field"]))]),
            json!([READ_KEY_ITEM, "registry_rw"]),
        ),
        (
            "a policy that holds the key item and a profile item names both",
            "docker1-read",
            json!(["tf", "plan"]),
            None,
            &patterns,
            true,
            false,
            json!([
                held(READ_KEY_ITEM, json!(["key_policy"])),
                held("vault_ro", json!(["key_policy"]))
            ]),
            json!([READ_KEY_ITEM, "vault_ro"]),
        ),
        (
            "an item twice in a profile is listed once",
            "docker1-read",
            json!(["tf", "two"]),
            None,
            &s.token,
            false,
            false,
            json!([]),
            json!([READ_KEY_ITEM, "vault_ro", "vault_ro2:username"]),
        ),
    ];
    let n = cases.len();
    for (what, target, argv, stdin, token, required, write_rule, needs, credentials) in cases {
        let mut body = json!({ "target": target, "argv": argv });
        if let Some(stdin) = stdin {
            body["stdin"] = json!(stdin);
        }
        let (status, j) = exec_approved_as(&s, token, body).await;
        assert_eq!(status, PASSED, "{what}: {j}");
        assert_eq!(j["code"], PASSED_CODE, "{what}");
        let events = events_of(&s.state, "ssh_exec");
        let e = &events[0];
        assert_eq!(e["event"]["reason"], PASSED_CODE, "{what}");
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
    assert_key_read_only_by(&s, 14);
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
        json!({ "target": "docker1-read", "argv": ["tf", "plan"] }),
    )
    .await;
    assert_eq!(status, PASSED);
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
    // A rule with no profile records none. (On the free read target, so the
    // request is not held for an approval nobody gives.)
    let (status, j) = exec(&s, json!({ "target": "docker1-read", "argv": ["ls"] })).await;
    assert_eq!(status, PASSED, "{j}");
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
            json!({ "target": "docker1-read", "argv": argv }),
        )
        .await;
        assert_eq!(status, PASSED, "{argv}: {j}");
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
    assert_key_read_only_by(&s, 2);
}

/// A profile's git key is a credential of the request: listed after the
/// profile's placeholders, checked against the key's policy with a refusal
/// that names the profile, and never named for an agent that may use it.
#[tokio::test]
async fn a_git_key_the_policy_refuses_is_403_naming_the_profile_and_not_the_item() {
    let s = setup().await;
    // `vault_ro` and the key items are covered, the git key's item is not.
    let (_, narrow) = make_agent_with(
        &s.app,
        "narrow-git",
        r#"["docker1_*","vault_*"]"#,
        r#"["*"]"#,
    )
    .await;
    let (status, j) = exec_as(
        &s.app,
        &narrow,
        json!({ "target": "docker1-ro", "argv": ["tf", "git"] }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{j}");
    let message = j["error"].as_str().unwrap();
    assert!(
        message.contains("the git key of profile git") && message.contains("SSH target docker1-ro"),
        "{message}"
    );
    assert!(!message.contains(GIT_KEY_ITEM), "{message}");
    let e = one_event(&s.state);
    assert_eq!(e["event"]["reason"], "credential_out_of_scope");
    // The operator's event lists the git key last, after the profile's items.
    assert_eq!(
        e["ferrowarden"]["credentials"],
        json!([KEY_ITEM, "vault_ro", GIT_KEY_ITEM])
    );
    // An agent whose policy covers it goes on to the usual answer, and the
    // event lists it.
    let (status, j) = exec(
        &s,
        json!({ "target": "docker1-read", "argv": ["tf", "git"] }),
    )
    .await;
    assert_eq!(status, PASSED, "{j}");
    let events = events_of(&s.state, "ssh_exec");
    assert_eq!(
        events.first().unwrap()["ferrowarden"]["credentials"],
        json!([READ_KEY_ITEM, "vault_ro", GIT_KEY_ITEM])
    );
    assert_key_read_only_by(&s, 1);
}

/// The git key item's `ferrowarden_approval` counts for the approval
/// decision, and its item is among what the approval covers.
#[tokio::test]
async fn a_git_key_item_with_ferrowarden_approval_makes_the_request_held() {
    let s = setup_short().await;
    // The free git key goes straight on (a read rule, read credentials).
    let (status, j) = exec(
        &s,
        json!({ "target": "docker1-read", "argv": ["tf", "git"] }),
    )
    .await;
    assert_eq!(status, PASSED, "{j}");
    assert_eq!(s.state.approvals.counts(chrono::Utc::now()), (0, 0));
    // The held one is held, and the event lists it.
    let (_, view) = held(
        &s,
        &s.token,
        json!({ "target": "docker1-read", "argv": ["tf", "githeld"] }),
    )
    .await;
    assert_eq!(view.kind, crate::approvals::ApprovalKind::SshExec);
    let events = events_of(&s.state, "ssh_exec");
    let e = events.first().unwrap();
    assert_eq!(e["event"]["reason"], "approval_pending");
    assert_eq!(
        e["ferrowarden"]["credentials"],
        json!([READ_KEY_ITEM, GIT_KEY_HELD_ITEM])
    );
    assert_eq!(details(e)["approval_required"], true);
    assert_key_read_only_by(&s, 1);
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
                bound(CredentialEntry::login("a", &["https://x.lab"])),
                bound(CredentialEntry::login("b", &["https://x.lab"])),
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
    let s = setup_short().await;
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

// ── The approval gate (kind `ssh_exec`) ───────────────────────────────────────

const MARKER: &str = "ARGV_MARKER_123";

fn details(e: &serde_json::Value) -> &serde_json::Value {
    &e["ferrowarden"]["details"]
}

/// Send `payload` and let the gate hold it until it is answered (the setup
/// waits [`WAIT_SHORT`], so use [`setup_short`]): the answer, and the one open approval it opened.
async fn held(
    s: &Setup,
    token: &str,
    payload: serde_json::Value,
) -> (serde_json::Value, PendingView) {
    let (status, j) = exec_as(&s.app, token, payload).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{j}");
    assert_eq!(j["code"], "approval_pending", "{j}");
    let id = j["approval_id"].as_str().unwrap();
    let view = s.state.approvals.get(id, chrono::Utc::now()).unwrap();
    (j, view)
}

#[tokio::test]
async fn a_read_rule_with_read_credentials_goes_straight_to_the_run_with_no_approval() {
    let s = setup().await;
    for argv in [json!(["ls", "-l"]), json!(["tf", "plan"])] {
        let (status, j) = exec(&s, json!({ "target": "docker1-read", "argv": argv })).await;
        assert_eq!(status, PASSED, "{argv}: {j}");
        assert_eq!(j["code"], PASSED_CODE);
    }
    assert_eq!(s.state.approvals.counts(chrono::Utc::now()), (0, 0));
    assert!(events_of(&s.state, "approval_requested").is_empty());
    for e in events_of(&s.state, "ssh_exec") {
        let d = details(&e);
        assert_eq!(d["approval_required"], false);
        for member in [
            "approval_result",
            "approval_shape",
            "approval_id",
            "approver",
            "grant_id",
        ] {
            assert!(d.get(member).is_none(), "{member}");
        }
    }
    assert_key_read_only_by(&s, 2);
}

#[tokio::test]
async fn a_write_rule_is_held_then_approved_for_that_one_request_and_used_up() {
    let s = setup_short().await;
    // Held: `approval_pending` with the id, as for a forward.
    let (j, view) = held(&s, &s.token, valid()).await;
    assert_eq!(view.kind, crate::approvals::ApprovalKind::SshExec);
    assert!(
        view.is_one_shot(),
        "a write rule approves exactly that request"
    );
    let ssh = view.ssh.as_ref().unwrap();
    assert_eq!(
        (ssh.target.as_str(), ssh.user.as_str()),
        ("docker1-ro", "agent-ro")
    );
    assert_eq!((ssh.rule_index, ssh.write_rule), (0, true));
    assert_eq!(ssh.program, "docker");
    assert_eq!(ssh.argv.as_ref().unwrap().args, ["docker", "ps"]);
    let id = j["approval_id"].as_str().unwrap().to_string();
    let e = one_event(&s.state);
    let d = details(&e);
    assert_eq!(e["event"]["reason"], "approval_pending");
    assert_eq!(e["http"]["response"]["status_code"], 403);
    assert_eq!(d["approval_result"], "pending");
    assert_eq!(d["approval_shape"], "one_shot");
    assert_eq!(d["approval_required"], true);
    assert!(d.get("approval_id").is_none(), "nothing was approved yet");
    // The prompt went out once, as `ssh_exec`, without the command.
    let requested = events_of(&s.state, "approval_requested");
    assert_eq!(requested.len(), 1);
    let r = details(&requested[0]);
    assert_eq!(
        (r["kind"].as_str(), r["approval_id"].as_str()),
        (Some("ssh_exec"), Some(id.as_str()))
    );
    assert_eq!(
        (r["target"].as_str(), r["rule_index"].as_u64()),
        (Some("docker1-ro"), Some(0))
    );
    assert_eq!(
        (r["rule_program"].as_str(), r["one_shot"].as_bool()),
        (Some("docker"), Some(true))
    );
    assert_vault_untouched(&s);

    // Approved with no duration (a duration is refused), then the retry
    // goes through the gate and on to the run, which stops at the key.
    let (status, j) = s.decide_with(&id, r#"{"minutes":5}"#).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{j}");
    let (status, j) = decide_as_approver(&s.state, &s.app, &id, "approve", None).await;
    assert_eq!(status, StatusCode::OK, "{j}");
    assert_eq!(j["kind"], "ssh_exec");
    assert_eq!(j["one_shot"], true);
    let (status, j) = exec(&s, valid()).await;
    assert_eq!(status, PASSED, "{j}");
    let events = events_of(&s.state, "ssh_exec");
    let d = details(&events[0]);
    assert_eq!(d["approval_id"], id.as_str());
    assert_eq!(d["approval_result"], "one_shot");
    assert_eq!(d["approval_shape"], "one_shot");
    assert!(d["approver"].is_string() && d["via"] == "api");
    assert!(d.get("grant_id").is_none(), "a one-shot makes no grant");
    let granted = events_of(&s.state, "approval_granted");
    assert_names_decision(&events[0], &granted[0]);
    assert_eq!(s.state.approvals.counts(chrono::Utc::now()), (0, 0));
    assert_key_read_only_by(&s, 1);

    // Used up by that request: the same request asks again, and so does
    // another one.
    let (_, again) = held(&s, &s.token, valid()).await;
    assert_ne!(again.id, id);
    let (_, other) = held(
        &s,
        &s.token,
        json!({ "target": "docker1-ro", "argv": ["docker", "ps", "-a"] }),
    )
    .await;
    assert_ne!(other.id, again.id);
}

impl Setup {
    /// Approve with a body of `fields` next to the approver's code.
    async fn decide_with(&self, id: &str, fields: &str) -> (StatusCode, serde_json::Value) {
        decide_as_approver(&self.state, &self.app, id, "approve", Some(fields)).await
    }
}

#[tokio::test]
async fn a_request_held_and_approved_while_it_waits_goes_on_to_the_run() {
    let s = setup().await;
    let (app, token) = (s.app.clone(), s.token.clone());
    let sent = tokio::spawn(async move { exec_as(&app, &token, valid()).await });
    let open = wait_for_pending(&s.state, 1).await;
    let (status, j) = decide_as_approver(&s.state, &s.app, &open[0].id, "approve", None).await;
    assert_eq!(status, StatusCode::OK, "{j}");
    let (status, j) = sent.await.unwrap();
    assert_eq!(status, PASSED, "{j}");
    let e = one_event(&s.state);
    let d = details(&e);
    assert_eq!(d["approval_id"], open[0].id.as_str());
    assert_eq!(d["approval_result"], "one_shot");
    assert_eq!(e["event"]["reason"], PASSED_CODE);
}

#[tokio::test]
async fn a_denied_command_is_answered_approval_denied_and_stays_denied_for_a_while() {
    let s = setup().await;
    let (app, token) = (s.app.clone(), s.token.clone());
    let sent = tokio::spawn(async move { exec_as(&app, &token, valid()).await });
    let open = wait_for_pending(&s.state, 1).await;
    let (status, j) = decide_as_approver(&s.state, &s.app, &open[0].id, "deny", None).await;
    assert_eq!(status, StatusCode::OK, "{j}");
    let (status, j) = sent.await.unwrap();
    assert_eq!(
        (status, j["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("approval_denied"))
    );
    // The same command is refused again, with nobody asked; another is asked.
    let (status, j) = exec(&s, valid()).await;
    assert_eq!(
        (status, j["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("approval_denied"))
    );
    assert_eq!(s.state.approvals.counts(chrono::Utc::now()), (0, 0));
    let events = events_of(&s.state, "ssh_exec");
    assert_eq!(events.len(), 2);
    for e in &events {
        assert_eq!(details(e)["approval_result"], "denied");
        assert_eq!(e["event"]["reason"], "approval_denied");
        assert!(details(e).get("approval_id").is_none());
    }
    // Another command is asked: its request is held, with an approval of
    // its own (it is dropped when the test ends).
    let (app, token) = (s.app.clone(), s.token.clone());
    let other_sent = tokio::spawn(async move {
        exec_as(
            &app,
            &token,
            json!({ "target": "docker1-ro", "argv": ["docker", "ps", "-a"] }),
        )
        .await
    });
    let open_now = wait_for_pending(&s.state, 1).await;
    assert_ne!(open_now[0].id, open[0].id);
    other_sent.abort();
}

#[tokio::test]
async fn a_read_rule_held_by_a_credential_gets_a_grant_for_the_target_and_profile() {
    let s = setup_short().await;
    let state_cmd = |args: &[&str]| {
        let argv: Vec<&str> = ["tf", "state"].iter().chain(args).copied().collect();
        json!({ "target": "docker1-ro", "argv": argv })
    };
    // Held through `vault_rw` (profile `held`): a grant, not a one-shot.
    let (j, view) = held(&s, &s.token, state_cmd(&["list"])).await;
    assert!(
        !view.is_one_shot(),
        "a read rule held by a credential gets a grant"
    );
    assert_eq!(view.max_minutes, 480);
    assert!(
        view.ssh.as_ref().unwrap().argv.is_none(),
        "a grant shows the rule, not one argv"
    );
    let e = one_event(&s.state);
    assert_eq!(details(&e)["approval_shape"], "grant");
    // A minutes is required, and not above what the items allow.
    let id = j["approval_id"].as_str().unwrap();
    let (status, _) = decide_as_approver(&s.state, &s.app, id, "approve", None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, j) = s.decide_with(id, r#"{"minutes":5}"#).await;
    assert_eq!(status, StatusCode::OK, "{j}");
    assert_eq!(j["kind"], "ssh_exec");
    let grant_id = j["grant"]["id"].as_str().unwrap().to_string();
    assert_eq!(j["grant"]["ssh"]["target"], "docker1-ro");
    assert_eq!(j["grant"]["ssh"]["profile"], "held");
    assert!(j["grant"].get("origin").is_none());

    // A different command the same rule allows passes the gate: no hold.
    let (status, j) = exec(&s, state_cmd(&["show", "x", "--other-args"])).await;
    assert_eq!(status, PASSED, "{j}");
    let events = events_of(&s.state, "ssh_exec");
    let d = details(&events[0]);
    assert_eq!(d["approval_result"], "granted_by_grant");
    assert_eq!(d["approval_shape"], "grant");
    assert_eq!(d["grant_id"], grant_id.as_str());
    assert_eq!(d["approval_id"], id);
    assert_eq!(events_of(&s.state, "approval_requested").len(), 1);

    // Another profile of the same target, with the same item: held again.
    let (_, other) = held(
        &s,
        &s.token,
        json!({ "target": "docker1-ro", "argv": ["tf", "out", "x"] }),
    )
    .await;
    assert_eq!(
        other.ssh.as_ref().unwrap().profile.as_deref(),
        Some("held2")
    );
    assert_ne!(other.id, id);
    // Another key: held.
    let (_, token_b) = make_agent(&s.app, "agent-b").await;
    let (_, for_b) = held(&s, &token_b, state_cmd(&["list"])).await;
    assert_eq!(for_b.key_name, "agent-b");
    // The admin API lists the grant with `ssh` and no origin, and the open
    // approvals the same way.
    let (status, listed) = admin(&s.app, "GET", "/v1/admin/approvals", None).await;
    assert_eq!(status, StatusCode::OK);
    let grant = &listed["grants"][0];
    assert_eq!(grant["id"], grant_id.as_str());
    assert_eq!(grant["ssh"]["rule_index"], 13);
    assert!(grant.get("origin").is_none());
    let pending = &listed["pending"][0];
    assert_eq!(pending["kind"], "ssh_exec");
    assert!(pending.get("origin").is_none() && pending.get("method").is_none());
    assert!(pending.get("url").is_none());
    assert_key_read_only_by(&s, 1);
}

#[tokio::test]
async fn a_read_rule_held_by_a_credential_that_needs_approval_every_use_is_a_one_shot() {
    let s = setup_short().await;
    {
        let mut creds = s.state.credentials.write().await;
        creds.get_mut("vault_rw").unwrap()[0].approval_cap =
            crate::vault::model::ApprovalCap::Minutes(0);
    }
    let (_, view) = held(
        &s,
        &s.token,
        json!({ "target": "docker1-ro", "argv": ["tf", "state", "list"] }),
    )
    .await;
    assert!(view.is_one_shot());
    assert_eq!(view.max_item.as_deref(), Some("vault_rw"));
    assert_eq!(
        view.ssh.as_ref().unwrap().argv.as_ref().unwrap().args,
        ["tf", "state", "list"]
    );
    let e = one_event(&s.state);
    assert_eq!(details(&e)["approval_shape"], "one_shot");
}

#[tokio::test]
async fn the_command_is_shown_to_the_approver_and_is_in_no_event_notice_or_log() {
    let s = setup_short().await;
    let (_, view) = held(
        &s,
        &s.token,
        json!({ "target": "docker1-ro", "argv": ["docker", "ps", MARKER] }),
    )
    .await;
    // Where it may be: the admin API's view of the approval.
    let (status, listed) = admin(&s.app, "GET", "/v1/admin/approvals", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        listed.to_string().contains(MARKER),
        "the approver sees the argv"
    );
    assert_eq!(listed["pending"][0]["ssh"]["argv"]["args"][2], MARKER);
    // Where it may not: every event (the request's, the prompt's), then
    // after the decision too.
    let (status, _) = decide_as_approver(&s.state, &s.app, &view.id, "approve", None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = exec(
        &s,
        json!({ "target": "docker1-ro", "argv": ["docker", "ps", MARKER] }),
    )
    .await;
    assert_eq!(status, PASSED);
    let text = all_events_text(&s.state);
    assert!(!text.contains(MARKER), "an event holds the argv: {text}");
    // What the notifier gets of the prompt, as the notifier is given it.
    for requested in events_of(&s.state, "approval_requested") {
        let text = requested.to_string();
        assert!(!text.contains(MARKER), "{text}");
        assert!(!text.contains("agent-ro"), "no user: {text}");
        assert!(!text.contains("docker1.lab"), "no host: {text}");
    }
}

#[tokio::test]
async fn changing_or_deleting_a_target_clears_its_approvals_and_grants_and_says_why() {
    for delete in [false, true] {
        let s = setup_short().await;
        // A grant, an open grant approval (another key), an open one-shot.
        let (_, view) = held(
            &s,
            &s.token,
            json!({ "target": "docker1-ro", "argv": ["tf", "state", "a"] }),
        )
        .await;
        let (status, _) = s.decide_with(&view.id, r#"{"minutes":5}"#).await;
        assert_eq!(status, StatusCode::OK);
        let (_, token_b) = make_agent(&s.app, "agent-b").await;
        let (_, open_grant) = held(
            &s,
            &token_b,
            json!({ "target": "docker1-ro", "argv": ["tf", "state", "a"] }),
        )
        .await;
        let (_, open_once) = held(&s, &s.token, valid()).await;
        // A grant for the other target stays.
        let (_, other) = held(
            &s,
            &s.token,
            json!({ "target": "docker1-rw", "argv": ["ls", "/srv"] }),
        )
        .await;
        let (status, _) = s.decide_with(&other.id, r#"{"minutes":5}"#).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(s.state.approvals.counts(chrono::Utc::now()), (2, 2));

        let (status, j) = if delete {
            admin(&s.app, "DELETE", "/v1/admin/ssh/targets/docker1-ro", None).await
        } else {
            admin(
                &s.app,
                "PATCH",
                "/v1/admin/ssh/targets/docker1-ro",
                Some(r#"{"port":2222}"#),
            )
            .await
        };
        assert_eq!(status, StatusCode::OK, "{j}");
        let cause = if delete {
            "ssh_target_delete"
        } else {
            "ssh_target_change"
        };
        let (pending, grants) = s.state.approvals.list(chrono::Utc::now());
        assert_eq!(pending.len(), 0, "{delete}");
        assert_eq!(grants.len(), 1, "only the other target's grant stays");
        assert_eq!(grants[0].ssh.as_ref().unwrap().target, "docker1-rw");
        let causes = |action: &str| -> Vec<(String, String)> {
            let mut out: Vec<_> = events_of(&s.state, action)
                .iter()
                .map(|e| {
                    (
                        details(e)["cause"].as_str().unwrap().to_string(),
                        details(e)["host"].as_str().unwrap().to_string(),
                    )
                })
                .collect();
            out.sort();
            out
        };
        assert_eq!(
            causes("grant_revoked"),
            [(cause.to_string(), "docker1-ro".to_string())]
        );
        assert_eq!(causes("approval_expired").len(), 2);
        assert!(causes("approval_expired")
            .iter()
            .all(|(c, h)| c == cause && h == "docker1-ro"));
        let _ = (open_grant, open_once);
    }
}

#[tokio::test]
async fn a_change_that_leaves_the_target_as_it_was_clears_nothing() {
    let s = setup_short().await;
    let (_, view) = held(&s, &s.token, valid()).await;
    let before = s.state.ssh_targets.get("docker1-ro").unwrap().version();
    // The port is 22 already: nothing changes, so the version does not.
    let (status, j) = admin(
        &s.app,
        "PATCH",
        "/v1/admin/ssh/targets/docker1-ro",
        Some(r#"{"port":22}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{j}");
    assert_eq!(j["version"], before.as_str());
    assert!(s
        .state
        .approvals
        .get(&view.id, chrono::Utc::now())
        .is_some());
    assert!(events_of(&s.state, "approval_expired").is_empty());
    // A real change after it clears the open one-shot.
    let (status, j) = admin(
        &s.app,
        "PATCH",
        "/v1/admin/ssh/targets/docker1-ro",
        Some(r#"{"port":2200}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{j}");
    assert!(s
        .state
        .approvals
        .get(&view.id, chrono::Utc::now())
        .is_none());
    assert_eq!(events_of(&s.state, "approval_expired").len(), 1);
}

#[tokio::test]
async fn revoking_the_key_or_locking_the_vault_clears_ssh_approvals_and_grants() {
    let s = setup_short().await;
    let (key_id, token) = make_agent(&s.app, "agent-c").await;
    let (_, view) = held(
        &s,
        &token,
        json!({ "target": "docker1-ro", "argv": ["tf", "state", "a"] }),
    )
    .await;
    let (status, _) = s.decide_with(&view.id, r#"{"minutes":5}"#).await;
    assert_eq!(status, StatusCode::OK);
    let (_, open) = held(
        &s,
        &token,
        json!({ "target": "docker1-ro", "argv": ["docker", "ps"] }),
    )
    .await;
    assert_eq!(s.state.approvals.counts(chrono::Utc::now()), (1, 1));
    let (status, _) = admin(&s.app, "DELETE", &format!("/v1/admin/keys/{key_id}"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(s.state.approvals.counts(chrono::Utc::now()), (0, 0));
    let causes: Vec<String> = ["approval_expired", "grant_revoked"]
        .iter()
        .flat_map(|a| events_of(&s.state, a))
        .map(|e| details(&e)["cause"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(causes, ["key_revoke", "key_revoke"]);
    assert_ne!(open.id, view.id);

    // The vault locking clears the others: a pending SSH approval and a live
    // SSH grant, through the transition itself.
    let (_, held_again) = held(&s, &s.token, valid()).await;
    let (_, for_grant) = held(
        &s,
        &s.token,
        json!({ "target": "docker1-ro", "argv": ["tf", "state", "b"] }),
    )
    .await;
    let (status, _) = s.decide_with(&for_grant.id, r#"{"minutes":5}"#).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(s.state.approvals.counts(chrono::Utc::now()), (1, 1));
    s.state.set_locked("test").await;
    assert_eq!(s.state.approvals.counts(chrono::Utc::now()), (0, 0));
    assert!(s
        .state
        .approvals
        .get(&held_again.id, chrono::Utc::now())
        .is_none());
    let last = events_of(&s.state, "approval_expired");
    assert_eq!(details(&last[0])["cause"], "vault_lock");
    assert_eq!(details(&last[0])["approval_id"], held_again.id.as_str());
    let grants = events_of(&s.state, "grant_revoked");
    assert_eq!(details(&grants[0])["cause"], "vault_lock");
}

// ── A target that changes under a request ─────────────────────────────────────

#[tokio::test]
async fn a_request_checked_against_a_retired_version_is_409_and_opens_nothing() {
    let s = setup_short().await;
    // The live version is retired as a change would retire it, so that the
    // request below is one that was checked against a version that is gone.
    let version = s.state.ssh_targets.get("docker1-ro").unwrap().version();
    crate::approvals::ssh_target_changed(
        &s.state,
        "docker1-ro",
        Some(&version),
        Some("some-other-version"),
        crate::approvals::ClearCause::SshTargetChange,
    );
    for body in [
        // A one-shot (a write rule) and a grant (a read rule held by its
        // profile's credential).
        valid(),
        json!({ "target": "docker1-ro", "argv": ["tf", "state", "list"] }),
    ] {
        let (status, j) = exec(&s, body).await;
        assert_eq!(status, StatusCode::CONFLICT, "{j}");
        assert_eq!(j["code"], "ssh_target_changed");
        assert!(
            j["error"]
                .as_str()
                .unwrap()
                .contains("send the request again"),
            "{j}"
        );
        assert!(j.get("approval_id").is_none(), "{j}");
    }
    // Nothing was opened, asked or counted.
    assert_eq!(s.state.approvals.counts(chrono::Utc::now()), (0, 0));
    assert!(events_of(&s.state, "approval_requested").is_empty());
    for e in events_of(&s.state, "ssh_exec") {
        assert_eq!(e["event"]["reason"], "ssh_target_changed");
        assert_eq!(e["http"]["response"]["status_code"], 409);
        assert!(details(&e).get("approval_id").is_none());
    }
    assert_vault_untouched(&s);
}

#[tokio::test]
async fn a_held_request_is_answered_ssh_target_changed_when_its_target_changes() {
    let s = setup().await;
    let (app, token) = (s.app.clone(), s.token.clone());
    let sent = tokio::spawn(async move { exec_as(&app, &token, valid()).await });
    let open = wait_for_pending(&s.state, 1).await;
    let (status, j) = admin(
        &s.app,
        "PATCH",
        "/v1/admin/ssh/targets/docker1-ro",
        Some(r#"{"port":2222}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{j}");
    let (status, j) = sent.await.unwrap();
    // Not `approval_pending` with an id nobody can approve any more.
    assert_eq!(
        (status, j["code"].as_str()),
        (StatusCode::CONFLICT, Some("ssh_target_changed")),
        "{j}"
    );
    assert!(j.get("approval_id").is_none(), "{j}");
    let e = one_event(&s.state);
    assert_eq!(e["event"]["reason"], "ssh_target_changed");
    assert!(
        s.state
            .approvals
            .get(&open[0].id, chrono::Utc::now())
            .is_none(),
        "the approval was removed"
    );
    // The same command asks again, for the new version.
    let (app, token) = (s.app.clone(), s.token.clone());
    let again = tokio::spawn(async move { exec_as(&app, &token, valid()).await });
    let open_again = wait_for_pending(&s.state, 1).await;
    assert_ne!(open_again[0].id, open[0].id);
    assert_ne!(
        open_again[0].ssh.as_ref().unwrap().target_version,
        open[0].ssh.as_ref().unwrap().target_version
    );
    again.abort();
}

#[tokio::test]
async fn a_change_that_fails_clears_nothing_and_retires_nothing() {
    let s = setup_short().await;
    let (_, view) = held(&s, &s.token, valid()).await;
    // A `base` that is not the target's version: refused, nothing changes.
    let (status, j) = admin(
        &s.app,
        "PATCH",
        "/v1/admin/ssh/targets/docker1-ro",
        Some(r#"{"port":2222,"base":"not-the-version"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{j}");
    let (status, j) = admin(
        &s.app,
        "DELETE",
        "/v1/admin/ssh/targets/docker1-ro?base=not-the-version",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{j}");
    assert!(s
        .state
        .approvals
        .get(&view.id, chrono::Utc::now())
        .is_some());
    assert!(events_of(&s.state, "approval_expired").is_empty());
    // The same command still reaches the gate (and is held again), not 409.
    let (j, again) = held(&s, &s.token, valid()).await;
    assert_eq!(j["code"], "approval_pending");
    assert_eq!(again.id, view.id);
}

#[tokio::test]
async fn a_target_deleted_and_made_again_has_a_new_version_and_asks_again() {
    let s = setup_short().await;
    let target = s.state.ssh_targets.get("docker1-rw").unwrap();
    let (status, _) = admin(&s.app, "DELETE", "/v1/admin/ssh/targets/docker1-rw", None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, j) = admin(
        &s.app,
        "POST",
        "/v1/admin/ssh/targets",
        Some(
            &json!({
                "name": "docker1-rw",
                "host": target.host,
                "user": target.user,
                "key": target.key,
                "host_keys": target.host_key_lines(),
                "rules": target.rule_specs(),
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{j}");
    // The version covers the time the target was made, so the recreated
    // target is another version than the deleted one, which is stale.
    let recreated = j["version"].as_str().unwrap().to_string();
    assert_ne!(recreated, target.version().as_str());
    let (j, view) = held(
        &s,
        &s.token,
        json!({ "target": "docker1-rw", "argv": ["systemctl", "restart", "app"] }),
    )
    .await;
    assert_eq!(j["code"], "approval_pending");
    assert_eq!(view.ssh.as_ref().unwrap().target_version, recreated);
}

// ── What the approval is bound to ─────────────────────────────────────────────

#[tokio::test]
async fn an_approval_is_for_the_effective_timeout_and_the_default_is_the_default() {
    let s = setup_short().await;
    let with = |timeout: Option<u64>| {
        let mut body = valid();
        if let Some(t) = timeout {
            body["timeout_secs"] = json!(t);
        }
        body
    };
    // Approved for the default (stated).
    let (_, view) = held(&s, &s.token, with(Some(120))).await;
    let (status, j) = decide_as_approver(&s.state, &s.app, &view.id, "approve", None).await;
    assert_eq!(status, StatusCode::OK, "{j}");
    // The same command with an hour is another request: it does not use the
    // approval, and asks again.
    let (j, other) = held(&s, &s.token, with(Some(3600))).await;
    assert_eq!(j["code"], "approval_pending");
    assert_ne!(other.id, view.id);
    // Leaving the timeout out is asking for the default: it uses the
    // approval (and the answer is that of a request that passed).
    let (status, j) = exec(&s, with(None)).await;
    assert_eq!(status, PASSED, "{j}");
    let events = events_of(&s.state, "ssh_exec");
    assert_eq!(details(&events[0])["approval_id"], view.id.as_str());
}

#[tokio::test]
async fn the_reasons_of_a_credential_with_a_selector_are_shown_by_its_item() {
    let s = setup_short().await;
    // `registry_rw` carries the approval field; the request names it as
    // `registry_rw:username`. A write rule makes this a one-shot.
    let (_, view) = held(
        &s,
        &s.token,
        json!({
            "target": "docker1-ro",
            "argv": ["cat"],
            "stdin": "{{vault:registry_rw:username}}",
        }),
    )
    .await;
    assert!(view.is_one_shot());
    let item = view
        .items
        .iter()
        .find(|n| n.item == "registry_rw:username")
        .expect("listed by the name the request used");
    assert_eq!(item.reasons.names(), ["vault_field"], "{:?}", view.items);
    // The target's key is a write key, so it is held too, under its own name.
    let key = view.items.iter().find(|n| n.item == KEY_ITEM).unwrap();
    assert_eq!(key.reasons.names(), ["vault_field"]);
    // The prompt's event says the same.
    let requested = events_of(&s.state, "approval_requested");
    assert_eq!(
        details(&requested[0])["reasons"]["registry_rw:username"],
        json!(["vault_field"])
    );
}

#[tokio::test]
async fn the_admin_view_marks_an_argument_that_was_cut() {
    let s = setup_short().await;
    let long = "x".repeat(300);
    let exact = "y".repeat(crate::approvals::MAX_SHOWN_ARG_CHARS);
    let (_, view) = held(
        &s,
        &s.token,
        json!({ "target": "docker1-ro", "argv": ["docker", "ps", long, exact] }),
    )
    .await;
    let (status, listed) = admin(&s.app, "GET", "/v1/admin/approvals", None).await;
    assert_eq!(status, StatusCode::OK);
    let argv = &listed["pending"][0]["ssh"]["argv"];
    assert_eq!(argv["truncated"], json!([2]), "{argv}");
    assert_eq!(argv["omitted"], 0);
    assert_eq!(argv["args"][2].as_str().unwrap().len(), 256);
    // The approval page shows it too.
    let _ = view;
}

// ── The size of an event with many grants ─────────────────────────────────────

#[tokio::test]
async fn an_event_naming_many_grants_and_many_credentials_fits_one_datagram() {
    // 64 credentials with names of 128 four-byte characters, each covered by
    // a grant of its own given to an approver with a name as long as one can
    // be. The request names all of them: the credential list is full, the
    // approval list is full, and so is the attribution.
    let s = setup().await;
    let names: Vec<String> = (0..64)
        .map(|i| format!("{i:02}{}", "\u{1F511}".repeat(126)))
        .collect();
    {
        let mut creds = s.state.credentials.write().await;
        for (i, name) in names.iter().enumerate() {
            let mut entry = bound(CredentialEntry::login(&format!("g{i}"), &["https://x.lab"]));
            entry.approval_required = true;
            creds.insert(name.clone(), vec![entry]);
        }
    }
    let placeholder = |n: &String| format!("{{{{vault:'{n}'}}}}");
    for (i, name) in names.iter().enumerate() {
        let (app, token) = (s.app.clone(), s.token.clone());
        let payload = json!({
            "target": "docker1-ro",
            "argv": ["tf", "in"],
            "stdin": placeholder(name),
        });
        let sent = tokio::spawn(async move { exec_as(&app, &token, payload).await });
        let open = wait_for_pending(&s.state, 1).await;
        let approver = format!("{i:02}{}", "a".repeat(crate::approvers::MAX_NAME_LEN - 2));
        let enrolment = s
            .state
            .approvers
            .enrol_unbounded(&approver, chrono::Utc::now())
            .unwrap();
        let code =
            crate::vault::totp::code(&enrolment.secret, crate::approvers::unix_now()).unwrap();
        let (status, _, j) = call(
            &s.app,
            "POST",
            &format!("/v1/admin/approvals/{}/approve", open[0].id),
            &ADMIN,
            Some(
                &json!({ "approver": approver, "code": code.to_string(), "minutes": 5 })
                    .to_string(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{j}");
        let (status, j) = sent.await.unwrap();
        assert_eq!(status, PASSED, "{j}");
    }
    let stdin: String = names.iter().map(placeholder).collect();
    let (status, j) = exec(
        &s,
        json!({ "target": "docker1-ro", "argv": ["tf", "in"], "stdin": stdin }),
    )
    .await;
    assert_eq!(status, PASSED, "{j}");
    let events = events_of(&s.state, "ssh_exec");
    // The newest first.
    let e = &events[0];
    let d = details(e);
    assert_eq!(d["approval_result"], "granted_by_grant");
    let attributed = d["approvals"].as_array().unwrap().len();
    let attribution_omitted = d
        .get("approvals_omitted")
        .map_or(0, |n| n.as_u64().unwrap()) as usize;
    assert!(attributed > 0);
    assert_eq!(attributed + attribution_omitted, 64);
    let listed = d["approval"].as_array().unwrap().len();
    let listing_omitted = d.get("approval_omitted").map_or(0, |n| n.as_u64().unwrap()) as usize;
    // The 64 credentials and the target's write key.
    assert_eq!(listed + listing_omitted, 65);
    // Those that are listed are the first ones, in order.
    assert!(d["approvals"][0]["approval_id"].is_string());
    let len = e.to_string().len();
    assert!(len + 512 <= crate::events::sinks::MAX_UDP_DATAGRAM, "{len}");
}

#[tokio::test]
async fn every_ssh_approval_event_after_a_decision_names_the_target_as_host() {
    let s = setup_short().await;
    // A one-shot approved through the admin API.
    let (_, once) = held(&s, &s.token, valid()).await;
    let (status, _) = decide_as_approver(&s.state, &s.app, &once.id, "approve", None).await;
    assert_eq!(status, StatusCode::OK);
    // A grant, which then ends by itself.
    let (_, view) = held(
        &s,
        &s.token,
        json!({ "target": "docker1-ro", "argv": ["tf", "state", "a"] }),
    )
    .await;
    let (status, _) = s.decide_with(&view.id, r#"{"minutes":5}"#).await;
    assert_eq!(status, StatusCode::OK);
    crate::approvals::sweep_once(&s.state, chrono::Utc::now() + chrono::Duration::hours(2));
    for action in ["approval_granted", "grant_expired"] {
        let events = events_of(&s.state, action);
        assert!(!events.is_empty(), "{action}");
        for e in events {
            assert_eq!(details(&e)["host"], "docker1-ro", "{action}: {e}");
        }
    }
    assert_eq!(events_of(&s.state, "approval_granted").len(), 2);
}

// ── Approved, then the target changed before the waiter used it ──────────────

#[tokio::test]
async fn an_approval_that_a_target_change_removed_before_the_waiter_used_it_is_409() {
    // The runtime runs one task at a time, so nothing but this test runs
    // between the decision and the change: the waiter is woken by the
    // decision and finds the approval gone.
    for (body, one_shot) in [
        (valid(), true),
        (
            json!({ "target": "docker1-ro", "argv": ["tf", "state", "list"] }),
            false,
        ),
    ] {
        let s = setup().await;
        let version = s.state.ssh_targets.get("docker1-ro").unwrap().version();
        let (app, token) = (s.app.clone(), s.token.clone());
        let sent = tokio::spawn(async move { exec_as(&app, &token, body).await });
        let open = wait_for_pending(&s.state, 1).await;
        assert_eq!(open[0].is_one_shot(), one_shot);
        let by = crate::approvals::Decider {
            approver: "tester",
            via: "api",
        };
        let now = chrono::Utc::now();
        if one_shot {
            s.state
                .approvals
                .approve_create(&open[0].id, Duration::from_secs(60), &by, now)
                .unwrap();
        } else {
            s.state
                .approvals
                .approve(
                    &open[0].id,
                    crate::approvals::new_id().unwrap(),
                    5,
                    &by,
                    now,
                )
                .unwrap();
        }
        crate::approvals::ssh_target_changed(
            &s.state,
            "docker1-ro",
            Some(&version),
            Some("another-version"),
            crate::approvals::ClearCause::SshTargetChange,
        );
        let (status, j) = sent.await.unwrap();
        assert_eq!(
            (status, j["code"].as_str()),
            (StatusCode::CONFLICT, Some("ssh_target_changed")),
            "one_shot {one_shot}: {j}"
        );
        assert!(j.get("approval_id").is_none(), "{j}");
    }
}

// ── Two identical one-shot requests, one approval ────────────────────────────

#[tokio::test]
async fn the_identical_one_shot_that_lost_the_approval_is_asked_again_with_a_new_id() {
    let s = setup().await;
    let first = {
        let (app, token) = (s.app.clone(), s.token.clone());
        tokio::spawn(async move { exec_as(&app, &token, valid()).await })
    };
    let second = {
        let (app, token) = (s.app.clone(), s.token.clone());
        tokio::spawn(async move { exec_as(&app, &token, valid()).await })
    };
    // One approval for both (the second reused the first's).
    let open = wait_for_pending(&s.state, 1).await;
    wait_for_held_requests(&s.state, 2).await;
    assert_eq!(s.state.approvals.list(chrono::Utc::now()).0.len(), 1);
    assert!(open[0].is_one_shot());
    let (status, _) = decide_as_approver(&s.state, &s.app, &open[0].id, "approve", None).await;
    assert_eq!(status, StatusCode::OK);

    // One request used the approval (and went on to the run); the other
    // found it used up, and is asked again as a request that arrives now:
    // a NEW approval, never the id of the one that is used up.
    let (ra, rb) = (first.await.unwrap(), second.await.unwrap());
    let (used, lost) = if ra.0 == PASSED { (ra, rb) } else { (rb, ra) };
    assert_eq!(used.0, PASSED, "{used:?} {lost:?}");
    assert_eq!(lost.0, StatusCode::FORBIDDEN, "{lost:?}");
    assert_eq!(lost.1["code"], "approval_pending");
    let new_id = lost.1["approval_id"].as_str().unwrap();
    assert_ne!(new_id, open[0].id);
    let now_open = s.state.approvals.list(chrono::Utc::now()).0;
    assert_eq!(now_open.len(), 1);
    assert_eq!(now_open[0].id, new_id);
    assert_eq!(events_of(&s.state, "approval_requested").len(), 2);
}

// ── A request from before a clearing ─────────────────────────────────────────

/// A request that is held at the target store (where the test stalls it) after
/// it authenticated, so that the test can end the key's or the vault's life
/// before the request reaches the approval gate.
async fn stalled_at_the_store(
    s: &Setup,
    token: &str,
    held_store: &std::sync::MutexGuard<'_, ()>,
    body: serde_json::Value,
) -> tokio::task::JoinHandle<(StatusCode, serde_json::Value)> {
    let _ = held_store;
    let (app, token) = (s.app.clone(), token.to_string());
    let sent = tokio::spawn(async move { exec_as(&app, &token, body).await });
    for _ in 0..500 {
        if s.state.ssh_targets.agent_calls_in() == 1 {
            return sent;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the request never reached the target store");
}

// The store is held across the awaits on purpose: that is the stall.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread")]
async fn a_key_revoked_or_changed_while_a_request_is_checked_opens_no_approval() {
    for change in ["revoke", "policy"] {
        let s = setup_short().await;
        let (key_id, token) = make_agent(&s.app, "agent-c").await;
        let held_store = s.state.ssh_targets.stall();
        // A one-shot and a grant are the same here: both are refused.
        let sent = stalled_at_the_store(&s, &token, &held_store, valid()).await;
        let (status, _) = if change == "revoke" {
            admin(&s.app, "DELETE", &format!("/v1/admin/keys/{key_id}"), None).await
        } else {
            admin(
                &s.app,
                "PATCH",
                &format!("/v1/admin/keys/{key_id}"),
                Some(r#"{"credentials":["*"],"methods":["GET"]}"#),
            )
            .await
        };
        assert_eq!(status, StatusCode::OK, "{change}");
        drop(held_store);
        let (status, j) = sent.await.unwrap();
        assert_eq!(
            (status, j["code"].as_str()),
            (StatusCode::CONFLICT, Some("key_changed")),
            "{change}: {j}"
        );
        assert!(j["error"]
            .as_str()
            .unwrap()
            .contains("send the request again"));
        assert!(j.get("approval_id").is_none(), "{j}");
        assert_eq!(s.state.approvals.counts(chrono::Utc::now()), (0, 0));
        assert!(events_of(&s.state, "approval_requested").is_empty());
        let e = one_event(&s.state);
        assert_eq!(e["event"]["reason"], "key_changed");
        assert_eq!(e["http"]["response"]["status_code"], 409);
    }
}

// The store is held across the awaits on purpose: that is the stall.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread")]
async fn a_vault_locked_while_a_request_is_checked_opens_no_approval() {
    let s = setup_short().await;
    let saved = s.state.credentials.read().await.clone();
    let held_store = s.state.ssh_targets.stall();
    let sent = stalled_at_the_store(&s, &s.token, &held_store, valid()).await;
    // The vault locks and is unlocked again, with the same credentials, before
    // the request gets to the gate: the request is from the vault session
    // that ended.
    s.state.set_locked("test").await;
    *s.state.credentials.write().await = saved;
    s.state.set_unlocked().await;
    drop(held_store);
    let (status, j) = sent.await.unwrap();
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{j}");
    assert_eq!(s.state.approvals.counts(chrono::Utc::now()), (0, 0));
    assert!(events_of(&s.state, "approval_requested").is_empty());
}

// ── What the approver is shown ───────────────────────────────────────────────

#[tokio::test]
async fn a_target_key_and_a_placeholder_with_the_same_label_are_both_listed_and_told_apart() {
    let s = setup_short().await;
    // The key item of this target is named like a placeholder's label:
    // `{{vault:registry_rw:username}}` is `registry_rw`'s field `username`.
    let label = "registry_rw:username";
    // A write key, since the rule is a write rule.
    let mut write_key = CredentialEntry::ssh_key("k9");
    write_key.approval_required = true;
    s.state
        .credentials
        .write()
        .await
        .insert(label.into(), vec![write_key]);
    let pin = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let (status, made) = admin(
        &s.app,
        "POST",
        "/v1/admin/ssh/targets",
        Some(
            &json!({
                "name": "clash",
                "host": "clash.lab",
                "user": "agent",
                "key": label,
                "host_keys": [pin.public_key().to_openssh().unwrap()],
                "rules": [{ "allow": "docker **", "stdin": true }],
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{made}");
    let (_, view) = held(
        &s,
        &s.token,
        json!({
            "target": "clash",
            "argv": ["docker", "ps"],
            "stdin": "{{vault:registry_rw:username}}",
        }),
    )
    .await;
    let names: Vec<&str> = view.items.iter().map(|n| n.item.as_str()).collect();
    assert_eq!(names, ["registry_rw:username (target key)", label]);
    // Both need approval, each under its own row.
    assert!(view.items[0].reasons.vault_field);
    assert!(view.items[1].reasons.vault_field);
    let events = events_of(&s.state, "ssh_exec");
    assert_eq!(
        events[0]["ferrowarden"]["credentials"],
        json!(["registry_rw:username (target key)", label])
    );
}

/// A target `clash` whose key item is named `registry_rw:username` (a key
/// that needs approval, id `k9`), with `rules`. `{{vault:registry_rw:username}}`
/// is the item `registry_rw` (id `r2`, needs approval): another item with the
/// same label.
async fn clash_target(s: &Setup, rules: serde_json::Value) {
    let mut key = CredentialEntry::ssh_key("k9");
    key.approval_required = true;
    s.state
        .credentials
        .write()
        .await
        .insert("registry_rw:username".into(), vec![key]);
    let pin = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let (status, made) = admin(
        &s.app,
        "POST",
        "/v1/admin/ssh/targets",
        Some(
            &json!({
                "name": "clash",
                "host": "clash.lab",
                "user": "agent",
                "key": "registry_rw:username",
                "host_keys": [pin.public_key().to_openssh().unwrap()],
                "rules": rules,
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{made}");
}

async fn replace_item(s: &Setup, name: &str, id: &str) {
    s.state.credentials.write().await.get_mut(name).unwrap()[0].id = id.to_string();
}

#[tokio::test]
async fn a_grant_for_a_target_key_and_a_placeholder_of_its_label_keeps_both_items() {
    let s = setup_short().await;
    clash_target(
        &s,
        json!([{ "allow": "tf in", "kind": "read", "reads": ["/srv"], "stdin": true }]),
    )
    .await;
    let cmd = json!({
        "target": "clash",
        "argv": ["tf", "in"],
        "stdin": "{{vault:registry_rw:username}}",
    });
    let (j, view) = held(&s, &s.token, cmd.clone()).await;
    assert!(!view.is_one_shot(), "a read rule: a grant");
    let id = j["approval_id"].as_str().unwrap().to_string();
    let (status, j) = s.decide_with(&id, r#"{"minutes":5}"#).await;
    assert_eq!(status, StatusCode::OK, "{j}");
    // Both items, each with its own id.
    let mut pairs: Vec<(String, String)> = j["grant"]["credentials"]
        .as_array()
        .unwrap()
        .iter()
        .zip(j["grant"]["item_ids"].as_array().unwrap())
        .map(|(n, i)| {
            (
                n.as_str().unwrap().to_string(),
                i.as_str().unwrap().to_string(),
            )
        })
        .collect();
    pairs.sort();
    assert_eq!(
        pairs,
        [
            ("registry_rw".to_string(), "r2".to_string()),
            ("registry_rw:username".to_string(), "k9".to_string()),
        ]
    );
    // Through the gate on the grant, on to the run (which stops at the key):
    // the answer every later request that the grant covers must give too.
    let (status, j) = exec(&s, cmd.clone()).await;
    let baseline = (status, j["code"].clone());
    assert_eq!(baseline, (PASSED, json!(PASSED_CODE)), "{j}");
    let passed_on_the_grant = |s: &Setup| {
        let events = events_of(&s.state, "ssh_exec");
        details(&events[0])["approval_result"] == "granted_by_grant"
    };
    assert!(passed_on_the_grant(&s));

    // Either item replaced under its name: the grant does not cover it.
    for (name, new_id) in [
        ("registry_rw", "r2-new"),
        ("registry_rw:username", "k9-new"),
    ] {
        replace_item(&s, name, new_id).await;
        let (j, _) = held(&s, &s.token, cmd.clone()).await;
        let id = j["approval_id"].as_str().unwrap().to_string();
        let (status, j) = s.decide_with(&id, r#"{"minutes":5}"#).await;
        assert_eq!(status, StatusCode::OK, "{j}");
        let (status, j) = exec(&s, cmd.clone()).await;
        assert_eq!((status, j["code"].clone()), baseline, "{name}: {j}");
        assert!(passed_on_the_grant(&s), "{name}");
    }
}

#[tokio::test]
async fn a_one_shot_for_a_target_key_and_a_placeholder_of_its_label_is_lost_when_either_is_replaced(
) {
    let cmd = json!({
        "target": "clash",
        "argv": ["docker", "ps"],
        "stdin": "{{vault:registry_rw:username}}",
    });
    for name in ["registry_rw", "registry_rw:username"] {
        let s = setup_short().await;
        clash_target(&s, json!([{ "allow": "docker **", "stdin": true }])).await;
        let (j, view) = held(&s, &s.token, cmd.clone()).await;
        assert!(view.is_one_shot());
        let id = j["approval_id"].as_str().unwrap().to_string();
        let (status, j) = decide_as_approver(&s.state, &s.app, &id, "approve", None).await;
        assert_eq!(status, StatusCode::OK, "{j}");
        // One of the two items is replaced before the approved request is
        // sent again: it is another request, asked about again.
        replace_item(&s, name, "replaced").await;
        let (again, _) = held(&s, &s.token, cmd.clone()).await;
        assert_ne!(again["approval_id"], id.as_str(), "{name}");
    }
}

#[tokio::test]
async fn a_zero_cap_on_the_target_key_is_shown_as_the_target_key_not_as_the_placeholder_of_that_label(
) {
    let s = setup_short().await;
    // The key item of this target is named like a placeholder's label, and
    // its cap is `0`: the page must not send the approver to the placeholder.
    let label = "registry_rw:username";
    let mut key = CredentialEntry::ssh_key("k9");
    key.approval_required = true;
    key.approval_cap = crate::vault::model::ApprovalCap::Minutes(0);
    s.state
        .credentials
        .write()
        .await
        .insert(label.into(), vec![key]);
    let pin = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let (status, made) = admin(
        &s.app,
        "POST",
        "/v1/admin/ssh/targets",
        Some(
            &json!({
                "name": "clash",
                "host": "clash.lab",
                "user": "agent",
                "key": label,
                "host_keys": [pin.public_key().to_openssh().unwrap()],
                "rules": [{ "allow": "docker **", "stdin": true }],
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{made}");
    let (_, view) = held(
        &s,
        &s.token,
        json!({
            "target": "clash",
            "argv": ["docker", "ps"],
            "stdin": "{{vault:registry_rw:username}}",
        }),
    )
    .await;
    assert!(view.is_one_shot());
    // The API and the events keep the item's name; the pages get the label of
    // the row that owns the cap.
    assert_eq!(view.max_item.as_deref(), Some(label));
    assert_eq!(
        view.max_item_label.as_deref(),
        Some("registry_rw:username (target key)")
    );
    let requested = events_of(&s.state, "approval_requested");
    assert_eq!(
        details(&requested[0])["max_minutes_credential"],
        label,
        "the event keeps the item's name"
    );
}

#[tokio::test]
async fn a_write_rule_names_a_credential_as_the_reason_only_if_its_cap_is_zero() {
    let s = setup_short().await;
    let cap = |name: &'static str, minutes: u32| {
        let s = &s;
        async move {
            let mut map = s.state.credentials.write().await;
            map.get_mut(name).unwrap()[0].approval_cap =
                crate::vault::model::ApprovalCap::Minutes(minutes);
        }
    };
    let first = json!({
        "target": "docker1-ro",
        "argv": ["docker", "ps"],
        "stdin": "{{vault:registry_rw}}",
    });
    // A write rule with a credential whose cap is above zero: the rule is the
    // reason, no credential is named.
    cap("registry_rw", 10).await;
    let (_, view) = held(&s, &s.token, first).await;
    assert!(view.is_one_shot());
    assert_eq!(view.max_item, None);
    let requested = events_of(&s.state, "approval_requested");
    assert!(details(&requested[0])
        .get("max_minutes_credential")
        .is_none());
    // A free credential with a zero cap decides nothing either.
    cap("registry_token", 0).await;
    let both = json!({
        "target": "docker1-ro",
        "argv": ["docker", "ps", "again"],
        "stdin": "{{vault:registry_rw}}{{vault:registry_token}}",
    });
    let (_, view) = held(&s, &s.token, both).await;
    assert_eq!(view.max_item, None);
    // A credential that needs approval and has a zero cap is the reason.
    cap("registry_rw", 0).await;
    let third = json!({
        "target": "docker1-ro",
        "argv": ["docker", "ps", "third"],
        "stdin": "{{vault:registry_rw}}",
    });
    let (_, view) = held(&s, &s.token, third).await;
    assert_eq!(view.max_item.as_deref(), Some("registry_rw"));
}

// ── The targets known at start ───────────────────────────────────────────────

#[tokio::test]
async fn a_target_of_the_configuration_file_can_open_an_approval_right_after_start() {
    use crate::ssh::rules::RuleSpec;
    use crate::ssh::targets::TargetSpec;
    let pin = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let spec = TargetSpec {
        name: "from-toml".into(),
        host: "toml.lab".into(),
        port: 22,
        user: "agent".into(),
        key: KEY_ITEM.into(),
        host_keys: vec![pin.public_key().to_openssh().unwrap()],
        profile: None,
        rules: vec![RuleSpec {
            allow: "docker **".into(),
            kind: None,
            stdin: false,
            profile: None,
            reads: None,
            prepare: Vec::new(),
            bind_file: None,
            makes_bind_file: None,
            windows: Vec::new(),
        }],
        protected_paths: vec![],
        write_paths: Vec::new(),
        profiles: Default::default(),
    };
    let (app, state) = local_app(move |c| {
        c.approval.wait_secs = WAIT_SHORT;
        c.ssh = crate::config::SshConfig {
            targets_file: None,
            targets: vec![spec],
            install_key_file: None,
            written_file: None,
        };
    })
    .await;
    let (_, token) = make_agent(&app, "agent-a").await;
    state
        .credentials
        .write()
        .await
        .insert(KEY_ITEM.into(), vec![main_key()]);
    let (status, j) = exec_as(
        &app,
        &token,
        json!({ "target": "from-toml", "argv": ["docker", "ps"] }),
    )
    .await;
    assert_eq!(
        (status, j["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("approval_pending")),
        "{j}"
    );
}

// ── What a request that needs no approval is not checked against ─────────────

#[tokio::test]
async fn an_approval_request_with_many_long_names_fits_one_datagram() {
    // 64 held credentials with names of 128 four-byte characters: the names
    // are in `credentials` and, with their reasons, in `reasons`.
    let s = setup_short().await;
    let names: Vec<String> = (0..64)
        .map(|i| format!("{i:02}{}", "\u{1F511}".repeat(126)))
        .collect();
    {
        let mut creds = s.state.credentials.write().await;
        for (i, name) in names.iter().enumerate() {
            let mut entry = bound(CredentialEntry::login(&format!("g{i}"), &["https://x.lab"]));
            entry.approval_required = true;
            creds.insert(name.clone(), vec![entry]);
        }
    }
    let stdin: String = names
        .iter()
        .map(|n| format!("{{{{vault:'{n}'}}}}"))
        .collect();
    let (_, view) = held(
        &s,
        &s.token,
        json!({ "target": "docker1-ro", "argv": ["tf", "in"], "stdin": stdin }),
    )
    .await;
    // The approver's view has every one.
    // The 64 credentials and the target's write key.
    assert_eq!(view.items.len(), 65);
    let requested = events_of(&s.state, "approval_requested");
    assert_eq!(requested.len(), 1);
    let d = details(&requested[0]);
    let listed = d["reasons"].as_object().unwrap().len();
    let omitted = d.get("reasons_omitted").map_or(0, |n| n.as_u64().unwrap()) as usize;
    assert!(
        listed > 0 && omitted > 0,
        "{listed} listed, {omitted} omitted"
    );
    assert_eq!(listed + omitted, 65);
    let len = requested[0].to_string().len();
    assert!(len + 512 <= crate::events::sinks::MAX_UDP_DATAGRAM, "{len}");
}

// ── A held SSH request is never handed the id of an approval that is gone ────

#[tokio::test]
async fn a_held_ssh_request_whose_approval_is_cleared_expired_or_whose_grant_is_gone_is_not_given_its_id(
) {
    for one_shot in [true, false] {
        let body = if one_shot {
            valid()
        } else {
            json!({ "target": "docker1-ro", "argv": ["tf", "state", "list"] })
        };
        // Cleared undecided: the key changed, the vault locked.
        for change in ["policy", "lock"] {
            let s = setup().await;
            let (key_id, token) = make_agent(&s.app, "agent-c").await;
            let (app, t, b) = (s.app.clone(), token.clone(), body.clone());
            let sent = tokio::spawn(async move { exec_as(&app, &t, b).await });
            wait_for_pending(&s.state, 1).await;
            if change == "policy" {
                let (st, _) = admin(
                    &s.app,
                    "PATCH",
                    &format!("/v1/admin/keys/{key_id}"),
                    Some(r#"{"credentials":["*"],"methods":["GET"]}"#),
                )
                .await;
                assert_eq!(st, StatusCode::OK);
            } else {
                s.state.set_locked("vault_locked").await;
            }
            let (status, j) = sent.await.unwrap();
            // A locked vault is answered `503` (its body has no code).
            if change == "lock" {
                assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{j}");
                assert_eq!(j["error"], "Vault is locked");
            } else {
                assert_eq!(
                    (status, j["code"].as_str()),
                    (StatusCode::CONFLICT, Some("key_changed")),
                    "one_shot {one_shot} {change}: {j}"
                );
            }
            assert!(j.get("approval_id").is_none(), "{j}");
        }

        // Expired while held: asked again, with the new approval's id.
        let s = setup().await;
        let (app, token, b) = (s.app.clone(), s.token.clone(), body.clone());
        let sent = tokio::spawn(async move { exec_as(&app, &token, b).await });
        let old = wait_for_pending(&s.state, 1).await[0].id.clone();
        crate::approvals::sweep_once(&s.state, chrono::Utc::now() + chrono::Duration::hours(1));
        let (status, j) = sent.await.unwrap();
        assert_eq!(status, StatusCode::FORBIDDEN, "one_shot {one_shot}: {j}");
        assert_eq!(j["code"], "approval_pending");
        let new = j["approval_id"].as_str().unwrap();
        assert_ne!(new, old);
        assert_eq!(s.state.approvals.list(chrono::Utc::now()).0[0].id, new);
    }

    // A grant revoked before the woken request used it: asked again.
    let s = setup().await;
    let (app, token) = (s.app.clone(), s.token.clone());
    let body = json!({ "target": "docker1-ro", "argv": ["tf", "state", "list"] });
    let sent = tokio::spawn(async move { exec_as(&app, &token, body).await });
    let old = wait_for_pending(&s.state, 1).await[0].id.clone();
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
    let (status, j) = sent.await.unwrap();
    assert_eq!(status, StatusCode::FORBIDDEN, "{j}");
    assert_eq!(j["code"], "approval_pending");
    let new = j["approval_id"].as_str().unwrap();
    assert_ne!(new, old, "the id of an approval that is used up");
    assert_eq!(s.state.approvals.list(chrono::Utc::now()).0[0].id, new);
}

// ── The container gate (#97, layer 1) ─────────────────────────────────────────

/// Commands that would reach inside a protected container or its data.
fn gate_argvs() -> Vec<serde_json::Value> {
    vec![
        json!(["docker", "exec", "ferrowarden", "sh"]),
        json!([
            "docker",
            "-H",
            "tcp://x:2375",
            "exec",
            "-it",
            "stack-vaultwarden-1",
            "sh"
        ]),
        json!(["docker", "compose", "exec", "openbao", "sh"]),
        json!([
            "docker",
            "cp",
            "ferrowarden:/data/agent_keys.json",
            "/tmp/k"
        ]),
        json!(["docker", "cp", "/tmp/k", "vaultwarden:/data"]),
        json!(["docker", "run", "--volumes-from", "ferrowarden", "alpine"]),
        json!(["docker", "run", "-v", "vaultwarden-data:/d", "alpine"]),
        json!([
            "docker",
            "run",
            "--mount",
            "type=volume,src=ferrowarden-keys,dst=/d",
            "alpine"
        ]),
        json!(["docker", "run", "--pid=container:ferrowarden", "alpine"]),
        json!(["docker", "run", "--network", "container:vault", "alpine"]),
        json!(["nsenter", "--target=1", "-m"]),
        json!(["/usr/bin/docker", "--whatever", "ps"]),
    ]
}

#[tokio::test]
async fn the_container_gate_refuses_with_403_protected_container_whatever_the_rule_says() {
    let s = setup().await;
    let secret = random_secret();
    let mut n = 0;
    // `docker **` allows every docker command; the write target is held for
    // approval, so a refusal that opened one would show.
    for argv in gate_argvs() {
        let (status, j) = exec(&s, json!({ "target": "docker1-ro", "argv": argv })).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{argv}: {j}");
        assert_eq!(j["code"], "protected_container", "{argv}: {j}");
        let message = j["error"].as_str().unwrap();
        assert!(message.contains("Nothing was run"), "{message}");
        n += 1;
    }
    // With stdin and a secret in argv, still the same answer.
    let (status, j) = exec(
        &s,
        json!({
            "target": "docker1-ro",
            "argv": ["docker", "exec", "ferrowarden", secret],
            "stdin": "x",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{j}");
    assert_eq!(j["code"], "protected_container");
    assert!(!j.to_string().contains(&secret), "{j}");
    n += 1;
    // Nothing was held for anyone to approve.
    assert!(s.state.approvals.list(chrono::Utc::now()).0.is_empty());
    assert_eq!(
        events_of(&s.state, "approval_requested").len(),
        0,
        "no approval was opened"
    );
    // One event for each: a refusal with that reason, a denial, no argv.
    let events = events_of(&s.state, "ssh_exec");
    assert_eq!(events.len(), n);
    for e in &events {
        assert_eq!(e["event"]["outcome"], "failure");
        assert_eq!(e["event"]["reason"], "protected_container");
        assert_eq!(e["event"]["type"], json!(["access", "denied"]));
        assert_eq!(e["http"]["response"]["status_code"], 403);
        let details = &e["ferrowarden"]["details"];
        assert!(details.get("rule_program").is_none(), "{e}");
        assert!(details.get("approval_required").is_none(), "{e}");
    }
    let text = all_events_text(&s.state);
    // `ferrowarden` is the product's own name in every event: only what the
    // agent typed is checked.
    for word in ["vaultwarden", "openbao", "--volumes-from"] {
        assert!(!text.contains(word), "{word} is in an event");
    }
    assert!(
        !text.contains(secret.as_str()),
        "the secret the agent sent is in an event"
    );
    assert_vault_untouched(&s);
}

#[tokio::test]
async fn the_container_gate_is_checked_before_the_hard_coded_list_and_the_protected_paths() {
    let s = setup().await;
    // `nsenter` is also on the hard-coded list, and the path is protected:
    // the gate is the answer.
    for argv in [
        json!(["nsenter", "-t", "1", "-m", "sh"]),
        json!(["docker", "cp", "ferrowarden:/opt/stacks/a/.env", "/tmp/x"]),
    ] {
        let (status, j) = exec(&s, json!({ "target": "docker1-ro", "argv": argv })).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{argv}: {j}");
        assert_eq!(j["code"], "protected_container", "{argv}");
    }
    // A benign docker command goes on as before: here, its rule matches and
    // the run follows.
    for argv in [
        json!(["docker", "ps"]),
        json!(["docker", "logs", "web"]),
        json!(["docker", "run", "-v", "data:/d", "alpine"]),
    ] {
        let (status, j) = exec_approved(&s, json!({ "target": "docker1-ro", "argv": argv })).await;
        assert_eq!(status, PASSED, "{argv}: {j}");
        assert_eq!(j["code"], PASSED_CODE, "{argv}");
    }
}

#[tokio::test]
async fn the_vault_endpoint_host_from_the_configuration_is_protected() {
    let (app, state) = local_app(|c| {
        c.vault.url = "https://pw.example.com".to_string();
    })
    .await;
    let (_, token) = make_agent(&app, "agent-a").await;
    {
        let mut creds = state.credentials.write().await;
        creds.insert(KEY_ITEM.into(), vec![CredentialEntry::ssh_key("k1")]);
    }
    let pin = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let body = json!({
        "name": "docker1-ro",
        "host": "docker1.lab",
        "user": "agent-ro",
        "key": KEY_ITEM,
        "host_keys": [pin.public_key().to_openssh().unwrap()],
        "rules": [{ "allow": "docker **", "kind": "read", "reads": ["/srv"] }],
    });
    let (status, made) = admin(
        &app,
        "POST",
        "/v1/admin/ssh/targets",
        Some(&body.to_string()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{made}");
    let (status, j) = exec_as(
        &app,
        &token,
        json!({ "target": "docker1-ro", "argv": ["docker", "exec", "pw", "sh"] }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{j}");
    assert_eq!(j["code"], "protected_container");
    let (status, j) = exec_as(
        &app,
        &token,
        json!({ "target": "docker1-ro", "argv": ["docker", "run", "--volumes-from", "web", "alpine"] }),
    )
    .await;
    assert_eq!(status, PASSED, "{j}");
}

#[tokio::test]
async fn a_rule_that_names_a_protected_container_is_refused_when_saved_through_the_admin_api() {
    let s = setup().await;
    let pin = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let make = |allow: &str, name: &str, user: &str| {
        json!({
            "name": name,
            "host": "gate.lab",
            "user": user,
            "key": KEY_ITEM,
            "host_keys": [pin.public_key().to_openssh().unwrap()],
            "rules": [{ "allow": allow }],
        })
    };
    let (status, j) = admin(
        &s.app,
        "POST",
        "/v1/admin/ssh/targets",
        Some(&make("docker exec ferrowarden **", "gate-bad", "u1").to_string()),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{j}");
    let message = j["error"].as_str().unwrap();
    assert!(
        message.contains("rules[0]") && message.contains("never allows"),
        "{message}"
    );
    assert!(s.state.ssh_targets.get("gate-bad").is_err());
    // A wildcard where the name would be is allowed: requests are checked.
    let (status, j) = admin(
        &s.app,
        "POST",
        "/v1/admin/ssh/targets",
        Some(&make("docker run **", "gate-ok", "u2").to_string()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{j}");
    let (status, j) = exec(
        &s,
        json!({ "target": "gate-ok", "argv": ["docker", "run", "--volumes-from", "ferrowarden", "alpine"] }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{j}");
    assert_eq!(j["code"], "protected_container");
}

// ── A target whose policy this build refuses ──────────────────────────────────

/// A target of the configuration file with a rule that a fixed list now
/// refuses, and a write rule that would otherwise be held for approval.
async fn setup_disabled() -> Setup {
    let pin = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let spec = crate::ssh::targets::TargetSpec {
        name: "old".into(),
        host: "old.lab".into(),
        port: 22,
        user: "agent".into(),
        key: WRITE_KEY_ITEM.into(),
        host_keys: vec![pin.public_key().to_openssh().unwrap()],
        profile: None,
        rules: vec![
            serde_json::from_value(json!({ "allow": "systemctl restart app" })).unwrap(),
            serde_json::from_value(json!({ "allow": "bash -c **" })).unwrap(),
        ],
        protected_paths: vec![],
        write_paths: Vec::new(),
        profiles: Default::default(),
    };
    let (app, state) = local_app(move |c| {
        c.approval.wait_secs = WAIT_SHORT;
        c.approval.pending_ttl_secs = 60;
        c.ssh.targets = vec![spec];
    })
    .await;
    let (_, token) = make_agent(&app, "agent-a").await;
    let mut write_key = CredentialEntry::ssh_key("k2");
    write_key.approval_required = true;
    state
        .credentials
        .write()
        .await
        .insert(WRITE_KEY_ITEM.into(), vec![write_key]);
    Setup { app, state, token }
}

#[tokio::test]
async fn a_request_to_a_disabled_target_is_409_before_anything_is_looked_at() {
    let s = setup_disabled().await;
    assert!(s.state.ssh_targets.get("old").unwrap().disabled.is_some());
    // A command its (valid) write rule allows, which would be held for
    // approval; one the container gate refuses; one a hard-coded refusal
    // refuses; one no rule allows; a stdin with a placeholder of a
    // credential the key may not use: every one gets the same answer.
    let secret_argument = random_secret();
    for argv in [
        json!(["systemctl", "restart", "app"]),
        json!(["docker", "exec", "ferrowarden", "sh"]),
        json!(["sudo", "ls"]),
        json!(["ls", secret_argument]),
    ] {
        let (status, j) = exec(&s, json!({ "target": "old", "argv": argv })).await;
        assert_eq!(status, StatusCode::CONFLICT, "{j}");
        assert_eq!(j["code"], "ssh_target_disabled");
        let message = j["error"].as_str().unwrap();
        assert!(
            message.contains("an administrator must change its rules"),
            "{message}"
        );
        assert!(
            !message.contains(&secret_argument) && !message.contains("bash"),
            "{message}"
        );
    }
    // No approval was opened, nobody was asked, nothing was read.
    assert!(s.state.approvals.list(chrono::Utc::now()).0.is_empty());
    assert_vault_untouched(&s);

    let events = events_of(&s.state, "ssh_exec");
    assert_eq!(events.len(), 4);
    for e in &events {
        assert_eq!(e["event"]["outcome"], "failure");
        assert_eq!(e["event"]["reason"], "ssh_target_disabled");
        assert_eq!(e["http"]["response"]["status_code"], 409);
        let d = &e["ferrowarden"]["details"];
        assert_eq!(d["target"], "old");
        for member in [
            "rule_index",
            "approval_required",
            "approval_result",
            "target_version",
        ] {
            assert!(d.get(member).is_none(), "{member}: {d}");
        }
    }
    let text = all_events_text(&s.state);
    assert!(!text.contains(&secret_argument), "{text}");
    // An operator problem, not an attack: it is not a denial.
    assert_eq!(events[0]["event"]["type"], json!(["access"]));
    // And not notified: the notifier's table has no row for it.
    let event = crate::events::SecurityEvent::new(crate::events::Action::SshExec)
        .outcome(crate::events::Outcome::Failure)
        .reason(crate::events::Reason::SshTargetDisabled);
    assert!(crate::notify::engine::classify(&event).is_none());
}

#[tokio::test]
async fn the_rule_engine_refuses_a_disabled_target_whatever_calls_it() {
    let s = setup_disabled().await;
    let target = s.state.ssh_targets.get("old").unwrap();
    let names = crate::ssh::rules::ProtectedNames::from_urls(["https://vault.lab"]);
    let refusal = crate::ssh::rules::match_rule(
        &target,
        &["systemctl".to_string(), "restart".into(), "app".into()],
        false,
        &names,
    )
    .unwrap_err();
    assert_eq!(refusal, crate::ssh::rules::Refusal::Disabled);
}

// ── Plans: a `bind_file` rule binds its approval to the latest plan (#99) ────

/// What the plan's run printed, and that the tests look for everywhere else.
const PLAN_MARKER: &str = "PLAN_OUTPUT_MARKER_77";

fn apply() -> serde_json::Value {
    json!({ "target": "docker1-rw", "argv": ["tf", "apply", PLAN_PATH] })
}

/// A run of target `on`'s plan-making rule that ended well: the wrapper
/// returned the hash `[hash; 48]` and `stdout` is what it printed.
fn make_plan(s: &Setup, on: &str, hash: u8, stdout: crate::ssh::exec::Stream) {
    let target = s.state.ssh_targets.get(on).unwrap();
    let rule = crate::ssh::rules::RuleMatch {
        index: 0,
        allow: "tf make /srv/plans/main.tfplan".into(),
        kind: crate::ssh::rules::Kind::Read,
        program: "tf".into(),
        profile: None,
        bind_file: None,
        makes_bind_file: Some(PLAN_PATH.into()),
        compose: None,
        root_read: None,
    };
    let outcome = crate::ssh::exec::ExecOutcome {
        exit: Some(crate::ssh::frame::ExitStatus::Code(0)),
        stdout,
        stderr: crate::ssh::exec::Stream {
            body: String::new(),
            base64: false,
        },
        truncated: false,
        withheld: false,
        timed_out: false,
        ended_cleanly: true,
        bind_file_sha384: Some([hash; crate::ssh::frame::SHA384_LEN]),
        definition_sha384: None,
        failed_prepare: None,
        duration: Duration::ZERO,
        bytes_in: 0,
        bytes_out: 0,
        negotiated: crate::ssh::Negotiated {
            kex: "k",
            host_key_alg: "h",
            cipher_c2s: "c",
            cipher_s2c: "c",
            strict_kex: true,
        },
    };
    let made_with = crate::ssh::plans::MadeWith {
        key_id: "key-plan-1".into(),
        key_name: "plan-maker".into(),
    };
    s.state
        .plans
        .record(&target, &rule, &outcome, &made_with, chrono::Utc::now());
}

fn plan_text(body: &str) -> crate::ssh::exec::Stream {
    crate::ssh::exec::Stream {
        body: body.into(),
        base64: false,
    }
}

/// The text of every event of the request and its approval: not the events of
/// the operator's changes to the target, which hold the rules, the path
/// included.
fn request_events_text(state: &AppState) -> String {
    ["ssh_exec", "approval_requested", "approval_granted"]
        .iter()
        .flat_map(|action| events_of(state, action))
        .map(|e| e.to_string())
        .collect()
}

fn hash_hex(byte: u8) -> String {
    format!("{byte:02x}").repeat(crate::ssh::frame::SHA384_LEN)
}

#[tokio::test]
async fn a_bind_file_rule_with_no_recorded_plan_is_409_ssh_no_plan_and_asks_nobody() {
    let s = setup_short().await;
    let (status, j) = exec(&s, apply()).await;
    assert_eq!(status, StatusCode::CONFLICT, "{j}");
    assert_eq!(j["code"], "ssh_no_plan");
    let message = j["error"].as_str().unwrap();
    assert!(message.contains("docker1-rw"), "{message}");
    assert!(!message.contains(PLAN_PATH), "no path: {message}");
    let e = one_event(&s.state);
    assert_eq!(e["event"]["reason"], "ssh_no_plan");
    assert_eq!(e["http"]["response"]["status_code"], 409);
    let d = details(&e);
    assert_eq!(d["rule_index"], 2);
    assert!(d.get("bind_file_sha384").is_none());
    assert!(d.get("approval_required").is_none(), "no decision was made");
    assert_eq!(s.state.approvals.counts(chrono::Utc::now()), (0, 0));
    assert!(events_of(&s.state, "approval_requested").is_empty());
    assert!(!request_events_text(&s.state).contains(PLAN_PATH));
    assert_vault_untouched(&s);
}

#[tokio::test]
async fn a_plan_made_on_the_read_target_is_applied_on_the_write_target_of_the_same_host() {
    let s = setup_short().await;
    make_plan(&s, "docker1-ro", 7, plan_text(PLAN_MARKER));
    let (_, view) = held(&s, &s.token, apply()).await;
    assert!(view.is_one_shot(), "a bind_file rule is a write");
    let ssh = view.ssh.as_ref().unwrap();
    assert_eq!(ssh.target, "docker1-rw");
    let plan = ssh.plan.as_ref().expect("the approver sees the plan");
    assert_eq!(plan.path, PLAN_PATH);
    assert_eq!(plan.sha384, hash_hex(7));
    assert_eq!(plan.made_by, "docker1-ro");
    assert_eq!(
        plan.output,
        crate::ssh::plans::PlanOutput::Text {
            text: PLAN_MARKER.into(),
            cut: false
        }
    );
    // The admin API's pending view carries it.
    let (status, listed) = admin(&s.app, "GET", "/v1/admin/approvals", None).await;
    assert_eq!(status, StatusCode::OK);
    let shown = &listed["pending"][0]["ssh"]["plan"];
    assert_eq!(shown["path"], PLAN_PATH);
    assert_eq!(shown["sha384"], hash_hex(7).as_str());
    assert_eq!(shown["made_by"], "docker1-ro");
    assert_eq!(shown["made_with_key"]["name"], "plan-maker");
    assert_eq!(shown["made_with_key"]["id"], "key-plan-1");
    assert!(shown["made_at"].is_string());
    assert_eq!(shown["output"]["kind"], "text");
    assert_eq!(shown["output"]["text"], PLAN_MARKER);
    assert_eq!(shown["output"]["cut"], false);
    // The event holds the hash and nothing of the output or the path.
    let e = one_event(&s.state);
    let d = details(&e);
    assert_eq!(d["bind_file_sha384"], hash_hex(7).as_str());
    assert_eq!(d["approval_result"], "pending");
    assert_eq!(d["approval_shape"], "one_shot");
    let text = request_events_text(&s.state);
    assert!(!text.contains(PLAN_MARKER), "{text}");
    assert!(!text.contains(PLAN_PATH), "{text}");
    assert_vault_untouched(&s);
}

#[tokio::test]
async fn an_approved_plan_passes_the_gate_once_and_a_second_run_asks_again() {
    let s = setup_short().await;
    make_plan(&s, "docker1-ro", 7, plan_text("plan"));
    let (_, view) = held(&s, &s.token, apply()).await;
    let (status, j) = decide_as_approver(&s.state, &s.app, &view.id, "approve", None).await;
    assert_eq!(status, StatusCode::OK, "{j}");
    // The retry passes the gate, which uses the one-shot up; the run stops at
    // the key.
    let (status, j) = exec(&s, apply()).await;
    assert_eq!(status, PASSED, "{j}");
    assert_eq!(j["code"], PASSED_CODE);
    let events = events_of(&s.state, "ssh_exec");
    let d = details(&events[0]);
    assert_eq!(d["approval_result"], "one_shot");
    assert_eq!(d["bind_file_sha384"], hash_hex(7).as_str());
    assert_eq!(d["approval_id"], view.id.as_str());
    // Used up: the same request asks again, with another approval.
    let (_, again) = held(&s, &s.token, apply()).await;
    assert_ne!(again.id, view.id);
    assert_key_read_only_by(&s, 1);
}

#[tokio::test]
async fn an_identical_retry_while_the_plan_is_pending_is_the_same_approval() {
    let s = setup_short().await;
    make_plan(&s, "docker1-ro", 7, plan_text("plan"));
    let (_, first) = held(&s, &s.token, apply()).await;
    let (_, second) = held(&s, &s.token, apply()).await;
    assert_eq!(first.id, second.id);
    assert_eq!(s.state.approvals.counts(chrono::Utc::now()), (1, 0));
}

#[tokio::test]
async fn a_new_plan_after_the_approval_is_not_covered_by_it() {
    let s = setup_short().await;
    make_plan(&s, "docker1-ro", 7, plan_text("first plan"));
    let (_, view) = held(&s, &s.token, apply()).await;
    let (status, _) = decide_as_approver(&s.state, &s.app, &view.id, "approve", None).await;
    assert_eq!(status, StatusCode::OK);
    // The file was planned again before the retry: another hash, another
    // fingerprint, so the approval of the first plan does not cover it.
    make_plan(&s, "docker1-ro", 8, plan_text("second plan"));
    let (_, again) = held(&s, &s.token, apply()).await;
    assert_ne!(again.id, view.id);
    let plan = again.ssh.as_ref().unwrap().plan.as_ref().unwrap();
    assert_eq!(plan.sha384, hash_hex(8));
    // The newest event is the request that asked again, for the new hash.
    let events = events_of(&s.state, "ssh_exec");
    assert_eq!(
        details(&events[0])["bind_file_sha384"],
        hash_hex(8).as_str()
    );
    assert_eq!(
        details(&events[1])["bind_file_sha384"],
        hash_hex(7).as_str()
    );
}

#[tokio::test]
async fn a_plan_whose_making_target_changed_is_no_plan() {
    let s = setup_short().await;
    make_plan(&s, "docker1-ro", 7, plan_text("plan"));
    let (status, j) = admin(
        &s.app,
        "PATCH",
        "/v1/admin/ssh/targets/docker1-ro",
        Some(r#"{"user":"agent-ro2"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{j}");
    let (status, j) = exec(&s, apply()).await;
    assert_eq!(status, StatusCode::CONFLICT, "{j}");
    assert_eq!(j["code"], "ssh_no_plan");
    // Gone from the store, not only ignored: the target made again does not
    // bring it back.
    assert!(s
        .state
        .plans
        .latest("docker1.lab", 22, PLAN_PATH, |_| None)
        .is_none());
}

#[tokio::test]
async fn a_plan_made_on_another_port_of_the_host_is_not_the_plan() {
    let s = setup_short().await;
    make_plan(&s, "docker1-ro", 7, plan_text("plan"));
    let pin = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let other = json!({
        "name": "docker1-rw-2222",
        "host": "docker1.lab",
        "port": 2222,
        "user": "agent-rw-2222",
        "key": WRITE_KEY_ITEM,
        "host_keys": [pin.public_key().to_openssh().unwrap()],
        "rules": [{ "allow": "tf apply /srv/plans/main.tfplan", "bind_file": PLAN_PATH }],
    });
    let (status, made) = admin(
        &s.app,
        "POST",
        "/v1/admin/ssh/targets",
        Some(&other.to_string()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{made}");
    let (status, j) = exec(
        &s,
        json!({ "target": "docker1-rw-2222", "argv": ["tf", "apply", PLAN_PATH] }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{j}");
    assert_eq!(j["code"], "ssh_no_plan");
    // The same plan is still the plan of the port it was made on.
    let (_, view) = held(&s, &s.token, apply()).await;
    assert_eq!(
        view.ssh.as_ref().unwrap().plan.as_ref().unwrap().sha384,
        hash_hex(7)
    );
}

mod run;

// ── Cards: every use needs approval ───────────────────────────────────────────

/// A read rule whose stdin holds a card placeholder is held as a one-shot
/// whatever the rule says, with the reason `every_use` for the card.
#[tokio::test]
async fn a_card_in_stdin_makes_a_read_rule_a_one_shot_with_the_every_use_reason() {
    let s = setup_short().await;
    let card = json!({
        "target": "docker1-read",
        "argv": ["tf", "in"],
        "stdin": "{{vault:visa_card:number}}",
    });
    let (_, view) = held(&s, &s.token, card.clone()).await;
    assert!(view.is_one_shot(), "a card is never covered by a grant");
    let item = view
        .items
        .iter()
        .find(|n| n.item.starts_with("visa_card"))
        .unwrap();
    assert_eq!(item.reasons.names(), ["every_use"]);
    let e = one_event(&s.state);
    let d = details(&e);
    assert_eq!(d["approval_shape"], "one_shot");
    assert_eq!(d["approval_required"], true);
    assert_eq!(d["write_rule"], false);
    assert_eq!(
        d["approval"],
        json!([{ "credential": "visa_card", "reasons": ["every_use"] }])
    );
    // Approved once: the request goes on, and the next one asks again.
    let (status, j) = decide_as_approver(&s.state, &s.app, &view.id, "approve", None).await;
    assert_eq!(status, StatusCode::OK, "{j}");
    assert_eq!(j["one_shot"], true);
    let (status, j) = exec(&s, card.clone()).await;
    assert_eq!(status, PASSED, "{j}");
    let (_, again) = held(&s, &s.token, card).await;
    assert_ne!(again.id, view.id);
}

/// The same for a card among the variables of the rule's profile.
#[tokio::test]
async fn a_card_in_a_profile_env_makes_a_read_rule_a_one_shot_with_the_every_use_reason() {
    let s = setup_short().await;
    let (_, view) = held(
        &s,
        &s.token,
        json!({ "target": "docker1-read", "argv": ["tf", "card"] }),
    )
    .await;
    assert!(view.is_one_shot());
    let item = view
        .items
        .iter()
        .find(|n| n.item.starts_with("visa_card"))
        .unwrap();
    assert_eq!(item.reasons.names(), ["every_use"]);
    let e = one_event(&s.state);
    assert_eq!(
        details(&e)["approval"],
        json!([{ "credential": "visa_card", "reasons": ["every_use"] }])
    );
    assert_eq!(details(&e)["approval_shape"], "one_shot");
}

/// A request with no card keeps its decision: a read rule with read
/// credentials is not held, and a free stdin item is not a one-shot.
#[tokio::test]
async fn a_request_without_a_card_keeps_its_old_decision() {
    let s = setup_short().await;
    let (status, j) = exec(
        &s,
        json!({
            "target": "docker1-read",
            "argv": ["tf", "in"],
            "stdin": "{{vault:registry_token}}",
        }),
    )
    .await;
    assert_eq!(status, PASSED, "{j}");
    let e = one_event(&s.state);
    assert_eq!(details(&e)["approval_required"], false);
    assert_eq!(details(&e)["approval"], json!([]));
    assert_eq!(s.state.approvals.counts(chrono::Utc::now()), (0, 0));
}

// ── Time conditions: windows and "not before" (#100) ─────────────────────────

/// A one-hour window (UTC, the default zone) from `from` hours from now to
/// `to`: no weekday, so it may cross midnight.
fn window_from_now(from: i64, to: i64) -> String {
    let at = |h: i64| (chrono::Utc::now() + chrono::Duration::hours(h)).format("%H:%M");
    format!("{}-{}", at(from), at(to))
}

fn open_window() -> String {
    window_from_now(-1, 1)
}

fn closed_window() -> String {
    window_from_now(2, 3)
}

/// Make the target `name` on the key item `key`, with the rule and the
/// profile given.
async fn make_window_target(
    s: &Setup,
    name: &str,
    key: &str,
    rules: serde_json::Value,
    profiles: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let pin = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let body = json!({
        "name": name,
        "host": format!("{name}.lab"),
        "user": "agent-win",
        "key": key,
        "host_keys": [pin.public_key().to_openssh().unwrap()],
        "rules": rules,
        "profiles": profiles,
    });
    admin(
        &s.app,
        "POST",
        "/v1/admin/ssh/targets",
        Some(&body.to_string()),
    )
    .await
}

fn assert_outside_window(status: StatusCode, j: &serde_json::Value, names: &str) {
    assert_eq!(status, StatusCode::CONFLICT, "{j}");
    assert_eq!(j["code"], "outside_window", "{j}");
    let msg = j["error"].as_str().unwrap();
    assert!(msg.contains(names), "{msg}");
    let runs_after = j["runs_after"].as_str().unwrap();
    assert!(msg.contains(runs_after), "{msg}");
    assert!(chrono::DateTime::parse_from_rfc3339(runs_after).unwrap() > chrono::Utc::now());
}

#[tokio::test]
async fn a_command_outside_its_rules_window_is_refused_before_anyone_is_asked() {
    let s = setup_short().await;
    let rules = json!([
        { "allow": "uptime", "kind": "read", "reads": ["/srv"], "windows": [closed_window()] },
        { "allow": "date", "kind": "read", "reads": ["/srv"], "windows": [closed_window(), open_window()] },
        { "allow": "who", "kind": "read", "reads": ["/srv"] },
    ]);
    let (st, made) = make_window_target(&s, "win-read", READ_KEY_ITEM, rules, json!({})).await;
    assert_eq!(st, StatusCode::CREATED, "{made}");

    let (st, j) = exec(&s, json!({"target": "win-read", "argv": ["uptime"]})).await;
    assert_outside_window(st, &j, "rule 0 of SSH target win-read");
    let e = events_of(&s.state, "ssh_exec").pop().unwrap();
    assert_eq!(e["event"]["reason"], "outside_window");
    assert_eq!(s.state.approvals.counts(chrono::Utc::now()), (0, 0));
    assert!(events_of(&s.state, "approval_requested").is_empty());
    assert_vault_untouched(&s);

    // Any window of the set that is open allows it; a rule with none, too.
    for argv in ["date", "who"] {
        let (st, j) = exec(&s, json!({"target": "win-read", "argv": [argv]})).await;
        assert_eq!(st, PASSED, "{argv}: {j}");
        assert_eq!(j["code"], PASSED_CODE);
    }
}

#[tokio::test]
async fn a_write_command_outside_a_window_is_refused_and_not_held() {
    let s = setup_short().await;
    let rules = json!([
        { "allow": "uptime", "windows": [closed_window()] },
        { "allow": "date", "windows": [open_window()] },
    ]);
    let (st, made) = make_window_target(&s, "win-rw", WRITE_KEY_ITEM, rules, json!({})).await;
    assert_eq!(st, StatusCode::CREATED, "{made}");
    // Not held: no approval is opened or asked (below), whatever the time it took.
    let (st, j) = exec(&s, json!({"target": "win-rw", "argv": ["uptime"]})).await;
    assert_outside_window(st, &j, "rule 0 of SSH target win-rw");
    assert_eq!(s.state.approvals.counts(chrono::Utc::now()), (0, 0));
    assert!(events_of(&s.state, "approval_requested").is_empty());
    assert_vault_untouched(&s);
    // Inside its window it is held for a person, as a write rule is.
    let (j, view) = held(&s, &s.token, json!({"target": "win-rw", "argv": ["date"]})).await;
    assert_eq!(j["code"], "approval_pending");
    assert!(view.is_one_shot());
}

#[tokio::test]
async fn a_command_whose_profile_or_key_is_outside_a_window_is_refused() {
    let s = setup_short().await;
    let rules = json!([
        { "allow": "uptime", "kind": "read", "reads": ["/srv"], "profile": "night" },
        { "allow": "date", "kind": "read", "reads": ["/srv"], "profile": "day" },
        { "allow": "who", "kind": "read", "reads": ["/srv"] },
    ]);
    let profiles = json!({
        "night": { "windows": [closed_window()] },
        "day": { "windows": [open_window()] },
    });
    let (st, made) = make_window_target(&s, "win-prof", READ_KEY_ITEM, rules, profiles).await;
    assert_eq!(st, StatusCode::CREATED, "{made}");
    let (st, j) = exec(&s, json!({"target": "win-prof", "argv": ["uptime"]})).await;
    assert_outside_window(st, &j, "profile night of SSH target win-prof");
    assert_vault_untouched(&s);
    let (st, j) = exec(&s, json!({"target": "win-prof", "argv": ["date"]})).await;
    assert_eq!(st, PASSED, "{j}");

    // The target's key item has a window: named as the key of the target,
    // never by the item's name.
    {
        let mut creds = s.state.credentials.write().await;
        creds.get_mut(READ_KEY_ITEM).unwrap()[0].windows =
            crate::windows::ItemWindows::parse(&closed_window());
        fake(&s.state).show(&creds);
    }
    let (st, j) = exec(&s, json!({"target": "win-prof", "argv": ["who"]})).await;
    assert_outside_window(st, &j, "the key of SSH target win-prof");
    assert!(!j.to_string().contains(READ_KEY_ITEM), "{j}");
    // An unreadable field on it: the key cannot be used, and the answer
    // does not name the item either.
    {
        let mut creds = s.state.credentials.write().await;
        creds.get_mut(READ_KEY_ITEM).unwrap()[0].windows = crate::windows::ItemWindows::Invalid;
        fake(&s.state).show(&creds);
    }
    let (st, j) = exec(&s, json!({"target": "win-prof", "argv": ["who"]})).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{j}");
    assert_eq!(j["code"], "credential_windows_invalid");
    assert!(j["error"]
        .as_str()
        .unwrap()
        .contains("the key of SSH target win-prof"));
    assert!(!j.to_string().contains(READ_KEY_ITEM), "{j}");
    assert_key_read_only_by(&s, 1);
    assert_eq!(s.state.approvals.counts(chrono::Utc::now()), (0, 0));
}

#[tokio::test]
async fn a_placeholder_of_stdin_with_a_closed_window_refuses_the_command() {
    let s = setup_short().await;
    {
        let mut creds = s.state.credentials.write().await;
        creds.get_mut("registry_token").unwrap()[0].windows =
            crate::windows::ItemWindows::parse(&closed_window());
        fake(&s.state).show(&creds);
    }
    let (st, made) = make_window_target(
        &s,
        "win-stdin",
        READ_KEY_ITEM,
        json!([{ "allow": "cat **", "kind": "read", "reads": ["/srv"], "stdin": true }]),
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{made}");
    let (st, j) = exec(
        &s,
        json!({"target": "win-stdin", "argv": ["cat"], "stdin": "{{vault:registry_token}}"}),
    )
    .await;
    assert_outside_window(st, &j, "credential registry_token");
    assert_vault_untouched(&s);
}

#[tokio::test]
async fn windows_on_a_rule_or_profile_are_validated_when_the_target_is_saved() {
    let s = setup_short().await;
    let rule = |w: serde_json::Value| json!([{ "allow": "uptime", "windows": w }]);
    for bad in [
        json!(["soon"]),
        json!(["24:00-05:00"]),
        json!(["Mon-Fri"]),
        json!([""]),
        json!(vec!["01:00-02:00"; 17]),
        json!("02:00-05:00"),
        json!(null),
    ] {
        let (st, j) =
            make_window_target(&s, "win-bad", WRITE_KEY_ITEM, rule(bad.clone()), json!({})).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{bad}: {j}");
    }
    let (st, j) = make_window_target(
        &s,
        "win-bad",
        WRITE_KEY_ITEM,
        rule(json!(["soon"])),
        json!({}),
    )
    .await;
    assert!(
        j["error"].as_str().unwrap().contains("rules[0]: windows"),
        "{j}"
    );
    let (st2, j) = make_window_target(
        &s,
        "win-bad",
        WRITE_KEY_ITEM,
        json!([{ "allow": "uptime", "profile": "p" }]),
        json!({ "p": { "windows": ["soon"] } }),
    )
    .await;
    assert_eq!(
        (st, st2),
        (StatusCode::BAD_REQUEST, StatusCode::BAD_REQUEST)
    );
    let msg = j["error"].as_str().unwrap();
    assert!(msg.contains("windows") && msg.contains('p'), "{msg}");
    // Nothing was saved, and a good set is, with its `version` differing from
    // the same target without it.
    let (st, plain) = make_window_target(
        &s,
        "win-ok",
        WRITE_KEY_ITEM,
        json!([{ "allow": "uptime" }]),
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{plain}");
    let (st, with) = make_window_target(
        &s,
        "win-ok-2",
        WRITE_KEY_ITEM,
        rule(json!(["Mon-Fri 02:00-05:00"])),
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{with}");
    assert_eq!(with["rules"][0]["windows"], json!(["Mon-Fri 02:00-05:00"]));
    assert!(plain["rules"][0].get("windows").is_none(), "{plain}");
}

#[tokio::test]
async fn a_command_approved_for_later_waits_and_runs_once_the_time_has_come() {
    let s = setup_short().await;
    let (j, view) = held(&s, &s.token, valid()).await;
    let id = j["approval_id"].as_str().unwrap().to_string();
    assert!(view.is_one_shot());
    // An hour ahead: no pause of a slow runner reaches it, and the test moves
    // the clock past it with the hook, below, once the early retries are done.
    let nb = (chrono::Utc::now() + chrono::Duration::hours(1))
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let (st, body) = s
        .decide_with(&id, &format!(r#"{{"not_before":"{nb}"}}"#))
        .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert!(body["not_before"].is_string(), "{body}");

    // The identical retry: told when, not run, and nobody is asked again.
    for _ in 0..2 {
        let (st, again) = exec(&s, valid()).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{again}");
        assert_eq!(again["code"], "approval_pending");
        assert_eq!(again["approval_id"], id.as_str());
        let runs_after = again["runs_after"].as_str().unwrap();
        assert!(again["error"].as_str().unwrap().contains(runs_after));
    }
    assert_eq!(
        s.state.approvals.counts(chrono::Utc::now()).0,
        0,
        "none open"
    );
    assert_eq!(events_of(&s.state, "approval_requested").len(), 1);
    assert_vault_untouched(&s);

    // After the time it runs, once, and the approval is used up.
    // The time has come (moved by the test hook, not waited for).
    s.state
        .approvals
        .rewind_not_before(chrono::Duration::seconds(3601));
    let (st, j) = exec(&s, valid()).await;
    assert_eq!(st, PASSED, "{j}");
    let e = events_of(&s.state, "ssh_exec").remove(0);
    assert_eq!(details(&e)["approval_id"], id.as_str());
    let (_, view) = held(&s, &s.token, valid()).await;
    assert_ne!(view.id, id, "the approval was used up: a new one is asked");
}

#[tokio::test]
async fn a_grant_for_a_read_rule_approved_for_later_counts_from_then() {
    let s = setup_short().await;
    let read = json!({"target": "docker1-read", "argv": ["tf", "show"]});
    let (j, view) = held(&s, &s.token, read.clone()).await;
    assert!(!view.is_one_shot());
    let id = j["approval_id"].as_str().unwrap().to_string();
    let start = chrono::Utc::now() + chrono::Duration::hours(2);
    let nb = start.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let (st, body) = s
        .decide_with(&id, &format!(r#"{{"minutes":30,"not_before":"{nb}"}}"#))
        .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let grant = &s.state.approvals.list(chrono::Utc::now()).1[0];
    let start = chrono::DateTime::parse_from_rfc3339(&nb)
        .unwrap()
        .with_timezone(&chrono::Utc);
    assert_eq!(grant.expires, start + chrono::Duration::minutes(30));
    // Not run before it, and no new approval.
    let (st, again) = exec(&s, read).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{again}");
    assert_eq!(again["code"], "approval_pending");
    assert_eq!(again["approval_id"], id.as_str());
    assert!(again["runs_after"].is_string());
    assert_eq!(events_of(&s.state, "approval_requested").len(), 1);
}

#[tokio::test]
async fn a_git_key_outside_a_window_or_unreadable_refuses_the_command() {
    let s = setup_short().await;
    let argv = json!({"target": "docker1-read", "argv": ["tf", "git"]});
    for (windows, status, code) in [
        (
            crate::windows::ItemWindows::parse(&closed_window()),
            StatusCode::CONFLICT,
            "outside_window",
        ),
        (
            crate::windows::ItemWindows::Invalid,
            StatusCode::FORBIDDEN,
            "credential_windows_invalid",
        ),
    ] {
        {
            let mut creds = s.state.credentials.write().await;
            creds.get_mut(GIT_KEY_ITEM).unwrap()[0].windows = windows;
            fake(&s.state).show(&creds);
        }
        let (st, j) = exec(&s, argv.clone()).await;
        assert_eq!(st, status, "{j}");
        assert_eq!(j["code"], code, "{j}");
        assert!(
            j["error"]
                .as_str()
                .unwrap()
                .contains("the git key of profile git"),
            "{j}"
        );
        assert!(!j.to_string().contains(GIT_KEY_ITEM), "{j}");
        assert_vault_untouched(&s);
    }
}

// ── A stdin item is bound to the target ───────────────────────────────────────

/// `registry_token` with these URIs and nothing else.
async fn set_registry_uris(s: &Setup, uris: &[&str]) {
    let mut entry = CredentialEntry::login("r1", uris);
    entry.has_username = true;
    s.state
        .credentials
        .write()
        .await
        .insert("registry_token".into(), vec![entry]);
}

fn stdin_read() -> serde_json::Value {
    json!({ "target": "docker1-ro", "argv": ["tf", "in"], "stdin": "{{vault:registry_token}}" })
}

#[tokio::test]
async fn a_stdin_item_not_bound_to_the_target_is_403_with_no_code_and_asks_nobody() {
    // Bound to its HTTP API only, and bound to another target: the same answer.
    for uris in [
        &["https://registry.lab"][..],
        &["https://registry.lab", "ssh://docker1-rw"][..],
        &["ssh://docker1-ro.evil"][..],
    ] {
        let s = setup_short().await;
        set_registry_uris(&s, uris).await;
        let (status, j) = exec(&s, stdin_read()).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{uris:?}: {j}");
        assert!(j.get("code").is_none(), "no code, as a forward's: {j}");
        let message = j["error"].as_str().unwrap();
        assert!(
            message.contains("registry_token") && message.contains("ssh://docker1-ro"),
            "{message}"
        );
        let e = one_event(&s.state);
        assert_eq!(e["event"]["reason"], "credential_host_not_allowed");
        assert_eq!(e["http"]["response"]["status_code"], 403);
        // Refused before the approval gate: nobody was asked, nothing fetched.
        assert!(details(&e).get("approval_required").is_none(), "{e}");
        assert_eq!(s.state.approvals.counts(chrono::Utc::now()), (0, 0));
        assert!(events_of(&s.state, "approval_requested").is_empty());
        assert_vault_untouched(&s);
    }
}

#[tokio::test]
async fn a_stdin_item_bound_to_the_target_passes_the_check() {
    // The name in any letter case, with a trailing `/`, next to other URIs.
    for uris in [
        &["https://registry.lab", "ssh://docker1-ro"][..],
        &["SSH://Docker1-RO/"][..],
    ] {
        let s = setup_short().await;
        set_registry_uris(&s, uris).await;
        // Held by the target's key, which carries `ferrowarden_approval`: the
        // binding let it through to the gate.
        let (_, view) = held(&s, &s.token, stdin_read()).await;
        assert_eq!(view.ssh.as_ref().unwrap().target, "docker1-ro");
    }
}

#[tokio::test]
async fn an_item_of_a_profile_needs_no_binding() {
    let s = setup_short().await;
    // `free`'s item is bound to an HTTP API only: the operator chose it.
    s.state.credentials.write().await.insert(
        "vault_ro".into(),
        vec![CredentialEntry::login("v1", &["https://vault.lab"])],
    );
    let (_, view) = held(
        &s,
        &s.token,
        json!({ "target": "docker1-ro", "argv": ["tf", "plan"] }),
    )
    .await;
    assert_eq!(view.ssh.as_ref().unwrap().profile.as_deref(), Some("free"));
    assert!(events_of(&s.state, "ssh_exec")
        .iter()
        .all(|e| e["event"]["reason"] != "credential_host_not_allowed"));
}
