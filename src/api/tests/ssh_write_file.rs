//! `POST /v1/ssh/write-file` through the real router, against an in-process
//! SSH server that plays the `ferrowarden-exec` wrapper
//! ([`crate::ssh::test_wrapper`]), with the real approval gate and a fake
//! vault. Every key and every secret is made when a test runs. The tests pin
//! the order of the checks, that a refused request fetches and sends nothing,
//! what the wrapper is sent (the ticket, which they decode and verify, the
//! content, the protected paths), the answer for each way the host can end
//! the write, that the path is recorded before anything is sent and stays,
//! and that no event, approval JSON or answer holds a value.

use super::*;
use crate::approvals::PendingView;
use crate::ssh::frame::{ExitStatus, ReasonCode, Request, ResponseFrame, TargetKind};
use crate::ssh::install_key::InstallKey;
use crate::ssh::test_wrapper::{end, serve, Reply, Tail, TestServer};
use crate::ssh::ticket::Ticket;
use crate::test_values::random_secret;
use crate::vault::fake::FakeVault;
use crate::vault::ssh_key::test_support;
use russh::keys::Algorithm;
use std::time::Duration;

const PATH: &str = "/v1/ssh/write-file";
/// Longer than any test takes to get its decision in.
const WAIT_LONG: u64 = 30;
/// For the tests whose request is answered `approval_pending`.
const WAIT_SHORT: u64 = 1;
const PATIENCE: Duration = Duration::from_secs(10);
/// The host of the fake wrapper, which is also the ticket's `target`.
const HOST: &str = "127.0.0.1";
/// A directory the write target allows, and one below it with a group.
const DIR: &str = "/srv/fw-write";
const GROUP_DIR: &str = "/srv/fw-write/group";
/// Stands for the refusal of a credential that is not bound to the target: it
/// has no `code`, as a forward's `credential_host_not_allowed` has none, and
/// is told by its message.
const NOT_BOUND: &str = "not bound to SSH target";
const OPERATOR_PROTECTED: &str = "/opt/stacks/*/.env";

fn fake(state: &AppState) -> &FakeVault {
    match &*state.vault {
        crate::vault::ActiveVault::Fake(f) => f,
        _ => unreachable!("the test state uses the fake vault"),
    }
}

struct Wf {
    app: Router,
    state: Arc<AppState>,
    token: String,
    server: TestServer,
    /// The password of the login `app_db`, which `ssh://wf-write` is bound to.
    secret: String,
}

fn ssh_item(state: &AppState, name: &str, held: bool) -> (String, CredentialEntry) {
    let id = fake(state).add_item_with(name, |e| {
        let id = e.id.clone();
        *e = CredentialEntry::ssh_key(&id);
        e.approval_required = held;
    });
    let mut entry = CredentialEntry::ssh_key(&id);
    entry.approval_required = held;
    (id, entry)
}

async fn wf(wait_secs: u64, script: impl Fn(&Request) -> Reply + Send + Sync + 'static) -> Wf {
    wf_with(wait_secs, script, true).await
}

/// [`wf`], with the written-paths store in a file (`durable`) or in memory.
async fn wf_with(
    wait_secs: u64,
    script: impl Fn(&Request) -> Reply + Send + Sync + 'static,
    durable: bool,
) -> Wf {
    let server = serve(true, script).await;
    let written = durable.then(|| {
        std::env::temp_dir()
            .join(format!("fw-wf-{}", uuid::Uuid::new_v4().simple()))
            .join("ssh_written.json")
    });
    let (app, state) = local_app(move |c| {
        c.approval.wait_secs = wait_secs;
        c.approval.pending_ttl_secs = 60;
        c.approval.max_requests_per_key_per_hour = 1000;
        c.ssh.written_file = written;
    })
    .await;
    state.set_install_key(Some(Arc::new(InstallKey::generate().unwrap().0)));
    let (_, token) = make_agent(&app, "agent-a").await;
    let secret = random_secret();
    {
        let mut creds = state.credentials.write().await;
        for (name, held) in [("wf_write_key", true), ("wf_read_key", false)] {
            let (id, entry) = ssh_item(&state, name, held);
            let key = test_support::generate(Algorithm::Ed25519);
            fake(&state).set_ssh_key(&id, &test_support::openssh(&key), None);
            creds.insert(name.into(), vec![entry]);
        }
        creds.insert(
            "app_db".into(),
            vec![CredentialEntry::login("d1", &["ssh://wf-write"])],
        );
        creds.insert(
            "other_db".into(),
            vec![CredentialEntry::login("d2", &["ssh://elsewhere"])],
        );
        creds.insert(
            "web_login".into(),
            vec![CredentialEntry::login("d3", &["https://web.lab"])],
        );
    }
    fake(&state).set_password("d1", &secret);
    fake(&state).set_password("d2", &random_secret());
    fake(&state).set_password("d3", &random_secret());
    // The fake serves each value with the item's URIs as it lists them.
    fake(&state).show(&state.credentials.read().await.clone());

    let pin = server.host_key.public_key().to_openssh().unwrap();
    let write_paths = json!([
        { "path": DIR },
        { "path": GROUP_DIR, "group": "fwsvc" },
    ]);
    let targets = [
        json!({
            "name": "wf-write", "key": "wf_write_key", "user": "agent-w",
            "rules": [{ "allow": "ls **" }],
            "protected_paths": [OPERATOR_PROTECTED],
            "write_paths": write_paths,
        }),
        // The same host with a read key: it cannot write a file.
        json!({
            "name": "wf-read", "key": "wf_read_key", "user": "agent-r",
            "rules": [{ "allow": "ls **", "kind": "read", "reads": ["/srv"] }],
            "write_paths": write_paths,
        }),
        // No `write_paths`: nothing may be written.
        json!({
            "name": "wf-none", "key": "wf_write_key", "user": "agent-n",
            "rules": [],
        }),
    ];
    for mut body in targets {
        body["host"] = json!(HOST);
        body["port"] = json!(server.port);
        body["host_keys"] = json!([pin]);
        let (status, made) = admin(
            &app,
            "POST",
            "/v1/admin/ssh/targets",
            Some(&body.to_string()),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{made}");
    }
    Wf {
        app,
        state,
        token,
        server,
        secret,
    }
}

impl Wf {
    fn requests(&self) -> std::sync::MutexGuard<'_, Vec<Request>> {
        self.server.seen.requests.lock().unwrap()
    }

    /// The paths recorded for the host.
    fn written(&self) -> Vec<String> {
        self.state
            .ssh_written
            .records_of(HOST)
            .unwrap()
            .into_iter()
            .map(|r| r.path)
            .collect()
    }

    /// The ticket the wrapper was sent in request `n`, verified with the
    /// install key's public half.
    fn ticket(&self, n: usize) -> Ticket {
        let key = self.state.install_key().unwrap();
        let seen = self.requests();
        let install = seen[n].install.as_ref().expect("an install request");
        let now = u64::try_from(chrono::Utc::now().timestamp()).unwrap();
        Ticket::verify(&install.ticket, key.public_raw(), now).expect("a ticket that verifies")
    }
}

async fn post(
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

async fn write(w: &Wf, payload: serde_json::Value) -> (StatusCode, serde_json::Value) {
    post(&w.app, &w.token, payload).await
}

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

/// Send `payload` and approve it as an approver does once the gate holds it.
async fn write_approved(w: &Wf, payload: serde_json::Value) -> (StatusCode, serde_json::Value) {
    let (app, token) = (w.app.clone(), w.token.clone());
    let sent = tokio::spawn(async move { post(&app, &token, payload).await });
    let deadline = std::time::Instant::now() + PATIENCE;
    while !sent.is_finished() {
        if let Some(view) = w.state.approvals.list(chrono::Utc::now()).0.first() {
            assert!(view.is_one_shot(), "a write is always a one-shot");
            let (status, j) = decide_as_approver(&w.state, &w.app, &view.id, "approve", None).await;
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

fn ok_reply(_: &Request) -> Reply {
    Reply::frames(&[end(ExitStatus::Code(0))])
}

fn refused(reason: ReasonCode, message: &str) -> Reply {
    Reply::frames(&[ResponseFrame::Refused {
        reason,
        message: message.to_string(),
    }])
}

fn body(path: &str) -> serde_json::Value {
    json!({ "target": "wf-write", "path": path, "content": "DB_PASSWORD={{vault:app_db}}\n" })
}

fn one_event(state: &AppState) -> serde_json::Value {
    let mut events = events_of(state, "ssh_write_file");
    assert_eq!(events.len(), 1, "one ssh_write_file event");
    events.remove(0)
}

/// Nothing was fetched from the vault, nothing was sent to the target and no
/// path was recorded.
fn assert_nothing_happened(w: &Wf) {
    assert_eq!(fake(&w.state).value_reads(), 0, "a value was read");
    assert_eq!(fake(&w.state).ssh_key_reads(), 0, "the SSH key was read");
    assert!(w.requests().is_empty(), "the target was sent something");
    assert!(w.written().is_empty(), "a path was recorded");
}

// ── What a write is ───────────────────────────────────────────────────────────

#[tokio::test]
async fn a_write_is_held_then_sent_as_a_ticket_and_the_content_with_the_value_in_place() {
    let w = wf(WAIT_LONG, ok_reply).await;
    let path = format!("{DIR}/app/.env");
    let (status, j) = write_approved(&w, body(&path)).await;
    assert_eq!(status, StatusCode::OK, "{j}");
    let content = format!("DB_PASSWORD={}\n", w.secret);
    assert_eq!(j["written"], true);
    assert_eq!(j["path"], path.as_str());
    assert_eq!(j["bytes"], content.len());
    // Neither a hash of the template (with no placeholder it is the file).
    assert!(j.get("sha384_of_template").is_none());
    // The answer holds neither the value nor a hash of what was written.
    let answer = j.to_string();
    assert!(!answer.contains(&w.secret));
    assert!(!answer.contains(&crate::digest::sha384_hex(content.as_bytes())));

    let seen = w.requests();
    assert_eq!(seen.len(), 1);
    let r = &seen[0];
    assert_eq!(r.kind, TargetKind::Write);
    assert!(r.argv.is_empty() && r.stdin.is_empty() && r.env.is_empty());
    assert!(r.reads.is_empty() && r.prepare.is_empty() && r.git_key.is_none());
    assert_eq!(r.timeout_ms, 150_000);
    let install = r.install.as_ref().unwrap();
    assert_eq!(&install.content[..], content.as_bytes());
    drop(seen);

    // The ticket verifies under the install key and says what was approved.
    let t = w.ticket(0);
    assert_eq!(t.target, HOST, "the ticket names the host");
    assert_eq!(t.port, w.server.port, "and the target's port");
    assert_eq!(t.path, path);
    assert_eq!(t.group, None);
    assert_eq!(t.size, content.len() as u64);
    assert_eq!(
        &t.sha384[..],
        &crate::digest::sha384(content.as_bytes())[..]
    );
    assert_eq!(t.expires - t.not_before, 300);
    let granted = events_of(&w.state, "approval_granted");
    assert_eq!(granted.len(), 1);
    assert_eq!(
        granted[0]["ferrowarden"]["details"]["approval_id"],
        t.approval_id.as_str()
    );
    assert_eq!(w.written(), vec![path]);
}

#[tokio::test]
async fn the_next_write_asks_again_even_when_it_is_the_same() {
    let w = wf(WAIT_SHORT, ok_reply).await;
    let payload = body(&format!("{DIR}/a"));
    let (status, j) = write_approved(&w, payload.clone()).await;
    assert_eq!(status, StatusCode::OK, "{j}");
    let (status, j) = write(&w, payload).await;
    assert_eq!(
        (status, j["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("approval_pending")),
        "{j}"
    );
    assert_eq!(w.requests().len(), 1, "the second was never sent");
}

#[tokio::test]
async fn the_approver_sees_the_path_the_group_and_the_template_and_never_the_value() {
    let w = wf(WAIT_SHORT, ok_reply).await;
    let path = format!("{GROUP_DIR}/svc.env");
    let (status, _) = write(&w, body(&path)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let open = wait_for_pending(&w.state, 1).await;
    let ssh = open[0].ssh.as_ref().unwrap();
    let shown = ssh.write_file.as_ref().expect("a write-file approval");
    assert_eq!(shown.path, path);
    assert_eq!(shown.mode, "0640");
    assert_eq!(shown.group.as_deref(), Some("fwsvc"));
    assert_eq!(shown.template, "DB_PASSWORD={{vault:app_db}}\n");
    assert_eq!(shown.credentials, vec!["app_db".to_string()]);
    assert!(ssh.argv.is_none() && ssh.plan.is_none());
    assert!(!ssh.to_json().to_string().contains(&w.secret));
    // The request event of the approval says it is a file, and nothing of it.
    let requested = events_of(&w.state, "approval_requested");
    assert_eq!(requested.len(), 1);
    let details = &requested[0]["ferrowarden"]["details"];
    assert_eq!(details["write_file"], true);
    assert_eq!(details["one_shot"], true);
    assert!(!requested[0].to_string().contains(&path));
}

#[tokio::test]
async fn a_long_template_is_shown_whole_to_the_approver_and_never_cut() {
    let w = wf(WAIT_SHORT, ok_reply).await;
    // Longer than any display limit a page might have: the approver reads
    // all of what they approve, in the approval and in the admin API.
    let long = format!("{}END-OF-TEMPLATE\n", "x".repeat(200_000));
    let (status, _) = write(
        &w,
        json!({ "target": "wf-write", "path": format!("{DIR}/long"), "content": long }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let open = wait_for_pending(&w.state, 1).await;
    let shown = open[0].ssh.as_ref().unwrap().write_file.as_ref().unwrap();
    assert_eq!(shown.template, long);
    assert_eq!(shown.template_bytes, long.len());
    let (status, listed) = admin(&w.app, "GET", "/v1/admin/approvals", None).await;
    assert_eq!(status, StatusCode::OK);
    let template = listed["pending"][0]["ssh"]["write_file"]["template"]
        .as_str()
        .unwrap();
    assert_eq!(template, long);
    assert!(listed["pending"][0]["ssh"]["write_file"]
        .get("template_cut")
        .is_none());
}

// ── Where a file may go, and with which group ─────────────────────────────────

#[tokio::test]
async fn the_longest_write_path_that_covers_the_path_gives_the_group() {
    let w = wf(WAIT_LONG, ok_reply).await;
    for path in [
        format!("{DIR}/plain.env"),
        format!("{GROUP_DIR}/svc.env"),
        // A directory's own entry does not cover the directory: a file is
        // written strictly under an entry, as the installer picks it, so
        // this path falls to the entry above it, with no group.
        GROUP_DIR.to_string(),
    ] {
        let (status, j) = write_approved(&w, body(&path)).await;
        assert_eq!(status, StatusCode::OK, "{j}");
    }
    assert_eq!(w.ticket(0).group, None);
    assert_eq!(w.ticket(1).group.as_deref(), Some("fwsvc"));
    assert_eq!(w.ticket(2).group, None);
    let events = events_of(&w.state, "ssh_write_file");
    let modes: Vec<&str> = events
        .iter()
        .map(|e| e["ferrowarden"]["details"]["mode"].as_str().unwrap())
        .collect();
    assert_eq!(modes.iter().filter(|m| **m == "0640").count(), 1);
    assert_eq!(modes.iter().filter(|m| **m == "0600").count(), 2);
}

#[tokio::test]
async fn a_path_outside_every_write_path_is_refused_by_whole_components_and_nothing_happens() {
    let w = wf(WAIT_SHORT, ok_reply).await;
    for (case, target, path) in [
        (0, "wf-write", "/srv/fw-writeX/a".to_string()),
        (1, "wf-write", "/srv/fw-write2".to_string()),
        (2, "wf-write", "/srv/other".to_string()),
        (3, "wf-write", "/srv".to_string()),
        // A target with no write paths allows none.
        (4, "wf-none", format!("{DIR}/a")),
    ] {
        let (status, j) = write(
            &w,
            json!({ "target": target, "path": path, "content": "x" }),
        )
        .await;
        assert_eq!(
            (status, j["code"].as_str()),
            (StatusCode::FORBIDDEN, Some("ssh_write_not_allowed")),
            "case {case}: {j}"
        );
        // The message names the target and never the path.
        assert!(!j.to_string().contains(&path), "case {case}");
    }
    assert_nothing_happened(&w);
    assert!(w.state.approvals.list(chrono::Utc::now()).0.is_empty());
}

// ── The order of the checks ───────────────────────────────────────────────────

#[tokio::test]
async fn a_request_is_refused_by_the_first_check_it_fails_and_nothing_is_fetched_or_sent() {
    let w = wf(WAIT_SHORT, ok_reply).await;
    let good = format!("{DIR}/a");
    let cases: Vec<(serde_json::Value, StatusCode, Option<&str>)> = vec![
        // The path.
        (
            json!({"target":"wf-write","path":"relative/a","content":"x"}),
            StatusCode::BAD_REQUEST,
            None,
        ),
        (
            json!({"target":"wf-write","path":format!("{DIR}/../etc/a"),"content":"x"}),
            StatusCode::BAD_REQUEST,
            None,
        ),
        (
            json!({"target":"wf-write","path":format!("{DIR}/*"),"content":"x"}),
            StatusCode::BAD_REQUEST,
            None,
        ),
        (
            json!({"target":"wf-write","path":format!("{DIR}/a\nb"),"content":"x"}),
            StatusCode::BAD_REQUEST,
            None,
        ),
        (
            json!({"target":"wf-write","path":"/","content":"x"}),
            StatusCode::BAD_REQUEST,
            None,
        ),
        // The content.
        (
            json!({"target":"wf-write","path":good,"content":""}),
            StatusCode::BAD_REQUEST,
            None,
        ),
        (
            json!({"target":"wf-write","path":good,"content":"x".repeat(1_048_577)}),
            StatusCode::BAD_REQUEST,
            None,
        ),
        (
            json!({"target":"wf-write","path":good,"content":"{{session:s}}"}),
            StatusCode::BAD_REQUEST,
            None,
        ),
        // The target.
        (
            json!({"target":"nope","path":good,"content":"x"}),
            StatusCode::NOT_FOUND,
            Some("ssh_target_not_found"),
        ),
        // The path before the credentials: not allowed wins over unbound.
        (
            json!({"target":"wf-write","path":"/srv/other/a","content":"{{vault:other_db}}"}),
            StatusCode::FORBIDDEN,
            Some("ssh_write_not_allowed"),
        ),
        // A credential bound to another target, and one bound to no SSH
        // target.
        (
            json!({"target":"wf-write","path":good,"content":"{{vault:other_db}}"}),
            StatusCode::FORBIDDEN,
            Some(NOT_BOUND),
        ),
        (
            json!({"target":"wf-write","path":good,"content":"{{vault:web_login}}"}),
            StatusCode::FORBIDDEN,
            Some(NOT_BOUND),
        ),
        // The binding is checked before the key's class.
        (
            json!({"target":"wf-read","path":good,"content":"{{vault:app_db}}"}),
            StatusCode::FORBIDDEN,
            Some(NOT_BOUND),
        ),
        // A read key cannot write a file.
        (
            json!({"target":"wf-read","path":good,"content":"x"}),
            StatusCode::CONFLICT,
            Some("ssh_write_needs_write_key"),
        ),
    ];
    for (case, (payload, status, code)) in cases.into_iter().enumerate() {
        let (got, j) = write(&w, payload).await;
        assert_eq!(got, status, "case {case}: {j}");
        match code {
            Some(NOT_BOUND) => assert!(
                j["error"].as_str().unwrap().contains(NOT_BOUND),
                "case {case}: {j}"
            ),
            Some(code) => assert_eq!(j["code"], code, "case {case}: {j}"),
            None => {}
        }
    }
    // A placeholder that is not well formed, and one of an item that is not
    // there: the credential check says what is wrong with them.
    for (case, content) in ["{{vault:", "{{vault:missing_item}}"]
        .into_iter()
        .enumerate()
    {
        let (got, j) = write(
            &w,
            json!({"target":"wf-write","path":good,"content":content}),
        )
        .await;
        assert!(got.is_client_error(), "bad placeholder {case}: {j}");
    }
    assert_nothing_happened(&w);
    assert!(w.state.approvals.list(chrono::Utc::now()).0.is_empty());
    // A refused request is still an event.
    assert!(!events_of(&w.state, "ssh_write_file").is_empty());
}

#[tokio::test]
async fn an_unknown_member_or_a_null_is_a_rejected_request_and_not_a_write() {
    let w = wf(WAIT_SHORT, ok_reply).await;
    for (case, payload) in [
        json!({"target":"wf-write","path":format!("{DIR}/a"),"content":"x","mode":"0644"}),
        json!({"target":"wf-write","path":format!("{DIR}/a"),"content":null}),
        json!({"target":"wf-write","path":format!("{DIR}/a")}),
    ]
    .into_iter()
    .enumerate()
    {
        let (status, j) = write(&w, payload).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "case {case}: {j}");
    }
    assert!(events_of(&w.state, "ssh_write_file").is_empty());
    assert!(!events_of(&w.state, "request_rejected").is_empty());
    assert_nothing_happened(&w);
}

#[tokio::test]
async fn it_needs_an_agent_key_before_it_looks_at_the_body() {
    let w = wf(WAIT_SHORT, ok_reply).await;
    let (status, _, _) = call(&w.app, "POST", PATH, &[], Some("not json")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = post(&w.app, "wrong-token", body(&format!("{DIR}/a"))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(events_of(&w.state, "ssh_write_file").is_empty());
}

#[tokio::test]
async fn a_key_whose_policy_does_not_cover_the_targets_key_or_a_credential_is_refused() {
    let w = wf(WAIT_SHORT, ok_reply).await;
    // Covers the login but not the target's key item.
    let (_, no_key) = make_agent_with(&w.app, "agent-nokey", r#"["app_db"]"#, r#"["*"]"#).await;
    // Covers the target's key but not the login.
    let (_, no_login) =
        make_agent_with(&w.app, "agent-nologin", r#"["wf_write_key"]"#, r#"["*"]"#).await;
    for (case, token) in [&no_key, &no_login].into_iter().enumerate() {
        let (status, j) = post(&w.app, token, body(&format!("{DIR}/a"))).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "case {case}: {j}");
        assert!(j["code"].is_null(), "case {case}: {j}");
    }
    assert_nothing_happened(&w);
}

#[tokio::test]
async fn without_an_install_key_it_is_unavailable_and_asks_nobody() {
    let w = wf(WAIT_SHORT, ok_reply).await;
    w.state.set_install_key(None);
    let (status, j) = write(&w, body(&format!("{DIR}/a"))).await;
    assert_eq!(
        (status, j["code"].as_str()),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Some("ssh_write_unavailable")
        ),
        "{j}"
    );
    assert_nothing_happened(&w);
    assert!(w.state.approvals.list(chrono::Utc::now()).0.is_empty());
}

#[tokio::test]
async fn with_the_written_paths_in_memory_only_it_is_unavailable_and_asks_nobody() {
    let w = wf_with(WAIT_SHORT, ok_reply, false).await;
    let (status, j) = write(&w, body(&format!("{DIR}/a"))).await;
    assert_eq!(
        (status, j["code"].as_str()),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Some("ssh_write_unavailable")
        ),
        "{j}"
    );
    assert_nothing_happened(&w);
    assert!(w.state.approvals.list(chrono::Utc::now()).0.is_empty());
}

#[tokio::test]
async fn a_binding_is_the_targets_name_whatever_its_case_and_a_trailing_slash() {
    let w = wf(WAIT_LONG, ok_reply).await;
    {
        let mut creds = w.state.credentials.write().await;
        creds.insert(
            "shouty".into(),
            vec![CredentialEntry::login("d4", &["SSH://WF-Write/"])],
        );
    }
    fake(&w.state).set_password("d4", &random_secret());
    fake(&w.state).show(&w.state.credentials.read().await.clone());
    let (status, j) = write_approved(
        &w,
        json!({"target":"wf-write","path":format!("{DIR}/a"),"content":"{{vault:shouty}}"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{j}");
}

// ── The host's answers ────────────────────────────────────────────────────────

#[tokio::test]
async fn every_way_the_host_can_end_the_write_has_its_answer_and_the_path_stays_recorded() {
    // Each case is one run of its own on the same fake wrapper: the script
    // answers by the size of the content (1 byte is case 1, 2 is case 2...).
    let w = wf(WAIT_LONG, |r| {
        let n = r.install.as_ref().map_or(0, |i| i.content.len());
        match n {
            1 => refused(ReasonCode::InstallRefused, "path_not_allowed"),
            2 => refused(ReasonCode::InstallRefused, "this is not a token"),
            3 => refused(ReasonCode::InstallRefused, "write_unsynced"),
            4 => refused(ReasonCode::InstallUnavailable, "the installer is not there"),
            5 => Reply::frames(&[end(ExitStatus::Code(1))]),
            6 => Reply::frames(&[end(ExitStatus::Signal(9))]),
            // No frame at all: the channel just ends.
            7 => Reply::frames(&[]),
            8 => refused(ReasonCode::TargetBusy, "busy"),
            _ => Reply::frames(&[end(ExitStatus::Code(0))]),
        }
    })
    .await;
    let cases: [(usize, StatusCode, &str); 8] = [
        (1, StatusCode::CONFLICT, "ssh_write_refused"),
        (2, StatusCode::CONFLICT, "ssh_write_refused"),
        (3, StatusCode::BAD_GATEWAY, "ssh_write_unknown"),
        (4, StatusCode::BAD_GATEWAY, "ssh_write_unknown"),
        (5, StatusCode::BAD_GATEWAY, "ssh_write_unknown"),
        (6, StatusCode::BAD_GATEWAY, "ssh_write_unknown"),
        (7, StatusCode::BAD_GATEWAY, "ssh_write_unknown"),
        (8, StatusCode::CONFLICT, "ssh_refused"),
    ];
    let mut messages = Vec::new();
    for (case, (size, status, code)) in cases.into_iter().enumerate() {
        let path = format!("{DIR}/case{case}");
        let (got, j) = write_approved(
            &w,
            json!({ "target": "wf-write", "path": path, "content": "c".repeat(size) }),
        )
        .await;
        assert_eq!(
            (got, j["code"].as_str()),
            (status, Some(code)),
            "case {case}: {j}"
        );
        // Recorded before anything was sent, and kept whatever the answer.
        assert!(w.written().contains(&path), "case {case}");
        messages.push(j["error"].as_str().unwrap_or_default().to_string());
    }
    // A refusal passes on a token the installer is known to use, and
    // `unknown` for any other text.
    assert!(messages[0].contains("path_not_allowed"), "{}", messages[0]);
    assert!(messages[1].contains("unknown") && !messages[1].contains("not a token"));
    assert!(messages[2].contains("not known"), "{}", messages[2]);
    let events = events_of(&w.state, "ssh_write_file");
    let mut reasons: Vec<&str> = events
        .iter()
        .filter_map(|e| e["ferrowarden"]["details"]["installer_reason"].as_str())
        .collect();
    reasons.sort_unstable();
    assert_eq!(
        reasons,
        [
            "install_unavailable",
            "path_not_allowed",
            "unknown",
            "write_unsynced"
        ]
    );
    // No event of a failed write has a size: only a confirmed one does.
    assert!(events
        .iter()
        .all(|e| e["ferrowarden"]["details"].get("size").is_none()));
    // A write that the host confirms is the only one with a 200.
    let (got, j) = write_approved(
        &w,
        json!({ "target": "wf-write", "path": format!("{DIR}/fine"), "content": "okay-nine" }),
    )
    .await;
    assert_eq!(got, StatusCode::OK, "{j}");
}

#[tokio::test]
async fn the_installers_reasons_the_handler_passes_on_are_the_installers_own() {
    // `src/install/mod.rs` is not part of this crate (the installer is its own
    // binary), so its list is read from the source and compared.
    let text = include_str!("../../install/mod.rs");
    let reason = text.split("pub mod reason {").nth(1).unwrap();
    let reason = reason.split('}').next().unwrap();
    let mut tokens: Vec<&str> = reason.lines().filter_map(|l| l.split('"').nth(1)).collect();
    // The ticket's own reasons, which the installer prints too. The match has
    // no wildcard: a new variant does not compile until it is listed here.
    use crate::ssh::ticket::TicketError;
    for e in [
        TicketError::Malformed,
        TicketError::BadSignature,
        TicketError::Expired,
        TicketError::NotYetValid,
    ] {
        match e {
            TicketError::Malformed
            | TicketError::BadSignature
            | TicketError::Expired
            | TicketError::NotYetValid => tokens.push(e.reason()),
        }
    }
    let mut known: Vec<&str> = crate::api::ssh_write_file::INSTALLER_REASONS.to_vec();
    tokens.sort_unstable();
    tokens.dedup();
    known.sort_unstable();
    assert_eq!(tokens, known);
}

// ── The path is protected from the moment it is recorded ──────────────────────

#[tokio::test]
async fn a_written_path_is_refused_to_every_command_of_the_host_and_sent_as_protected() {
    let w = wf(WAIT_LONG, ok_reply).await;
    let a = format!("{DIR}/a.env");
    let b = format!("{DIR}/b.env");
    for path in [&a, &b, &a] {
        let (status, j) = write_approved(&w, body(path)).await;
        assert_eq!(status, StatusCode::OK, "{j}");
    }
    // The operator's patterns, then the paths written before, never the one
    // being written: an old file there must not stop the write that replaces
    // it.
    let lists: Vec<Vec<String>> = w
        .requests()
        .iter()
        .map(|r| {
            r.protected
                .iter()
                .map(|p| String::from_utf8(p.clone()).unwrap())
                .collect()
        })
        .collect();
    assert_eq!(lists[0], vec![OPERATOR_PROTECTED.to_string()]);
    assert_eq!(lists[1], vec![OPERATOR_PROTECTED.to_string(), a.clone()]);
    assert_eq!(lists[2], vec![OPERATOR_PROTECTED.to_string(), b.clone()]);

    // A command that names a written path, or one under it, is refused as one
    // that names an operator's protected path: on the target that wrote it and
    // on every other target of the host.
    for (case, target, argv) in [
        (0, "wf-write", vec!["ls".to_string(), a.clone()]),
        (1, "wf-write", vec!["ls".to_string(), format!("{b}/x")]),
        (2, "wf-read", vec!["ls".to_string(), a.clone()]),
    ] {
        let (status, _, j) = call(
            &w.app,
            "POST",
            "/v1/ssh/exec",
            &[("x-agent-key", &w.token)],
            Some(&json!({ "target": target, "argv": argv }).to_string()),
        )
        .await;
        assert_eq!(
            (status, j["code"].as_str()),
            (StatusCode::FORBIDDEN, Some("ssh_path_protected")),
            "case {case}: {j}"
        );
    }
    // A path nobody wrote is still the rules' to decide.
    let (_, _, j) = call(
        &w.app,
        "POST",
        "/v1/ssh/exec",
        &[("x-agent-key", &w.token)],
        Some(&json!({ "target": "wf-read", "argv": ["ls", "/srv/other"] }).to_string()),
    )
    .await;
    assert_ne!(j["code"].as_str(), Some("ssh_path_protected"), "{j}");
}

#[tokio::test]
async fn a_write_is_not_a_change_of_the_targets_policy() {
    let w = wf(WAIT_LONG, ok_reply).await;
    async fn target_of(w: &Wf) -> serde_json::Value {
        let (_, j) = admin(&w.app, "GET", "/v1/admin/ssh/targets", None).await;
        j.as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == "wf-write")
            .unwrap()
            .clone()
    }
    let before = target_of(&w).await;
    let (status, j) = write_approved(&w, body(&format!("{DIR}/a"))).await;
    assert_eq!(status, StatusCode::OK, "{j}");
    let after = target_of(&w).await;
    assert_eq!(after["version"], before["version"]);
    // The admin view shows the operator's list only.
    assert_eq!(after["protected_paths"], json!([OPERATOR_PROTECTED]));
}

#[tokio::test]
async fn a_host_with_as_many_written_paths_as_it_may_have_refuses_one_more_but_not_one_again() {
    let w = wf(WAIT_SHORT, ok_reply).await;
    for i in 0..crate::ssh::written::MAX_WRITTEN_PER_HOST {
        w.state
            .ssh_written
            .record(
                HOST,
                &crate::ssh::written::WrittenRecord {
                    path: format!("{DIR}/fill{i}"),
                    target: "wf-write".to_string(),
                    credentials: Vec::new(),
                    at: chrono::Utc::now(),
                },
            )
            .unwrap();
    }
    let (status, j) = write(&w, body(&format!("{DIR}/one-more"))).await;
    assert_eq!(
        (status, j["code"].as_str()),
        (StatusCode::CONFLICT, Some("ssh_write_limit")),
        "{j}"
    );
    // Refused before anybody was asked, and nothing was sent.
    assert!(w.state.approvals.list(chrono::Utc::now()).0.is_empty());
    assert!(w.requests().is_empty());
    // A path that is recorded already is not one more: it asks.
    let (status, j) = write(&w, body(&format!("{DIR}/fill0"))).await;
    assert_eq!(
        (status, j["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("approval_pending")),
        "{j}"
    );
}

// ── After the gate ────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_target_that_changes_while_the_write_is_held_is_answered_changed_and_nothing_is_sent() {
    let w = wf(WAIT_LONG, ok_reply).await;
    let (app, token) = (w.app.clone(), w.token.clone());
    let payload = body(&format!("{DIR}/a"));
    let sent = tokio::spawn(async move { post(&app, &token, payload).await });
    wait_for_pending(&w.state, 1).await;
    let (status, j) = admin(
        &w.app,
        "PATCH",
        "/v1/admin/ssh/targets/wf-write",
        Some(&json!({ "write_paths": [{ "path": DIR, "group": "other" }] }).to_string()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{j}");
    let (status, j) = sent.await.unwrap();
    assert_eq!(
        (status, j["code"].as_str()),
        (StatusCode::CONFLICT, Some("ssh_target_changed")),
        "{j}"
    );
    assert!(w.requests().is_empty());
    assert!(w.written().is_empty(), "nothing was recorded");
    assert_eq!(fake(&w.state).value_reads(), 0);
}

#[tokio::test]
async fn a_credential_that_stops_being_bound_while_held_is_refused_and_nothing_is_sent() {
    let w = wf(WAIT_LONG, ok_reply).await;
    let (app, token) = (w.app.clone(), w.token.clone());
    let payload = body(&format!("{DIR}/a"));
    let sent = tokio::spawn(async move { post(&app, &token, payload).await });
    let open = wait_for_pending(&w.state, 1).await;
    {
        let mut creds = w.state.credentials.write().await;
        creds.insert(
            "app_db".into(),
            vec![CredentialEntry::login("d1", &["https://moved.lab"])],
        );
    }
    let (status, j) = decide_as_approver(&w.state, &w.app, &open[0].id, "approve", None).await;
    assert_eq!(status, StatusCode::OK, "{j}");
    let (status, j) = sent.await.unwrap();
    assert_eq!(
        (status, j["code"].as_str()),
        (StatusCode::FORBIDDEN, None),
        "{j}"
    );
    assert!(j["error"].as_str().unwrap().contains(NOT_BOUND), "{j}");
    assert!(w.requests().is_empty());
    assert!(w.written().is_empty());
    assert_eq!(fake(&w.state).value_reads(), 0);
}

/// The binding is checked against the credential map, and the value comes
/// from a later read of the vault, after the approval. An item that lost
/// `ssh://<target>` in the vault meanwhile, the map not yet refreshed, is
/// refused when its value is read: nothing is sent, and the map is refreshed.
#[tokio::test]
async fn a_credential_unbound_in_the_vault_before_its_value_is_read_is_not_written() {
    let w = wf(WAIT_LONG, ok_reply).await;
    fake(&w.state).edit_item("d1", |e| e.uris = vec!["https://moved.lab".into()]);
    let (status, j) = write_approved(&w, body(&format!("{DIR}/a"))).await;
    assert_eq!(status, StatusCode::CONFLICT, "{j}");
    assert_eq!(j["code"], "credential_changed", "{j}");
    assert!(w.requests().is_empty(), "the host was sent nothing");
    assert!(!j.to_string().contains(&w.secret));
    let mut refreshed = false;
    for _ in 0..100 {
        let uris = w.state.credentials.read().await["app_db"][0].uris.clone();
        if uris == ["https://moved.lab"] {
            refreshed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(refreshed, "the credential map was refreshed");
}

#[tokio::test]
async fn an_agent_key_revoked_while_the_write_is_held_writes_nothing() {
    let w = wf(WAIT_LONG, ok_reply).await;
    let (id, token) = make_agent(&w.app, "agent-b").await;
    let (app, state) = (w.app.clone(), w.state.clone());
    let payload = body(&format!("{DIR}/a"));
    let sent = tokio::spawn(async move { post(&app, &token, payload).await });
    let _ = wait_for_pending(&state, 1).await;
    let (status, j) = admin(&w.app, "DELETE", &format!("/v1/admin/keys/{id}"), None).await;
    assert_eq!(status, StatusCode::OK, "{j}");
    let (status, j) = sent.await.unwrap();
    assert!(status.is_client_error(), "{j}");
    assert!(w.requests().is_empty());
    assert!(w.written().is_empty());
}

#[tokio::test]
async fn a_run_that_never_answers_is_unknown_and_the_path_stays_protected() {
    let w = wf(WAIT_LONG, |_| Reply::frames(&[]).then(Tail::Close)).await;
    let path = format!("{DIR}/a");
    let (status, j) = write_approved(&w, body(&path)).await;
    assert_eq!(
        (status, j["code"].as_str()),
        (StatusCode::BAD_GATEWAY, Some("ssh_write_unknown")),
        "{j}"
    );
    assert_eq!(w.written(), vec![path]);
}

// ── What the audit trail holds ────────────────────────────────────────────────

#[tokio::test]
async fn the_event_names_the_file_and_never_the_content_a_value_or_the_hash_of_the_content() {
    let w = wf(WAIT_LONG, ok_reply).await;
    let path = format!("{GROUP_DIR}/svc.env");
    let (status, j) = write_approved(&w, body(&path)).await;
    assert_eq!(status, StatusCode::OK, "{j}");
    let e = one_event(&w.state);
    let d = &e["ferrowarden"]["details"];
    assert_eq!(d["target"], "wf-write");
    assert_eq!(d["path"], path.as_str());
    assert_eq!(d["group"], "fwsvc");
    assert_eq!(d["mode"], "0640");
    assert_eq!(d["template_bytes"], "DB_PASSWORD={{vault:app_db}}\n".len());
    assert!(d.get("template_sha384").is_none());
    assert_eq!(d["size"], format!("DB_PASSWORD={}\n", w.secret).len());
    assert_eq!(d["approval_shape"], "one_shot");
    assert_eq!(d["approval_result"], "one_shot");
    assert!(d["approval_id"].is_string() && d["approver"].is_string());
    assert!(d["target_version"].as_str().unwrap().starts_with("sha384:"));
    assert_eq!(
        e["ferrowarden"]["credentials"],
        json!(["wf_write_key", "app_db"])
    );
    assert_eq!(e["event"]["outcome"], "success");

    // No event of the whole run holds the value, the content or its hash.
    let content = format!("DB_PASSWORD={}\n", w.secret);
    let everything: String = w
        .state
        .events
        .recent(1000)
        .iter()
        .map(|e| serde_json::to_string(&**e).unwrap())
        .collect();
    assert!(!everything.contains(&w.secret));
    assert!(!everything.contains(&crate::digest::sha384_hex(content.as_bytes())));
    // The approval's JSON (what the admin API lists) has the template, not the
    // value.
    let (_, listed) = admin(&w.app, "GET", "/v1/admin/approvals", None).await;
    assert!(!listed.to_string().contains(&w.secret));
}

#[tokio::test]
async fn a_refusal_event_has_the_reason_and_no_size() {
    let w = wf(WAIT_SHORT, ok_reply).await;
    let (status, _) = write(&w, body("/srv/other/a")).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let e = one_event(&w.state);
    assert_eq!(e["event"]["outcome"], "failure");
    assert_eq!(e["event"]["reason"], "ssh_write_not_allowed");
    assert!(e["ferrowarden"]["details"].get("size").is_none());
    assert_eq!(e["http"]["response"]["status_code"], 403);
}

// ── The public key, and the targets' `write_paths` ────────────────────────────

#[tokio::test]
async fn the_admin_gets_the_public_key_of_the_install_key_and_never_the_private_half() {
    let w = wf(WAIT_SHORT, ok_reply).await;
    let (status, j) = admin(&w.app, "GET", "/v1/admin/ssh/install-key", None).await;
    assert_eq!(status, StatusCode::OK, "{j}");
    assert_eq!(j["algorithm"], "ML-DSA-87");
    let key = w.state.install_key().unwrap();
    assert_eq!(j["public_key"], key.public_base64());
    assert_eq!(j["sha256"], key.public_sha256_hex());
    use base64::Engine;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(j["public_key"].as_str().unwrap())
        .unwrap();
    assert_eq!(raw.len(), crate::ssh::ticket::PUBLIC_KEY_LEN);
    assert_eq!(j.as_object().unwrap().len(), 3);

    // Not for an agent key or no key at all.
    let (status, _, _) = call(
        &w.app,
        "GET",
        "/v1/admin/ssh/install-key",
        &[("x-agent-key", &w.token)],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = call(&w.app, "GET", "/v1/admin/ssh/install-key", &[], None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    w.state.set_install_key(None);
    let (status, j) = admin(&w.app, "GET", "/v1/admin/ssh/install-key", None).await;
    assert_eq!(
        (status, j["code"].as_str()),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Some("ssh_write_unavailable")
        ),
        "{j}"
    );
}

#[tokio::test]
async fn write_paths_are_checked_listed_changed_whole_and_part_of_the_version() {
    let w = wf(WAIT_SHORT, ok_reply).await;
    let pin = w.server.host_key.public_key().to_openssh().unwrap();
    let base = |write_paths: serde_json::Value| {
        json!({
            "name": "wp", "host": "wp.lab", "port": 22, "user": "wp",
            "key": "wf_write_key", "host_keys": [pin],
            "write_paths": write_paths,
        })
        .to_string()
    };
    // Each of these is refused with 400 and nothing is made.
    let too_many: Vec<serde_json::Value> = (0..17)
        .map(|i| json!({ "path": format!("/srv/p{i}") }))
        .collect();
    for (case, paths) in [
        json!([{ "path": "relative" }]),
        json!([{ "path": "/" }]),
        json!([{ "path": "/srv/../etc" }]),
        json!([{ "path": "/srv/*" }]),
        json!([{ "path": "/srv/a*b/c" }]),
        json!([{ "path": "/srv/a", "group": "Not-Valid" }]),
        json!([{ "path": "/srv/a", "group": "1abc" }]),
        json!([{ "path": "/srv/a", "group": "g".repeat(33) }]),
        json!([{ "path": "/srv/a", "group": null }]),
        json!([{ "path": "/srv/a" }, { "path": "/srv/a" }]),
        json!([{ "path": "/srv/a", "mode": "0644" }]),
        json!(too_many),
    ]
    .into_iter()
    .enumerate()
    {
        let (status, j) = admin(&w.app, "POST", "/v1/admin/ssh/targets", Some(&base(paths))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "case {case}: {j}");
    }
    let (status, j) = admin(
        &w.app,
        "POST",
        "/v1/admin/ssh/targets",
        Some(&base(json!([{ "path": "/srv/a", "group": "svc" }]))),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{j}");
    assert_eq!(
        j["write_paths"],
        json!([{ "path": "/srv/a", "group": "svc" }])
    );
    let v1 = j["version"].clone();
    // Replaced whole, and another version.
    let (status, j) = admin(
        &w.app,
        "PATCH",
        "/v1/admin/ssh/targets/wp",
        Some(&json!({ "write_paths": [{ "path": "/srv/b" }] }).to_string()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{j}");
    assert_eq!(j["write_paths"], json!([{ "path": "/srv/b" }]));
    assert_ne!(j["version"], v1);
    // The change event lists the field.
    let changes = events_of(&w.state, "ssh_target_change");
    let last = changes.last().unwrap();
    assert!(last["ferrowarden"]["details"]["changed"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f == "write_paths"));
    // `[]` removes them, and `null` is refused.
    let (status, j) = admin(
        &w.app,
        "PATCH",
        "/v1/admin/ssh/targets/wp",
        Some(r#"{"write_paths":[]}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{j}");
    assert_eq!(j["write_paths"], json!([]));
    let (status, _) = admin(
        &w.app,
        "PATCH",
        "/v1/admin/ssh/targets/wp",
        Some(r#"{"write_paths":null}"#),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

// ── What changes while a request is held ──────────────────────────────────────

/// An exec of `argv` on `wf-write`, held by the gate until it is approved.
async fn exec_held(
    w: &Wf,
    argv: &[&str],
) -> tokio::task::JoinHandle<(StatusCode, serde_json::Value)> {
    let (app, token) = (w.app.clone(), w.token.clone());
    let body = json!({ "target": "wf-write", "argv": argv });
    let sent = tokio::spawn(async move {
        let (status, _, j) = call(
            &app,
            "POST",
            "/v1/ssh/exec",
            &[("x-agent-key", &token)],
            Some(&body.to_string()),
        )
        .await;
        (status, j)
    });
    wait_for_pending(&w.state, 1).await;
    sent
}

fn record_path(w: &Wf, path: &str) {
    w.state
        .ssh_written
        .record(
            HOST,
            &crate::ssh::written::WrittenRecord {
                path: path.to_string(),
                target: "wf-write".to_string(),
                credentials: Vec::new(),
                at: chrono::Utc::now(),
            },
        )
        .unwrap();
}

async fn approve_first(w: &Wf) {
    let view = w.state.approvals.list(chrono::Utc::now()).0.remove(0);
    let (status, j) = decide_as_approver(&w.state, &w.app, &view.id, "approve", None).await;
    assert_eq!(status, StatusCode::OK, "{j}");
}

#[tokio::test]
async fn a_command_held_while_a_path_is_written_is_refused_when_it_names_that_path() {
    let w = wf(WAIT_LONG, ok_reply).await;
    let path = format!("{DIR}/held.env");
    let sent = exec_held(&w, &["ls", &path]).await;
    // Written by another request while this one waits for its approval.
    record_path(&w, &path);
    approve_first(&w).await;
    let (status, j) = sent.await.unwrap();
    assert_eq!(
        (status, j["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("ssh_path_protected")),
        "{j}"
    );
    assert!(w.requests().is_empty(), "nothing was sent to the host");
}

#[tokio::test]
async fn a_command_held_while_a_path_is_written_runs_with_the_path_protected() {
    let w = wf(WAIT_LONG, ok_reply).await;
    let path = format!("{DIR}/later.env");
    let sent = exec_held(&w, &["ls", "/tmp"]).await;
    record_path(&w, &path);
    approve_first(&w).await;
    let (status, j) = sent.await.unwrap();
    assert_eq!(status, StatusCode::OK, "{j}");
    let lists: Vec<Vec<String>> = w
        .requests()
        .iter()
        .map(|r| {
            r.protected
                .iter()
                .map(|p| String::from_utf8(p.clone()).unwrap())
                .collect()
        })
        .collect();
    assert_eq!(lists.len(), 1);
    assert!(
        lists[0].contains(&path),
        "the run was sent the path written while it waited"
    );
}

#[tokio::test]
async fn the_credentials_binding_and_the_plan_are_read_in_one_go() {
    let w = wf(WAIT_SHORT, ok_reply).await;
    let target = crate::api::ssh_exec::find_target(&w.state, "wf-write")
        .await
        .unwrap();
    let placeholders = template_placeholders_of("{{vault:app_db}}");
    // Bound: the plan is made from the same read.
    let fields =
        crate::api::ssh_exec::approval_fields(&w.state, &target, &placeholders, None, &[], None)
            .await
            .unwrap();
    assert!(fields.stdin_plan.is_some());
    // The binding dropped (as a refresh of the map can): refused by the very
    // call that would make the plan, with no plan.
    {
        let mut creds = w.state.credentials.write().await;
        creds.insert(
            "app_db".into(),
            vec![CredentialEntry::login("d1", &["https://moved.lab"])],
        );
    }
    let refused =
        crate::api::ssh_exec::approval_fields(&w.state, &target, &placeholders, None, &[], None)
            .await;
    assert!(matches!(
        refused,
        Err(crate::error::FerroError::CredentialHostNotAllowed { .. })
    ));
}

fn template_placeholders_of(
    text: &str,
) -> std::collections::BTreeSet<crate::proxy::placeholder::Placeholder> {
    crate::api::ssh_write_file::template_placeholders(text).unwrap()
}

#[tokio::test]
async fn a_client_that_goes_away_while_the_write_is_held_still_gets_it_run_and_recorded() {
    let w = wf(WAIT_LONG, ok_reply).await;
    let path = format!("{DIR}/gone.env");
    let (app, token) = (w.app.clone(), w.token.clone());
    let payload = body(&path);
    let sent = tokio::spawn(async move { post(&app, &token, payload).await });
    wait_for_pending(&w.state, 1).await;
    // The client disconnects: the handler's future is dropped.
    sent.abort();
    let _ = sent.await;
    approve_first(&w).await;
    let deadline = std::time::Instant::now() + PATIENCE;
    while events_of(&w.state, "ssh_write_file").is_empty() {
        assert!(std::time::Instant::now() < deadline, "no event was written");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let e = one_event(&w.state);
    assert_eq!(e["event"]["outcome"], "success");
    assert_eq!(w.requests().len(), 1);
    assert_eq!(w.written(), vec![path]);
}

// ── The spec describes what a write-file approval really is ──────────────────

/// A validator for the schema `name` of docs/openapi.yaml, with unknown
/// properties made errors (as tests/integration.rs does).
fn validator(name: &str) -> jsonschema::Validator {
    fn strict(mut v: serde_json::Value) -> serde_json::Value {
        match &mut v {
            serde_json::Value::Object(map) => {
                if map.contains_key("properties") && !map.contains_key("additionalProperties") {
                    map.insert("additionalProperties".into(), json!(false));
                }
                for child in map.values_mut() {
                    *child = strict(child.take());
                }
            }
            serde_json::Value::Array(items) => {
                for child in items.iter_mut() {
                    *child = strict(child.take());
                }
            }
            _ => {}
        }
        v
    }
    let doc = crate::api::openapi::parse_spec().unwrap();
    let root = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$ref": format!("#/components/schemas/{name}"),
        "components": strict(doc["components"].clone()),
    });
    jsonschema::draft202012::new(&root).expect("the schema compiles")
}

#[tokio::test]
async fn a_real_write_file_approval_and_its_approval_answer_fit_the_spec() {
    let w = wf(WAIT_LONG, ok_reply).await;
    let (app, token) = (w.app.clone(), w.token.clone());
    let payload = body(&format!("{GROUP_DIR}/spec.env"));
    let sent = tokio::spawn(async move { post(&app, &token, payload).await });
    wait_for_pending(&w.state, 1).await;
    let (status, listed) = admin(&w.app, "GET", "/v1/admin/approvals", None).await;
    assert_eq!(status, StatusCode::OK);
    let pending = &listed["pending"][0];
    let pending_schema = validator("PendingApproval");
    let errors: Vec<String> = pending_schema
        .iter_errors(pending)
        .map(|e| e.to_string())
        .collect();
    assert!(errors.is_empty(), "the pending approval: {errors:?}");
    assert_eq!(pending["kind"], "ssh_exec");
    assert!(pending["ssh"]["write_file"].is_object());
    assert!(pending["ssh"].get("argv").is_none());

    let id = pending["id"].as_str().unwrap().to_string();
    let (status, answer) = decide_as_approver(&w.state, &w.app, &id, "approve", None).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let errors: Vec<String> = validator("ApproveResponse")
        .iter_errors(&answer)
        .map(|e| e.to_string())
        .collect();
    assert!(errors.is_empty(), "the approve answer: {errors:?}");
    let (status, j) = sent.await.unwrap();
    assert_eq!(status, StatusCode::OK, "{j}");
}

// ── Written values are scrubbed from every run on the host (#18, part c) ─────

/// A fake wrapper that prints a marker then what the test chose to leak: the
/// value of `app_db` in two forms (raw, and base64), as a program that read
/// the written file would.
fn leaking(secret: String) -> impl Fn(&Request) -> Reply + Send + Sync + 'static {
    move |_| {
        use base64::Engine;
        let encoded = base64::engine::general_purpose::STANDARD.encode(secret.as_bytes());
        let text = format!("plain={secret} b64={encoded}\n");
        Reply::frames(&[
            ResponseFrame::stdout(text.as_bytes()),
            end(ExitStatus::Code(0)),
        ])
    }
}

/// A read run on `wf-read`, a target that never names the credential.
async fn read_run(w: &Wf) -> (StatusCode, serde_json::Value) {
    let (status, _, j) = call(
        &w.app,
        "POST",
        "/v1/ssh/exec",
        &[("x-agent-key", &w.token)],
        Some(&json!({ "target": "wf-read", "argv": ["ls", "/srv/work"] }).to_string()),
    )
    .await;
    (status, j)
}

fn record_for(w: &Wf, host: &str, labels: &[&str]) {
    w.state
        .ssh_written
        .record(
            host,
            &crate::ssh::written::WrittenRecord {
                path: format!("{DIR}/{}", labels.join("-").replace(':', "_")),
                target: "wf-write".to_string(),
                credentials: labels.iter().map(|l| (*l).to_string()).collect(),
                at: chrono::Utc::now(),
            },
        )
        .unwrap();
}

#[tokio::test]
async fn a_value_written_to_the_host_is_scrubbed_from_a_run_that_never_used_it() {
    // The secret of `app_db` is what the wrapper prints; `wf` made its own, so
    // the script is set up with a placeholder and the fixture's value is read
    // back from the vault.
    let shared = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let seen = shared.clone();
    let w = wf(WAIT_SHORT, move |r| {
        leaking(seen.lock().unwrap().clone())(r)
    })
    .await;
    *shared.lock().unwrap() = w.secret.clone();
    record_for(&w, HOST, &["app_db"]);
    let (status, j) = read_run(&w).await;
    assert_eq!(status, StatusCode::OK, "{j}");
    let out = j["stdout"].as_str().unwrap();
    assert!(!out.contains(&w.secret), "the value came back");
    {
        use base64::Engine;
        let encoded = base64::engine::general_purpose::STANDARD.encode(w.secret.as_bytes());
        assert!(!out.contains(&encoded), "an encoded form came back");
    }
    assert!(out.starts_with("plain=[REDACTED] b64="), "{out}");
    let e = events_of(&w.state, "ssh_exec").remove(0);
    assert_eq!(e["ferrowarden"]["details"]["written_scrubbed"], 1);
    assert!(e["ferrowarden"]["details"].get("written_skipped").is_none());
    assert!(!e.to_string().contains(&w.secret));
}

#[tokio::test]
async fn a_value_written_to_another_host_is_not_scrubbed_and_not_fetched() {
    let shared = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let seen = shared.clone();
    let w = wf(WAIT_SHORT, move |r| {
        leaking(seen.lock().unwrap().clone())(r)
    })
    .await;
    *shared.lock().unwrap() = w.secret.clone();
    record_for(&w, "other.lab", &["app_db"]);
    let reads = fake(&w.state).value_reads();
    let (status, j) = read_run(&w).await;
    assert_eq!(status, StatusCode::OK, "{j}");
    assert!(
        j["stdout"].as_str().unwrap().starts_with("plain="),
        "the run was scrubbed of a value of another host"
    );
    assert!(!j["stdout"]
        .as_str()
        .unwrap()
        .starts_with("plain=[REDACTED]"));
    assert_eq!(fake(&w.state).value_reads(), reads, "nothing was fetched");
    let e = events_of(&w.state, "ssh_exec").remove(0);
    assert_eq!(e["ferrowarden"]["details"]["written_scrubbed"], 0);
}

#[tokio::test]
async fn an_item_that_is_gone_is_skipped_and_the_run_goes_ahead() {
    let w = wf(WAIT_SHORT, ok_reply).await;
    record_for(&w, HOST, &["deleted_item"]);
    let (status, j) = read_run(&w).await;
    assert_eq!(status, StatusCode::OK, "{j}");
    let e = events_of(&w.state, "ssh_exec").remove(0);
    assert_eq!(e["ferrowarden"]["details"]["written_scrubbed"], 0);
    assert_eq!(e["ferrowarden"]["details"]["written_skipped"], 1);
    assert_eq!(w.requests().len(), 1, "the run went ahead");
}

#[tokio::test]
async fn an_item_that_cannot_be_resolved_refuses_the_run_and_names_the_host() {
    for (case, labels, ambiguous) in [(0, vec!["app_db:totp"], false), (1, vec!["app_db"], true)] {
        let w = wf(WAIT_SHORT, ok_reply).await;
        record_for(&w, HOST, &labels);
        if ambiguous {
            let mut creds = w.state.credentials.write().await;
            let mut twice = creds.get("app_db").unwrap().clone();
            twice.push(CredentialEntry::login("d9", &["ssh://wf-write"]));
            creds.insert("app_db".into(), twice);
        }
        let (status, j) = read_run(&w).await;
        assert_eq!(
            (status, j["code"].as_str()),
            (StatusCode::BAD_GATEWAY, Some("ssh_failed")),
            "case {case}: {j}"
        );
        assert!(j["error"].as_str().unwrap().contains(HOST), "case {case}");
        assert!(!j.to_string().contains(&w.secret), "case {case}");
        assert!(w.requests().is_empty(), "case {case}: the run went ahead");
    }
}

#[tokio::test]
async fn a_locked_vault_refuses_what_scrubbing_needs() {
    let w = wf(WAIT_SHORT, ok_reply).await;
    record_for(&w, HOST, &["app_db"]);
    w.state.set_locked("test").await;
    let refused = crate::api::ssh_exec::written_scrub(&w.state, HOST).await;
    assert!(matches!(
        refused,
        Err(crate::error::FerroError::VaultLocked)
    ));
    // Nothing recorded for a host: nothing needs the vault.
    let none = crate::api::ssh_exec::written_scrub(&w.state, "unrecorded.lab")
        .await
        .unwrap();
    assert_eq!((none.scrubbed, none.skipped, none.values.len()), (0, 0, 0));
}

#[tokio::test]
async fn a_request_refused_before_the_gate_fetches_nothing_for_scrubbing() {
    let w = wf(WAIT_SHORT, ok_reply).await;
    record_for(&w, HOST, &["app_db"]);
    let (status, _, j) = call(
        &w.app,
        "POST",
        "/v1/ssh/exec",
        &[("x-agent-key", &w.token)],
        Some(&json!({ "target": "wf-read", "argv": ["rm", "/srv/x"] }).to_string()),
    )
    .await;
    assert!(status.is_client_error(), "{j}");
    assert_eq!(fake(&w.state).value_reads(), 0);
    assert!(w.requests().is_empty());
}

/// A card written to the host turns the card filter on for every run there:
/// a security code or an expiry the run prints is withheld by its shape,
/// whatever its value, as for a run that uses a card itself.
#[tokio::test]
async fn a_card_written_to_the_host_puts_the_card_filter_on_every_run_there() {
    let w = wf(WAIT_SHORT, |_| {
        Reply::frames(&[
            ResponseFrame::stdout(b"cvv=987 exp_month=07\n"),
            end(ExitStatus::Code(0)),
        ])
    })
    .await;
    // Before any card is written, the same output is left as it is.
    let (status, j) = read_run(&w).await;
    assert_eq!(status, StatusCode::OK, "{j}");
    assert!(j["stdout"].as_str().unwrap().contains("cvv=987"), "{j}");
    {
        let mut creds = w.state.credentials.write().await;
        creds.insert(
            "pay".into(),
            vec![CredentialEntry::card("pc1", &["ssh://wf-write"])],
        );
        fake(&w.state).show(&creds);
    }
    fake(&w.state).set_value("pc1", "number", &crate::test_values::random_card_number());
    fake(&w.state).set_value("pc1", "code", &crate::test_values::random_card_code());
    record_for(&w, HOST, &["pay:number", "pay:code"]);
    let (status, j) = read_run(&w).await;
    assert_eq!(status, StatusCode::OK, "{j}");
    let out = j["stdout"].as_str().unwrap();
    assert!(!out.contains("987"), "{out}");
}

// ── Run windows (#100) ────────────────────────────────────────────────────────

fn window_from_now(from: i64, to: i64) -> String {
    let at = |h: i64| (chrono::Utc::now() + chrono::Duration::hours(h)).format("%H:%M");
    format!("{}-{}", at(from), at(to))
}

async fn set_windows(w: &Wf, name: &str, windows: crate::windows::ItemWindows) {
    let mut creds = w.state.credentials.write().await;
    creds.get_mut(name).unwrap()[0].windows = windows;
    fake(&w.state).show(&creds);
}

#[tokio::test]
async fn a_template_credential_or_the_key_outside_a_window_refuses_the_write_before_anyone_is_asked(
) {
    let w = wf(WAIT_SHORT, ok_reply).await;
    let path = format!("{DIR}/app/.env");
    // The target's key is open now, the template's credential is not: refused,
    // naming the credential and no one is asked.
    set_windows(
        &w,
        "wf_write_key",
        crate::windows::ItemWindows::parse("00:00-00:00"),
    )
    .await;
    set_windows(
        &w,
        "app_db",
        crate::windows::ItemWindows::parse(&window_from_now(2, 3)),
    )
    .await;
    let (status, j) = write(&w, body(&path)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{j}");
    assert_eq!(j["code"], "outside_window");
    assert!(j["error"].as_str().unwrap().contains("credential app_db"));
    assert!(j["runs_after"].is_string());
    assert_eq!(w.state.approvals.counts(chrono::Utc::now()), (0, 0));
    assert_nothing_happened(&w);
    // The key's own window, closed, is named as the key of the target.
    set_windows(&w, "app_db", crate::windows::ItemWindows::Absent).await;
    set_windows(
        &w,
        "wf_write_key",
        crate::windows::ItemWindows::parse(&window_from_now(2, 3)),
    )
    .await;
    let (status, j) = write(&w, body(&path)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{j}");
    assert!(j["error"]
        .as_str()
        .unwrap()
        .contains("the key of SSH target wf-write"));
    assert!(!j.to_string().contains("wf_write_key"), "{j}");
    // An unreadable field on the credential: it cannot be used.
    set_windows(&w, "wf_write_key", crate::windows::ItemWindows::Absent).await;
    set_windows(&w, "app_db", crate::windows::ItemWindows::Invalid).await;
    let (status, j) = write(&w, body(&path)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{j}");
    assert_eq!(j["code"], "credential_windows_invalid");
    assert_nothing_happened(&w);
}

#[tokio::test]
async fn a_window_closed_after_admission_stops_the_write_at_the_connection() {
    let w = wf(WAIT_LONG, ok_reply).await;
    let path = format!("{DIR}/app/.env");
    // After the request has been checked and approved, while the vault is
    // read, the template credential's window changes in the credential map.
    let state = w.state.clone();
    let closed = window_from_now(2, 3);
    fake(&w.state).on_next_read(move || {
        let mut creds = state.credentials.try_write().unwrap();
        creds.get_mut("app_db").unwrap()[0].windows = crate::windows::ItemWindows::parse(&closed);
    });
    let (status, j) = write_approved(&w, body(&path)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{j}");
    assert_eq!(j["code"], "outside_window");
    assert!(j["error"].as_str().unwrap().contains("credential app_db"));
    assert!(w.requests().is_empty(), "the host was sent nothing");
}

/// A target whose key item is named like the label of a placeholder of the
/// template (`app_db:username` is also the item `app_db`'s field `username`):
/// two items, and the one-shot approval of a write is for both. Replacing
/// either before the approved write is sent again asks again.
#[tokio::test]
async fn a_write_approved_for_a_target_key_and_a_placeholder_of_its_label_is_lost_when_either_is_replaced(
) {
    for replaced in ["app_db", "app_db:username"] {
        let w = wf(WAIT_SHORT, ok_reply).await;
        {
            let mut creds = w.state.credentials.write().await;
            let (id, entry) = ssh_item(&w.state, "app_db:username", true);
            let key = test_support::generate(Algorithm::Ed25519);
            fake(&w.state).set_ssh_key(&id, &test_support::openssh(&key), None);
            creds.insert("app_db:username".into(), vec![entry]);
            let db = &mut creds.get_mut("app_db").unwrap()[0];
            db.has_username = true;
            db.uris.push("ssh://wf-clash".to_string());
        }
        let pin = w.server.host_key.public_key().to_openssh().unwrap();
        let (status, made) = admin(
            &w.app,
            "POST",
            "/v1/admin/ssh/targets",
            Some(
                &json!({
                    "name": "wf-clash", "key": "app_db:username", "user": "agent-c",
                    "host": HOST, "port": w.server.port, "host_keys": [pin],
                    "rules": [{ "allow": "ls **" }],
                    "write_paths": [{ "path": DIR }],
                })
                .to_string(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{made}");
        let payload = json!({
            "target": "wf-clash",
            "path": format!("{DIR}/clash.env"),
            "content": "DB_USER={{vault:app_db:username}}\n",
        });
        let (status, j) = write(&w, payload.clone()).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{j}");
        assert_eq!(j["code"], "approval_pending", "{j}");
        let first = j["approval_id"].as_str().unwrap().to_string();
        let (status, d) = decide_as_approver(&w.state, &w.app, &first, "approve", None).await;
        assert_eq!(status, StatusCode::OK, "{d}");
        w.state.credentials.write().await.get_mut(replaced).unwrap()[0].id = "replaced".to_string();
        let (status, j) = write(&w, payload).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{replaced}: {j}");
        assert_eq!(j["code"], "approval_pending", "{replaced}: {j}");
        assert_ne!(j["approval_id"], first.as_str(), "{replaced}");
        assert!(w.requests().is_empty(), "nothing reached the host");
    }
}
