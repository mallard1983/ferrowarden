//! Root reads (#106) through the real router, against an in-process SSH server
//! that plays the wrapper ([`crate::ssh::test_wrapper`]): what an agent's call
//! sends, what comes back, and what is refused before anything is sent. The
//! ticket is decoded and verified as the helper does it. Every key is made
//! when a test runs.

use super::*;
use crate::ssh::frame::{ExitStatus, ReasonCode, Request, ResponseFrame, TargetKind};
use crate::ssh::install_key::InstallKey;
use crate::ssh::read_ticket::ReadTicket;
use crate::ssh::test_wrapper::{serve, Reply, TestServer};
use crate::vault::fake::FakeVault;
use crate::vault::ssh_key::test_support;
use russh::keys::Algorithm;
use std::time::Duration;

const HASH: [u8; 48] = [0xab; 48];
const PATIENCE: Duration = Duration::from_secs(10);

struct Rr {
    app: Router,
    state: Arc<AppState>,
    token: String,
    server: TestServer,
}

fn fake(state: &AppState) -> &FakeVault {
    match &*state.vault {
        crate::vault::ActiveVault::Fake(f) => f,
        _ => unreachable!("the test state uses the fake vault"),
    }
}

fn end_with(exit: u8, hash: Option<[u8; 48]>) -> ResponseFrame {
    ResponseFrame::End {
        exit: ExitStatus::Code(exit),
        timed_out: false,
        ended_cleanly: true,
        bind_file_sha384: None,
        definition_sha384: hash,
        failed_prepare: None,
    }
}

fn prints(text: &str, exit: u8) -> Reply {
    Reply::frames(&[
        ResponseFrame::stdout(text.as_bytes()),
        end_with(exit, Some(HASH)),
    ])
}

fn refuses(reason: &str) -> Reply {
    Reply::frames(&[ResponseFrame::Refused {
        reason: ReasonCode::ReadRefused,
        message: reason.into(),
    }])
}

/// A state with one target, `rr`, whose key item needs approval if `held`.
async fn rr(held: bool, script: impl Fn(&Request) -> Reply + Send + Sync + 'static) -> Rr {
    let server = serve(true, script).await;
    let (app, state) = local_app(|c| {
        c.approval.wait_secs = 30;
        c.approval.pending_ttl_secs = 60;
        c.approval.max_requests_per_key_per_hour = 1000;
    })
    .await;
    state.set_install_key(Some(Arc::new(InstallKey::generate().unwrap().0)));
    let (_, token) = make_agent(&app, "agent-a").await;
    let id = fake(&state).add_item_with("rr_key", |e| {
        *e = CredentialEntry::ssh_key(&e.id.clone());
        e.approval_required = held;
    });
    let mut entry = CredentialEntry::ssh_key(&id);
    entry.approval_required = held;
    let key = test_support::generate(Algorithm::Ed25519);
    fake(&state).set_ssh_key(&id, &test_support::openssh(&key), None);
    state
        .credentials
        .write()
        .await
        .insert("rr_key".into(), vec![entry]);
    let body = json!({
        "name": "rr", "key": "rr_key", "host": "127.0.0.1", "port": server.port,
        "user": "agent-rr",
        "host_keys": [server.host_key.public_key().to_openssh().unwrap()],
        "rules": [
            { "allow": "ferrowarden-read nginx-log * error.log", "kind": "read" },
            { "allow": "ferrowarden-read kernel-log", "kind": "read" },
        ],
        "protected_paths": ["/srv/b", "/srv/a"],
    });
    let (status, made) = admin(
        &app,
        "POST",
        "/v1/admin/ssh/targets",
        Some(&body.to_string()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{made}");
    Rr {
        app,
        state,
        token,
        server,
    }
}

impl Rr {
    fn sent(&self) -> usize {
        self.server.seen.requests.lock().unwrap().len()
    }

    fn ask(&self, argv: &[&str]) -> tokio::task::JoinHandle<(StatusCode, serde_json::Value)> {
        let (app, token) = (self.app.clone(), self.token.clone());
        let body = json!({ "target": "rr", "argv": argv });
        tokio::spawn(async move {
            let (status, _, j) = call(
                &app,
                "POST",
                "/v1/ssh/exec",
                &[("x-agent-key", &token)],
                Some(&body.to_string()),
            )
            .await;
            (status, j)
        })
    }

    async fn run(&self, argv: &[&str]) -> (StatusCode, serde_json::Value) {
        self.ask(argv).await.unwrap()
    }

    /// The id of the request that waits for a decision.
    async fn held(&self) -> String {
        let deadline = std::time::Instant::now() + PATIENCE;
        loop {
            if let Some(view) = self.state.approvals.list(chrono::Utc::now()).0.first() {
                return view.id.clone();
            }
            assert!(std::time::Instant::now() < deadline, "never held");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// The ticket and the list of request `n`, checked as the helper does.
    fn ticket(&self, n: usize) -> (ReadTicket, serde_json::Value) {
        let key = self.state.install_key().unwrap();
        let seen = self.server.seen.requests.lock().unwrap();
        let call = seen[n].root_read.as_ref().expect("a root read");
        let now = u64::try_from(chrono::Utc::now().timestamp()).unwrap();
        let t = ReadTicket::verify(&call.ticket, key.public_raw(), now)
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(t.list_size, call.list.len() as u64);
        assert_eq!(&t.list_sha384[..], &crate::digest::sha384(&call.list)[..]);
        (t, serde_json::from_slice(&call.list).unwrap())
    }

    fn event(&self) -> serde_json::Value {
        let all = events_of(&self.state, "ssh_exec");
        all.last().expect("an event")["ferrowarden"]["details"].clone()
    }
}

const LOG: [&str; 4] = ["ferrowarden-read", "nginx-log", "200", "error.log"];

#[tokio::test]
async fn a_read_that_needs_no_approval_is_sent_as_a_ticket_for_exactly_that_read() {
    let r = rr(false, |_| prints("a line of the log\n", 3)).await;
    let (status, j) = r.run(&LOG).await;
    assert_eq!(status, StatusCode::OK, "{j}");
    assert_eq!(j["stdout"], "a line of the log\n");
    assert_eq!(j["exit_code"], 3, "the command's own status");

    let (t, list) = r.ticket(0);
    assert_eq!((t.target.as_str(), t.name.as_str()), ("rr", "nginx-log"));
    assert_eq!(t.choices, ["200", "error.log"]);
    assert_eq!((t.host.as_str(), t.port), ("127.0.0.1", r.server.port));
    assert_eq!(t.approval_id, None);
    assert_eq!(list, json!({ "protected": ["/srv/a", "/srv/b"] }));
    {
        let seen = r.server.seen.requests.lock().unwrap();
        assert!(seen[0].argv.is_empty() && seen[0].reads.is_empty());
        assert_eq!(seen[0].kind, TargetKind::Read);
    }
    let event = r.event();
    assert_eq!(event["read_name"], "nginx-log");
    assert_eq!(event["read_result"], "ok");
    assert_eq!(event["read_definition_sha384"], crate::digest::hex(&HASH));
    assert!(
        !event.to_string().contains("error.log"),
        "the event holds an argument"
    );

    // Each call has a ticket of its own.
    r.run(&LOG).await;
    assert_ne!(r.ticket(1).0.ticket_id, t.ticket_id);
}

#[tokio::test]
async fn a_read_with_a_held_key_waits_for_the_approval_its_ticket_names() {
    let r = rr(true, |_| prints("x\n", 0)).await;
    let asked = r.ask(&["ferrowarden-read", "kernel-log"]);
    let id = r.held().await;
    assert_eq!(r.sent(), 0, "nothing is sent before the decision");
    let (status, j) =
        decide_as_approver(&r.state, &r.app, &id, "approve", Some(r#"{"minutes":5}"#)).await;
    assert_eq!(status, StatusCode::OK, "{j}");
    let (status, j) = asked.await.unwrap();
    assert_eq!(status, StatusCode::OK, "{j}");
    let (t, _) = r.ticket(0);
    assert_eq!(t.approval_id, Some(id));
    assert!(t.choices.is_empty());
}

#[tokio::test]
async fn a_denied_read_sends_nothing() {
    let r = rr(true, |_| prints("x\n", 0)).await;
    let asked = r.ask(&["ferrowarden-read", "kernel-log"]);
    let id = r.held().await;
    decide_as_approver(&r.state, &r.app, &id, "deny", None).await;
    let (status, j) = asked.await.unwrap();
    assert_eq!(
        (status, j["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("approval_denied")),
        "{j}"
    );
    assert_eq!(r.sent(), 0);
}

#[tokio::test]
async fn what_no_rule_allows_is_never_sent() {
    let r = rr(false, |_| prints("x\n", 0)).await;
    for argv in [
        // Another read, another choice, one too few, one too many.
        &["ferrowarden-read", "other"][..],
        &["ferrowarden-read", "nginx-log", "200", "access.log"],
        &["ferrowarden-read", "nginx-log", "200"],
        &["ferrowarden-read", "kernel-log", "x"],
        &["ferrowarden-read"],
        // A `*` takes one choice, and only what a choice may be.
        &["ferrowarden-read", "nginx-log", "2 0", "error.log"],
        &["ferrowarden-read", "nginx-log", "", "error.log"],
        &["ferrowarden-read", "nginx-log", "*", "error.log"],
        &["ferrowarden-read", "nginx-log", "2\n0", "error.log"],
        // Not by a path.
        &["/usr/local/sbin/ferrowarden-read", "kernel-log"],
    ] {
        let (status, j) = r.run(argv).await;
        assert_eq!(
            (status, j["code"].as_str()),
            (StatusCode::FORBIDDEN, Some("ssh_no_rule")),
            "{argv:?}: {j}"
        );
    }
    let (status, _) = r.run(&["sudo", "ferrowarden-read", "kernel-log"]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(r.sent(), 0);
}

#[tokio::test]
async fn a_refusal_of_the_helper_is_an_error_with_its_reason() {
    let r = rr(false, |_| refuses("file_protected")).await;
    let (status, j) = r.run(&LOG).await;
    assert_eq!(
        (status, j["code"].as_str()),
        (StatusCode::CONFLICT, Some("ssh_read_refused")),
        "{j}"
    );
    assert!(j.to_string().contains("file_protected"), "{j}");
    let event = r.event();
    assert_eq!(event["read_result"], "file_protected");
    assert!(event.get("read_definition_sha384").is_none());
    assert_eq!(
        events_of(&r.state, "ssh_exec")[0]["event"]["reason"],
        "ssh_read_refused"
    );
    // As for a refusal of the wrapper: a filter for denials finds it.
    let types = &events_of(&r.state, "ssh_exec")[0]["event"]["type"];
    assert!(types.to_string().contains("denied"), "{types}");

    // The wrapper is on the host: a word the helper does not have is not
    // passed on.
    let r = rr(false, |_| refuses("call_this_number")).await;
    let (_, j) = r.run(&LOG).await;
    assert_eq!(j["code"], "ssh_read_refused", "{j}");
    assert!(!j.to_string().contains("call_this_number"), "{j}");
    assert_eq!(r.event()["read_result"], "unknown");
}

#[tokio::test]
async fn a_list_the_host_did_not_take_is_sent_again_as_a_newer_one() {
    let r = rr(false, |_| refuses("list_not_adopted")).await;
    r.run(&LOG).await;
    r.run(&LOG).await;
    let (first, second) = (r.ticket(0).0, r.ticket(1).0);
    assert_eq!(first.list_sha384, second.list_sha384);
    assert!(second.list_rev > first.list_rev);
}

#[tokio::test]
async fn an_answer_that_names_no_definition_is_not_one() {
    let r = rr(false, |_| {
        Reply::frames(&[ResponseFrame::stdout(b"made up"), end_with(0, None)])
    })
    .await;
    let (status, j) = r.run(&LOG).await;
    assert_eq!(
        (status, j["code"].as_str()),
        (StatusCode::BAD_GATEWAY, Some("ssh_failed")),
        "{j}"
    );
    assert!(!j.to_string().contains("made up"), "{j}");
}

#[tokio::test]
async fn a_host_without_the_helper_says_so() {
    let r = rr(false, |_| {
        Reply::frames(&[ResponseFrame::Refused {
            reason: ReasonCode::ReadUnavailable,
            message: "no answer".into(),
        }])
    })
    .await;
    let (status, j) = r.run(&LOG).await;
    assert_eq!(
        (status, j["code"].as_str()),
        (StatusCode::BAD_GATEWAY, Some("ssh_refused")),
        "{j}"
    );
    assert!(j.to_string().contains("read_unavailable"), "{j}");
}

#[tokio::test]
async fn without_an_install_key_nobody_is_asked() {
    let r = rr(true, |_| prints("x\n", 0)).await;
    r.state.set_install_key(None);
    let (status, j) = r.run(&LOG).await;
    assert_eq!(
        (status, j["code"].as_str()),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Some("ssh_read_unavailable")
        ),
        "{j}"
    );
    assert!(r.state.approvals.list(chrono::Utc::now()).0.is_empty());
    assert_eq!(r.sent(), 0);
}
