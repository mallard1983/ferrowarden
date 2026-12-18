//! Calls of `ferrowarden-compose` (#98) through the real router, against an
//! in-process SSH server that plays the wrapper ([`crate::ssh::test_wrapper`]):
//! what an agent's call sends and answers, and the rechecks Ferrowarden makes
//! by itself. The ticket is decoded and verified as the helper does it. Every
//! key is made when a test runs.

use super::*;
use crate::api::ssh_compose::{spawn, Rechecks};
use crate::ssh::compose_ticket::{Action, ComposeTicket};
use crate::ssh::frame::{ExitStatus, ReasonCode, Request, ResponseFrame};
use crate::ssh::install_key::InstallKey;
use crate::ssh::test_wrapper::{end, serve, Reply, Tail, TestServer};
use crate::vault::fake::FakeVault;
use crate::vault::ssh_key::test_support;
use russh::keys::Algorithm;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

const HOST: &str = "127.0.0.1";
const PATIENCE: Duration = Duration::from_secs(10);

struct Co {
    app: Router,
    state: Arc<AppState>,
    token: String,
    server: TestServer,
    pin: String,
}

fn fake(state: &AppState) -> &FakeVault {
    match &*state.vault {
        crate::vault::ActiveVault::Fake(f) => f,
        _ => unreachable!("the test state uses the fake vault"),
    }
}

/// The helper's answer: its text on stdout and the exit code that goes with it.
fn says(text: &str) -> Reply {
    let code = u8::from(!text.starts_with("ok"));
    Reply::frames(&[
        ResponseFrame::Stdout(text.as_bytes().to_vec().into()),
        end(ExitStatus::Code(code)),
    ])
}

/// A state with the write target `co` (rules: `app up` and `app status`) on
/// the fake host, its key and the install key.
async fn co(script: impl Fn(&Request) -> Reply + Send + Sync + 'static) -> Co {
    let server = serve(true, script).await;
    let (app, state) = local_app(|c| {
        c.approval.wait_secs = 30;
        c.approval.pending_ttl_secs = 60;
        c.approval.max_requests_per_key_per_hour = 1000;
    })
    .await;
    state.set_install_key(Some(Arc::new(InstallKey::generate().unwrap().0)));
    let (_, token) = make_agent(&app, "agent-a").await;
    for (name, held) in [("co_write", true), ("co_read", false)] {
        let id = fake(&state).add_item_with(name, |e| {
            *e = CredentialEntry::ssh_key(&e.id.clone());
            e.approval_required = held;
        });
        let mut entry = CredentialEntry::ssh_key(&id);
        entry.approval_required = held;
        let key = test_support::generate(Algorithm::Ed25519);
        fake(&state).set_ssh_key(&id, &test_support::openssh(&key), None);
        let mut creds = state.credentials.write().await;
        creds.insert(name.into(), vec![entry]);
    }
    let pin = server.host_key.public_key().to_openssh().unwrap();
    let c = Co {
        app,
        state,
        token,
        server,
        pin,
    };
    c.make(json!({
        "name": "co", "key": "co_write",
        "rules": [
            { "allow": "ferrowarden-compose app up" },
            { "allow": "ferrowarden-compose app status" },
        ],
        "protected_paths": ["/srv/b", "/srv/a"],
    }))
    .await;
    c
}

impl Co {
    async fn make(&self, mut body: serde_json::Value) {
        for (field, value) in [
            ("host", json!(HOST)),
            ("port", json!(self.server.port)),
            (
                "user",
                json!(format!("agent-{}", body["name"].as_str().unwrap())),
            ),
            ("host_keys", json!([self.pin])),
        ] {
            if body.get(field).is_none() {
                body[field] = value;
            }
        }
        let (status, made) = admin(
            &self.app,
            "POST",
            "/v1/admin/ssh/targets",
            Some(&body.to_string()),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{made}");
    }

    async fn protect(&self, target: &str, paths: &[&str]) {
        let (status, j) = admin(
            &self.app,
            "PATCH",
            &format!("/v1/admin/ssh/targets/{target}"),
            Some(&json!({ "protected_paths": paths }).to_string()),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{j}");
    }

    /// The `compose_recheck` of the target `co` in the admin API.
    async fn shown(&self) -> serde_json::Value {
        let (status, j) = admin(&self.app, "GET", "/v1/admin/ssh/targets", None).await;
        assert_eq!(status, StatusCode::OK, "{j}");
        let all = j.as_array().unwrap();
        let co = all.iter().find(|t| t["name"] == "co").unwrap();
        co["compose_recheck"].clone()
    }

    async fn recheck(&self) {
        let (_tx, stop) = tokio::sync::watch::channel(false);
        let mut rechecks = Rechecks::default();
        rechecks.start(&self.state, &stop).await;
        rechecks.all_ended().await;
    }

    fn sent(&self) -> usize {
        self.server.seen.requests.lock().unwrap().len()
    }

    /// The ticket and the list of request `n`, checked as the helper does.
    fn ticket(&self, n: usize) -> (ComposeTicket, serde_json::Value) {
        let key = self.state.install_key().unwrap();
        let seen = self.server.seen.requests.lock().unwrap();
        let call = seen[n].compose.as_ref().expect("a compose request");
        let now = u64::try_from(chrono::Utc::now().timestamp()).unwrap();
        let t = ComposeTicket::verify(&call.ticket, key.public_raw(), now)
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(t.list_size, call.list.len() as u64);
        assert_eq!(&t.list_sha384[..], &crate::digest::sha384(&call.list)[..]);
        (t, serde_json::from_slice(&call.list).unwrap())
    }

    /// `ferrowarden-compose app <action>` as the agent asks for it, approved
    /// if it is held.
    async fn run(&self, action: &str) -> (StatusCode, serde_json::Value) {
        let (app, token) = (self.app.clone(), self.token.clone());
        let body = json!({ "target": "co", "argv": ["ferrowarden-compose", "app", action] });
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
        let deadline = std::time::Instant::now() + PATIENCE;
        while !sent.is_finished() {
            if let Some(view) = self.state.approvals.list(chrono::Utc::now()).0.first() {
                assert!(view.is_one_shot(), "a call is always a one-shot");
                let (status, j) =
                    decide_as_approver(&self.state, &self.app, &view.id, "approve", None).await;
                assert_eq!(status, StatusCode::OK, "{j}");
                break;
            }
            assert!(std::time::Instant::now() < deadline, "never held");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        sent.await.unwrap()
    }

    fn details(&self, action: &str) -> Vec<serde_json::Value> {
        events_of(&self.state, action)
            .into_iter()
            .map(|e| e["ferrowarden"]["details"].clone())
            .collect()
    }
}

// ── The call of an agent ──────────────────────────────────────────────────────

#[tokio::test]
async fn a_change_is_held_then_sent_as_a_ticket_with_the_hosts_protected_paths() {
    let c = co(|_| says("ok\nservice web running healthy -\n")).await;
    // Another target of the same host adds its paths, one elsewhere does not.
    c.make(json!({ "name": "same", "key": "co_read", "rules": [], "protected_paths": ["/srv/c", "/srv/a"] }))
        .await;
    c.make(json!({ "name": "else", "host": "127.0.0.2", "key": "co_read", "rules": [], "protected_paths": ["/srv/d"] }))
        .await;
    let (status, j) = c.run("up").await;
    assert_eq!(status, StatusCode::OK, "{j}");
    assert_eq!(j["exit_code"], 0, "{j}");
    assert!(j["stdout"].as_str().unwrap().starts_with("ok\n"), "{j}");

    let (t, list) = c.ticket(0);
    assert_eq!(list, json!({ "protected": ["/srv/a", "/srv/b", "/srv/c"] }));
    assert_eq!((t.target.as_str(), t.action), ("co", Action::Up));
    assert_eq!(t.project.as_deref(), Some("app"));
    assert_eq!(t.expires - t.not_before, 300);
    let granted = c.details("approval_granted");
    assert_eq!(granted[0]["approval_id"], json!(t.approval_id.unwrap()));
    {
        let seen = c.server.seen.requests.lock().unwrap();
        assert!(seen[0].argv.is_empty() && seen[0].stdin.is_empty());
        assert_eq!(seen[0].timeout_ms, 1_800_000, "the helper's own limit");
    }
    let event = &c.details("ssh_exec")[0];
    assert_eq!(event["compose_project"], "app");
    assert_eq!(event["compose_action"], "up");
    assert_eq!(event["compose_result"], "ok");
    // It was checked against the list: no recheck is needed.
    c.recheck().await;
    assert_eq!(c.sent(), 1);
    assert_eq!(c.shown().await["state"], "done");
}

#[tokio::test]
async fn status_has_a_ticket_of_its_own_that_names_no_approval() {
    let c = co(|_| says("ok\nservice web running healthy -\n")).await;
    let (status, j) = c.run("status").await;
    assert_eq!(status, StatusCode::OK, "{j}");
    {
        let seen = c.server.seen.requests.lock().unwrap();
        let call = seen[0].compose.as_ref().unwrap();
        assert_eq!(
            (call.action.as_str(), call.project.as_deref()),
            ("status", Some("app"))
        );
    }
    let (t, list) = c.ticket(0);
    assert_eq!((t.target.as_str(), t.action), ("co", Action::Status));
    assert_eq!(t.project.as_deref(), Some("app"));
    assert_eq!(t.approval_id, None);
    assert_eq!((t.host.as_str(), t.port), (HOST, c.server.port));
    assert_eq!(list, json!({ "protected": ["/srv/a", "/srv/b"] }));
    // The rule is held here, as any rule of a write key is, but the ticket
    // names no approval: the helper needs none for a status.
    // The helper does not take a status's list: it stands for no recheck.
    assert_eq!(c.shown().await["state"], "pending");
}

#[tokio::test]
async fn without_an_install_key_there_is_no_status() {
    let c = co(|_| says("ok\n")).await;
    c.state.set_install_key(None);
    let (status, j) = c.run("status").await;
    assert_eq!(
        (status, j["code"].as_str()),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Some("ssh_compose_unavailable")
        ),
        "{j}"
    );
    assert_eq!(c.sent(), 0);
}

#[tokio::test]
async fn a_refusal_of_the_helper_is_an_answer_with_its_reason() {
    let c = co(|_| says("refused mounts_protected_path\n")).await;
    let (status, j) = c.run("up").await;
    assert_eq!(status, StatusCode::OK, "{j}");
    assert_eq!(j["exit_code"], 1, "{j}");
    assert_eq!(
        c.details("ssh_exec")[0]["compose_result"],
        "mounts_protected_path"
    );
    assert_eq!(
        c.shown().await["state"],
        "pending",
        "it stands for no recheck"
    );
}

#[tokio::test]
async fn no_answer_of_the_helper_is_unknown() {
    for case in 0..4 {
        let c = co(move |_| match case {
            0 => Reply::frames(&[ResponseFrame::Refused {
                reason: ReasonCode::ComposeUnavailable,
                message: "no answer".into(),
            }]),
            1 => Reply::frames(&[]).then(Tail::Close),
            // The exit code and the words do not agree.
            2 => Reply::frames(&[
                ResponseFrame::Stdout(b"ok\n".to_vec().into()),
                end(ExitStatus::Code(1)),
            ]),
            _ => Reply::frames(&[end(ExitStatus::Code(0))]),
        })
        .await;
        let (status, j) = c.run("up").await;
        assert_eq!(
            (status, j["code"].as_str()),
            (StatusCode::BAD_GATEWAY, Some("ssh_compose_unknown")),
            "case {case}: {j}"
        );
        let events = events_of(&c.state, "ssh_exec");
        assert_eq!(
            events[0]["event"]["reason"], "ssh_compose_unknown",
            "case {case}"
        );
    }
}

#[tokio::test]
async fn without_an_install_key_nobody_is_asked() {
    let c = co(|_| says("ok\n")).await;
    c.state.set_install_key(None);
    let (status, j) = c.run("up").await;
    assert_eq!(
        (status, j["code"].as_str()),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Some("ssh_compose_unavailable")
        ),
        "{j}"
    );
    assert!(c.details("approval_requested").is_empty());
    assert_eq!(c.sent(), 0);
}

// ── The recheck ───────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_recheck_goes_out_once_and_again_when_the_paths_of_the_host_change() {
    let c = co(|_| says("ok\nremoved app web\n")).await;
    c.make(json!({ "name": "same", "key": "co_read", "rules": [], "protected_paths": [] }))
        .await;
    assert_eq!(c.shown().await["state"], "pending");
    c.recheck().await;
    c.recheck().await;
    assert_eq!(
        c.sent(),
        1,
        "once for one list, and only where the helper is"
    );
    assert_eq!(c.shown().await["state"], "done");
    let (first, _) = c.ticket(0);
    assert_eq!(first.action, Action::Recheck);
    assert_eq!((first.project, first.approval_id), (None, None));

    // A path protected on the other target of the host.
    c.protect("same", &["/srv/new"]).await;
    assert_eq!(c.shown().await["state"], "pending");
    c.recheck().await;
    assert_eq!(c.sent(), 2);
    let (second, list) = c.ticket(1);
    assert!(second.list_rev > first.list_rev);
    assert_eq!(
        list,
        json!({ "protected": ["/srv/a", "/srv/b", "/srv/new"] })
    );

    let events = c.details("ssh_compose_recheck");
    assert_eq!(events.len(), 2);
    assert_eq!(events[0]["target"], "co");
    assert_eq!(events[0]["compose_result"], "ok");
    assert_eq!(events[0]["compose_removed"], json!(["app/web"]));
    assert!(
        c.details("approval_requested").is_empty(),
        "nobody is asked"
    );
}

#[tokio::test]
async fn a_list_the_host_does_not_take_is_sent_again_under_a_higher_revision() {
    let refuse = Arc::new(AtomicBool::new(true));
    let c = co({
        let refuse = refuse.clone();
        move |_| {
            if refuse.load(Ordering::SeqCst) {
                says("refused list_not_adopted\n")
            } else {
                says("ok\n")
            }
        }
    })
    .await;
    c.recheck().await;
    let shown = c.shown().await;
    assert_eq!(
        (shown["state"].as_str(), shown["reason"].as_str()),
        (Some("failed"), Some("list_not_adopted"))
    );
    c.recheck().await;
    assert_eq!(c.sent(), 1, "not before its wait is over");
    refuse.store(false, Ordering::SeqCst);
    let (status, j) = c.run("up").await;
    assert_eq!(status, StatusCode::OK, "{j}");
    assert!(c.ticket(1).0.list_rev > c.ticket(0).0.list_rev);
    assert_eq!(c.shown().await["state"], "done");
}

#[tokio::test]
async fn a_recheck_that_cannot_be_made_says_why_and_sends_nothing() {
    let c = co(|_| says("ok\n")).await;
    c.state.set_install_key(None);
    c.recheck().await;
    let shown = c.shown().await;
    assert_eq!(shown["reason"], "ssh_compose_unavailable", "{shown}");
    let events = events_of(&c.state, "ssh_compose_recheck");
    assert_eq!(events[0]["event"]["outcome"], "failure");
    assert_eq!(c.sent(), 0);
}

#[tokio::test]
async fn the_task_goes_on_for_other_hosts_while_one_does_not_answer_and_stops() {
    let c = co(|_| Reply::frames(&[]).then(Tail::Hang)).await;
    let other = serve(true, |_| says("ok\n")).await;
    // Another host (a name that is this machine too) that does answer.
    let there = json!({
        "name": "there", "host": "localhost", "port": other.port, "key": "co_write",
        "host_keys": [other.host_key.public_key().to_openssh().unwrap()],
        "rules": [{ "allow": "ferrowarden-compose app up" }],
        "protected_paths": ["/srv/x"],
    });
    let (tx, stop) = tokio::sync::watch::channel(false);
    let task = spawn(c.state.clone(), stop);
    let sent = |server: &TestServer| server.seen.requests.lock().unwrap().len();
    let until = std::time::Instant::now() + PATIENCE;
    while sent(&c.server) == 0 {
        assert!(std::time::Instant::now() < until, "no first recheck");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // The first host is still being waited for when the change comes.
    c.make(there).await;
    while sent(&other) == 0 {
        assert!(std::time::Instant::now() < until, "held up by the other");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!((sent(&c.server), sent(&other)), (1, 1), "once each");
    tx.send(true).unwrap();
    tokio::time::timeout(PATIENCE, task).await.unwrap().unwrap();
}

#[tokio::test]
async fn a_change_that_takes_the_last_rule_away_and_protects_a_path_still_reaches_the_host() {
    let c = co(|_| says("ok\n")).await;
    c.recheck().await;
    assert_eq!(c.sent(), 1);
    let (status, j) = admin(
        &c.app,
        "PATCH",
        "/v1/admin/ssh/targets/co",
        Some(&json!({ "rules": [], "protected_paths": ["/srv/new"] }).to_string()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{j}");
    c.recheck().await;
    assert_eq!(c.sent(), 2, "one last recheck");
    assert_eq!(c.ticket(1).1, json!({ "protected": ["/srv/new"] }));
    // And none after that.
    c.protect("co", &["/srv/newer"]).await;
    c.recheck().await;
    assert_eq!(c.sent(), 2);
    assert!(c.shown().await.is_null());
}

#[tokio::test]
async fn a_list_the_host_refuses_again_and_again_climbs_faster_each_time() {
    let c = co(|_| says("refused list_not_adopted\n")).await;
    let mut revs = Vec::new();
    for _ in 0..4 {
        let (status, j) = c.run("up").await;
        assert_eq!(status, StatusCode::OK, "{j}");
        revs.push(c.ticket(revs.len()).0.list_rev);
    }
    let steps: Vec<u64> = revs.windows(2).map(|w| w[1] - w[0]).collect();
    assert!(
        steps[0] >= 1000 && steps[1] >= 2000 && steps[2] >= 4000,
        "{steps:?}"
    );
}
