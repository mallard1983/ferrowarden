//! What a run does: `POST /v1/ssh/exec` against an in-process SSH server that
//! plays the `ferrowarden-exec` wrapper ([`crate::ssh::test_wrapper`]), with
//! the real router, the real approval gate and a fake vault that holds the
//! keys. Every key and every secret is made when a test runs.

use super::*;
use crate::ssh::frame::{BindFile, ExitStatus, Prepare, ReasonCode, Request, ResponseFrame};
use crate::ssh::frame::{TargetKind, SHA384_LEN};
use crate::ssh::targets::TargetPatch;
use crate::ssh::test_wrapper::{end, serve, Reply, TestServer};
use crate::vault::ssh_key::test_support;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::Arc;

/// The protected path of the lab targets, which the wrapper is told of.
const PROTECTED: &str = "/opt/stacks/*/.env";

/// A router with two targets on the fake wrapper: `lab-ro` (a read key and
/// read rules) and `lab-rw` (a write key whose item carries
/// `ferrowarden_approval`), and a target `lab-badpin` that pins another host
/// key. Their keys, a git key and two logins are in the fake vault.
struct Lab {
    s: Setup,
    server: TestServer,
    /// The password of the login `app_token`, the value of `APP_TOKEN` in the
    /// profile `free`.
    env_secret: String,
    /// The password of the login `svc_password`, which stdin names.
    stdin_secret: String,
    /// The text of the git key item.
    git_key: String,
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

async fn lab(wait_secs: u64, script: impl Fn(&Request) -> Reply + Send + Sync + 'static) -> Lab {
    let server = serve(true, script).await;
    let (app, state) = local_app(move |c| {
        c.approval.wait_secs = wait_secs;
        c.approval.pending_ttl_secs = 60;
        c.approval.max_requests_per_key_per_hour = 1000;
    })
    .await;
    let (_, token) = make_agent(&app, "agent-a").await;

    let env_secret = random_secret();
    let stdin_secret = random_secret();
    let git = test_support::generate(Algorithm::Ed25519);
    let git_key = test_support::openssh(&git);
    {
        let mut creds = state.credentials.write().await;
        for (name, held, key) in [
            (
                "lab_ro_key",
                false,
                test_support::generate(Algorithm::Ed25519),
            ),
            (
                "lab_rw_key",
                true,
                test_support::generate(Algorithm::Ed25519),
            ),
            ("lab_git_key", false, git),
        ] {
            let (id, entry) = ssh_item(&state, name, held);
            fake(&state).set_ssh_key(&id, &test_support::openssh(&key), None);
            creds.insert(name.into(), vec![entry]);
        }
        creds.insert(
            "app_token".into(),
            vec![bound(CredentialEntry::login("t1", &["https://app.lab"]))],
        );
        creds.insert(
            "svc_password".into(),
            vec![bound(CredentialEntry::login("t2", &["https://svc.lab"]))],
        );
    }
    fake(&state).set_password("t1", &env_secret);
    fake(&state).set_password("t2", &stdin_secret);
    // The fake serves each value with the item's URIs as it lists them.
    fake(&state).show(&state.credentials.read().await.clone());

    let pin = server.host_key.public_key().to_openssh().unwrap();
    let wrong_pin = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let read_rules = json!([
        { "allow": "tf run **", "kind": "read", "profile": "free",
          "reads": ["/srv/iac", "/opt/modules"],
          "prepare": ["terraform init -get=false -plugin-dir=/opt/plugins", "ls -l"] },
        // No reads of its own: the profile's `cwd` stands for them.
        { "allow": "tf cwd", "kind": "read", "profile": "free" },
        { "allow": "cat **", "kind": "read", "stdin": true, "profile": "free",
          "reads": ["/srv"] },
        { "allow": "tf git", "kind": "read", "profile": "git", "reads": ["/srv"] },
        { "allow": "tf make /srv/plans/main.tfplan", "kind": "read", "reads": ["/srv"],
          "makes_bind_file": PLAN_PATH },
        { "allow": "ls **", "kind": "read", "reads": ["/srv"] },
    ]);
    let targets = [
        json!({
            "name": "lab-ro", "key": "lab_ro_key", "user": "agent-ro",
            "host_keys": [pin], "rules": read_rules,
            "profiles": {
                "free": {
                    "env": { "APP_TOKEN": "{{vault:app_token}}", "TF_IN_AUTOMATION": "1" },
                    "cwd": "/srv/iac",
                    "pin_env": { "set": { "TF_LOG": "warn" }, "unset": ["TF_VAR_x"] },
                },
                "git": { "git_key": "lab_git_key" },
            },
            "protected_paths": [PROTECTED],
        }),
        json!({
            "name": "lab-rw", "key": "lab_rw_key", "user": "agent-rw",
            "host_keys": [pin],
            "rules": [
                { "allow": "systemctl restart app" },
                { "allow": "tf apply /srv/plans/main.tfplan", "bind_file": PLAN_PATH },
                // A read rule on a write target: held through its key, and
                // sent with no reads, as the wire format wants.
                { "allow": "ls **", "kind": "read", "reads": ["/srv"] },
            ],
        }),
        // A write rule on a read key: a configuration that cannot run.
        json!({
            "name": "lab-mismatch", "key": "lab_ro_key", "user": "agent-mismatch",
            "host_keys": [pin],
            "rules": [{ "allow": "systemctl restart app" }],
        }),
        json!({
            "name": "lab-badpin", "key": "lab_ro_key", "user": "agent-badpin",
            "host_keys": [wrong_pin.public_key().to_openssh().unwrap()],
            "rules": [{ "allow": "ls **", "kind": "read", "reads": ["/srv"] }],
        }),
    ];
    for mut body in targets {
        body["host"] = json!("127.0.0.1");
        body["port"] = json!(server.port);
        let (status, made) = admin(
            &app,
            "POST",
            "/v1/admin/ssh/targets",
            Some(&body.to_string()),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{made}");
    }
    Lab {
        s: Setup { app, state, token },
        server,
        env_secret,
        stdin_secret,
        git_key,
    }
}

impl Lab {
    fn requests(&self) -> std::sync::MutexGuard<'_, Vec<Request>> {
        self.server.seen.requests.lock().unwrap()
    }
}

fn restart() -> serde_json::Value {
    json!({ "target": "lab-rw", "argv": ["systemctl", "restart", "app"] })
}

fn bytes(texts: &[&str]) -> Vec<Vec<u8>> {
    texts.iter().map(|t| t.as_bytes().to_vec()).collect()
}

fn env_pairs(request: &Request) -> Vec<(String, String)> {
    request
        .env
        .iter()
        .map(|v| {
            (
                String::from_utf8(v.name.clone()).unwrap(),
                String::from_utf8(v.value.to_vec()).unwrap(),
            )
        })
        .collect()
}

fn env_value(request: &Request, name: &str) -> Vec<u8> {
    request
        .env
        .iter()
        .find(|v| v.name == name.as_bytes())
        .map(|v| v.value.to_vec())
        .unwrap_or_default()
}

/// A run that ended with `code` and printed nothing.
fn ok_reply(_: &Request) -> Reply {
    Reply::frames(&[end(ExitStatus::Code(0))])
}

// ── What a run is ─────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_free_read_rule_runs_and_the_wrapper_is_given_what_the_rule_and_the_profile_say() {
    let lab = lab(WAIT_LONG, |_| {
        Reply::frames(&[
            ResponseFrame::stdout(b"planned\n"),
            ResponseFrame::stderr(b"warning\n"),
            end(ExitStatus::Code(3)),
        ])
    })
    .await;
    let (status, j) = exec(
        &lab.s,
        json!({ "target": "lab-ro", "argv": ["tf", "run", "--flag"] }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{j}");
    assert_eq!(j["exit_code"], 3);
    assert_eq!(j["signal"], serde_json::Value::Null);
    assert_eq!(j["stdout"], "planned\n");
    assert_eq!(j["stderr"], "warning\n");
    assert_eq!(j["stdout_encoding"], "utf8");
    assert_eq!(j["stderr_encoding"], "utf8");
    assert_eq!(j["truncated"], false);
    assert_eq!(j["timed_out"], false);
    assert_eq!(j["ended_cleanly"], true);
    assert!(j["duration_ms"].is_u64(), "{j}");
    assert!(j.get("bind_file_sha384").is_none(), "no plan was made: {j}");

    let seen = lab.requests();
    assert_eq!(seen.len(), 1);
    let r = &seen[0];
    assert_eq!(r.argv, bytes(&["tf", "run", "--flag"]));
    assert_eq!(r.cwd.as_deref(), Some(&b"/srv/iac"[..]));
    // The profile's variables with the vault value in place, then the
    // literals of `pin_env.set`. `pin_env.unset` is nothing on the wire: the
    // wrapper starts from an empty environment.
    assert_eq!(
        env_pairs(r),
        vec![
            ("APP_TOKEN".to_string(), lab.env_secret.clone()),
            ("TF_IN_AUTOMATION".to_string(), "1".to_string()),
            ("TF_LOG".to_string(), "warn".to_string()),
        ]
    );
    assert_eq!(r.kind, TargetKind::Read);
    assert_eq!(r.protected, bytes(&[PROTECTED]));
    assert_eq!(r.reads, bytes(&["/srv/iac", "/opt/modules"]));
    assert_eq!(
        r.prepare,
        vec![
            Prepare {
                argv: bytes(&[
                    "terraform",
                    "init",
                    "-get=false",
                    "-plugin-dir=/opt/plugins"
                ]),
                may_connect: true,
            },
            Prepare {
                argv: bytes(&["ls", "-l"]),
                may_connect: false,
            },
        ]
    );
    assert!(r.stdin.is_empty());
    assert!(r.bind_file.is_none() && r.makes_bind_file.is_none() && r.git_key.is_none());
    assert_eq!(r.timeout_ms, 120_000, "the default timeout");
}

#[tokio::test]
async fn a_read_rule_with_no_reads_of_its_own_sends_the_profiles_cwd_and_the_timeout_as_asked() {
    let lab = lab(WAIT_LONG, ok_reply).await;
    let (status, j) = exec(
        &lab.s,
        json!({ "target": "lab-ro", "argv": ["tf", "cwd"], "timeout_secs": 7 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{j}");
    let seen = lab.requests();
    assert_eq!(seen[0].reads, bytes(&["/srv/iac"]));
    assert_eq!(seen[0].cwd.as_deref(), Some(&b"/srv/iac"[..]));
    assert_eq!(seen[0].timeout_ms, 7_000);
}

#[tokio::test]
async fn a_read_rule_on_a_write_target_is_held_and_sends_no_reads() {
    let lab = lab(WAIT_LONG, ok_reply).await;
    let (status, _, j) = call_approved(
        &lab.s,
        &lab.s.token,
        json!({ "target": "lab-rw", "argv": ["ls", "-l"] }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{j}");
    let seen = lab.requests();
    assert_eq!(seen[0].kind, TargetKind::Write);
    assert!(seen[0].reads.is_empty());
}

#[tokio::test]
async fn a_secret_in_stdin_and_one_in_the_environment_reach_the_program_and_are_scrubbed() {
    // The program prints its stdin and its environment variable back, in
    // pieces of 3 bytes so that no frame lines up with a secret.
    let lab = lab(WAIT_LONG, |req| {
        let mut out = req.stdin.to_vec();
        out.extend_from_slice(&env_value(req, "APP_TOKEN"));
        Reply::frames(&[
            ResponseFrame::stdout(&out),
            ResponseFrame::stderr(&env_value(req, "APP_TOKEN")),
            end(ExitStatus::Code(0)),
        ])
        .pieces(3)
    })
    .await;
    let (status, j) = exec(
        &lab.s,
        json!({
            "target": "lab-ro",
            "argv": ["cat", "-"],
            "stdin": "login={{vault:svc_password}}\n",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{j}");
    // They arrived as they were.
    let seen = lab.requests();
    assert_eq!(
        seen[0].stdin.to_vec(),
        format!("login={}\n", lab.stdin_secret).into_bytes()
    );
    assert_eq!(env_value(&seen[0], "APP_TOKEN"), lab.env_secret.as_bytes());
    // And they do not come back.
    let (stdout, stderr) = (j["stdout"].as_str().unwrap(), j["stderr"].as_str().unwrap());
    for secret in [&lab.stdin_secret, &lab.env_secret] {
        assert!(!stdout.contains(secret.as_str()), "{stdout}");
        assert!(!stderr.contains(secret.as_str()), "{stderr}");
    }
    assert!(stdout.starts_with("login=[REDACTED]\n"), "{stdout}");
    assert_eq!(stderr, "[REDACTED]");
    // Nor does either reach an event.
    let text = all_events_text(&lab.s.state);
    assert!(!text.contains(&lab.stdin_secret), "{text}");
    assert!(!text.contains(&lab.env_secret), "{text}");
}

#[tokio::test]
async fn the_git_key_reaches_the_wrapper_and_is_scrubbed_from_what_it_prints() {
    let lab = lab(WAIT_LONG, |req| {
        let key = req.git_key.as_ref().map(|k| k.to_vec()).unwrap_or_default();
        Reply::frames(&[
            ResponseFrame::stdout(&key),
            ResponseFrame::stderr(&key),
            end(ExitStatus::Code(0)),
        ])
    })
    .await;
    let (status, j) = exec(&lab.s, json!({ "target": "lab-ro", "argv": ["tf", "git"] })).await;
    assert_eq!(status, StatusCode::OK, "{j}");
    assert_eq!(
        lab.requests()[0].git_key.as_ref().map(|k| k.to_vec()),
        Some(lab.git_key.clone().into_bytes())
    );
    let body_lines: Vec<&str> = lab
        .git_key
        .lines()
        .filter(|l| l.len() >= 16 && !l.starts_with("-----"))
        .collect();
    assert!(!body_lines.is_empty());
    let shown = format!("{}{}", j["stdout"], j["stderr"]);
    for line in &body_lines {
        assert!(!shown.contains(line), "{shown}");
        assert!(!all_events_text(&lab.s.state).contains(line));
    }
    assert!(shown.contains("[REDACTED]"), "{shown}");
}

#[tokio::test]
async fn a_held_write_rule_runs_only_after_approval_and_once() {
    let lab = lab(WAIT_SHORT, |_| {
        Reply::frames(&[
            ResponseFrame::stdout(b"restarted\n"),
            end(ExitStatus::Code(0)),
        ])
    })
    .await;
    let (status, _, j) = call_approved(&lab.s, &lab.s.token, restart()).await;
    assert_eq!(status, StatusCode::OK, "{j}");
    assert_eq!(j["stdout"], "restarted\n");
    {
        let seen = lab.requests();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].kind, TargetKind::Write);
        assert!(seen[0].reads.is_empty());
        assert_eq!(seen[0].argv, bytes(&["systemctl", "restart", "app"]));
    }
    let e = one_event(&lab.s.state);
    assert_eq!(details(&e)["approval_result"], "one_shot");
    assert_eq!(e["event"]["outcome"], "success");

    // The approval was used up by that run: the next request asks again, and
    // nothing runs while it waits.
    let (status, j) = exec(&lab.s, restart()).await;
    assert_eq!(
        (status, j["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("approval_pending")),
        "{j}"
    );
    assert_eq!(lab.requests().len(), 1);
}

// ── Plans ─────────────────────────────────────────────────────────────────────

fn plan_hash(n: u8) -> [u8; SHA384_LEN] {
    [n; SHA384_LEN]
}

/// A wrapper that hashes the plan file of each run that makes one: 1 for the
/// first, 2 for the next.
fn planning_wrapper() -> impl Fn(&Request) -> Reply + Send + Sync + 'static {
    let made = AtomicU8::new(0);
    move |req| {
        let hash = req
            .makes_bind_file
            .as_ref()
            .map(|_| plan_hash(made.fetch_add(1, Ordering::SeqCst) + 1));
        Reply::frames(&[
            ResponseFrame::stdout(b"plan output\n"),
            ResponseFrame::End {
                exit: ExitStatus::Code(0),
                timed_out: false,
                ended_cleanly: true,
                bind_file_sha384: hash,
                definition_sha384: None,
                failed_prepare: None,
            },
        ])
    }
}

fn lab_apply() -> serde_json::Value {
    json!({ "target": "lab-rw", "argv": ["tf", "apply", PLAN_PATH] })
}

fn make_plan_request() -> serde_json::Value {
    json!({ "target": "lab-ro", "argv": ["tf", "make", PLAN_PATH] })
}

#[tokio::test]
async fn a_run_that_makes_a_plan_records_it_and_the_next_apply_is_bound_to_it() {
    let lab = lab(WAIT_LONG, planning_wrapper()).await;
    let (status, j) = exec(&lab.s, make_plan_request()).await;
    assert_eq!(status, StatusCode::OK, "{j}");
    assert_eq!(j["bind_file_sha384"], crate::digest::hex(&plan_hash(1)));
    assert!(lab.requests()[0].makes_bind_file.is_some());

    // The apply is bound to it, with no hash sent by the agent.
    let (status, _, j) = call_approved(&lab.s, &lab.s.token, lab_apply()).await;
    assert_eq!(status, StatusCode::OK, "{j}");
    assert!(j.get("bind_file_sha384").is_none(), "{j}");
    let seen = lab.requests();
    assert_eq!(seen.len(), 2);
    assert_eq!(
        seen[1].bind_file,
        Some(BindFile {
            path: PLAN_PATH.as_bytes().to_vec(),
            sha384: plan_hash(1),
        })
    );
    assert!(seen[1].makes_bind_file.is_none());
    // Newest first: the apply, then the run that made the plan.
    let events = events_of(&lab.s.state, "ssh_exec");
    assert!(details(&events[1]).get("bind_file_sha384").is_none());
    assert_eq!(
        details(&events[0])["bind_file_sha384"],
        crate::digest::hex(&plan_hash(1))
    );
}

#[tokio::test]
async fn a_plan_made_while_an_apply_is_held_does_not_change_the_hash_that_was_approved() {
    let lab = lab(WAIT_LONG, planning_wrapper()).await;
    let (status, j) = exec(&lab.s, make_plan_request()).await;
    assert_eq!(status, StatusCode::OK, "{j}");

    let (app, token) = (lab.s.app.clone(), lab.s.token.clone());
    let sent = tokio::spawn(async move { exec_as(&app, &token, lab_apply()).await });
    let open = wait_for_pending(&lab.s.state, 1).await;
    // Another plan is recorded while the first apply waits.
    let (status, j) = exec(&lab.s, make_plan_request()).await;
    assert_eq!(status, StatusCode::OK, "{j}");
    assert_eq!(j["bind_file_sha384"], crate::digest::hex(&plan_hash(2)));
    let (status, j) = approve_view(&lab.s, &open[0]).await;
    assert_eq!(status, StatusCode::OK, "{j}");
    let (status, j) = sent.await.unwrap();
    assert_eq!(status, StatusCode::OK, "{j}");

    // The approved plan is the one sent, not the newest.
    {
        let seen = lab.requests();
        let applied = seen.last().unwrap();
        assert_eq!(applied.argv, bytes(&["tf", "apply", PLAN_PATH]));
        assert_eq!(applied.bind_file.as_ref().unwrap().sha384, plan_hash(1));
    }

    // The next apply is bound to the newer one, and asks again.
    let (app, token) = (lab.s.app.clone(), lab.s.token.clone());
    let again = tokio::spawn(async move { exec_as(&app, &token, lab_apply()).await });
    let open = wait_for_pending(&lab.s.state, 1).await;
    assert_eq!(
        open[0].ssh.as_ref().unwrap().plan.as_ref().unwrap().sha384,
        crate::digest::hex(&plan_hash(2))
    );
    again.abort();
}

#[tokio::test]
async fn the_approval_of_an_apply_names_the_agent_key_whose_run_made_the_plan() {
    let lab = lab(WAIT_LONG, planning_wrapper()).await;
    // Another key makes the plan: recorded, not refused.
    let (maker_id, maker_token) = make_agent(&lab.s.app, "agent-b").await;
    let (status, j) = exec_as(&lab.s.app, &maker_token, make_plan_request()).await;
    assert_eq!(status, StatusCode::OK, "{j}");

    let (app, token) = (lab.s.app.clone(), lab.s.token.clone());
    let sent = tokio::spawn(async move { exec_as(&app, &token, lab_apply()).await });
    let open = wait_for_pending(&lab.s.state, 1).await;
    let plan = open[0].ssh.as_ref().unwrap().plan.as_ref().unwrap();
    assert_eq!(open[0].key_name, "agent-a", "agent-a asks to apply");
    assert_eq!(plan.made_with.key_name, "agent-b");
    assert_eq!(plan.made_with.key_id, maker_id);
    assert_ne!(plan.made_with.key_id, open[0].key_id);
    // The admin API's pending view carries it, by id and name.
    let (status, listed) = admin(&lab.s.app, "GET", "/v1/admin/approvals", None).await;
    assert_eq!(status, StatusCode::OK);
    let shown = &listed["pending"][0]["ssh"]["plan"]["made_with_key"];
    assert_eq!(shown["name"], "agent-b");
    assert_eq!(shown["id"], maker_id.as_str());
    // Never a token.
    assert!(!listed.to_string().contains(&maker_token));
    sent.abort();
}

// ── What goes wrong ───────────────────────────────────────────────────────────

#[tokio::test]
async fn a_host_key_that_is_not_pinned_is_502_ssh_failed_and_nothing_is_sent() {
    let lab = lab(WAIT_LONG, ok_reply).await;
    let (status, j) = exec(
        &lab.s,
        json!({ "target": "lab-badpin", "argv": ["ls", "/srv"] }),
    )
    .await;
    assert_eq!(
        (status, j["code"].as_str()),
        (StatusCode::BAD_GATEWAY, Some("ssh_failed")),
        "{j}"
    );
    assert!(lab.requests().is_empty(), "no request reached the wrapper");
    assert!(lab.server.seen.commands.lock().unwrap().is_empty());
    let e = one_event(&lab.s.state);
    assert_eq!(e["event"]["reason"], "ssh_failed");
    assert_eq!(e["http"]["response"]["status_code"], 502);
}

#[tokio::test]
async fn a_wrapper_refusal_is_answered_with_the_documented_status() {
    let cases = [
        (ReasonCode::TargetBusy, 409),
        (ReasonCode::Unsettled, 409),
        (ReasonCode::ProtectedContainer, 403),
        (ReasonCode::Uid0, 403),
        (ReasonCode::BadRequest, 502),
        (ReasonCode::HostNotPrepared, 502),
        (ReasonCode::BindFileChanged, 502),
        (ReasonCode::Other("something_new".into()), 502),
    ];
    let turn = Arc::new(AtomicUsize::new(0));
    let reasons: Vec<ReasonCode> = cases.iter().map(|(r, _)| r.clone()).collect();
    let lab = lab(WAIT_LONG, {
        let turn = turn.clone();
        move |_| {
            let reason = reasons[turn.fetch_add(1, Ordering::SeqCst)].clone();
            Reply::frames(&[ResponseFrame::Refused {
                reason,
                message: "the wrapper ran nothing".to_string(),
            }])
        }
    })
    .await;
    for (reason, want) in cases {
        let (status, j) = exec(
            &lab.s,
            json!({ "target": "lab-ro", "argv": ["ls", "/srv"] }),
        )
        .await;
        assert_eq!(status.as_u16(), want, "{reason:?}: {j}");
        assert_eq!(j["code"], "ssh_refused", "{reason:?}: {j}");
        assert_eq!(j["reason"], reason.as_str(), "{j}");
    }
    let events = events_of(&lab.s.state, "ssh_exec");
    assert_eq!(events.len(), 8);
    assert!(events.iter().all(|e| e["event"]["reason"] == "ssh_refused"));
}

#[tokio::test]
async fn a_write_rule_on_a_read_key_is_refused_before_the_gate_and_nothing_is_fetched() {
    let lab = lab(WAIT_LONG, ok_reply).await;
    let (status, j) = exec_as(
        &lab.s.app,
        &lab.s.token,
        json!({ "target": "lab-mismatch", "argv": ["systemctl", "restart", "app"] }),
    )
    .await;
    assert_eq!(
        (status, j["code"].as_str()),
        (StatusCode::CONFLICT, Some("ssh_rule_needs_write_key")),
        "{j}"
    );
    let message = j["error"].as_str().unwrap();
    assert!(
        message.contains("lab-mismatch") && message.contains("read key"),
        "{j}"
    );
    assert!(!message.contains("lab_ro_key"), "{j}");
    // Nobody was asked, and nothing was fetched or connected.
    assert_eq!(lab.s.state.approvals.counts(chrono::Utc::now()), (0, 0));
    assert!(events_of(&lab.s.state, "approval_requested").is_empty());
    assert_eq!(fake(&lab.s.state).value_reads(), 0);
    assert_eq!(fake(&lab.s.state).ssh_key_reads(), 0);
    assert_eq!(lab.server.seen.connections.load(Ordering::SeqCst), 0);
    let events = events_of(&lab.s.state, "ssh_exec");
    assert_eq!(events[0]["event"]["reason"], "ssh_rule_needs_write_key");
    assert_eq!(events[0]["http"]["response"]["status_code"], 409);
}

#[tokio::test]
async fn a_target_changed_while_the_request_was_held_is_ssh_target_changed_and_nothing_connects() {
    let lab = lab(WAIT_LONG, ok_reply).await;
    let (app, token) = (lab.s.app.clone(), lab.s.token.clone());
    let sent = tokio::spawn(async move { exec_as(&app, &token, restart()).await });
    let open = wait_for_pending(&lab.s.state, 1).await;
    // Approved, and the target changed before the request is woken to run:
    // nothing between these two calls waits, so the request sees both. The
    // approvals were not told of the change, so it is the run path that
    // finds it.
    let by = crate::approvals::Decider {
        approver: "tester",
        via: "api",
    };
    lab.s
        .state
        .approvals
        .approve_create(
            &open[0].id,
            Duration::from_secs(60),
            &by,
            chrono::Utc::now(),
        )
        .unwrap();
    lab.s
        .state
        .ssh_targets
        .update(
            "lab-rw",
            &TargetPatch {
                user: Some("someone-else".into()),
                ..TargetPatch::default()
            },
        )
        .unwrap();
    let (status, j) = sent.await.unwrap();
    assert_eq!(
        (status, j["code"].as_str()),
        (StatusCode::CONFLICT, Some("ssh_target_changed")),
        "{j}"
    );
    assert_eq!(lab.server.seen.connections.load(Ordering::SeqCst), 0);
    assert!(lab.requests().is_empty());
    // Nothing was fetched for it: the key of the target was not read.
    assert_eq!(fake(&lab.s.state).ssh_key_reads(), 0);
    let e = one_event(&lab.s.state);
    assert_eq!(e["event"]["reason"], "ssh_target_changed");
}

#[tokio::test]
async fn a_target_changed_while_the_request_was_held_by_the_gate_connects_nothing_either() {
    let lab = lab(WAIT_LONG, ok_reply).await;
    let (app, token) = (lab.s.app.clone(), lab.s.token.clone());
    let sent = tokio::spawn(async move { exec_as(&app, &token, restart()).await });
    wait_for_pending(&lab.s.state, 1).await;
    let (status, j) = admin(
        &lab.s.app,
        "PATCH",
        "/v1/admin/ssh/targets/lab-rw",
        Some(r#"{"user":"someone-else"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{j}");
    let (status, j) = sent.await.unwrap();
    assert_eq!(
        (status, j["code"].as_str()),
        (StatusCode::CONFLICT, Some("ssh_target_changed")),
        "{j}"
    );
    assert_eq!(lab.server.seen.connections.load(Ordering::SeqCst), 0);
}

// ── The event ─────────────────────────────────────────────────────────────────

#[tokio::test]
async fn the_event_of_a_run_holds_how_it_ended_and_never_what_went_in_or_came_out() {
    let argv_marker = random_secret();
    let out_marker = random_secret();
    let lab = lab(WAIT_LONG, {
        let out = out_marker.clone();
        move |_| {
            Reply::frames(&[
                ResponseFrame::stdout(format!("out-{out}").as_bytes()),
                ResponseFrame::stderr(b"err"),
                end(ExitStatus::Code(2)),
            ])
        }
    })
    .await;
    let (status, j) = exec(
        &lab.s,
        json!({
            "target": "lab-ro",
            "argv": ["cat", argv_marker],
            "stdin": "{{vault:svc_password}}",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{j}");
    let e = one_event(&lab.s.state);
    assert_eq!(e["event"]["action"], "ssh_exec");
    assert_eq!(e["event"]["outcome"], "success");
    assert!(e["event"].get("reason").is_none(), "{e}");
    assert_eq!(e["http"]["response"]["status_code"], 200);
    assert!(e["event"]["duration"].is_u64());
    let d = details(&e);
    assert_eq!(d["exit_code"], 2);
    assert!(d.get("signal").is_none());
    assert_eq!(d["timed_out"], false);
    assert_eq!(d["ended_cleanly"], true);
    assert_eq!(d["truncated"], false);
    assert_eq!(d["withheld"], false);
    assert!(d["bytes_in"].as_u64().unwrap() > 0, "{d}");
    assert_eq!(
        d["bytes_out"].as_u64().unwrap(),
        (format!("out-{out_marker}").len() + "err".len()) as u64
    );
    assert!(d["ssh_kex"].as_str().is_some_and(|k| !k.is_empty()), "{d}");
    assert!(d["ssh_post_quantum"].is_boolean(), "{d}");
    // What was checked before the run is there too.
    assert_eq!(d["target"], "lab-ro");
    assert_eq!(d["args"], 1);
    assert_eq!(d["rule_kind"], "read");
    assert_eq!(
        e["ferrowarden"]["credentials"],
        json!(["lab_ro_key", "svc_password", "app_token"])
    );
    // Never stdin, environment values, output or argv.
    let text = all_events_text(&lab.s.state);
    for never in [
        &argv_marker,
        &out_marker,
        &lab.stdin_secret,
        &lab.env_secret,
    ] {
        assert!(!text.contains(never.as_str()), "{text}");
    }
}

/// A sync replaces the vault's own copy before it publishes the credential
/// map. A request checked against the map while its stdin item came to need
/// approval is refused when the value is read with the item's setting:
/// nothing reaches the wrapper, and the map is refreshed, so the request sent
/// again is checked against the vault as it is.
#[tokio::test]
async fn a_stdin_item_that_came_to_need_approval_after_the_check_runs_nothing() {
    let lab = lab(WAIT_LONG, |_| Reply::frames(&[end(ExitStatus::Code(0))])).await;
    let vault = fake(&lab.s.state);
    vault.show(&lab.s.state.credentials.read().await.clone());
    // Changed in the vault; the map the request is checked against is not.
    vault.edit_item("t2", |e| e.approval_required = true);

    let (status, j) = exec(
        &lab.s,
        json!({
            "target": "lab-ro",
            "argv": ["cat", "-"],
            "stdin": "login={{vault:svc_password}}\n",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{j}");
    assert_eq!(j["code"], "credential_changed", "{j}");
    assert!(lab.requests().is_empty(), "nothing reached the wrapper");

    // The refusal started a refresh: the map comes to say what the vault does.
    let mut refreshed = false;
    for _ in 0..100 {
        let held = lab.s.state.credentials.read().await["svc_password"][0].approval_required;
        if held {
            refreshed = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(refreshed, "the credential map was refreshed");
}

/// The stdin item's binding to the target is checked against the credential
/// map, and the value comes from a later read of the vault. An item that lost
/// `ssh://<target>` in between (a sync not yet published, an edit) sends
/// nothing: the value is read with the item's URIs, which are not those the
/// request was checked against. The map is refreshed, and the request sent
/// again is refused as one for an item not bound to the target.
#[tokio::test]
async fn a_stdin_item_no_longer_bound_to_the_target_when_its_value_is_read_runs_nothing() {
    let lab = lab(WAIT_LONG, |_| Reply::frames(&[end(ExitStatus::Code(0))])).await;
    let vault = fake(&lab.s.state);
    // Changed in the vault; the map the request is checked against is not.
    vault.edit_item("t2", |e| e.uris = vec!["https://svc.lab".into()]);
    let payload = json!({
        "target": "lab-ro",
        "argv": ["cat", "-"],
        "stdin": "login={{vault:svc_password}}\n",
    });

    let (status, j) = exec(&lab.s, payload.clone()).await;
    assert_eq!(status, StatusCode::CONFLICT, "{j}");
    assert_eq!(j["code"], "credential_changed", "{j}");
    assert!(lab.requests().is_empty(), "nothing reached the wrapper");
    assert!(!j.to_string().contains(&lab.stdin_secret));

    // The refusal started a refresh: the map comes to say what the vault does.
    let mut refreshed = false;
    for _ in 0..100 {
        let uris = lab.s.state.credentials.read().await["svc_password"][0]
            .uris
            .clone();
        if uris == ["https://svc.lab"] {
            refreshed = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(refreshed, "the credential map was refreshed");
    let (status, j) = exec(&lab.s, payload).await;
    assert_eq!(
        (status, j["code"].as_str()),
        (StatusCode::FORBIDDEN, None),
        "{j}"
    );
    assert!(
        j["error"]
            .as_str()
            .unwrap()
            .contains("not bound to SSH target"),
        "{j}"
    );
    assert!(lab.requests().is_empty(), "nothing reached the wrapper");
    let text = all_events_text(&lab.s.state);
    assert!(!text.contains(&lab.stdin_secret));
}

#[tokio::test]
async fn a_window_closed_after_admission_stops_the_command_at_the_connection() {
    let lab = lab(WAIT_LONG, ok_reply).await;
    // After the request was checked, while the key is read, the target key's
    // window changes in the credential map: the last look, once connected,
    // reads it live and refuses before the request is sent.
    let state = lab.s.state.clone();
    let closed = window_from_now(2, 3);
    fake(&lab.s.state).on_next_read(move || {
        let mut creds = state.credentials.try_write().unwrap();
        creds.get_mut("lab_ro_key").unwrap()[0].windows =
            crate::windows::ItemWindows::parse(&closed);
    });
    let (status, j) = exec(
        &lab.s,
        json!({ "target": "lab-ro", "argv": ["ls", "/srv"] }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{j}");
    assert_eq!(j["code"], "outside_window");
    assert!(j["error"]
        .as_str()
        .unwrap()
        .contains("the key of SSH target lab-ro"));
    assert!(lab.requests().is_empty(), "no request reached the wrapper");
}

#[tokio::test]
async fn rules_added_after_admission_stop_the_command_at_the_connection() {
    let lab = lab(WAIT_LONG, ok_reply).await;
    // The target key gains a redaction rule while the key is read: the run
    // was set up without it, so the last look refuses instead of sending a
    // command whose output would not be redacted with it.
    let state = lab.s.state.clone();
    fake(&lab.s.state).on_next_read(move || {
        let mut creds = state.credentials.try_write().unwrap();
        creds.get_mut("lab_ro_key").unwrap()[0].redact =
            crate::redact::ItemRedact::parse(r#"{"json_fields":["initCode"]}"#);
    });
    let (status, j) = exec(
        &lab.s,
        json!({ "target": "lab-ro", "argv": ["ls", "/srv"] }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{j}");
    assert_eq!(j["code"], "credential_changed");
    assert!(lab.requests().is_empty(), "no request reached the wrapper");
}

// ── Redaction rules (#101) ────────────────────────────────────────────────────

/// What the host prints that Ferrowarden never saw.
struct Printed {
    member: String,
    token: String,
}

fn printed() -> Printed {
    Printed {
        member: random_secret(),
        token: format!("tok_{}", random_secret()),
    }
}

/// A script that prints a JSON document with the member `initCode` twice on
/// stdout and the token in text on stderr.
fn prints(p: &Printed) -> impl Fn(&Request) -> Reply + Send + Sync + 'static {
    let out = format!(
        r#"{{"initCode":"{m}","list":[{{"initCode":"{m}"}}],"initCode":3}}"#,
        m = p.member
    );
    let err = format!("log: {}\n", p.token);
    move |_| {
        Reply::frames(&[
            ResponseFrame::stdout(out.as_bytes()),
            ResponseFrame::stderr(err.as_bytes()),
            end(ExitStatus::Code(0)),
        ])
    }
}

const REDACTED_STDOUT: &str =
    r#"{"initCode":"[REDACTED]","list":[{"initCode":"[REDACTED]"}],"initCode":"[REDACTED]"}"#;

fn assert_not_left(p: &Printed, j: &serde_json::Value) {
    let text = j.to_string();
    assert!(!text.contains(&p.member), "a member value is left");
    assert!(!text.contains(&p.token), "a token is left");
}

/// A target `lab-redact` on the lab's wrapper: its profile `scrubbed` has
/// `redact`, and its rules run with that profile, with a stdin item, and
/// with no profile.
async fn redact_target(lab: &Lab, redact: serde_json::Value) -> (StatusCode, serde_json::Value) {
    let pin = lab.server.host_key.public_key().to_openssh().unwrap();
    let body = json!({
        "name": "lab-redact", "key": "lab_ro_key", "user": "agent-redact",
        "host": "127.0.0.1", "port": lab.server.port, "host_keys": [pin],
        "rules": [
            { "allow": "tf run", "kind": "read", "profile": "scrubbed", "reads": ["/srv/iac"] },
            { "allow": "cat **", "kind": "read", "stdin": true, "reads": ["/srv"] },
            { "allow": "ls **", "kind": "read", "reads": ["/srv"] },
        ],
        "profiles": { "scrubbed": {
            "env": { "APP_TOKEN": "{{vault:app_token}}" },
            "cwd": "/srv/iac",
            "redact": redact,
        } },
    });
    admin(
        &lab.s.app,
        "POST",
        "/v1/admin/ssh/targets",
        Some(&body.to_string()),
    )
    .await
}

fn exec_event_details(s: &Setup) -> serde_json::Value {
    events_of(&s.state, "ssh_exec").first().unwrap()["ferrowarden"]["details"].clone()
}

#[tokio::test]
async fn a_profile_with_redact_rules_redacts_the_stdout_and_stderr_of_its_runs() {
    let p = printed();
    let lab = lab(WAIT_LONG, prints(&p)).await;
    let rules = json!({ "json_fields": ["initCode"], "patterns": ["tok_[0-9a-f]{32}"] });
    let (st, made) = redact_target(&lab, rules.clone()).await;
    assert_eq!(st, StatusCode::CREATED, "{made}");
    // The rules are shown with the profile, and are part of its policy.
    assert_eq!(made["profiles"]["scrubbed"]["redact"], rules);

    let (st, j) = exec(
        &lab.s,
        json!({ "target": "lab-redact", "argv": ["tf", "run"] }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{j}");
    assert_eq!(j["stdout"], REDACTED_STDOUT);
    assert_eq!(j["stderr"], "log: [REDACTED]\n");
    assert_not_left(&p, &j);
    // A count, never a rule or what one matched.
    let details = exec_event_details(&lab.s);
    assert_eq!(details["redact_rules"], 2);
    assert!(!details.to_string().contains("initCode"), "{details}");

    // A rule of the same target that uses no profile is not redacted: the
    // rules belong to the profile.
    let (st, j) = exec(
        &lab.s,
        json!({ "target": "lab-redact", "argv": ["ls", "/srv"] }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{j}");
    assert!(j["stdout"].as_str().unwrap().contains(&p.member), "{j}");
    assert!(exec_event_details(&lab.s).get("redact_rules").is_none());
}

#[tokio::test]
async fn the_rules_of_the_items_a_run_uses_all_apply_with_the_profiles() {
    let p = printed();
    let lab = lab(WAIT_LONG, prints(&p)).await;
    let (st, made) = redact_target(&lab, json!({ "json_fields": ["list"] })).await;
    assert_eq!(st, StatusCode::CREATED, "{made}");
    let set = |name: &'static str, rules: &'static str| {
        let state = lab.s.state.clone();
        async move {
            let mut creds = state.credentials.write().await;
            creds.get_mut(name).unwrap()[0].redact = crate::redact::ItemRedact::parse(rules);
            fake(&state).show(&creds);
        }
    };
    // The item of the profile's `env`: a member and the token.
    set(
        "app_token",
        r#"{"json_fields":["initCode"],"patterns":["tok_[0-9a-f]{32}"]}"#,
    )
    .await;
    let (st, j) = exec(
        &lab.s,
        json!({ "target": "lab-redact", "argv": ["tf", "run"] }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{j}");
    // The profile's `list` too: the whole of it is replaced, and the member
    // inside it with it.
    assert_eq!(
        j["stdout"],
        r#"{"initCode":"[REDACTED]","list":"[REDACTED]","initCode":"[REDACTED]"}"#
    );
    assert_not_left(&p, &j);
    assert_eq!(exec_event_details(&lab.s)["redact_rules"], 3);

    // The item of stdin applies to a run that uses it, and to no other.
    set("app_token", r#"{"json_fields":["nothing"]}"#).await;
    set(
        "svc_password",
        r#"{"json_fields":["initCode"],"patterns":["tok_[0-9a-f]{32}"]}"#,
    )
    .await;
    let (st, j) = exec(
        &lab.s,
        json!({ "target": "lab-redact", "argv": ["cat", "x"], "stdin": "{{vault:svc_password}}" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{j}");
    assert_eq!(j["stdout"], REDACTED_STDOUT);
    assert_not_left(&p, &j);
    assert_eq!(exec_event_details(&lab.s)["redact_rules"], 2);
    let (st, j) = exec(
        &lab.s,
        json!({ "target": "lab-redact", "argv": ["ls", "/srv"] }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{j}");
    assert!(j["stdout"].as_str().unwrap().contains(&p.member));

    // The target's own key item applies to every run on the target.
    set(
        "lab_ro_key",
        r#"{"json_fields":["initCode"],"patterns":["tok_[0-9a-f]{32}"]}"#,
    )
    .await;
    let (st, j) = exec(
        &lab.s,
        json!({ "target": "lab-redact", "argv": ["ls", "/srv"] }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{j}");
    assert_eq!(j["stdout"], REDACTED_STDOUT);
    assert_not_left(&p, &j);

    // And the git key's.
    set("lab_ro_key", r#"{"json_fields":["nothing"]}"#).await;
    set(
        "lab_git_key",
        r#"{"json_fields":["initCode"],"patterns":["tok_[0-9a-f]{32}"]}"#,
    )
    .await;
    let (st, j) = exec(&lab.s, json!({ "target": "lab-ro", "argv": ["tf", "git"] })).await;
    assert_eq!(st, StatusCode::OK, "{j}");
    assert_eq!(j["stdout"], REDACTED_STDOUT);
    assert_not_left(&p, &j);
}

#[tokio::test]
async fn an_item_whose_rules_cannot_be_used_refuses_the_run_before_anything_is_fetched_or_sent() {
    let p = printed();
    let lab = lab(WAIT_LONG, prints(&p)).await;
    let (st, made) = redact_target(&lab, json!({})).await;
    assert_eq!(st, StatusCode::CREATED, "{made}");
    for (item, by, argv, stdin) in [
        (
            "app_token",
            "credential app_token",
            json!(["tf", "run"]),
            None,
        ),
        (
            "svc_password",
            "credential svc_password",
            json!(["cat", "x"]),
            Some("{{vault:svc_password}}"),
        ),
        (
            "lab_ro_key",
            "the key of SSH target lab-redact",
            json!(["ls", "/srv"]),
            None,
        ),
    ] {
        {
            let mut creds = lab.s.state.credentials.write().await;
            creds.get_mut(item).unwrap()[0].redact = crate::redact::ItemRedact::Invalid;
            fake(&lab.s.state).show(&creds);
        }
        let mut body = json!({ "target": "lab-redact", "argv": argv });
        if let Some(stdin) = stdin {
            body["stdin"] = json!(stdin);
        }
        let (st, j) = exec(&lab.s, body).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{item}: {j}");
        assert_eq!(j["code"], "credential_redact_invalid", "{item}: {j}");
        let msg = j["error"].as_str().unwrap();
        assert!(msg.contains(by), "{msg}");
        // The key is never named by its item.
        if item == "lab_ro_key" {
            assert!(!j.to_string().contains(item), "{j}");
        }
        assert_eq!(
            exec_event_details(&lab.s)
                .get("redact_rules")
                .and_then(|v| v.as_u64()),
            None
        );
        let ev = events_of(&lab.s.state, "ssh_exec");
        assert_eq!(
            ev.first().unwrap()["event"]["reason"],
            "credential_redact_invalid"
        );
        // Fixed again: the next one is tested alone.
        {
            let mut creds = lab.s.state.credentials.write().await;
            creds.get_mut(item).unwrap()[0].redact = crate::redact::ItemRedact::Absent;
            fake(&lab.s.state).show(&creds);
        }
    }
    assert!(lab.requests().is_empty(), "nothing was sent");
    assert_eq!(fake(&lab.s.state).value_reads(), 0, "nothing was fetched");
    assert_eq!(fake(&lab.s.state).ssh_key_reads(), 0, "no key was read");
}

#[tokio::test]
async fn redact_rules_of_a_profile_are_validated_and_kept_with_the_target() {
    let lab = lab(WAIT_LONG, ok_reply).await;
    let long = "a".repeat(257);
    let many: Vec<String> = (0..17).map(|i| format!("n{i}")).collect();
    for bad in [
        json!({ "json_fields": [""] }),
        json!({ "patterns": [""] }),
        json!({ "patterns": ["("] }),
        json!({ "patterns": [long] }),
        json!({ "json_fields": many }),
        json!({ "patterns": ["(?:[a-z]{1000}){1000}"] }),
        json!({ "json_fields": "initCode" }),
        json!({ "fields": ["initCode"] }),
        json!(["initCode"]),
        json!(null),
    ] {
        let (st, j) = redact_target(&lab, bad.clone()).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{bad}: {j}");
    }
    let (st, j) = redact_target(&lab, json!({ "patterns": ["("] })).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{j}");
    let msg = j["error"].as_str().unwrap();
    assert!(msg.contains("redact") && msg.contains("scrubbed"), "{msg}");
    // No target was saved by a refusal; a good one is, and its version is
    // not the version of the same target without rules.
    let (st, with) = redact_target(&lab, json!({ "json_fields": ["initCode"] })).await;
    assert_eq!(st, StatusCode::CREATED, "{with}");
    let (st, none) = admin(
        &lab.s.app,
        "DELETE",
        "/v1/admin/ssh/targets/lab-redact",
        None,
    )
    .await;
    assert!(st.is_success(), "{none}");
    let (st, without) = redact_target(&lab, json!({})).await;
    assert_eq!(st, StatusCode::CREATED, "{without}");
    assert!(
        without["profiles"]["scrubbed"].get("redact").is_none(),
        "{without}"
    );
    assert_ne!(with["version"], without["version"]);
}
