//! End-to-end tests of `POST /v1/ssh/exec` against the test stack: the real
//! Ferrowarden container, its real SSH client, a real OpenSSH server
//! (`ssh-target`, docker/ssh-target.Dockerfile) and the real `ferrowarden-exec`
//! as its run users' login shell. The in-process tests of the same flows
//! (src/api/tests/ssh_exec/run.rs) play the wrapper with a fake; these are the
//! proof that the pieces fit: the host key pin, the key exchange, the forced
//! command, the frame protocol, the host checks, Landlock, the plan file and
//! the approval gate.
//!
//! Gated like `integration.rs` by `FERROWARDEN_INTEGRATION=1`, against the
//! native stack that `scripts/dev-setup.sh` brings up, or, with
//! `FERROWARDEN_TEST_BACKEND=kv`, against the KV stack (`FERROWARDEN_TEST_KV=...
//! scripts/dev-setup.sh`): the same tests, the other Ferrowarden instance,
//! whose vault holds the same two SSH keys as KV secrets. Each test makes the targets it needs
//! through the admin API, under names of its own, and removes the targets
//! that hold the same host and user first (a target's host and user are
//! unique), so a run that was cut short leaves nothing in the way.
//!
//! ```sh
//! set -a; . ./.env.test; set +a
//! cargo test --test ssh -- --nocapture --test-threads=1
//! ```
//!
//! | Variable | Default | Description |
//! |---|---|---|
//! | `FERROWARDEN_INTEGRATION` | *(unset)* | Set to `1` to enable these tests |
//! | `FERROWARDEN_TEST_BACKEND` | `native` | `kv` picks the KV instance and its variables below |
//! | `FERROWARDEN_TEST_URL` | `http://localhost:3000` | Ferrowarden base URL (KV: `FERROWARDEN_TEST_KV_URL`, `http://localhost:3006`) |
//! | `FERROWARDEN_TEST_ADMIN_KEY` | *(required)* | Admin key |
//! | `FERROWARDEN_TEST_AGENT_KEY` | *(required)* | Pre-created agent key (KV: `FERROWARDEN_TEST_KV_AGENT_KEY`) |
//! | `FERROWARDEN_TEST_APPROVERS_FILE` | *(required)* | The approvers' `otpauth://` links, `secrets-test/test_approvers` (KV: `FERROWARDEN_TEST_KV_APPROVERS_FILE`) |
//! | `FERROWARDEN_TEST_SSH_HOST` | `ssh-target` | The name Ferrowarden reaches the SSH target by |
//! | `FERROWARDEN_TEST_SSH_HOST_KEY` | *(read from the container)* | The target's ed25519 host key line to pin; unset, it is read with `docker compose exec` |
//!
//! No key and no secret is a literal here. The values the tests look for in
//! output are the seeded logins' (read from `tests/seed/credentials.json`, as
//! `integration.rs` reads them), and every value a test makes is random.
//! Assertion messages never carry a secret.

use std::process::Command;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use serde_json::{json, Value};

// The project's TLS setup (the aws-lc-rs backend; `reqwest` has no provider of
// its own), so a client here is built like the service's own.
#[allow(dead_code)]
#[path = "../src/tls.rs"]
mod tls;

/// The seeded SSH key items (tests/seed/credentials.json): the read key may log
/// in as `fwread`, the write key (the item has `ferrowarden_approval`) as
/// `fwwrite`.
const READ_KEY: &str = "test_ssh_read_key";
const WRITE_KEY: &str = "test_ssh_write_key";
const READ_USER: &str = "fwread";
const WRITE_USER: &str = "fwwrite";
/// The directory a read run may read, the one only a write run may write, and
/// the plan file's (docker/ssh-target-entrypoint.sh).
const WORK: &str = "/srv/work";
const SCRATCH: &str = "/srv/scratch";
const PLAN_PATH: &str = "/srv/plans/main.plan";

fn client() -> reqwest::Client {
    let config = tls::client_config(
        tls::Profile::Compatible,
        tls::Class::Forward,
        tls::public_roots(),
    )
    .expect("the TLS client configuration");
    // Above `approval.wait_secs` (3 in the test stack) and a run.
    tls::http_client(&config)
        .timeout(Duration::from_secs(120))
        .build()
        .expect("the HTTP client")
}

/// A short random hex string, for names that must not clash between runs.
fn unique() -> String {
    let mut bytes = [0u8; 5];
    getrandom::fill(&mut bytes).expect("the operating system's random source failed");
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The value of a seeded login (`tests/seed/credentials.json`), by its name.
fn seeded_password(name: &str) -> String {
    let seed: Vec<Value> =
        serde_json::from_str(include_str!("seed/credentials.json")).expect("seed is not JSON");
    seed.iter()
        .find(|i| i["name"] == name)
        .and_then(|i| i["value"].as_str())
        .unwrap_or_else(|| panic!("the seed has no login {name}"))
        .to_string()
}

// ── The approvers ─────────────────────────────────────────────────────────────
//
// An approval needs an approver's one-time code (docs/read-write-credentials.md).
// scripts/dev-setup.* enrol a pool of approvers and write their `otpauth://`
// links to secrets-test/test_approvers. A code works once per approver and
// 30-second step, so a test takes an approver that this process has not used in
// the current step, and the next step's code (which the server accepts) when
// all have been. The codes are made here from the secrets, with a TOTP
// written for this test from RFC 6238 (SHA-1, 6 digits, 30 seconds).
//
// Another process may have used the approvers just before this one (the
// integration suite runs first in CI, in the same job, with the same pool), and
// this process cannot see what it used. The server takes the codes of the
// previous, current and next steps, and an approver's step only moves forward;
// a refused code counts towards a lockout. So the pool starts with every
// approver treated as used up to the step after the one it was loaded in (the
// most the other process could have used), and `setup` waits, once, until the
// clock is past the step it was loaded in: the first code handed out is then
// the next step's, which is later than anything the other process used.

const TOTP_STEP: u64 = 30;

struct Approvers {
    /// (name, base32 secret)
    list: Vec<(String, String)>,
    /// The step each was last handed out in.
    used: Vec<u64>,
    next: usize,
}

static APPROVERS: Mutex<Option<Approvers>> = Mutex::new(None);

/// The one-time setup of the approvers (see above): awaited by `Env::load`
/// before any request is sent. It waits until the step after the load is over
/// too (up to 60 s), so that both the current step's code and the next one's
/// are free for every approver: even a pool of one gives two approvals at
/// once. The wait is here and nowhere else: a request that is held lives
/// `approval.pending_ttl_secs` (15 s in the test stack), so nothing may wait
/// while one is.
static SETUP: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();

async fn setup_approvers() {
    SETUP
        .get_or_init(|| async {
            let floor = unix_now() / TOTP_STEP + 1;
            *APPROVERS.lock().unwrap() = Some(load_approvers(floor));
            loop {
                let now = unix_now();
                if now / TOTP_STEP > floor {
                    break;
                }
                let left = (floor + 1) * TOTP_STEP - now;
                tokio::time::sleep(Duration::from_millis(left * 1000 + 500)).await;
            }
        })
        .await;
}

/// The variable that names the approvers' file: the native instance's, or the
/// KV instance's.
fn approvers_var() -> &'static str {
    if kv() {
        "FERROWARDEN_TEST_KV_APPROVERS_FILE"
    } else {
        "FERROWARDEN_TEST_APPROVERS_FILE"
    }
}

/// Is the suite run against the KV instance?
fn kv() -> bool {
    match std::env::var("FERROWARDEN_TEST_BACKEND")
        .unwrap_or_default()
        .as_str()
    {
        "" | "native" => false,
        "kv" => true,
        other => panic!("FERROWARDEN_TEST_BACKEND must be `native` or `kv`, not {other:?}"),
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn base32(s: &str) -> Vec<u8> {
    let (mut out, mut bits, mut have) = (Vec::new(), 0u32, 0u32);
    for c in s.chars().filter(|c| !c.is_whitespace() && *c != '=') {
        let v = match c.to_ascii_uppercase() {
            c @ 'A'..='Z' => c as u32 - 'A' as u32,
            c @ '2'..='7' => c as u32 - '2' as u32 + 26,
            _ => panic!("an approver's secret is not base32"),
        };
        bits = (bits << 5) | v;
        have += 5;
        if have >= 8 {
            have -= 8;
            out.push((bits >> have) as u8);
            bits &= (1 << have) - 1;
        }
    }
    out
}

fn totp(secret: &str, unix: u64) -> String {
    use hmac::{Hmac, KeyInit, Mac};
    let key = base32(secret);
    let mut mac = <Hmac<sha1::Sha1> as KeyInit>::new_from_slice(&key).expect("an HMAC key");
    mac.update(&(unix / TOTP_STEP).to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let n = u32::from_be_bytes([
        digest[offset] & 0x7f,
        digest[offset + 1],
        digest[offset + 2],
        digest[offset + 3],
    ]);
    format!("{:06}", n % 1_000_000)
}

/// The pool, every approver used up to the step `used_up_to`.
fn load_approvers(used_up_to: u64) -> Approvers {
    let var = approvers_var();
    let path = std::env::var(var)
        .unwrap_or_else(|_| panic!("{var} must be set (run scripts/dev-setup again)"));
    let raw = std::fs::read_to_string(&path).unwrap_or_else(|_| {
        panic!("the approvers file named by {var} cannot be read (run scripts/dev-setup again)")
    });
    let mut list = Vec::new();
    for line in raw.lines().map(str::trim).filter(|l| !l.is_empty()) {
        // otpauth://totp/Ferrowarden:NAME?secret=SECRET&issuer=...
        let name = line
            .split_once('?')
            .and_then(|(head, _)| head.rsplit_once(':'))
            .map(|(_, n)| n.to_string())
            .unwrap_or_default();
        let secret = line
            .split_once("secret=")
            .map(|(_, rest)| rest.split('&').next().unwrap_or("").to_string())
            .unwrap_or_default();
        assert!(
            !name.is_empty() && secret.len() >= 16,
            "a malformed line in the approvers file"
        );
        list.push((name, secret));
    }
    assert!(!list.is_empty(), "no approver in the approvers file");
    // A random start, so that two runs one after the other do not take the
    // same approver in the same step.
    let start = (unix_now() as usize).wrapping_mul(2_654_435_761) % list.len();
    Approvers {
        used: vec![used_up_to; list.len()],
        list,
        next: start,
    }
}

/// An approver and a code of it that this process has not used: (name, code).
async fn approver_code() -> (String, String) {
    loop {
        let observed;
        {
            let mut guard = APPROVERS.lock().unwrap();
            let pool = guard
                .as_mut()
                .expect("the approvers are set up by Env::load");
            let step = unix_now() / TOTP_STEP;
            observed = step;
            let len = pool.list.len();
            // This step's code of an approver not used in it, else the next
            // step's (the server takes the codes of the previous, current and
            // next steps, and each approver's step only moves forward).
            for target in [step, step + 1] {
                for k in 0..len {
                    let i = (pool.next + k) % len;
                    if pool.used[i] < target {
                        pool.used[i] = target;
                        pool.next = i + 1;
                        let (name, secret) = &pool.list[i];
                        return (name.clone(), totp(secret, target * TOTP_STEP));
                    }
                }
            }
        }
        let now = unix_now();
        if now / TOTP_STEP == observed {
            let left = (observed + 1) * TOTP_STEP - now;
            tokio::time::sleep(Duration::from_millis(left * 1000 + 500)).await;
        }
    }
}

// ── The harness ───────────────────────────────────────────────────────────────

#[derive(Clone)]
struct Env {
    url: String,
    admin_key: String,
    agent_key: String,
    ssh_host: String,
    client: reqwest::Client,
}

impl Env {
    /// `None` when the integration suite is not switched on: the test returns.
    /// The first call sets the approvers up, which can take up to 60 s (see
    /// `setup_approvers`); nothing is requested before it is done.
    async fn load() -> Option<Self> {
        if std::env::var("FERROWARDEN_INTEGRATION").unwrap_or_default() != "1" {
            return None;
        }
        setup_approvers().await;
        let need = |var: &str| {
            std::env::var(var)
                .unwrap_or_else(|_| panic!("{var} must be set when FERROWARDEN_INTEGRATION=1"))
        };
        let (url_var, key_var, default_url) = if kv() {
            (
                "FERROWARDEN_TEST_KV_URL",
                "FERROWARDEN_TEST_KV_AGENT_KEY",
                "http://localhost:3006",
            )
        } else {
            (
                "FERROWARDEN_TEST_URL",
                "FERROWARDEN_TEST_AGENT_KEY",
                "http://localhost:3000",
            )
        };
        Some(Self {
            url: std::env::var(url_var).unwrap_or_else(|_| default_url.to_string()),
            admin_key: need("FERROWARDEN_TEST_ADMIN_KEY"),
            agent_key: need(key_var),
            ssh_host: std::env::var("FERROWARDEN_TEST_SSH_HOST")
                .unwrap_or_else(|_| "ssh-target".to_string()),
            client: client(),
        })
    }

    async fn admin(&self, method: &str, path: &str, body: Option<Value>) -> (u16, Value) {
        let mut req = self
            .client
            .request(
                reqwest::Method::from_bytes(method.as_bytes()).unwrap(),
                format!("{}{path}", self.url),
            )
            .header("X-Admin-Key", &self.admin_key);
        if let Some(b) = body {
            req = req.json(&b);
        }
        let resp = req.send().await.expect("admin request failed");
        let status = resp.status().as_u16();
        (status, resp.json().await.unwrap_or(Value::Null))
    }

    /// `POST /v1/ssh/exec` as the test agent: (status, body, request id).
    async fn exec(&self, body: &Value) -> (u16, Value, String) {
        let resp = self
            .client
            .post(format!("{}/v1/ssh/exec", self.url))
            .header("X-Agent-Key", &self.agent_key)
            .json(body)
            .send()
            .await
            .expect("exec request failed");
        let status = resp.status().as_u16();
        let id = resp
            .headers()
            .get("x-request-id")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        (status, resp.json().await.unwrap_or(Value::Null), id)
    }

    /// The ed25519 host key line of the SSH target, to pin. Read from the
    /// container with `docker compose exec` (the one trusted way here to ask
    /// the host for its key), or given in `FERROWARDEN_TEST_SSH_HOST_KEY`.
    fn host_key(&self) -> String {
        static KEY: OnceLock<String> = OnceLock::new();
        KEY.get_or_init(|| {
            if let Ok(k) = std::env::var("FERROWARDEN_TEST_SSH_HOST_KEY") {
                return k.trim().to_string();
            }
            let out = Command::new("docker")
                .current_dir(env!("CARGO_MANIFEST_DIR"))
                .args([
                    "compose",
                    "-f",
                    "docker-compose.test.yml",
                    "exec",
                    "-T",
                    "ssh-target",
                    "cat",
                    "/etc/ssh/ssh_host_ed25519_key.pub",
                ])
                .output()
                .expect("docker could not be run");
            assert!(
                out.status.success(),
                "the host key of ssh-target could not be read: is the stack up (scripts/dev-setup.sh)?"
            );
            let line = String::from_utf8(out.stdout).expect("the host key is text");
            let line = line.trim().to_string();
            assert!(line.starts_with("ssh-ed25519 "), "not an ed25519 host key");
            line
        })
        .clone()
    }

    /// A public key that is not the host's: the read key's own public half.
    fn other_key(&self) -> String {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("secrets-test/test_ssh_read_key.pub");
        std::fs::read_to_string(path)
            .expect("secrets-test/test_ssh_read_key.pub (run scripts/dev-setup.sh)")
            .trim()
            .to_string()
    }

    /// Remove every target that holds `user` on the SSH target's host (a host
    /// and user belong to one target), then make `body` (host and port are
    /// filled in).
    async fn make_target(&self, mut body: Value) {
        let user = body["user"].as_str().unwrap().to_string();
        let (status, listed) = self.admin("GET", "/v1/admin/ssh/targets", None).await;
        assert_eq!(status, 200, "listing the targets: {listed}");
        let all = listed
            .as_array()
            .or_else(|| listed["targets"].as_array())
            .expect("the list of targets");
        for t in all {
            if t["host"] == self.ssh_host.as_str() && t["user"] == user.as_str() {
                let name = t["name"].as_str().unwrap();
                let (status, j) = self
                    .admin("DELETE", &format!("/v1/admin/ssh/targets/{name}"), None)
                    .await;
                assert_eq!(status, 200, "removing an earlier target: {j}");
            }
        }
        body["host"] = json!(self.ssh_host);
        body["port"] = json!(22);
        let (status, made) = self
            .admin("POST", "/v1/admin/ssh/targets", Some(body))
            .await;
        assert_eq!(status, 201, "making the target: {made}");
    }

    /// A target on `fwread` (the read key) or `fwwrite` (the write key) that
    /// pins the real host key.
    async fn target(&self, name: &str, write: bool, rules: Value, extra: Value) {
        self.target_with_pin(name, write, rules, extra, &self.host_key())
            .await
    }

    async fn target_with_pin(
        &self,
        name: &str,
        write: bool,
        rules: Value,
        extra: Value,
        pin: &str,
    ) {
        let mut body = json!({
            "name": name,
            "user": if write { WRITE_USER } else { READ_USER },
            "key": if write { WRITE_KEY } else { READ_KEY },
            "host_keys": [pin],
            "rules": rules,
        });
        for (k, v) in extra.as_object().into_iter().flatten() {
            body[k] = v.clone();
        }
        self.make_target(body).await;
    }

    /// The `ssh_exec` event of the request whose response carried `request_id`.
    async fn ssh_event(&self, request_id: &str) -> Value {
        let (status, events) = self.admin("GET", "/v1/admin/audit?limit=300", None).await;
        assert_eq!(status, 200);
        events
            .as_array()
            .expect("the audit is a list")
            .iter()
            .find(|e| {
                e["ferrowarden"]["request_id"] == request_id && e["event"]["action"] == "ssh_exec"
            })
            .cloned()
            .unwrap_or_else(|| panic!("no ssh_exec event for request {request_id}"))
    }

    /// Wait (up to 10 s) for the open approval of an `ssh_exec` on `target`.
    async fn wait_pending(&self, target: &str) -> Value {
        for _ in 0..100 {
            let (status, listed) = self.admin("GET", "/v1/admin/approvals", None).await;
            assert_eq!(status, 200);
            if let Some(p) = listed["pending"].as_array().and_then(|a| {
                a.iter()
                    .find(|p| p["kind"] == "ssh_exec" && p["ssh"]["target"] == target)
            }) {
                return p.clone();
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("no open approval for a command on {target}");
    }

    /// Approve the approval `id` as an approver with a code no earlier call
    /// used. A one-shot takes no `minutes`.
    async fn approve(&self, id: &str) {
        let (name, code) = approver_code().await;
        let (status, j) = self
            .admin(
                "POST",
                &format!("/v1/admin/approvals/{id}/approve"),
                Some(json!({ "approver": name, "code": code })),
            )
            .await;
        assert_eq!(status, 200, "approving: {j}");
    }

    /// `body` through the approval it needs: the request is held, an approver
    /// approves while it waits, and it runs. (If the approver was slower than
    /// the wait, the answer is `approval_pending` and the same request, sent
    /// again, passes on the approval.)
    async fn exec_approved(&self, body: Value) -> (u16, Value, String) {
        let target = body["target"].as_str().unwrap().to_string();
        let sent = {
            let (env, body) = (self.clone(), body.clone());
            tokio::spawn(async move { env.exec(&body).await })
        };
        let pending = self.wait_pending(&target).await;
        self.approve(pending["id"].as_str().expect("an approval id"))
            .await;
        let (status, j, id) = sent.await.unwrap();
        if status == 403 && j["code"] == "approval_pending" {
            return self.exec(&body).await;
        }
        (status, j, id)
    }
}

/// Both run users' files under `SCRATCH` are named from this, so a run of the
/// suite never meets another's.
fn mark_name(test: &str) -> String {
    format!("{test}-{}", unique())
}

// ── Tests ─────────────────────────────────────────────────────────────────────

/// A read rule runs on the read target, with no approval: the exit code, the
/// output and the event are what the command did.
#[tokio::test]
async fn a_read_rule_runs_on_the_read_target_and_the_event_records_it() {
    let Some(env) = Env::load().await else { return };
    let name = format!("e2e-read-{}", unique());
    env.target(
        &name,
        false,
        json!([{ "allow": format!("cat {WORK}/notes.txt"), "kind": "read", "reads": [WORK] }]),
        json!({}),
    )
    .await;

    let (status, j, id) = env
        .exec(&json!({ "target": name, "argv": ["cat", format!("{WORK}/notes.txt")] }))
        .await;
    assert_eq!(status, 200, "{j}");
    assert_eq!(j["exit_code"], 0, "{j}");
    assert_eq!(j["stdout"], "fw-work-line\n");
    assert_eq!(j["stderr"], "");
    assert_eq!(j["truncated"], false);
    assert_eq!(j["timed_out"], false);
    assert_eq!(j["ended_cleanly"], true);

    let e = env.ssh_event(&id).await;
    assert_eq!(e["event"]["outcome"], "success");
    let d = &e["ferrowarden"]["details"];
    assert_eq!(d["target"], name.as_str());
    assert_eq!(d["rule_kind"], "read");
    assert_eq!(d["exit_code"], 0);
    assert_eq!(d["ended_cleanly"], true);
    assert_eq!(d["args"], 1);
    assert!(d["bytes_out"].as_u64().unwrap() > 0, "{d}");
    assert!(d["ssh_kex"].as_str().is_some_and(|k| !k.is_empty()), "{d}");
    // No text of the command or of its output is in the event.
    let text = e.to_string();
    assert!(!text.contains("notes.txt"), "the event names the command");
    assert!(!text.contains("fw-work-line"), "the event holds the output");
}

/// The target of the stdin test: the seeded login `test_ssh_stdin_secret` is
/// bound to `ssh://` and this name, as a credential in stdin must be.
const STDIN_TARGET: &str = "e2e-stdin";

/// A secret that a request puts in `stdin` and that the command prints comes
/// back as `[REDACTED]`, and so does one that the profile puts in the command's
/// environment: the output is scrubbed before it is returned. A credential in
/// stdin must be bound to the target; one in the profile's `env` need not be.
#[tokio::test]
async fn a_vault_secret_in_stdin_or_in_the_profile_env_is_redacted_from_the_output() {
    let Some(env) = Env::load().await else { return };
    let name = STDIN_TARGET;
    env.target(
        name,
        false,
        json!([
            { "allow": "cat", "kind": "read", "stdin": true, "profile": "p" },
            { "allow": "printenv APP_TOKEN", "kind": "read", "profile": "p" },
        ]),
        json!({ "profiles": { "p": {
            "cwd": WORK,
            "env": { "APP_TOKEN": "{{vault:test_bearer}}" },
        } } }),
    )
    .await;
    let stdin_value = seeded_password("test_ssh_stdin_secret");
    let env_value = seeded_password("test_bearer");

    // An item bound to an HTTP host only is never piped into a command.
    let (status, j, _) = env
        .exec(&json!({
            "target": name,
            "argv": ["cat"],
            "stdin": "{{vault:test_api_token}}\n",
        }))
        .await;
    assert_eq!(status, 403, "an unbound stdin item was not refused");
    assert!(j.get("code").is_none(), "the refusal has a code");
    assert!(
        !j.to_string().contains(&seeded_password("test_api_token")),
        "the value came back"
    );

    // `cat` prints what it was given.
    let (status, j, id) = env
        .exec(&json!({
            "target": name,
            "argv": ["cat"],
            "stdin": "{{vault:test_ssh_stdin_secret}}\n",
        }))
        .await;
    // No response in a message here: if the scrub failed, it holds the value.
    assert_eq!(status, 200, "the run failed");
    assert!(j["exit_code"] == 0, "the program did not exit 0");
    assert!(
        j["stdout"] == "[REDACTED]\n",
        "stdout is not the redacted value"
    );
    assert!(!j.to_string().contains(&stdin_value), "the value came back");

    // `printenv` prints the profile's variable.
    let (status, j2, id2) = env
        .exec(&json!({ "target": name, "argv": ["printenv", "APP_TOKEN"] }))
        .await;
    assert_eq!(status, 200, "the run failed");
    assert!(
        j2["stdout"] == "[REDACTED]\n",
        "stdout is not the redacted value"
    );
    assert!(!j2.to_string().contains(&env_value), "the value came back");

    // Neither value is in the events, and the first names its credentials.
    for rid in [&id, &id2] {
        let e = env.ssh_event(rid).await;
        let text = e.to_string();
        assert!(!text.contains(&stdin_value) && !text.contains(&env_value));
    }
    let e = env.ssh_event(&id).await;
    let creds = e["ferrowarden"]["credentials"].to_string();
    assert!(creds.contains("test_ssh_stdin_secret") && creds.contains("test_bearer"));
}

/// A write rule on the write target is held for an approver, runs after the
/// approver's code, and the approval is used up by that one run.
#[tokio::test]
async fn a_write_rule_is_held_runs_after_an_approvers_code_and_only_once() {
    let Some(env) = Env::load().await else { return };
    let name = format!("e2e-write-{}", unique());
    env.target(&name, true, json!([{ "allow": "fw-mark *" }]), json!({}))
        .await;
    let mark = mark_name("once");
    let request = json!({ "target": name, "argv": ["fw-mark", mark] });

    // Held: nobody decided in time, and nothing ran.
    let (status, j, id) = env.exec(&request).await;
    assert_eq!(
        (status, j["code"].as_str()),
        (403, Some("approval_pending")),
        "{j}"
    );
    let e = env.ssh_event(&id).await;
    assert_eq!(e["ferrowarden"]["details"]["write_rule"], true);
    assert_eq!(e["ferrowarden"]["details"]["approval_result"], "pending");
    assert!(e["ferrowarden"]["details"].get("exit_code").is_none());

    // The approver sees the command; with a code it is approved, and the same
    // request, sent again, runs (the file now holds one line).
    let pending = env.wait_pending(&name).await;
    assert_eq!(pending["one_shot"], true);
    // The argument list starts with the program.
    assert_eq!(pending["ssh"]["argv"]["args"][1], mark.as_str());
    env.approve(pending["id"].as_str().unwrap()).await;
    let (status, j, id) = env.exec(&request).await;
    assert_eq!(status, 200, "{j}");
    assert_eq!(j["stdout"], "1\n");
    let e = env.ssh_event(&id).await;
    assert_eq!(e["ferrowarden"]["details"]["approval_result"], "one_shot");
    assert_eq!(e["ferrowarden"]["details"]["exit_code"], 0);

    // Used up: the next request asks again, and nothing ran meanwhile.
    let (status, j, _) = env.exec(&request).await;
    assert_eq!(
        (status, j["code"].as_str()),
        (403, Some("approval_pending")),
        "{j}"
    );

    // Approved again (while the request waits this time): it runs once more,
    // so the file holds two lines, not three.
    let (status, j, _) = env.exec_approved(request.clone()).await;
    assert_eq!(status, 200, "{j}");
    assert_eq!(j["stdout"], "2\n");
}

/// A host key that is not pinned is refused: `502` `ssh_failed`, and nothing
/// ran (the connection never got to the login).
#[tokio::test]
async fn a_host_key_that_is_not_pinned_fails_closed() {
    let Some(env) = Env::load().await else { return };
    let name = format!("e2e-badpin-{}", unique());
    env.target_with_pin(
        &name,
        false,
        json!([{ "allow": "ls **", "kind": "read", "reads": [WORK] }]),
        json!({}),
        &env.other_key(),
    )
    .await;
    let (status, j, id) = env
        .exec(&json!({ "target": name, "argv": ["ls", WORK] }))
        .await;
    assert_eq!(
        (status, j["code"].as_str()),
        (502, Some("ssh_failed")),
        "{j}"
    );
    assert!(j.get("stdout").is_none(), "{j}");
    let e = env.ssh_event(&id).await;
    assert_eq!(e["event"]["outcome"], "failure");
    assert!(
        e["ferrowarden"]["details"].get("exit_code").is_none(),
        "a command ran"
    );
}

/// Landlock: a read run cannot write outside its private directory, and the
/// same command on the write target can. A file the write run made is seen by
/// a later read run, and the one the read run tried to make is not there.
#[tokio::test]
async fn a_read_run_cannot_write_outside_its_directory_and_a_write_run_can() {
    let Some(env) = Env::load().await else { return };
    let read = format!("e2e-land-ro-{}", unique());
    let write = format!("e2e-land-rw-{}", unique());
    env.target(
        &read,
        false,
        json!([
            { "allow": "touch **", "kind": "read", "reads": [WORK] },
            { "allow": "ls **", "kind": "read", "reads": [WORK] },
        ]),
        json!({}),
    )
    .await;
    env.target(&write, true, json!([{ "allow": "touch **" }]), json!({}))
        .await;
    let denied = format!("{SCRATCH}/{}", mark_name("denied"));
    let made = format!("{SCRATCH}/{}", mark_name("made"));

    let (status, j, _) = env
        .exec(&json!({ "target": read, "argv": ["touch", denied] }))
        .await;
    assert_eq!(status, 200, "{j}");
    assert_eq!(
        j["exit_code"], 1,
        "the read run wrote outside its directory: {j}"
    );
    assert!(
        j["stderr"].as_str().unwrap().contains("Permission denied"),
        "{j}"
    );

    let (status, j, _) = env
        .exec_approved(json!({ "target": write, "argv": ["touch", made] }))
        .await;
    assert_eq!(status, 200, "{j}");
    assert_eq!(j["exit_code"], 0, "{j}");

    let (status, j, _) = env
        .exec(&json!({ "target": read, "argv": ["ls", SCRATCH] }))
        .await;
    assert_eq!(status, 200, "{j}");
    let listing = j["stdout"].as_str().unwrap();
    assert!(listing.contains(made.rsplit('/').next().unwrap()), "{j}");
    assert!(!listing.contains(denied.rsplit('/').next().unwrap()), "{j}");
}

/// #145: a run's program cannot signal its wrapper or the `sshd` process that
/// serves the login (so it cannot stop or kill what enforces its deadline),
/// on the read target or the write target, and it can still end a child of
/// its own. `fw-signal` uses signal 0, which only checks permission.
#[tokio::test]
async fn no_run_can_signal_its_wrapper_or_sshd() {
    let Some(env) = Env::load().await else { return };
    let read = format!("e2e-sig-ro-{}", unique());
    let write = format!("e2e-sig-rw-{}", unique());
    env.target(
        &read,
        false,
        json!([{ "allow": "fw-signal", "kind": "read", "reads": [WORK] }]),
        json!({}),
    )
    .await;
    env.target(&write, true, json!([{ "allow": "fw-signal" }]), json!({}))
        .await;
    let expected = "wrapper=refused\nsshd=refused\nown=143\n";

    let (status, j, _) = env
        .exec(&json!({ "target": read, "argv": ["fw-signal"] }))
        .await;
    assert_eq!(status, 200, "{j}");
    assert_eq!(j["stdout"], expected, "the read run: {j}");

    let (status, j, _) = env
        .exec_approved(json!({ "target": write, "argv": ["fw-signal"] }))
        .await;
    assert_eq!(status, 200, "{j}");
    assert_eq!(j["stdout"], expected, "the write run: {j}");
}

/// A run's program cannot change the limits or the scheduling of its wrapper or
/// of the `sshd` process that serves the login, on the read target or the write
/// target (lowering the wrapper's `RLIMIT_CPU` would have the kernel kill it),
/// and it can still change its own. `fw-limits` asks for changes that would do
/// no harm if they were made.
#[tokio::test]
async fn no_run_can_change_the_limits_or_scheduling_of_its_wrapper_or_sshd() {
    let Some(env) = Env::load().await else { return };
    let read = format!("e2e-lim-ro-{}", unique());
    let write = format!("e2e-lim-rw-{}", unique());
    env.target(
        &read,
        false,
        json!([{ "allow": "fw-limits", "kind": "read", "reads": [WORK] }]),
        json!({}),
    )
    .await;
    env.target(&write, true, json!([{ "allow": "fw-limits" }]), json!({}))
        .await;
    let expected = "wrapper=refused\nsshd=refused\nown=changed\n";

    let (status, j, _) = env
        .exec(&json!({ "target": read, "argv": ["fw-limits"] }))
        .await;
    assert_eq!(status, 200, "{j}");
    assert_eq!(j["stdout"], expected, "the read run: {j}");

    let (status, j, _) = env
        .exec_approved(json!({ "target": write, "argv": ["fw-limits"] }))
        .await;
    assert_eq!(status, 200, "{j}");
    assert_eq!(j["stdout"], expected, "the write run: {j}");
}

/// The protected path of a target is a path that its run user cannot open:
/// the setup of the host (root, mode 0600) lets runs through and the file's
/// content stays out of the output, while a protected path the user can open
/// makes the wrapper refuse the run.
#[tokio::test]
async fn a_protected_path_the_run_user_cannot_open_lets_runs_through_and_one_it_can_open_refuses() {
    let Some(env) = Env::load().await else { return };

    // The file is root's, mode 0600: a recursive search finds the readable
    // file next to it and not the protected one.
    let name = format!("e2e-prot-{}", unique());
    env.target(
        &name,
        false,
        json!([
            { "allow": "grep -r -s -h fw- /srv/protected/app", "kind": "read",
              "reads": ["/srv/protected/app"] },
        ]),
        json!({ "protected_paths": ["/srv/protected/app/.env"] }),
    )
    .await;
    let (status, j, _) = env
        .exec(&json!({
            "target": name,
            "argv": ["grep", "-r", "-s", "-h", "fw-", "/srv/protected/app"],
        }))
        .await;
    assert_eq!(status, 200, "{j}");
    let out = j["stdout"].as_str().unwrap();
    assert!(out.contains("fw-readable-line"), "{j}");
    assert!(
        !out.contains("fw-protected-line"),
        "the protected file was read"
    );

    // A protected path that the run user can open: the host is not prepared.
    let open = format!("e2e-open-{}", unique());
    env.target(
        &open,
        false,
        json!([{ "allow": "ls **", "kind": "read", "reads": [WORK] }]),
        json!({ "protected_paths": ["/srv/protected/open/.env"] }),
    )
    .await;
    let (status, j, id) = env
        .exec(&json!({ "target": open, "argv": ["ls", WORK] }))
        .await;
    assert_eq!(
        (status, j["code"].as_str(), j["reason"].as_str()),
        (502, Some("ssh_refused"), Some("host_not_prepared")),
        "{j}"
    );
    let e = env.ssh_event(&id).await;
    assert_eq!(e["event"]["outcome"], "failure");
    assert!(e["ferrowarden"]["details"].get("exit_code").is_none());
}

/// A plan and its apply: a `makes_bind_file` rule on the read target records
/// the plan; the `bind_file` rule on the write target is held, the approver
/// sees the plan, and the apply, run after the approval, is given the file the
/// approval covered.
#[tokio::test]
async fn a_plan_made_on_the_read_target_is_applied_on_the_write_target_after_approval() {
    let Some(env) = Env::load().await else { return };
    let read = format!("e2e-plan-ro-{}", unique());
    let write = format!("e2e-plan-rw-{}", unique());
    env.target(
        &read,
        false,
        json!([{
            "allow": format!("fw-plan -out={PLAN_PATH}"),
            "kind": "read",
            "reads": [WORK],
            "makes_bind_file": PLAN_PATH,
        }]),
        json!({}),
    )
    .await;
    env.target(
        &write,
        true,
        json!([{ "allow": format!("fw-apply {PLAN_PATH}"), "bind_file": PLAN_PATH }]),
        json!({}),
    )
    .await;

    // The plan: the run records the hash of the file it made.
    let (status, j, id) = env
        .exec(&json!({ "target": read, "argv": ["fw-plan", format!("-out={PLAN_PATH}")] }))
        .await;
    assert_eq!(status, 200, "{j}");
    assert_eq!(j["exit_code"], 0, "{j}");
    let hash = j["bind_file_sha384"].as_str().expect("the plan's hash");
    assert_eq!(hash.len(), 96, "{j}");
    let plan_id = j["stdout"]
        .as_str()
        .unwrap()
        .trim()
        .strip_prefix("plan id ")
        .expect("the plan's id")
        .to_string();
    // The run that makes the plan is not bound to one: its event has no hash.
    let e = env.ssh_event(&id).await;
    assert!(e["ferrowarden"]["details"]
        .get("bind_file_sha384")
        .is_none());

    // The apply is held, and the approver is shown the plan.
    let apply = json!({ "target": write, "argv": ["fw-apply", PLAN_PATH] });
    let (status, j, _) = env.exec(&apply).await;
    assert_eq!(
        (status, j["code"].as_str()),
        (403, Some("approval_pending")),
        "{j}"
    );
    let pending = env.wait_pending(&write).await;
    assert_eq!(pending["one_shot"], true);
    let shown = &pending["ssh"]["plan"];
    assert_eq!(shown["path"], PLAN_PATH);
    assert_eq!(shown["sha384"], hash);
    assert_eq!(shown["made_by"], read.as_str());
    assert!(shown["output"]["text"].as_str().unwrap().contains(&plan_id));

    // Approved, it runs and sees the file the approval covered.
    env.approve(pending["id"].as_str().unwrap()).await;
    let (status, j, id) = env.exec(&apply).await;
    assert_eq!(status, 200, "{j}");
    assert_eq!(j["exit_code"], 0, "{j}");
    assert_eq!(j["stdout"], format!("applying plan {plan_id}\n"));
    let e = env.ssh_event(&id).await;
    assert_eq!(e["ferrowarden"]["details"]["bind_file_sha384"], hash);
    assert_eq!(e["ferrowarden"]["details"]["approval_result"], "one_shot");
}

/// A write rule on a target whose key is the read key is refused before anybody
/// is asked: the target needs a write key.
#[tokio::test]
async fn a_write_rule_on_a_target_with_the_read_key_needs_a_write_key() {
    let Some(env) = Env::load().await else { return };
    let name = format!("e2e-mismatch-{}", unique());
    // The write user's account, the read key: the configuration that cannot run.
    env.make_target(json!({
        "name": name,
        "user": WRITE_USER,
        "key": READ_KEY,
        "host_keys": [env.host_key()],
        "rules": [{ "allow": "fw-mark *" }],
    }))
    .await;
    let (status, j, id) = env
        .exec(&json!({ "target": name, "argv": ["fw-mark", mark_name("mismatch")] }))
        .await;
    assert_eq!(
        (status, j["code"].as_str()),
        (409, Some("ssh_rule_needs_write_key")),
        "{j}"
    );
    let e = env.ssh_event(&id).await;
    assert!(e["ferrowarden"]["details"].get("exit_code").is_none());
    // Nobody was asked.
    let (_, listed) = env.admin("GET", "/v1/admin/approvals", None).await;
    assert!(
        !listed["pending"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["ssh"]["target"] == name.as_str()),
        "an approval was opened"
    );
}

// ── write-file (#18) ──────────────────────────────────────────────────────────

/// The target the write-file tests use: the seeded login `test_ssh_file_secret`
/// is bound to `ssh://` and this name. The installer of the host
/// (docker/ssh-target.Dockerfile) allows `/srv/fw-write` (root, 0600) and
/// `/srv/fw-write-group` (root:fwsvc, 0640), and its `install.conf` names the
/// host `ssh-target`, which is the ticket's target.
const FILE_TARGET: &str = "e2e-write-file";
const FILE_DIR: &str = "/srv/fw-write";
const FILE_GROUP_DIR: &str = "/srv/fw-write-group";

impl Env {
    /// The write target of the write-file tests, with the host's two write
    /// paths and a rule that could name a written file.
    async fn file_target(&self) {
        self.target(
            FILE_TARGET,
            true,
            json!([{ "allow": "cat *" }]),
            json!({ "write_paths": [
                { "path": FILE_DIR },
                { "path": FILE_GROUP_DIR, "group": "fwsvc" },
            ] }),
        )
        .await;
    }

    /// `POST /v1/ssh/write-file` as the test agent.
    async fn write_file(&self, body: &Value) -> (u16, Value, String) {
        let resp = self
            .client
            .post(format!("{}/v1/ssh/write-file", self.url))
            .header("X-Agent-Key", &self.agent_key)
            .json(body)
            .send()
            .await
            .expect("write-file request failed");
        let status = resp.status().as_u16();
        let id = resp
            .headers()
            .get("x-request-id")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        (status, resp.json().await.unwrap_or(Value::Null), id)
    }

    /// `write_file` through the approval it always needs (see `exec_approved`).
    async fn write_file_approved(&self, body: Value) -> (u16, Value, String) {
        let target = body["target"].as_str().unwrap().to_string();
        let sent = {
            let (env, body) = (self.clone(), body.clone());
            tokio::spawn(async move { env.write_file(&body).await })
        };
        let pending = self.wait_pending(&target).await;
        assert_eq!(pending["one_shot"], true);
        assert!(
            !pending["ssh"]["write_file"].is_null(),
            "not a file approval"
        );
        self.approve(pending["id"].as_str().expect("an approval id"))
            .await;
        let (status, j, id) = sent.await.unwrap();
        if status == 403 && j["code"] == "approval_pending" {
            return self.write_file(&body).await;
        }
        (status, j, id)
    }

    /// The event of a `write-file` request.
    async fn file_event(&self, request_id: &str) -> Value {
        let (status, events) = self.admin("GET", "/v1/admin/audit?limit=300", None).await;
        assert_eq!(status, 200);
        events
            .as_array()
            .expect("the audit is a list")
            .iter()
            .find(|e| {
                e["ferrowarden"]["request_id"] == request_id
                    && e["event"]["action"] == "ssh_write_file"
            })
            .cloned()
            .unwrap_or_else(|| panic!("no ssh_write_file event for request {request_id}"))
    }
}

/// What `docker compose exec ssh-target` prints for `args` (root, no tty).
fn on_host(args: &[&str]) -> (bool, Vec<u8>) {
    let out = Command::new("docker")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args([
            "compose",
            "-f",
            "docker-compose.test.yml",
            "exec",
            "-T",
            "ssh-target",
        ])
        .args(args)
        .output()
        .expect("docker could not be run");
    (out.status.success(), out.stdout)
}

/// A file is written from a signed ticket by the real installer: the value in
/// place, root-owned, mode 0600 (0640 and the group for the group directory);
/// the answer and the event never hold the value; the path is protected from
/// every command afterwards; and a credential that is not bound to the target
/// is refused before anybody is asked.
#[tokio::test]
async fn a_file_is_written_by_the_installer_with_the_value_and_is_protected_after() {
    let Some(env) = Env::load().await else { return };
    env.file_target().await;
    let value = seeded_password("test_ssh_file_secret");
    let template = format!(
        "DB_PASSWORD={{{{vault:test_ssh_file_secret}}}}\n# {}\n",
        unique()
    );

    // Not bound to this target: refused, nobody asked, nothing on the host.
    let refused_path = format!("{FILE_DIR}/unbound-{}", unique());
    let (status, j, _) = env
        .write_file(&json!({
            "target": FILE_TARGET,
            "path": refused_path,
            "content": "{{vault:test_bearer}}",
        }))
        .await;
    assert_eq!(status, 403, "{j}");
    assert!(!j.to_string().contains(&seeded_password("test_bearer")));
    let (_, listed) = env.admin("GET", "/v1/admin/approvals", None).await;
    assert!(
        !listed["pending"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["ssh"]["target"] == FILE_TARGET),
        "an approval was opened"
    );
    assert!(
        !on_host(&["test", "-e", &refused_path]).0,
        "a file was made"
    );

    // Asked first, then written; the same request does not run again
    // unasked.
    let plain = format!("{FILE_DIR}/app-{}.env", unique());
    let body = json!({ "target": FILE_TARGET, "path": plain, "content": template });
    let (status, j, _) = env.write_file(&body).await;
    assert_eq!(
        (status, j["code"].as_str()),
        (403, Some("approval_pending")),
        "{j}"
    );
    let (status, j, id) = env.write_file_approved(body.clone()).await;
    assert_eq!(status, 200, "the write failed: {}", j["code"]);
    assert_eq!(j["written"], true);
    assert_eq!(j["path"], plain.as_str());
    assert!(!j.to_string().contains(&value), "the value came back");
    let (ok, content) = on_host(&["cat", &plain]);
    assert!(ok, "the file is not there");
    let expected = template.replace("{{vault:test_ssh_file_secret}}", &value);
    assert!(
        content == expected.as_bytes(),
        "the content is not the template with the value"
    );
    assert_eq!(j["bytes"], expected.len());
    let (_, stat) = on_host(&["stat", "-c", "%a %U %G", &plain]);
    assert_eq!(String::from_utf8_lossy(&stat).trim(), "600 root root");

    let e = env.file_event(&id).await;
    assert!(!e.to_string().contains(&value), "the value is in the event");
    assert_eq!(e["event"]["outcome"], "success");
    assert_eq!(e["ferrowarden"]["details"]["path"], plain.as_str());
    assert_eq!(e["ferrowarden"]["details"]["mode"], "0600");
    assert_eq!(e["ferrowarden"]["details"]["size"], expected.len());

    // Under the group directory: 0640 and the group.
    let grouped = format!("{FILE_GROUP_DIR}/svc-{}.env", unique());
    let (status, j, _) = env
        .write_file_approved(json!({
            "target": FILE_TARGET,
            "path": grouped,
            "content": "{{vault:test_ssh_file_secret}}",
        }))
        .await;
    assert_eq!(status, 200, "the write failed: {}", j["code"]);
    let (_, stat) = on_host(&["stat", "-c", "%a %U %G", &grouped]);
    assert_eq!(String::from_utf8_lossy(&stat).trim(), "640 root fwsvc");

    // Outside the write paths: refused, nothing on the host.
    let outside = "/srv/scratch/not-allowed";
    let (status, j, _) = env
        .write_file(&json!({ "target": FILE_TARGET, "path": outside, "content": "x" }))
        .await;
    assert_eq!(
        (status, j["code"].as_str()),
        (403, Some("ssh_write_not_allowed")),
        "{j}"
    );
    assert!(!on_host(&["test", "-e", outside]).0, "a file was made");

    // The written path is protected: a command that names it is refused (before anybody is asked), and
    // one that names another file of the directory is not.
    let (status, j, _) = env
        .exec(&json!({ "target": FILE_TARGET, "argv": ["cat", plain] }))
        .await;
    assert_eq!(
        (status, j["code"].as_str()),
        (403, Some("ssh_path_protected")),
        "{j}"
    );

    // Scrubbed after: a read run on the read target of the same host, which
    // never names the credential, prints a value it was handed as a literal
    // (so the program can leak it however it learned it), and the answer has
    // it redacted: every value written to a file of the host is scrubbed from
    // every run there.
    let reader = format!("e2e-scrub-{}", unique());
    env.target(
        &reader,
        false,
        json!([{ "allow": "cat", "kind": "read", "stdin": true, "profile": "p" }]),
        json!({ "profiles": { "p": { "cwd": WORK } } }),
    )
    .await;
    let (status, j, id) = env
        .exec(&json!({ "target": reader, "argv": ["cat"], "stdin": format!("{value}\n") }))
        .await;
    // No response in a message here: if the scrub failed, it holds the value.
    assert_eq!(status, 200, "the run failed");
    assert!(
        j["stdout"] == "[REDACTED]\n",
        "stdout is not the redacted value"
    );
    assert!(!j.to_string().contains(&value), "the value came back");
    let e = env.ssh_event(&id).await;
    assert!(!e.to_string().contains(&value), "the value is in the event");
    assert!(
        e["ferrowarden"]["details"]["written_scrubbed"]
            .as_u64()
            .is_some_and(|n| n >= 1),
        "the event does not count the written credential"
    );
}

// ── Gaps found in the suite ───────────────────────────────────────────────────

/// A file that `write-file` wrote cannot be read back by the agent through a
/// read rule of another target on the same host: the request is refused
/// `ssh_path_protected` before anything is sent, and nothing in the answer or
/// the event has the value.
#[tokio::test]
async fn a_written_file_cannot_be_read_back_through_a_read_rule_of_another_target() {
    let Some(env) = Env::load().await else { return };
    env.file_target().await;
    let value = seeded_password("test_ssh_file_secret");
    let path = format!("{FILE_DIR}/readback-{}.env", unique());
    let (status, j, _) = env
        .write_file_approved(json!({
            "target": FILE_TARGET,
            "path": path,
            "content": "{{vault:test_ssh_file_secret}}\n",
        }))
        .await;
    assert_eq!(status, 200, "the write failed: {}", j["code"]);

    let reader = format!("e2e-readback-{}", unique());
    env.target(
        &reader,
        false,
        json!([{ "allow": "cat **", "kind": "read", "reads": [FILE_DIR] }]),
        json!({}),
    )
    .await;
    let (status, j, id) = env
        .exec(&json!({ "target": reader, "argv": ["cat", path] }))
        .await;
    assert_eq!(
        (status, j["code"].as_str()),
        (403, Some("ssh_path_protected")),
        "the read of the written file was not refused"
    );
    assert!(j.get("stdout").is_none(), "the run has an output");
    assert!(!j.to_string().contains(&value), "the value came back");
    let e = env.ssh_event(&id).await;
    assert_eq!(e["event"]["outcome"], "failure");
    assert!(
        e["ferrowarden"]["details"].get("exit_code").is_none(),
        "a command ran"
    );
    assert!(!e.to_string().contains(&value), "the value is in the event");
    // Nothing was asked either.
    let (_, listed) = env.admin("GET", "/v1/admin/approvals", None).await;
    assert!(
        !listed["pending"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["ssh"]["target"] == reader.as_str()),
        "an approval was opened"
    );
}

// ── ferrowarden-compose (#98) ─────────────────────────────────────────────────

/// The target the registration on the host names (docker/ssh-target.Dockerfile).
const COMPOSE_TARGET: &str = "e2e-compose";

impl Env {
    /// Wait until the target's host has the protected paths as they are now.
    async fn rechecked(&self) {
        let mut last = Value::Null;
        for _ in 0..60 {
            let (status, j) = self.admin("GET", "/v1/admin/ssh/targets", None).await;
            assert_eq!(status, 200, "{j}");
            let all = j.as_array().expect("the list of targets");
            let t = all.iter().find(|t| t["name"] == COMPOSE_TARGET);
            last = t.expect("the target")["compose_recheck"].clone();
            if last["state"] == "done" {
                return;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        panic!("no recheck went through: {last}");
    }
}

/// The whole way of a Compose call, with the real wrapper, `sudo` and helper:
/// the host gets the protected paths by itself, and again when they change;
/// an approved `up` is signed, reaches the helper and is answered by it. The
/// host has no Docker, so the helper's answer is that it cannot run Compose,
/// which it finds only after it took the ticket and the list.
#[tokio::test]
async fn the_compose_helper_gets_the_protected_paths_and_an_approved_call() {
    let Some(env) = Env::load().await else { return };
    let path = |n: u8| format!("/srv/protected/compose-{n}-{}", unique());
    let (first, second) = (path(1), path(2));
    env.target(
        COMPOSE_TARGET,
        true,
        json!([
            { "allow": "ferrowarden-compose app up" },
            { "allow": "ferrowarden-compose other up" },
            { "allow": "ferrowarden-compose app status" },
            { "allow": "ferrowarden-compose elsewhere status" },
        ]),
        json!({ "protected_paths": [first] }),
    )
    .await;
    env.rechecked().await;
    let held = || {
        let (ok, out) = on_host(&["sh", "-c", "cat /var/lib/ferrowarden-compose/lists/*"]);
        assert!(ok, "the helper keeps no list");
        String::from_utf8_lossy(&out).into_owned()
    };
    assert!(held().contains(&first), "the host does not have the path");

    let (status, j) = env
        .admin(
            "PATCH",
            &format!("/v1/admin/ssh/targets/{COMPOSE_TARGET}"),
            Some(json!({ "protected_paths": [second] })),
        )
        .await;
    assert_eq!(status, 200, "{j}");
    env.rechecked().await;
    let list = held();
    assert!(list.contains(&second) && !list.contains(&first), "{list}");

    // The agent's call, approved: the helper itself answers.
    for (project, answer) in [("app", "compose_unusable"), ("other", "not_registered")] {
        let (status, j, id) = env
            .exec_approved(json!({
                "target": COMPOSE_TARGET,
                "argv": ["ferrowarden-compose", project, "up"],
            }))
            .await;
        assert_eq!(status, 200, "{j}");
        assert_eq!(j["stdout"], format!("refused {answer}\n"), "{j}");
        assert_eq!(j["exit_code"], 1, "{j}");
        let e = env.ssh_event(&id).await;
        let d = &e["ferrowarden"]["details"];
        assert_eq!(d["compose_project"], project);
        assert_eq!(d["compose_action"], "up");
        assert_eq!(d["compose_result"], answer);
    }

    // A `status` has a ticket of its own, for this target: the helper gets
    // as far as Docker for the project registered for it, and refuses one
    // registered for another target only (docker/ssh-target.Dockerfile).
    for (project, answer) in [("app", "docker_unavailable"), ("elsewhere", "wrong_target")] {
        let (status, j, _) = env
            .exec_approved(json!({
                "target": COMPOSE_TARGET,
                "argv": ["ferrowarden-compose", project, "status"],
            }))
            .await;
        assert_eq!(status, 200, "{j}");
        assert_eq!(j["stdout"], format!("refused {answer}\n"), "{j}");
        assert_eq!(j["exit_code"], 1, "{j}");
    }

    // Any other words are no rule's, the helper's own `--recheck` included.
    let (status, j, _) = env
        .exec(&json!({
            "target": COMPOSE_TARGET,
            "argv": ["ferrowarden-compose", "--recheck"],
        }))
        .await;
    assert_eq!(
        (status, j["code"].as_str()),
        (403, Some("ssh_no_rule")),
        "{j}"
    );
}

// ── ferrowarden-read (#106) ───────────────────────────────────────────────────

/// The target the reads on the host name (docker/ssh-target.Dockerfile).
const ROOT_READ_TARGET: &str = "e2e-root-read";
/// Where the files are that only root can read.
const ROOT_READ_LOGS: &str = "/var/log/fw-root-read";

impl Env {
    async fn root_read_target(&self) {
        self.target(
            ROOT_READ_TARGET,
            false,
            json!([
                { "allow": "ferrowarden-read app-log *", "kind": "read" },
                { "allow": "ferrowarden-read kept-log", "kind": "read" },
                { "allow": "ferrowarden-read slow", "kind": "read" },
                { "allow": "ferrowarden-read nowhere", "kind": "read" },
            ]),
            json!({ "protected_paths": [format!("{ROOT_READ_LOGS}/kept.log")] }),
        )
        .await;
    }
}

/// What a shell script of the read user prints on the host.
fn as_read_user(script: &str) -> String {
    let (_, out) = on_host(&[
        "setpriv",
        "--reuid",
        READ_USER,
        "--regid",
        READ_USER,
        "--init-groups",
        "bash",
        "-c",
        script,
    ]);
    String::from_utf8_lossy(&out).into_owned()
}

/// The whole way of a root read, with the real wrapper, `sudo` and helper: a
/// log that the run user cannot open is read by the name root gave it, with a
/// choice root offers, and nothing else is.
#[tokio::test]
async fn a_root_read_gives_the_log_root_named_and_nothing_else() {
    let Some(env) = Env::load().await else { return };
    env.root_read_target().await;
    let own = as_read_user(&format!("cat {ROOT_READ_LOGS}/app.log; echo $?"));
    assert_eq!(own, "1\n", "the run user can read the log by itself");

    let argv = json!(["ferrowarden-read", "app-log", "2"]);
    let (status, j, id) = env
        .exec(&json!({ "target": ROOT_READ_TARGET, "argv": argv }))
        .await;
    assert_eq!(status, 200, "{j}");
    assert_eq!(j["stdout"], "root-log-line-2\nroot-log-line-3\n", "{j}");
    assert_eq!((&j["exit_code"], &j["stderr"]), (&json!(0), &json!("")));
    let e = env.ssh_event(&id).await;
    let d = &e["ferrowarden"]["details"];
    assert_eq!(d["read_name"], "app-log");
    assert_eq!(d["read_result"], "ok");
    let (ok, hash) = on_host(&["sha384sum", "/etc/ferrowarden-exec/reads/app-log.conf"]);
    assert!(ok);
    let hash = String::from_utf8_lossy(&hash);
    assert_eq!(
        d["read_definition_sha384"].as_str(),
        hash.split_whitespace().next(),
        "the event names the definition that ran"
    );

    for (words, reason) in [
        // A choice root does not offer, a file the operator protects, and a
        // read root has not defined.
        (&["app-log", "3"][..], "choice_not_offered"),
        (&["kept-log"], "file_protected"),
        (&["nowhere"], "not_defined"),
    ] {
        let argv: Vec<&str> = [&["ferrowarden-read"], words].concat();
        let (status, j, id) = env
            .exec(&json!({ "target": ROOT_READ_TARGET, "argv": argv }))
            .await;
        assert_eq!(
            (status, j["code"].as_str()),
            (409, Some("ssh_read_refused")),
            "{words:?}: {j}"
        );
        let e = env.ssh_event(&id).await;
        assert_eq!(e["ferrowarden"]["details"]["read_result"], reason);
    }
}

/// During a call, the wrapper holds the ticket and the output of the command.
/// A process of the same run user can see neither: it cannot look at the
/// descriptors or the environment of any process of the call.
#[tokio::test]
async fn a_process_of_the_run_user_cannot_look_into_a_root_read() {
    let Some(env) = Env::load().await else { return };
    env.root_read_target().await;
    let call = json!({
        "target": ROOT_READ_TARGET,
        "argv": ["ferrowarden-read", "slow"],
        "timeout_secs": 8,
    });
    let look = async {
        let names = "for p in /proc/[0-9]*; do cat $p/comm 2>/dev/null; done";
        for _ in 0..60 {
            let (_, out) = on_host(&["bash", "-c", names]);
            if String::from_utf8_lossy(&out).lines().any(|l| l == "sleep") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        // Every process whose descriptors or environment this user can read,
        // beside one of its own to show that it would see them. After them,
        // the names of all that still run: the processes of the call must be
        // among those, or there was nothing to look at.
        let looked = as_read_user(
            "sleep 5 & own=$!; for p in /proc/[0-9]*; do \
             if ls $p/fd/0 >/dev/null 2>&1 || head -c 1 $p/environ >/dev/null 2>&1; then \
             [ ${p#/proc/} = $own ] && echo own || cat $p/comm 2>/dev/null; fi; done; \
             kill $own; wait $own 2>/dev/null; echo == running; \
             for p in /proc/[0-9]*; do cat $p/comm 2>/dev/null; done; echo == end",
        );
        let (open, rest) = looked.split_once("== running\n").unwrap_or_default();
        assert!(rest.ends_with("== end\n"), "the look was cut off: {looked}");
        (rest.to_owned(), open.to_owned())
    };
    let ((status, j, _), (seen, open)) = tokio::join!(env.exec(&call), look);
    for process in ["ferrowarden-exe", "sudo", "ferrowarden-rea", "sleep"] {
        assert!(
            seen.lines().any(|l| l == process),
            "{process} was not running: {seen}"
        );
        assert!(
            !open.lines().any(|l| l == process),
            "{process} is open to its user: {open}"
        );
    }
    assert!(open.lines().any(|l| l == "own"), "nothing was seen: {open}");

    // Its time was up: the call says so, and nothing of it is left.
    assert_eq!(status, 200, "{j}");
    assert_eq!(j["timed_out"], true, "{j}");
    let (ok, left) = on_host(&[
        "bash",
        "-c",
        "for p in /proc/[0-9]*; do cat $p/comm 2>/dev/null; done; echo == end",
    ]);
    let left = String::from_utf8_lossy(&left).into_owned();
    assert!(
        ok && left.contains("sshd") && left.ends_with("== end\n"),
        "{left}"
    );
    assert!(!left.contains("ferrowarden-rea"), "{left}");
}

/// An argument is an argument: shell syntax in it is text. `echo` prints it
/// back verbatim on a read target and on a write target, and the files its
/// redirections name were never made.
#[tokio::test]
async fn shell_syntax_in_an_argument_stays_literal_on_both_targets() {
    let Some(env) = Env::load().await else { return };
    let read = format!("e2e-meta-ro-{}", unique());
    let write = format!("e2e-meta-rw-{}", unique());
    env.target(
        &read,
        false,
        json!([{ "allow": "echo *", "kind": "read", "reads": [WORK] }]),
        json!({}),
    )
    .await;
    env.target(&write, true, json!([{ "allow": "echo *" }]), json!({}))
        .await;
    let mark = mark_name("meta");
    let tmp = format!("/tmp/{mark}");
    let scratch = format!("{SCRATCH}/{mark}");
    let arg = format!("$(id); `id` | id > {tmp} && id > {scratch}");

    let (status, j, _) = env
        .exec(&json!({ "target": read, "argv": ["echo", arg] }))
        .await;
    assert_eq!(status, 200, "{j}");
    assert_eq!(j["exit_code"], 0, "{j}");
    assert!(
        j["stdout"] == format!("{arg}\n").as_str(),
        "the read run's output is not the argument"
    );

    let (status, j, _) = env
        .exec_approved(json!({ "target": write, "argv": ["echo", arg] }))
        .await;
    assert_eq!(status, 200, "{j}");
    assert_eq!(j["exit_code"], 0, "{j}");
    assert!(
        j["stdout"] == format!("{arg}\n").as_str(),
        "the write run's output is not the argument"
    );

    for file in [&tmp, &scratch] {
        assert!(
            !on_host(&["test", "-e", file]).0,
            "a redirection in an argument made a file"
        );
    }
}

/// A bind file that changed on the host after the approval covered it is
/// refused by the wrapper (`bind_file_changed`, which Ferrowarden maps to `502`
/// `ssh_refused`), and the apply never ran.
#[tokio::test]
async fn a_plan_file_changed_after_the_approval_is_refused_on_the_host() {
    let Some(env) = Env::load().await else { return };
    let read = format!("e2e-tamper-ro-{}", unique());
    let write = format!("e2e-tamper-rw-{}", unique());
    env.target(
        &read,
        false,
        json!([{
            "allow": format!("fw-plan -out={PLAN_PATH}"),
            "kind": "read",
            "reads": [WORK],
            "makes_bind_file": PLAN_PATH,
        }]),
        json!({}),
    )
    .await;
    env.target(
        &write,
        true,
        json!([{ "allow": format!("fw-apply {PLAN_PATH}"), "bind_file": PLAN_PATH }]),
        json!({}),
    )
    .await;
    let (status, j, _) = env
        .exec(&json!({ "target": read, "argv": ["fw-plan", format!("-out={PLAN_PATH}")] }))
        .await;
    assert_eq!(status, 200, "{j}");
    assert_eq!(j["exit_code"], 0, "{j}");

    // Held, then approved; the file is changed after the approval and before
    // the run that uses it.
    let apply = json!({ "target": write, "argv": ["fw-apply", PLAN_PATH] });
    let (status, j, _) = env.exec(&apply).await;
    assert_eq!(
        (status, j["code"].as_str()),
        (403, Some("approval_pending")),
        "{j}"
    );
    let pending = env.wait_pending(&write).await;
    env.approve(pending["id"].as_str().unwrap()).await;

    let runs = "/srv/scratch/fw-apply-runs";
    let before = on_host(&["sh", "-c", &format!("cat {runs} 2>/dev/null; true")]).1;
    assert!(
        on_host(&["sh", "-c", &format!("echo changed >> {PLAN_PATH}")]).0,
        "the plan file could not be changed"
    );

    let (status, j, id) = env.exec(&apply).await;
    assert_eq!(
        (status, j["code"].as_str(), j["reason"].as_str()),
        (502, Some("ssh_refused"), Some("bind_file_changed")),
        "{j}"
    );
    assert!(j.get("stdout").is_none(), "{j}");
    let e = env.ssh_event(&id).await;
    assert_eq!(e["event"]["outcome"], "failure");
    assert!(
        e["ferrowarden"]["details"].get("exit_code").is_none(),
        "a command ran"
    );
    let after = on_host(&["sh", "-c", &format!("cat {runs} 2>/dev/null; true")]).1;
    assert!(before == after, "fw-apply ran");
}

/// A value a profile puts in a command's environment is not in any process's
/// command line while the command runs. The snapshot is taken on the host, as
/// root, in the middle of a `sleep`.
#[tokio::test]
async fn a_profile_env_secret_is_in_no_command_line_while_the_command_runs() {
    let Some(env) = Env::load().await else { return };
    let name = format!("e2e-ps-{}", unique());
    env.target(
        &name,
        false,
        json!([{ "allow": "sleep 6", "kind": "read", "profile": "p" }]),
        json!({ "profiles": { "p": {
            "cwd": WORK,
            "env": { "APP_TOKEN": "{{vault:test_bearer}}" },
        } } }),
    )
    .await;
    let secret = seeded_password("test_bearer");
    let sent = {
        let (env, name) = (env.clone(), name.clone());
        tokio::spawn(async move {
            env.exec(&json!({ "target": name, "argv": ["sleep", "6"] }))
                .await
        })
    };

    // Every process's command line, and a line that says the sleep is
    // running. (That the variable reaches the program is shown by
    // `a_vault_secret_in_stdin_or_in_the_profile_env_is_redacted_from_the_output`;
    // root cannot read the environment of another user's process here: the
    // container has no CAP_SYS_PTRACE.)
    let script = r#"for d in /proc/[0-9]*; do
  c=$(tr '\0' ' ' < "$d/cmdline" 2>/dev/null) || continue
  printf 'CMD %s\n' "$c"
  case "$c" in
    "sleep 6 "|*"/sleep 6 ") printf 'SLEEPING\n' ;;
  esac
done"#;
    let mut snapshot = None;
    for _ in 0..20 {
        let (_, out) = on_host(&["sh", "-c", script]);
        let text = String::from_utf8_lossy(&out).into_owned();
        if text.lines().any(|l| l == "SLEEPING") {
            snapshot = Some(text);
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    let (status, j, _) = sent.await.unwrap();
    assert_eq!(status, 200, "the run failed");
    assert!(j["exit_code"] == 0, "the program did not exit 0");
    let snapshot = snapshot.expect("the sleep was not seen on the host while it ran");
    // Folded to a boolean: the text holds the command lines of the host.
    let in_a_command_line = snapshot.contains(&secret);
    assert!(!in_a_command_line, "the value is in a command line");
}
