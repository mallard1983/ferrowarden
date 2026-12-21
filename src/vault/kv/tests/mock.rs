//! A mock KV server for the unit tests: the slice of the OpenBao / HashiCorp
//! Vault API that the backend uses, over TLS (the backend refuses plain
//! `http://`), with the test CA of `src/testdata` as its trust anchor.
//!
//! It is written from the same API documentation as the client. Every secret
//! value in it comes from `crate::test_values`.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::{
    body::Body,
    extract::State,
    http::{Method, Request, StatusCode},
    response::{IntoResponse, Response},
    Router,
};
use serde_json::{json, Value};

pub(crate) const SERVER_CERT: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/src/testdata/tls-test-server.crt"
);
pub(crate) const SERVER_KEY: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/src/testdata/tls-test-server.key"
);
pub(crate) const CA_FILE: &str =
    concat!(env!("CARGO_MANIFEST_DIR"), "/src/testdata/tls-test-ca.crt");
/// Another CA: a client that trusts only this one must refuse the server.
pub(crate) const OTHER_CA_FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/src/testdata/tls-test-other-ca.crt"
);

/// What the mock does when asked to renew a token.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Renew {
    /// Grant `renew_lease`.
    Grant,
    /// `403 permission denied`: the token cannot be renewed (any more).
    Refuse,
    /// `500`.
    Fail,
}

/// An earlier version of a secret.
pub(crate) struct OldVersion {
    pub data: Value,
    pub created: String,
    /// Deleted (soft) or destroyed: it cannot be read.
    pub gone: bool,
}

pub(crate) struct MockSecret {
    /// The versions before the current one, by number.
    pub old: BTreeMap<u64, OldVersion>,
    pub data: Value,
    pub custom: Option<Value>,
    pub version: u64,
    /// When the current version was written.
    pub created: String,
    /// When the secret (its metadata entry) was made: the top-level
    /// `created_time` of the metadata. It stays across versions; a secret
    /// whose metadata is deleted and that is written again gets a new one.
    pub made: String,
    pub updated: String,
    /// The deletion time of the current version; empty while it is live.
    pub deletion_time: String,
    pub destroyed: bool,
    /// Reads of the data are refused with `403` (a narrow policy).
    pub deny_data: bool,
    /// Reads of the metadata are refused with `403`.
    pub deny_metadata: bool,
}

/// A canned answer for every request whose path (after `/v1/`) starts with
/// `prefix`: for the shapes a real server would not send.
pub(crate) struct Override {
    pub prefix: String,
    pub status: u16,
    pub body: String,
    pub location: Option<String>,
}

pub(crate) struct Token {
    pub valid: bool,
    pub lease: u64,
    pub renewable: bool,
}

pub(crate) struct MockState {
    pub mount: String,
    pub mount_kind: String,
    pub mount_version: Option<String>,
    pub secrets: BTreeMap<String, MockSecret>,
    pub tokens: HashMap<String, Token>,
    pub role_id: String,
    pub secret_id: String,
    /// The lease an AppRole login grants.
    pub login_lease: u64,
    pub login_renewable: bool,
    pub renew: Renew,
    pub renew_lease: u64,
    pub caps: HashMap<String, Vec<String>>,
    pub default_caps: Vec<String>,
    pub health: Value,
    pub seal_status: Value,
    /// `403` for `lookup-self`, whatever the token.
    pub deny_lookup: bool,
    /// `500` for every request.
    pub down: bool,
    pub overrides: Vec<Override>,
    /// "METHOD path" of every request, in order (no query, no token).
    pub log: Vec<String>,
    pub namespaces: Vec<Option<String>>,
    /// The `X-Vault-Request` header was on every request.
    pub all_marked: bool,
    pub minted: u32,
    /// Every token minted, in order.
    pub issued: Vec<String>,
    /// The next AppRole login waits here before it is answered (once).
    pub login_hold: Option<Arc<tokio::sync::Notify>>,
    /// A data answer leaves out its `metadata` member.
    pub omit_data_metadata: bool,
    /// The userpass accounts of the admin UI's sign-in (`ui::kv_login`).
    pub users: HashMap<String, MockUser>,
    /// The TOTP code that `sys/mfa/validate` accepts.
    pub mfa_code: String,
    /// What the login MFA asks for, as `mfa_constraints` (default: one TOTP
    /// method, `MFA_METHOD`).
    pub mfa_constraints: Option<Value>,
    /// MFA request id to the user it was issued for.
    pub mfa_requests: HashMap<String, String>,
    /// Tokens issued to a user, and whether the user may administer
    /// Ferrowarden (the sentinel path answers `update`).
    pub user_tokens: HashMap<String, bool>,
    /// Tokens revoked with `auth/token/revoke-self`, in order.
    pub revoked: Vec<String>,
    /// `auth/token/revoke-self` answers `500`.
    pub revoke_fails: bool,
    /// Requests (as "METHOD path") that carried an `X-Vault-Token`.
    pub with_token: Vec<String>,
    /// The `mfa_payload` of every `sys/mfa/validate` call.
    pub validations: Vec<Value>,
    /// Every write to a secret (data or metadata), as "METHOD path" and the
    /// body: for the tests that look at what was sent.
    pub writes: Vec<(String, Value)>,
    /// Writes are refused with `403` (a policy without the capability).
    pub deny_writes: bool,
    /// A write (a patch) of metadata answers this status instead of being applied.
    pub fail_metadata_write: Option<u16>,
    /// A write of data answers this status instead of being applied.
    pub fail_data_write: Option<u16>,
    /// After the next read of this secret's current data (a path under the
    /// mount), the mock writes a new version with this data: someone else's
    /// edit between a read and a write. One entry is used once.
    pub after_read: Vec<(String, Value)>,
    /// After the next read of this secret's current data, the mock writes a
    /// new version with the same data and these settings (`custom_metadata`):
    /// someone else's change between the data read and a metadata read.
    pub after_read_custom: Vec<(String, Value)>,
}

/// The method id of the mock's TOTP login MFA.
pub(crate) const MFA_METHOD: &str = "totp-method-id";

pub(crate) struct MockUser {
    pub password: String,
    /// Login MFA applies to this user.
    pub mfa: bool,
    /// May `update` the sentinel.
    pub admin: bool,
}

pub(crate) struct Mock {
    pub addr: SocketAddr,
    pub state: Arc<Mutex<MockState>>,
}

/// A health answer as OpenBao sends it: none of the members only HashiCorp
/// Vault has.
pub(crate) fn openbao_health() -> Value {
    json!({"initialized": true, "sealed": false, "standby": false,
        "replication_performance_mode": "disabled", "replication_dr_mode": "disabled",
        "server_time_utc": 1, "version": "2.7.2", "cluster_name": "c", "cluster_id": "i"})
}

/// OpenBao 2.5's health: the same, with `performance_standby`, which makes
/// it look like Vault to a check that trusts that member.
pub(crate) fn openbao_health_25() -> Value {
    let mut health = openbao_health();
    health["performance_standby"] = json!(false);
    health["version"] = json!("2.5.0");
    health
}

pub(crate) fn openbao_seal_status() -> Value {
    json!({"type": "shamir", "initialized": true, "sealed": false, "version": "2.7.2",
        "commit_date": "2026-10-26T20:32:27Z", "storage_type": "inmem"})
}

pub(crate) fn vault_health() -> Value {
    json!({"initialized": true, "sealed": false, "standby": false, "performance_standby": false,
        "replication_performance_mode": "disabled", "replication_dr_mode": "disabled",
        "server_time_utc": 1, "version": "2.2.1", "enterprise": false, "cluster_name": "c",
        "cluster_id": "i", "echo_duration_ms": 0, "clock_skew_ms": 0,
        "replication_primary_canary_age_ms": 0})
}

pub(crate) fn vault_seal_status() -> Value {
    json!({"type": "shamir", "initialized": true, "sealed": false, "version": "2.2.1",
        "build_date": "2026-10-22T16:27:49Z", "storage_type": "inmem"})
}

impl MockState {
    fn new() -> Self {
        Self {
            mount: "secret".to_string(),
            mount_kind: "kv".to_string(),
            mount_version: Some("2".to_string()),
            secrets: BTreeMap::new(),
            tokens: HashMap::new(),
            role_id: crate::test_values::random_secret(),
            secret_id: crate::test_values::random_secret(),
            login_lease: 3600,
            login_renewable: true,
            renew: Renew::Grant,
            renew_lease: 3600,
            caps: HashMap::new(),
            default_caps: vec!["read".to_string(), "list".to_string()],
            health: openbao_health(),
            seal_status: openbao_seal_status(),
            deny_lookup: false,
            down: false,
            overrides: Vec::new(),
            log: Vec::new(),
            namespaces: Vec::new(),
            all_marked: true,
            minted: 0,
            issued: Vec::new(),
            login_hold: None,
            omit_data_metadata: false,
            users: HashMap::new(),
            mfa_code: crate::test_values::random_digits(6),
            mfa_constraints: None,
            mfa_requests: HashMap::new(),
            user_tokens: HashMap::new(),
            revoked: Vec::new(),
            revoke_fails: false,
            with_token: Vec::new(),
            validations: Vec::new(),
            writes: Vec::new(),
            deny_writes: false,
            fail_metadata_write: None,
            fail_data_write: None,
            after_read: Vec::new(),
            after_read_custom: Vec::new(),
        }
    }

    /// A userpass account; returns its password.
    pub fn add_user(&mut self, name: &str, mfa: bool, admin: bool) -> String {
        let password = crate::test_values::random_secret();
        self.users.insert(
            name.to_string(),
            MockUser {
                password: password.clone(),
                mfa,
                admin,
            },
        );
        password
    }

    /// A token for a user who has signed in.
    fn mint_user(&mut self, admin: bool) -> String {
        let token = self.mint(3600, false);
        self.user_tokens.insert(token.clone(), admin);
        token
    }

    /// A new valid token.
    pub fn mint(&mut self, lease: u64, renewable: bool) -> String {
        self.minted += 1;
        let token = format!("{}{}", crate::test_values::random_secret(), self.minted);
        self.issued.push(token.clone());
        self.tokens.insert(
            token.clone(),
            Token {
                valid: true,
                lease,
                renewable,
            },
        );
        token
    }

    fn token_ok(&self, token: Option<&str>) -> bool {
        token.is_some_and(|t| self.tokens.get(t).is_some_and(|t| t.valid))
    }
}

/// A time no other call returns, as a server stamps what it makes: the
/// nanoseconds count up through the test process.
pub(crate) fn unique_time(prefix: &str) -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(1);
    format!("{prefix}.{:09}Z", NEXT.fetch_add(1, Ordering::Relaxed))
}

pub(crate) fn secret(data: Value, custom: Option<Value>) -> MockSecret {
    MockSecret {
        old: BTreeMap::new(),
        data,
        custom,
        version: 1,
        created: "2026-11-01T10:00:00.000000Z".to_string(),
        made: unique_time("2026-11-01T09:00:00"),
        updated: "2026-11-01T10:00:00.000000Z".to_string(),
        deletion_time: String::new(),
        destroyed: false,
        deny_data: false,
        deny_metadata: false,
    }
}

impl MockSecret {
    /// Move the current version into the history, before a new one is made.
    pub fn retire(&mut self) {
        self.old.insert(
            self.version,
            OldVersion {
                data: self.data.clone(),
                created: self.created.clone(),
                gone: self.destroyed || !self.deletion_time.is_empty(),
            },
        );
    }
}

impl Mock {
    pub async fn start() -> Self {
        let state = Arc::new(Mutex::new(MockState::new()));
        let app = Router::new()
            .fallback(handle)
            .with_state(Arc::clone(&state));
        let config = axum_server::tls_rustls::RustlsConfig::from_config(Arc::new(
            crate::tls::server_config_from_files(
                crate::tls::Profile::Compatible,
                std::path::Path::new(SERVER_CERT),
                std::path::Path::new(SERVER_KEY),
            )
            .unwrap(),
        ));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum_server::from_tcp_rustls(listener, config)
                .unwrap()
                .serve(app.into_make_service())
                .await
                .unwrap();
        });
        Self { addr, state }
    }

    pub fn address(&self) -> String {
        format!("https://{}", self.addr)
    }

    pub fn with<R>(&self, f: impl FnOnce(&mut MockState) -> R) -> R {
        f(&mut self.state.lock().unwrap())
    }

    /// A secret with a binding to `https://api.example` and `data`.
    /// Put a secret at `name`. A secret already there is replaced in place:
    /// it stays the same secret (its `made` time is kept).
    pub fn put(&self, name: &str, data: Value, custom: Value) {
        self.with(|s| {
            let mut fresh = secret(data, Some(custom));
            if let Some(old) = s.secrets.get(name) {
                fresh.made = old.made.clone();
            }
            s.secrets.insert(name.to_string(), fresh);
        });
    }

    /// Delete the secret at `name` with its metadata and make a new one there,
    /// as `DELETE :mount/metadata/:path` and a write do: a new `made` time,
    /// and a first version written now (not at the time the old one's was).
    pub fn remake(&self, name: &str, data: Value, custom: Value) {
        self.with(|s| {
            assert!(s.secrets.remove(name).is_some(), "there was a secret");
            let mut fresh = secret(data, Some(custom));
            fresh.created = unique_time("2026-11-04T10:00:00");
            fresh.updated = fresh.created.clone();
            s.secrets.insert(name.to_string(), fresh);
        });
    }

    /// When the secret at `name` was made (its metadata's `created_time`).
    pub fn made(&self, name: &str) -> String {
        self.with(|s| s.secrets[name].made.clone())
    }

    /// Write a new version of `name` (the name is the path under the mount).
    pub fn bump(&self, name: &str, data: Value) {
        self.with(|s| {
            let secret = s.secrets.get_mut(name).unwrap();
            secret.retire();
            secret.data = data;
            secret.version += 1;
            secret.updated = format!("2026-11-02T10:00:{:02}.000000Z", secret.version % 60);
            secret.created = secret.updated.clone();
            secret.deletion_time.clear();
        });
    }

    pub fn log(&self) -> Vec<String> {
        self.with(|s| s.log.clone())
    }

    pub fn count(&self, needle: &str) -> usize {
        self.with(|s| s.log.iter().filter(|l| l.contains(needle)).count())
    }

    pub fn clear_log(&self) {
        self.with(|s| s.log.clear());
    }

    /// Every token stops working (revoked).
    pub fn revoke_all(&self) {
        self.with(|s| s.tokens.values_mut().for_each(|t| t.valid = false));
    }

    /// Write the credential files of an AppRole login and return a config
    /// that uses them.
    pub fn approle_files(&self, dir: &std::path::Path) -> crate::config::KvConfig {
        let (role, secret) = self.with(|s| (s.role_id.clone(), s.secret_id.clone()));
        let role_file = dir.join("role_id");
        let secret_file = dir.join("secret_id");
        std::fs::write(&role_file, format!("{role}\n")).unwrap();
        std::fs::write(&secret_file, format!("{secret}\n")).unwrap();
        crate::config::KvConfig {
            address: self.address(),
            ca_file: CA_FILE.to_string(),
            auth: crate::config::KvAuth::AppRole,
            role_id_file: role_file.to_string_lossy().into_owned(),
            secret_id_file: secret_file.to_string_lossy().into_owned(),
            prefix: "agents/".to_string(),
            ..Default::default()
        }
    }

    /// A config for a static token with `lease` seconds (0: none) and its
    /// token file in `dir`.
    pub fn token_config(
        &self,
        dir: &std::path::Path,
        lease: u64,
        renewable: bool,
    ) -> (crate::config::KvConfig, String) {
        let token = self.with(|s| s.mint(lease, renewable));
        let file = dir.join("token");
        std::fs::write(&file, format!("{token}\n")).unwrap();
        (
            crate::config::KvConfig {
                address: self.address(),
                ca_file: CA_FILE.to_string(),
                auth: crate::config::KvAuth::Token,
                token_file: file.to_string_lossy().into_owned(),
                prefix: "agents/".to_string(),
                ..Default::default()
            },
            token,
        )
    }
}

fn json_response(status: StatusCode, body: Value) -> Response {
    (
        status,
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        body.to_string(),
    )
        .into_response()
}

fn errors(status: StatusCode, message: &str) -> Response {
    json_response(status, json!({ "errors": [message] }))
}

fn forbidden() -> Response {
    errors(StatusCode::FORBIDDEN, "permission denied")
}

fn auth_body(token: &str, lease: u64, renewable: bool) -> Value {
    json!({"request_id": "r", "lease_id": "", "renewable": false, "lease_duration": 0,
        "data": null, "wrap_info": null, "warnings": null,
        "auth": {"client_token": token, "accessor": "a", "policies": ["default"],
                 "token_policies": ["default"], "metadata": {}, "lease_duration": lease,
                 "renewable": renewable, "entity_id": "", "token_type": "service",
                 "orphan": true}})
}

async fn handle(State(state): State<Arc<Mutex<MockState>>>, req: Request<Body>) -> Response {
    let method = req.method().clone();
    let uri = req.uri().clone();
    let headers = req.headers().clone();
    let body = axum::body::to_bytes(req.into_body(), 1 << 20)
        .await
        .unwrap_or_default();
    // A login a test holds back until it says so.
    if uri.path().ends_with("auth/approle/login") {
        let hold = state.lock().unwrap().login_hold.take();
        if let Some(hold) = hold {
            hold.notified().await;
        }
    }
    let mut s = state.lock().unwrap();

    let path = uri.path().to_string();
    s.log.push(format!("{method} {path}"));
    s.namespaces.push(
        headers
            .get("x-vault-namespace")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string),
    );
    if headers.get("x-vault-request").is_none() {
        s.all_marked = false;
    }
    if s.down {
        return errors(StatusCode::INTERNAL_SERVER_ERROR, "down");
    }
    let token = headers
        .get("x-vault-token")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    if token.is_some() {
        s.with_token.push(format!("{method} {path}"));
    }
    let list = uri.query().is_some_and(|q| q.contains("list=true"));
    let Some(rest) = path.strip_prefix("/v1/") else {
        return errors(StatusCode::NOT_FOUND, "no handler");
    };
    let json_body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    if let Some(o) = s.overrides.iter().find(|o| rest.starts_with(&o.prefix)) {
        let mut resp = Response::new(Body::from(o.body.clone()));
        *resp.status_mut() = StatusCode::from_u16(o.status).unwrap();
        if let Some(location) = &o.location {
            resp.headers_mut()
                .insert(axum::http::header::LOCATION, location.parse().unwrap());
        }
        return resp;
    }

    match (method.clone(), rest) {
        (Method::GET, "sys/health") => json_response(StatusCode::OK, s.health.clone()),
        (Method::GET, "sys/seal-status") => json_response(StatusCode::OK, s.seal_status.clone()),
        (Method::POST, "auth/approle/login") => {
            let ok = json_body["role_id"] == json!(s.role_id)
                && json_body["secret_id"] == json!(s.secret_id);
            if !ok {
                return errors(StatusCode::BAD_REQUEST, "invalid role or secret ID");
            }
            let (lease, renewable) = (s.login_lease, s.login_renewable);
            let token = s.mint(lease, renewable);
            json_response(StatusCode::OK, auth_body(&token, lease, renewable))
        }
        (Method::POST, r) if r.starts_with("auth/userpass/login/") => {
            let name = urlencoding::decode(&r["auth/userpass/login/".len()..])
                .unwrap()
                .into_owned();
            let ok = s
                .users
                .get(&name)
                .is_some_and(|u| json_body["password"] == json!(u.password));
            if !ok {
                return errors(StatusCode::BAD_REQUEST, "invalid username or password");
            }
            let (mfa, admin) = {
                let u = &s.users[&name];
                (u.mfa, u.admin)
            };
            if mfa {
                let id = format!("mfa-{}", crate::test_values::random_secret());
                s.mfa_requests.insert(id.clone(), name);
                let constraints = s.mfa_constraints.clone().unwrap_or_else(|| {
                    json!({"enforcement": {"any": [
                        {"type": "totp", "id": MFA_METHOD, "uses_passcode": true}]}})
                });
                return json_response(
                    StatusCode::OK,
                    json!({"auth": {"client_token": "", "policies": null,
                        "mfa_requirement": {"mfa_request_id": id,
                            "mfa_constraints": constraints}}}),
                );
            }
            let t = s.mint_user(admin);
            json_response(StatusCode::OK, auth_body(&t, 3600, false))
        }
        (Method::POST, "sys/mfa/validate") => {
            s.validations.push(json_body["mfa_payload"].clone());
            let id = json_body["mfa_request_id"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            let Some(user) = s.mfa_requests.get(&id).cloned() else {
                return errors(StatusCode::BAD_REQUEST, "invalid request");
            };
            let code = json_body["mfa_payload"][MFA_METHOD][0]
                .as_str()
                .unwrap_or_default()
                .to_string();
            if code != s.mfa_code {
                return errors(StatusCode::BAD_REQUEST, "failed to validate");
            }
            s.mfa_requests.remove(&id);
            let admin = s.users[&user].admin;
            let t = s.mint_user(admin);
            json_response(StatusCode::OK, auth_body(&t, 3600, false))
        }
        (Method::POST, "auth/token/revoke-self") => {
            if s.revoke_fails {
                return errors(StatusCode::INTERNAL_SERVER_ERROR, "boom");
            }
            if !s.token_ok(token.as_deref()) {
                return forbidden();
            }
            let t = token.unwrap();
            if let Some(rec) = s.tokens.get_mut(&t) {
                rec.valid = false;
            }
            s.revoked.push(t);
            StatusCode::NO_CONTENT.into_response()
        }
        (Method::POST, "auth/token/renew-self") => {
            if !s.token_ok(token.as_deref()) {
                return forbidden();
            }
            match s.renew {
                Renew::Refuse => forbidden(),
                Renew::Fail => errors(StatusCode::INTERNAL_SERVER_ERROR, "boom"),
                Renew::Grant => {
                    let lease = s.renew_lease;
                    let t = token.unwrap();
                    if let Some(rec) = s.tokens.get_mut(&t) {
                        rec.lease = lease;
                    }
                    json_response(StatusCode::OK, auth_body(&t, lease, true))
                }
            }
        }
        (Method::GET, "auth/token/lookup-self") => {
            if s.deny_lookup || !s.token_ok(token.as_deref()) {
                return forbidden();
            }
            let rec = &s.tokens[token.as_deref().unwrap()];
            let mut data = json!({"ttl": rec.lease, "policies": ["default"], "type": "service"});
            if rec.renewable {
                data["renewable"] = json!(true);
            }
            json_response(StatusCode::OK, json!({ "data": data }))
        }
        (Method::GET, r) if r.starts_with("sys/internal/ui/mounts/") => {
            if !s.token_ok(token.as_deref()) {
                return forbidden();
            }
            let asked = r.trim_start_matches("sys/internal/ui/mounts/");
            if asked != s.mount {
                return forbidden();
            }
            let options = s
                .mount_version
                .as_ref()
                .map_or(Value::Null, |v| json!({ "version": v }));
            json_response(
                StatusCode::OK,
                json!({"data": {"type": s.mount_kind, "options": options,
                    "path": format!("{}/", s.mount), "description": ""}}),
            )
        }
        (Method::POST, "sys/capabilities-self") => {
            if !s.token_ok(token.as_deref()) {
                return forbidden();
            }
            let mut data = serde_json::Map::new();
            for p in json_body["paths"].as_array().cloned().unwrap_or_default() {
                let p = p.as_str().unwrap_or_default().to_string();
                let user = token.as_deref().and_then(|t| s.user_tokens.get(t));
                let caps = match user {
                    // A signed-in user: `update` on the sentinel if an admin,
                    // nothing otherwise.
                    Some(admin) => {
                        if *admin && p.ends_with(".ferrowarden-admin") {
                            vec!["update".to_string()]
                        } else {
                            vec!["deny".to_string()]
                        }
                    }
                    None => s
                        .caps
                        .get(&p)
                        .cloned()
                        .unwrap_or_else(|| s.default_caps.clone()),
                };
                data.insert(p, json!(caps));
            }
            json_response(StatusCode::OK, json!({ "data": data }))
        }
        (Method::POST | Method::DELETE | Method::PATCH, r)
            if r.starts_with(&format!("{}/", s.mount)) =>
        {
            if !s.token_ok(token.as_deref()) {
                return forbidden();
            }
            let under = r[s.mount.len() + 1..].to_string();
            s.writes
                .push((format!("{method} {path}"), json_body.clone()));
            if s.deny_writes {
                return forbidden();
            }
            if let Some(name) = under.strip_prefix("data/") {
                let name = urlencoding::decode(name).unwrap().into_owned();
                if let Some(status) = s.fail_data_write {
                    return errors(StatusCode::from_u16(status).unwrap(), "boom");
                }
                return data_write(&mut s, &name, &json_body);
            }
            if let Some(name) = under.strip_prefix("metadata/") {
                let name = urlencoding::decode(name).unwrap().into_owned();
                if method == Method::DELETE {
                    s.secrets.remove(&name);
                    return StatusCode::NO_CONTENT.into_response();
                }
                if let Some(status) = s.fail_metadata_write {
                    return errors(StatusCode::from_u16(status).unwrap(), "boom");
                }
                let Some(secret) = s.secrets.get_mut(&name) else {
                    return errors(StatusCode::NOT_FOUND, "");
                };
                if method == Method::PATCH {
                    // A merge patch: the keys given are set (null removes
                    // one), the others are kept.
                    if headers.get("content-type").and_then(|v| v.to_str().ok())
                        != Some("application/merge-patch+json")
                    {
                        return errors(StatusCode::UNSUPPORTED_MEDIA_TYPE, "wrong content type");
                    }
                    let mut custom = secret
                        .custom
                        .clone()
                        .and_then(|c| c.as_object().cloned())
                        .unwrap_or_default();
                    for (k, v) in json_body["custom_metadata"]
                        .as_object()
                        .into_iter()
                        .flatten()
                    {
                        if v.is_null() {
                            custom.remove(k);
                        } else {
                            custom.insert(k.clone(), v.clone());
                        }
                    }
                    secret.custom = Some(Value::Object(custom));
                    return StatusCode::NO_CONTENT.into_response();
                }
                secret.custom = json_body.get("custom_metadata").cloned();
                return StatusCode::NO_CONTENT.into_response();
            }
            errors(StatusCode::NOT_FOUND, "unsupported path")
        }
        (Method::GET, r) if r.starts_with(&format!("{}/", s.mount)) => {
            if !s.token_ok(token.as_deref()) {
                return forbidden();
            }
            let under = &r[s.mount.len() + 1..];
            if let Some(name) = under.strip_prefix("metadata/") {
                let name = urlencoding::decode(name).unwrap().into_owned();
                if list {
                    return list_response(&s, &name);
                }
                return metadata_response(&s, &name);
            }
            if let Some(name) = under.strip_prefix("data/") {
                let name = urlencoding::decode(name).unwrap().into_owned();
                let version = uri.query().and_then(|q| {
                    q.split('&')
                        .find_map(|p| p.strip_prefix("version="))
                        .and_then(|v| v.parse::<u64>().ok())
                });
                let answer = match version {
                    Some(v) => old_data_response(&s, &name, v),
                    None => data_response(&s, &name),
                };
                // Someone else's edit, right after this read.
                if version.is_none() {
                    if let Some(i) = s.after_read.iter().position(|(n, _)| *n == name) {
                        let (_, data) = s.after_read.remove(i);
                        if let Some(secret) = s.secrets.get_mut(&name) {
                            secret.retire();
                            secret.data = data;
                            secret.version += 1;
                        }
                    }
                    if let Some(i) = s.after_read_custom.iter().position(|(n, _)| *n == name) {
                        let (_, custom) = s.after_read_custom.remove(i);
                        if let Some(secret) = s.secrets.get_mut(&name) {
                            secret.retire();
                            secret.version += 1;
                            secret.created = unique_time("2026-11-05T10:00:00");
                            secret.updated = secret.created.clone();
                            secret.custom = Some(custom);
                        }
                    }
                }
                return answer;
            }
            errors(StatusCode::NOT_FOUND, "unsupported path")
        }
        _ => errors(StatusCode::NOT_FOUND, "no handler"),
    }
}

fn list_response(s: &MockState, folder: &str) -> Response {
    let mut keys: Vec<String> = Vec::new();
    for name in s.secrets.keys() {
        let Some(rest) = name.strip_prefix(folder) else {
            continue;
        };
        let key = match rest.split_once('/') {
            Some((dir, _)) => format!("{dir}/"),
            None => rest.to_string(),
        };
        if !keys.contains(&key) {
            keys.push(key);
        }
    }
    if keys.is_empty() {
        return errors(StatusCode::NOT_FOUND, "");
    }
    json_response(StatusCode::OK, json!({ "data": { "keys": keys } }))
}

fn versions(secret: &MockSecret) -> Value {
    let mut map = serde_json::Map::new();
    for (n, old) in &secret.old {
        map.insert(
            n.to_string(),
            json!({"created_time": old.created,
                   "deletion_time": if old.gone { "2026-11-02T10:00:00.000000Z" } else { "" },
                   "destroyed": false}),
        );
    }
    map.insert(
        secret.version.to_string(),
        json!({"created_time": secret.created, "deletion_time": secret.deletion_time,
               "destroyed": secret.destroyed}),
    );
    Value::Object(map)
}

fn metadata_response(s: &MockState, name: &str) -> Response {
    let Some(secret) = s.secrets.get(name) else {
        return errors(StatusCode::NOT_FOUND, "");
    };
    if secret.deny_metadata {
        return forbidden();
    }
    json_response(
        StatusCode::OK,
        json!({"data": {"cas_required": false, "created_time": secret.made,
            "current_version": secret.version, "custom_metadata": secret.custom,
            "delete_version_after": "0s", "max_versions": 0, "oldest_version": 0,
            "updated_time": secret.updated, "versions": versions(secret)}}),
    )
}

fn data_response(s: &MockState, name: &str) -> Response {
    let Some(secret) = s.secrets.get(name) else {
        return errors(StatusCode::NOT_FOUND, "");
    };
    if secret.deny_data {
        return forbidden();
    }
    let meta = json!({"created_time": secret.created, "custom_metadata": secret.custom,
        "deletion_time": secret.deletion_time, "destroyed": secret.destroyed,
        "version": secret.version});
    if secret.destroyed || !secret.deletion_time.is_empty() {
        return json_response(
            StatusCode::NOT_FOUND,
            json!({"data": {"data": null, "metadata": meta}}),
        );
    }
    if s.omit_data_metadata {
        return json_response(StatusCode::OK, json!({"data": {"data": secret.data}}));
    }
    json_response(
        StatusCode::OK,
        json!({"data": {"data": secret.data, "metadata": meta}}),
    )
}

/// A clock the test moves by hand, for the token's schedule.
pub(crate) struct ManualClock {
    base: std::time::Instant,
    offset: Mutex<std::time::Duration>,
}

impl ManualClock {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            base: std::time::Instant::now(),
            offset: Default::default(),
        })
    }

    pub fn advance(&self, by: std::time::Duration) {
        *self.offset.lock().unwrap() += by;
    }
}

impl crate::vault::kv::auth::Clock for ManualClock {
    fn now(&self) -> std::time::Instant {
        self.base + *self.offset.lock().unwrap()
    }

    /// A calendar time that moves with the clock and does not depend on the
    /// day the test runs: 10 November 2026, plus what was advanced.
    fn utc_now(&self) -> chrono::DateTime<chrono::Utc> {
        let start = chrono::DateTime::parse_from_rfc3339("2026-11-10T12:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        start + chrono::Duration::from_std(*self.offset.lock().unwrap()).unwrap()
    }
}

/// `POST :mount/data/:path` with `options.cas`, as the server does it: the
/// write is refused with `400` when the secret is not at that version.
fn data_write(s: &mut MockState, name: &str, body: &Value) -> Response {
    let current = s.secrets.get(name).map_or(0, |x| x.version);
    if let Some(cas) = body["options"]["cas"].as_u64() {
        if cas != current {
            return errors(
                StatusCode::BAD_REQUEST,
                "check-and-set parameter did not match the current version",
            );
        }
    }
    let Some(data) = body.get("data").filter(|d| d.is_object()).cloned() else {
        return errors(StatusCode::BAD_REQUEST, "no data provided");
    };
    let version = current + 1;
    let now = unique_time(&format!("2026-11-03T10:00:{:02}", version % 60));
    match s.secrets.get_mut(name) {
        Some(existing) => {
            existing.retire();
            existing.data = data;
            existing.version = version;
            existing.created = now.clone();
            existing.updated = now.clone();
            existing.deletion_time.clear();
            existing.destroyed = false;
        }
        None => {
            let mut fresh = secret(data, None);
            fresh.version = version;
            fresh.created = now.clone();
            fresh.updated = now.clone();
            s.secrets.insert(name.to_string(), fresh);
        }
    }
    json_response(
        StatusCode::OK,
        json!({"data": {"created_time": now, "custom_metadata": null, "deletion_time": "",
            "destroyed": false, "version": version}}),
    )
}

/// `GET :mount/data/:path?version=N`.
fn old_data_response(s: &MockState, name: &str, version: u64) -> Response {
    let Some(secret) = s.secrets.get(name) else {
        return errors(StatusCode::NOT_FOUND, "");
    };
    if secret.deny_data {
        return forbidden();
    }
    if version == secret.version {
        return data_response(s, name);
    }
    match secret.old.get(&version) {
        Some(old) if !old.gone => json_response(
            StatusCode::OK,
            json!({"data": {"data": old.data,
                "metadata": {"created_time": old.created, "custom_metadata": secret.custom,
                    "deletion_time": "", "destroyed": false, "version": version}}}),
        ),
        Some(old) => json_response(
            StatusCode::NOT_FOUND,
            json!({"data": {"data": null, "metadata": {"created_time": old.created,
                "deletion_time": "2026-11-02T10:00:00.000000Z", "destroyed": false,
                "version": version}}}),
        ),
        None => errors(StatusCode::NOT_FOUND, ""),
    }
}
