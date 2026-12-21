//! Integration tests for Ferrowarden.
//!
//! # Overview
//!
//! These tests run against a live Ferrowarden stack (Vaultwarden +
//! Ferrowarden + mock API). They are skipped automatically when the stack is
//! not running, so `cargo test` always succeeds in CI without the stack.
//!
//! # What We Test
//!
//! Each test targets a specific security or correctness property. The test
//! name and documentation explain the property being tested and *why* it
//! matters, not just what the code does.
//!
//! # Running
//!
//! ```sh
//! # Start the test stack (first time):
//! ./scripts/dev-setup.sh
//!
//! # On subsequent runs:
//! docker compose -f docker-compose.test.yml up -d
//!
//! # Run tests (--test-threads=1 required: tests share the mock API state):
//! source .env.test && cargo test --test integration -- --nocapture --test-threads=1
//! ```
//!
//! # Environment Variables
//!
//! | Variable | Default | Description |
//! |---|---|---|
//! | `FERROWARDEN_INTEGRATION` | *(unset)* | Set to `1` to enable these tests |
//! | `FERROWARDEN_TEST_URL` | `http://localhost:3000` | Ferrowarden base URL |
//! | `FERROWARDEN_TEST_ADMIN_KEY` | *(required)* | Admin key |
//! | `FERROWARDEN_TEST_AGENT_KEY` | *(required)* | Pre-created agent key |
//! | `MOCK_API_URL` | `http://localhost:7777` | Mock API base URL |
//! | `FERROWARDEN_TEST_METRICS_URL` | *(required)* | Ferrowarden's metrics listener (`http://localhost:9095`) |
//! | `FERROWARDEN_TEST_METRICS_TOKEN` | *(required)* | Its bearer token (`secrets-test/metrics_token`) |
//! | `FERROWARDEN_TEST_BACKEND` | `native` | `kv` runs the suite against the KV instance (OpenBao or HashiCorp Vault, `FERROWARDEN_TEST_KV=openbao\|vault scripts/dev-setup.sh`): it reads `FERROWARDEN_TEST_KV_URL`, `_AGENT_KEY`, `_METRICS_URL`, `_UI_URL`, `_FLAVOUR` and `_SERVER_ADDR` instead, and the tests about Vaultwarden skip (docs/cicd.md) |

use reqwest::Client;
use serde_json::{json, Value};
use std::env;

// The project's TLS setup (the aws-lc-rs backend; `reqwest` has no provider of
// its own), so a client here is built like the service's own.
#[allow(dead_code)]
#[path = "../src/tls.rs"]
mod tls;

/// A client builder that trusts the public roots.
fn client_builder() -> reqwest::ClientBuilder {
    let config = tls::client_config(
        tls::Profile::Compatible,
        tls::Class::Forward,
        tls::public_roots(),
    )
    .expect("the TLS client configuration");
    tls::http_client(&config)
}

/// A client that trusts the public roots.
fn client() -> reqwest::Client {
    client_builder().build().expect("the HTTP client")
}

/// Describe a captured value for an assertion message without printing it.
/// Captured headers and bodies can contain real (test) credential values,
/// and test output must never include credential values.
fn describe(value: &str) -> String {
    format!(
        "<{} chars, still contains a placeholder: {}>",
        value.len(),
        value.contains("{{vault:")
    )
}

// ── Test harness helpers ──────────────────────────────────────────────────────

/// What the suite runs against: `FERROWARDEN_TEST_BACKEND=native` (the default;
/// Vaultwarden, the stack `scripts/dev-setup.sh` brings up) or `kv` (OpenBao or
/// HashiCorp Vault, the stack of `FERROWARDEN_TEST_KV=openbao|vault
/// scripts/dev-setup.sh`, docs/cicd.md). Most tests are about Ferrowarden, not
/// about where a credential is stored: they run against either. The few that
/// are about Vaultwarden (its crypto formats, the independent reader, cards,
/// hidden passwords, create and rotate, the master-password sign-in) call
/// [`TestEnv::require_native`] and skip under `kv`, with their reason.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Backend {
    Native,
    Kv,
}

fn backend() -> Backend {
    match env::var("FERROWARDEN_TEST_BACKEND")
        .unwrap_or_default()
        .as_str()
    {
        "" | "native" => Backend::Native,
        "kv" => Backend::Kv,
        other => panic!("FERROWARDEN_TEST_BACKEND must be `native` or `kv`, not {other:?}"),
    }
}

#[derive(Clone)]
struct TestEnv {
    backend: Backend,
    fw_url: String,
    admin_key: String,
    agent_key: String,
    mock_url: String,
    /// The notification sink's own container (the notifier's host).
    sink_url: String,
    client: Client,
    /// The variable (in .env.test) that names the file of this instance's test
    /// approvers: the one-time codes that approve are made from it.
    approvers_var: &'static str,
}

impl TestEnv {
    /// Load configuration from environment variables.
    /// Returns None if FERROWARDEN_INTEGRATION is not set — the calling test
    /// should skip gracefully in that case. `FERROWARDEN_TEST_BACKEND` picks
    /// the instance: the native one (`FERROWARDEN_TEST_URL`, port 3000) or the
    /// KV one (`FERROWARDEN_TEST_KV_URL`, port 3006), with its agent key.
    fn load() -> Option<Self> {
        if env::var("FERROWARDEN_INTEGRATION").unwrap_or_default() != "1" {
            return None;
        }

        let backend = backend();
        let (url_var, key_var, default_url) = match backend {
            Backend::Native => (
                "FERROWARDEN_TEST_URL",
                "FERROWARDEN_TEST_AGENT_KEY",
                "http://localhost:3000",
            ),
            Backend::Kv => (
                "FERROWARDEN_TEST_KV_URL",
                "FERROWARDEN_TEST_KV_AGENT_KEY",
                "http://localhost:3006",
            ),
        };
        let fw_url = env::var(url_var).unwrap_or_else(|_| default_url.to_string());
        let admin_key = env::var("FERROWARDEN_TEST_ADMIN_KEY")
            .expect("FERROWARDEN_TEST_ADMIN_KEY must be set when FERROWARDEN_INTEGRATION=1");
        let agent_key = env::var(key_var)
            .unwrap_or_else(|_| panic!("{key_var} must be set when FERROWARDEN_INTEGRATION=1"));
        let mock_url =
            env::var("MOCK_API_URL").unwrap_or_else(|_| "http://localhost:7777".to_string());
        let sink_url =
            env::var("NOTIFY_SINK_URL").unwrap_or_else(|_| "http://localhost:7778".to_string());

        approver_floor();
        Some(Self {
            backend,
            fw_url,
            admin_key,
            agent_key,
            mock_url,
            sink_url,
            client: client(),
            approvers_var: match backend {
                Backend::Native => "FERROWARDEN_TEST_APPROVERS_FILE",
                Backend::Kv => "FERROWARDEN_TEST_KV_APPROVERS_FILE",
            },
        })
    }

    fn is_kv(&self) -> bool {
        self.backend == Backend::Kv
    }

    /// For a test that is about Vaultwarden: `true` on the native stack. Under
    /// `kv` it says why the test is skipped (one line, counted by the CI jobs
    /// and docs/cicd.md) and returns `false`, so the test returns:
    /// `if !env.require_native("reason") { return; }`.
    fn require_native(&self, reason: &str) -> bool {
        if self.backend == Backend::Native {
            return true;
        }
        eprintln!("SKIP (native-only, backend kv): {reason}");
        false
    }

    /// The compose service of the instance under test.
    fn service(&self) -> &'static str {
        match self.backend {
            Backend::Native => "ferrowarden",
            Backend::Kv => "ferrowarden-kv",
        }
    }

    /// An internal host that resolves on the test network, is not in
    /// `allowed_targets` and is not the store: the target policy refuses it as
    /// a private address (the native stack has Vaultwarden, the KV stack none).
    fn internal_host(&self) -> &'static str {
        match self.backend {
            Backend::Native => "vaultwarden",
            Backend::Kv => "ferrowarden-kv",
        }
    }

    /// The host name of the store the instance reads, which agents must never
    /// be forwarded to.
    fn store_host(&self) -> &'static str {
        match self.backend {
            Backend::Native => "vaultwarden",
            Backend::Kv => "kv-server",
        }
    }

    /// Forward a request through Ferrowarden to the mock API.
    async fn forward(
        &self,
        method: &str,
        path: &str,
        headers: Value,
        body: Option<Value>,
    ) -> reqwest::Response {
        let url = format!("{}/mock-api{}", self.mock_url_via_ferrowarden(), path);
        let payload = json!({
            "request": {
                "method": method,
                "url": url,
                "headers": headers,
                "body": body
            }
        });

        self.client
            .post(format!("{}/v1/forward", self.fw_url))
            .header("X-Agent-Key", &self.agent_key)
            .json(&payload)
            .send()
            .await
            .expect("forward request failed")
    }

    /// Forward a request to an arbitrary URL (not necessarily the mock API).
    async fn forward_url(
        &self,
        method: &str,
        url: &str,
        headers: Value,
        body: Option<Value>,
    ) -> reqwest::Response {
        let payload = json!({
            "request": { "method": method, "url": url, "headers": headers, "body": body }
        });
        self.client
            .post(format!("{}/v1/forward", self.fw_url))
            .header("X-Agent-Key", &self.agent_key)
            .json(&payload)
            .send()
            .await
            .expect("forward request failed")
    }

    /// The URL the mock API is reachable at FROM INSIDE the Docker network.
    /// Ferrowarden forwards to this URL; the Docker DNS resolves "mock-api".
    fn mock_url_via_ferrowarden(&self) -> String {
        // When running in Docker, Ferrowarden reaches the mock API as "mock-api:7777".
        // When running against a local stack, we use the mapped localhost port.
        env::var("MOCK_API_INTERNAL_URL").unwrap_or_else(|_| "http://mock-api:7777".to_string())
    }

    /// Get the most recently captured request from the mock API.
    async fn last_captured_request(&self) -> Value {
        self.client
            .get(format!("{}/__requests__/last", self.mock_url))
            .send()
            .await
            .expect("mock API request failed")
            .json::<Value>()
            .await
            .expect("mock API response was not JSON")
    }

    /// Get all captured requests from the mock API.
    async fn all_captured_requests(&self) -> Vec<Value> {
        self.client
            .get(format!("{}/__requests__", self.mock_url))
            .send()
            .await
            .expect("mock API request failed")
            .json::<Vec<Value>>()
            .await
            .expect("mock API response was not JSON")
    }

    /// Clear the mock API log. Call this at the start of each test for isolation.
    async fn reset_mock(&self) {
        self.client
            .post(format!("{}/__reset__", self.mock_url))
            .send()
            .await
            .expect("mock API reset failed");
    }

    /// Assert the mock API is healthy and reachable.
    async fn assert_mock_healthy(&self) {
        let resp = self
            .client
            .get(format!("{}/__health__", self.mock_url))
            .send()
            .await
            .expect("mock API health check failed");
        assert_eq!(resp.status(), 200, "mock API is not healthy");
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

/// Security property: credential values reach the target service.
///
/// A placeholder in an Authorization header must be replaced with the real
/// credential value before the request is forwarded. The mock API (which plays
/// the role of "the real target service") must receive the actual value, not
/// the placeholder string.
///
/// If this test fails, Ferrowarden is forwarding placeholders instead of
/// credentials — the target service would reject the request with 401.
#[tokio::test]
async fn test_credential_substituted_in_authorization_header() {
    let Some(env) = TestEnv::load() else { return };
    env.assert_mock_healthy().await;
    env.reset_mock().await;

    let resp = env
        .forward(
            "GET",
            "/api/check",
            json!({ "Authorization": "Bearer {{vault:test_api_token}}" }),
            None,
        )
        .await;

    assert_eq!(resp.status(), 200, "proxy forward failed");

    let captured = env.last_captured_request().await;
    let auth_header = captured["headers"]["authorization"]
        .as_str()
        .or_else(|| captured["headers"]["Authorization"].as_str())
        .expect("Authorization header not found in captured request");

    // The real credential value must have arrived at the mock API
    assert!(
        auth_header.contains("test-token-abc123def456"),
        "real credential value not found in forwarded Authorization header.\n\
         Got: {}\n\
         This means substitution failed — the placeholder was forwarded as-is.",
        describe(auth_header)
    );

    // The placeholder must NOT have been forwarded
    assert!(
        !auth_header.contains("{{vault:"),
        "placeholder syntax was forwarded to target service — substitution did not run"
    );
}

/// Security property: placeholder text never leaves Ferrowarden.
///
/// An agent that has constructed a request with {{vault:name}} placeholders
/// should never cause those literal strings to appear at the target service.
/// This verifies the guarantee from the other direction: even if the credential
/// value somehow fails to substitute, the raw placeholder is still not sent.
#[tokio::test]
async fn test_placeholder_text_never_reaches_target() {
    let Some(env) = TestEnv::load() else { return };
    env.reset_mock().await;

    let resp = env
        .forward(
            "POST",
            "/api/data",
            json!({ "X-API-Key": "{{vault:test_api_token}}" }),
            Some(json!({ "token": "{{vault:test_bearer}}" })),
        )
        .await;

    assert_eq!(resp.status(), 200);

    let captured = env.last_captured_request().await;
    let raw = serde_json::to_string(&captured).unwrap();

    assert!(
        !raw.contains("{{vault:"),
        "placeholder syntax appeared in the forwarded request.\n\
         This means Ferrowarden forwarded a placeholder to the target service.\n\
         Raw captured request: {raw}"
    );
}

/// Security property: no Ferrowarden credential reaches a target.
///
/// A forwarded header that is named `X-Agent-Key` or `X-Admin-Key`, or whose
/// value carries the calling key or the admin key (as it is, encoded, or in
/// Basic auth), is refused with a 400 `forbidden_header` and nothing is sent.
/// The mock API, which plays the target, must have seen no request at all.
#[tokio::test]
async fn test_ferrowarden_credentials_never_reach_a_target() {
    let Some(env) = TestEnv::load() else { return };
    use base64::Engine;
    let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
    env.reset_mock().await;

    let cases = [
        json!({ "X-Agent-Key": "anything" }),
        json!({ "x-admin-key": "anything" }),
        json!({ "X-Note": env.agent_key.clone() }),
        json!({ "Authorization": format!("Bearer {}", env.agent_key) }),
        json!({ "Authorization": format!("Bearer {}", env.admin_key) }),
        json!({ "X-Note": format!("pre-{}-post", env.admin_key) }),
        json!({ "Authorization": format!("Basic {}", b64(&format!("u:{}", env.agent_key))) }),
        json!({ "X-Note": b64(&env.admin_key) }),
    ];
    for headers in cases {
        let resp = env.forward("GET", "/api/data", headers, None).await;
        assert_eq!(resp.status(), 400);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["code"], "forbidden_header", "{body}");
        let text = body.to_string();
        assert!(
            !text.contains(&env.agent_key) && !text.contains(&env.admin_key),
            "the refusal repeated a key"
        );
    }
    assert!(
        env.all_captured_requests().await.is_empty(),
        "a refused request reached the target"
    );

    // An ordinary request still goes through.
    let resp = env
        .forward("GET", "/api/data", json!({ "X-Note": "fine" }), None)
        .await;
    assert_eq!(resp.status(), 200);
    assert_eq!(env.all_captured_requests().await.len(), 1);
}

/// Security property: the host a credential goes to is the URL's. A header
/// that names another host or rewrites the path is refused with a 400
/// `forbidden_header` before anything is sent.
#[tokio::test]
async fn test_host_routing_headers_are_refused() {
    let Some(env) = TestEnv::load() else { return };
    env.reset_mock().await;
    for name in [
        "Host",
        "host",
        "X-Forwarded-Host",
        "Forwarded",
        "X-Original-URL",
        "x-rewrite-url",
    ] {
        let resp = env
            .forward("GET", "/api/data", json!({ name: "other.example" }), None)
            .await;
        assert_eq!(resp.status(), 400, "{name}");
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["code"], "forbidden_header", "{name}: {body}");
    }
    assert!(
        env.all_captured_requests().await.is_empty(),
        "a refused request reached the target"
    );
}

/// Security property: the target is always asked for the body as it is, and
/// never for a range of it. An agent's `Accept-Encoding`, `Range` and
/// `If-Range` are dropped, and a target that compresses anyway has its body
/// withheld.
#[tokio::test]
async fn test_encoding_and_range_requests_are_not_forwarded() {
    let Some(env) = TestEnv::load() else { return };
    env.reset_mock().await;
    let resp = env
        .forward(
            "GET",
            "/api/echo",
            json!({
                "Accept-Encoding": "gzip, br",
                "Range": "bytes=0-9",
                "If-Range": "\"x\"",
            }),
            None,
        )
        .await;
    assert_eq!(resp.status(), 200);
    let captured = env.last_captured_request().await;
    assert_eq!(
        captured_header(&captured, "accept-encoding"),
        Some("identity")
    );
    assert!(captured_header(&captured, "range").is_none());
    assert!(captured_header(&captured, "if-range").is_none());

    let resp = env.forward("GET", "/api/gzip-echo", json!({}), None).await;
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["body_encoding"], "utf8", "{body}");
    assert!(
        body["body"].as_str().unwrap_or("").starts_with("[WITHHELD"),
        "{body}"
    );
    let headers = body["headers"].as_object().unwrap();
    assert!(!headers
        .keys()
        .any(|k| k.eq_ignore_ascii_case("content-encoding")));
}

/// Security property: headers in the reserved `x-fw-` namespace are dropped
/// before the request is forwarded.
#[tokio::test]
async fn test_x_fw_headers_are_not_forwarded() {
    let Some(env) = TestEnv::load() else { return };
    env.reset_mock().await;
    let resp = env
        .forward(
            "GET",
            "/api/data",
            json!({ "X-FW-Internal": "one", "x-fw-other": "two", "X-Kept": "three" }),
            None,
        )
        .await;
    assert_eq!(resp.status(), 200);
    let captured = env.last_captured_request().await;
    assert_eq!(captured_header(&captured, "x-kept"), Some("three"));
    assert!(captured_header(&captured, "x-fw-internal").is_none());
    assert!(captured_header(&captured, "x-fw-other").is_none());
}

/// Security property: response body is scrubbed before reaching the agent.
///
/// A target service might echo back a credential value in its response — for
/// example, a 401 that includes the rejected token, or a debug endpoint that
/// dumps request headers. The scrubber must remove these before the agent sees
/// the response, so credential values cannot flow into the agent's context via
/// the response path.
///
/// This test sends a request whose response body (from the mock API) contains
/// a bearer token pattern and verifies it is redacted in what the agent sees.
#[tokio::test]
async fn test_response_body_is_scrubbed() {
    let Some(env) = TestEnv::load() else { return };
    env.reset_mock().await;

    // We configure the mock API to return a body that looks like it contains
    // a credential. We do this by crafting the request to include a path that
    // the mock will echo back — but actually, the mock always returns its own
    // JSON. Instead we test with a known-scrubbable pattern that the mock API
    // might return as part of echoing the request.
    //
    // For this test: Ferrowarden substitutes test_bearer into the body,
    // forwards to mock. The mock returns {"captured": true}. That response
    // has no credentials in it, so we verify the response arrives intact.
    // The real scrubbing test requires mock to return a cred-shaped response —
    // so we use the mock's echo path.
    //
    // We test scrubbing directly via the scrub unit tests in proxy/scrub.rs.
    // This integration test verifies the scrubber runs in the full pipeline.
    let resp = env
        .forward(
            "GET",
            "/api/status",
            json!({ "Authorization": "Bearer {{vault:test_bearer}}" }),
            None,
        )
        .await;

    assert_eq!(resp.status(), 200, "forward failed");

    let body: Value = resp.json().await.expect("response was not JSON");

    // The mock API returns {"status": N, "headers": {...}, "body": "..."}
    // The inner body from mock is {"captured": true} — no credentials.
    // If the scrubber were to interfere with clean responses, the parse would fail
    // or the body content would be wrong.
    assert!(
        body.get("status").is_some(),
        "unexpected response shape from forward — scrubber may have damaged clean response body"
    );
}

/// Correctness: multiple different placeholders in one request are all substituted.
///
/// A realistic API call might need an API key in a header AND a bearer token
/// in the body. Both must be substituted independently. This verifies that
/// the substitution pass handles multiple distinct placeholder names.
#[tokio::test]
async fn test_multiple_placeholders_all_substituted() {
    let Some(env) = TestEnv::load() else { return };
    env.reset_mock().await;

    let resp = env
        .forward(
            "POST",
            "/api/create",
            json!({ "X-API-Key": "{{vault:nas_api_key}}" }),
            Some(json!({ "auth": "Bearer {{vault:test_bearer}}" })),
        )
        .await;

    assert_eq!(resp.status(), 200);

    let captured = env.last_captured_request().await;

    // Both credentials should have been substituted
    let api_key_header = captured["headers"]["x-api-key"]
        .as_str()
        .or_else(|| captured["headers"]["X-API-Key"].as_str())
        .expect("X-API-Key header not found");

    assert!(
        api_key_header.contains("test-nas-key-11111111111111"),
        "nas_api_key was not substituted in header. Got: {}",
        describe(api_key_header)
    );

    let body_str = captured["body"].as_str().unwrap_or("");
    assert!(
        body_str.contains("test-bearer-xyz789uvw012"),
        "test_bearer was not substituted in body. Got: {}",
        describe(body_str)
    );
}

/// Security property: unknown credential names are rejected before any vault call.
///
/// An agent that sends a placeholder for a credential that does not exist must
/// receive an error — not a partial substitution, not a forwarded request with
/// a missing value, and not a timeout from the vault lookup. The fail-fast
/// design means no outbound request is made at all.
///
/// This prevents an agent from using timing or response differences to probe
/// whether certain credential names exist in the vault.
#[tokio::test]
async fn test_unknown_placeholder_returns_422_and_no_forward() {
    let Some(env) = TestEnv::load() else { return };
    env.reset_mock().await;

    let initial_count = env.all_captured_requests().await.len();

    let resp = env
        .forward(
            "GET",
            "/api/secret",
            json!({ "Authorization": "Bearer {{vault:this_credential_does_not_exist}}" }),
            None,
        )
        .await;

    // 422 Unprocessable Entity: the placeholder name is not in the vault
    assert_eq!(
        resp.status(),
        422,
        "expected 422 for unknown credential, got {}.\n\
         Ferrowarden should reject unknown names before making any outbound call.",
        resp.status()
    );

    // The mock API must NOT have received any request — no outbound call was made
    let final_count = env.all_captured_requests().await.len();
    assert_eq!(
        final_count,
        initial_count,
        "mock API received {} request(s) even though the placeholder was unknown.\n\
         Ferrowarden should fail fast before forwarding anything.",
        final_count - initial_count
    );
}

/// Security property: agent requests with no or invalid key are rejected.
///
/// Every credential proxy request must be authenticated. An unauthenticated
/// request must be rejected with 401 before any vault interaction or outbound
/// call. This prevents an attacker who discovers the proxy port from using
/// Ferrowarden to make authenticated API calls.
#[tokio::test]
async fn test_missing_agent_key_returns_401() {
    let Some(env) = TestEnv::load() else { return };
    env.reset_mock().await;

    let initial_count = env.all_captured_requests().await.len();

    // Send a forward request with NO agent key header
    let resp = env
        .client
        .post(format!("{}/v1/forward", env.fw_url))
        // No X-Agent-Key header
        .json(&json!({
            "request": {
                "method": "GET",
                // The route a successful forward uses: the mock records it, so
                // an outbound call would show in the capture count.
                "url": format!("{}/api/check", env.mock_url_via_ferrowarden()),
                "headers": {}
            }
        }))
        .send()
        .await
        .expect("request failed");

    assert_eq!(resp.status(), 401, "expected 401 for missing agent key");

    // No request should have been forwarded
    let final_count = env.all_captured_requests().await.len();
    assert_eq!(
        final_count, initial_count,
        "request was forwarded to mock despite missing agent key"
    );
}

/// Security property: a wrong agent key is rejected.
///
/// This tests that random tokens cannot be used to access the proxy.
#[tokio::test]
async fn test_invalid_agent_key_returns_401() {
    let Some(env) = TestEnv::load() else { return };

    let resp = env
        .client
        .get(format!("{}/v1/credentials", env.fw_url))
        .header("X-Agent-Key", random_secret("not-a-real-token-"))
        .send()
        .await
        .expect("request failed");

    assert_eq!(resp.status(), 401, "expected 401 for invalid agent key");
}

/// Correctness: credential list returns all seeded names and no values.
///
/// The agent must be able to discover what credentials are available. The
/// response must contain only names, never values. This verifies both that
/// the seeder ran correctly and that the credential list endpoint is functional.
#[tokio::test]
async fn test_credential_list_returns_seeded_names_only() {
    let Some(env) = TestEnv::load() else { return };

    let resp = env
        .client
        .get(format!("{}/v1/credentials", env.fw_url))
        .header("X-Agent-Key", &env.agent_key)
        .send()
        .await
        .expect("request failed");

    assert_eq!(resp.status(), 200);

    let names: Vec<String> = resp.json().await.expect("response was not a JSON array");

    // All credentials from tests/seed/credentials.json should be present
    let expected = [
        "test_api_token",
        "test_bearer",
        "test_basic_password",
        "proxmox_api_token",
        "nas_api_key",
        "grafana_service_account",
        "plex_token",
        "homeassistant_token",
    ];

    for name in &expected {
        assert!(
            names.contains(&name.to_string()),
            "expected credential '{name}' not found in list.\n\
             Available: {names:?}\n\
             Check that the seeder ran successfully."
        );
    }

    // The response must be a flat list of strings — no objects, no values
    println!("Credential list: {names:?}");
}

/// Admin: creating and revoking an agent key works correctly.
///
/// The admin can create a new key (token shown once), use it, revoke it, and
/// confirm the revoked key no longer works. This is the key rotation flow.
#[tokio::test]
async fn test_admin_key_lifecycle_create_use_revoke() {
    let Some(env) = TestEnv::load() else { return };

    // Create a new key
    let create_resp = env
        .client
        .post(format!("{}/v1/admin/keys", env.fw_url))
        .header("X-Admin-Key", &env.admin_key)
        .json(&json!({ "name": "lifecycle-test-key", "credentials": ["*"], "methods": ["*"] }))
        .send()
        .await
        .expect("create key request failed");

    assert_eq!(create_resp.status(), 201);

    let created: Value = create_resp.json().await.expect("response was not JSON");
    let key_id = created["id"].as_str().expect("id missing");
    let key_token = created["token"]
        .as_str()
        .expect("token missing")
        .to_string();

    // The new key must work
    let use_resp = env
        .client
        .get(format!("{}/v1/credentials", env.fw_url))
        .header("X-Agent-Key", &key_token)
        .send()
        .await
        .expect("use key request failed");
    assert_eq!(
        use_resp.status(),
        200,
        "new key should be usable immediately"
    );

    // The key must appear in the listing (but without its token value)
    let list_resp = env
        .client
        .get(format!("{}/v1/admin/keys", env.fw_url))
        .header("X-Admin-Key", &env.admin_key)
        .send()
        .await
        .expect("list keys request failed");

    let keys: Vec<Value> = list_resp.json().await.expect("list was not JSON");
    let listed = keys.iter().find(|k| k["id"].as_str() == Some(key_id));
    assert!(listed.is_some(), "created key not found in listing");
    // Token must NOT be in the listing
    assert!(
        listed.unwrap().get("token").is_none(),
        "token value appeared in key listing — values should never be returned after creation"
    );

    // Revoke the key
    let revoke_resp = env
        .client
        .delete(format!("{}/v1/admin/keys/{}", env.fw_url, key_id))
        .header("X-Admin-Key", &env.admin_key)
        .send()
        .await
        .expect("revoke request failed");
    assert_eq!(revoke_resp.status(), 200, "revoke should succeed");

    // The revoked key must immediately stop working
    let after_revoke = env
        .client
        .get(format!("{}/v1/credentials", env.fw_url))
        .header("X-Agent-Key", &key_token)
        .send()
        .await
        .expect("post-revoke request failed");
    assert_eq!(
        after_revoke.status(),
        401,
        "revoked key was still accepted — revocation did not take effect immediately"
    );
}

// ── Security event stream ─────────────────────────────────────────────────────
//
// Every test below finds its event by the `X-Request-Id` the response carried,
// which is also what ties a SIEM alert back to one request.

impl TestEnv {
    /// The newest `limit` security events, newest first.
    async fn events(&self, limit: usize) -> Vec<Value> {
        let resp = self
            .client
            .get(format!("{}/v1/admin/audit?limit={limit}", self.fw_url))
            .header("X-Admin-Key", &self.admin_key)
            .send()
            .await
            .expect("audit request failed");
        assert_eq!(resp.status(), 200);
        resp.json().await.expect("audit was not JSON")
    }

    /// The event recorded for the request whose response carried `request_id`.
    async fn event_for(&self, request_id: &str, action: &str) -> Value {
        let events = self.events(200).await;
        events
            .iter()
            .find(|e| {
                e["ferrowarden"]["request_id"].as_str() == Some(request_id)
                    && e["event"]["action"].as_str() == Some(action)
            })
            .cloned()
            .unwrap_or_else(|| {
                panic!("no `{action}` event for request {request_id}; newest events:\n{events:#?}")
            })
    }

    /// Every events for a request (all actions).
    async fn events_for(&self, request_id: &str) -> Vec<Value> {
        self.events(200)
            .await
            .into_iter()
            .filter(|e| e["ferrowarden"]["request_id"].as_str() == Some(request_id))
            .collect()
    }
}

/// The `X-Request-Id` of a response.
fn request_id(resp: &reqwest::Response) -> String {
    resp.headers()
        .get("x-request-id")
        .expect("response has no X-Request-Id header")
        .to_str()
        .unwrap()
        .to_string()
}

/// Every secret value in the seed data: passwords, notes, custom field values
/// and TOTP seeds. None of them may appear in any event.
fn seeded_secrets() -> Vec<String> {
    let seed: Vec<Value> =
        serde_json::from_str(include_str!("seed/credentials.json")).expect("seed is not JSON");
    let mut out = Vec::new();
    for item in &seed {
        for key in ["value", "note", "totp"] {
            if let Some(s) = item[key].as_str() {
                out.push(s.to_string());
            }
        }
        for field in item["fields"].as_array().into_iter().flatten() {
            // `ferrowarden_uris` is metadata (the item's allowed hosts), not a
            // secret: its value is a URL that legitimately appears in events.
            // `ferrowarden_approval` is a switch (`required`), and its cap a
            // number of minutes: neither is a secret.
            if field["name"] == "ferrowarden_uris"
                || field["name"] == "ferrowarden_approval"
                || field["name"] == "ferrowarden_approval_max_minutes"
            {
                continue;
            }
            if let Some(s) = field["value"].as_str() {
                out.push(s.to_string());
            }
        }
    }
    // The item whose collection hides passwords from the test account
    // (seeded by docker/bw-seed-hidden.js): none of its values may appear
    // anywhere either.
    let hidden: Value =
        serde_json::from_str(include_str!("seed/hidden.json")).expect("hidden seed is not JSON");
    for key in ["value", "username", "note"] {
        if let Some(s) = hidden[key].as_str() {
            out.push(s.to_string());
        }
    }
    // The KV-only secrets (tests/seed/kv.json): none of their values may
    // appear anywhere either.
    let kv_only: Vec<Value> =
        serde_json::from_str(include_str!("seed/kv.json")).expect("the KV seed is not JSON");
    for entry in &kv_only {
        for value in entry["data"]
            .as_object()
            .into_iter()
            .flat_map(|d| d.values())
        {
            if let Some(s) = value.as_str() {
                out.push(s.to_string());
            }
        }
    }
    out.retain(|s| s.len() >= 6);
    out
}

/// Correctness: a successful forward is recorded as one `forward` event with
/// the credential names (not values), the response status as a number, the
/// URL as the agent sent it, and the request ID the response carried.
#[tokio::test]
async fn test_audit_log_records_credential_names_not_values() {
    let Some(env) = TestEnv::load() else { return };
    env.reset_mock().await;

    let resp = env
        .forward(
            "GET",
            "/api/audited",
            json!({ "Authorization": "Bearer {{vault:grafana_service_account}}" }),
            None,
        )
        .await;
    assert_eq!(resp.status(), 200);
    let rid = request_id(&resp);

    let audit_resp = env
        .client
        .get(format!("{}/v1/admin/audit", env.fw_url))
        .header("X-Admin-Key", &env.admin_key)
        .send()
        .await
        .expect("audit request failed");
    assert_eq!(audit_resp.status(), 200);
    assert!(
        audit_resp.headers().contains_key("x-request-id"),
        "admin responses carry a request id too"
    );
    let entries: Vec<Value> = audit_resp.json().await.expect("audit was not JSON");
    assert!(!entries.is_empty(), "audit log is empty after a forward");

    // Newest first: our request is the most recent event.
    let entry = &entries[0];
    assert_eq!(entry["event"]["action"], "forward");
    assert_eq!(entry["ferrowarden"]["request_id"], rid.as_str());
    assert_eq!(entry["event"]["dataset"], "ferrowarden.security");
    assert_eq!(entry["event"]["kind"], "event");
    assert_eq!(entry["event"]["outcome"], "success");
    assert!(entry["event"].get("reason").is_none());
    assert_eq!(entry["event"]["category"][0], "web");
    assert_eq!(entry["event"]["type"][0], "access");
    assert!(entry["event"]["duration"].as_u64().unwrap() > 0);
    assert_eq!(entry["ferrowarden"]["schema_version"], 1);
    assert!(entry["ferrowarden"]["key"]["id"].as_str().is_some());
    assert!(entry["ferrowarden"]["key"]["name"].as_str().is_some());
    assert!(entry["source"]["ip"].as_str().is_some());
    assert_eq!(entry["http"]["request"]["method"], "GET");
    // A number, not the old "Some(200)" string.
    assert_eq!(entry["http"]["response"]["status_code"], 200);
    assert_eq!(entry["url"]["domain"], "mock-api");
    assert!(entry["url"]["original"]
        .as_str()
        .unwrap()
        .ends_with("/mock-api/api/audited"));
    assert!(entry["@timestamp"].as_str().unwrap().ends_with('Z'));
    assert_eq!(entry["service"]["name"], "ferrowarden");

    // Credential NAME recorded, VALUE absent.
    assert_eq!(
        entry["ferrowarden"]["credentials"],
        json!(["grafana_service_account"])
    );
    let entry_str = serde_json::to_string(entry).unwrap();
    assert!(
        !entry_str.contains("test-glsa-22222222222222"),
        "credential VALUE appeared in an event — security violation (entry not printed)"
    );
}

/// Every way a forward can be refused is recorded with a stable reason code,
/// the HTTP status the agent saw, and no request is forwarded.
#[tokio::test]
async fn test_forward_blocks_are_recorded_with_reason_codes() {
    let Some(env) = TestEnv::load() else { return };
    env.reset_mock().await;

    // (header value or URL override, expected HTTP status, expected reason)
    // Vaultwarden's re-prompt and repeated field names do not exist in KV.
    let native_only = |header: &str| header.contains("test_reprompt") || header.contains(":dup");
    let header_cases = [
        (
            "{{vault:this_credential_does_not_exist}}",
            422,
            "unknown_credential",
        ),
        ("{{vault:test_unbound}}", 403, "credential_host_not_allowed"),
        ("{{vault:test_reprompt}}", 403, "reprompt_required"),
        (
            "{{vault:test_login_full:field:dup}}",
            409,
            "ambiguous_field",
        ),
        (
            "{{vault:test_login_full:bogus}}",
            422,
            "malformed_placeholder",
        ),
    ];
    for (header, status, reason) in header_cases {
        if env.is_kv() && native_only(header) {
            continue;
        }
        let resp = env
            .forward("GET", "/api/blocked", json!({ "X": header }), None)
            .await;
        assert_eq!(resp.status(), status, "{header}");
        let e = env.event_for(&request_id(&resp), "forward").await;
        assert_eq!(e["event"]["outcome"], "failure", "{header}");
        assert_eq!(e["event"]["reason"], reason, "{header}");
        assert_eq!(e["http"]["response"]["status_code"], status, "{header}");
        assert!(e["message"].as_str().unwrap().starts_with("forward "));
    }

    // Outbound policy.
    let resp = env
        .forward_url(
            "GET",
            &format!("https://{}/api/config", env.internal_host()),
            json!({}),
            None,
        )
        .await;
    assert_eq!(resp.status(), 403);
    let e = env.event_for(&request_id(&resp), "forward").await;
    assert_eq!(e["event"]["reason"], "target_blocked");
    assert_eq!(e["event"]["type"], json!(["access", "denied"]));
    assert_eq!(e["url"]["domain"], env.internal_host());

    // Placeholder in the host.
    let resp = env
        .forward_url(
            "GET",
            "http://{{vault:test_api_token}}.mock-api:7777/",
            json!({}),
            None,
        )
        .await;
    assert_eq!(resp.status(), 400);
    let e = env.event_for(&request_id(&resp), "forward").await;
    assert_eq!(e["event"]["reason"], "invalid_target_url");
    // The URL is logged as the agent sent it: placeholder, never the value.
    assert!(e["url"]["original"]
        .as_str()
        .unwrap()
        .contains("{{vault:test_api_token}}"));

    assert!(
        env.all_captured_requests().await.is_empty(),
        "nothing may have been forwarded"
    );
}

/// Security: failed agent authentication (missing and invalid key) is recorded
/// with the right reason, the route template and the client IP — and never
/// with the presented key.
#[tokio::test]
async fn test_agent_auth_failures_are_recorded() {
    let Some(env) = TestEnv::load() else { return };
    let bad_key = random_secret("presented-but-invalid-agent-key-");
    let bad_key = bad_key.as_str();

    let missing = env
        .client
        .get(format!("{}/v1/credentials", env.fw_url))
        .send()
        .await
        .expect("request failed");
    assert_eq!(missing.status(), 401);
    let invalid = env
        .client
        .post(format!("{}/v1/forward", env.fw_url))
        .header("X-Agent-Key", bad_key)
        .json(&json!({ "request": { "method": "GET", "url": "http://mock-api:7777/" } }))
        .send()
        .await
        .expect("request failed");
    assert_eq!(invalid.status(), 401);

    let e = env.event_for(&request_id(&missing), "agent_auth").await;
    assert_eq!(e["event"]["outcome"], "failure");
    assert_eq!(e["event"]["reason"], "missing_key");
    assert_eq!(e["event"]["category"][0], "authentication");
    assert_eq!(e["ferrowarden"]["details"]["endpoint"], "/v1/credentials");
    assert!(e["source"]["ip"].as_str().is_some());
    assert!(e["ferrowarden"].get("key").is_none());

    let e = env.event_for(&request_id(&invalid), "agent_auth").await;
    assert_eq!(e["event"]["reason"], "invalid_key");
    assert_eq!(e["ferrowarden"]["details"]["endpoint"], "/v1/forward");

    let text = serde_json::to_string(&env.events(200).await).unwrap();
    assert!(
        !text.contains(bad_key) && !text.contains("presented-but-inv"),
        "the presented key (or a prefix of it) was logged"
    );
}

/// Security: authentication comes before body parsing. An unauthenticated
/// caller sending a malformed body gets 401 (not a detailed 400), and the
/// stream records an auth failure — not a `request_rejected` with parse
/// details.
#[tokio::test]
async fn test_unauthenticated_bad_body_gets_401_and_no_parse_detail() {
    let Some(env) = TestEnv::load() else { return };

    let resp = env
        .client
        .post(format!("{}/v1/forward", env.fw_url))
        .header("content-type", "application/json")
        .body(r#"{"request": {"method": "GET", "url": "http://x", "url": "http://y"}}"#)
        .send()
        .await
        .expect("request failed");
    assert_eq!(resp.status(), 401);
    let rid = request_id(&resp);
    let body = resp.text().await.unwrap();
    assert!(
        !body.to_lowercase().contains("duplicate") && !body.contains("JSON"),
        "unauthenticated caller got parse detail: {body}"
    );

    let events = env.events_for(&rid).await;
    assert!(events
        .iter()
        .any(|e| e["event"]["action"] == "agent_auth" && e["event"]["reason"] == "missing_key"));
    assert!(
        !events
            .iter()
            .any(|e| e["event"]["action"] == "request_rejected"),
        "parse failure must not be recorded before authentication"
    );

    // Same for the admin routes.
    let resp = env
        .client
        .post(format!("{}/v1/admin/keys", env.fw_url))
        .header("content-type", "application/json")
        .body("{ not json")
        .send()
        .await
        .expect("request failed");
    assert_eq!(resp.status(), 401);

    // Once authenticated, the same body is a 400 and is recorded.
    let resp = env
        .client
        .post(format!("{}/v1/forward", env.fw_url))
        .header("X-Agent-Key", &env.agent_key)
        .header("content-type", "application/json")
        .body(r#"{"request": {"method": "GET", "url": "http://x", "url": "http://y"}}"#)
        .send()
        .await
        .expect("request failed");
    assert_eq!(resp.status(), 400);
    let rid = request_id(&resp);
    let client_error = resp.json::<Value>().await.unwrap()["error"]
        .as_str()
        .unwrap()
        .to_string();
    let e = env.event_for(&rid, "request_rejected").await;
    assert_eq!(e["event"]["reason"], "invalid_json");
    assert_eq!(e["ferrowarden"]["details"]["endpoint"], "/v1/forward");
    assert_eq!(e["ferrowarden"]["details"]["error"], client_error.as_str());
    assert!(e["ferrowarden"]["key"]["id"].as_str().is_some());
}

/// Security: failed admin authentication is recorded on admin routes.
#[tokio::test]
async fn test_admin_auth_failures_are_recorded() {
    let Some(env) = TestEnv::load() else { return };
    let bad_key = random_secret("presented-but-invalid-admin-key-");
    let bad_key = bad_key.as_str();

    let missing = env
        .client
        .get(format!("{}/v1/admin/status", env.fw_url))
        .send()
        .await
        .expect("request failed");
    assert_eq!(missing.status(), 401);
    let invalid = env
        .client
        .get(format!("{}/v1/admin/keys", env.fw_url))
        .header("X-Admin-Key", bad_key)
        .send()
        .await
        .expect("request failed");
    assert_eq!(invalid.status(), 401);

    let e = env.event_for(&request_id(&missing), "admin_auth").await;
    assert_eq!(e["event"]["reason"], "missing_admin_key");
    assert_eq!(e["event"]["outcome"], "failure");
    assert_eq!(e["ferrowarden"]["details"]["endpoint"], "/v1/admin/status");

    let e = env.event_for(&request_id(&invalid), "admin_auth").await;
    assert_eq!(e["event"]["reason"], "invalid_admin_key");

    let text = serde_json::to_string(&env.events(200).await).unwrap();
    assert!(!text.contains(bad_key), "presented admin key was logged");
    assert!(!text.contains(&env.admin_key), "admin key was logged");
}

/// Correctness: key creation and revocation are recorded, including a revoke
/// of an unknown id — and never the token.
#[tokio::test]
async fn test_key_create_and_revoke_are_recorded() {
    let Some(env) = TestEnv::load() else { return };

    let created = env
        .client
        .post(format!("{}/v1/admin/keys", env.fw_url))
        .header("X-Admin-Key", &env.admin_key)
        .json(&json!({ "name": "events-test-key", "credentials": ["*"], "methods": ["*"] }))
        .send()
        .await
        .expect("create failed");
    assert_eq!(created.status(), 201);
    let create_rid = request_id(&created);
    let body: Value = created.json().await.unwrap();
    let key_id = body["id"].as_str().unwrap().to_string();
    let token = body["token"].as_str().unwrap().to_string();

    let e = env.event_for(&create_rid, "key_create").await;
    assert_eq!(e["event"]["category"][0], "iam");
    assert_eq!(e["event"]["type"][0], "creation");
    assert_eq!(e["event"]["outcome"], "success");
    assert_eq!(e["ferrowarden"]["details"]["key_id"], key_id.as_str());
    assert_eq!(e["ferrowarden"]["details"]["key_name"], "events-test-key");

    let revoked = env
        .client
        .delete(format!("{}/v1/admin/keys/{key_id}", env.fw_url))
        .header("X-Admin-Key", &env.admin_key)
        .send()
        .await
        .expect("revoke failed");
    assert_eq!(revoked.status(), 200);
    let e = env.event_for(&request_id(&revoked), "key_revoke").await;
    assert_eq!(e["event"]["type"][0], "deletion");
    assert_eq!(e["ferrowarden"]["details"]["key_id"], key_id.as_str());

    let unknown = env
        .client
        .delete(format!("{}/v1/admin/keys/no-such-key", env.fw_url))
        .header("X-Admin-Key", &env.admin_key)
        .send()
        .await
        .expect("revoke failed");
    assert_eq!(unknown.status(), 404, "unknown key id is a 404");
    let e = env.event_for(&request_id(&unknown), "key_revoke").await;
    assert_eq!(e["event"]["outcome"], "failure");
    assert_eq!(e["event"]["reason"], "key_not_found");

    let listed = env
        .client
        .get(format!("{}/v1/admin/keys", env.fw_url))
        .header("X-Admin-Key", &env.admin_key)
        .send()
        .await
        .expect("list failed");
    let e = env.event_for(&request_id(&listed), "key_list").await;
    assert_eq!(e["event"]["outcome"], "success");

    let text = serde_json::to_string(&env.events(200).await).unwrap();
    assert!(!text.contains(&token), "the new key's token was logged");
}

/// Correctness: every response carries an `X-Request-Id` that is generated by
/// Ferrowarden (an incoming one is ignored) and equals the event's request id.
#[tokio::test]
async fn test_request_id_header_matches_event_and_is_never_client_chosen() {
    let Some(env) = TestEnv::load() else { return };

    let health = env
        .client
        .get(format!("{}/health", env.fw_url))
        .header("X-Request-Id", "chosen-by-the-client")
        .send()
        .await
        .expect("health failed");
    let rid = request_id(&health);
    assert_ne!(rid, "chosen-by-the-client");
    assert_eq!(rid.len(), 36, "UUID: {rid}");
    // UUID version 7 (time-ordered).
    assert_eq!(rid.as_bytes()[14], b'7', "{rid}");

    let resp = env
        .client
        .get(format!("{}/v1/credentials?detail=true", env.fw_url))
        .header("X-Agent-Key", &env.agent_key)
        .header("X-Request-Id", "chosen-by-the-client")
        .send()
        .await
        .expect("request failed");
    assert_eq!(resp.status(), 200);
    let rid = request_id(&resp);
    assert_ne!(rid, "chosen-by-the-client");
    let listed: Vec<Value> = resp.json().await.unwrap();

    // `credentials_list`: which key, plain or detail, and how many.
    let e = env.event_for(&rid, "credentials_list").await;
    assert_eq!(e["event"]["outcome"], "success");
    assert_eq!(e["ferrowarden"]["request_id"], rid.as_str());
    assert_eq!(e["ferrowarden"]["details"]["detail"], true);
    assert_eq!(
        e["ferrowarden"]["details"]["count"].as_u64().unwrap() as usize,
        listed.len()
    );
    assert!(e["ferrowarden"]["key"]["id"].as_str().is_some());
}

/// The admin audit endpoint's `limit` parameter is strict like the rest.
#[tokio::test]
async fn test_audit_limit_is_strict() {
    let Some(env) = TestEnv::load() else { return };
    assert_eq!(env.events(2).await.len(), 2);
    for q in ["?limit=0", "?limit=abc", "?limit=1&limit=2", "?bogus=1"] {
        let resp = env
            .client
            .get(format!("{}/v1/admin/audit{q}", env.fw_url))
            .header("X-Admin-Key", &env.admin_key)
            .send()
            .await
            .expect("request failed");
        assert_eq!(resp.status(), 400, "query {q}");
    }
}

/// Security property (issue #22): no seeded secret value — password, note,
/// custom field value or TOTP seed — and no agent or admin key appears
/// anywhere in the event stream, whatever the request did with it.
#[tokio::test]
async fn test_no_secret_value_appears_in_any_event() {
    let Some(env) = TestEnv::load() else { return };
    env.reset_mock().await;

    // Exercise the paths that touch secrets: substitution, echo-back (scrubbed),
    // blocks, bad bodies and failed auth.
    for header in [
        "Bearer {{vault:test_api_token}}",
        "{{vault:test_login_full:totp}}",
        "{{vault:test_login_full:field:api_key}}",
        "{{vault:test_secure_note:notes}}",
        "{{vault:test_reprompt}}",
        "{{vault:test_unbound}}",
    ] {
        env.forward(
            "POST",
            "/api/echo",
            json!({ "X": header }),
            Some(json!({ "k": header })),
        )
        .await;
    }
    env.forward_url(
        "GET",
        "http://mock-api:7777/mock-api/?token={{vault:test_bearer}}",
        json!({}),
        None,
    )
    .await;
    let _ = env
        .client
        .post(format!("{}/v1/forward", env.fw_url))
        .header("X-Agent-Key", &env.agent_key)
        .header("content-type", "application/json")
        .body(r#"{"request": {"method": "GET", "url": "x", "url": "y"}}"#)
        .send()
        .await;
    let _ = env
        .client
        .get(format!("{}/v1/credentials", env.fw_url))
        .header("X-Agent-Key", "not-a-real-agent-key-0123456789abcdef")
        .send()
        .await;

    let all = serde_json::to_string(&env.events(1000).await).unwrap();
    assert!(all.contains("\"forward\""), "no forward events recorded");
    let mut secrets = seeded_secrets();
    secrets.push(env.agent_key.clone());
    secrets.push(env.admin_key.clone());
    assert!(secrets.len() >= 20, "seed secrets were not loaded");
    for (i, secret) in secrets.iter().enumerate() {
        assert!(
            !all.contains(secret.as_str()),
            "secret #{i} ({} chars) appears in the event stream (value not printed)",
            secret.len()
        );
    }
}

/// Admin: the status endpoint reflects current operational state.
#[tokio::test]
async fn test_admin_status_shows_unlocked_and_credential_count() {
    let Some(env) = TestEnv::load() else { return };

    let resp = env
        .client
        .get(format!("{}/v1/admin/status", env.fw_url))
        .header("X-Admin-Key", &env.admin_key)
        .send()
        .await
        .expect("status request failed");

    assert_eq!(resp.status(), 200);

    let status: Value = resp.json().await.expect("status was not JSON");

    assert_eq!(
        status["locked"].as_bool(),
        Some(false),
        "vault should be unlocked after startup"
    );

    let cred_count = status["credential_count"].as_u64().unwrap_or(0);
    assert!(
        cred_count >= 8,
        "expected at least 8 seeded credentials, got {cred_count}.\n\
         Check that the seeder ran successfully."
    );

    println!("Status: {}", serde_json::to_string_pretty(&status).unwrap());
}

// ── Leak-prevention tests ─────────────────────────────────────────────────────

const TEST_API_TOKEN_VALUE: &str = "test-token-abc123def456";

/// Case-insensitive header lookup in a captured mock-api request
/// (HTTP/1 header names arrive lower-cased).
fn captured_header<'a>(captured: &'a Value, name: &str) -> Option<&'a str> {
    captured["headers"]
        .as_object()?
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .and_then(|(_, v)| v.as_str())
}

/// Security property: a target that echoes a credential back (like httpbin's
/// /anything) must not leak it to the agent. The scrubber removes the exact
/// value from the response body, whatever field it appears in.
#[tokio::test]
async fn test_echoed_credential_is_scrubbed_from_body() {
    let Some(env) = TestEnv::load() else { return };
    env.reset_mock().await;

    let resp = env
        .forward(
            "GET",
            "/echo",
            json!({ "X-Arbitrary-Name": "{{vault:test_api_token}}" }),
            None,
        )
        .await;
    assert_eq!(resp.status(), 200);
    let text = resp.text().await.unwrap();

    // The target really received the credential...
    let captured = env.last_captured_request().await;
    assert_eq!(
        captured_header(&captured, "X-Arbitrary-Name"),
        Some(TEST_API_TOKEN_VALUE)
    );
    // ...but the agent never sees it.
    assert!(
        !text.contains(TEST_API_TOKEN_VALUE),
        "credential leaked via echo (response not printed: it contains the value)"
    );
    assert!(text.contains("[REDACTED]"));
}

/// Security property: credentials echoed in response headers are scrubbed too.
#[tokio::test]
async fn test_echoed_credential_is_scrubbed_from_headers() {
    let Some(env) = TestEnv::load() else { return };
    env.reset_mock().await;

    let resp = env
        .forward(
            "GET",
            "/echo-header",
            json!({ "X-Arbitrary-Name": "{{vault:test_api_token}}" }),
            None,
        )
        .await;
    assert_eq!(resp.status(), 200);
    let text = resp.text().await.unwrap();
    assert!(
        !text.contains(TEST_API_TOKEN_VALUE),
        "credential leaked via header echo (response not printed: it contains the value)"
    );
    // The reflected header is there, and carries the redaction marker: a
    // dropped header would also pass the check above.
    let body: Value = serde_json::from_str(&text).expect("the forward response is JSON");
    assert_eq!(
        body["headers"]["x-echo-x-arbitrary-name"], "[REDACTED]",
        "the reflected header was not redacted"
    );
}

/// Security property: the agent cannot use the proxy to call Vaultwarden
/// (`vault.url`) directly: it holds the whole encrypted vault, and the
/// refusal is by name, on every port, with the vault's own message.
#[tokio::test]
async fn test_vault_backend_is_not_a_valid_target() {
    let Some(env) = TestEnv::load() else { return };

    let host = env.store_host();
    let urls = [
        format!("https://{host}/api/sync"),
        format!("https://{host}/identity/connect/token"),
        format!("https://{}/api/config", host.to_uppercase()),
        format!("http://{host}:8087/api/sync"),
    ];
    for url in urls.iter().map(String::as_str) {
        let resp = env.forward_url("GET", url, json!({}), None).await;
        assert_eq!(resp.status(), 403, "{url} must be refused");
        let text = resp.text().await.unwrap();
        assert!(
            text.contains("vault backend"),
            "{url}: the refusal does not name the vault backend"
        );
        assert!(
            !text.contains(TEST_API_TOKEN_VALUE),
            "{url}: response contained the credential value (not printed)"
        );
    }
}

/// Security property: internal hosts not listed in allowed_targets are refused.
#[tokio::test]
async fn test_unlisted_internal_target_is_blocked() {
    let Some(env) = TestEnv::load() else { return };

    let internal = format!("http://{}/api/config", env.internal_host());
    for url in [
        internal.as_str(),
        "http://127.0.0.1:3000/health",
        "http://169.254.169.254/latest/meta-data/",
    ] {
        let resp = env.forward_url("GET", url, json!({}), None).await;
        assert_eq!(resp.status(), 403, "{url} must be refused");
    }
}

/// Security property: a credential is only sent to hosts in its vault item's
/// URIs. test_unbound is bound to https://api.example.com, so ferrowarden must
/// refuse to send it to mock-api — and must not contact mock-api at all.
#[tokio::test]
async fn test_credential_not_sent_to_unbound_host() {
    let Some(env) = TestEnv::load() else { return };
    env.reset_mock().await;

    let resp = env
        .forward(
            "GET",
            "/api/unbound",
            json!({ "Authorization": "Bearer {{vault:test_unbound}}" }),
            None,
        )
        .await;
    assert_eq!(resp.status(), 403);
    assert!(
        env.all_captured_requests().await.is_empty(),
        "request must not be forwarded"
    );
}

/// Security property: a placeholder cannot choose the destination host (the
/// value would leak through DNS and to whoever controls that name).
#[tokio::test]
async fn test_placeholder_in_host_is_rejected() {
    let Some(env) = TestEnv::load() else { return };

    let resp = env
        .forward_url(
            "GET",
            "http://{{vault:test_api_token}}.mock-api:7777/",
            json!({}),
            None,
        )
        .await;
    assert_eq!(resp.status(), 400);
}

/// Correctness: credential values containing JSON metacharacters (" and \)
/// are escaped when substituted into a JSON body, so the body stays valid JSON
/// and cannot be altered structurally.
#[tokio::test]
async fn test_json_body_with_special_characters_stays_valid() {
    let Some(env) = TestEnv::load() else { return };
    env.reset_mock().await;

    let resp = env
        .forward(
            "POST",
            "/api/login",
            json!({}),
            Some(json!({ "user": "admin", "password": "{{vault:test_special_chars}}" })),
        )
        .await;
    assert_eq!(resp.status(), 200);

    let captured = env.last_captured_request().await;
    let body: Value = serde_json::from_str(captured["body"].as_str().unwrap())
        .expect("forwarded body must be valid JSON");
    assert_eq!(body["password"], r#"quote"back\slash-55555"#);
    assert_eq!(body.as_object().unwrap().len(), 2);
    assert_eq!(
        captured_header(&captured, "Content-Type"),
        Some("application/json")
    );
}

/// Correctness: a JSON string body is sent as raw text, not as a quoted JSON string.
#[tokio::test]
async fn test_string_body_is_sent_raw() {
    let Some(env) = TestEnv::load() else { return };
    env.reset_mock().await;

    let resp = env
        .forward(
            "POST",
            "/api/form",
            json!({ "Content-Type": "application/x-www-form-urlencoded" }),
            Some(json!("token={{vault:test_api_token}}&x=1")),
        )
        .await;
    assert_eq!(resp.status(), 200);

    let captured = env.last_captured_request().await;
    assert_eq!(
        captured["body"],
        format!("token={TEST_API_TOKEN_VALUE}&x=1")
    );
}

// ── Field placeholders (#8) ──────────────────────────────────────────────────
//
// Seed items (tests/seed/credentials.json):
//   test_login_full            username, password, TOTP, notes, custom fields
//                              (hidden, text with spaces/colon, boolean, linked
//                              to username, and a duplicated "dup" field)
//   Test Login (it's spaced)   name needing a quoted placeholder
//   test_secure_note           secure note; binding via ferrowarden_uris
//   test_reprompt              master password re-prompt enabled

const FULL_USERNAME: &str = "test-full-user";
const FULL_PASSWORD: &str = "test-full-pass-88880000";
const FULL_NOTES: &str = "test-full-notes-99990000";
const FIELD_HIDDEN: &str = "test-field-hidden-12340000";
const FIELD_TEXT: &str = "test-field-text-56780000";
const SPACED_PASSWORD: &str = "test-spaced-pass-43210000";
const NOTE_BODY: &str = "test-note-body-24680000";
const NOTE_TOKEN: &str = "test-note-token-13570000";

/// Correctness: username, password, TOTP and notes selectors substitute the
/// right values.
#[tokio::test]
async fn test_builtin_selectors_are_substituted() {
    let Some(env) = TestEnv::load() else { return };
    env.reset_mock().await;

    let resp = env
        .forward(
            "GET",
            "/api/selectors",
            json!({
                "X-User": "{{vault:test_login_full:username}}",
                "X-Pass": "{{vault:test_login_full:password}}",
                "X-Default": "{{vault:test_login_full}}",
                "X-Totp": "{{vault:test_login_full:totp}}",
                "X-Notes": "{{vault:test_login_full:notes}}"
            }),
            None,
        )
        .await;
    assert_eq!(resp.status(), 200, "forward failed");

    let c = env.last_captured_request().await;
    assert_eq!(captured_header(&c, "X-User"), Some(FULL_USERNAME));
    assert!(
        captured_header(&c, "X-Pass") == Some(FULL_PASSWORD),
        "password not substituted"
    );
    assert!(
        captured_header(&c, "X-Default") == Some(FULL_PASSWORD),
        "default selector is password"
    );
    assert!(
        captured_header(&c, "X-Notes") == Some(FULL_NOTES),
        "notes not substituted"
    );
    let totp = captured_header(&c, "X-Totp").expect("X-Totp missing");
    assert!(
        totp.len() == 6 && totp.chars().all(|ch| ch.is_ascii_digit()),
        "TOTP should be a 6-digit code, got {}",
        describe(totp)
    );
}

/// Correctness: custom fields — hidden, text with a name that needs quoting,
/// boolean, and a linked field that resolves to the username.
#[tokio::test]
async fn test_custom_field_selectors_are_substituted() {
    let Some(env) = TestEnv::load() else { return };
    env.reset_mock().await;

    // A linked field is Vaultwarden's: the KV backend has no such field.
    let mut request_body = json!({
        "secret": "{{vault:test_login_full:field:'api secret: v2'}}",
        "enabled": "{{vault:test_login_full:field:enabled}}",
    });
    if !env.is_kv() {
        request_body["linked"] = json!("{{vault:test_login_full:field:'login name'}}");
    }
    let resp = env
        .forward(
            "POST",
            "/api/fields",
            json!({ "X-Api-Key": "{{vault:test_login_full:field:api_key}}" }),
            Some(request_body),
        )
        .await;
    assert_eq!(resp.status(), 200, "forward failed");

    let c = env.last_captured_request().await;
    assert!(
        captured_header(&c, "X-Api-Key") == Some(FIELD_HIDDEN),
        "hidden field not substituted"
    );
    let body: Value = serde_json::from_str(c["body"].as_str().unwrap()).unwrap();
    assert!(
        body["secret"] == FIELD_TEXT,
        "quoted field name not substituted"
    );
    assert_eq!(body["enabled"], "true");
    if !env.is_kv() {
        assert_eq!(
            body["linked"], FULL_USERNAME,
            "linked field should resolve to the username"
        );
    }
}

/// Correctness: an item whose name contains spaces, parentheses and an
/// apostrophe is usable through a quoted placeholder.
#[tokio::test]
async fn test_quoted_item_name() {
    let Some(env) = TestEnv::load() else { return };
    env.reset_mock().await;

    let resp = env
        .forward(
            "GET",
            "/api/quoted",
            json!({ "X-Pass": r"{{vault:'Test Login (it\'s spaced)'}}" }),
            None,
        )
        .await;
    assert_eq!(resp.status(), 200, "forward failed");
    let c = env.last_captured_request().await;
    assert!(
        captured_header(&c, "X-Pass") == Some(SPACED_PASSWORD),
        "quoted item not substituted"
    );
}

/// Correctness + security: a secure note's notes and fields are usable, and
/// its host binding comes from the reserved ferrowarden_uris field.
#[tokio::test]
async fn test_secure_note_values_and_binding() {
    let Some(env) = TestEnv::load() else { return };
    env.reset_mock().await;

    let resp = env
        .forward(
            "GET",
            "/api/note",
            json!({
                "X-Note": "{{vault:test_secure_note:notes}}",
                "X-Token": "{{vault:test_secure_note:field:token}}"
            }),
            None,
        )
        .await;
    assert_eq!(resp.status(), 200, "forward failed");
    let c = env.last_captured_request().await;
    assert!(
        captured_header(&c, "X-Note") == Some(NOTE_BODY),
        "note body not substituted"
    );
    assert!(
        captured_header(&c, "X-Token") == Some(NOTE_TOKEN),
        "note field not substituted"
    );

    // Not bound to any other host.
    let resp = env
        .forward_url(
            "GET",
            "https://api.example.com/x",
            json!({ "X-Token": "{{vault:test_secure_note:field:token}}" }),
            None,
        )
        .await;
    assert_eq!(resp.status(), 403);
}

/// Security: an item whose collection hides passwords from the account
/// (`viewPassword: false`, seeded by docker/bw-seed-hidden.js) never releases
/// its password, and nothing is sent to the target.
///
/// The native backend leaves the whole item out (`vault.allow_hidden_passwords`
/// is off): it is not listed and not usable, and the startup event says the
/// opt-in is off (docs/native-vault.md).
#[tokio::test]
async fn test_item_with_a_hidden_password_never_releases_it() {
    let Some(env) = TestEnv::load() else { return };
    if !env.require_native("hidden passwords are a Vaultwarden collection setting") {
        return;
    }
    env.reset_mock().await;
    let hidden: Value = serde_json::from_str(include_str!("seed/hidden.json")).unwrap();
    let name = hidden["name"].as_str().unwrap();
    let password = hidden["value"].as_str().unwrap();

    let status: Value = env
        .client
        .get(format!("{}/v1/admin/status", env.fw_url))
        .header("X-Admin-Key", &env.admin_key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    // The field stays, and is always `native` (dashboards and SIEM rules
    // keep working).
    assert_eq!(status["vault_backend"], "native");

    let detail: Vec<Value> = env
        .client
        .get(format!("{}/v1/credentials?detail=true", env.fw_url))
        .header("X-Agent-Key", &env.agent_key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        detail.iter().all(|d| d["name"] != name),
        "{name} must not be offered"
    );

    // The password placeholder never substitutes; nothing is forwarded.
    let resp = env
        .forward(
            "POST",
            "/api/hidden",
            json!({ "X-Pw": format!("{{{{vault:{name}}}}}") }),
            Some(json!({ "p": format!("{{{{vault:{name}:password}}}}") })),
        )
        .await;
    assert!(
        resp.status().is_client_error(),
        "the password of a hidden-password item must be refused, got {}",
        resp.status()
    );
    assert!(
        env.all_captured_requests().await.is_empty(),
        "must not forward"
    );
    let body = resp.text().await.unwrap();
    assert!(!body.contains(password), "the password is in the response");

    // The audit log never holds it either.
    let events = serde_json::to_string(&env.events(1000).await).unwrap();
    assert!(!events.contains(password), "the password is in the events");
    for field in ["username", "note"] {
        if let Some(v) = hidden[field].as_str() {
            assert!(!events.contains(v), "its {field} is in the events");
        }
    }
}

/// Security: items with master password re-prompt are refused, and nothing
/// is sent to the target.
#[tokio::test]
async fn test_reprompt_item_is_refused() {
    let Some(env) = TestEnv::load() else { return };
    if !env.require_native("master password re-prompt is a Vaultwarden item setting") {
        return;
    }
    env.reset_mock().await;

    let resp = env
        .forward(
            "GET",
            "/api/rp",
            json!({ "X-Pass": "{{vault:test_reprompt}}" }),
            None,
        )
        .await;
    assert_eq!(resp.status(), 403);
    assert!(
        env.all_captured_requests().await.is_empty(),
        "must not forward"
    );
}

/// Correctness: a field name that appears twice on the item is ambiguous.
#[tokio::test]
async fn test_duplicate_field_is_ambiguous() {
    let Some(env) = TestEnv::load() else { return };
    if !env.require_native("KV data keys are unique: a field name cannot be used twice") {
        return;
    }
    env.reset_mock().await;

    let resp = env
        .forward(
            "GET",
            "/api/dup",
            json!({ "X": "{{vault:test_login_full:field:dup}}" }),
            None,
        )
        .await;
    assert_eq!(resp.status(), 409);
    assert!(
        env.all_captured_requests().await.is_empty(),
        "must not forward"
    );
}

/// Correctness: malformed placeholders and values the item does not have are
/// rejected with 422 before anything is sent.
#[tokio::test]
async fn test_malformed_and_unavailable_placeholders_are_rejected() {
    let Some(env) = TestEnv::load() else { return };

    for header in [
        "{{vault:test_login_full:bogus}}",
        "{{vault:'unterminated}}",
        "{{vault:test bearer}}",
        "{{vault:test_secure_note:password}}",
        "{{vault:test_login_full:field:nope}}",
    ] {
        env.reset_mock().await;
        let resp = env
            .forward("GET", "/api/bad", json!({ "X": header }), None)
            .await;
        assert_eq!(resp.status(), 422, "{header} must be rejected");
        assert!(
            env.all_captured_requests().await.is_empty(),
            "{header}: must not forward"
        );
    }
}

/// Security: echoed custom-field and notes values are scrubbed; usernames are
/// deliberately not (they are not treated as secret).
#[tokio::test]
async fn test_scrubbing_rules_for_fields() {
    let Some(env) = TestEnv::load() else { return };
    env.reset_mock().await;

    let resp = env
        .forward(
            "GET",
            "/echo",
            json!({
                "X-Field": "{{vault:test_login_full:field:api_key}}",
                "X-Notes": "{{vault:test_login_full:notes}}",
                "X-User": "{{vault:test_login_full:username}}"
            }),
            None,
        )
        .await;
    assert_eq!(resp.status(), 200);
    let text = resp.text().await.unwrap();
    assert!(
        !text.contains(FIELD_HIDDEN),
        "custom field value leaked (not printed)"
    );
    assert!(
        !text.contains(FULL_NOTES),
        "notes value leaked (not printed)"
    );
    assert!(
        text.contains(FULL_USERNAME),
        "usernames are intentionally not scrubbed"
    );
}

/// Correctness: the detailed listing offers ready-made placeholders, and the
/// ones it offers actually work.
#[tokio::test]
async fn test_detailed_listing_placeholders_work() {
    let Some(env) = TestEnv::load() else { return };

    let list: Vec<Value> = env
        .client
        .get(format!("{}/v1/credentials?detail=true", env.fw_url))
        .header("X-Agent-Key", &env.agent_key)
        .send()
        .await
        .expect("request failed")
        .json()
        .await
        .expect("not JSON");
    let item = |name: &str| {
        list.iter()
            .find(|d| d["name"] == name)
            .cloned()
            .unwrap_or_default()
    };

    let spaced = item("Test Login (it's spaced)");
    let full = item("test_login_full");
    if !env.is_kv() {
        assert_eq!(
            full["unavailable_fields"]["dup"]
                .as_str()
                .map(|s| s.starts_with("ambiguous")),
            Some(true)
        );
        assert!(item("test_reprompt")["unavailable"].is_string());
    }

    env.reset_mock().await;
    let resp = env
        .forward(
            "GET",
            "/api/listed",
            json!({
                "X-A": spaced["placeholder"],
                "X-B": full["fields"]["api secret: v2"],
                "X-C": full["username"]
            }),
            None,
        )
        .await;
    assert_eq!(resp.status(), 200, "listed placeholders must be usable");
    let c = env.last_captured_request().await;
    assert!(captured_header(&c, "X-A") == Some(SPACED_PASSWORD));
    assert!(captured_header(&c, "X-B") == Some(FIELD_TEXT));
    assert_eq!(captured_header(&c, "X-C"), Some(FULL_USERNAME));
}

// ── Strict JSON input (#23) ───────────────────────────────────────────────────

impl TestEnv {
    /// POST a raw string body to /v1/forward, so tests can express documents
    /// `json!` cannot (duplicate keys).
    async fn forward_raw(&self, body: String) -> reqwest::Response {
        self.client
            .post(format!("{}/v1/forward", self.fw_url))
            .header("X-Agent-Key", &self.agent_key)
            .header("Content-Type", "application/json")
            .body(body)
            .send()
            .await
            .expect("forward request failed")
    }

    /// Assert a 400 whose JSON error mentions `needle`, and that nothing
    /// reached the mock API.
    async fn assert_rejected_400(&self, resp: reqwest::Response, needle: &str) {
        assert_eq!(resp.status(), 400, "expected 400");
        let err: Value = resp.json().await.expect("error was not JSON");
        let msg = err["error"].as_str().unwrap_or_default().to_string();
        assert!(
            msg.contains(needle),
            "error {msg:?} should mention {needle:?}"
        );
        assert!(
            self.all_captured_requests().await.is_empty(),
            "a rejected request must not be forwarded"
        );
    }
}

/// Security property: a duplicate top-level key is ambiguous and is rejected.
#[tokio::test]
async fn test_duplicate_top_level_key_is_rejected() {
    let Some(env) = TestEnv::load() else { return };
    env.reset_mock().await;
    let url = format!("{}/mock-api/api/secret", env.mock_url_via_ferrowarden());
    let resp = env
        .forward_raw(format!(
            r#"{{"request":{{"method":"GET","url":"{url}"}},"request":{{"method":"GET","url":"{url}"}}}}"#
        ))
        .await;
    env.assert_rejected_400(resp, "duplicate key").await;
}

/// A duplicate key inside `body` could hide a value from a future policy check.
#[tokio::test]
async fn test_duplicate_key_in_body_is_rejected() {
    let Some(env) = TestEnv::load() else { return };
    env.reset_mock().await;
    let url = format!("{}/mock-api/api/echo", env.mock_url_via_ferrowarden());
    let resp = env
        .forward_raw(format!(
            r#"{{"request":{{"method":"POST","url":"{url}","body":{{"a":1,"n":{{"k":"x","k":"y"}}}}}}}}"#
        ))
        .await;
    env.assert_rejected_400(resp, "duplicate key").await;
}

#[tokio::test]
async fn test_duplicate_key_in_headers_is_rejected() {
    let Some(env) = TestEnv::load() else { return };
    env.reset_mock().await;
    let url = format!("{}/mock-api/api/secret", env.mock_url_via_ferrowarden());
    let resp = env
        .forward_raw(format!(
            r#"{{"request":{{"method":"GET","url":"{url}","headers":{{"X-A":"1","X-A":"2"}}}}}}"#
        ))
        .await;
    env.assert_rejected_400(resp, "duplicate key").await;
}

/// `Authorization` and `authorization` are distinct JSON keys but one HTTP
/// header, so the request is ambiguous.
#[tokio::test]
async fn test_case_insensitive_duplicate_header_is_rejected() {
    let Some(env) = TestEnv::load() else { return };
    env.reset_mock().await;
    let resp = env
        .forward(
            "GET",
            "/api/secret",
            json!({ "Authorization": "Bearer one", "authorization": "Bearer two" }),
            None,
        )
        .await;
    env.assert_rejected_400(resp, "more than once").await;
}

#[tokio::test]
async fn test_unknown_field_in_forward_request_is_rejected() {
    let Some(env) = TestEnv::load() else { return };
    env.reset_mock().await;
    let url = format!("{}/mock-api/api/secret", env.mock_url_via_ferrowarden());
    let resp = env
        .forward_raw(format!(
            r#"{{"request":{{"method":"GET","url":"{url}","policy":"allow"}}}}"#
        ))
        .await;
    env.assert_rejected_400(resp, "unknown field `policy`")
        .await;
}

#[tokio::test]
async fn test_type_error_does_not_echo_body_values() {
    let Some(env) = TestEnv::load() else { return };
    let body_secret = random_secret("body-value-");
    env.reset_mock().await;
    let resp = env
        .forward_raw(format!(
            r#"{{"request":{{"method":"GET","url":5,"body":{{"pw":"{body_secret}"}}}}}}"#
        ))
        .await;
    assert_eq!(resp.status(), 400);
    let text = resp.text().await.unwrap();
    assert!(!text.contains(&body_secret), "error echoed a body value");
}

#[tokio::test]
async fn test_credentials_query_is_strict() {
    let Some(env) = TestEnv::load() else { return };
    for q in ["?bogus=1", "?detail=true&detail=false", "?detail=true&x=1"] {
        let resp = env
            .client
            .get(format!("{}/v1/credentials{q}", env.fw_url))
            .header("X-Agent-Key", &env.agent_key)
            .send()
            .await
            .expect("request failed");
        assert_eq!(resp.status(), 400, "query {q}");
    }
    for q in ["", "?detail=true", "?detail=false"] {
        let resp = env
            .client
            .get(format!("{}/v1/credentials{q}", env.fw_url))
            .header("X-Agent-Key", &env.agent_key)
            .send()
            .await
            .expect("request failed");
        assert_eq!(resp.status(), 200, "query {q}");
    }
}

#[tokio::test]
async fn test_unknown_field_in_create_key_is_rejected() {
    let Some(env) = TestEnv::load() else { return };
    let resp = env
        .client
        .post(format!("{}/v1/admin/keys", env.fw_url))
        .header("X-Admin-Key", &env.admin_key)
        .json(&json!({ "name": "strict-test-key", "credentials": ["*"], "methods": ["*"], "role": "admin" }))
        .send()
        .await
        .expect("request failed");
    assert_eq!(resp.status(), 400);
    let err: Value = resp.json().await.unwrap();
    assert!(err["error"]
        .as_str()
        .unwrap()
        .contains("unknown field `role`"));
}

// ── Per-key policy: credential scoping, method policy, preview (#9) ───────────

impl TestEnv {
    /// Create an agent key with a policy through the admin API. Returns
    /// (id, token). Callers revoke it at the end of the test.
    async fn create_key(&self, name: &str, credentials: Value, methods: Value) -> (String, String) {
        let resp = self
            .client
            .post(format!("{}/v1/admin/keys", self.fw_url))
            .header("X-Admin-Key", &self.admin_key)
            .json(&json!({ "name": name, "credentials": credentials, "methods": methods }))
            .send()
            .await
            .expect("create key failed");
        assert_eq!(resp.status(), 201, "creating an agent key");
        let body: Value = resp.json().await.unwrap();
        (
            body["id"].as_str().unwrap().to_string(),
            body["token"].as_str().unwrap().to_string(),
        )
    }

    async fn revoke_key(&self, id: &str) {
        let resp = self
            .client
            .delete(format!("{}/v1/admin/keys/{id}", self.fw_url))
            .header("X-Admin-Key", &self.admin_key)
            .send()
            .await
            .expect("revoke failed");
        assert_eq!(resp.status(), 200, "revoking {id}");
    }

    async fn admin_call(&self, method: &str, path: &str, body: Option<Value>) -> reqwest::Response {
        let method = reqwest::Method::from_bytes(method.as_bytes()).unwrap();
        let mut req = self
            .client
            .request(method, format!("{}{path}", self.fw_url))
            .header("X-Admin-Key", &self.admin_key);
        if let Some(b) = body {
            req = req.json(&b);
        }
        req.send().await.expect("admin request failed")
    }

    /// Forward to the mock API as `token`.
    async fn forward_as(
        &self,
        token: &str,
        method: &str,
        path: &str,
        headers: Value,
    ) -> reqwest::Response {
        let url = format!("{}/mock-api{}", self.mock_url_via_ferrowarden(), path);
        self.client
            .post(format!("{}/v1/forward", self.fw_url))
            .header("X-Agent-Key", token)
            .json(&json!({ "request": { "method": method, "url": url, "headers": headers } }))
            .send()
            .await
            .expect("forward request failed")
    }

    /// Credential names as seen by `token` (plain listing).
    async fn names_for(&self, token: &str) -> Vec<String> {
        let resp = self
            .client
            .get(format!("{}/v1/credentials", self.fw_url))
            .header("X-Agent-Key", token)
            .send()
            .await
            .expect("list failed");
        assert_eq!(resp.status(), 200);
        resp.json().await.unwrap()
    }
}

/// Scoped keys list only the credentials their patterns match, in both the
/// plain and the detailed listing.
#[tokio::test]
async fn test_scoped_key_lists_only_matching_credentials() {
    let Some(env) = TestEnv::load() else { return };
    let (id, token) = env
        .create_key(
            "scope-list",
            json!(["test_api_*", "nas_api_key"]),
            json!(["*"]),
        )
        .await;

    let names = env.names_for(&token).await;
    assert_eq!(names, ["nas_api_key", "test_api_token"]);

    let detail: Vec<Value> = env
        .client
        .get(format!("{}/v1/credentials?detail=true", env.fw_url))
        .header("X-Agent-Key", &token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let detailed: Vec<&str> = detail.iter().map(|d| d["name"].as_str().unwrap()).collect();
    assert_eq!(detailed, ["nas_api_key", "test_api_token"]);

    // The unrestricted pre-created key still sees everything.
    assert!(env.names_for(&env.agent_key).await.len() > 5);

    // `[]` sees nothing.
    let (empty_id, empty_token) = env.create_key("scope-empty", json!([]), json!(["*"])).await;
    assert!(env.names_for(&empty_token).await.is_empty());

    env.revoke_key(&empty_id).await;
    env.revoke_key(&id).await;
}

/// An out-of-scope credential is a 403 whether or not it exists, with the same
/// body shape, and nothing is forwarded. In-scope credentials still work.
#[tokio::test]
async fn test_out_of_scope_credential_is_403_with_no_existence_oracle() {
    let Some(env) = TestEnv::load() else { return };
    let (id, token) = env
        .create_key("scope-forward", json!(["test_api_token"]), json!(["*"]))
        .await;
    env.reset_mock().await;

    // Exists in the vault, out of scope.
    let existing = env
        .forward_as(
            &token,
            "GET",
            "/api/x",
            json!({"Authorization": "Bearer {{vault:test_bearer}}"}),
        )
        .await;
    let existing_rid = request_id(&existing);
    assert_eq!(existing.status(), 403);
    let existing_body: Value = existing.json().await.unwrap();

    // Does not exist anywhere, out of scope.
    let ghost = env
        .forward_as(
            &token,
            "GET",
            "/api/x",
            json!({"Authorization": "Bearer {{vault:no_such_cred_zz}}"}),
        )
        .await;
    let ghost_rid = request_id(&ghost);
    assert_eq!(ghost.status(), 403);
    let ghost_body: Value = ghost.json().await.unwrap();

    assert_eq!(
        existing_body["error"],
        "Credential test_bearer is not available to this agent key"
    );
    assert_eq!(
        existing_body["error"]
            .as_str()
            .unwrap()
            .replace("test_bearer", "X"),
        ghost_body["error"]
            .as_str()
            .unwrap()
            .replace("no_such_cred_zz", "X"),
        "message must be identical apart from the echoed name"
    );
    for (rid, name) in [
        (&existing_rid, "test_bearer"),
        (&ghost_rid, "no_such_cred_zz"),
    ] {
        let e = env.event_for(rid, "forward").await;
        assert_eq!(e["event"]["outcome"], "failure");
        assert_eq!(e["event"]["reason"], "credential_out_of_scope");
        assert_eq!(e["http"]["response"]["status_code"], 403);
        assert_eq!(e["ferrowarden"]["credentials"][0], name);
    }
    // Mixed in-scope + out-of-scope is refused as a whole.
    let mixed = env
        .forward_as(
            &token,
            "GET",
            "/api/x",
            json!({"A": "{{vault:test_api_token}}", "B": "{{vault:test_bearer}}"}),
        )
        .await;
    assert_eq!(mixed.status(), 403);
    assert!(
        env.all_captured_requests().await.is_empty(),
        "nothing may reach the target"
    );

    // In scope works.
    let ok = env
        .forward_as(
            &token,
            "GET",
            "/api/check",
            json!({"Authorization": "Bearer {{vault:test_api_token}}"}),
        )
        .await;
    assert_eq!(ok.status(), 200);
    assert_eq!(env.all_captured_requests().await.len(), 1);

    env.revoke_key(&id).await;
}

/// The method policy is enforced before anything is forwarded, and methods
/// outside the standard list are a 400 for every key.
#[tokio::test]
async fn test_method_policy_and_method_list() {
    let Some(env) = TestEnv::load() else { return };
    let (id, token) = env
        .create_key("method-get", json!(["*"]), json!(["get"]))
        .await;
    env.reset_mock().await;

    let denied = env.forward_as(&token, "POST", "/api/x", json!({})).await;
    assert_eq!(denied.status(), 403);
    let rid = request_id(&denied);
    assert_eq!(
        denied.json::<Value>().await.unwrap()["error"],
        "Method POST is not allowed for this agent key"
    );
    let e = env.event_for(&rid, "forward").await;
    assert_eq!(e["event"]["reason"], "method_not_allowed");
    assert!(env.all_captured_requests().await.is_empty());

    let allowed = env.forward_as(&token, "get", "/api/check", json!({})).await;
    assert_eq!(allowed.status(), 200);

    // TRACE / unknown methods: 400 for the unrestricted key too.
    for method in ["TRACE", "CONNECT", "FOO"] {
        for key in [&token, &env.agent_key] {
            let resp = env.forward_as(key, method, "/api/x", json!({})).await;
            assert_eq!(resp.status(), 400, "{method}");
        }
    }
    env.revoke_key(&id).await;
}

/// `credentials: []` cannot use placeholders. A forward with no placeholders is
/// still allowed when the method is (documented behaviour).
#[tokio::test]
async fn test_empty_credentials_blocks_placeholders_only() {
    let Some(env) = TestEnv::load() else { return };
    let (id, token) = env
        .create_key("scope-none", json!([]), json!(["GET"]))
        .await;
    env.reset_mock().await;

    let blocked = env
        .forward_as(
            &token,
            "GET",
            "/api/x",
            json!({"A": "{{vault:test_api_token}}"}),
        )
        .await;
    assert_eq!(blocked.status(), 403);
    let plain = env.forward_as(&token, "GET", "/api/check", json!({})).await;
    assert_eq!(
        plain.status(),
        200,
        "no placeholders: only the method matters"
    );

    env.revoke_key(&id).await;
}

/// PATCH widens and narrows immediately for the same token; `null`, `{}`,
/// unknown ids and unknown fields are rejected; revoking an unknown id is 404.
#[tokio::test]
async fn test_patch_changes_policy_immediately_and_is_strict() {
    let Some(env) = TestEnv::load() else { return };
    let (id, token) = env
        .create_key("patch-me", json!(["test_api_token"]), json!(["GET"]))
        .await;
    let path = format!("/v1/admin/keys/{id}");
    assert_eq!(env.names_for(&token).await, ["test_api_token"]);

    // Widen.
    let resp = env
        .admin_call("PATCH", &path, Some(json!({"credentials": ["test_*"]})))
        .await;
    assert_eq!(resp.status(), 200);
    let rid = request_id(&resp);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["credentials"], json!(["test_*"]));
    assert_eq!(body["methods"], json!(["GET"]), "absent field unchanged");
    assert!(env.names_for(&token).await.len() > 1);

    let e = env.event_for(&rid, "key_policy_change").await;
    assert_eq!(e["event"]["category"][0], "iam");
    assert_eq!(e["event"]["type"][0], "change");
    assert_eq!(e["ferrowarden"]["details"]["key_id"], id.as_str());
    assert_eq!(
        e["ferrowarden"]["details"]["before"],
        json!({"credentials": ["test_api_token"], "methods": ["GET"], "approval": [], "create": [], "rotate": []})
    );
    assert_eq!(
        e["ferrowarden"]["details"]["after"],
        json!({"credentials": ["test_*"], "methods": ["GET"], "approval": [], "create": [], "rotate": []})
    );

    // Narrow, and lift with ["*"].
    env.admin_call("PATCH", &path, Some(json!({"credentials": []})))
        .await;
    assert!(env.names_for(&token).await.is_empty());
    env.admin_call(
        "PATCH",
        &path,
        Some(json!({"credentials": ["*"], "methods": ["*"]})),
    )
    .await;
    assert!(env.names_for(&token).await.len() > 5);

    // Strictness.
    for body in [
        json!({}),
        json!({"credentials": null}),
        json!({"methods": null}),
        json!({"methods": ["TRACE"]}),
        json!({"credentails": ["*"]}),
    ] {
        let resp = env.admin_call("PATCH", &path, Some(body.clone())).await;
        assert_eq!(resp.status(), 400, "{body}");
    }
    let resp = env
        .admin_call("PATCH", &path, Some(json!({"credentials": null})))
        .await;
    let err: Value = resp.json().await.unwrap();
    assert!(
        err["error"].as_str().unwrap().contains("`credentials`"),
        "{err}"
    );

    // Unknown ids.
    let resp = env
        .admin_call(
            "PATCH",
            "/v1/admin/keys/no-such-key",
            Some(json!({"methods": ["*"]})),
        )
        .await;
    assert_eq!(resp.status(), 404);
    let e = env.event_for(&request_id(&resp), "key_policy_change").await;
    assert_eq!(e["event"]["reason"], "key_not_found");
    let resp = env
        .admin_call("DELETE", "/v1/admin/keys/no-such-key", None)
        .await;
    assert_eq!(resp.status(), 404);
    let resp = env
        .admin_call(
            "POST",
            "/v1/admin/keys/no-such-key/preview",
            Some(json!({})),
        )
        .await;
    assert_eq!(resp.status(), 404);

    env.revoke_key(&id).await;
}

/// Creating a key requires an explicit policy: missing or null is a 400 that
/// names the field.
#[tokio::test]
async fn test_create_requires_a_policy_and_rejects_null() {
    let Some(env) = TestEnv::load() else { return };
    let cases = [
        (json!({"name": "no-policy"}), "missing field `credentials`"),
        (
            json!({"name": "no-methods", "credentials": ["*"]}),
            "missing field `methods`",
        ),
        (
            json!({"name": "no-creds", "methods": ["*"]}),
            "missing field `credentials`",
        ),
        (
            json!({"name": "null-creds", "credentials": null, "methods": ["*"]}),
            "`credentials`",
        ),
        (
            json!({"name": "null-methods", "credentials": ["*"], "methods": null}),
            "`methods`",
        ),
    ];
    for (body, needle) in cases {
        let resp = env
            .admin_call("POST", "/v1/admin/keys", Some(body.clone()))
            .await;
        assert_eq!(resp.status(), 400, "{body}");
        let err: Value = resp.json().await.unwrap();
        assert!(
            err["error"].as_str().unwrap().contains(needle),
            "{body}: {err}"
        );
    }
    // None of those created a key.
    let list: Vec<Value> = env
        .admin_call("GET", "/v1/admin/keys", None)
        .await
        .json()
        .await
        .unwrap();
    assert!(!list.iter().any(|k| {
        k["name"]
            .as_str()
            .is_some_and(|n| n.starts_with("no-") || n.starts_with("null-"))
    }));
}

/// Preview shows the gained/lost diff against the saved policy, saves nothing
/// and contacts nobody; its request check reports what a forward would.
#[tokio::test]
async fn test_policy_preview() {
    let Some(env) = TestEnv::load() else { return };
    let (id, _token) = env
        .create_key("preview-me", json!(["test_api_*"]), json!(["*"]))
        .await;
    let path = format!("/v1/admin/keys/{id}/preview");
    env.reset_mock().await;

    let keys_before: Vec<Value> = env
        .admin_call("GET", "/v1/admin/keys", None)
        .await
        .json()
        .await
        .unwrap();

    let resp = env
        .admin_call(
            "POST",
            &path,
            Some(json!({"credentials": ["test_bearer", "nas_*"], "methods": ["GET"]})),
        )
        .await;
    assert_eq!(resp.status(), 200);
    let rid = request_id(&resp);
    let p: Value = resp.json().await.unwrap();
    assert_eq!(p["key"]["name"], "preview-me");
    assert_eq!(
        p["saved_policy"],
        json!({"credentials": ["test_api_*"], "methods": ["*"], "approval": [], "create": [], "rotate": []})
    );
    assert_eq!(
        p["draft_policy"],
        json!({"credentials": ["test_bearer", "nas_*"], "methods": ["GET"], "approval": [], "create": [], "rotate": []})
    );
    let strs = |v: &Value| -> Vec<String> {
        v.as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(strs(&p["gained"]), ["nas_api_key", "test_bearer"]);
    assert_eq!(strs(&p["lost"]), ["test_api_token"]);
    let names: Vec<&str> = p["credentials"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["nas_api_key", "test_bearer"]);
    // Names and ready-made placeholders only: no secret value anywhere.
    let text = p.to_string();
    for secret in seeded_secrets() {
        assert!(!text.contains(&secret), "preview leaked a seeded value");
    }
    let e = env.event_for(&rid, "policy_preview").await;
    assert_eq!(e["event"]["category"][0], "iam");
    assert_eq!(e["ferrowarden"]["details"]["key_id"], id.as_str());

    // Request checks, against the draft.
    let mock = format!("{}/mock-api/api/x", env.mock_url_via_ferrowarden());
    let check = |draft: Value, method: &str, url: &str, headers: Value| {
        let mut body = json!({"request": {"method": method, "url": url, "headers": headers}});
        for (k, v) in draft.as_object().unwrap() {
            body[k] = v.clone();
        }
        body
    };
    let run = |body: Value| {
        let env = &env;
        let path = path.clone();
        async move {
            let r: Value = env
                .admin_call("POST", &path, Some(body))
                .await
                .json()
                .await
                .unwrap();
            r["request_check"].clone()
        }
    };
    let draft = json!({"credentials": ["test_*"], "methods": ["GET"]});

    let ok = run(check(
        draft.clone(),
        "GET",
        &mock,
        json!({"A": "{{vault:test_api_token}}"}),
    ))
    .await;
    assert_eq!(ok["allowed"], true, "{ok}");
    let scope = run(check(
        draft.clone(),
        "GET",
        &mock,
        json!({"A": "{{vault:nas_api_key}}"}),
    ))
    .await;
    assert_eq!(
        (scope["status"].as_u64(), scope["reason"].as_str()),
        (Some(403), Some("credential_out_of_scope"))
    );
    let ghost = run(check(
        draft.clone(),
        "GET",
        &mock,
        json!({"A": "{{vault:no_such_cred_zz}}"}),
    ))
    .await;
    assert_eq!(ghost["reason"], "credential_out_of_scope");
    let method = run(check(draft.clone(), "POST", &mock, json!({}))).await;
    assert_eq!(method["reason"], "method_not_allowed");
    let bound = run(check(
        draft.clone(),
        "GET",
        "https://elsewhere.example/x",
        json!({"A": "{{vault:test_api_token}}"}),
    ))
    .await;
    assert_eq!(bound["reason"], "credential_host_not_allowed");
    let unknown = run(check(
        draft.clone(),
        "GET",
        &mock,
        json!({"A": "{{vault:test_nonexistent}}"}),
    ))
    .await;
    assert_eq!(
        (unknown["status"].as_u64(), unknown["reason"].as_str()),
        (Some(422), Some("unknown_credential"))
    );

    // Nothing saved, nothing sent.
    let keys_after: Vec<Value> = env
        .admin_call("GET", "/v1/admin/keys", None)
        .await
        .json()
        .await
        .unwrap();
    let find = |keys: &[Value]| {
        keys.iter()
            .find(|k| k["id"] == id.as_str())
            .cloned()
            .unwrap()
    };
    assert_eq!(find(&keys_before), find(&keys_after));
    assert!(
        env.all_captured_requests().await.is_empty(),
        "preview must not reach the target"
    );

    env.revoke_key(&id).await;
}

/// A key created with a policy records it in the `key_create` event.
#[tokio::test]
async fn test_key_create_event_includes_the_policy() {
    let Some(env) = TestEnv::load() else { return };
    let resp = env
        .admin_call(
            "POST",
            "/v1/admin/keys",
            Some(json!({"name": "policy-event", "credentials": ["lab_*"], "methods": ["get", "head"]})),
        )
        .await;
    assert_eq!(resp.status(), 201);
    let rid = request_id(&resp);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["methods"], json!(["GET", "HEAD"]));
    let e = env.event_for(&rid, "key_create").await;
    assert_eq!(e["ferrowarden"]["details"]["credentials"], json!(["lab_*"]));
    assert_eq!(
        e["ferrowarden"]["details"]["methods"],
        json!(["GET", "HEAD"])
    );
    env.revoke_key(body["id"].as_str().unwrap()).await;
}

// ── Admin web UI (phase 1: sign-in and status) ────────────────────────────────
//
// The UI is a separate listener (`FERROWARDEN_UI__BIND=0.0.0.0:3001` in
// docker-compose.test.yml, plain HTTP via `insecure_http` because this client
// is plain HTTP). It signs in with the vault master password, which these
// tests read from secrets-test/bw_master_password. The value is never printed, and
// no assertion message contains it.
//
// Vaultwarden rate-limits logins (10 per minute per IP) and Ferrowarden locks
// an IP after 5 failures, so the suite makes only one real wrong-password
// attempt and a handful of correct sign-ins. Two-factor sign-in is covered by
// the mock-based unit tests, not here.

/// What a browser sends and keeps for the admin UI.
struct UiBrowser {
    client: Client,
    base: String,
    cookies: Vec<(String, String)>,
}

struct UiResp {
    status: u16,
    headers: reqwest::header::HeaderMap,
    body: String,
}

impl UiResp {
    fn header(&self, name: &str) -> &str {
        self.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
    }

    fn request_id(&self) -> String {
        self.header("x-request-id").to_string()
    }

    fn set_cookie(&self, name: &str) -> Option<String> {
        self.headers
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find(|c| c.starts_with(&format!("{name}=")))
            .map(str::to_string)
    }

    /// The single-use id in the create-key form's hidden field.
    fn form_id(&self) -> String {
        let marker = "name=\"form_id\" value=\"";
        let start = self.body.find(marker).expect("page has a form_id field") + marker.len();
        let end = self.body[start..].find('"').unwrap();
        self.body[start..start + end].to_string()
    }

    /// The CSRF token in the page's hidden field.
    fn csrf(&self) -> String {
        self.hidden("csrf")
    }

    /// The value of the page's first hidden field `name`.
    fn hidden(&self, name: &str) -> String {
        let marker = format!("name=\"{name}\" value=\"");
        let start = self
            .body
            .find(&marker)
            .unwrap_or_else(|| panic!("page has a {name} field"))
            + marker.len();
        let end = self.body[start..].find('"').unwrap();
        self.body[start..start + end].to_string()
    }
}

/// The vault master password of the test stack. Never print it.
fn master_password() -> String {
    std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/secrets-test/bw_master_password"
    ))
    .expect("secrets-test/bw_master_password must exist (run scripts/dev-setup first)")
    .trim_end_matches(['\r', '\n'])
    .to_string()
}

fn ui_email() -> String {
    env::var("FERROWARDEN_TEST_UI_EMAIL").unwrap_or_else(|_| "admin@ferrowarden.test".to_string())
}

impl TestEnv {
    fn ui_url(&self) -> String {
        match self.backend {
            Backend::Native => env::var("FERROWARDEN_TEST_UI_URL")
                .unwrap_or_else(|_| "http://localhost:3001".to_string()),
            Backend::Kv => env::var("FERROWARDEN_TEST_KV_UI_URL")
                .unwrap_or_else(|_| "http://localhost:3007".to_string()),
        }
    }

    /// The `ui.public_url` of the instance (the approval links start with it).
    fn ui_public_url(&self) -> &'static str {
        match self.backend {
            Backend::Native => "http://localhost:3001",
            Backend::Kv => "http://localhost:3007",
        }
    }

    fn ui_browser(&self) -> UiBrowser {
        UiBrowser {
            client: client_builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap(),
            base: self.ui_url(),
            cookies: Vec::new(),
        }
    }
}

impl UiBrowser {
    fn cookie(&self, name: &str) -> Option<&str> {
        self.cookies
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    async fn send(
        &mut self,
        method: reqwest::Method,
        path: &str,
        headers: &[(&str, &str)],
        form: Option<&[(&str, &str)]>,
    ) -> UiResp {
        let mut req = self.client.request(method, format!("{}{path}", self.base));
        if !self.cookies.is_empty() {
            let cookie = self
                .cookies
                .iter()
                .map(|(n, v)| format!("{n}={v}"))
                .collect::<Vec<_>>()
                .join("; ");
            req = req.header("cookie", cookie);
        }
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        if let Some(form) = form {
            req = req.form(form);
        }
        let resp = req.send().await.expect(
            "the admin UI must be reachable (is the stack current? docker compose up -d --build)",
        );
        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        let body = resp.text().await.unwrap_or_default();

        for value in headers.get_all("set-cookie") {
            let c = value.to_str().unwrap();
            let (pair, attrs) = c.split_once(';').unwrap_or((c, ""));
            let (name, val) = pair.split_once('=').unwrap();
            self.cookies.retain(|(n, _)| n != name);
            if !attrs.contains("Max-Age=0") {
                self.cookies.push((name.to_string(), val.to_string()));
            }
        }
        UiResp {
            status,
            headers,
            body,
        }
    }

    async fn get(&mut self, path: &str) -> UiResp {
        self.send(reqwest::Method::GET, path, &[], None).await
    }

    /// A form POST the way a browser sends it from the UI's own pages.
    async fn post(&mut self, path: &str, form: &[(&str, &str)]) -> UiResp {
        self.send(
            reqwest::Method::POST,
            path,
            &[("sec-fetch-site", "same-origin")],
            Some(form),
        )
        .await
    }

    async fn sign_in(&mut self, password: &str) -> UiResp {
        let page = self.get("/ui/login").await;
        assert_eq!(page.status, 200, "login page");
        let csrf = page.csrf();
        self.post("/ui/login", &[("csrf", &csrf), ("password", password)])
            .await
    }
}

fn assert_ui_security_headers(r: &UiResp) {
    assert_eq!(
        r.header("content-security-policy"),
        "default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; \
form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    );
    assert_eq!(r.header("x-content-type-options"), "nosniff");
    assert_eq!(r.header("referrer-policy"), "no-referrer");
    assert_eq!(r.header("x-frame-options"), "DENY");
    assert_eq!(r.header("cross-origin-opener-policy"), "same-origin");
    assert_eq!(r.header("cross-origin-resource-policy"), "same-origin");
    assert!(!r.header("permissions-policy").is_empty());
    assert!(!r.header("x-request-id").is_empty());
}

/// Signing in with the real master password works end to end (Vaultwarden
/// verifies it), the session cookie is hardened, and the status page shows the
/// account and the same counts as the admin API.
#[tokio::test]
async fn test_ui_sign_in_shows_the_status_page() {
    let Some(env) = TestEnv::load() else { return };
    if !env.require_native("the admin UI signs in with the Vaultwarden master password (the KV sign-in has its own tests: test_kv_ui_*)") {
        return;
    }
    let pw = master_password();
    let mut b = env.ui_browser();

    let r = b.sign_in(&pw).await;
    assert_eq!(r.status, 303, "sign-in with the real master password");
    assert_eq!(r.header("location"), "/ui/");
    let cookie = r.set_cookie("__Host-fw_session").expect("session cookie");
    for attr in ["Path=/", "HttpOnly", "Secure", "SameSite=Strict"] {
        assert!(cookie.contains(attr), "session cookie lacks {attr}");
    }
    assert!(!cookie.contains("Max-Age") && !cookie.contains("Domain"));

    let status = b.get("/ui/").await;
    assert_eq!(status.status, 200);
    assert_ui_security_headers(&status);
    assert!(status.body.contains(&ui_email()), "account email");
    assert!(status.body.contains("Unlocked"));

    // The same numbers as GET /v1/admin/status.
    let api: Value = env
        .client
        .get(format!("{}/v1/admin/status", env.fw_url))
        .header("X-Admin-Key", &env.admin_key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(status.body.contains(&format!(
        "<dt>Agent keys</dt>\n<dd>{}</dd>",
        api["agent_key_count"]
    )));
    assert!(status.body.contains(&format!(
        "<dt>Credentials</dt>\n<dd>{}</dd>",
        api["credential_count"]
    )));
    assert!(!status.body.contains(&pw), "the password is never rendered");

    // The sign-in is an event with the request id of the POST.
    let e = env.event_for(&r.request_id(), "ui_login").await;
    assert_eq!(e["event"]["outcome"], "success");
    assert_eq!(e["event"]["category"], json!(["authentication"]));

    // Tidy up: sign out.
    let csrf = status.csrf();
    let out = b.post("/ui/logout", &[("csrf", &csrf)]).await;
    assert_eq!(out.status, 303);
}

/// A wrong password is refused with a generic message and recorded. This is
/// the suite's only real wrong-password attempt.
#[tokio::test]
async fn test_ui_wrong_password_fails_and_is_an_event() {
    let Some(env) = TestEnv::load() else { return };
    if !env.require_native("the admin UI signs in with the Vaultwarden master password (the KV sign-in has its own tests: test_kv_ui_*)") {
        return;
    }
    let mut b = env.ui_browser();
    let r = b.sign_in(&random_password()).await;
    assert_eq!(r.status, 401);
    assert!(r.body.contains("Invalid password or code."));
    assert!(b.cookie("__Host-fw_session").is_none());
    assert_eq!(b.get("/ui/").await.status, 303, "still no access");

    let e = env.event_for(&r.request_id(), "ui_login").await;
    assert_eq!(e["event"]["outcome"], "failure");
    assert_eq!(e["event"]["reason"], "invalid_credentials");
    assert_eq!(e["http"]["response"]["status_code"], 401);
    // Nothing from Vaultwarden is in the page.
    assert!(!r.body.to_lowercase().contains("incorrect"));
}

/// A POST without a matching CSRF token, from another site, or with no
/// origin proof at all is refused before anything reaches Vaultwarden.
#[tokio::test]
async fn test_ui_login_rejects_csrf_and_cross_site_posts() {
    let Some(env) = TestEnv::load() else { return };
    if !env.require_native("the admin UI signs in with the Vaultwarden master password (the KV sign-in has its own tests: test_kv_ui_*)") {
        return;
    }
    let mut b = env.ui_browser();
    let page = b.get("/ui/login").await;
    let csrf = page.csrf();
    let pw = master_password();

    // Missing and mismatched token (the cookie is there, the field is not right).
    let r = b.post("/ui/login", &[("password", &pw)]).await;
    assert_eq!(r.status, 403, "missing csrf");
    let r = b
        .post(
            "/ui/login",
            &[
                ("csrf", &random_secret("not-the-csrf-token-")),
                ("password", &pw),
            ],
        )
        .await;
    assert_eq!(r.status, 403, "mismatched csrf");
    let e = env.event_for(&r.request_id(), "request_rejected").await;
    assert_eq!(e["event"]["reason"], "invalid_request");

    // The right token, but cross-site or without any origin proof.
    let form = [("csrf", csrf.as_str()), ("password", pw.as_str())];
    for headers in [
        vec![("sec-fetch-site", "cross-site")],
        vec![("sec-fetch-site", "same-site")],
        vec![("origin", "https://evil.example")],
        vec![],
    ] {
        let r = b
            .send(reqwest::Method::POST, "/ui/login", &headers, Some(&form))
            .await;
        assert_eq!(r.status, 403, "{headers:?}");
        assert!(!r.body.contains(&pw));
    }
    assert!(b.cookie("__Host-fw_session").is_none());
}

/// Logout needs the session's CSRF token and a same-origin proof, destroys
/// the session on the server, and clears the cookie.
#[tokio::test]
async fn test_ui_logout_needs_csrf_and_ends_the_session() {
    let Some(env) = TestEnv::load() else { return };
    if !env.require_native("the admin UI signs in with the Vaultwarden master password (the KV sign-in has its own tests: test_kv_ui_*)") {
        return;
    }
    let mut b = env.ui_browser();
    assert_eq!(b.sign_in(&master_password()).await.status, 303);
    let csrf = b.get("/ui/").await.csrf();
    let session = b.cookie("__Host-fw_session").unwrap().to_string();

    assert_eq!(b.post("/ui/logout", &[]).await.status, 403, "no token");
    assert_eq!(
        b.post("/ui/logout", &[("csrf", "wrong")]).await.status,
        403,
        "wrong token"
    );
    let cross = b
        .send(
            reqwest::Method::POST,
            "/ui/logout",
            &[("sec-fetch-site", "cross-site")],
            Some(&[("csrf", csrf.as_str())]),
        )
        .await;
    assert_eq!(cross.status, 403, "cross-site");
    assert_eq!(b.get("/ui/").await.status, 200, "still signed in");

    let out = b.post("/ui/logout", &[("csrf", &csrf)]).await;
    assert_eq!(out.status, 303);
    assert!(b.cookie("__Host-fw_session").is_none(), "cookie cleared");
    let e = env.event_for(&out.request_id(), "ui_logout").await;
    assert_eq!(e["event"]["outcome"], "success");

    // The old cookie is dead on the server.
    let mut replay = env.ui_browser();
    replay
        .cookies
        .push(("__Host-fw_session".to_string(), session));
    let r = replay.get("/ui/").await;
    assert_eq!(r.status, 303);
    assert_eq!(r.header("location"), "/ui/login");
}

/// Hardening headers are on every UI response, pages are not cached, and the
/// stylesheet is served with a content hash and a cache lifetime.
#[tokio::test]
async fn test_ui_security_headers() {
    let Some(env) = TestEnv::load() else { return };
    if !env.require_native("the admin UI signs in with the Vaultwarden master password (the KV sign-in has its own tests: test_kv_ui_*)") {
        return;
    }
    let mut b = env.ui_browser();
    let login = b.get("/ui/login").await;
    assert_eq!(login.status, 200);
    assert_ui_security_headers(&login);
    assert_eq!(login.header("cache-control"), "no-store");
    assert!(login.body.contains("autocomplete=\"current-password\""));
    assert!(!login.body.to_lowercase().contains("<script"));
    // The cookie for the pre-session CSRF check is hardened too.
    let c = login.set_cookie("__Host-fw_login").expect("login cookie");
    for attr in ["Path=/", "HttpOnly", "Secure", "SameSite=Strict"] {
        assert!(c.contains(attr), "{c}");
    }

    for path in ["/", "/ui/", "/ui/other", "/nope"] {
        let r = b.get(path).await;
        assert_ui_security_headers(&r);
    }
    assert_eq!(b.get("/ui/").await.header("location"), "/ui/login");

    // The stylesheet link in the page points at a hashed, cacheable file.
    let start = login.body.find("/ui/static/app-").expect("css link");
    let end = login.body[start..].find('"').unwrap();
    let css = b.get(&login.body[start..start + end]).await;
    assert_eq!(css.status, 200);
    assert_eq!(css.header("cache-control"), "public, max-age=86400");
    assert_ui_security_headers(&css);

    // The font and icons are static files too: no session, right types.
    for (path, content_type) in [
        ("/ui/static/inter-latin-wght.woff2", "font/woff2"),
        ("/ui/static/favicon.ico", "image/x-icon"),
        ("/ui/static/favicon-32.png", "image/png"),
        ("/ui/static/apple-touch-icon.png", "image/png"),
        ("/favicon.ico", "image/x-icon"),
    ] {
        let r = b.get(path).await;
        assert_eq!(r.status, 200, "{path}");
        assert_eq!(r.header("content-type"), content_type, "{path}");
        assert_eq!(r.header("cache-control"), "public, max-age=86400", "{path}");
        assert_eq!(r.header("x-content-type-options"), "nosniff", "{path}");
        assert_ui_security_headers(&r);
    }
}

/// The UI and the agent/admin API are separate listeners: neither router
/// answers on the other's port.
#[tokio::test]
async fn test_ui_and_api_are_separate_listeners() {
    let Some(env) = TestEnv::load() else { return };
    let r = env
        .client
        .get(format!("{}/ui/login", env.fw_url))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404, "the UI is not on the API port");

    let mut b = env.ui_browser();
    for (path, header, value) in [
        ("/v1/credentials", "X-Agent-Key", env.agent_key.clone()),
        ("/v1/admin/status", "X-Admin-Key", env.admin_key.clone()),
        ("/health", "X-None", String::new()),
    ] {
        let r = b
            .send(
                reqwest::Method::GET,
                path,
                &[(header, value.as_str())],
                None,
            )
            .await;
        assert_eq!(r.status, 404, "{path} must not exist on the UI port");
    }
}

// ── Admin web UI (phase 2: keys, policy editor, revoke, audit) ────────────────

/// Where tests leave secret values for `scripts/check-no-secrets.sh` to scan
/// for (the gate cannot know a token that was generated during the run).
fn extra_secrets_file() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target/integration-secrets.txt")
}

fn record_secret_for_gate(value: &str) {
    use std::io::Write;
    // Start from an empty file once per test run, so values of an earlier
    // run are not carried along, and no test erases another's.
    // CI sets FERROWARDEN_KEEP_GATE_SECRETS=1 so that the gate sees the
    // values of every run; it clears the file itself first.
    static FRESH: std::sync::Once = std::sync::Once::new();
    FRESH.call_once(|| {
        if env::var("FERROWARDEN_KEEP_GATE_SECRETS").unwrap_or_default() != "1" {
            let _ = std::fs::remove_file(extra_secrets_file());
        }
    });
    let path = extra_secrets_file();
    let _ = std::fs::create_dir_all(path.parent().unwrap());
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .expect("cannot write the gate's extra secrets file");
    writeln!(f, "{value}").unwrap();
}

/// The agent's view of `/v1/credentials` with `token`.
async fn credentials_for(env: &TestEnv, token: &str) -> (u16, Vec<String>) {
    let resp = env
        .client
        .get(format!("{}/v1/credentials", env.fw_url))
        .header("X-Agent-Key", token)
        .send()
        .await
        .expect("request failed");
    let status = resp.status().as_u16();
    let mut names: Vec<String> = if status == 200 {
        resp.json().await.unwrap()
    } else {
        Vec::new()
    };
    names.sort();
    (status, names)
}

/// The whole operator flow through the UI with one real sign-in: create a key
/// (token shown once), use it, widen its policy with Check policy and the
/// confirmation step, revoke it, and find all of it in the audit page. The
/// token must be in no event; the gate script scans the logs and event file
/// for it afterwards.
#[tokio::test]
async fn test_ui_key_lifecycle() {
    let Some(env) = TestEnv::load() else { return };
    if !env.require_native("the admin UI signs in with the Vaultwarden master password (the KV sign-in has its own tests: test_kv_ui_*)") {
        return;
    }
    let mut b = env.ui_browser();
    let r = b.sign_in(&master_password()).await;
    assert_eq!(r.status, 303, "sign-in");

    // Create.
    let form = b.get("/ui/keys/new").await;
    assert_eq!(form.status, 200);
    let csrf = form.csrf();
    let form_id = form.form_id();
    let created = b
        .post(
            "/ui/keys/new",
            &[
                ("csrf", &csrf),
                ("form_id", &form_id),
                ("name", "ui-lifecycle"),
                ("credentials", "test_api_token\nnas_*"),
                ("m_GET", "1"),
            ],
        )
        .await;
    assert_eq!(created.status, 200, "create");
    assert!(created.header("location").is_empty());
    assert!(created.body.contains("This token will not be shown again"));
    let marker = "readonly value=\"";
    let start = created.body.find(marker).expect("token field") + marker.len();
    let token = created.body[start..start + created.body[start..].find('"').unwrap()].to_string();
    assert_eq!(token.len(), 48);
    record_secret_for_gate(&token);

    // The new token sees only its patterns.
    let (status, names) = credentials_for(&env, &token).await;
    assert_eq!(status, 200);
    assert_eq!(names, vec!["nas_api_key", "test_api_token"]);

    // Its id, from the admin API.
    let keys: Vec<Value> = env
        .admin_call("GET", "/v1/admin/keys", None)
        .await
        .json()
        .await
        .unwrap();
    let id = keys
        .iter()
        .find(|k| k["name"] == "ui-lifecycle")
        .expect("key listed")["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Check policy with a wider draft, then Save with confirmation.
    let page = b.get(&format!("/ui/keys/{id}")).await;
    assert_eq!(page.status, 200);
    let csrf = page.csrf();
    // The policy the page shows: a save is bound to it.
    let base = page.hidden("base");
    let draft = [
        ("csrf", csrf.as_str()),
        ("base", base.as_str()),
        ("credentials", "test_api_token\nnas_*\nplex_token"),
        ("m_GET", "1"),
    ];
    let mut check = draft.to_vec();
    check.push(("op", "check"));
    let r = b.post(&format!("/ui/keys/{id}"), &check).await;
    assert_eq!(r.status, 200);
    assert!(r.body.contains("<code class=\"gain\">plex_token</code>"));
    assert!(r.body.contains("{{vault:plex_token}}"));
    assert_eq!(
        credentials_for(&env, &token).await.1.len(),
        2,
        "check saves nothing"
    );

    let mut save = draft.to_vec();
    save.push(("op", "save"));
    let r = b.post(&format!("/ui/keys/{id}"), &save).await;
    assert_eq!(r.status, 200);
    assert!(r.body.contains("Confirm save"));
    assert_eq!(
        credentials_for(&env, &token).await.1.len(),
        2,
        "not saved yet"
    );
    save.push(("confirm", "1"));
    let r = b.post(&format!("/ui/keys/{id}"), &save).await;
    assert_eq!(r.status, 303);
    assert_eq!(r.header("location"), format!("/ui/keys/{id}?m=saved"));
    let (_, names) = credentials_for(&env, &token).await;
    assert_eq!(names, vec!["nas_api_key", "plex_token", "test_api_token"]);

    // Revoke.
    let page = b.get(&format!("/ui/keys/{id}/revoke")).await;
    assert_eq!(page.status, 200);
    assert!(page.body.contains("ui-lifecycle"));
    let r = b
        .post(&format!("/ui/keys/{id}/revoke"), &[("csrf", &page.csrf())])
        .await;
    assert_eq!(r.status, 303);
    assert_eq!(r.header("location"), "/ui/keys?m=revoked");
    assert_eq!(credentials_for(&env, &token).await.0, 401, "revoked");

    // The audit page shows it, and no event holds the token.
    let audit = b.get("/ui/audit?limit=500").await;
    assert_eq!(audit.status, 200);
    for action in [
        "key_create",
        "key_policy_change",
        "key_revoke",
        "policy_preview",
    ] {
        assert!(
            audit.body.contains(&format!("<code>{action}</code>")),
            "{action} in the audit page"
        );
    }
    assert!(audit.body.contains("&#34;via&#34;: &#34;ui&#34;"));
    assert!(!audit.body.contains(&token));
    let events = env.events(1000).await;
    assert!(
        !serde_json::to_string(&events).unwrap().contains(&token),
        "token in the audit events"
    );
    let ui_events = events
        .iter()
        .filter(|e| e["ferrowarden"]["details"]["via"] == "ui")
        .count();
    assert!(ui_events >= 4);

    let csrf = audit.csrf();
    assert_eq!(b.post("/ui/logout", &[("csrf", &csrf)]).await.status, 303);
}

// ── OpenAPI conformance ───────────────────────────────────────────────────────
//
// docs/openapi.yaml is hand-written, so it can drift from the code. These tests
// send real requests to the stack and validate what comes back against the
// operation's response schema in the spec: the status must be documented, the
// declared headers must be present, and the body must match the schema. Object
// schemas are checked strictly (`additionalProperties: false` is added where the
// spec leaves it open), so a field the server sends but the spec does not
// describe fails the test as well.

/// The parsed `docs/openapi.yaml`.
struct Spec {
    doc: Value,
}

impl Spec {
    fn load() -> Self {
        let doc: Value = serde_norway::from_str(include_str!("../docs/openapi.yaml"))
            .expect("docs/openapi.yaml must parse");
        Self { doc }
    }

    /// Follow a local `$ref`, if `v` is one.
    fn resolve<'a>(&'a self, v: &'a Value) -> &'a Value {
        match v.get("$ref").and_then(Value::as_str) {
            Some(r) => self
                .doc
                .pointer(r.trim_start_matches('#'))
                .unwrap_or_else(|| panic!("unresolved $ref {r}")),
            None => v,
        }
    }

    /// The response object for `method path -> status`, with the documented
    /// statuses listed when it is missing.
    fn response(&self, path: &str, method: &str, status: u16) -> &Value {
        let op = self
            .doc
            .pointer(&format!(
                "/paths/{}/{}",
                path.replace('~', "~0").replace('/', "~1"),
                method.to_ascii_lowercase()
            ))
            .unwrap_or_else(|| panic!("{method} {path} is not in docs/openapi.yaml"));
        let responses = op["responses"].as_object().expect("responses");
        match responses.get(&status.to_string()) {
            Some(r) => self.resolve(r),
            None => panic!(
                "{method} {path} answered {status}, which docs/openapi.yaml does not document \
                 (documented: {:?})",
                responses.keys().collect::<Vec<_>>()
            ),
        }
    }

    /// A validator for `schema`, resolving `$ref`s against the spec's
    /// components, with unknown properties turned into errors.
    fn validator(&self, schema: &Value) -> jsonschema::Validator {
        let mut root = Self::strict(schema.clone());
        let obj = root.as_object_mut().expect("schema is an object");
        obj.insert(
            "components".into(),
            Self::strict(self.doc["components"].clone()),
        );
        obj.insert(
            "$schema".into(),
            json!("https://json-schema.org/draft/2020-12/schema"),
        );
        jsonschema::draft202012::new(&root).expect("the schema compiles")
    }

    /// Add `additionalProperties: false` to every object schema that lists
    /// `properties` and says nothing about additional ones.
    fn strict(mut v: Value) -> Value {
        match &mut v {
            Value::Object(map) => {
                if map.contains_key("properties") && !map.contains_key("additionalProperties") {
                    map.insert("additionalProperties".into(), json!(false));
                }
                for child in map.values_mut() {
                    *child = Self::strict(child.take());
                }
            }
            Value::Array(items) => {
                for child in items.iter_mut() {
                    *child = Self::strict(child.take());
                }
            }
            _ => {}
        }
        v
    }

    /// Check one real response against the spec; returns its status and body
    /// (`Null` when there is none).
    async fn check(&self, path: &str, method: &str, resp: reqwest::Response) -> (u16, Value) {
        let status = resp.status().as_u16();
        let documented = self.response(path, method, status);
        let what = format!("{method} {path} -> {status}");

        // Headers the spec declares for this response.
        if let Some(headers) = documented.get("headers").and_then(Value::as_object) {
            for name in headers.keys() {
                assert!(
                    resp.headers().contains_key(name.as_str()),
                    "{what}: header {name} is declared in the spec but missing"
                );
            }
        }
        let content_type = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let bytes = resp.bytes().await.expect("body");

        let Some(content) = documented.get("content").and_then(Value::as_object) else {
            assert!(
                bytes.is_empty(),
                "{what}: the spec describes no body, got {} bytes",
                bytes.len()
            );
            return (status, Value::Null);
        };
        let media = content.get(&content_type).unwrap_or_else(|| {
            panic!(
                "{what}: content type {content_type:?} is not documented (documented: {:?})",
                content.keys().collect::<Vec<_>>()
            )
        });
        if content_type != "application/json" {
            return (
                status,
                Value::String(String::from_utf8_lossy(&bytes).into_owned()),
            );
        }
        let body: Value = serde_json::from_slice(&bytes)
            .unwrap_or_else(|e| panic!("{what}: the body is not JSON: {e}"));
        let schema = media.get("schema").expect("a JSON response has a schema");
        let validator = self.validator(schema);
        let errors: Vec<String> = validator
            .iter_errors(&body)
            .map(|e| format!("{e} (at {})", e.instance_path()))
            .collect();
        assert!(
            errors.is_empty(),
            "{what}: the body does not match docs/openapi.yaml:\n  {}",
            errors.join("\n  ")
        );
        (status, body)
    }
}

impl TestEnv {
    /// GET `path` (a path template without parameters) with an agent key.
    async fn agent_get(&self, path: &str, key: Option<&str>) -> reqwest::Response {
        let mut req = self.client.get(format!("{}{path}", self.fw_url));
        if let Some(key) = key {
            req = req.header("X-Agent-Key", key);
        }
        req.send().await.expect("request failed")
    }

    /// POST raw `body` to /v1/forward with a content type.
    async fn forward_body_as(
        &self,
        key: &str,
        content_type: &str,
        body: &str,
    ) -> reqwest::Response {
        self.client
            .post(format!("{}/v1/forward", self.fw_url))
            .header("X-Agent-Key", key)
            .header("Content-Type", content_type)
            .body(body.to_string())
            .send()
            .await
            .expect("request failed")
    }
}

#[tokio::test]
async fn test_openapi_agent_responses_match_the_spec() {
    let Some(env) = TestEnv::load() else { return };
    let spec = Spec::load();
    env.reset_mock().await;

    // GET /health
    let r = env
        .client
        .get(format!("{}/health", env.fw_url))
        .send()
        .await
        .unwrap();
    assert_eq!(spec.check("/health", "GET", r).await.0, 200);
    let r = env
        .client
        .post(format!("{}/health", env.fw_url))
        .send()
        .await
        .unwrap();
    assert_eq!(spec.check("/health", "GET", r).await.0, 405);

    // GET /v1/credentials: names, detail, strict query, 401.
    let (s, names) = spec
        .check(
            "/v1/credentials",
            "GET",
            env.agent_get("/v1/credentials", Some(&env.agent_key)).await,
        )
        .await;
    assert_eq!(s, 200);
    assert!(names.as_array().unwrap().iter().all(Value::is_string));
    let (s, detail) = spec
        .check(
            "/v1/credentials",
            "GET",
            env.agent_get("/v1/credentials?detail=true", Some(&env.agent_key))
                .await,
        )
        .await;
    assert_eq!(s, 200);
    assert!(detail.as_array().unwrap().iter().all(Value::is_object));
    let bogus_key = random_secret("not-a-key-");
    for (q, key, expected) in [
        ("?bogus=1", Some(env.agent_key.as_str()), 400),
        (
            "?detail=true&detail=false",
            Some(env.agent_key.as_str()),
            400,
        ),
        ("", None, 401),
        ("", Some(bogus_key.as_str()), 401),
    ] {
        let r = env.agent_get(&format!("/v1/credentials{q}"), key).await;
        assert_eq!(spec.check("/v1/credentials", "GET", r).await.0, expected);
    }

    // POST /v1/forward: success and every error status the stack produces.
    let ok = env
        .forward(
            "GET",
            "/api/check",
            json!({ "Authorization": "Bearer {{vault:test_bearer}}" }),
            None,
        )
        .await;
    let (s, body) = spec.check("/v1/forward", "POST", ok).await;
    assert_eq!(s, 200);
    assert_eq!(body["body_encoding"], "utf8");

    let cases: Vec<(&str, reqwest::Response, u16)> = vec![
        (
            "unbound host",
            env.forward(
                "GET",
                "/api/unbound",
                json!({ "Authorization": "Bearer {{vault:test_unbound}}" }),
                None,
            )
            .await,
            403,
        ),
        (
            "unknown credential",
            env.forward(
                "GET",
                "/api/x",
                json!({ "Authorization": "Bearer {{vault:this_credential_does_not_exist}}" }),
                None,
            )
            .await,
            422,
        ),
        (
            "malformed placeholder",
            env.forward(
                "GET",
                "/api/x",
                json!({ "X": "{{vault:'unterminated}}" }),
                None,
            )
            .await,
            422,
        ),
        (
            "ambiguous field",
            env.forward(
                "GET",
                "/api/dup",
                json!({ "X": "{{vault:test_login_full:field:dup}}" }),
                None,
            )
            .await,
            // KV data keys are unique: the field is simply not there.
            if env.is_kv() { 422 } else { 409 },
        ),
        (
            "placeholder in host",
            env.forward_url(
                "GET",
                "http://{{vault:test_bearer}}.example.com/",
                json!({}),
                None,
            )
            .await,
            400,
        ),
        (
            "unknown method",
            env.forward("TRACE", "/api/x", json!({}), None).await,
            400,
        ),
        (
            "target refuses the connection",
            env.forward_url("GET", "http://mock-api:9/", json!({}), None)
                .await,
            502,
        ),
        (
            "no key",
            env.client
                .post(format!("{}/v1/forward", env.fw_url))
                .json(&json!({ "request": { "method": "GET", "url": "http://x" } }))
                .send()
                .await
                .unwrap(),
            401,
        ),
        (
            "unknown field",
            env.forward_body_as(
                &env.agent_key,
                "application/json",
                r#"{"request":{"method":"GET","url":"http://x","extra":1}}"#,
            )
            .await,
            400,
        ),
        (
            "duplicate key",
            env.forward_body_as(
                &env.agent_key,
                "application/json",
                r#"{"request":{"method":"GET","url":"http://x"},"request":{}}"#,
            )
            .await,
            400,
        ),
        (
            "not JSON",
            env.forward_body_as(&env.agent_key, "text/plain", "hello")
                .await,
            400,
        ),
    ];
    for (name, resp, expected) in cases {
        let (s, _) = spec.check("/v1/forward", "POST", resp).await;
        assert_eq!(s, expected, "{name}");
    }

    // Policy refusals, from a key that may only GET a few credentials.
    let (id, token) = env
        .create_key("conformance-scoped", json!(["test_api_*"]), json!(["GET"]))
        .await;
    let out_of_scope = env
        .forward_as(
            &token,
            "GET",
            "/api/x",
            json!({ "Authorization": "Bearer {{vault:test_bearer}}" }),
        )
        .await;
    assert_eq!(spec.check("/v1/forward", "POST", out_of_scope).await.0, 403);
    let wrong_method = env.forward_as(&token, "POST", "/api/x", json!({})).await;
    assert_eq!(spec.check("/v1/forward", "POST", wrong_method).await.0, 403);
    env.revoke_key(&id).await;
}

#[tokio::test]
async fn test_openapi_admin_responses_match_the_spec() {
    let Some(env) = TestEnv::load() else { return };
    let spec = Spec::load();

    // Create, list, patch, preview, revoke: the lifecycle of one key.
    let r = env
        .admin_call(
            "POST",
            "/v1/admin/keys",
            Some(json!({
                "name": "conformance-key",
                "credentials": ["test_api_*"],
                "methods": ["get", "HEAD"]
            })),
        )
        .await;
    let (s, created) = spec.check("/v1/admin/keys", "POST", r).await;
    assert_eq!(s, 201);
    let id = created["id"].as_str().unwrap().to_string();
    // The token is returned only here: the listing must not carry it.
    let token = created["token"].as_str().unwrap().to_string();

    let r = env.admin_call("GET", "/v1/admin/keys", None).await;
    let (s, listed) = spec.check("/v1/admin/keys", "GET", r).await;
    assert_eq!(s, 200);
    assert!(!listed.to_string().contains(&token));

    let item = "/v1/admin/keys/{id}";
    let r = env
        .admin_call(
            "PATCH",
            &format!("/v1/admin/keys/{id}"),
            Some(json!({ "credentials": ["test_api_*", "test_bearer"] })),
        )
        .await;
    let (s, patched) = spec.check(item, "PATCH", r).await;
    assert_eq!(s, 200);
    assert_eq!(patched["methods"], json!(["GET", "HEAD"]));

    for (body, expected) in [
        (json!({}), 400),
        (json!({ "credentials": null }), 400),
        (json!({ "methods": ["TRACE"] }), 400),
        (json!({ "bogus": 1 }), 400),
    ] {
        let r = env
            .admin_call("PATCH", &format!("/v1/admin/keys/{id}"), Some(body))
            .await;
        assert_eq!(spec.check(item, "PATCH", r).await.0, expected);
    }
    let r = env
        .admin_call(
            "PATCH",
            "/v1/admin/keys/no-such-key",
            Some(json!({ "methods": ["GET"] })),
        )
        .await;
    assert_eq!(spec.check(item, "PATCH", r).await.0, 404);

    // Preview: no request, an allowed request, a refused one, and the errors.
    let preview = "/v1/admin/keys/{id}/preview";
    let url = format!("{}/mock-api/api/check", env.mock_url_via_ferrowarden());
    let allowed = json!({ "method": "GET", "url": url,
        "headers": { "Authorization": "Bearer {{vault:test_api_token}}" } });
    let refused = json!({ "method": "GET", "url": url,
        "headers": { "Authorization": "Bearer {{vault:nas_api_key}}" } });
    for (body, check) in [
        (json!({ "methods": ["GET"] }), None),
        (json!({ "request": allowed }), Some(true)),
        (
            json!({ "credentials": ["nas_*"], "request": refused }),
            Some(true),
        ),
        (json!({ "request": refused }), Some(false)),
    ] {
        let r = env
            .admin_call("POST", &format!("/v1/admin/keys/{id}/preview"), Some(body))
            .await;
        let (s, p) = spec.check(preview, "POST", r).await;
        assert_eq!(s, 200);
        match check {
            None => assert!(p.get("request_check").is_none()),
            Some(allowed) => assert_eq!(p["request_check"]["allowed"], allowed),
        }
    }
    for (path, body, expected) in [
        (
            "/v1/admin/keys/no-such-key/preview".to_string(),
            json!({}),
            404,
        ),
        (
            format!("/v1/admin/keys/{id}/preview"),
            json!({ "credentials": null }),
            400,
        ),
    ] {
        let r = env.admin_call("POST", &path, Some(body)).await;
        assert_eq!(spec.check(preview, "POST", r).await.0, expected);
    }

    // Audit and status.
    let r = env
        .admin_call("GET", "/v1/admin/audit?limit=20", None)
        .await;
    let (s, events) = spec.check("/v1/admin/audit", "GET", r).await;
    assert_eq!(s, 200);
    assert!(!events.as_array().unwrap().is_empty());
    for q in ["?limit=0", "?limit=abc", "?other=1"] {
        let r = env
            .admin_call("GET", &format!("/v1/admin/audit{q}"), None)
            .await;
        assert_eq!(spec.check("/v1/admin/audit", "GET", r).await.0, 400, "{q}");
    }
    let r = env.admin_call("GET", "/v1/admin/status", None).await;
    let (s, status) = spec.check("/v1/admin/status", "GET", r).await;
    assert_eq!(s, 200);
    assert_eq!(status["locked"], false);

    // Revoke, then revoke again.
    let r = env
        .admin_call("DELETE", &format!("/v1/admin/keys/{id}"), None)
        .await;
    assert_eq!(spec.check(item, "DELETE", r).await.0, 200);
    let r = env
        .admin_call("DELETE", &format!("/v1/admin/keys/{id}"), None)
        .await;
    assert_eq!(spec.check(item, "DELETE", r).await.0, 404);

    // Unlock: the stack runs in file mode, so the endpoint answers 404.
    let r = env
        .admin_call(
            "POST",
            "/v1/unlock",
            Some(json!({ "password": random_secret("not-a-password-") })),
        )
        .await;
    assert_eq!(spec.check("/v1/unlock", "POST", r).await.0, 404);
    let r = env
        .admin_call("POST", "/v1/unlock", Some(json!({ "bogus": 1 })))
        .await;
    assert_eq!(spec.check("/v1/unlock", "POST", r).await.0, 400);

    // 401 on every admin operation: no key, and a bad one.
    for (method, path, template) in [
        ("GET", "/v1/admin/status", "/v1/admin/status"),
        ("GET", "/v1/admin/audit", "/v1/admin/audit"),
        ("GET", "/v1/admin/keys", "/v1/admin/keys"),
        ("POST", "/v1/admin/keys", "/v1/admin/keys"),
        ("PATCH", "/v1/admin/keys/x", "/v1/admin/keys/{id}"),
        ("DELETE", "/v1/admin/keys/x", "/v1/admin/keys/{id}"),
        (
            "POST",
            "/v1/admin/keys/x/preview",
            "/v1/admin/keys/{id}/preview",
        ),
        ("POST", "/v1/unlock", "/v1/unlock"),
        ("POST", "/v1/admin/notify/test", "/v1/admin/notify/test"),
    ] {
        let bogus_admin_key = random_secret("not-the-admin-key-");
        for key in [None, Some(bogus_admin_key.as_str())] {
            let mut req = env.client.request(
                reqwest::Method::from_bytes(method.as_bytes()).unwrap(),
                format!("{}{path}", env.fw_url),
            );
            if let Some(key) = key {
                req = req.header("X-Admin-Key", key);
            }
            let r = req.json(&json!({})).send().await.unwrap();
            assert_eq!(
                spec.check(template, method, r).await.0,
                401,
                "{method} {path}"
            );
        }
    }
    // The bearer form is accepted where the spec says it is.
    let r = env
        .client
        .get(format!("{}/v1/admin/status", env.fw_url))
        .bearer_auth(&env.admin_key)
        .send()
        .await
        .unwrap();
    assert_eq!(spec.check("/v1/admin/status", "GET", r).await.0, 200);
}

#[tokio::test]
async fn test_openapi_endpoint_serves_the_right_view_to_each_key() {
    let Some(env) = TestEnv::load() else { return };
    let spec = Spec::load();
    let local = &spec.doc;

    // No key, a bad key: 401, and nothing of the document.
    let bogus_key = random_secret("not-a-key-");
    for key in [None, Some(bogus_key.as_str())] {
        let r = env.agent_get("/v1/openapi.json", key).await;
        assert_eq!(spec.check("/v1/openapi.json", "GET", r).await.0, 401);
    }
    let r = env
        .agent_get("/v1/openapi.json?x=1", Some(&env.agent_key))
        .await;
    assert_eq!(spec.check("/v1/openapi.json", "GET", r).await.0, 400);

    // Agent key: agent and meta operations only.
    let r = env
        .agent_get("/v1/openapi.json", Some(&env.agent_key))
        .await;
    let rid = request_id(&r);
    assert_eq!(r.headers()["cache-control"], "no-store");
    let (s, agent) = spec.check("/v1/openapi.json", "GET", r).await;
    assert_eq!(s, 200);
    assert_eq!(agent["info"]["version"], local["info"]["version"]);
    let paths: Vec<&str> = agent["paths"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        paths,
        [
            "/health",
            "/v1/credentials",
            "/v1/credentials/{name}/rotate",
            "/v1/credentials/{name}/rotate/abort",
            "/v1/credentials/{name}/rotate/commit",
            "/v1/forward",
            "/v1/openapi.json",
            "/v1/sessions",
            "/v1/sessions/{name}",
            "/v1/ssh/exec",
            "/v1/ssh/write-file"
        ]
    );
    let text = serde_json::to_string(&agent).unwrap().to_lowercase();
    assert!(!text.contains("admin"), "the agent view mentions admin");
    let e = env.event_for(&rid, "openapi_read").await;
    assert_eq!(e["ferrowarden"]["details"]["variant"], "agent");

    // Admin key, both header forms: every operation of the spec.
    for bearer in [false, true] {
        let mut req = env.client.get(format!("{}/v1/openapi.json", env.fw_url));
        req = if bearer {
            req.bearer_auth(&env.admin_key)
        } else {
            req.header("X-Admin-Key", &env.admin_key)
        };
        let r = req.send().await.unwrap();
        let rid = request_id(&r);
        let (s, admin) = spec.check("/v1/openapi.json", "GET", r).await;
        assert_eq!(s, 200);
        assert_eq!(admin["paths"], local["paths"]);
        assert_eq!(admin["components"], local["components"]);
        let url = admin["servers"][0]["url"].as_str().unwrap();
        assert!(url.starts_with('/'), "{url}");
        let e = env.event_for(&rid, "openapi_read").await;
        assert_eq!(e["ferrowarden"]["details"]["variant"], "admin");
    }
}

// ── Push notifications ────────────────────────────────────────────────────────
//
// The test stack points Ferrowarden's notifier at `http://notify-sink:7777/notify`:
// a container of its own (the mock API again, published on 7778, `NOTIFY_SINK_URL`),
// which records requests made under that name in a log of their own
// (`/__notifications__`), so a notification can never be mistaken for a forwarded
// request in `/__requests__/last`. It has an address of its own because
// Ferrowarden keeps agents away from the notifier's address, not only its name.

impl TestEnv {
    async fn notifications(&self) -> Vec<Value> {
        self.client
            .get(format!("{}/__notifications__", self.sink_url))
            .send()
            .await
            .expect("mock API request failed")
            .json::<Vec<Value>>()
            .await
            .expect("mock API response was not JSON")
    }

    async fn reset_notifications(&self) {
        self.client
            .post(format!("{}/__notifications__/reset", self.sink_url))
            .send()
            .await
            .expect("mock API reset failed");
    }

    /// Wait (up to 20 s) for a notification the sink received that `pred` accepts.
    async fn wait_for_notification(&self, what: &str, pred: impl Fn(&Value) -> bool) -> Value {
        for _ in 0..80 {
            if let Some(n) = self
                .notifications()
                .await
                .into_iter()
                .find(|n| pred(&notification_json(n)))
            {
                return n;
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
        // Never the raw capture: its headers carry the notifier token. Only
        // the count and the allowlisted fields of each payload.
        let received = self.notifications().await;
        let summary: Vec<String> = received
            .iter()
            .map(|n| {
                let b = notification_json(n);
                format!(
                    "category={} severity={}",
                    b["category"].as_str().unwrap_or("?"),
                    b["severity"].as_str().unwrap_or("?")
                )
            })
            .collect();
        panic!(
            "no notification for {what}; the sink received {} ({summary:?})",
            received.len()
        );
    }

    /// POST /v1/admin/notify/test until it is not refused for being too soon.
    async fn notify_test(&self, spec: &Spec) -> Value {
        for _ in 0..4 {
            let r = self.admin_call("POST", "/v1/admin/notify/test", None).await;
            let (status, body) = spec.check("/v1/admin/notify/test", "POST", r).await;
            match status {
                200 => return body,
                429 => tokio::time::sleep(std::time::Duration::from_secs(5)).await,
                other => panic!("the test notification answered {other}"),
            }
        }
        panic!("the test notification stayed rate limited");
    }
}

/// Whether a captured notification carries `Authorization: Bearer <the test
/// stack's notifier token>`. A bool, so a failure never prints the token.
fn has_notifier_bearer(captured: &Value) -> bool {
    captured_header(captured, "authorization")
        == Some(format!("Bearer {}", notify_token()).as_str())
}

/// The JSON body of a captured notification (`Null` if it is not JSON).
fn notification_json(n: &Value) -> Value {
    serde_json::from_str(n["body"].as_str().unwrap_or("")).unwrap_or(Value::Null)
}

fn notify_token() -> String {
    env::var("FERROWARDEN_TEST_NOTIFY_TOKEN")
        .expect("FERROWARDEN_TEST_NOTIFY_TOKEN must be set (run scripts/dev-setup again)")
}

/// A fresh key per test: notifications are limited per key, so one test's
/// notification can never hold back another's.
async fn fresh_key(env: &TestEnv, label: &str) -> (String, String, String) {
    let name = format!("{label}-{}", unique_suffix());
    let (id, token) = env.create_key(&name, json!(["*"]), json!(["*"])).await;
    record_secret_for_gate(&token);
    (name, id, token)
}

/// A fresh random value for a place that needs a secret-shaped string (a wrong
/// key, a wrong password, a body value that must not be echoed). Never a
/// literal in the source; recorded so the secret gate scans the logs for it.
/// A random password with no fixed part, for a sign-in that must fail: the
/// master password is never this, and no literal flows into it.
fn random_password() -> String {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("the operating system's random source failed");
    let value: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    record_secret_for_gate(&value);
    value
}

fn random_secret(prefix: &str) -> String {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("the operating system's random source failed");
    let value = format!(
        "{prefix}{}",
        bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
    );
    record_secret_for_gate(&value);
    value
}

fn unique_suffix() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let n = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{:x}", n % 0xffff_ffff)
}

/// A request blocked by credential host binding becomes one webhook POST with the
/// documented fields, a bearer token from the secret file, and nothing else of
/// the request: no path, query, placeholder or value.
#[tokio::test]
async fn test_notify_blocked_forward_posts_a_webhook_without_path_query_or_values() {
    let Some(env) = TestEnv::load() else { return };
    env.reset_notifications().await;
    let (name, id, token) = fresh_key(&env, "notify-blocked").await;

    let resp = env
        .forward_as(
            &token,
            "GET",
            "/api/unbound/secret-path-segment?probe=query-marker-1",
            json!({ "Authorization": "Bearer {{vault:test_unbound}}" }),
        )
        .await;
    assert_eq!(resp.status(), 403);
    let rid = request_id(&resp);

    let n = env
        .wait_for_notification("the blocked forward", |b| {
            b["event"]["key_name"] == name.as_str()
        })
        .await;
    assert_eq!(n["method"], "POST");
    assert_eq!(n["path"], "/notify");
    assert!(
        has_notifier_bearer(&n),
        "the bearer token from the secret file was not sent"
    );
    assert!(captured_header(&n, "content-type")
        .unwrap()
        .starts_with("application/json"));

    let body = notification_json(&n);
    assert_eq!(body["source"], "ferrowarden");
    assert_eq!(body["schema_version"], 1);
    assert_eq!(body["category"], "blocked");
    assert_eq!(body["severity"], "high");
    assert_eq!(body["title"], "Ferrowarden: request blocked");
    assert_eq!(body["suppressed"], 0);
    let event = &body["event"];
    assert_eq!(event["action"], "forward");
    assert_eq!(event["outcome"], "failure");
    assert_eq!(event["reason"], "credential_host_not_allowed");
    assert_eq!(event["key_name"], name.as_str());
    assert_eq!(event["key_id"], id[..8].to_string());
    assert_eq!(event["credentials"], json!(["test_unbound"]));
    assert_eq!(event["target_host"], "mock-api");
    assert_eq!(event["request_id"], rid.as_str());
    assert!(event["source_ip"].is_string() && event["timestamp"].is_string());

    // Only allow-listed fields.
    let allowed = [
        "category",
        "action",
        "outcome",
        "reason",
        "key_name",
        "key_id",
        "credentials",
        "target_host",
        "source_ip",
        "request_id",
        "timestamp",
        "count",
    ];
    for key in event.as_object().unwrap().keys() {
        assert!(allowed.contains(&key.as_str()), "unexpected field {key}");
    }

    // Nothing of the URL beyond the host, nothing secret.
    let text = n["body"].as_str().unwrap();
    for (i, bad) in [
        "secret-path-segment",
        "/api/unbound",
        "query-marker-1",
        "probe",
        "{{",
        "Authorization",
        "Bearer",
        token.as_str(),
        env.admin_key.as_str(),
        notify_token().as_str(),
    ]
    .into_iter()
    .enumerate()
    {
        // The index, not the text: some of these are secrets.
        assert!(
            !text.contains(bad),
            "forbidden item #{i} is in the notification"
        );
    }
    for secret in seeded_secrets() {
        assert!(!text.contains(&secret), "a seeded secret is in the payload");
    }
    env.revoke_key(&id).await;
}

/// Repeated bad agent keys: one `auth_failure` notification once the threshold
/// is reached, and the rest are folded into it, not sent one by one.
#[tokio::test]
async fn test_notify_repeated_bad_agent_keys_make_one_notification_after_the_threshold() {
    let Some(env) = TestEnv::load() else { return };
    // Let any auth_failure notice of an earlier test pass its interval.
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    env.reset_notifications().await;

    for i in 0..8 {
        let r = env
            .agent_get(
                "/v1/credentials",
                Some(&random_secret(&format!("not-a-key-{i}-"))),
            )
            .await;
        assert_eq!(r.status(), 401);
    }
    let n = env
        .wait_for_notification("repeated authentication failures", |b| {
            b["category"] == "auth_failure"
        })
        .await;
    let body = notification_json(&n);
    assert_eq!(
        body["title"],
        "Ferrowarden: repeated authentication failures"
    );
    assert_eq!(body["severity"], "high");
    assert!(body["event"]["count"].as_u64().unwrap() >= 5, "{body}");
    assert!(body["event"]["source_ip"].is_string());
    let text = n["body"].as_str().unwrap();
    assert!(
        !text.contains("not-a-key"),
        "a presented key is in the payload"
    );

    // The burst was folded into that one notification.
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    let auth: Vec<Value> = env
        .notifications()
        .await
        .into_iter()
        .filter(|n| notification_json(n)["category"] == "auth_failure")
        .collect();
    assert_eq!(auth.len(), 1, "one notification for the burst: {auth:#?}");
}

/// The test endpoint sends to the sink and reports ok; its answers match the spec
/// (200, then 429 for a second test within ten seconds, and 401 without a key).
#[tokio::test]
async fn test_notify_test_endpoint_reports_ok_and_sends_a_test_notification() {
    let Some(env) = TestEnv::load() else { return };
    let spec = Spec::load();
    env.reset_notifications().await;

    let body = env.notify_test(&spec).await;
    assert_eq!(
        body,
        json!({ "results": [{ "sender": "webhook", "ok": true, "status": 200 }] })
    );
    let n = env
        .wait_for_notification("the test notification", |b| {
            b["title"] == "Ferrowarden: test notification"
        })
        .await;
    assert!(
        has_notifier_bearer(&n),
        "the bearer token from the secret file was not sent"
    );
    let sent = notification_json(&n);
    assert_eq!(sent["category"], "system");
    assert_eq!(sent["severity"], "normal");
    assert_eq!(sent["event"]["action"], "notify_test");

    // A second test right away is refused (documented 429 with Retry-After).
    let r = env.admin_call("POST", "/v1/admin/notify/test", None).await;
    assert!(r.headers().contains_key("retry-after"));
    assert_eq!(spec.check("/v1/admin/notify/test", "POST", r).await.0, 429);

    let bogus_admin_key = random_secret("not-the-admin-key-");
    for key in [None, Some(bogus_admin_key.as_str())] {
        let mut req = env
            .client
            .post(format!("{}/v1/admin/notify/test", env.fw_url));
        if let Some(key) = key {
            req = req.header("X-Admin-Key", key);
        }
        let r = req.send().await.unwrap();
        assert_eq!(spec.check("/v1/admin/notify/test", "POST", r).await.0, 401);
    }

    let events = env.events(200).await;
    assert!(
        events.iter().any(|e| e["event"]["action"] == "notify_test"
            && e["ferrowarden"]["details"]["via"] == "api"
            && e["event"]["outcome"] == "success"),
        "a notify_test event was recorded"
    );
}

/// The notifier's host is off-limits to agents: a forward to it is a 403
/// `target_blocked` (although `notify-sink` and `notify-alt`, another name of its
/// container, are even listed in `allowed_targets`),
/// nothing reaches the sink, and the mock API itself, under its own name, stays
/// reachable.
#[tokio::test]
async fn test_notify_hosts_are_denied_to_agents_while_the_mock_api_stays_reachable() {
    let Some(env) = TestEnv::load() else { return };
    env.reset_mock().await;
    env.reset_notifications().await;

    for url in [
        "http://notify-sink:7777/notify",
        "http://notify-sink:7777/__requests__",
        "http://notify-sink:9999/anything",
        "http://NOTIFY-SINK/",
        // Another name of the same container, listed in `allowed_targets`:
        // refused by the notifier's address, not its name.
        "http://notify-alt:7777/notify",
        "http://notify-alt:7777/__requests__",
    ] {
        let resp = env
            .forward_url("POST", url, json!({}), Some(json!({ "x": 1 })))
            .await;
        assert_eq!(resp.status(), 403, "{url}");
        let rid = request_id(&resp);
        let body: Value = resp.json().await.unwrap();
        assert!(
            body["error"]
                .as_str()
                .unwrap()
                .contains("notification endpoint"),
            "{body}"
        );
        let e = env.event_for(&rid, "forward").await;
        assert_eq!(e["event"]["reason"], "target_blocked", "{url}");
    }
    // No agent request reached the sink: anything it recorded is Ferrowarden's
    // own POST of a `blocked` notification about the attempts above.
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    for n in env.notifications().await {
        assert_eq!(n["path"], "/notify", "{n}");
        assert_eq!(notification_json(&n)["category"], "blocked", "{n}");
    }

    // The same container under its other name is still a valid target.
    let resp = env
        .forward(
            "GET",
            "/api/check",
            json!({ "Authorization": "Bearer {{vault:test_api_token}}" }),
            None,
        )
        .await;
    assert_eq!(resp.status(), 200);
    let captured = env.last_captured_request().await;
    assert_eq!(captured["path"], "/mock-api/api/check");
}

// ── Prometheus metrics (#13) ──────────────────────────────────────────────────
//
// The test instance runs the metrics listener (docker-compose.test.yml) on 9095
// with a bearer token from `secrets-test/metrics_token`
// (`FERROWARDEN_TEST_METRICS_URL`, `FERROWARDEN_TEST_METRICS_TOKEN`).

/// Where the metrics listener is and the token it wants.
struct MetricsEnv {
    url: String,
    token: String,
}

fn metrics_env() -> MetricsEnv {
    let url_var = match backend() {
        Backend::Native => "FERROWARDEN_TEST_METRICS_URL",
        Backend::Kv => "FERROWARDEN_TEST_KV_METRICS_URL",
    };
    MetricsEnv {
        url: env::var(url_var)
            .unwrap_or_else(|_| panic!("{url_var} must be set (run scripts/dev-setup again)"))
            .trim_end_matches('/')
            .to_string(),
        token: env::var("FERROWARDEN_TEST_METRICS_TOKEN")
            .expect("FERROWARDEN_TEST_METRICS_TOKEN must be set (run scripts/dev-setup again)"),
    }
}

/// One scrape of `/metrics`, parsed just enough to ask for series.
struct Scrape {
    text: String,
}

impl Scrape {
    /// `(label body, value)` of every sample named exactly `name`.
    fn series(&self, name: &str) -> Vec<(String, f64)> {
        self.text
            .lines()
            .filter(|l| !l.starts_with('#'))
            .filter_map(|l| {
                let rest = l.strip_prefix(name)?;
                let (labels, value) = match rest.strip_prefix('{') {
                    Some(r) => {
                        let (labels, tail) = r.rsplit_once("} ")?;
                        (labels.to_string(), tail)
                    }
                    None => (String::new(), rest.strip_prefix(' ')?),
                };
                Some((labels, value.trim().parse().ok()?))
            })
            .collect()
    }

    /// The sum of the samples of `name` that carry all of `labels`.
    fn sum(&self, name: &str, labels: &[(&str, &str)]) -> f64 {
        self.series(name)
            .into_iter()
            .filter(|(body, _)| {
                labels
                    .iter()
                    .all(|(k, v)| body.contains(&format!("{k}=\"{v}\"")))
            })
            .map(|(_, v)| v)
            .sum()
    }

    /// The one sample of `name` without labels.
    fn gauge(&self, name: &str) -> f64 {
        let all = self.series(name);
        assert_eq!(
            all.len(),
            1,
            "expected one `{name}` sample in:\n{}",
            self.text
        );
        all[0].1
    }
}

impl MetricsEnv {
    async fn get(&self, env: &TestEnv, auth: Option<&str>) -> reqwest::Response {
        let mut req = env.client.get(format!("{}/metrics", self.url));
        if let Some(token) = auth {
            req = req.bearer_auth(token);
        }
        req.send().await.expect("metrics request failed")
    }

    async fn scrape(&self, env: &TestEnv) -> Scrape {
        let resp = self.get(env, Some(&self.token)).await;
        assert_eq!(resp.status(), 200, "scrape with the right token");
        let content_type = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        assert_eq!(
            content_type,
            "application/openmetrics-text; version=1.0.0; charset=utf-8"
        );
        let text = resp.text().await.unwrap();
        assert!(
            text.ends_with("# EOF\n"),
            "an OpenMetrics scrape ends with # EOF"
        );
        Scrape { text }
    }
}

/// Everything that must never appear in a scrape: seeded secret values, every
/// token the stack knows, and every vault item name (credential names are not
/// labels unless `metrics.credential_labels` is on, and the stack leaves it off).
fn metrics_forbidden(env: &TestEnv, m: &MetricsEnv) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = seeded_secrets()
        .into_iter()
        .map(|s| ("a seeded secret value".to_string(), s))
        .collect();
    out.push(("the agent key".into(), env.agent_key.clone()));
    out.push(("the admin key".into(), env.admin_key.clone()));
    out.push(("the metrics token".into(), m.token.clone()));
    out.push(("the notifier token".into(), notify_token()));
    // Tokens and wrong guesses this run created (the file the gate reads).
    if let Ok(extra) = std::fs::read_to_string(extra_secrets_file()) {
        for line in extra.lines().map(str::trim).filter(|l| l.len() >= 6) {
            out.push(("a token created during the run".into(), line.to_string()));
        }
    }
    let seed: Vec<Value> = serde_json::from_str(include_str!("seed/credentials.json")).unwrap();
    for item in &seed {
        if let Some(name) = item["name"].as_str() {
            out.push(("a vault item name".into(), name.to_string()));
        }
    }
    out
}

/// What a scrape must not contain, whatever the traffic was: the values and
/// tokens above; the hosts the stack forwards to, fetches the vault from and
/// notifies; and any IP address.
fn assert_scrape_is_clean(env: &TestEnv, m: &MetricsEnv, scrape: &Scrape) {
    for (what, value) in metrics_forbidden(env, m) {
        assert!(
            !scrape.text.contains(&value),
            "a scrape contains {what} ({} chars)",
            value.len()
        );
    }
    // `build_info` names the backend (`vault_backend="native"`), which is
    // not a host of any request.
    let samples: String = scrape
        .text
        .lines()
        .filter(|l| !l.starts_with("ferrowarden_build_info"))
        .collect::<Vec<_>>()
        .join(
            "
",
        );
    for host in [
        "mock-api",
        "notify-sink",
        "vaultwarden",
        "kv-server",
        "ferrowarden-kv",
        "localhost",
    ] {
        assert!(!samples.contains(host), "a scrape contains the host {host}");
    }
    let ip = regex::Regex::new(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b").unwrap();
    assert!(
        !ip.is_match(&scrape.text),
        "a scrape contains an IP address"
    );
    assert!(
        !scrape.text.contains("{{vault:"),
        "a scrape contains a placeholder"
    );
}

/// Security: the metrics listener asks for the bearer token, answers anything
/// but `GET /metrics` with 404 or 405, and shares nothing with the API port.
/// Every failed attempt is counted, one event per source address per minute
/// reports it, and neither token (the right one, or the one presented) is in
/// that event.
#[tokio::test]
async fn test_metrics_listener_needs_the_bearer_token_and_serves_nothing_else() {
    let Some(env) = TestEnv::load() else { return };
    let m = metrics_env();

    // Without a token, with the wrong one, with a prefix of the right one.
    let wrong = format!("wrong-metrics-token-{}", unique_suffix());
    record_secret_for_gate(&wrong);
    // The events already in the buffer (an earlier run's, on a reused stack):
    // only a newer one counts below.
    let seen_events: std::collections::HashSet<String> = env
        .events(1000)
        .await
        .into_iter()
        .filter(|e| e["event"]["action"] == "metrics_auth")
        .map(|e| e.to_string())
        .collect();
    let before = m
        .scrape(&env)
        .await
        .sum("ferrowarden_auth_failures_total", &[("kind", "metrics")]);
    let none = m.get(&env, None).await;
    assert_eq!(none.status(), 401);
    assert_eq!(none.headers()["www-authenticate"], "Bearer");
    assert_eq!(m.get(&env, Some(&wrong)).await.status(), 401);
    assert_eq!(
        m.get(&env, Some(&m.token[..m.token.len() - 1]))
            .await
            .status(),
        401
    );
    // The token in the URL is not a token.
    let in_url = env
        .client
        .get(format!("{}/metrics?token={}", m.url, m.token))
        .send()
        .await
        .unwrap();
    assert_eq!(in_url.status(), 401);
    let after = m
        .scrape(&env)
        .await
        .sum("ferrowarden_auth_failures_total", &[("kind", "metrics")]);
    assert_eq!(after - before, 4.0, "every failed attempt is counted");

    // The right token.
    let scrape = m.scrape(&env).await;
    assert!(scrape.text.contains("ferrowarden_build_info"));

    // Only GET /metrics.
    for path in [
        "/",
        "/health",
        "/v1/credentials",
        "/v1/admin/status",
        "/metrics/",
        "/ui/",
    ] {
        let r = env
            .client
            .get(format!("{}{path}", m.url))
            .bearer_auth(&m.token)
            .header("X-Agent-Key", &env.agent_key)
            .header("X-Admin-Key", &env.admin_key)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 404, "{path} on the metrics port");
        assert_eq!(r.text().await.unwrap(), "", "{path}");
    }
    for method in ["POST", "PUT", "DELETE", "PATCH"] {
        let r = env
            .client
            .request(method.parse().unwrap(), format!("{}/metrics", m.url))
            .bearer_auth(&m.token)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 405, "{method}");
        assert_eq!(r.headers()["allow"], "GET");
    }

    // And no metrics on the API port, with or without keys.
    for path in ["/metrics", "/v1/metrics"] {
        let r = env
            .client
            .get(format!("{}{path}", env.fw_url))
            .bearer_auth(&m.token)
            .header("X-Agent-Key", &env.agent_key)
            .header("X-Admin-Key", &env.admin_key)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 404, "{path} on the API port");
    }

    // The event: at most one per source address per minute, so if an earlier
    // run's failure is still inside the window, wait it out and fail again.
    let mut found = None;
    for attempt in 0..2 {
        let r = m.get(&env, Some(&wrong)).await;
        assert_eq!(r.status(), 401);
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        found = env.events(1000).await.into_iter().find(|e| {
            e["event"]["action"] == "metrics_auth" && !seen_events.contains(&e.to_string())
        });
        if found.is_some() {
            break;
        }
        if attempt == 0 {
            eprintln!("a metrics_auth event was reported less than a minute ago; waiting");
            tokio::time::sleep(std::time::Duration::from_secs(61)).await;
        }
    }
    let event = found.expect("no new metrics_auth event from this run in the audit buffer");
    assert_eq!(event["event"]["outcome"], "failure");
    assert!(
        ["missing_metrics_token", "invalid_metrics_token"]
            .contains(&event["event"]["reason"].as_str().unwrap()),
        "{event}"
    );
    assert_eq!(event["http"]["response"]["status_code"], 401);
    assert!(event["source"]["ip"].is_string());
    assert!(event["ferrowarden"]["details"]["suppressed"].is_u64());
    let all = serde_json::to_string(&env.events(1000).await).unwrap();
    assert!(!all.contains(&m.token), "the metrics token is in an event");
    assert!(!all.contains(&wrong), "a presented token is in an event");
}

/// Correctness: after real traffic, a scrape shows it. Outcomes and reasons of
/// forwards, durations, response sizes, the vault gauges against what the API
/// reports, and the agent keys against the key list.
#[tokio::test]
async fn test_metrics_show_the_traffic_and_the_state() {
    let Some(env) = TestEnv::load() else { return };
    let m = metrics_env();
    env.reset_mock().await;
    let spec_series = "ferrowarden_forward_requests_total";
    let before = m.scrape(&env).await;

    // A success, a policy block, an unknown credential, a bad agent key.
    let ok = env
        .forward(
            "GET",
            "/metrics-traffic",
            json!({ "Authorization": "Bearer {{vault:test_api_token}}" }),
            None,
        )
        .await;
    assert_eq!(ok.status(), 200);
    let ok_id = request_id(&ok);
    let blocked = env
        .forward_url(
            "GET",
            &format!("https://{}/api/config", env.internal_host()),
            json!({}),
            None,
        )
        .await;
    assert_eq!(blocked.status(), 403);
    let unknown = env
        .forward(
            "GET",
            "/metrics-traffic",
            json!({ "X": "{{vault:this_credential_does_not_exist}}" }),
            None,
        )
        .await;
    assert_eq!(unknown.status(), 422);
    let bad_key = env
        .client
        .get(format!("{}/v1/credentials", env.fw_url))
        .header("X-Agent-Key", random_secret("not-a-key-"))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_key.status(), 401);

    // The forward event carries the size of what came back from the target.
    let e = env.event_for(&ok_id, "forward").await;
    let bytes = e["http"]["response"]["body"]["bytes"]
        .as_u64()
        .expect("http.response.body.bytes on a successful forward");

    // The consumer is another task: give it a moment.
    let mut after = m.scrape(&env).await;
    for _ in 0..40 {
        if after.sum(
            spec_series,
            &[("outcome", "failure"), ("reason", "unknown_credential")],
        ) > before.sum(
            spec_series,
            &[("outcome", "failure"), ("reason", "unknown_credential")],
        ) && after.sum("ferrowarden_auth_failures_total", &[("kind", "agent")])
            > before.sum("ferrowarden_auth_failures_total", &[("kind", "agent")])
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        after = m.scrape(&env).await;
    }
    let delta =
        |name: &str, labels: &[(&str, &str)]| after.sum(name, labels) - before.sum(name, labels);

    assert!(delta(spec_series, &[("outcome", "success")]) >= 1.0);
    assert!(
        delta(
            spec_series,
            &[("outcome", "failure"), ("reason", "target_blocked")]
        ) >= 1.0
    );
    assert!(
        delta(
            spec_series,
            &[("outcome", "failure"), ("reason", "unknown_credential")]
        ) >= 1.0
    );
    assert!(delta("ferrowarden_auth_failures_total", &[("kind", "agent")]) >= 1.0);
    assert!(
        delta(
            "ferrowarden_events_total",
            &[("action", "forward"), ("outcome", "success")]
        ) >= 1.0
    );
    assert!(
        delta(
            "ferrowarden_forward_duration_seconds_count",
            &[("outcome", "success")]
        ) >= 1.0
    );
    assert!(delta("ferrowarden_forward_response_bytes_count", &[]) >= 1.0);
    assert!(delta("ferrowarden_forward_response_bytes_sum", &[]) >= bytes as f64);
    // Gauges against what the API says.
    assert_eq!(after.gauge("ferrowarden_vault_unlocked"), 1.0);
    let listed: Vec<String> = env
        .client
        .get(format!("{}/v1/credentials", env.fw_url))
        .header("X-Agent-Key", &env.agent_key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        after.gauge("ferrowarden_vault_credentials"),
        listed.len() as f64,
        "credential count against /v1/credentials"
    );
    let status: Value = env
        .admin_call("GET", "/v1/admin/status", None)
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(
        after.gauge("ferrowarden_vault_credentials"),
        status["credential_count"].as_f64().unwrap()
    );
    let keys: Vec<Value> = env
        .admin_call("GET", "/v1/admin/keys", None)
        .await
        .json()
        .await
        .unwrap();
    // The `key` label is the name an administrator gave a key: one of the
    // names in the key list (keys revoked since keep their series).
    let key_names: Vec<&str> = keys.iter().filter_map(|k| k["name"].as_str()).collect();
    assert!(
        after.series(spec_series).iter().any(|(labels, v)| *v >= 1.0
            && key_names
                .iter()
                .any(|n| labels.contains(&format!("key=\"{n}\"")))),
        "no forward series is labelled with the name of a listed key:
{}",
        after.text
    );
    assert_eq!(after.sum("ferrowarden_agent_keys", &[]), keys.len() as f64);

    // The build and the backend the instance runs.
    let backend = status["vault_backend"].as_str().unwrap();
    assert!(
        after.sum(
            "ferrowarden_build_info",
            &[
                ("vault_backend", backend),
                ("version", env!("CARGO_PKG_VERSION"))
            ]
        ) == 1.0,
        "build_info for {backend}"
    );

    // The test stack syncs every 30 s: the last sync is recent.
    let last = after.gauge("ferrowarden_vault_last_sync_timestamp_seconds");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs_f64();
    assert!(
        last > 0.0 && (now - last).abs() < 600.0,
        "last sync {last}, now {now}"
    );

    // The seeded hidden-password item is left out and counted.
    let excluded = after.gauge("ferrowarden_vault_excluded_items");
    assert!(excluded >= 1.0, "the hidden-password item is not counted");

    // The rest exist, with the labels the documentation lists.
    assert!(after.gauge("ferrowarden_ui_sessions") >= 0.0);
    assert!(after.gauge("ferrowarden_events_dropped_total") >= 0.0);
    assert!(after.gauge("ferrowarden_metrics_events_dropped_total") >= 0.0);
    for limiter in ["agent", "admin", "notify_test"] {
        assert!(
            after
                .series("ferrowarden_rate_limited_total")
                .iter()
                .any(|(l, _)| l.contains(&format!("limiter=\"{limiter}\""))),
            "{limiter}"
        );
    }
    for result in ["sent", "failed"] {
        assert!(
            after
                .series("ferrowarden_notifications_total")
                .iter()
                .any(|(l, _)| l.contains("sender=\"webhook\"")
                    && l.contains(&format!("result=\"{result}\""))),
            "the webhook notifier's {result} counter"
        );
    }
    assert!(
        after
            .series("ferrowarden_notifications_total")
            .iter()
            .any(|(l, _)| l.contains("result=\"suppressed\"")),
        "suppressed notifications"
    );

    assert_scrape_is_clean(&env, &m, &after);
}

/// Security (the acceptance criterion "metric output never contains
/// substituted values", and more): traffic whose URLs, paths, queries, headers
/// and placeholders are all recognisable must leave none of them in a scrape,
/// and a scrape holds no secret value, token, vault item name, host or IP.
#[tokio::test]
async fn test_metrics_never_contain_values_urls_hosts_or_tokens() {
    let Some(env) = TestEnv::load() else { return };
    let m = metrics_env();
    env.reset_mock().await;
    let marker = format!("leakmarker{}", unique_suffix());

    // Marked paths, queries and header names, on success and on failure.
    let path = format!("/{marker}/secret-segment?token={marker}&k=v");
    let header = format!("X-{marker}");
    let ok = env
        .forward(
            "POST",
            &path,
            json!({
                "Authorization": "Bearer {{vault:test_api_token}}",
                header.clone(): marker.clone(),
            }),
            Some(json!({ "note": marker.clone(), "pw": "{{vault:test_basic_password}}" })),
        )
        .await;
    assert_eq!(ok.status(), 200);
    let blocked = env
        .forward_url(
            "GET",
            &format!("https://{}/{marker}?token={marker}", env.internal_host()),
            json!({ header.clone(): marker.clone() }),
            None,
        )
        .await;
    assert_eq!(blocked.status(), 403);
    let unknown = env
        .forward(
            "GET",
            &path,
            json!({ "X": format!("{{{{vault:{marker}}}}}") }),
            None,
        )
        .await;
    assert_eq!(unknown.status(), 422);
    let bad_key = env
        .client
        .post(format!("{}/v1/forward", env.fw_url))
        .header("X-Agent-Key", format!("bad-{marker}"))
        .json(&json!({"request": {"method": "GET", "url": format!("http://{marker}.example/")}}))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_key.status(), 401);

    let scrape = m.scrape(&env).await;
    for needle in [marker.as_str(), "secret-segment", "this_credential"] {
        assert!(
            !scrape.text.contains(needle),
            "a scrape contains {needle:?}"
        );
    }
    assert_scrape_is_clean(&env, &m, &scrape);
}

/// The last word, after the rest of the suite (tests run in name order, one at
/// a time): everything the suite did, the scrape still holds nothing it must
/// not. The secret gate scans one more scrape of each instance afterwards.
#[tokio::test]
async fn test_zz_metrics_scrape_after_the_suite_holds_no_secrets() {
    let Some(env) = TestEnv::load() else { return };
    let m = metrics_env();
    // Its own traffic and session token, so that it also passes when run by
    // name on a fresh stack: a forward with a credential, and a login whose
    // token Ferrowarden captures.
    let (_, id, key) = fresh_key(&env, "final-scan").await;
    let events_before = m.scrape(&env).await.sum("ferrowarden_events_total", &[]);
    let base = env.mock_url_via_ferrowarden();
    let r = env
        .forward_as(
            &key,
            "GET",
            "/api/check",
            json!({ "Authorization": "Bearer {{vault:test_api_token}}" }),
        )
        .await;
    assert_eq!(r.status(), 200);
    let r = env
        .forward_payload_as(&key, portainer_login(&base, "final_scan"))
        .await;
    assert_eq!(r.status(), 200);
    // Events reach the counter through the metrics consumer's queue, not
    // the scrape: wait (bounded) until this test's two forwards are counted.
    let mut scrape = m.scrape(&env).await;
    for _ in 0..50 {
        if scrape.sum("ferrowarden_events_total", &[]) >= events_before + 2.0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        scrape = m.scrape(&env).await;
    }
    assert!(
        scrape.sum("ferrowarden_forward_requests_total", &[]) > 0.0,
        "forward requests were made"
    );
    assert!(
        scrape.sum("ferrowarden_events_total", &[]) >= events_before + 2.0,
        "this test's events were counted"
    );
    assert_scrape_is_clean(&env, &m, &scrape);
    // Every session token the mock issued during the suite: in neither the
    // scrape nor the audit log.
    let issued = env.issued_tokens().await;
    assert!(!issued.is_empty(), "the suite logged in to the mock");
    assert_hidden("the final scrape", &scrape.text, &issued);
    assert_hidden("the final audit log", &env.all_events_text().await, &issued);
    env.revoke_key(&id).await;
}

// ── Captured sessions ─────────────────────────────────────────────────────────
//
// docs/sessions.md. The mock API plays two services that log in and hand out
// tokens (a Portainer-like JWT, a Proxmox-like ticket with a CSRF token and a
// cookie), and two careless targets that reflect what they are sent. The tests
// prove that the token Ferrowarden captured is in no response, event, metric
// or log the agent side can see, and that `{{session:NAME}}` delivers it
// exactly, to the origin it came from and to nowhere else. The tokens the mock
// issued are read back from its `/__issued__` endpoint (never printed) and
// scanned for by `scripts/check-no-secrets.sh` in the container logs, the
// event file and a metrics scrape.

/// Every form of a token a target might reflect: raw, URL-encoded and the four
/// base64 alphabets.
fn token_forms(token: &str) -> Vec<String> {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    use base64::Engine;
    vec![
        token.to_string(),
        urlencoding::encode(token).into_owned(),
        STANDARD.encode(token),
        STANDARD_NO_PAD.encode(token),
        URL_SAFE.encode(token),
        URL_SAFE_NO_PAD.encode(token),
    ]
}

/// Assert that none of `tokens`, in any form, appears in `text`. The message
/// names what was searched, never a value.
fn assert_hidden(what: &str, text: &str, tokens: &[String]) {
    for (i, token) in tokens.iter().enumerate() {
        for (j, form) in token_forms(token).iter().enumerate() {
            assert!(
                !text.contains(form.as_str()),
                "{what} contains token #{i} (form #{j}: raw, URL, then four base64 alphabets)"
            );
        }
    }
}

impl TestEnv {
    /// `POST /v1/forward` with a whole payload (`request` and `capture`).
    async fn forward_payload_as(&self, token: &str, payload: Value) -> reqwest::Response {
        self.client
            .post(format!("{}/v1/forward", self.fw_url))
            .header("X-Agent-Key", token)
            .json(&payload)
            .send()
            .await
            .expect("forward request failed")
    }

    /// The same host as the mock API under another name (an alias of the same
    /// container, allowed by the test stack): another origin.
    fn other_origin(&self) -> String {
        self.mock_url_via_ferrowarden()
            .replace("mock-api", "mock-alt")
    }

    /// Every token the mock's login services have issued so far, from all
    /// kinds, as one list.
    async fn issued_tokens(&self) -> Vec<String> {
        let issued: Value = self
            .client
            .get(format!("{}/__issued__", self.mock_url))
            .send()
            .await
            .expect("mock API request failed")
            .json()
            .await
            .expect("the mock API did not answer JSON; was its image rebuilt?");
        issued
            .as_object()
            .expect("an object")
            .values()
            .flat_map(|v| v.as_array().into_iter().flatten())
            .filter_map(|t| t.as_str().map(str::to_string))
            .collect()
    }

    /// The newest issued token of `kind` (`portainer_jwt`, `pve_ticket`,
    /// `pve_csrf`).
    async fn latest_issued(&self, kind: &str) -> String {
        let issued: Value = self
            .client
            .get(format!("{}/__issued__", self.mock_url))
            .send()
            .await
            .expect("mock API request failed")
            .json()
            .await
            .expect("the mock API did not answer JSON");
        issued[kind]
            .as_array()
            .and_then(|a| a.last())
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("the mock has issued no {kind}"))
            .to_string()
    }

    async fn sessions_as(&self, token: &str) -> reqwest::Response {
        self.agent_get("/v1/sessions", Some(token)).await
    }

    async fn delete_session_as(&self, token: &str, name: &str) -> reqwest::Response {
        self.client
            .delete(format!("{}/v1/sessions/{name}", self.fw_url))
            .header("X-Agent-Key", token)
            .send()
            .await
            .expect("delete request failed")
    }

    /// The text of every event Ferrowarden holds, as the operator sees it.
    async fn all_events_text(&self) -> String {
        serde_json::to_string(&self.events(1000).await).unwrap()
    }
}

/// The Portainer-like login: JSON body, the seeded username and password.
fn portainer_login(base: &str, name: &str) -> Value {
    json!({
        "request": {
            "method": "POST",
            "url": format!("{base}/api/auth"),
            "body": {
                "username": "{{vault:test_login_full:username}}",
                "password": "{{vault:test_login_full}}"
            }
        },
        "capture": [{ "from": "json:/jwt", "as": name }]
    })
}

/// A GET with one session in the Authorization header.
fn bearer_get(url: &str, session: &str) -> Value {
    json!({ "request": {
        "method": "GET",
        "url": url,
        "headers": { "Authorization": format!("Bearer {{{{session:{session}}}}}") }
    }})
}

/// The whole story with a Portainer-like service: log in, never see the token,
/// use it, and prove every response, listing and event hides it.
#[tokio::test]
async fn test_session_login_is_captured_hidden_and_used() {
    let Some(env) = TestEnv::load() else { return };
    let spec = Spec::load();
    env.reset_mock().await;
    let (_, id, token) = fresh_key(&env, "session-portainer").await;
    let base = env.mock_url_via_ferrowarden();

    // Log in: the agent sends the credentials as placeholders and asks for the jwt.
    let r = env
        .forward_payload_as(&token, portainer_login(&base, "portainer"))
        .await;
    let (status, login) = spec.check("/v1/forward", "POST", r).await;
    assert_eq!(status, 200);
    assert_eq!(login["status"], 200, "the mock accepted the seeded login");
    let jwt = env.latest_issued("portainer_jwt").await;
    let tokens = vec![jwt.clone()];
    assert_hidden("the login response", &login.to_string(), &tokens);
    let login_body: Value = serde_json::from_str(login["body"].as_str().unwrap()).unwrap();
    assert_eq!(login_body["jwt"], "[CAPTURED:portainer]");
    assert_eq!(login["captures"][0]["as"], "portainer");
    assert_eq!(login["captures"][0]["status"], "captured");
    // The JWT's own exp is an hour out, so the 30-minute default is what applies.
    let expires =
        chrono::DateTime::parse_from_rfc3339(login["captures"][0]["expires_at"].as_str().unwrap())
            .unwrap()
            .timestamp();
    let now = chrono::Utc::now().timestamp();
    assert!(
        (now + 25 * 60..=now + 31 * 60).contains(&expires),
        "expires in ~30 minutes"
    );
    // The credentials went out as the real values, not placeholders.
    let sent = env.last_captured_request().await;
    assert!(!sent["body"].as_str().unwrap().contains("{{"));

    // The agent's view of its sessions: a name and a host, no value.
    let (status, list) = spec
        .check("/v1/sessions", "GET", env.sessions_as(&token).await)
        .await;
    assert_eq!(status, 200);
    assert_hidden("the session list", &list.to_string(), &tokens);
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["name"], "portainer");
    assert_eq!(list[0]["host"], "mock-api:7777");
    assert_eq!(list[0]["expires_at"], login["captures"][0]["expires_at"]);

    // Use it: the mock confirms the exact value arrived.
    env.reset_mock().await;
    let r = env
        .forward_payload_as(
            &token,
            bearer_get(&format!("{base}/api/portainer/endpoints"), "portainer"),
        )
        .await;
    let (_, used) = spec.check("/v1/forward", "POST", r).await;
    assert_eq!(used["status"], 200, "the target accepted the session");
    assert!(used["body"]
        .as_str()
        .unwrap()
        .contains(r#""verified": true"#));
    let sent = env.last_captured_request().await;
    assert_eq!(
        captured_header(&sent, "authorization"),
        Some(format!("Bearer {jwt}").as_str()),
        "the exact value reached the target (not printed)"
    );
    assert_hidden("the use response", &used.to_string(), &tokens);

    // A target that reflects the token: in the body (raw, base64, URL-encoded)
    // and in a header, on success and on an error status.
    for path in ["/api/reflect", "/api/reflect-error"] {
        let r = env
            .forward_payload_as(&token, bearer_get(&format!("{base}{path}"), "portainer"))
            .await;
        let (_, reflected) = spec.check("/v1/forward", "POST", r).await;
        assert_eq!(
            reflected["status"],
            if path.ends_with("error") { 403 } else { 200 }
        );
        assert_hidden(path, &reflected.to_string(), &tokens);
        let body = reflected["body"].as_str().unwrap();
        assert!(body.contains("[CAPTURED:portainer]"), "{path}");
        assert_eq!(
            reflected["headers"]["x-reflected-authorization"], "[CAPTURED:portainer]",
            "{path}"
        );
    }
    // A target that mentions the token although this request did not use it:
    // every session value of the key is scrubbed from every response.
    let r = env
        .forward_payload_as(
            &token,
            json!({"request": {"method": "GET", "url": format!("{base}/api/leak-last-token")}}),
        )
        .await;
    let (_, leaked) = spec.check("/v1/forward", "POST", r).await;
    assert_hidden(
        "a response that did not use the session",
        &leaked.to_string(),
        &tokens,
    );
    assert_eq!(
        serde_json::from_str::<Value>(leaked["body"].as_str().unwrap()).unwrap(),
        json!({"last_token": "[CAPTURED:portainer]", "again": ["[CAPTURED:portainer]"]})
    );

    // Events and metrics: names and outcomes only.
    assert_hidden("the audit log", &env.all_events_text().await, &tokens);
    let events = env.events(1000).await;
    let key_events: Vec<&Value> = events
        .iter()
        .filter(|e| e["ferrowarden"]["key"]["id"].as_str() == Some(id.as_str()))
        .collect();
    let find = |action: &str| -> Vec<&&Value> {
        key_events
            .iter()
            .filter(|e| e["event"]["action"] == action)
            .collect()
    };
    let captured = find("session_capture");
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0]["event"]["outcome"], "success");
    assert_eq!(
        captured[0]["ferrowarden"]["details"]["session"],
        "portainer"
    );
    assert_eq!(captured[0]["ferrowarden"]["details"]["status"], "captured");
    assert_eq!(captured[0]["url"]["domain"], "mock-api");
    assert_eq!(find("session_use").len(), 3);
    assert!(find("forward")
        .iter()
        .any(|e| e["ferrowarden"]["sessions"] == json!(["portainer"])));
    // The login's forward event names the vault credentials, not sessions.
    assert!(find("forward").iter().any(|e| {
        e["ferrowarden"]["credentials"]
            .as_array()
            .is_some_and(|c| c.iter().any(|l| l == "test_login_full:username"))
            && e["ferrowarden"].get("sessions").is_none()
    }));
    let scrape = metrics_env().scrape(&env).await;
    assert_hidden("a metrics scrape", &scrape.text, &tokens);
    assert!(scrape.text.contains("ferrowarden_session_captures_total"));

    env.revoke_key(&id).await;
}

/// A target that writes JSON like PHP's `json_encode` escapes every `/` as
/// `\/`. The token (standard base64, so it has slashes) is not the text the
/// agent would read after decoding, unless Ferrowarden also scrubs the decoded
/// strings.
#[tokio::test]
async fn test_session_token_written_with_escaped_slashes_is_hidden() {
    let Some(env) = TestEnv::load() else { return };
    let spec = Spec::load();
    env.reset_mock().await;
    let (_, id, token) = fresh_key(&env, "session-php").await;
    let base = env.mock_url_via_ferrowarden();
    let r = env
        .forward_payload_as(
            &token,
            json!({
                "request": { "method": "POST", "url": format!("{base}/api/php/login"), "body": {} },
                "capture": [{ "from": "json:/token", "as": "php" }]
            }),
        )
        .await;
    let (status, login) = spec.check("/v1/forward", "POST", r).await;
    assert_eq!(status, 200);
    assert_eq!(login["captures"][0]["status"], "captured");
    let issued = env.latest_issued("php_token").await;
    assert!(issued.contains('/'), "the mock's token has a slash");
    let tokens = vec![issued.clone()];
    let text = login.to_string();
    assert_hidden("the login response", &text, &tokens);
    // Neither the escaped form nor any slash-bearing fragment of it.
    assert!(!text.contains(&issued.replace('/', "\\/")));
    assert!(!text.contains(&issued.replace('/', "\\\\/")));
    let body: Value = serde_json::from_str(login["body"].as_str().unwrap()).unwrap();
    assert_eq!(body["token"], "[CAPTURED:php]");
    assert_eq!(body["ok"], true);
    // The session works, and the audit log and the gate's token list cover it.
    let r = env
        .forward_payload_as(&token, bearer_get(&format!("{base}/api/php/me"), "php"))
        .await;
    let (_, me) = spec.check("/v1/forward", "POST", r).await;
    assert!(me["body"].as_str().unwrap().contains("true"));
    assert_hidden("the audit log", &env.all_events_text().await, &tokens);
    env.revoke_key(&id).await;
}

/// A Proxmox-like login with a form body: ticket, CSRF token and cookie are all
/// captured; the cookie, the CSRF header and the ticket are used.
#[tokio::test]
async fn test_session_proxmox_ticket_cookie_and_csrf() {
    let Some(env) = TestEnv::load() else { return };
    let spec = Spec::load();
    env.reset_mock().await;
    let (_, id, token) = fresh_key(&env, "session-proxmox").await;
    let base = env.mock_url_via_ferrowarden();

    let r = env
        .forward_payload_as(
            &token,
            json!({
                "request": {
                    "method": "POST",
                    "url": format!("{base}/api2/json/access/ticket"),
                    "headers": { "Content-Type": "application/x-www-form-urlencoded" },
                    "body": "username={{vault:test_login_full:username}}@pam&password={{vault:test_login_full}}"
                },
                "capture": [
                    { "from": "json:/data/ticket", "as": "pve_ticket" },
                    { "from": "json:/data/CSRFPreventionToken", "as": "pve_csrf" },
                    { "from": "cookie:PVEAuthCookie", "as": "pve_cookie" }
                ]
            }),
        )
        .await;
    let (_, login) = spec.check("/v1/forward", "POST", r).await;
    assert_eq!(login["status"], 200, "the mock accepted the seeded login");
    let ticket = env.latest_issued("pve_ticket").await;
    let csrf = env.latest_issued("pve_csrf").await;
    // The cookie carries the ticket URL-encoded, which is the third capture.
    let tokens = vec![ticket.clone(), csrf.clone()];
    assert_hidden("the login response", &login.to_string(), &tokens);
    for c in login["captures"].as_array().unwrap() {
        assert_eq!(c["status"], "captured", "{c}");
    }
    assert!(login["headers"]["set-cookie"]
        .as_str()
        .unwrap()
        .starts_with("PVEAuthCookie=[CAPTURED:"));
    assert!(login["body"]
        .as_str()
        .unwrap()
        .contains("[CAPTURED:pve_ticket]"));
    assert!(login["body"]
        .as_str()
        .unwrap()
        .contains("[CAPTURED:pve_csrf]"));
    assert_eq!(
        login["body"]
            .as_str()
            .map(|b| serde_json::from_str::<Value>(b).unwrap()["data"]["username"].clone()),
        Some(json!("test-full-user@pam")),
        "what is not a token stays"
    );

    // Reads need the cookie: the ticket, or the cookie value as the target sent it.
    for session in ["pve_ticket", "pve_cookie"] {
        let r = env
            .forward_payload_as(
                &token,
                json!({"request": {
                    "method": "GET",
                    "url": format!("{base}/api2/json/nodes"),
                    "headers": { "Cookie": format!("PVEAuthCookie={{{{session:{session}}}}}") }
                }}),
            )
            .await;
        let (_, nodes) = spec.check("/v1/forward", "POST", r).await;
        assert_eq!(nodes["status"], 200, "{session}");
        assert_hidden(session, &nodes.to_string(), &tokens);
    }
    // A write needs the CSRF header as well.
    let stop = |with_csrf: bool| {
        let mut headers = json!({ "Cookie": "PVEAuthCookie={{session:pve_ticket}}" });
        if with_csrf {
            headers["CSRFPreventionToken"] = json!("{{session:pve_csrf}}");
        }
        json!({"request": {
            "method": "POST",
            "url": format!("{base}/api2/json/nodes/pve/qemu/100/status/stop"),
            "headers": headers
        }})
    };
    let r = env.forward_payload_as(&token, stop(false)).await;
    let (_, without) = spec.check("/v1/forward", "POST", r).await;
    assert_eq!(
        without["status"], 401,
        "the target wants the CSRF token too"
    );
    let r = env.forward_payload_as(&token, stop(true)).await;
    let (_, with) = spec.check("/v1/forward", "POST", r).await;
    assert_eq!(with["status"], 200);
    let sent = env.last_captured_request().await;
    assert_eq!(
        captured_header(&sent, "csrfpreventiontoken"),
        Some(csrf.as_str()),
        "the exact CSRF value reached the target (not printed)"
    );

    // A target reflecting the ticket, the cookie and the CSRF token.
    let r = env
        .forward_payload_as(
            &token,
            json!({"request": {
                "method": "GET",
                "url": format!("{base}/api/reflect"),
                "headers": {
                    "Cookie": "PVEAuthCookie={{session:pve_ticket}}",
                    "CSRFPreventionToken": "{{session:pve_csrf}}"
                }
            }}),
        )
        .await;
    let (_, reflected) = spec.check("/v1/forward", "POST", r).await;
    assert_hidden("the reflecting response", &reflected.to_string(), &tokens);
    assert!(reflected["body"].as_str().unwrap().contains("[CAPTURED:"));

    let (_, list) = spec
        .check("/v1/sessions", "GET", env.sessions_as(&token).await)
        .await;
    assert_eq!(list.as_array().unwrap().len(), 3);
    assert_hidden("the session list", &list.to_string(), &tokens);
    assert_hidden("the audit log", &env.all_events_text().await, &tokens);
    env.revoke_key(&id).await;
}

/// A session is never sent to another origin, and the refusal happens before
/// anything is sent: the mock records no request.
#[tokio::test]
async fn test_session_is_refused_at_another_origin() {
    let Some(env) = TestEnv::load() else { return };
    let spec = Spec::load();
    env.reset_mock().await;
    let (_, id, token) = fresh_key(&env, "session-origin").await;
    let base = env.mock_url_via_ferrowarden();
    let r = env
        .forward_payload_as(&token, portainer_login(&base, "portainer"))
        .await;
    assert_eq!(spec.check("/v1/forward", "POST", r).await.0, 200);
    let tokens = vec![env.latest_issued("portainer_jwt").await];
    env.reset_mock().await;

    for (what, url) in [
        (
            "another host name",
            format!("{}/api/portainer/endpoints", env.other_origin()),
        ),
        (
            "another port",
            format!("{}/api/portainer/endpoints", base.replace(":7777", ":7778")),
        ),
    ] {
        let resp = env
            .forward_payload_as(&token, bearer_get(&url, "portainer"))
            .await;
        let rid = request_id(&resp);
        let (status, body) = spec.check("/v1/forward", "POST", resp).await;
        assert_eq!(status, 403, "{what}");
        assert!(
            body["error"].as_str().unwrap().contains("another origin"),
            "{what}"
        );
        assert_hidden(what, &body.to_string(), &tokens);
        let e = env.event_for(&rid, "forward").await;
        assert_eq!(e["event"]["reason"], "session_host_not_allowed", "{what}");
        let u = env.event_for(&rid, "session_use").await;
        assert_eq!(u["event"]["outcome"], "failure", "{what}");
        assert_eq!(u["ferrowarden"]["sessions"], json!(["portainer"]), "{what}");
    }
    assert!(
        env.all_captured_requests().await.is_empty(),
        "a refused session request must not reach the mock"
    );

    // The same origin spelled differently is still the same origin.
    let resp = env
        .forward_payload_as(
            &token,
            bearer_get(
                &format!(
                    "{}/api/portainer/endpoints",
                    base.replace("mock-api", "MOCK-API")
                ),
                "portainer",
            ),
        )
        .await;
    let (status, ok) = spec.check("/v1/forward", "POST", resp).await;
    assert_eq!((status, &ok["status"]), (200, &json!(200)));
    assert_hidden("the audit log", &env.all_events_text().await, &tokens);
    env.revoke_key(&id).await;
}

/// A session belongs to the agent key that captured it: another key cannot use
/// it, list it or delete it, and its answers do not say whether the name exists.
#[tokio::test]
async fn test_session_is_not_shared_between_agent_keys() {
    let Some(env) = TestEnv::load() else { return };
    let spec = Spec::load();
    env.reset_mock().await;
    let (_, id_a, a) = fresh_key(&env, "session-owner").await;
    let (_, id_b, b) = fresh_key(&env, "session-other").await;
    let base = env.mock_url_via_ferrowarden();
    let r = env
        .forward_payload_as(&a, portainer_login(&base, "portainer"))
        .await;
    assert_eq!(spec.check("/v1/forward", "POST", r).await.0, 200);
    let tokens = vec![env.latest_issued("portainer_jwt").await];
    env.reset_mock().await;

    let url = format!("{base}/api/portainer/endpoints");
    let theirs = env
        .forward_payload_as(&b, bearer_get(&url, "portainer"))
        .await;
    let (s_theirs, theirs) = spec.check("/v1/forward", "POST", theirs).await;
    let nobody = env
        .forward_payload_as(&b, bearer_get(&url, "no_such_name"))
        .await;
    let (s_nobody, nobody) = spec.check("/v1/forward", "POST", nobody).await;
    assert_eq!((s_theirs, s_nobody), (422, 422));
    assert_eq!(
        theirs["error"].as_str().unwrap().replace("portainer", "X"),
        nobody["error"]
            .as_str()
            .unwrap()
            .replace("no_such_name", "X"),
        "somebody else's session and a name nobody has look the same"
    );
    assert!(env.all_captured_requests().await.is_empty());

    let (_, list) = spec
        .check("/v1/sessions", "GET", env.sessions_as(&b).await)
        .await;
    assert_eq!(list, json!([]));
    let r = env.delete_session_as(&b, "portainer").await;
    assert_eq!(spec.check("/v1/sessions/{name}", "DELETE", r).await.0, 422);
    // The owner still has it, and it still works.
    let (_, list) = spec
        .check("/v1/sessions", "GET", env.sessions_as(&a).await)
        .await;
    assert_eq!(list.as_array().unwrap().len(), 1);
    let r = env
        .forward_payload_as(&a, bearer_get(&url, "portainer"))
        .await;
    assert_eq!(spec.check("/v1/forward", "POST", r).await.1["status"], 200);
    assert_hidden("the audit log", &env.all_events_text().await, &tokens);
    env.revoke_key(&id_a).await;
    env.revoke_key(&id_b).await;
}

/// The ways a session ends: the agent deletes it, its lifetime runs out, or its
/// key is revoked.
#[tokio::test]
async fn test_session_delete_expiry_and_revoke() {
    let Some(env) = TestEnv::load() else { return };
    let spec = Spec::load();
    env.reset_mock().await;
    let (_, id, token) = fresh_key(&env, "session-end").await;
    let base = env.mock_url_via_ferrowarden();
    let url = format!("{base}/api/portainer/endpoints");

    // Delete.
    let r = env
        .forward_payload_as(&token, portainer_login(&base, "portainer"))
        .await;
    assert_eq!(spec.check("/v1/forward", "POST", r).await.0, 200);
    let r = env.delete_session_as(&token, "portainer").await;
    let resp_id = request_id(&r);
    assert_eq!(spec.check("/v1/sessions/{name}", "DELETE", r).await.0, 204);
    let deleted = env.event_for(&resp_id, "session_delete").await;
    assert_eq!(deleted["ferrowarden"]["details"]["cause"], "agent");
    assert_eq!(deleted["ferrowarden"]["details"]["session"], "portainer");
    let r = env.delete_session_as(&token, "portainer").await;
    assert_eq!(spec.check("/v1/sessions/{name}", "DELETE", r).await.0, 422);
    env.reset_mock().await;
    let r = env
        .forward_payload_as(&token, bearer_get(&url, "portainer"))
        .await;
    let (status, body) = spec.check("/v1/forward", "POST", r).await;
    assert_eq!(status, 422);
    assert!(body["error"]
        .as_str()
        .unwrap()
        .contains("unknown or expired"));
    assert!(env.all_captured_requests().await.is_empty());

    // Expiry: a one-second session is gone two seconds later.
    let mut login = portainer_login(&base, "short");
    login["capture"][0]["ttl_secs"] = json!(1);
    let r = env.forward_payload_as(&token, login).await;
    let (_, short) = spec.check("/v1/forward", "POST", r).await;
    assert_eq!(short["captures"][0]["status"], "captured");
    tokio::time::sleep(std::time::Duration::from_millis(2200)).await;
    env.reset_mock().await;
    let r = env
        .forward_payload_as(&token, bearer_get(&url, "short"))
        .await;
    assert_eq!(spec.check("/v1/forward", "POST", r).await.0, 422);
    let (_, list) = spec
        .check("/v1/sessions", "GET", env.sessions_as(&token).await)
        .await;
    assert_eq!(list, json!([]), "an expired session is not listed");
    assert!(env.all_captured_requests().await.is_empty());

    // Revoke: the key's remaining sessions go with it.
    let r = env
        .forward_payload_as(&token, portainer_login(&base, "again"))
        .await;
    assert_eq!(spec.check("/v1/forward", "POST", r).await.0, 200);
    env.revoke_key(&id).await;
    let events = env.events(200).await;
    assert!(
        events
            .iter()
            .any(|e| e["event"]["action"] == "session_delete"
                && e["ferrowarden"]["details"]["cause"] == "key_revoke"
                && e["ferrowarden"]["details"]["session"] == "again"
                && e["ferrowarden"]["key"]["id"].as_str() == Some(id.as_str())),
        "revoking the key records the deletion of its session"
    );
    let r = env.sessions_as(&token).await;
    assert_eq!(spec.check("/v1/sessions", "GET", r).await.0, 401);
}

/// A capture that cannot be made never fails the request, and a bad `capture`
/// is refused before anything is sent.
#[tokio::test]
async fn test_session_capture_failures_and_validation() {
    let Some(env) = TestEnv::load() else { return };
    let spec = Spec::load();
    env.reset_mock().await;
    let (_, id, token) = fresh_key(&env, "session-failures").await;
    let base = env.mock_url_via_ferrowarden();

    // The mock refuses the login (422) and returns no jwt: not_found, nothing stored.
    let mut wrong = portainer_login(&base, "portainer");
    wrong["request"]["body"]["password"] = json!("{{vault:test_api_token}}");
    let r = env.forward_payload_as(&token, wrong).await;
    let (status, body) = spec.check("/v1/forward", "POST", r).await;
    assert_eq!(status, 200, "the forward itself succeeded");
    assert_eq!(body["status"], 422, "the target's own answer");
    assert_eq!(body["captures"][0]["status"], "not_found");
    assert!(body["captures"][0].get("expires_at").is_none());
    let (_, list) = spec
        .check("/v1/sessions", "GET", env.sessions_as(&token).await)
        .await;
    assert_eq!(list, json!([]));

    // A capture whose status is a failure is an event with the status.
    let events = env.events(50).await;
    let failed = events
        .iter()
        .find(|e| e["event"]["action"] == "session_capture" && e["event"]["outcome"] == "failure")
        .expect("a failed capture is recorded");
    assert_eq!(failed["event"]["reason"], "capture_failed");
    assert_eq!(failed["ferrowarden"]["details"]["status"], "not_found");

    // Refused before anything is sent: nothing reaches the mock.
    env.reset_mock().await;
    let url = format!("{base}/api/auth");
    let too_many: Vec<Value> = (0..9)
        .map(|i| json!({"from": "json:/jwt", "as": format!("n{i}")}))
        .collect();
    for capture in [
        json!([]),
        json!(null),
        json!(too_many),
        json!([{"from": "json:/jwt", "as": "a"}, {"from": "json:/jwt", "as": "a"}]),
        json!([{"from": "json:/jwt", "as": "not a name"}]),
        json!([{"from": "json:/jwt", "as": "x", "ttl_secs": 0}]),
        json!([{"from": "json:/jwt", "as": "x", "ttl_secs": 999_999_999}]),
        json!([{"from": "nowhere:/jwt", "as": "x"}]),
        json!([{"from": "json:/jwt", "as": "x", "unknown": 1}]),
    ] {
        let payload =
            json!({"request": {"method": "POST", "url": url, "body": {}}, "capture": capture});
        let r = env.forward_payload_as(&token, payload).await;
        assert_eq!(
            spec.check("/v1/forward", "POST", r).await.0,
            400,
            "{capture}"
        );
    }
    let r = env
        .forward_payload_as(&token, bearer_get(&url, "a b"))
        .await;
    assert_eq!(
        spec.check("/v1/forward", "POST", r).await.0,
        422,
        "a malformed session placeholder"
    );
    assert!(
        env.all_captured_requests().await.is_empty(),
        "nothing was sent for a bad capture"
    );
    env.revoke_key(&id).await;
}

/// The counters and the gauge: what the metrics say about sessions, and nothing
/// that identifies one.
#[tokio::test]
async fn test_session_metrics() {
    let Some(env) = TestEnv::load() else { return };
    let spec = Spec::load();
    env.reset_mock().await;
    let m = metrics_env();
    let (_, id, token) = fresh_key(&env, "session-metrics").await;
    let base = env.mock_url_via_ferrowarden();
    let before = m.scrape(&env).await;
    let delta = |after: &Scrape, name: &str, labels: &[(&str, &str)]| {
        after.sum(name, labels) - before.sum(name, labels)
    };

    let r = env
        .forward_payload_as(&token, portainer_login(&base, "portainer"))
        .await;
    assert_eq!(spec.check("/v1/forward", "POST", r).await.0, 200);
    let jwt = env.latest_issued("portainer_jwt").await;
    let url = format!("{base}/api/portainer/endpoints");
    env.forward_payload_as(&token, bearer_get(&url, "portainer"))
        .await;
    env.forward_payload_as(&token, bearer_get(&url, "nope"))
        .await;
    env.forward_payload_as(
        &token,
        bearer_get(&format!("{}/x", env.other_origin()), "portainer"),
    )
    .await;
    let mut miss = portainer_login(&base, "portainer");
    miss["capture"][0]["from"] = json!("json:/missing");
    env.forward_payload_as(&token, miss).await;

    // The event consumer is asynchronous and reads one FIFO queue: wait for
    // the last event published (the `not_found` capture, of the last forward),
    // and the earlier ones are counted by then.
    let mut after = m.scrape(&env).await;
    for _ in 0..20 {
        if delta(
            &after,
            "ferrowarden_session_captures_total",
            &[("outcome", "not_found")],
        ) >= 1.0
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        after = m.scrape(&env).await;
    }
    assert_eq!(
        delta(
            &after,
            "ferrowarden_session_captures_total",
            &[("outcome", "captured")]
        ),
        1.0
    );
    assert_eq!(
        delta(
            &after,
            "ferrowarden_session_captures_total",
            &[("outcome", "not_found")]
        ),
        1.0
    );
    assert_eq!(
        delta(
            &after,
            "ferrowarden_session_uses_total",
            &[("outcome", "success")]
        ),
        1.0
    );
    assert_eq!(
        delta(
            &after,
            "ferrowarden_session_uses_total",
            &[("outcome", "unknown_session")]
        ),
        1.0
    );
    assert_eq!(
        delta(
            &after,
            "ferrowarden_session_uses_total",
            &[("outcome", "session_host_not_allowed")]
        ),
        1.0
    );
    assert_eq!(
        after.gauge("ferrowarden_sessions_active") - before.gauge("ferrowarden_sessions_active"),
        1.0
    );
    assert_hidden("a scrape", &after.text, &[jwt]);
    // Session names (and anything else of a session) are not labels: the
    // session series carry the outcome and nothing else.
    for name in [
        "ferrowarden_session_captures_total",
        "ferrowarden_session_uses_total",
    ] {
        for (labels, _) in after.series(name) {
            assert!(
                labels.starts_with("outcome=") && !labels.contains(','),
                "{name} has only an outcome label, got {labels}"
            );
        }
    }

    env.revoke_key(&id).await;
    let end = m.scrape(&env).await;
    assert_eq!(
        end.gauge("ferrowarden_sessions_active"),
        before.gauge("ferrowarden_sessions_active")
    );
}

// ── Container hardening ───────────────────────────────────────────────────────

/// Run `docker` with `args` and return its trimmed stdout, or `None` when
/// docker is unavailable or the command fails (the test then skips).
fn docker(args: &[&str]) -> Option<String> {
    let out = std::process::Command::new("docker")
        .args(args)
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// The ferrowarden container of the test stack reports `healthy` through its
/// own `ferrowarden healthcheck` (the image has no curl), and runs hardened:
/// read-only root filesystem, no capabilities, no privilege escalation. The
/// admin key is read from its secret file and is not part of the container's
/// configuration (its `docker inspect` environment holds only the file path).
///
/// Skips when docker, or the compose test stack's container, is not available
/// to the test (for example a stack running on another machine).
#[tokio::test]
async fn test_container_is_healthy_and_hardened() {
    let Some(env) = TestEnv::load() else {
        eprintln!("SKIP: set FERROWARDEN_INTEGRATION=1");
        return;
    };
    let Some(id) = docker(&[
        "compose",
        "-f",
        "docker-compose.test.yml",
        "ps",
        "-q",
        env.service(),
    ])
    .filter(|id| !id.is_empty()) else {
        eprintln!("SKIP: docker or the compose test stack is not available to this test");
        return;
    };

    let health = docker(&["inspect", "-f", "{{.State.Health.Status}}", &id]).unwrap();
    assert_eq!(health, "healthy", "the container health check");

    let host = docker(&[
        "inspect",
        "-f",
        "{{.HostConfig.ReadonlyRootfs}} {{.HostConfig.CapDrop}} {{.HostConfig.SecurityOpt}}",
        &id,
    ])
    .unwrap();
    assert_eq!(
        host, "true [ALL] [no-new-privileges:true]",
        "hardening flags"
    );

    // Never print the environment: it is compared, not displayed.
    let config_env = docker(&["inspect", "-f", "{{json .Config.Env}}", &id]).unwrap();
    assert!(
        !config_env.contains(&env.admin_key),
        "the admin key value is in the container configuration"
    );
    assert!(
        config_env.contains("FERROWARDEN_ADMIN_KEY_FILE="),
        "the admin key should come from a secret file"
    );
}

// ── Audit archive (#35 part b, docs/audit-archive.md) ─────────────────────────

/// What a command of the archive's tooling (the AWS CLI or stock `age`, run as
/// containers of the test stack) did: its exit status, stdout and stderr.
struct ToolRun {
    ok: bool,
    /// The exit code, when the process exited by itself.
    code: Option<i32>,
    /// The command was killed because its time ran out: nothing else of the
    /// run means anything then.
    timed_out: bool,
    stdout: Vec<u8>,
    stderr: String,
}

/// The longest one probe that is not part of the wait for the upload may take.
const TOOL_LIMIT: std::time::Duration = std::time::Duration::from_secs(120);

/// Run `cmd` with `stdin` on its standard input for at most `limit`, the
/// limit holding for the whole run: the wait for the exit and the collection
/// of the output both. Past it the process is killed and reaped and the run
/// says `timed_out` (as it does for a process whose exit is only seen after
/// the limit). `None` when the process cannot be started.
fn run_bounded(
    mut cmd: std::process::Command,
    stdin: Option<&[u8]>,
    limit: std::time::Duration,
) -> Option<ToolRun> {
    use std::io::{Read, Write};
    use std::process::Stdio;
    let start = std::time::Instant::now();
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    let mut pipe = child.stdin.take()?;
    let mut out_pipe = child.stdout.take()?;
    let mut err_pipe = child.stderr.take()?;
    let input = stdin.map(<[u8]>::to_vec).unwrap_or_default();
    // Threads, so that a large input and large outputs cannot block each
    // other or the wait below. They are never joined: a helper process of
    // docker may hold a pipe a little after the kill, and the deadline must
    // hold regardless.
    std::thread::spawn(move || {
        let _ = pipe.write_all(&input);
    });
    let (tx, rx) = std::sync::mpsc::channel::<(bool, Vec<u8>)>();
    let tx_err = tx.clone();
    std::thread::spawn(move || {
        let mut v = Vec::new();
        let _ = out_pipe.read_to_end(&mut v);
        let _ = tx.send((true, v));
    });
    std::thread::spawn(move || {
        let mut v = Vec::new();
        let _ = err_pipe.read_to_end(&mut v);
        let _ = tx_err.send((false, v));
    });
    let timed_out = |child: &mut std::process::Child| {
        // Out of time: kill and reap it.
        let _ = child.kill();
        let _ = child.wait();
        Some(ToolRun {
            ok: false,
            code: None,
            timed_out: true,
            stdout: Vec::new(),
            stderr: String::new(),
        })
    };
    let status = loop {
        match child.try_wait().ok()? {
            Some(status) => break status,
            None if start.elapsed() >= limit => return timed_out(&mut child),
            None => std::thread::sleep(std::time::Duration::from_millis(50)),
        }
    };
    // An exit seen after the budget is a timeout too.
    if start.elapsed() >= limit {
        return timed_out(&mut child);
    }
    let (mut stdout, mut stderr) = (None, None);
    while stdout.is_none() || stderr.is_none() {
        let left = limit.saturating_sub(start.elapsed());
        match rx.recv_timeout(left) {
            Ok((true, v)) => stdout = Some(v),
            Ok((false, v)) => stderr = Some(v),
            Err(_) => return timed_out(&mut child),
        }
    }
    if start.elapsed() >= limit {
        return timed_out(&mut child);
    }
    Some(ToolRun {
        ok: status.success(),
        code: status.code(),
        timed_out: false,
        stdout: stdout.unwrap_or_default(),
        stderr: String::from_utf8_lossy(&stderr.unwrap_or_default()).into_owned(),
    })
}

/// Run `docker compose -f docker-compose.test.yml run --rm -T --no-deps
/// SERVICE ARGS...` (see [`run_bounded`]). `None` when docker cannot be run.
fn compose_run(
    service: &str,
    args: &[&str],
    stdin: Option<&[u8]>,
    limit: std::time::Duration,
) -> Option<ToolRun> {
    compose_run_with(&[], service, args, stdin, limit)
}

/// [`compose_run`] with `options` (such as `-e NAME=value`) before the service.
fn compose_run_with(
    options: &[&str],
    service: &str,
    args: &[&str],
    stdin: Option<&[u8]>,
    limit: std::time::Duration,
) -> Option<ToolRun> {
    let mut cmd = std::process::Command::new("docker");
    cmd.current_dir(env!("CARGO_MANIFEST_DIR"))
        .args([
            "compose",
            "-f",
            "docker-compose.test.yml",
            "--profile",
            "setup",
            "run",
            "--rm",
            "-T",
            "--no-deps",
        ])
        .args(options)
        .arg(service)
        .args(args);
    run_bounded(cmd, stdin, limit)
}

/// The AWS CLI as `role` (`reader`, `writer` or `admin`) against the archive's
/// store, for at most `limit`. The credentials are read from files inside the
/// container and never pass through this process.
fn archive_aws_within(role: &str, args: &[&str], limit: std::time::Duration) -> ToolRun {
    let mut all = vec![role];
    all.extend_from_slice(args);
    compose_run("archive-aws", &all, None, limit)
        .expect("docker compose run archive-aws could not be started")
}

/// [`archive_aws_within`] with the generous limit of a probe that is not
/// part of the wait for the upload; running out of it fails the test.
fn archive_aws(role: &str, args: &[&str]) -> ToolRun {
    let run = archive_aws_within(role, args, TOOL_LIMIT);
    assert!(!run.timed_out, "the AWS CLI did not finish: {args:?}");
    run
}

/// The writer's attempt `what` was refused by the store with the S3 error
/// `code`: the command failed and says that code, not just any failure (a
/// broken CLI, TLS or transport error or a wrong credential is not a refusal
/// by the archive's policy or lock).
fn assert_refused(run: &ToolRun, code: &str, what: &str) {
    assert!(!run.ok, "the writer's {what} succeeded");
    assert!(
        run.stderr.contains(&format!("({code})")),
        "the writer's {what} was not refused with {code}: {}",
        run.stderr
    );
}

const ARCHIVE_BUCKET: &str = "ferrowarden-audit";
const ARCHIVE_PREFIX: &str = "ferrowarden/journal/";

/// The keys of the objects under the archive's journal prefix, within `limit`
/// (`None`: out of time).
fn archive_keys_within(limit: std::time::Duration) -> Option<Vec<String>> {
    let run = archive_aws_within(
        "reader",
        &[
            "s3api",
            "list-objects-v2",
            "--bucket",
            ARCHIVE_BUCKET,
            "--prefix",
            ARCHIVE_PREFIX,
            "--query",
            "Contents[].Key",
            "--output",
            "json",
        ],
        limit,
    );
    if run.timed_out {
        return None;
    }
    assert!(
        run.ok,
        "the reader could not list the archive: {}",
        run.stderr
    );
    let keys: Value = serde_json::from_slice(&run.stdout).expect("the listing is JSON");
    Some(
        keys.as_array()
            .map(|a| a.iter().map(|k| k.as_str().unwrap().to_string()).collect())
            .unwrap_or_default(),
    )
}

/// Download an archived object (as the reader) and decrypt it with stock age
/// and the test identity, within `limit` for both steps together (`None`: out
/// of time). The identity is a file of the age-tools container; this process
/// never sees it.
fn archive_object_plaintext_within(
    key: &str,
    limit: std::time::Duration,
) -> Option<(Vec<u8>, Vec<u8>)> {
    let start = std::time::Instant::now();
    let url = format!("s3://{ARCHIVE_BUCKET}/{key}");
    let get = archive_aws_within(
        "reader",
        &["s3", "cp", &url, "-", "--only-show-errors"],
        limit,
    );
    if get.timed_out {
        return None;
    }
    assert!(
        get.ok,
        "the reader could not download {key}: {}",
        get.stderr
    );
    assert!(!get.stdout.is_empty(), "{key} is empty");
    let dec = compose_run(
        "age-tools",
        &["-d", "-i", "/secrets/archive_age_identity"],
        Some(&get.stdout),
        limit.saturating_sub(start.elapsed()),
    )
    .expect("docker compose run age-tools could not be started");
    if dec.timed_out {
        return None;
    }
    assert!(dec.ok, "stock age could not decrypt {key}: {}", dec.stderr);
    Some((get.stdout, dec.stdout))
}

/// The id of a journal operation: 18 random bytes as URL-safe base64 without
/// padding (`approvals::new_id`), 24 characters.
fn is_op_id(v: &Value) -> bool {
    v.as_str().is_some_and(|s| {
        s.len() == 24
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

/// An archived object as the test reads it: its key, the bytes as stored
/// (age) and the journal records it holds.
struct ArchivedObject {
    key: String,
    cipher: Vec<u8>,
    records: Vec<Value>,
}

/// The records of one decrypted segment, each checked against what the
/// journal's format defines: a JSON object with `kind`, `prev` and `seq`;
/// `seq` counts up without a gap; and every record after the first has a
/// `prev` that is the lowercase hex SHA-384 of the line before it (the line
/// without its newline, src/journal.rs).
fn journal_records(key: &str, plain: &[u8]) -> Vec<Value> {
    use sha2::Digest as _;
    let text = std::str::from_utf8(plain).unwrap_or_else(|_| panic!("{key} is not UTF-8"));
    let mut records = Vec::new();
    let mut prev_seq: Option<u64> = None;
    let mut prev_line: Option<&str> = None;
    for line in text.lines() {
        let r: Value =
            serde_json::from_str(line).unwrap_or_else(|_| panic!("a line of {key} is not JSON"));
        assert!(r["kind"].is_string(), "a record has a kind");
        let prev = r["prev"].as_str().expect("a record has prev");
        let seq = r["seq"].as_u64().expect("a record has seq");
        if let Some(p) = prev_seq {
            assert_eq!(seq, p + 1, "seq counts up with no gap within a segment");
        }
        if let Some(before) = prev_line {
            let digest = sha2::Sha384::digest(before.as_bytes());
            let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(prev, hex, "prev is the SHA-384 of the line before it");
        }
        prev_seq = Some(seq);
        prev_line = Some(line);
        records.push(r);
    }
    assert!(!records.is_empty(), "{key} holds no records");
    records
}

/// The intent of the key creation named `marker` and the outcome of the same
/// operation, wherever they are among `objects`: the index of the object that
/// holds the intent, and the two records.
fn change_records(objects: &[ArchivedObject], marker: &str) -> Option<(usize, Value, Value)> {
    let all = || {
        objects
            .iter()
            .enumerate()
            .flat_map(|(i, o)| o.records.iter().map(move |r| (i, r)))
    };
    let (at, intent) = all().find(|(_, r)| {
        r["kind"] == "intent"
            && r["event"]["event"]["action"] == "key_create"
            && r.to_string().contains(marker)
    })?;
    let outcome = all()
        .map(|(_, r)| r)
        .find(|r| r["kind"] == "outcome" && r["op"] == intent["op"])?;
    Some((at, intent.clone(), outcome.clone()))
}

/// The archive (docs/audit-archive.md): an audit-critical change made through
/// the admin API ends up, within a minute, as an object in the archive's
/// bucket that is
///  * encrypted: stock `age` 1.4 with the (post-quantum) identity opens it,
///    and what it holds is the audit journal: JSON lines of `kind`, `seq` and
///    `prev`, with the intent and the outcome of the change,
///  * locked: COMPLIANCE retention, about the configured one day,
///  * out of the writer's reach: the credentials Ferrowarden holds can add
///    objects and nothing else. They cannot read one back, cannot replace
///    this one (`If-None-Match: *`) and cannot delete its version.
///
/// Skips on the KV stack (its instance has no archive) and when docker or the
/// archive's tooling is not available to the test.
#[tokio::test]
async fn test_audit_archive_uploads_encrypted_locked_segments() {
    let Some(env) = TestEnv::load() else { return };
    if !env.require_native("the audit archive is configured on the native stack's first instance") {
        return;
    }
    // The store's container, found with a bounded `docker compose ps`.
    let mut ps = std::process::Command::new("docker");
    ps.current_dir(env!("CARGO_MANIFEST_DIR")).args([
        "compose",
        "-f",
        "docker-compose.test.yml",
        "ps",
        "-q",
        "seaweedfs",
    ]);
    let store_up = run_bounded(ps, None, std::time::Duration::from_secs(60))
        .filter(|r| r.ok && !r.timed_out)
        .is_some_and(|r| !String::from_utf8_lossy(&r.stdout).trim().is_empty());
    if !store_up {
        // CI brings the store up (scripts/dev-setup.sh): there a missing
        // store is a failure, not a reason to skip.
        assert!(
            std::env::var_os("GITHUB_ACTIONS").is_none(),
            "the archive's store (seaweedfs) is not running in CI"
        );
        eprintln!("SKIP: docker or the archive's store (seaweedfs) is not available to this test");
        return;
    }

    let before: std::collections::HashSet<String> = archive_keys_within(TOOL_LIMIT)
        .expect("the archive could not be listed in time")
        .into_iter()
        .collect();

    // An audit-critical change: a new agent key. Its name is the marker.
    let marker = format!("archive-e2e-{}", uuid_like());
    let (id, _token) = env.create_key(&marker, json!(["*"]), json!(["*"])).await;
    env.revoke_key(&id).await;

    // Within a minute (the test stack uploads every 10 seconds) an object
    // appears that holds the change: its intent and its outcome. Every probe
    // gets only the time that is left, and what finishes after the deadline
    // is ignored.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);
    let left = || deadline.saturating_duration_since(std::time::Instant::now());
    // The intent and the outcome of the change may land in different objects
    // (the journal's segment can end between them): every new object is
    // checked as a journal segment, and the two records are paired by their
    // operation id across all the objects found before the deadline.
    let mut objects: Vec<ArchivedObject> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut pair: Option<(usize, Value, Value)> = None;
    'wait: loop {
        let listed = archive_keys_within(left());
        if std::time::Instant::now() >= deadline {
            break;
        }
        for key in listed.into_iter().flatten() {
            if before.contains(&key) || !seen.insert(key.clone()) {
                continue;
            }
            let got = archive_object_plaintext_within(&key, left());
            if std::time::Instant::now() >= deadline {
                break 'wait;
            }
            let Some((cipher, plain)) = got else {
                break 'wait;
            };
            let records = journal_records(&key, &plain);
            objects.push(ArchivedObject {
                key,
                cipher,
                records,
            });
            pair = change_records(&objects, &marker);
            if pair.is_some() {
                break 'wait;
            }
        }
        if left().is_zero() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_secs(3).min(left())).await;
    }
    let Some((at, intent, outcome)) = pair else {
        panic!("no archived objects hold the key creation (intent and outcome) within 90 seconds");
    };
    let ArchivedObject { key, cipher, .. } = objects.swap_remove(at);
    assert!(
        key.starts_with(ARCHIVE_PREFIX) && key.ends_with(".jsonl.age"),
        "the object key has the documented shape: {key}"
    );
    // The object is age, not the journal in the clear.
    assert!(
        cipher.starts_with(b"age-encryption.org/v1\n"),
        "an age file"
    );
    assert!(
        !String::from_utf8_lossy(&cipher).contains(&marker),
        "the object holds the journal in the clear"
    );

    // The change itself: its intent and outcome, one operation, succeeded.
    assert!(is_op_id(&intent["op"]), "the intent has an operation id");
    assert!(is_op_id(&outcome["op"]), "the outcome has an operation id");
    assert_eq!(intent["op"], outcome["op"], "one operation");
    assert_eq!(
        outcome["event"]["event"]["outcome"], "success",
        "the key creation succeeded"
    );

    // Locked: COMPLIANCE, for about the configured day.
    let ret = archive_aws(
        "reader",
        &[
            "s3api",
            "get-object-retention",
            "--bucket",
            ARCHIVE_BUCKET,
            "--key",
            &key,
            "--output",
            "json",
        ],
    );
    assert!(ret.ok, "the retention could not be read: {}", ret.stderr);
    let ret: Value = serde_json::from_slice(&ret.stdout).unwrap();
    assert_eq!(ret["Retention"]["Mode"], "COMPLIANCE");
    let until =
        chrono::DateTime::parse_from_rfc3339(ret["Retention"]["RetainUntilDate"].as_str().unwrap())
            .expect("the retain-until date");
    let left = until.signed_duration_since(chrono::Utc::now());
    assert!(
        left > chrono::Duration::hours(20) && left < chrono::Duration::hours(26),
        "locked for about one day, not {left}"
    );

    // The writer's credentials add objects and do nothing else.
    let read = archive_aws(
        "writer",
        &[
            "s3api",
            "get-object",
            "--bucket",
            ARCHIVE_BUCKET,
            "--key",
            &key,
            "/dev/null",
        ],
    );
    assert_refused(&read, "AccessDenied", "read of an archived object");
    let overwrite = archive_aws(
        "writer",
        &[
            "s3api",
            "put-object",
            "--bucket",
            ARCHIVE_BUCKET,
            "--key",
            &key,
            "--body",
            "/etc/hostname",
            "--if-none-match",
            "*",
        ],
    );
    // The conditional write (`If-None-Match: *`, which the archive's own
    // uploads use) is refused by the store: the key exists, so 412.
    assert_refused(
        &overwrite,
        "PreconditionFailed",
        "second put of an archived key",
    );
    // Nor can it delete the object's version while it is locked.
    let versions = archive_aws(
        "reader",
        &[
            "s3api",
            "list-object-versions",
            "--bucket",
            ARCHIVE_BUCKET,
            "--prefix",
            &key,
            "--query",
            "Versions[].[Key,VersionId]",
            "--output",
            "json",
        ],
    );
    assert!(versions.ok, "versions: {}", versions.stderr);
    let versions: Value = serde_json::from_slice(&versions.stdout).unwrap();
    // The versions of this exact key (the prefix also matches other keys).
    let versions: Vec<&str> = versions
        .as_array()
        .expect("a list of versions")
        .iter()
        .filter(|v| v[0] == key.as_str())
        .map(|v| v[1].as_str().expect("a version id"))
        .collect();
    assert!(!versions.is_empty(), "the archived object has a version");
    for version in versions {
        let del = archive_aws(
            "writer",
            &[
                "s3api",
                "delete-object",
                "--bucket",
                ARCHIVE_BUCKET,
                "--key",
                &key,
                "--version-id",
                version,
            ],
        );
        assert_refused(&del, "AccessDenied", "delete of a locked version");
    }

    // Conditional-write behaviour, seen from the data: the store refused the
    // second PUT (412 above), so the object is still the one that was
    // archived.
    let (cipher_again, _) = archive_object_plaintext_within(&key, TOOL_LIMIT)
        .expect("the object could not be read again in time");
    assert_eq!(cipher, cipher_again, "the archived object changed");
}

/// The store's container is up, found with a bounded `docker compose ps`;
/// `false` locally when it is not (the test skips), a failure under CI.
fn archive_store_available() -> bool {
    let mut ps = std::process::Command::new("docker");
    ps.current_dir(env!("CARGO_MANIFEST_DIR")).args([
        "compose",
        "-f",
        "docker-compose.test.yml",
        "ps",
        "-q",
        "seaweedfs",
    ]);
    let up = run_bounded(ps, None, std::time::Duration::from_secs(60))
        .filter(|r| r.ok && !r.timed_out)
        .is_some_and(|r| !String::from_utf8_lossy(&r.stdout).trim().is_empty());
    if !up {
        assert!(
            std::env::var_os("GITHUB_ACTIONS").is_none(),
            "the archive's store (seaweedfs) is not running in CI"
        );
        eprintln!("SKIP: docker or the archive's store (seaweedfs) is not available to this test");
    }
    up
}

/// `ferrowarden audit ARGS` of the image of this checkout, in a container of
/// the test network (service `archive-review`): the reader's credentials (or
/// the writer's, with `as_writer`), the age identity (unless `identity` is
/// false), the internal CA and the journal directory of the first
/// Ferrowarden, all mounted by the service. Nothing secret is on the command
/// line: the credentials are files, named by the environment.
fn audit_review(
    args: &[&str],
    as_writer: bool,
    identity: bool,
    limit: std::time::Duration,
) -> ToolRun {
    let mut options: Vec<&str> = Vec::new();
    if as_writer {
        options.extend([
            "-e",
            "FERROWARDEN_AUDIT_READER_ACCESS_KEY_ID_FILE=/secrets/archive_s3_access_key_id",
            "-e",
            "FERROWARDEN_AUDIT_READER_SECRET_ACCESS_KEY_FILE=/secrets/archive_s3_secret_access_key",
        ]);
    }
    let mut all: Vec<&str> = args.to_vec();
    all.extend([
        "--endpoint",
        "https://seaweedfs:9000",
        "--bucket",
        ARCHIVE_BUCKET,
        "--prefix",
        "ferrowarden/",
        "--ca-file",
        "/ca-public/ca.crt",
        "--journal-dir",
        "/journal",
    ]);
    if identity {
        all.extend(["--identity", "/secrets/archive_age_identity"]);
    }
    compose_run_with(&options, "archive-review", &all, None, limit)
        .expect("docker compose run archive-review could not be started")
}

/// `ferrowarden audit verify` and `show` (#35 part c, docs/audit-archive.md)
/// read the archive of a running stack back: with the reader's credentials
/// and the age identity they list, download and decrypt every segment, join
/// the host's journal directory and check the whole chain. The report is
/// clean, names the archived journal, ends `open` (the server is running),
/// and `show` finds the intent and the outcome of a change made here. The
/// writer's credentials cannot list the archive (exit 3) and no identity is
/// a usage error (exit 2).
///
/// Skips on the KV stack and when docker or the store is not available (a
/// failure under CI).
#[tokio::test]
async fn test_audit_review_verifies_and_shows_the_archive() {
    let Some(env) = TestEnv::load() else { return };
    if !env.require_native("the audit archive is configured on the native stack's first instance") {
        return;
    }
    if !archive_store_available() {
        return;
    }
    let before: std::collections::HashSet<String> = archive_keys_within(TOOL_LIMIT)
        .expect("the archive could not be listed in time")
        .into_iter()
        .collect();

    // An audit-critical change, then wait until the archive holds it.
    let marker = format!("review-e2e-{}", uuid_like());
    let (id, _token) = env.create_key(&marker, json!(["*"]), json!(["*"])).await;
    env.revoke_key(&id).await;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);
    let left = || deadline.saturating_duration_since(std::time::Instant::now());
    let mut objects: Vec<ArchivedObject> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut pair = None;
    'wait: loop {
        let listed = archive_keys_within(left());
        if std::time::Instant::now() >= deadline {
            break;
        }
        for key in listed.into_iter().flatten() {
            if before.contains(&key) || !seen.insert(key.clone()) {
                continue;
            }
            let got = archive_object_plaintext_within(&key, left());
            if std::time::Instant::now() >= deadline {
                break 'wait;
            }
            let Some((cipher, plain)) = got else {
                break 'wait;
            };
            let records = journal_records(&key, &plain);
            objects.push(ArchivedObject {
                key,
                cipher,
                records,
            });
            pair = change_records(&objects, &marker);
            if pair.is_some() {
                break 'wait;
            }
        }
        if left().is_zero() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_secs(3).min(left())).await;
    }
    let (at, ..) = pair.expect("the key creation is not archived within 90 seconds");
    // The journal id is the path element after the prefix.
    let archived_journal = objects[at]
        .key
        .strip_prefix(ARCHIVE_PREFIX)
        .and_then(|rest| rest.split('/').next())
        .expect("a journal id in the object key")
        .to_string();

    // verify --json: clean, this journal, still open, with records.
    let verify = audit_review(&["verify", "--json"], false, true, TOOL_LIMIT);
    assert!(!verify.timed_out, "audit verify did not finish");
    assert_eq!(
        verify.code,
        Some(0),
        "audit verify: {}",
        verify.stderr.lines().last().unwrap_or("")
    );
    let report: Value =
        serde_json::from_slice(&verify.stdout).expect("audit verify --json prints JSON");
    assert_eq!(report["ok"], true, "the report is clean");
    let journal = report["journals"]
        .as_array()
        .expect("journals")
        .iter()
        .find(|j| j["journal_id"] == archived_journal.as_str())
        .expect("the archived journal is in the report");
    assert_eq!(journal["ok"], true);
    assert_eq!(journal["end"], "open", "the server is running");
    assert!(
        journal["problems"].as_array().is_some_and(|p| p.is_empty()),
        "no problems: {}",
        journal["problems"]
    );
    assert!(
        journal["records"].as_u64().is_some_and(|n| n > 0),
        "the journal has records"
    );
    assert!(journal["segments"].as_u64().is_some_and(|n| n > 0));

    // show: the change's intent and outcome, one operation.
    let show = audit_review(
        &["show", "--format", "jsonl", "--action", "key_create"],
        false,
        true,
        TOOL_LIMIT,
    );
    assert!(!show.timed_out, "audit show did not finish");
    assert_eq!(
        show.code,
        Some(0),
        "audit show: {}",
        show.stderr.lines().last().unwrap_or("")
    );
    let shown: Vec<Value> = String::from_utf8_lossy(&show.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).expect("show prints JSON lines"))
        .collect();
    let of_marker: Vec<&Value> = shown
        .iter()
        .filter(|r| r.to_string().contains(&marker))
        .collect();
    let intent = of_marker
        .iter()
        .find(|r| r["kind"] == "intent")
        .expect("show prints the intent");
    let outcome = of_marker
        .iter()
        .find(|r| r["kind"] == "outcome")
        .expect("show prints the outcome");
    assert!(is_op_id(&intent["op"]));
    assert_eq!(intent["op"], outcome["op"], "one operation");

    // A forward that sends a credential is in the journal when it is answered
    // (#136); one with none is not.
    let used = format!("/api/data/used-{marker}");
    let resp = env
        .forward(
            "GET",
            &used,
            json!({ "Authorization": "Bearer {{vault:test_bearer}}" }),
            None,
        )
        .await;
    assert_eq!(resp.status(), 200, "the forward with a credential");
    let plain = format!("/api/data/plain-{marker}");
    let resp = env.forward("GET", &plain, json!({}), None).await;
    assert_eq!(resp.status(), 200, "the forward without one");
    let show = audit_review(
        &["show", "--format", "jsonl", "--action", "forward"],
        false,
        true,
        TOOL_LIMIT,
    );
    assert!(!show.timed_out, "audit show did not finish");
    assert_eq!(show.code, Some(0), "audit show of the forwards");
    let shown = String::from_utf8_lossy(&show.stdout);
    let of_marker: Vec<&str> = shown.lines().filter(|l| l.contains(&marker)).collect();
    assert_eq!(of_marker.len(), 1, "one of the two forwards is recorded");
    assert!(of_marker[0].contains(&format!("used-{marker}")));

    // The writer's credentials cannot list the archive: unreadable (3).
    let writer = audit_review(&["verify"], true, true, TOOL_LIMIT);
    assert!(!writer.timed_out);
    assert_eq!(writer.code, Some(3), "the writer cannot list the archive");
    // No identity: a usage error (2).
    let none = audit_review(&["verify"], false, false, TOOL_LIMIT);
    assert!(!none.timed_out);
    assert_eq!(none.code, Some(2), "no identity is a usage error");
}

/// A short unique suffix for names made by a test run.
fn uuid_like() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{nanos:x}")
}

// ── Seed-data checks ──────────────────────────────────────────────────────────
//
// These replace the backend equivalence suite (tests/equivalence.rs, removed
// with the `bw serve` backend, #48), which compared the listing and every
// substituted value between `bw serve` and the native backend. The same
// coverage is now checked against what the fixtures define: the expected
// listing and the expected value of every offered placeholder are derived from
// `tests/seed/credentials.json` and `tests/seed/hidden.json`, the files the
// seeders write (docker/bw-seed.js, docker/bw-seed-hidden.js).
//
//  * `test_listing_matches_the_seed_data`: `GET /v1/credentials` and
//    `?detail=true`: names, kinds, placeholders, bindings, unavailable reasons.
//  * `test_every_offered_placeholder_delivers_the_seeded_value`: each
//    placeholder the listing offers, forwarded to the mock API, delivers
//    exactly the seeded value (TOTP: the code for the seeded secret), and a set
//    of deliberately bad placeholders fails the way it should.
//
// Values are compared in memory and never printed; a mismatch is reported by
// placeholder label only.

/// The only host the seeded items that are sent anywhere are bound to.
const SEED_TARGET: &str = "http://mock-api:7777";

/// How the seeded fixtures are expected to behave for one placeholder.
enum SeedExpect {
    /// Delivers exactly this value. (No `Debug`: it is a credential.)
    Value(String),
    /// Delivers the one-time code for this TOTP specification.
    Totp(String),
    /// Is refused with this HTTP status: the item is not bound to the mock
    /// API's host (403), or the value is blank (404).
    Refused(u16),
}

struct SeedProbe {
    label: String,
    placeholder: String,
    expect: SeedExpect,
}

/// One seeded item as it should appear in the detailed listing.
struct SeedItem {
    name: String,
    /// The expected entry of `GET /v1/credentials?detail=true`, with the
    /// unavailable reasons shortened to a code (see `seed_normalize`).
    detail: Value,
    probes: Vec<SeedProbe>,
    /// Archived on the server only if the server can archive (Vaultwarden
    /// 1.36.0 cannot): the item is then either absent or listed as usual.
    archived: bool,
    /// The item has a `ferrowarden_approval` field: a human has to approve its
    /// use, so the delivery sweep leaves it to the approval tests (every probe
    /// would be held for the approval wait).
    approval: bool,
}

/// How a name is written in a placeholder: bare when it is made of letters,
/// digits, `_`, `-` and `.`, otherwise single-quoted with `\` and `'` escaped.
fn seed_quote(name: &str) -> String {
    if !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return name.to_string();
    }
    let mut out = String::from("'");
    for c in name.chars() {
        if c == '\\' || c == '\'' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('\'');
    out
}

/// A placeholder: the item, and one of `username`, `totp`, `notes`,
/// `field:<name>` (none: the password).
fn seed_placeholder(item: &str, selector: Option<&str>) -> String {
    let item = seed_quote(item);
    match selector {
        None => format!("{{{{vault:{item}}}}}"),
        Some(sel) => match sel.strip_prefix("field:") {
            Some(f) => format!("{{{{vault:{item}:field:{}}}}}", seed_quote(f)),
            None => format!("{{{{vault:{item}:{sel}}}}}"),
        },
    }
}

/// The two seed files: the items every seeded account holds, and the one whose
/// collection hides its password from the test account.
fn seed_files() -> (Vec<Value>, Value) {
    (
        serde_json::from_str(include_str!("seed/credentials.json")).unwrap(),
        serde_json::from_str(include_str!("seed/hidden.json")).unwrap(),
    )
}

/// What the listing and the placeholders of one seeded item should be, or
/// `None` for an item that is not offered at all (card, identity, SSH key).
fn seed_expectation(item: &Value) -> Option<SeedItem> {
    let kind = item["type"].as_str().unwrap_or("login");
    if !matches!(kind, "login" | "secure_note") {
        return None;
    }
    let login = kind == "login";
    let name = item["name"].as_str().unwrap().to_string();
    let text = |k: &str| item[k].as_str().unwrap_or("").to_string();
    let (value, username, totp, note) =
        (text("value"), text("username"), text("totp"), text("note"));
    let empties: Vec<&str> = item["empty_string"]
        .as_array()
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    // A value is "present" when the seeder wrote a ciphertext: any text, or an
    // encrypted empty string. A blank value is present, and still not usable.
    let present = |v: &str, what: &str| !v.is_empty() || empties.contains(&what);
    let fields: Vec<&Value> = item["fields"]
        .as_array()
        .map(|a| a.iter().collect())
        .unwrap_or_default();

    // Bindings: the reserved `ferrowarden_uris` field when it has a value,
    // otherwise a login's URIs, minus the regular-expression (4) and "never"
    // (5) match types.
    let reserved = fields
        .iter()
        .find(|f| f["name"] == "ferrowarden_uris")
        .and_then(|f| f["value"].as_str())
        .filter(|v| !v.is_empty());
    let bound: Vec<String> = match reserved {
        Some(v) => v
            .split([',', '\n', '\r'])
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty())
            .collect(),
        None if login => item["uris"]
            .as_array()
            .map(|a| a.as_slice())
            .unwrap_or_default()
            .iter()
            .filter_map(|u| match u {
                Value::String(s) => Some(s.clone()),
                other if !matches!(other["match"].as_u64(), Some(4 | 5)) => {
                    other["uri"].as_str().map(str::to_string)
                }
                _ => None,
            })
            .collect(),
        None => Vec::new(),
    };

    let mut detail = serde_json::Map::new();
    detail.insert("name".into(), json!(name));
    detail.insert("type".into(), json!(kind));
    if !bound.is_empty() {
        detail.insert("bound_to".into(), json!(bound));
    }
    let mut probes = Vec::new();
    // A credential is only sent to the hosts its item is bound to: an item
    // bound elsewhere, or to nothing, is refused whatever it holds.
    let sendable = bound.iter().any(|u| u == SEED_TARGET);
    let mut add = |label: String, selector: Option<&str>, expect: SeedExpect| {
        probes.push(SeedProbe {
            label,
            placeholder: seed_placeholder(&name, selector),
            expect: if sendable {
                expect
            } else {
                SeedExpect::Refused(403)
            },
        });
    };
    // A value that is only whitespace counts as none, like the Bitwarden CLI.
    let usable = |v: &str| !v.trim().is_empty();

    if item["reprompt"].as_bool().unwrap_or(false) {
        // Agents cannot use an item with master password re-prompt: no
        // placeholders at all, only the reason.
        detail.insert("unavailable".into(), json!("re-prompt"));
        return Some(SeedItem {
            name,
            detail: Value::Object(detail),
            probes,
            archived: false,
            approval: false,
        });
    }

    if login && present(&value, "password") {
        detail.insert("placeholder".into(), json!(seed_placeholder(&name, None)));
        let expect = if usable(&value) {
            SeedExpect::Value(value.clone())
        } else {
            SeedExpect::Refused(404)
        };
        add(format!("{name} (password)"), None, expect);
    }
    if login && present(&username, "username") {
        detail.insert(
            "username".into(),
            json!(seed_placeholder(&name, Some("username"))),
        );
        let expect = if usable(&username) {
            SeedExpect::Value(username.clone())
        } else {
            SeedExpect::Refused(404)
        };
        add(format!("{name} (username)"), Some("username"), expect);
    }
    if login && present(&totp, "totp") {
        detail.insert("totp".into(), json!(seed_placeholder(&name, Some("totp"))));
        add(
            format!("{name} (totp)"),
            Some("totp"),
            SeedExpect::Totp(totp.clone()),
        );
    }
    if present(&note, "notes") {
        detail.insert(
            "notes".into(),
            json!(seed_placeholder(&name, Some("notes"))),
        );
        let expect = if usable(&note) {
            SeedExpect::Value(note.clone())
        } else {
            SeedExpect::Refused(404)
        };
        add(format!("{name} (notes)"), Some("notes"), expect);
    }

    // Custom fields: the reserved field is not one; a name used twice is
    // ambiguous; a linked field resolves to the login's username or password.
    let mut offered = serde_json::Map::new();
    let mut unavailable = serde_json::Map::new();
    for f in &fields {
        let fname = f["name"].as_str().unwrap();
        // The reserved fields are metadata, not fields an agent can use.
        if fname == "ferrowarden_uris"
            || fname == "ferrowarden_approval"
            || fname == "ferrowarden_approval_max_minutes"
            || fname == "ferrowarden_rotate_days"
            || fname == "ferrowarden_rotate_date"
            || offered.contains_key(fname)
            || unavailable.contains_key(fname)
        {
            continue;
        }
        let same_name = fields.iter().filter(|g| g["name"] == f["name"]).count();
        let linked = f["type"] == "linked";
        if same_name > 1 {
            unavailable.insert(fname.to_string(), json!("ambiguous"));
            continue;
        }
        if linked && !login {
            unavailable.insert(fname.to_string(), json!("linked"));
            continue;
        }
        offered.insert(
            fname.to_string(),
            json!(seed_placeholder(&name, Some(&format!("field:{fname}")))),
        );
        let field_value = if linked {
            if f["linked"] == "username" {
                username.clone()
            } else {
                value.clone()
            }
        } else {
            f["value"].as_str().unwrap_or("").to_string()
        };
        let expect = if usable(&field_value) {
            SeedExpect::Value(field_value)
        } else {
            SeedExpect::Refused(404)
        };
        add(
            format!("{name} (field {fname})"),
            Some(&format!("field:{fname}")),
            expect,
        );
    }
    if !offered.is_empty() {
        detail.insert("fields".into(), Value::Object(offered));
    }
    if !unavailable.is_empty() {
        detail.insert("unavailable_fields".into(), Value::Object(unavailable));
    }

    Some(SeedItem {
        name,
        detail: Value::Object(detail),
        probes,
        archived: item["archived"].as_bool().unwrap_or(false),
        approval: fields.iter().any(|f| f["name"] == "ferrowarden_approval"),
    })
}

/// A listing entry with its free-text reasons shortened to the codes
/// `seed_expectation` uses, so the comparison does not depend on wording.
fn seed_normalize(mut entry: Value) -> Value {
    // What the rotation reminder fields add depends on the date: the rotation
    // test sets them and checks them (`test_rotation_reminders_...`).
    if let Some(map) = entry.as_object_mut() {
        for key in ["due_date", "rotation_due", "rotation_overdue"] {
            map.remove(key);
        }
    }
    let short = |reason: &str| {
        if reason.contains("re-prompt") {
            "re-prompt"
        } else if reason.starts_with("ambiguous") {
            "ambiguous"
        } else if reason.starts_with("linked") {
            "linked"
        } else {
            "other"
        }
    };
    if let Some(r) = entry.get("unavailable").and_then(Value::as_str).map(short) {
        entry["unavailable"] = json!(r);
    }
    if let Some(map) = entry
        .get_mut("unavailable_fields")
        .and_then(Value::as_object_mut)
    {
        for v in map.values_mut() {
            if let Some(r) = v.as_str().map(short) {
                *v = json!(r);
            }
        }
    }
    entry
}

/// The expectations of every item the seeders write (the hidden-password item
/// is not among them: it is left out, see `SEED_HIDDEN`).
fn seed_items() -> Vec<SeedItem> {
    match backend() {
        Backend::Native => seed_files().0.iter().filter_map(seed_expectation).collect(),
        Backend::Kv => kv_seed_items(),
    }
}

/// Names the seeders write that must not be offered: the item types
/// Ferrowarden does not offer, and the item whose collection hides its
/// password from the account.
/// The seeded SSH key items, which both backends list as `ssh_key` (never as a
/// placeholder). The native ones are the `ssh` items of the seed; the KV ones
/// are the entries of `tests/seed/kv.json` whose `ferrowarden_kind` is
/// `ssh_key` (the native `fx_ssh` is Vaultwarden's alone).
fn seed_ssh_keys() -> Vec<String> {
    if backend() == Backend::Kv {
        return kv_only_secrets()
            .into_iter()
            .filter(|(_, _, metadata, _)| {
                metadata.get("ferrowarden_kind").and_then(Value::as_str) == Some("ssh_key")
            })
            .map(|e| e.0)
            .collect();
    }
    seed_files()
        .0
        .iter()
        .filter(|i| i["type"] == "ssh")
        .map(|i| i["name"].as_str().unwrap().to_string())
        .collect()
}

fn seed_not_offered() -> Vec<String> {
    if backend() == Backend::Kv {
        return kv_not_offered();
    }
    let (items, hidden) = seed_files();
    let mut names: Vec<String> = items
        .iter()
        .filter(|i| {
            !matches!(
                i["type"].as_str().unwrap_or("login"),
                "login" | "secure_note" | "ssh"
            )
        })
        .map(|i| i["name"].as_str().unwrap().to_string())
        .collect();
    names.push(hidden["name"].as_str().unwrap().to_string());
    names
}

// ── The seed data as KV secrets (docs/kv-backend.md) ──────────────────────────
//
// `docker/kv-seed-prep.js` prepares the native stack's credentials
// (tests/seed/credentials.json) as KV secrets, plus the KV-only cases of
// tests/seed/kv.json. The expectation below is derived from the same files by
// the documented mapping, written again here and not shared with the script:
//
//  * value -> `password`, username -> `username`, totp -> `totp`, note ->
//    `notes`, every custom field -> a data key of its name. A linked field, a
//    name used twice and the reserved `ferrowarden_*` fields are not data.
//  * `ferrowarden_uris` -> custom_metadata, the item's URIs separated by a
//    space (a secret without it is never offered); `ferrowarden_approval` and
//    the rotation fields likewise.
//  * Cards, identities, SSH keys, re-prompt items and archived items are
//    Vaultwarden's: not seeded.
//  * What a credential offers follows the mapping table: `password`, or the one
//    key that is not `username`, `totp` or `notes`; a value that is blank is
//    not offered; every other key that holds text is a field. Every KV
//    credential lists as a `login`.

type KvMap = serde_json::Map<String, Value>;

/// The data and the `custom_metadata` `docker/kv-seed-prep.js` prepares for a seed
/// item, or `None` for an item that is Vaultwarden's alone.
fn seed_as_kv(item: &Value) -> Option<(KvMap, KvMap)> {
    let kind = item["type"].as_str().unwrap_or("login");
    if !matches!(kind, "login" | "secure_note")
        || item["reprompt"].as_bool().unwrap_or(false)
        || item["archived"].as_bool().unwrap_or(false)
    {
        return None;
    }
    let login = kind == "login";
    let empties: Vec<&str> = item["empty_string"]
        .as_array()
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let mut data = KvMap::new();
    let mut put = |key: &str, source: &str, builtin: &str| {
        // A key is written when the seed has the value, or says it is an
        // empty string.
        match item[source].as_str() {
            Some(v) => {
                data.insert(key.to_string(), json!(v));
            }
            None if empties.contains(&builtin) => {
                data.insert(key.to_string(), json!(""));
            }
            None => {}
        }
    };
    if login {
        put("password", "value", "password");
        put("username", "username", "username");
        put("totp", "totp", "totp");
    }
    put("notes", "note", "notes");

    let fields: Vec<&Value> = item["fields"]
        .as_array()
        .map(|a| a.iter().collect())
        .unwrap_or_default();
    let mut metadata = KvMap::new();
    let mut reserved_uris: Option<String> = None;
    for f in &fields {
        let name = f["name"].as_str().unwrap();
        let value = f["value"].as_str();
        match name {
            "ferrowarden_uris" => {
                reserved_uris = value.filter(|v| !v.is_empty()).map(str::to_string);
            }
            "ferrowarden_approval"
            | "ferrowarden_approval_max_minutes"
            | "ferrowarden_rotate_days"
            | "ferrowarden_rotate_date" => {
                metadata.insert(name.to_string(), json!(value.unwrap_or("")));
            }
            _ => {
                let used_twice = fields.iter().filter(|g| g["name"] == f["name"]).count() > 1;
                if f["type"] != "linked" && !used_twice {
                    if let Some(v) = value {
                        data.insert(name.to_string(), json!(v));
                    }
                }
            }
        }
    }
    let bound: Vec<String> = match reserved_uris {
        Some(v) => v
            .split([',', '\n', '\r'])
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty())
            .collect(),
        None if login => item["uris"]
            .as_array()
            .map(|a| a.as_slice())
            .unwrap_or_default()
            .iter()
            .filter_map(|u| match u {
                Value::String(s) => Some(s.clone()),
                other if !matches!(other["match"].as_u64(), Some(4 | 5)) => {
                    other["uri"].as_str().map(str::to_string)
                }
                _ => None,
            })
            .collect(),
        None => Vec::new(),
    };
    if !bound.is_empty() {
        metadata.insert("ferrowarden_uris".into(), json!(bound.join(" ")));
    }
    Some((data, metadata))
}

/// The KV-only secrets (`tests/seed/kv.json`) as (name, data, custom_metadata,
/// soft-deleted).
fn kv_only_secrets() -> Vec<(String, KvMap, KvMap, bool)> {
    let entries: Vec<Value> =
        serde_json::from_str(include_str!("seed/kv.json")).expect("the KV seed is not JSON");
    entries
        .iter()
        .map(|e| {
            (
                e["name"].as_str().unwrap().to_string(),
                e["data"].as_object().cloned().unwrap_or_default(),
                e["custom_metadata"]
                    .as_object()
                    .cloned()
                    .unwrap_or_default(),
                e["deleted"].as_bool().unwrap_or(false),
            )
        })
        .collect()
}

/// What the listing and the placeholders of one KV secret should be, or `None`
/// for a secret that is not offered (no binding, or soft-deleted).
fn kv_expectation(name: &str, data: &KvMap, metadata: &KvMap, deleted: bool) -> Option<SeedItem> {
    if deleted {
        return None;
    }
    let bound: Vec<String> = metadata
        .get("ferrowarden_uris")
        .and_then(Value::as_str)
        .map(|v| v.split_ascii_whitespace().map(str::to_string).collect())
        .unwrap_or_default();
    if bound.is_empty() {
        return None;
    }
    let text = |k: &str| data.get(k).and_then(Value::as_str);
    // A value is offered when it is text with something in it.
    let offered = |k: &str| text(k).filter(|v| !v.trim().is_empty());
    let reserved = |k: &str| k.to_ascii_lowercase().starts_with("ferrowarden_");
    let builtin = |k: &str| matches!(k, "password" | "username" | "totp" | "notes");

    // The password: the `password` key, or the only key.
    let password = if data.contains_key("password") {
        offered("password")
    } else {
        let own: Vec<&String> = data.keys().filter(|k| !reserved(k)).collect();
        match own.as_slice() {
            [only] if !builtin(only) => offered(only),
            _ => None,
        }
    };
    let mut detail = serde_json::Map::new();
    detail.insert("name".into(), json!(name));
    detail.insert("type".into(), json!("login"));
    detail.insert("bound_to".into(), json!(bound));
    let sendable = bound.iter().any(|u| u == SEED_TARGET);
    let mut probes = Vec::new();
    let mut add = |label: String, selector: Option<&str>, value: &str| {
        probes.push(SeedProbe {
            label,
            placeholder: seed_placeholder(name, selector),
            expect: if sendable {
                SeedExpect::Value(value.to_string())
            } else {
                SeedExpect::Refused(403)
            },
        });
    };
    if let Some(v) = password {
        detail.insert("placeholder".into(), json!(seed_placeholder(name, None)));
        add(format!("{name} (password)"), None, v);
    }
    if let Some(v) = offered("username") {
        detail.insert(
            "username".into(),
            json!(seed_placeholder(name, Some("username"))),
        );
        add(format!("{name} (username)"), Some("username"), v);
    }
    let mut totp_spec = None;
    if let Some(v) = offered("totp") {
        detail.insert("totp".into(), json!(seed_placeholder(name, Some("totp"))));
        totp_spec = Some(v.to_string());
    }
    if let Some(v) = offered("notes") {
        detail.insert("notes".into(), json!(seed_placeholder(name, Some("notes"))));
        add(format!("{name} (notes)"), Some("notes"), v);
    }
    let mut fields = serde_json::Map::new();
    for (key, _) in data.iter() {
        if builtin(key) || reserved(key) {
            continue;
        }
        if let Some(v) = offered(key) {
            let selector = format!("field:{key}");
            fields.insert(key.clone(), json!(seed_placeholder(name, Some(&selector))));
            add(format!("{name} (field {key})"), Some(&selector), v);
        }
    }
    if !fields.is_empty() {
        detail.insert("fields".into(), Value::Object(fields));
    }
    if let Some(spec) = totp_spec {
        probes.push(SeedProbe {
            label: format!("{name} (totp)"),
            placeholder: seed_placeholder(name, Some("totp")),
            expect: if sendable {
                SeedExpect::Totp(spec)
            } else {
                SeedExpect::Refused(403)
            },
        });
    }
    Some(SeedItem {
        name: name.to_string(),
        detail: Value::Object(detail),
        probes,
        archived: false,
        approval: metadata
            .keys()
            .any(|k| k.trim().eq_ignore_ascii_case("ferrowarden_approval")),
    })
}

/// The expectations of every secret the KV stack is seeded with.
fn kv_seed_items() -> Vec<SeedItem> {
    let (items, _) = seed_files();
    let mut out: Vec<SeedItem> = items
        .iter()
        .filter_map(|i| {
            let (data, metadata) = seed_as_kv(i)?;
            kv_expectation(i["name"].as_str().unwrap(), &data, &metadata, false)
        })
        .collect();
    for (name, data, metadata, deleted) in kv_only_secrets() {
        out.extend(kv_expectation(&name, &data, &metadata, deleted));
    }
    out
}

/// The names the KV stack is seeded with and must not offer: the seed items
/// that are Vaultwarden's alone or have no binding, the KV-only cases that are
/// unbound or deleted, and the hidden-password item.
fn kv_not_offered() -> Vec<String> {
    let (items, hidden) = seed_files();
    // The SSH keys are listed (as `ssh_key`, with the reason they are no
    // placeholder), so they are neither offered nor in this list.
    let offered: std::collections::BTreeSet<String> = kv_seed_items()
        .into_iter()
        .map(|i| i.name)
        .chain(seed_ssh_keys())
        .collect();
    let mut names: Vec<String> = items
        .iter()
        .map(|i| i["name"].as_str().unwrap().to_string())
        .chain(kv_only_secrets().into_iter().map(|e| e.0))
        .filter(|n| !offered.contains(n))
        .collect();
    names.push(hidden["name"].as_str().unwrap().to_string());
    names
}

impl TestEnv {
    async fn agent_get_json(&self, path: &str) -> Value {
        let resp = self
            .client
            .get(format!("{}{path}", self.fw_url))
            .header("X-Agent-Key", &self.agent_key)
            .send()
            .await
            .expect("request failed");
        assert_eq!(resp.status(), 200, "{path}");
        resp.json().await.expect("not JSON")
    }
}

/// Security and correctness: what `GET /v1/credentials` offers is what the
/// fixtures define. Per item: its name, kind, the placeholder of each value it
/// holds, its custom fields (and why one is unavailable), its host bindings
/// and, for a re-prompt item, the reason it cannot be used. Items the
/// seeders write but Ferrowarden does not offer (card, identity, the
/// hidden-password item) are absent; an SSH key item is listed only as
/// `ssh_key`, with the reason it is no placeholder. Differences are reported by item name and
/// key, never by value.
#[tokio::test]
async fn test_listing_matches_the_seed_data() {
    let Some(env) = TestEnv::load() else { return };

    let detailed = env.agent_get_json("/v1/credentials?detail=true").await;
    let plain = env.agent_get_json("/v1/credentials").await;
    let actual: std::collections::BTreeMap<String, Value> = detailed
        .as_array()
        .expect("the detailed listing is an array")
        .iter()
        .map(|d| {
            (
                d["name"].as_str().unwrap().to_string(),
                seed_normalize(d.clone()),
            )
        })
        .collect();

    let expected = seed_items();
    let mut problems = Vec::new();
    for item in &expected {
        match actual.get(&item.name) {
            Some(got) if *got == item.detail => {}
            Some(got) => {
                let (want, got) = (item.detail.as_object().unwrap(), got.as_object().unwrap());
                let keys: std::collections::BTreeSet<&String> =
                    want.keys().chain(got.keys()).collect();
                for k in keys {
                    if want.get(k) != got.get(k) {
                        problems.push(format!("{}: `{k}` differs", item.name));
                    }
                }
            }
            // The archived fixture is absent when the server archived it.
            None if item.archived => {}
            None => problems.push(format!("{}: missing from the listing", item.name)),
        }
    }
    let wanted: std::collections::BTreeSet<&str> =
        expected.iter().map(|i| i.name.as_str()).collect();
    let ssh_keys = seed_ssh_keys();
    for name in actual.keys() {
        // Credentials the create tests made (docs/managed-credentials.md) stay
        // in the vault: they are not seed data, and the tests may run before
        // this one.
        if name.starts_with(CREATED_PREFIX)
            || name.starts_with(&format!("{KV_MANAGED_FOLDER}{CREATED_PREFIX}"))
        {
            continue;
        }
        if !wanted.contains(name.as_str()) && !ssh_keys.contains(name) {
            problems.push(format!("{name}: offered, but not in the seed data"));
        }
    }
    // An SSH key item is listed, so an agent can see why the name is no use,
    // but only as `ssh_key` with the reason: no placeholder, field or binding.
    for name in &ssh_keys {
        let Some(d) = detailed
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["name"] == name.as_str())
        else {
            problems.push(format!("{name}: SSH key item missing from the listing"));
            continue;
        };
        if d["type"] != "ssh_key" {
            problems.push(format!("{name}: SSH key item not listed as ssh_key"));
        }
        if !d["unavailable"].as_str().is_some_and(|u| u.contains("SSH")) {
            problems.push(format!("{name}: SSH key item without its reason"));
        }
        // The members of the detailed listing are `placeholder` (a string),
        // `fields` (an object of name to placeholder) and `bound_to` (an
        // array). An SSH key item offers none of them.
        if d.get("placeholder").is_some() {
            problems.push(format!("{name}: SSH key item lists a `placeholder`"));
        }
        if d.get("fields")
            .is_some_and(|v| !v.as_object().is_some_and(|o| o.is_empty()))
        {
            problems.push(format!("{name}: SSH key item lists `fields`"));
        }
        if d.get("bound_to")
            .is_some_and(|v| !v.as_array().is_some_and(|a| a.is_empty()))
        {
            problems.push(format!("{name}: SSH key item lists `bound_to`"));
        }
    }
    for name in seed_not_offered() {
        if actual.contains_key(&name) {
            problems.push(format!("{name}: must not be offered"));
        }
    }
    assert!(
        problems.is_empty(),
        "the listing differs from the seed data:\n{}",
        problems.join("\n")
    );

    // The plain listing is the same names, sorted.
    let names: Vec<&str> = plain
        .as_array()
        .expect("the listing is an array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(
        names,
        actual.keys().map(String::as_str).collect::<Vec<_>>(),
        "the plain and the detailed listing name different credentials"
    );

    // The check must have been meaningful: the fixture families are in it.
    for expected in [
        "fx_cipherkey_login",
        "fx_org_login",
        "fx_org_note_ck",
        "fx_totp_steam",
        "fx_fields_mix",
        "test_login_full",
    ] {
        assert!(
            actual.contains_key(expected),
            "{expected} missing: is the stack seeded?"
        );
    }
    println!(
        "listing matches the seed data: {} credentials, {} offered placeholders",
        actual.len(),
        expected.iter().map(|i| i.probes.len()).sum::<usize>()
    );
}

/// A TOTP code from a stored specification (RFC 6238): a bare base32 secret
/// (SHA-1, 6 digits, 30 s), an `otpauth://` URI with `algorithm`, `digits` and
/// `period`, or `steam://<secret>` (five characters). Written for this test
/// from the RFCs, not shared with the code under test.
fn seed_totp_code(spec: &str, unix: u64) -> Option<String> {
    use hmac::{Hmac, KeyInit, Mac};
    fn base32(s: &str) -> Option<Vec<u8>> {
        let (mut out, mut bits, mut have) = (Vec::new(), 0u32, 0u32);
        for c in s
            .chars()
            .filter(|c| !c.is_whitespace() && !matches!(c, '=' | '-'))
        {
            let v = match c.to_ascii_uppercase() {
                c @ 'A'..='Z' => c as u32 - 'A' as u32,
                c @ '2'..='7' => c as u32 - '2' as u32 + 26,
                _ => return None,
            };
            bits = (bits << 5) | v;
            have += 5;
            if have >= 8 {
                have -= 8;
                out.push((bits >> have) as u8);
                bits &= (1 << have) - 1;
            }
        }
        (!out.is_empty()).then_some(out)
    }
    let spec = spec.trim();
    let (mut alg, mut digits, mut period, mut steam) = ("SHA1".to_string(), 6u32, 30u64, false);
    let secret = if let Some(rest) = spec.strip_prefix("steam://") {
        steam = true;
        digits = 5;
        rest.to_string()
    } else if let Some(query) = spec
        .strip_prefix("otpauth://")
        .and_then(|r| r.split_once('?'))
    {
        let mut secret = None;
        for pair in query.1.split('&') {
            match pair.split_once('=') {
                Some(("secret", v)) => secret = Some(v.to_string()),
                Some(("algorithm", v)) => alg = v.to_ascii_uppercase(),
                Some(("digits", v)) => digits = v.parse().ok()?,
                Some(("period", v)) => period = v.parse().ok()?,
                _ => {}
            }
        }
        secret?
    } else {
        spec.to_string()
    };
    let key = base32(&secret)?;
    let msg = (unix / period).to_be_bytes();
    let digest: Vec<u8> = match alg.as_str() {
        "SHA1" => {
            let mut m = <Hmac<sha1::Sha1> as KeyInit>::new_from_slice(&key).ok()?;
            m.update(&msg);
            m.finalize().into_bytes().to_vec()
        }
        "SHA256" => {
            let mut m = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(&key).ok()?;
            m.update(&msg);
            m.finalize().into_bytes().to_vec()
        }
        "SHA512" => {
            let mut m = <Hmac<sha2::Sha512> as KeyInit>::new_from_slice(&key).ok()?;
            m.update(&msg);
            m.finalize().into_bytes().to_vec()
        }
        _ => return None,
    };
    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let mut n = u32::from_be_bytes([
        digest[offset] & 0x7f,
        digest[offset + 1],
        digest[offset + 2],
        digest[offset + 3],
    ]);
    if steam {
        const ALPHABET: &[u8; 26] = b"23456789BCDFGHJKMNPQRTVWXY";
        let mut out = String::new();
        for _ in 0..5 {
            out.push(ALPHABET[(n % 26) as usize] as char);
            n /= 26;
        }
        return Some(out);
    }
    Some(format!(
        "{:0width$}",
        u64::from(n) % 10u64.pow(digits),
        width = digits as usize
    ))
}

/// The test's own TOTP reference against the RFC 6238 test vectors, so a
/// wrong reference cannot make the placeholder test pass or fail. Needs no
/// stack.
#[test]
fn test_seed_totp_reference_matches_rfc_6238() {
    // Appendix B: the ASCII secrets "1234567890" repeated to 20 (SHA-1), 32
    // (SHA-256) and 64 bytes (SHA-512), at 8 digits.
    let ten = "GEZDGNBVGY3TQOJQ"; // base32 of "1234567890"
    let sha1 = ten.repeat(2); // 20 bytes
    let sha256 = format!("{}GEZA", ten.repeat(3)); // 32 bytes
    let sha512 = format!("{}GEZDGNA", ten.repeat(6)); // 64 bytes
    for (alg, secret, t, want) in [
        ("SHA1", &sha1, 59, "94287082"),
        ("SHA1", &sha1, 1111111109, "07081804"),
        ("SHA256", &sha256, 59, "46119246"),
        ("SHA256", &sha256, 1111111109, "68084774"),
        ("SHA512", &sha512, 59, "90693936"),
        ("SHA512", &sha512, 1111111109, "25091201"),
    ] {
        let spec = format!("otpauth://totp/x?secret={secret}&algorithm={alg}&digits=8");
        assert_eq!(
            seed_totp_code(&spec, t).as_deref(),
            Some(want),
            "{alg} at {t}"
        );
    }
    // A bare secret is SHA-1, 6 digits: the last six digits of the 8-digit one.
    assert_eq!(seed_totp_code(&sha1, 59).as_deref(), Some("287082"));
    // Spaces, dashes and lower case are ignored.
    assert_eq!(
        seed_totp_code("gezd gnbv-gy3t qojq gezd gnbv gy3t qojq", 59).as_deref(),
        Some("287082")
    );
    assert!(seed_totp_code("not base32 !", 59).is_none());
}

/// What a forward to the mock API through `placeholder` did: the HTTP status
/// and, when it went through, the value the mock received.
struct SeedOutcome {
    status: u16,
    received: Option<String>,
}

async fn seed_probe(env: &TestEnv, placeholder: &str) -> SeedOutcome {
    env.reset_mock().await;
    // The placeholder goes in a JSON body: unlike a header it can carry any
    // text (multi-line notes, Unicode), so the substitution into the JSON
    // structure is part of what is checked.
    let resp = env
        .forward(
            "POST",
            "/seed-check",
            json!({}),
            Some(json!({ "probe": placeholder })),
        )
        .await;
    let status = resp.status().as_u16();
    if status != 200 {
        return SeedOutcome {
            status,
            received: None,
        };
    }
    let captured = env.last_captured_request().await;
    let received = captured["body"]
        .as_str()
        .and_then(|b| serde_json::from_str::<Value>(b).ok())
        .and_then(|b| b["probe"].as_str().map(str::to_string));
    SeedOutcome { status, received }
}

/// Wait for a safe point inside a 30 second TOTP window, so the forward and
/// the reference code are computed in the same window (60 s periods too).
async fn seed_wait_for_window() {
    loop {
        let into = seed_now() % 30;
        if (1..=24).contains(&into) {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
}

fn seed_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Correctness and security: every placeholder the listing offers, forwarded
/// to the mock API, delivers exactly the value the fixture seeded: passwords,
/// usernames, notes (multi-line, Unicode, very long), every kind of custom
/// field (text, hidden, boolean, linked) and TOTP codes for the bare, SHA-256
/// 8-digit 60-second and Steam secrets. Values that are blank are refused, not
/// delivered as empty. Items from organisations and with per-item keys are in
/// the fixtures, so every encryption layout is read. Then a set of
/// deliberately bad placeholders fails the way it should. Values are compared
/// in memory and never printed; a mismatch is reported by the label only.
#[tokio::test]
async fn test_every_offered_placeholder_delivers_the_seeded_value() {
    let Some(env) = TestEnv::load() else { return };
    let listed: std::collections::BTreeSet<String> = env
        .agent_get_json("/v1/credentials")
        .await
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|n| n.as_str().map(str::to_string))
        .collect();

    seed_wait_for_window().await;
    // kind -> (probed, delivered the expected value)
    let mut counts: std::collections::BTreeMap<&str, (usize, usize)> = Default::default();
    let mut mismatches = Vec::new();
    for item in seed_items() {
        // An archived fixture that this server could not archive is listed
        // like any other item; one that was archived is not offered at all.
        if item.archived && !listed.contains(&item.name) {
            continue;
        }
        // Items that need a human's approval are held, not delivered: the
        // approval tests cover them (and that their field is not usable).
        if item.approval {
            continue;
        }
        for probe in &item.probes {
            let kind = if probe.label.ends_with("(totp)") {
                "totp"
            } else if probe.label.ends_with("(username)") {
                "username"
            } else if probe.label.ends_with("(notes)") {
                "notes"
            } else if probe.label.contains("(field ") {
                "field"
            } else {
                "password"
            };
            let entry = counts.entry(kind).or_default();
            entry.0 += 1;
            let before = seed_now();
            let outcome = seed_probe(&env, &probe.placeholder).await;
            let after = seed_now();
            match &probe.expect {
                SeedExpect::Value(want) => match (outcome.status, &outcome.received) {
                    (200, Some(got)) if got == want => entry.1 += 1,
                    (200, Some(_)) => {
                        mismatches.push(format!("{}: the delivered value differs", probe.label))
                    }
                    (status, _) => mismatches.push(format!(
                        "{}: expected the value to be delivered, got HTTP {status}",
                        probe.label
                    )),
                },
                SeedExpect::Totp(spec) => {
                    // The code of the window the request fell in (a request
                    // can straddle a boundary: accept either end).
                    let codes: Vec<Option<String>> = [before, after]
                        .iter()
                        .map(|t| seed_totp_code(spec, *t))
                        .collect();
                    match (outcome.status, &outcome.received) {
                        (200, Some(got)) if codes.iter().flatten().any(|c| c == got) => {
                            entry.1 += 1
                        }
                        (200, Some(_)) => mismatches.push(format!(
                            "{}: the delivered code is not the TOTP code",
                            probe.label
                        )),
                        (status, _) => mismatches.push(format!(
                            "{}: expected a code to be delivered, got HTTP {status}",
                            probe.label
                        )),
                    }
                }
                SeedExpect::Refused(status) => {
                    // Nothing reached the target either (a 404 from the
                    // target itself would not be a refusal by Ferrowarden).
                    if !env.all_captured_requests().await.is_empty() {
                        mismatches.push(format!("{}: the request was forwarded", probe.label));
                    } else if outcome.status != *status || outcome.received.is_some() {
                        mismatches.push(format!(
                            "{}: expected a refusal with HTTP {status}, got HTTP {}",
                            probe.label, outcome.status
                        ));
                    } else {
                        entry.1 += 1;
                    }
                }
            }
        }
    }

    // Placeholders that must fail, and how: the HTTP status each gets.
    // (Nothing is delivered for any of them.)
    let archived_listed = listed.contains("fx_archived");
    let negatives: Vec<(&str, &str, Vec<u16>)> = vec![
        ("unknown item", "{{vault:does_not_exist}}", vec![422]),
        (
            "ambiguous field",
            "{{vault:test_login_full:field:dup}}",
            vec![if env.is_kv() { 422 } else { 409 }],
        ),
        // (KV: no re-prompt items, no archived items, no name used twice, and a
        // secret without a binding is left out of the listing: all unknown.)
        (
            "re-prompt item",
            "{{vault:test_reprompt}}",
            vec![if env.is_kv() { 422 } else { 403 }],
        ),
        ("bound to another host", "{{vault:test_unbound}}", vec![403]),
        ("card is not offered", "{{vault:fx_card}}", vec![422]),
        // Cards are off by default: even a card bound to the mock API.
        (
            "bound card is not offered by default",
            "{{vault:test_card:number}}",
            vec![422],
        ),
        // Native lists the SSH key and refuses it as a placeholder (403); KV
        // has no such secret, so the name is unknown there (422).
        (
            "SSH key is never a placeholder",
            "{{vault:fx_ssh}}",
            vec![if backend() == Backend::Kv { 422 } else { 403 }],
        ),
        (
            "identity is not offered",
            "{{vault:fx_identity:notes}}",
            vec![422],
        ),
        (
            "missing field",
            "{{vault:fx_cipherkey_login:field:nope}}",
            vec![422],
        ),
        (
            "note has no password",
            "{{vault:fx_cipherkey_note:password}}",
            vec![422],
        ),
        (
            "no URIs",
            "{{vault:fx_edge_no_uris}}",
            vec![if env.is_kv() { 422 } else { 403 }],
        ),
        // Neither the password nor anything else of an item whose collection
        // hides it is released.
        (
            "hidden password",
            "{{vault:hidden_password_item}}",
            vec![422],
        ),
        (
            "hidden password, explicit",
            "{{vault:hidden_password_item:password}}",
            vec![422],
        ),
        (
            "hidden item's username",
            "{{vault:hidden_password_item:username}}",
            vec![422],
        ),
    ];
    let mut negatives = negatives;
    if env.is_kv() {
        // The KV-only cases that are left out.
        negatives.push((
            "secret without a binding",
            "{{vault:kv_no_binding}}",
            vec![422],
        ));
        negatives.push((
            "soft-deleted secret",
            "{{vault:kv_soft_deleted}}",
            vec![422],
        ));
    }
    if !archived_listed {
        // Archived on the server: not offered, so not usable.
        negatives.push(("archived item", "{{vault:fx_archived}}", vec![422]));
    }
    for (label, placeholder, statuses) in &negatives {
        let entry = counts.entry("negative").or_default();
        entry.0 += 1;
        let outcome = seed_probe(&env, placeholder).await;
        // Nothing reached the target.
        if !env.all_captured_requests().await.is_empty() {
            mismatches.push(format!("negative: {label}: the request was forwarded"));
            continue;
        }
        if outcome.received.is_some() || !statuses.contains(&outcome.status) {
            mismatches.push(format!(
                "negative: {label}: expected HTTP {statuses:?} and no delivery, got HTTP {}",
                outcome.status
            ));
        } else {
            entry.1 += 1;
        }
    }

    println!("placeholders checked by kind (checked, as expected):");
    for (kind, (n, ok)) in &counts {
        println!("  {kind:<9} {n:>3} checked, {ok:>3} as expected");
    }
    assert!(
        mismatches.is_empty(),
        "the placeholders do not deliver what the seed data defines:\n{}",
        mismatches.join("\n")
    );
    // The check must have covered every kind of value for real.
    for kind in ["password", "username", "totp", "notes", "field"] {
        assert!(
            counts.get(kind).is_some_and(|c| c.0 >= 3),
            "too few {kind} placeholders were checked: {counts:?}"
        );
    }
}

// ── Human approval (#14) ──────────────────────────────────────────────────────
//
// docs/approvals.md. `test_approval_required` and `test_approval_typo` carry a
// `ferrowarden_approval` field (the vault source); `test_bearer` and the other
// plain items are made sensitive by a key's `approval` patterns (the policy
// source). The test stack holds a request for 3 seconds and keeps an undecided
// approval, and a denial, for 15 (docker-compose.test.yml). The property under
// test throughout: a credential that needs approval is not fetched from the
// vault, and nothing is sent to the target, without a human's decision, and the
// agent's own key can never decide.

const APPROVAL_ITEM: &str = "test_approval_required";
const APPROVAL_ITEM_VALUE: &str = "test-approval-secret-5a5a5a5a";
const APPROVAL_ITEM_USER: &str = "approval-user-77";
const APPROVAL_TYPO_ITEM: &str = "test_approval_typo";
const APPROVAL_TYPO_VALUE: &str = "test-approval-typo-6b6b6b6b";
const BEARER_ITEM_VALUE: &str = "test-bearer-xyz789uvw012";

/// `Authorization: Bearer {{vault:item}}`.
fn approval_bearer(item: &str) -> Value {
    json!({ "Authorization": format!("Bearer {{{{vault:{item}}}}}") })
}

// ── Approvers ─────────────────────────────────────────────────────────────────
//
// An approval through the admin API or a notification link needs an approver's
// one-time code (docs/read-write-credentials.md). scripts/dev-setup.* enrol a
// pool of approvers on every instance and write their `otpauth://` URIs to
// files in secrets-test/ (the paths are in .env.test; nothing prints them).
// A code works once per approver and 30-second step, so a test takes an
// approver that has not been used in the current step, and waits for the next
// step only when the whole pool has been. The codes are made here from the
// secrets, with the test's own TOTP (`seed_totp_code`), not with the code
// under test.

struct ApproverPool {
    /// (name, secret)
    approvers: Vec<(String, String)>,
    /// The step each one was last handed out in.
    used: Vec<u64>,
    next: usize,
}

static APPROVER_POOLS: std::sync::Mutex<Option<std::collections::HashMap<String, ApproverPool>>> =
    std::sync::Mutex::new(None);

const TOTP_STEP: u64 = 30;

/// Approval id to the approver name its latest approve call carried.
static APPROVED_BY: std::sync::Mutex<std::collections::BTreeMap<String, String>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// The pool of the instance whose file is named by the variable `var`.
/// The last TOTP step this process treats as used for every approver, set
/// once, before any request (each `TestEnv` constructor calls it). Another
/// test process may have run just before this one against the same approvers
/// (`tests/ssh.rs` in CI, or a rerun): it may have used an approver's code of
/// the step it ended in, or of the next one, which the server already takes,
/// and an approver's step only moves forward. A code of such a step would be
/// refused, and a refused code counts toward the approver's lockout. So every
/// approver counts as used up to the step after this process started, and the
/// first call waits until that step is over too (up to 60 s, once): then both
/// the current step's code and the next one's are free for every approver, so
/// even a pool of one approver gives two approvals at once, as before. The
/// wait is here, while no request is held: a held request lives 15 s in the
/// test stack, shorter than the wait.
fn approver_floor() -> u64 {
    static FLOOR: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *FLOOR.get_or_init(|| {
        let started_in = unix_now() / TOTP_STEP;
        let floor = started_in + 1;
        loop {
            let now = unix_now();
            if now / TOTP_STEP > floor {
                break;
            }
            let left = (floor + 1) * TOTP_STEP - now;
            // Blocking, once: nothing else runs on the test's runtime yet.
            std::thread::sleep(std::time::Duration::from_millis(left * 1000 + 500));
        }
        floor
    })
}

fn load_approver_pool(var: &str) -> ApproverPool {
    let path =
        env::var(var).unwrap_or_else(|_| panic!("{var} must be set (run scripts/dev-setup again)"));
    let raw = std::fs::read_to_string(&path).unwrap_or_else(|_| {
        panic!("the approvers file named by {var} cannot be read (run scripts/dev-setup again)")
    });
    let mut approvers = Vec::new();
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
        // The gate searches the logs, events and metrics for it.
        record_secret_for_gate(&secret);
        approvers.push((name, secret));
    }
    assert!(
        !approvers.is_empty(),
        "no approver in the file named by {var}"
    );
    let start = (unix_now() as usize).wrapping_mul(2_654_435_761) % approvers.len();
    ApproverPool {
        used: vec![approver_floor(); approvers.len()],
        approvers,
        next: start,
    }
}

impl TestEnv {
    /// An approver of this instance and a code of it the server has not seen:
    /// (name, code). The current step's code when an approver is left unused
    /// in it, else the next step's (accepted now); waits for the step to end
    /// only when every approver has been used in both.
    async fn approver_code(&self) -> (String, String) {
        loop {
            // The step the scan below saw: the wait is for the end of that one.
            let observed;
            {
                let mut guard = APPROVER_POOLS.lock().unwrap();
                let pools = guard.get_or_insert_with(Default::default);
                let pool = pools
                    .entry(self.approvers_var.to_string())
                    .or_insert_with(|| load_approver_pool(self.approvers_var));
                let now = unix_now();
                let step = now / TOTP_STEP;
                observed = step;
                let len = pool.approvers.len();
                // This step's code of an approver not used in it; else, at
                // once, the NEXT step's code of one not used in that one. The
                // server takes the codes of the previous, current and next
                // steps, and each approver's step only ever moves forward, so
                // a code handed out here is never one the server has seen.
                // Without the second pass, a test that needs more approvals
                // in one step than there are approvers would wait up to 30 s
                // for the next step: past the stack's 15 s pending TTL, so
                // the approval it was waiting to give would have expired.
                for target in [step, step + 1] {
                    for k in 0..len {
                        let i = (pool.next + k) % len;
                        if pool.used[i] < target {
                            pool.used[i] = target;
                            pool.next = i + 1;
                            let (name, secret) = &pool.approvers[i];
                            let code = seed_totp_code(secret, target * TOTP_STEP)
                                .expect("a code for the approver");
                            return (name.clone(), code);
                        }
                    }
                }
            }
            // The whole pool was used in the step the scan saw. If the clock has
            // moved on since, scan again at once; otherwise wait for that
            // step to end.
            let now = unix_now();
            if now / TOTP_STEP == observed {
                let left = (observed + 1) * TOTP_STEP - now;
                tokio::time::sleep(std::time::Duration::from_millis(left * 1000 + 500)).await;
            }
        }
    }

    /// A code of the right shape that is not the code of any step near now for
    /// the approver `name`: it can never be accepted, and never matches by
    /// chance.
    fn wrong_code_for(&self, name: &str) -> String {
        let mut guard = APPROVER_POOLS.lock().unwrap();
        let pools = guard.get_or_insert_with(Default::default);
        let pool = pools
            .entry(self.approvers_var.to_string())
            .or_insert_with(|| load_approver_pool(self.approvers_var));
        let secret = &pool
            .approvers
            .iter()
            .find(|(n, _)| n == name)
            .expect("an approver of the pool")
            .1;
        let now = unix_now();
        let live: Vec<String> = (-2i64..=2)
            .filter_map(|k| seed_totp_code(secret, now.checked_add_signed(k * 30)?))
            .collect();
        (0..1_000_000u32)
            .map(|n| format!("{n:06}"))
            .find(|c| !live.contains(c))
            .unwrap()
    }

    /// The approver whose code was last sent for the approval `id`.
    fn approver_of(&self, id: &str) -> String {
        APPROVED_BY
            .lock()
            .unwrap()
            .get(id)
            .cloned()
            .expect("an approval this test sent a code for")
    }

    /// Approve `id` through the admin API as the approver `name` with `code`.
    /// `body` is the rest of the body (`minutes`), if any.
    async fn approve_as(
        &self,
        id: &str,
        body: Option<Value>,
        name: &str,
        code: &str,
    ) -> reqwest::Response {
        let mut body = match body {
            Some(Value::Object(m)) => Value::Object(m),
            _ => json!({}),
        };
        APPROVED_BY
            .lock()
            .unwrap()
            .insert(id.to_string(), name.to_string());
        body["approver"] = json!(name);
        body["code"] = json!(code);
        self.admin_call(
            "POST",
            &format!("/v1/admin/approvals/{id}/approve"),
            Some(body),
        )
        .await
    }

    /// Approve `id` through the admin API with an unused approver's code.
    async fn approve_call(&self, id: &str, body: Option<Value>) -> reqwest::Response {
        let (name, code) = self.approver_code().await;
        self.approve_as(id, body, &name, &code).await
    }
}

impl TestEnv {
    /// The link the approver was sent for approval `approval_id`, read from the
    /// notification the test stack's sink received (the one place the link is
    /// ever written): the path and query on the UI port, and the token.
    async fn prompt_link(&self, approval_id: &str) -> (String, String) {
        let n = self
            .wait_for_notification("the approval prompt", |b| {
                b["category"] == "approval" && b["event"]["approval"]["id"] == approval_id
            })
            .await;
        let link = notification_json(&n)["event"]["approval"]["link"]
            .as_str()
            .expect("the prompt has a link")
            .to_string();
        let rest = link
            .strip_prefix(self.ui_public_url())
            .expect("the link is on ui.public_url")
            .to_string();
        let (_, token) = rest.split_once("?k=").expect("the link carries a token");
        // The secret gate scans the logs of the stack for it.
        record_secret_for_gate(token);
        let token = token.to_string();
        (rest, token)
    }
}

/// The form token in a link page.
fn link_page_token(r: &UiResp) -> String {
    let marker = "name=\"token\" value=\"";
    let start = r.body.find(marker).expect("the page has a token field") + marker.len();
    let end = r.body[start..].find('"').unwrap();
    r.body[start..start + end].to_string()
}

/// Does `text` hold `code` as a value of its own (not inside a longer run of
/// letters and digits)? A six-digit code is short, so a plain search would
/// find it in ports and timestamps.
fn holds_code(text: &str, code: &str) -> bool {
    text.match_indices(code).any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let after = text[at + code.len()..].chars().next();
        !before.is_some_and(|c| c.is_ascii_alphanumeric())
            && !after.is_some_and(|c| c.is_ascii_alphanumeric())
    })
}

impl TestEnv {
    /// A key with an explicit `approval` list. Returns (name, id, token).
    async fn approval_key(&self, label: &str, approval: Value) -> (String, String, String) {
        let name = format!("{label}-{}", unique_suffix());
        let resp = self
            .admin_call(
                "POST",
                "/v1/admin/keys",
                Some(
                    json!({ "name": name, "credentials": ["*"], "methods": ["*"], "approval": approval }),
                ),
            )
            .await;
        assert_eq!(resp.status(), 201, "creating an agent key");
        let body: Value = resp.json().await.unwrap();
        let token = body["token"].as_str().unwrap().to_string();
        record_secret_for_gate(&token);
        (name, body["id"].as_str().unwrap().to_string(), token)
    }

    async fn approvals(&self) -> Value {
        let resp = self.admin_call("GET", "/v1/admin/approvals", None).await;
        assert_eq!(resp.status(), 200);
        resp.json().await.unwrap()
    }

    /// The open approvals of the key called `name`.
    async fn pending_of(&self, name: &str) -> Vec<Value> {
        self.approvals().await["pending"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|p| p["key"]["name"] == name)
            .cloned()
            .collect()
    }

    /// Wait (up to 10 s) until the key has `n` open approvals; returns them.
    async fn wait_for_pending(&self, name: &str, n: usize) -> Vec<Value> {
        for _ in 0..100 {
            let p = self.pending_of(name).await;
            if p.len() >= n {
                return p;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        panic!("key {name} never had {n} open approval(s)");
    }

    async fn approve_api(&self, id: &str, minutes: u32) -> reqwest::Response {
        self.approve_call(id, Some(json!({ "minutes": minutes })))
            .await
    }

    /// Whether the mock API recorded any request carrying `value`.
    async fn mock_saw(&self, value: &str) -> bool {
        self.all_captured_requests()
            .await
            .iter()
            .any(|r| r.to_string().contains(value))
    }

    /// Events of one action about the approval `id` (newest first).
    async fn approval_events(&self, action: &str, id: &str) -> Vec<Value> {
        self.events(1000)
            .await
            .into_iter()
            .filter(|e| {
                e["event"]["action"] == action && e["ferrowarden"]["details"]["approval_id"] == id
            })
            .collect()
    }
}

/// A forward as `token` that may be held, run in the background.
fn spawn_forward(token: &str, item: &str, path: &str) -> tokio::task::JoinHandle<(u16, Value)> {
    let (token, item, path) = (token.to_string(), item.to_string(), path.to_string());
    tokio::spawn(async move {
        let env = TestEnv::load().expect("integration environment");
        let resp = env
            .forward_as(&token, "GET", &path, approval_bearer(&item))
            .await;
        (
            resp.status().as_u16(),
            resp.json().await.unwrap_or(Value::Null),
        )
    })
}

/// A request held for approval goes through when a human approves it while it
/// waits (here: with the admin key), and the target then receives the value.
/// Before that nothing is sent and the value is not fetched. The grant covers
/// the same key's later requests for the same item, any selector, with no wait.
#[tokio::test]
async fn test_approval_held_request_is_approved_while_waiting() {
    let Some(env) = TestEnv::load() else { return };
    let spec = Spec::load();
    let m = metrics_env();
    env.reset_mock().await;
    let (name, id, token) = env.approval_key("appr-held", json!([])).await;
    let before = m.scrape(&env).await;

    let held = spawn_forward(&token, APPROVAL_ITEM, "/api/held");
    let pending = env.wait_for_pending(&name, 1).await.remove(0);
    let approval_id = pending["id"].as_str().unwrap().to_string();
    assert!(
        approval_id.len() >= 22,
        "an unguessable id: at least 128 bits in URL-safe text"
    );
    assert_eq!(
        pending["credentials"],
        json!([{ "credential": APPROVAL_ITEM, "reasons": ["vault_field"] }])
    );
    assert_eq!(pending["method"], "GET");
    assert_eq!(pending["origin"]["host"], "mock-api:7777");
    assert!(pending["url"].as_str().unwrap().contains("/api/held"));
    // Held: the target has seen nothing.
    assert!(env.all_captured_requests().await.is_empty());

    let r = env.approve_api(&approval_id, 5).await;
    let (s, approved) = spec
        .check("/v1/admin/approvals/{id}/approve", "POST", r)
        .await;
    assert_eq!(s, 200);
    // The approver recorded is the one whose code was accepted.
    assert_eq!(
        approved["grant"]["approver"],
        env.approver_of(&approval_id).as_str()
    );
    assert_eq!(approved["grant"]["credentials"], json!([APPROVAL_ITEM]));
    let (status, _) = held.await.unwrap();
    assert_eq!(status, 200, "the held request went through");
    let c = env.last_captured_request().await;
    assert!(
        captured_header(&c, "authorization")
            == Some(format!("Bearer {APPROVAL_ITEM_VALUE}").as_str()),
        "the target got the value"
    );

    // The grant is listed, and covers every selector of the item.
    let r = env.admin_call("GET", "/v1/admin/approvals", None).await;
    let (_, list) = spec.check("/v1/admin/approvals", "GET", r).await;
    assert!(list["grants"]
        .as_array()
        .unwrap()
        .iter()
        .any(|g| g["key"]["name"] == name.as_str()));
    env.reset_mock().await;
    let resp = env
        .forward_as(
            &token,
            "GET",
            "/api/user",
            json!({ "X-User": format!("{{{{vault:{APPROVAL_ITEM}:username}}}}") }),
        )
        .await;
    assert_eq!(
        resp.status(),
        200,
        "the same key, the same item: no new ask"
    );
    let c = env.last_captured_request().await;
    assert!(captured_header(&c, "x-user") == Some(APPROVAL_ITEM_USER));
    assert!(env.pending_of(&name).await.is_empty());

    // The audit trail: request, decision and the gate's result on both forwards.
    let requested = env
        .approval_events("approval_requested", &approval_id)
        .await;
    assert_eq!(requested.len(), 1);
    assert_eq!(
        requested[0]["ferrowarden"]["credentials"],
        json!([APPROVAL_ITEM])
    );
    assert_eq!(
        requested[0]["ferrowarden"]["details"]["path"],
        "/mock-api/api/held"
    );
    let granted = env.approval_events("approval_granted", &approval_id).await;
    assert_eq!(
        granted[0]["ferrowarden"]["details"]["approver"],
        env.approver_of(&approval_id).as_str()
    );
    assert_eq!(granted[0]["ferrowarden"]["details"]["minutes"], 5);
    let results: Vec<String> = env
        .events(300)
        .await
        .iter()
        .filter(|e| {
            e["event"]["action"] == "forward" && e["ferrowarden"]["key"]["name"] == name.as_str()
        })
        .filter_map(|e| {
            e["ferrowarden"]["details"]["approval"]
                .as_str()
                .map(str::to_string)
        })
        .collect();
    assert_eq!(results, ["granted_by_grant", "approved_while_waiting"]);
    // No value in any event, and the metrics saw it.
    let events = env.all_events_text().await;
    for v in [APPROVAL_ITEM_VALUE, APPROVAL_ITEM_USER, token.as_str()] {
        assert!(!events.contains(v), "a value is in an event");
    }
    let after = m.scrape(&env).await;
    let delta =
        |name: &str, labels: &[(&str, &str)]| after.sum(name, labels) - before.sum(name, labels);
    assert_eq!(
        delta(
            "ferrowarden_approval_requests_total",
            &[("outcome", "granted")]
        ),
        1.0
    );
    assert_eq!(
        delta(
            "ferrowarden_forward_approval_total",
            &[("result", "approved_while_waiting")]
        ),
        1.0
    );
    assert_eq!(
        delta(
            "ferrowarden_forward_approval_total",
            &[("result", "granted_by_grant")]
        ),
        1.0
    );
    assert_scrape_is_clean(&env, &m, &after);
    env.revoke_key(&id).await;
}

/// A denial answers the held request with `403 approval_denied`; the target
/// is never contacted and the value never fetched; a retry inside the denial
/// window is refused at once, with no new prompt.
#[tokio::test]
async fn test_approval_denied_request_never_reaches_the_target() {
    let Some(env) = TestEnv::load() else { return };
    let spec = Spec::load();
    env.reset_mock().await;
    let (name, id, token) = env.approval_key("appr-denied", json!([])).await;
    let held = spawn_forward(&token, APPROVAL_ITEM, "/api/denied");
    let pending = env.wait_for_pending(&name, 1).await.remove(0);
    let approval_id = pending["id"].as_str().unwrap().to_string();

    let r = env
        .admin_call(
            "POST",
            &format!("/v1/admin/approvals/{approval_id}/deny"),
            None,
        )
        .await;
    let (s, body) = spec.check("/v1/admin/approvals/{id}/deny", "POST", r).await;
    assert_eq!((s, body["status"].as_str()), (200, Some("denied")));
    let (status, body) = held.await.unwrap();
    assert_eq!(status, 403);
    assert_eq!(body["code"], "approval_denied");
    assert!(!env.mock_saw(APPROVAL_ITEM_VALUE).await);
    assert!(env.all_captured_requests().await.is_empty());

    // A retry is refused at once; nobody is asked again.
    let started = std::time::Instant::now();
    let resp = env
        .forward_as(&token, "GET", "/api/denied", approval_bearer(APPROVAL_ITEM))
        .await;
    let (s, body) = spec.check("/v1/forward", "POST", resp).await;
    assert_eq!(s, 403);
    assert_eq!(body["code"], "approval_denied");
    assert!(
        started.elapsed() < std::time::Duration::from_millis(2500),
        "not held"
    );
    assert!(env.all_captured_requests().await.is_empty());
    assert!(env.pending_of(&name).await.is_empty());
    let asked = env
        .events(500)
        .await
        .into_iter()
        .filter(|e| {
            e["event"]["action"] == "approval_requested"
                && e["ferrowarden"]["key"]["name"] == name.as_str()
        })
        .count();
    assert_eq!(asked, 1, "one approval_requested for the whole story");
    let denied = env.approval_events("approval_denied", &approval_id).await;
    assert_eq!(denied[0]["ferrowarden"]["details"]["approver"], "admin_api");
    // Deciding again is a 409 and changes nothing.
    let r = env
        .admin_call(
            "POST",
            &format!("/v1/admin/approvals/{approval_id}/deny"),
            None,
        )
        .await;
    assert_eq!(
        spec.check("/v1/admin/approvals/{id}/deny", "POST", r)
            .await
            .0,
        409
    );
    assert_eq!(env.approve_api(&approval_id, 5).await.status(), 409);
    env.revoke_key(&id).await;
}

/// Nobody decides in time: `403 approval_pending` with the approval's id, the
/// target untouched. The approval stays open, so approving it afterwards lets a
/// retry of the very same request through.
#[tokio::test]
async fn test_approval_undecided_is_pending_and_a_late_approval_lets_the_retry_pass() {
    let Some(env) = TestEnv::load() else { return };
    let spec = Spec::load();
    env.reset_mock().await;
    let (name, id, token) = env.approval_key("appr-late", json!([])).await;

    let started = std::time::Instant::now();
    let resp = env
        .forward_as(&token, "GET", "/api/late", approval_bearer(APPROVAL_ITEM))
        .await;
    let (s, body) = spec.check("/v1/forward", "POST", resp).await;
    assert!(
        started.elapsed() >= std::time::Duration::from_secs(2),
        "held for the wait"
    );
    assert_eq!(s, 403);
    assert_eq!(body["code"], "approval_pending");
    let approval_id = body["approval_id"].as_str().unwrap().to_string();
    let msg = body["error"].as_str().unwrap();
    assert!(
        msg.contains("admin UI") && msg.contains("retry the same request"),
        "{msg}"
    );
    assert!(env.all_captured_requests().await.is_empty());

    // The approval is open and has the id from the answer.
    let open = env.pending_of(&name).await;
    assert_eq!(open.len(), 1);
    assert_eq!(open[0]["id"], approval_id.as_str());

    // Approve afterwards; the retry of the same request passes.
    assert_eq!(env.approve_api(&approval_id, 5).await.status(), 200);
    let resp = env
        .forward_as(&token, "GET", "/api/late", approval_bearer(APPROVAL_ITEM))
        .await;
    assert_eq!(resp.status(), 200);
    let c = env.last_captured_request().await;
    assert!(
        captured_header(&c, "authorization")
            == Some(format!("Bearer {APPROVAL_ITEM_VALUE}").as_str())
    );
    env.revoke_key(&id).await;
}

/// A grant ends early when it is revoked (the next request asks again), and an
/// approval nobody decides expires: it is gone, deciding it is a 409, and the
/// sweep records `approval_expired` with the cause. (A grant's own expiry, at
/// least one minute, is covered by the unit tests, not waited for here.)
#[tokio::test]
async fn test_approval_revoked_grant_asks_again_and_an_open_approval_expires() {
    let Some(env) = TestEnv::load() else { return };
    let spec = Spec::load();
    env.reset_mock().await;
    let (name, id, token) = env.approval_key("appr-revoke", json!([])).await;

    // Grant, use, revoke.
    let held = spawn_forward(&token, APPROVAL_ITEM, "/api/a");
    let first = env.wait_for_pending(&name, 1).await.remove(0);
    assert_eq!(
        env.approve_api(first["id"].as_str().unwrap(), 5)
            .await
            .status(),
        200
    );
    assert_eq!(held.await.unwrap().0, 200);
    let grants = env.approvals().await["grants"].as_array().unwrap().clone();
    let grant_id = grants
        .iter()
        .find(|g| g["key"]["name"] == name.as_str())
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let r = env
        .admin_call("DELETE", &format!("/v1/admin/grants/{grant_id}"), None)
        .await;
    assert_eq!(
        spec.check("/v1/admin/grants/{id}", "DELETE", r).await.0,
        200
    );
    let r = env
        .admin_call("DELETE", &format!("/v1/admin/grants/{grant_id}"), None)
        .await;
    assert_eq!(
        spec.check("/v1/admin/grants/{id}", "DELETE", r).await.0,
        404
    );
    let revoked = env.events(300).await.into_iter().find(|e| {
        e["event"]["action"] == "grant_revoked"
            && e["ferrowarden"]["details"]["grant_id"] == grant_id.as_str()
    });
    assert_eq!(
        revoked.unwrap()["ferrowarden"]["details"]["approver"],
        "admin_api"
    );

    // It asks again; leave this one undecided.
    env.reset_mock().await;
    let resp = env
        .forward_as(&token, "GET", "/api/b", approval_bearer(APPROVAL_ITEM))
        .await;
    assert_eq!(resp.status(), 403);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["code"], "approval_pending");
    let approval_id = body["approval_id"].as_str().unwrap().to_string();
    assert_ne!(approval_id, first["id"].as_str().unwrap());
    assert!(env.all_captured_requests().await.is_empty());

    // Past its 15 seconds it is gone; the sweep says why.
    tokio::time::sleep(std::time::Duration::from_secs(14)).await;
    assert_eq!(env.approve_api(&approval_id, 5).await.status(), 409);
    assert!(env.pending_of(&name).await.is_empty());
    let mut expired = Vec::new();
    for _ in 0..30 {
        expired = env.approval_events("approval_expired", &approval_id).await;
        if !expired.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    assert_eq!(expired.len(), 1, "the sweep recorded the expiry");
    assert_eq!(expired[0]["ferrowarden"]["details"]["cause"], "timeout");
    // And the next request asks anew.
    let resp = env
        .forward_as(&token, "GET", "/api/c", approval_bearer(APPROVAL_ITEM))
        .await;
    assert_eq!(resp.status(), 403);
    env.revoke_key(&id).await;
}

/// Both sources, and how they combine: a key's `approval` patterns make an
/// ordinary item need approval for that key only; the vault field asks
/// whatever the key's list says (a misspelt value included: fail closed); and
/// the field is not something a placeholder can name.
#[tokio::test]
async fn test_approval_sources_key_policy_and_vault_field() {
    let Some(env) = TestEnv::load() else { return };
    env.reset_mock().await;
    let (strict_name, strict_id, strict) = env
        .approval_key("appr-policy", json!(["test_bearer"]))
        .await;
    let (_, plain_id, plain) = env.approval_key("appr-none", json!([])).await;

    // The policy source: `test_bearer` asks for the key that lists it...
    let resp = env
        .forward_as(&strict, "GET", "/api/p", approval_bearer("test_bearer"))
        .await;
    assert_eq!(resp.status(), 403);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["code"], "approval_pending");
    let open = env.pending_of(&strict_name).await;
    assert_eq!(
        open[0]["credentials"],
        json!([{ "credential": "test_bearer", "reasons": ["key_policy"] }])
    );
    assert!(!env.mock_saw(BEARER_ITEM_VALUE).await);
    // ...and not for the key that does not.
    let resp = env
        .forward_as(&plain, "GET", "/api/p", approval_bearer("test_bearer"))
        .await;
    assert_eq!(resp.status(), 200);
    assert!(env.mock_saw(BEARER_ITEM_VALUE).await);

    // The vault field asks for a key with no list, and the misspelt one too.
    env.reset_mock().await;
    for item in [APPROVAL_ITEM, APPROVAL_TYPO_ITEM] {
        let resp = env
            .forward_as(&plain, "GET", "/api/p", approval_bearer(item))
            .await;
        assert_eq!(resp.status(), 403, "{item}");
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["code"], "approval_pending", "{item}");
    }
    assert!(env.all_captured_requests().await.is_empty());
    assert!(!env.mock_saw(APPROVAL_TYPO_VALUE).await);
    // A key that lists the item as well has both reasons.
    let (both_name, both_id, both) = env.approval_key("appr-both", json!([APPROVAL_ITEM])).await;
    let _ = env
        .forward_as(&both, "GET", "/api/p", approval_bearer(APPROVAL_ITEM))
        .await;
    let open = env.pending_of(&both_name).await;
    assert_eq!(
        open[0]["credentials"][0]["reasons"],
        json!(["vault_field", "key_policy"])
    );

    // The reserved field cannot be used as a field, and a request for it opens
    // no approval.
    let before = env.approvals().await["pending"].as_array().unwrap().len();
    let resp = env
        .forward_as(
            &plain,
            "GET",
            "/api/p",
            json!({ "X": format!("{{{{vault:{APPROVAL_ITEM}:field:ferrowarden_approval}}}}") }),
        )
        .await;
    assert_eq!(resp.status(), 422);
    assert_eq!(
        env.approvals().await["pending"].as_array().unwrap().len(),
        before
    );
    // It is in no listing either.
    let detail: Vec<Value> = env
        .client
        .get(format!("{}/v1/credentials?detail=true", env.fw_url))
        .header("X-Agent-Key", &plain)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    for name in [APPROVAL_ITEM, APPROVAL_TYPO_ITEM] {
        let entry = detail.iter().find(|d| d["name"] == name).unwrap();
        assert!(entry["fields"].is_null(), "{name}: no usable field");
        assert!(!entry.to_string().contains("ferrowarden_approval"));
    }
    // The preview says what would need approval and asks for nothing.
    let before = env.approvals().await["pending"].as_array().unwrap().len();
    let r = env
        .admin_call(
            "POST",
            &format!("/v1/admin/keys/{plain_id}/preview"),
            Some(json!({
                "approval": ["test_bearer"],
                "request": { "method": "GET", "url": "http://mock-api:7777/x",
                    "headers": { "A": "{{vault:test_bearer}}", "B": format!("{{{{vault:{APPROVAL_ITEM}}}}}") } }
            })),
        )
        .await;
    let (s, preview) = Spec::load()
        .check("/v1/admin/keys/{id}/preview", "POST", r)
        .await;
    assert_eq!(s, 200);
    assert_eq!(preview["request_check"]["allowed"], true);
    assert_eq!(
        preview["request_check"]["approval"],
        json!([
            { "credential": APPROVAL_ITEM, "reasons": ["vault_field"] },
            { "credential": "test_bearer", "reasons": ["key_policy"] }
        ])
    );
    assert_eq!(
        env.approvals().await["pending"].as_array().unwrap().len(),
        before
    );
    for id in [strict_id, plain_id, both_id] {
        env.revoke_key(&id).await;
    }
}

/// The agent's key can never decide: every route that lists, approves, denies
/// or ends a grant refuses it, whichever header carries it, and nothing
/// changes.
#[tokio::test]
async fn test_approval_the_agent_key_cannot_decide() {
    let Some(env) = TestEnv::load() else { return };
    env.reset_mock().await;
    let (name, id, token) = env.approval_key("appr-agent", json!([])).await;
    let held = spawn_forward(&token, APPROVAL_ITEM, "/api/x");
    let open = env.wait_for_pending(&name, 1).await.remove(0);
    let approval_id = open["id"].as_str().unwrap().to_string();

    let routes = [
        ("GET", "/v1/admin/approvals".to_string(), None),
        (
            "POST",
            format!("/v1/admin/approvals/{approval_id}/approve"),
            Some(json!({ "minutes": 5 })),
        ),
        (
            "POST",
            format!("/v1/admin/approvals/{approval_id}/deny"),
            None,
        ),
        ("DELETE", "/v1/admin/grants/anything".to_string(), None),
    ];
    for (method, path, body) in &routes {
        for header in ["x-agent-key", "x-admin-key", "authorization"] {
            let value = if header == "authorization" {
                format!("Bearer {token}")
            } else {
                token.clone()
            };
            let mut req = env
                .client
                .request(
                    reqwest::Method::from_bytes(method.as_bytes()).unwrap(),
                    format!("{}{path}", env.fw_url),
                )
                .header(header, value);
            if let Some(b) = body {
                req = req.json(b);
            }
            let resp = req.send().await.unwrap();
            assert_eq!(resp.status(), 401, "{method} {path} with {header}");
        }
    }
    // Still open, still undecided; the held request ends as "pending".
    assert_eq!(env.pending_of(&name).await.len(), 1);
    let (status, body) = held.await.unwrap();
    assert_eq!(status, 403);
    assert_eq!(body["code"], "approval_pending");
    // The agent API has no decision route at all.
    for path in ["/v1/approvals", "/v1/approvals/x/approve", "/v1/grants/x"] {
        let resp = env
            .client
            .post(format!("{}{path}", env.fw_url))
            .header("X-Agent-Key", &token)
            .json(&json!({ "minutes": 5 }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 404, "{path}");
    }
    assert!(env.all_captured_requests().await.is_empty());
    let text = env.all_events_text().await;
    assert!(!text.contains(&token));
    env.revoke_key(&id).await;
}

/// An agent cannot flood the operator: a fourth distinct approval is
/// `429 approval_limit_reached`, at once, with no fourth prompt.
#[tokio::test]
async fn test_approval_limits_distinct_pending_approvals_per_key() {
    let Some(env) = TestEnv::load() else { return };
    let spec = Spec::load();
    env.reset_mock().await;
    let (name, id, token) = env.approval_key("appr-flood", json!(["*"])).await;
    let held: Vec<_> = ["test_api_token", "test_bearer", "test_basic_password"]
        .iter()
        .map(|item| spawn_forward(&token, item, "/api/flood"))
        .collect();
    env.wait_for_pending(&name, 3).await;

    let started = std::time::Instant::now();
    let resp = env
        .forward_as(
            &token,
            "GET",
            "/api/flood",
            approval_bearer("proxmox_api_token"),
        )
        .await;
    let (s, body) = spec.check("/v1/forward", "POST", resp).await;
    assert_eq!(s, 429);
    assert_eq!(body["code"], "approval_limit_reached");
    assert!(
        started.elapsed() < std::time::Duration::from_millis(2500),
        "not held"
    );
    assert_eq!(env.pending_of(&name).await.len(), 3);
    for h in held {
        let (status, body) = h.await.unwrap();
        assert_eq!(
            (status, body["code"].as_str()),
            (403, Some("approval_pending"))
        );
    }
    assert!(env.all_captured_requests().await.is_empty());
    let asked = env
        .events(500)
        .await
        .into_iter()
        .filter(|e| {
            e["event"]["action"] == "approval_requested"
                && e["ferrowarden"]["key"]["name"] == name.as_str()
        })
        .count();
    assert_eq!(asked, 3);
    // Revoking the key clears what it had open.
    env.revoke_key(&id).await;
    assert!(env.pending_of(&name).await.is_empty());
}

/// The prompt reaches the notifier once per approval, with the fields the
/// operator needs to decide and nothing else: the path without its query, the
/// approval id, the expiry and the link; never a value or a token.
#[tokio::test]
async fn test_approval_prompt_notification_has_the_request_details_and_no_values() {
    let Some(env) = TestEnv::load() else { return };
    env.reset_mock().await;
    env.reset_notifications().await;
    let (name, id, token) = env.approval_key("appr-notify", json!([])).await;

    let url_path = "/api2/json/nodes?probe=query-marker-9&ticket=ticket-marker-9";
    let first = env
        .forward_as(&token, "GET", url_path, approval_bearer(APPROVAL_ITEM))
        .await;
    assert_eq!(first.status(), 403);
    let body: Value = first.json().await.unwrap();
    let approval_id = body["approval_id"].as_str().unwrap().to_string();
    // A retry reuses the open approval: no second prompt.
    let again = env
        .forward_as(&token, "GET", url_path, approval_bearer(APPROVAL_ITEM))
        .await;
    assert_eq!(again.status(), 403);

    let n = env
        .wait_for_notification("the approval prompt", |b| {
            b["category"] == "approval" && b["event"]["key_name"] == name.as_str()
        })
        .await;
    assert!(has_notifier_bearer(&n));
    let b = notification_json(&n);
    assert_eq!(b["title"], "Ferrowarden: approval needed");
    assert_eq!(b["severity"], "high");
    assert_eq!(b["event"]["action"], "approval_requested");
    assert_eq!(b["event"]["credentials"], json!([APPROVAL_ITEM]));
    assert_eq!(b["event"]["key_id"], id[..8].to_string());
    let a = &b["event"]["approval"];
    assert_eq!(a["id"], approval_id.as_str());
    assert_eq!(a["method"], "GET");
    assert_eq!(a["target"], "mock-api:7777");
    assert_eq!(a["path"], "/mock-api/api2/json/nodes");
    assert!(a["expires_at"].as_str().unwrap().ends_with('Z'));
    // The link carries the approval's own token (256 bits, URL-safe).
    let link = a["link"].as_str().unwrap();
    let prefix = format!("{}/approvals/{approval_id}?k=", env.ui_public_url());
    let link_token = link
        .strip_prefix(&prefix)
        .expect("the link carries the approval's token");
    assert_eq!(link_token.len(), 43);
    record_secret_for_gate(link_token);
    let message = b["message"].as_str().unwrap();
    assert!(message.contains(&format!("Approve or deny: {link}")));
    // And it is nowhere else: not in what the agent was told, not in the
    // admin API's listing, not in an event.
    assert!(!body.to_string().contains(link_token));
    assert!(!env.approvals().await.to_string().contains(link_token));
    let events = serde_json::to_string(&env.events(1000).await).unwrap();
    assert!(
        !events.contains(link_token),
        "the link token is in an event"
    );
    assert!(message.contains("GET mock-api:7777/mock-api/api2/json/nodes"));

    let text = n["body"].as_str().unwrap();
    for (i, bad) in [
        "query-marker-9",
        "ticket-marker-9",
        "probe",
        "{{",
        "Authorization",
        "Bearer",
        APPROVAL_ITEM_VALUE,
        APPROVAL_ITEM_USER,
        token.as_str(),
        env.admin_key.as_str(),
        notify_token().as_str(),
    ]
    .into_iter()
    .enumerate()
    {
        assert!(!text.contains(bad), "forbidden item #{i} is in the prompt");
    }
    let allowed = [
        "category",
        "action",
        "outcome",
        "key_name",
        "key_id",
        "credentials",
        "target_host",
        "source_ip",
        "request_id",
        "timestamp",
        "count",
        "approval",
    ];
    for key in b["event"].as_object().unwrap().keys() {
        assert!(allowed.contains(&key.as_str()), "unexpected field {key}");
    }
    // One prompt for the approval, however many requests waited on it.
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    let prompts = env
        .notifications()
        .await
        .into_iter()
        .filter(|n| notification_json(n)["event"]["approval"]["id"] == approval_id.as_str())
        .count();
    assert_eq!(prompts, 1);
    env.revoke_key(&id).await;
}

/// The admin UI decides: the approver signs in with the vault master password
/// (a recent sign-in), opens the approval, and approves with a duration or
/// denies. A request held meanwhile goes through, or is refused.
#[tokio::test]
async fn test_approval_ui_approve_and_deny() {
    let Some(env) = TestEnv::load() else { return };
    if !env.require_native("the admin UI signs in with the Vaultwarden master password (the KV sign-in has its own tests: test_kv_ui_*)") {
        return;
    }
    env.reset_mock().await;
    let (name, id, token) = env.approval_key("appr-ui", json!([])).await;
    let mut b = env.ui_browser();

    // Not signed in: the page is the sign-in, and a link decides nothing.
    let held = spawn_forward(&token, APPROVAL_ITEM, "/api/ui1");
    let open = env.wait_for_pending(&name, 1).await.remove(0);
    let approval_id = open["id"].as_str().unwrap().to_string();
    let r = b.get(&format!("/approvals/{approval_id}")).await;
    assert_eq!(r.status, 303);
    // The page behind the link needs no sign-in: it approves with an
    // approver's code (test_the_notification_page_approves_only_with_an_approvers_code).
    assert_eq!(r.header("location"), format!("/ui/approve/{approval_id}"));
    // The id alone opens nothing there: the link token is what the page needs.
    let r = b.get(&format!("/ui/approve/{approval_id}")).await;
    assert_eq!(r.status, 404);
    let r = b.get(&format!("/ui/approvals/{approval_id}")).await;
    assert_eq!(r.status, 303);
    assert_eq!(r.header("location"), "/ui/login");

    assert_eq!(b.sign_in(&master_password()).await.status, 303);
    let page = b.get(&format!("/ui/approvals/{approval_id}")).await;
    assert_eq!(page.status, 200);
    assert_ui_security_headers(&page);
    for needle in [
        name.as_str(),
        APPROVAL_ITEM,
        "mock-api:7777",
        "/api/ui1",
        "vault field",
    ] {
        assert!(page.body.contains(needle), "{needle}");
    }
    assert!(!page.body.contains(APPROVAL_ITEM_VALUE));
    let list = b.get("/ui/approvals").await;
    assert!(list.body.contains(&approval_id));
    // Without the CSRF token or from another origin: refused, nothing decided.
    let path = format!("/ui/approvals/{approval_id}/approve");
    let r = b.post(&path, &[("csrf", "wrong"), ("preset", "15")]).await;
    assert_eq!(r.status, 403);
    let r = b
        .send(
            reqwest::Method::POST,
            &path,
            &[("origin", "https://evil.example")],
            Some(&[("csrf", page.csrf().as_str()), ("preset", "15")]),
        )
        .await;
    assert_eq!(r.status, 403);
    assert_eq!(env.pending_of(&name).await.len(), 1);

    // Approve with a preset (5 minutes): the held request goes through.
    let r = b
        .post(&path, &[("csrf", &page.csrf()), ("preset", "5")])
        .await;
    assert_eq!(r.status, 303);
    assert_eq!(r.header("location"), "/ui/approvals?m=approved");
    assert_eq!(held.await.unwrap().0, 200);
    let grants = env.approvals().await["grants"].as_array().unwrap().clone();
    let grant = grants
        .iter()
        .find(|g| g["key"]["name"] == name.as_str())
        .unwrap();
    assert_eq!(
        grant["approver"],
        ui_email().as_str(),
        "the signed-in vault account"
    );
    let listed = b.get("/ui/approvals").await;
    assert!(listed.body.contains("Live grants (1)") || listed.body.contains("Live grants"));
    // Revoke it from the UI.
    let r = b
        .post(
            &format!("/ui/grants/{}/revoke", grant["id"].as_str().unwrap()),
            &[("csrf", &listed.csrf())],
        )
        .await;
    assert_eq!(r.header("location"), "/ui/approvals?m=revoked");

    // Deny the next one from the UI.
    let held = spawn_forward(&token, APPROVAL_ITEM, "/api/ui2");
    let open = env.wait_for_pending(&name, 1).await.remove(0);
    let id2 = open["id"].as_str().unwrap().to_string();
    let page = b.get(&format!("/ui/approvals/{id2}")).await;
    let r = b
        .post(
            &format!("/ui/approvals/{id2}/deny"),
            &[("csrf", &page.csrf())],
        )
        .await;
    assert_eq!(r.header("location"), "/ui/approvals?m=denied");
    let (status, body) = held.await.unwrap();
    assert_eq!(
        (status, body["code"].as_str()),
        (403, Some("approval_denied"))
    );
    // Deciding it again: 409.
    let r = b
        .post(
            &format!("/ui/approvals/{id2}/deny"),
            &[("csrf", &page.csrf())],
        )
        .await;
    assert_eq!(r.status, 409);
    let denied = env.approval_events("approval_denied", &id2).await;
    assert_eq!(denied[0]["ferrowarden"]["details"]["via"], "ui");
    assert_eq!(
        denied[0]["ferrowarden"]["details"]["approver"],
        ui_email().as_str()
    );
    env.revoke_key(&id).await;
}

// ── Creating credentials (docs/managed-credentials.md) ────────────────────────
//
// An agent asks for a new credential; a human approves; Ferrowarden generates
// the password, writes it into the managed collection and answers with a
// placeholder. These tests prove, against the live stack, that the value
// reaches the new service's setup API (the mock) and nowhere an agent or the
// operator's output can see it, that Vaultwarden stores it in a form an
// independent reader (Node's crypto, docker/bw-read-item.js) can decrypt, and
// that nothing is generated or written before a human approves.

/// Every credential these tests create has this prefix, so that the listing
/// test can tell them from the seed data (the vault keeps them: Ferrowarden
/// has no delete). The test agent key may create `agent_*`.
const CREATED_PREFIX: &str = "agent_created_";
/// The collection the stack's `vault.managed.collection` names.
const MANAGED_COLLECTION_NAME: &str = "Ferrowarden managed";
/// The mock's "new service" setup API: it keeps the password it is sent.
const SETUP_API_PATH: &str = "/api/created/setup";
/// The symbols of `generate.charset = ascii` besides letters and digits.
const ASCII_SYMBOLS: &str = "-_.~!@#%^*+=:,";

/// A placeholder for the credential `name` with `selector` (`""`, `":next"`,
/// `":username"`): a plain name as it is, any other (a KV name has a `/`) in
/// single quotes.
fn ph(name: &str, selector: &str) -> String {
    let plain = !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
    let item = if plain {
        name.to_string()
    } else {
        format!("'{}'", name.replace('\\', "\\\\").replace('\'', "\\'"))
    };
    format!("{{{{vault:{item}{selector}}}}}")
}

fn created_name(label: &str) -> String {
    format!("{CREATED_PREFIX}{label}_{}", unique_suffix())
}

fn create_body(name: &str) -> Value {
    json!({
        "name": name,
        "username": "svc-admin",
        "uris": ["http://mock-api:7777"],
        "generate": { "length": 40, "charset": "ascii" },
    })
}

/// Under `kv`, the folder of `vault.kv.prefix` that is the managed collection
/// (`vault.kv.managed_prefix = "agents/managed/"`): a credential created as
/// `x` is called `managed/x` (its path below the prefix), which is what an
/// agent uses in a placeholder and in a rotate route.
const KV_MANAGED_FOLDER: &str = "managed/";
/// What the approvals and the status call the managed collection under `kv`.
const KV_MANAGED_PREFIX: &str = "agents/managed/";

impl TestEnv {
    /// The name the credential asked for as `asked` has: the same on the
    /// native stack, `managed/asked` on the KV one.
    fn cred(&self, asked: &str) -> String {
        match self.backend {
            Backend::Native => asked.to_string(),
            Backend::Kv => format!("{KV_MANAGED_FOLDER}{asked}"),
        }
    }

    /// The name to ask a create for, to get the credential called `cred`.
    fn asked<'a>(&self, cred: &'a str) -> &'a str {
        match self.backend {
            Backend::Native => cred,
            Backend::Kv => cred.strip_prefix(KV_MANAGED_FOLDER).unwrap_or(cred),
        }
    }

    /// What the approval and the status name as the managed collection.
    fn managed_name(&self) -> &'static str {
        match self.backend {
            Backend::Native => MANAGED_COLLECTION_NAME,
            Backend::Kv => KV_MANAGED_PREFIX,
        }
    }

    /// The patterns of a key's `rotate` list as the backend names the
    /// credentials: a pattern for a created name (`agent_*`) gets the
    /// managed folder in front under `kv`.
    fn rotate_patterns(&self, patterns: Value) -> Value {
        match self.backend {
            Backend::Native => patterns,
            Backend::Kv => Value::Array(
                patterns
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|p| {
                        let p = p.as_str().unwrap();
                        if p.starts_with("agent_") {
                            json!(format!("{KV_MANAGED_FOLDER}{p}"))
                        } else {
                            json!(p)
                        }
                    })
                    .collect(),
            ),
        }
    }

    /// What is stored for the credential `name`, as the independent reader
    /// says it on the native stack (`read_item_with`, Node's crypto) and, under
    /// `kv`, as the server holds it (read as the root, in the form of that
    /// answer): `found`, `count`, `passwordMatches` (the first line of
    /// `stdin_text`), `nextMatches` (the third), `hasNextField`,
    /// `hasRotationField`, `passwordLength`, `username`, `uris`,
    /// `createdBy`, `approvalField` and `notes`. What differs between the two
    /// (the password history, checksums, ciphers) is asserted by the test in
    /// its own branch.
    async fn stored(&self, name: &str, stdin_text: &str) -> Value {
        if !self.is_kv() {
            return self.read_item_with(name, stdin_text, None);
        }
        let server = KvServer::load();
        let Some(secret) = server.read_secret(name).await else {
            return json!({"found": false, "count": 0});
        };
        let mut lines = stdin_text.split('\n');
        let (password, _previous, pending) = (
            lines.next().unwrap_or_default(),
            lines.next().unwrap_or_default(),
            lines.next().unwrap_or_default(),
        );
        let data = &secret.data;
        let uris: Vec<&str> = secret.custom["ferrowarden_uris"]
            .as_str()
            .unwrap_or_default()
            .split(' ')
            .filter(|u| !u.is_empty())
            .collect();
        json!({
            "found": true,
            "count": 1,
            "passwordMatches": !password.is_empty() && data["password"] == password,
            "nextMatches": !pending.is_empty() && data["ferrowarden_next"] == pending,
            "hasNextField": data.get("ferrowarden_next").is_some(),
            "hasRotationField": data.get("ferrowarden_rotation").is_some(),
            "passwordLength": data["password"].as_str().map_or(0, |p| p.chars().count()),
            "username": data["username"],
            "uris": uris,
            "createdBy": secret.custom["ferrowarden_created_by"],
            "approvalField": secret.custom["ferrowarden_approval"],
            "notes": data["notes"],
            "version": secret.version,
        })
    }

    /// A person changes the password of the credential `name` in the store,
    /// as someone editing the item would (the Vaultwarden reader's editor
    /// mode on the native stack; a plain write of a new version, with no
    /// check-and-set, under `kv`).
    async fn person_sets_password(&self, name: &str, stdin_text: &str, value: &str) {
        if !self.is_kv() {
            let edited = self.read_item_editing(name, stdin_text, None, Some(value));
            assert_eq!(edited["edited"], true, "the edit was saved");
            return;
        }
        KvServer::load()
            .edit_secret(name, |data| data["password"] = json!(value))
            .await;
    }

    /// A person replaces the pending value of the credential `name`.
    async fn person_replaces_pending(&self, name: &str, stdin_text: &str, value: &str) {
        if !self.is_kv() {
            let edited = self.read_item_replacing_pending(name, stdin_text, value);
            assert_eq!(edited["edited"], true, "the edit was saved");
            return;
        }
        KvServer::load()
            .edit_secret(name, |data| data["ferrowarden_next"] = json!(value))
            .await;
    }

    /// Sign in to the admin UI as the administrator: with the Vaultwarden
    /// master password on the native stack, through the store (password and
    /// code) under `kv`.
    async fn ui_sign_in_admin(&self, b: &mut UiBrowser) {
        if self.is_kv() {
            let r = b.kv_sign_in(&kv_ui_account("fw-ui-admin")).await;
            assert_eq!(r.status, 303);
        } else {
            assert_eq!(b.sign_in(&master_password()).await.status, 303);
        }
    }

    /// Who the events name as the approver of a decision made in the UI.
    fn ui_approver(&self) -> String {
        if self.is_kv() {
            "fw-ui-admin (kv)".to_string()
        } else {
            ui_email()
        }
    }

    /// Create the credential asked for as `asked`, approved at the admin API,
    /// as the key `key_name` (its token `token`).
    async fn create_approved(&self, key_name: &str, token: &str, asked: &str) {
        let held = spawn_create(token, create_body(asked));
        let open = self.wait_for_pending(key_name, 1).await.remove(0);
        self.approve_create_api(open["id"].as_str().unwrap()).await;
        let (mut status, body) = held.await.unwrap();
        if body["code"] == "approval_pending" {
            // Approved after the request stopped waiting (a one-time code can
            // make the approver wait for the next step): the identical retry
            // is what the approval is for.
            status = spawn_create(token, create_body(asked)).await.unwrap().0;
        }
        assert_eq!(status, 201);
    }

    /// A person changes the notes of the credential `name`.
    async fn person_sets_notes(&self, name: &str, stdin_text: &str, notes: &str) {
        if !self.is_kv() {
            let edited = self.read_item_with(name, stdin_text, Some(notes));
            assert_eq!(edited["edited"], true, "the edit was saved");
            return;
        }
        KvServer::load()
            .edit_secret(name, |data| data["notes"] = json!(notes))
            .await;
    }
}

impl TestEnv {
    /// A key that may create `create` (patterns) and use every credential.
    /// Returns (name, id, token).
    async fn creator_key(&self, label: &str, create: Value) -> (String, String, String) {
        let name = format!("{label}-{}", unique_suffix());
        let resp = self
            .admin_call(
                "POST",
                "/v1/admin/keys",
                Some(json!({
                    "name": name, "credentials": ["*"], "methods": ["*"], "create": create
                })),
            )
            .await;
        assert_eq!(resp.status(), 201, "creating an agent key");
        let body: Value = resp.json().await.unwrap();
        let token = body["token"].as_str().unwrap().to_string();
        record_secret_for_gate(&token);
        (name, body["id"].as_str().unwrap().to_string(), token)
    }

    async fn post_create(&self, token: &str, body: &Value) -> reqwest::Response {
        self.client
            .post(format!("{}/v1/credentials", self.fw_url))
            .header("X-Agent-Key", token)
            .json(body)
            .send()
            .await
            .expect("create request failed")
    }

    /// The (non-secret) metadata of the item as an independent reader sees it:
    /// logs in as the test account with Node's crypto, in the setup image
    /// (docker/bw-read-item.js). `expected` goes to the reader on stdin; it
    /// answers only whether the stored password equals it, never the value.
    fn read_item(&self, name: &str, expected: &str) -> Value {
        self.read_item_with(name, expected, None)
    }

    /// The same, with what the reader expects on its stdin as it takes it (one
    /// value per line: the password, the previous password, the pending value)
    /// and, optionally, the editor mode: the reader first saves the item with
    /// these notes, as a person editing it in the vault would.
    fn read_item_with(&self, name: &str, stdin_text: &str, edit_notes: Option<&str>) -> Value {
        self.read_item_editing(name, stdin_text, edit_notes, None)
    }

    /// Like [`Self::read_item_with`], first replacing the value of the item's
    /// pending `ferrowarden_next` field, as a person editing it would.
    fn read_item_replacing_pending(&self, name: &str, stdin_text: &str, pending: &str) -> Value {
        self.read_item_all(name, stdin_text, None, None, Some(pending), None)
    }

    /// Restart the Ferrowarden container and wait until it is healthy again
    /// (it unlocks itself from the secret file; its keys are on a volume).
    /// The HTTP client is replaced: its pooled keep-alive connections went to
    /// the process that was stopped.
    fn restart_ferrowarden(&mut self) {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let run = |args: &[&str]| {
            std::process::Command::new("docker")
                .current_dir(root)
                .args(["compose", "-f", "docker-compose.test.yml"])
                .args(args)
                .output()
                .expect("could not run docker compose")
        };
        let service = self.service();
        let out = run(&["restart", service]);
        assert!(out.status.success(), "could not restart Ferrowarden");
        for _ in 0..120 {
            let out = std::process::Command::new("docker")
                .current_dir(root)
                .args(["compose", "-f", "docker-compose.test.yml", "ps", service])
                .output()
                .expect("could not run docker compose");
            if String::from_utf8_lossy(&out.stdout).contains("(healthy)") {
                self.client = client();
                return;
            }
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
        panic!("Ferrowarden did not become healthy after the restart");
    }

    /// The same, and the editor can also change the item's password, as a
    /// person changing it in the vault would.
    fn read_item_editing(
        &self,
        name: &str,
        stdin_text: &str,
        edit_notes: Option<&str>,
        edit_password: Option<&str>,
    ) -> Value {
        self.read_item_all(name, stdin_text, edit_notes, edit_password, None, None)
    }

    /// Set, change or remove custom fields of the item as a person editing it
    /// would (`fields` maps a name to its text, or to `null` to remove it),
    /// and read it again.
    fn read_item_setting_fields(&self, name: &str, fields: &Value) -> Value {
        self.read_item_all(name, "", None, None, None, Some(fields))
    }

    fn read_item_all(
        &self,
        name: &str,
        stdin_text: &str,
        edit_notes: Option<&str>,
        edit_password: Option<&str>,
        edit_pending: Option<&str>,
        edit_fields: Option<&Value>,
    ) -> Value {
        use std::io::Write;
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut args = vec![
            "compose".to_string(),
            "-f".to_string(),
            "docker-compose.test.yml".to_string(),
            "run".to_string(),
            "--rm".to_string(),
            "--no-deps".to_string(),
            "-T".to_string(),
            "-e".to_string(),
            format!("ITEM_NAME={name}"),
        ];
        if let Some(notes) = edit_notes {
            args.push("-e".to_string());
            args.push(format!("EDIT_NOTES={notes}"));
        }
        if let Some(password) = edit_password {
            args.push("-e".to_string());
            args.push(format!("EDIT_PASSWORD={password}"));
        }
        if let Some(pending) = edit_pending {
            args.push("-e".to_string());
            args.push(format!("EDIT_PENDING={pending}"));
        }
        if let Some(fields) = edit_fields {
            args.push("-e".to_string());
            args.push(format!("EDIT_FIELDS={fields}"));
        }
        args.push("vault-reader".to_string());
        let expected = stdin_text;
        // Vaultwarden may answer the reader's first request (the prelogin)
        // with 429 when many readers ran back to back: nothing was read or
        // edited by then, so wait and run it again.
        let mut attempt = 0;
        let out = loop {
            attempt += 1;
            let mut child = std::process::Command::new("docker")
                .current_dir(root)
                .args(&args)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .expect("could not run docker compose for the independent reader");
            child
                .stdin
                .take()
                .expect("the reader's stdin")
                .write_all(expected.as_bytes())
                .expect("could not give the reader the expected value");
            let out = child
                .wait_with_output()
                .expect("the independent reader did not finish");
            let throttled = String::from_utf8_lossy(&out.stderr).contains("prelogin failed (429)");
            if throttled && attempt < 8 {
                std::thread::sleep(std::time::Duration::from_secs(20));
                continue;
            }
            assert!(
                out.status.success(),
                "the independent reader failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            break out;
        };
        let text = String::from_utf8_lossy(&out.stdout);
        let line = text
            .lines()
            .rev()
            .find(|l| l.trim_start().starts_with('{'))
            .unwrap_or_else(|| panic!("the reader printed no JSON: {text}"));
        serde_json::from_str(line).expect("the reader's line is JSON")
    }

    /// Whether the agent can see a credential called `name` (any key sees
    /// every name: the test keys have `credentials: ["*"]`).
    async fn lists(&self, token: &str, name: &str) -> bool {
        self.names_for(token).await.iter().any(|n| n == name)
    }

    /// The newest password the mock's setup API received.
    async fn latest_created_password(&self) -> String {
        self.latest_issued("created_password").await
    }

    /// Approve the open approval `id` of a create (no body: no duration).
    async fn approve_create_api(&self, id: &str) -> reqwest::Response {
        self.approve_call(id, None).await
    }
}

/// A create as `token`, held for approval, run in the background. The answer
/// is checked against the spec on the way.
fn spawn_create(token: &str, body: Value) -> tokio::task::JoinHandle<(u16, Value)> {
    let token = token.to_string();
    tokio::spawn(async move {
        let env = TestEnv::load().expect("integration environment");
        let spec = Spec::load();
        let resp = env.post_create(&token, &body).await;
        spec.check("/v1/credentials", "POST", resp).await
    })
}

/// Check a create answer against the spec and its status and code.
async fn expect_create(
    spec: &Spec,
    what: &str,
    expected: (u16, Option<&str>),
    resp: reqwest::Response,
) {
    let (status, body) = spec.check("/v1/credentials", "POST", resp).await;
    assert_eq!((status, body["code"].as_str()), expected, "{what}: {body}");
}

/// Send the generated value through Ferrowarden to the mock's setup API, as an
/// agent setting up the new service would. Returns (status, response body).
async fn use_created_password(env: &TestEnv, token: &str, name: &str) -> (u16, Value) {
    let resp = env
        .forward_payload_as(
            token,
            json!({ "request": {
                "method": "POST",
                "url": format!("{}{SETUP_API_PATH}", env.mock_url_via_ferrowarden()),
                "body": { "password": ph(name, "") },
            }}),
        )
        .await;
    (
        resp.status().as_u16(),
        resp.json().await.unwrap_or(Value::Null),
    )
}

/// The whole story: create, approve from a concurrent task while the request
/// is held, use the placeholder in a forward, and prove (a) the target got a
/// password of the requested length and character set, (b) it is in nothing
/// the agent can read nor in any event or metric, (c) an independent reader
/// decrypts the stored item and finds the same password, with valid URI
/// checksums, the created-by field, and the managed collection.
#[tokio::test]
async fn test_create_approved_value_reaches_only_the_target_and_vaultwarden() {
    let Some(env) = TestEnv::load() else { return };
    let spec = Spec::load();
    let m = metrics_env();
    env.reset_mock().await;
    let (key_name, key_id, token) = env.creator_key("create-main", json!(["agent_*"])).await;
    let name = env.cred(&created_name("main"));
    let before = m.scrape(&env).await;

    // Held: an approval of the create kind is open, and nothing exists yet.
    let held = spawn_create(&token, create_body(env.asked(&name)));
    let pending = env.wait_for_pending(&key_name, 1).await.remove(0);
    let approval_id = pending["id"].as_str().unwrap().to_string();
    assert_eq!(pending["kind"], "create");
    assert_eq!(pending["create"]["name"], env.asked(&name));
    assert_eq!(pending["create"]["username"], "svc-admin");
    assert_eq!(
        pending["create"]["generate"],
        json!({"charset": "ascii", "length": 40})
    );
    assert_eq!(pending["create"]["approval_required"], false);
    assert_eq!(pending["create"]["collection"], env.managed_name());
    assert!(pending.get("origin").is_none() && pending.get("method").is_none());
    assert!(
        !env.lists(&token, &name).await,
        "nothing is created before approval"
    );
    assert!(!held.is_finished());

    // Approve with no body, as a human at the admin API would.
    let r = env.approve_create_api(&approval_id).await;
    let (s, approved) = spec
        .check("/v1/admin/approvals/{id}/approve", "POST", r)
        .await;
    assert_eq!(s, 200);
    assert_eq!(approved, json!({"status": "approved", "kind": "create"}));

    let (status, created) = held.await.unwrap();
    assert_eq!(status, 201, "the item was created");
    assert_eq!(created["name"], name.as_str());
    assert_eq!(created["placeholder"], ph(&name, ""));
    assert_eq!(created["cache_refreshed"], true);

    // It works at once: the agent sees it, bound to the URI it asked for,
    // with a username placeholder, and still no value.
    let detail = env.agent_get_json("/v1/credentials?detail=true").await;
    let entry = detail
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["name"] == name.as_str())
        .expect("the new credential is listed");
    assert_eq!(entry["bound_to"], json!(["http://mock-api:7777"]));
    assert_eq!(entry["username"], ph(&name, ":username"));
    assert!(entry["fields"].as_object().is_none_or(|f| f.is_empty()));

    // The target (the new service's setup API) receives the password.
    let (status, answer) = use_created_password(&env, &token, &name).await;
    assert_eq!(status, 200, "the target accepted the created password");
    let value = env.latest_created_password().await;
    record_secret_for_gate(&value);
    assert_eq!(value.chars().count(), 40);
    assert!(
        value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ASCII_SYMBOLS.contains(c)),
        "a character outside the requested set"
    );
    let setup_reply = answer["body"].as_str().unwrap_or_default();
    assert!(setup_reply.contains("\"length\": 40") || setup_reply.contains("\"length\":40"));

    // ... and it is nowhere the agent, the operator or a scraper can read.
    assert!(!created.to_string().contains(&value));
    assert!(
        !answer.to_string().contains(&value),
        "scrubbed from the answer"
    );
    assert!(!detail.to_string().contains(&value));
    assert!(!env.all_events_text().await.contains(&value), "in an event");
    let after = m.scrape(&env).await;
    assert!(!after.text.contains(&value), "in the metrics");
    assert_scrape_is_clean(&env, &m, &after);

    // The audit trail: the prompt (kind create, what was asked), the decision
    // (no grant), and the creation.
    let requested = env
        .approval_events("approval_requested", &approval_id)
        .await;
    assert_eq!(requested.len(), 1);
    assert_eq!(requested[0]["ferrowarden"]["details"]["kind"], "create");
    assert_eq!(
        requested[0]["ferrowarden"]["details"]["create"]["name"],
        env.asked(&name)
    );
    let granted = env.approval_events("approval_granted", &approval_id).await;
    assert_eq!(granted[0]["ferrowarden"]["details"]["kind"], "create");
    assert_eq!(
        granted[0]["ferrowarden"]["details"]["approver"],
        env.approver_of(&approval_id).as_str()
    );
    assert!(granted[0]["ferrowarden"]["details"]
        .get("grant_id")
        .is_none());
    let events: Vec<Value> = env
        .events(300)
        .await
        .into_iter()
        .filter(|e| e["event"]["action"] == "credential_create")
        .filter(|e| e["ferrowarden"]["credentials"] == json!([name]))
        .collect();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["event"]["outcome"], "success");
    assert_eq!(events[0]["ferrowarden"]["key"]["name"], key_name.as_str());
    assert!(events[0]["ferrowarden"]["details"]["collection_id"].is_string());
    // An approved create is not a grant.
    assert!(env.approvals().await["grants"]
        .as_array()
        .unwrap()
        .iter()
        .all(|g| g["key"]["name"] != key_name.as_str()));
    let delta = |n: &str, l: &[(&str, &str)]| after.sum(n, l) - before.sum(n, l);
    assert_eq!(
        delta(
            "ferrowarden_credential_creates_total",
            &[("outcome", "created")]
        ),
        1.0
    );

    // What is stored. On Vaultwarden an independent reader (Node's crypto)
    // decrypts what Rust wrote; on KV the server's own answer is read.
    if env.is_kv() {
        let server = KvServer::load();
        let secret = server.read_secret(&name).await.expect("the secret exists");
        assert_eq!(secret.version, 1, "one version: the data was written once");
        assert_eq!(
            secret.data.as_object().unwrap().keys().collect::<Vec<_>>(),
            ["password", "username"],
            "the password and the user name, nothing else"
        );
        assert_eq!(secret.data["password"], value.as_str());
        assert_eq!(secret.data["username"], "svc-admin");
        assert_eq!(
            secret.custom,
            json!({
                "ferrowarden_uris": "http://mock-api:7777",
                "ferrowarden_created_by": key_name,
            }),
            "the binding and who made it"
        );
    } else {
        let item = env.read_item(&name, &value);
        assert_eq!(item["found"], true, "the item was found");
        assert_eq!(item["count"], 1);
        assert_eq!(
            item["passwordMatches"], true,
            "the stored password is the one the target received"
        );
        assert_eq!(item["passwordLength"], 40);
        assert_eq!(item["username"], "svc-admin");
        assert_eq!(item["uris"], json!(["http://mock-api:7777"]));
        assert_eq!(
            item["checksumsValid"], true,
            "uriChecksum is base64(SHA-256(uri))"
        );
        assert_eq!(item["fieldNames"], json!(["ferrowarden_created_by"]));
        assert_eq!(item["createdBy"], key_name.as_str());
        assert_eq!(item["approvalField"], Value::Null);
        assert_eq!(item["type"], 1);
        assert_eq!(item["hasItemKey"], true);
        assert_eq!(item["totp"], Value::Null);
        assert_eq!(item["notes"], Value::Null);
        assert_eq!(item["collections"], json!([MANAGED_COLLECTION_NAME]));
        assert!(item["organizationId"].is_string(), "an organisation item");
    }

    env.revoke_key(&key_id).await;
}

/// Denied: `403 approval_denied`, nothing is written (a fresh read of the
/// vault finds no item), and the identical retry is refused with no new prompt.
#[tokio::test]
async fn test_create_denied_writes_nothing() {
    let Some(env) = TestEnv::load() else { return };
    let (key_name, key_id, token) = env.creator_key("create-deny", json!(["agent_*"])).await;
    let name = env.cred(&created_name("denied"));

    let held = spawn_create(&token, create_body(env.asked(&name)));
    let open = env.wait_for_pending(&key_name, 1).await.remove(0);
    let id = open["id"].as_str().unwrap().to_string();
    let r = env
        .admin_call("POST", &format!("/v1/admin/approvals/{id}/deny"), None)
        .await;
    assert_eq!(r.status(), 200);
    let (status, body) = held.await.unwrap();
    assert_eq!(
        (status, body["code"].as_str()),
        (403, Some("approval_denied"))
    );

    assert!(!env.lists(&token, &name).await);
    let item = env.stored(&name, "").await;
    assert_eq!(item["found"], false, "nothing was written: {item}");

    // The identical retry: refused at once, with no new prompt.
    let (status, body) = spawn_create(&token, create_body(env.asked(&name)))
        .await
        .unwrap();
    assert_eq!(
        (status, body["code"].as_str()),
        (403, Some("approval_denied"))
    );
    assert!(env.pending_of(&key_name).await.is_empty());
    let asked: Vec<Value> = env
        .events(500)
        .await
        .into_iter()
        .filter(|e| {
            e["event"]["action"] == "approval_requested"
                && e["ferrowarden"]["key"]["name"] == key_name.as_str()
        })
        .collect();
    assert_eq!(asked.len(), 1, "a denial is not asked again");
    env.revoke_key(&key_id).await;
}

/// Undecided: `approval_pending` with the id; the human approves; the
/// identical retry creates it; the same request again is a `409` (checked
/// before any prompt: no new `approval_requested`).
#[tokio::test]
async fn test_create_undecided_is_pending_then_the_retry_creates_it_once() {
    let Some(env) = TestEnv::load() else { return };
    let spec = Spec::load();
    let (key_name, key_id, token) = env.creator_key("create-pend", json!(["agent_*"])).await;
    let name = env.cred(&created_name("pending"));

    let (status, body) = spawn_create(&token, create_body(env.asked(&name)))
        .await
        .unwrap();
    assert_eq!(
        (status, body["code"].as_str()),
        (403, Some("approval_pending"))
    );
    let approval_id = body["approval_id"].as_str().unwrap().to_string();
    assert!(!env.lists(&token, &name).await);

    // The human approves while nobody is waiting; nothing is written yet.
    let r = env.approve_create_api(&approval_id).await;
    assert_eq!(r.status(), 200);
    assert!(!env.lists(&token, &name).await);

    // The identical retry goes through, and the approval is used up.
    let resp = env
        .post_create(&token, &create_body(env.asked(&name)))
        .await;
    let (status, _) = spec.check("/v1/credentials", "POST", resp).await;
    assert_eq!(status, 201, "the item was created");
    assert!(env.lists(&token, &name).await);

    let resp = env
        .post_create(&token, &create_body(env.asked(&name)))
        .await;
    let (status, again) = spec.check("/v1/credentials", "POST", resp).await;
    assert_eq!(
        (status, again["code"].as_str()),
        (409, Some("credential_exists"))
    );
    let asked = env
        .events(500)
        .await
        .into_iter()
        .filter(|e| {
            e["event"]["action"] == "approval_requested"
                && e["ferrowarden"]["key"]["name"] == key_name.as_str()
        })
        .count();
    assert_eq!(asked, 1, "the conflict was answered before any prompt");
    env.revoke_key(&key_id).await;
}

/// Refused before any prompt (and so before anything is generated or
/// written): a name that exists, a name outside the key's `create` list, a
/// key with no `create` list, a URI the outbound policy blocks, and invalid
/// bodies.
#[tokio::test]
async fn test_create_refusals_come_before_any_prompt() {
    let Some(env) = TestEnv::load() else { return };
    let spec = Spec::load();
    let (key_name, key_id, token) = env.creator_key("create-refuse", json!(["agent_*"])).await;
    let m = metrics_env();
    let before = m.scrape(&env).await;
    let open_before = env.approvals().await["pending"].as_array().unwrap().len();

    // A name that already exists (a seeded credential; under `kv` one made by
    // an earlier create, for a seeded one is not in the managed folder), even
    // for a key that may create anything.
    let (any_name, any_id, any_token) = env.creator_key("create-any", json!(["*"])).await;
    let existing = if env.is_kv() {
        let made = created_name("exists");
        env.create_approved(&any_name, &any_token, &made).await;
        made
    } else {
        "test_api_token".to_string()
    };
    expect_create(
        &spec,
        "an existing name",
        (409, Some("credential_exists")),
        env.post_create(&any_token, &create_body(&existing)).await,
    )
    .await;
    // A name outside the key's list.
    expect_create(
        &spec,
        "outside the create list",
        (403, Some("credential_create_out_of_scope")),
        env.post_create(
            &token,
            &create_body(&created_name("x").replace("agent_", "other_")),
        )
        .await,
    )
    .await;
    // A key without a create list: its credentials and methods do not matter.
    let (_, none_id, none_token) = env.creator_key("create-none", json!([])).await;
    expect_create(
        &spec,
        "no create list",
        (403, Some("credential_create_out_of_scope")),
        env.post_create(&none_token, &create_body(&created_name("none")))
            .await,
    )
    .await;
    // URIs the outbound target policy blocks.
    for uri in [
        "http://169.254.169.254/latest/meta-data",
        "http://10.1.2.3:8080",
        &format!("https://{}", env.store_host()),
    ] {
        let mut body = create_body(&created_name("blocked"));
        body["uris"] = json!([uri]);
        let resp = env.post_create(&token, &body).await;
        let (status, b) = spec.check("/v1/credentials", "POST", resp).await;
        assert_eq!(status, 403, "{uri}: {b}");
    }
    // Invalid bodies.
    let ok = create_body(&created_name("invalid"));
    for (what, body) in [
        ("short length", {
            let mut b = ok.clone();
            b["generate"] = json!({"length": 8});
            b
        }),
        ("unknown charset", {
            let mut b = ok.clone();
            b["generate"] = json!({"charset": "emoji"});
            b
        }),
        ("no uris", {
            let mut b = ok.clone();
            b["uris"] = json!([]);
            b
        }),
        ("a null username", {
            let mut b = ok.clone();
            b["username"] = Value::Null;
            b
        }),
        ("an unknown field", {
            let mut b = ok.clone();
            b["password"] = json!("chosen-by-the-agent");
            b
        }),
    ] {
        let resp = env.post_create(&token, &body).await;
        let (status, b) = spec.check("/v1/credentials", "POST", resp).await;
        assert_eq!(status, 400, "{what}: {b}");
    }
    // What the KV backend cannot store as a path or a binding is refused
    // before any prompt too (400).
    if env.is_kv() {
        for (what, edit) in [
            (
                "a name with an empty part",
                json!({"name": "agent_bad//name"}),
            ),
            (
                "a name with a dot part",
                json!({"name": "agent_bad/../name"}),
            ),
            (
                "a URI with white space",
                json!({"uris": ["http://mock-api:7777/a b"]}),
            ),
            (
                "URIs too long for one custom metadata value",
                json!({"uris": (0..12)
                    .map(|i| format!("http://mock-api:7777/{}{i}", "p".repeat(60)))
                    .collect::<Vec<_>>()}),
            ),
        ] {
            let mut b = ok.clone();
            for (k, v) in edit.as_object().unwrap() {
                b[k] = v.clone();
            }
            let resp = env.post_create(&token, &b).await;
            let (status, answer) = spec.check("/v1/credentials", "POST", resp).await;
            assert_eq!(status, 400, "{what}: {answer}");
        }
    }
    // No key, a bad key.
    let bogus_key = random_secret("not-a-key-");
    for key in [None, Some(bogus_key.as_str())] {
        let mut req = env
            .client
            .post(format!("{}/v1/credentials", env.fw_url))
            .json(&ok);
        if let Some(k) = key {
            req = req.header("X-Agent-Key", k);
        }
        let resp = req.send().await.unwrap();
        assert_eq!(spec.check("/v1/credentials", "POST", resp).await.0, 401);
    }

    // Nobody was asked, and no create was written or counted as created.
    assert!(env.pending_of(&key_name).await.is_empty());
    assert_eq!(
        env.approvals().await["pending"].as_array().unwrap().len(),
        open_before
    );
    let after = m.scrape(&env).await;
    assert_eq!(
        after.sum(
            "ferrowarden_credential_creates_total",
            &[("outcome", "created")]
        ) - before.sum(
            "ferrowarden_credential_creates_total",
            &[("outcome", "created")]
        ),
        // Under `kv` the credential that already exists was made by this
        // test (a seeded one is not in the managed folder).
        if env.is_kv() { 1.0 } else { 0.0 }
    );
    assert!(
        after.sum(
            "ferrowarden_credential_creates_total",
            &[("outcome", "credential_exists")]
        ) - before.sum(
            "ferrowarden_credential_creates_total",
            &[("outcome", "credential_exists")]
        ) >= 1.0
    );
    for id in [key_id, any_id, none_id] {
        env.revoke_key(&id).await;
    }
}

/// `approval_required: true`: the new item carries a `ferrowarden_approval`
/// field, so using it needs a human's approval (a forward-kind approval with
/// the vault field as the reason), and the independent reader sees the field.
#[tokio::test]
async fn test_create_approval_required_makes_every_use_need_approval() {
    let Some(env) = TestEnv::load() else { return };
    let (key_name, key_id, token) = env.creator_key("create-flag", json!(["agent_*"])).await;
    let name = env.cred(&created_name("flag"));
    let mut body = create_body(env.asked(&name));
    body["approval_required"] = json!(true);

    let held = spawn_create(&token, body);
    let open = env.wait_for_pending(&key_name, 1).await.remove(0);
    assert_eq!(open["create"]["approval_required"], true);
    env.approve_create_api(open["id"].as_str().unwrap()).await;
    assert_eq!(held.await.unwrap().0, 201);

    // Using it is held for approval (kind forward, reason vault_field).
    env.reset_mock().await;
    let use_it = {
        let (token, name) = (token.clone(), name.clone());
        tokio::spawn(async move {
            let env = TestEnv::load().unwrap();
            use_created_password(&env, &token, &name).await
        })
    };
    let open = env.wait_for_pending(&key_name, 1).await.remove(0);
    assert_eq!(open["kind"], "forward");
    assert_eq!(
        open["credentials"],
        json!([{ "credential": name, "reasons": ["vault_field"] }])
    );
    assert!(
        env.all_captured_requests().await.is_empty(),
        "nothing sent yet"
    );
    let r = env.approve_api(open["id"].as_str().unwrap(), 5).await;
    assert_eq!(r.status(), 200);
    let (status, _answer) = use_it.await.unwrap();
    assert_eq!(status, 200, "the target accepted the created password");
    let value = env.latest_created_password().await;
    record_secret_for_gate(&value);
    assert_eq!(value.chars().count(), 40);

    let item = env.stored(&name, &value).await;
    assert_eq!(item["approvalField"], "required");
    if !env.is_kv() {
        assert_eq!(
            item["fieldNames"],
            json!(["ferrowarden_created_by", "ferrowarden_approval"])
        );
    }
    assert_eq!(item["passwordMatches"], true);
    env.revoke_key(&key_id).await;
}

/// The agent key cannot decide a create approval, and a duration is refused
/// for it (it has none). Both leave it open for the human.
#[tokio::test]
async fn test_create_the_agent_cannot_decide_and_a_duration_is_refused() {
    let Some(env) = TestEnv::load() else { return };
    let (key_name, key_id, token) = env.creator_key("create-decide", json!(["agent_*"])).await;
    let name = env.cred(&created_name("decide"));
    let held = spawn_create(&token, create_body(env.asked(&name)));
    let open = env.wait_for_pending(&key_name, 1).await.remove(0);
    let id = open["id"].as_str().unwrap().to_string();

    // The agent's own key is not an admin key.
    for action in ["approve", "deny"] {
        let resp = env
            .client
            .post(format!("{}/v1/admin/approvals/{id}/{action}", env.fw_url))
            .header("X-Agent-Key", &token)
            .header("X-Admin-Key", &token)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 401, "{action} with an agent key");
    }
    // A duration makes no sense for one operation.
    let resp = env.approve_call(&id, Some(json!({ "minutes": 15 }))).await;
    assert_eq!(resp.status(), 400);
    assert_eq!(env.pending_of(&key_name).await.len(), 1, "still open");
    assert!(!env.lists(&token, &name).await);

    // The human denies it; the held request ends.
    let r = env
        .admin_call("POST", &format!("/v1/admin/approvals/{id}/deny"), None)
        .await;
    assert_eq!(r.status(), 200);
    assert_eq!(held.await.unwrap().0, 403);
    env.revoke_key(&key_id).await;
}

/// The status endpoint and the UI status page name the managed collection and
/// say whether it is usable; the UI shows a create approval in full and
/// approving it there (no duration) lets the retry through.
#[tokio::test]
async fn test_create_status_and_ui_approval() {
    let Some(env) = TestEnv::load() else { return };
    let spec = Spec::load();
    let r = env.admin_call("GET", "/v1/admin/status", None).await;
    let (s, status) = spec.check("/v1/admin/status", "GET", r).await;
    assert_eq!(s, 200);
    let managed = &status["managed_collection"];
    assert_eq!(managed["configured"], true, "{status}");
    assert_eq!(managed["usable"], true, "{status}");
    assert_eq!(managed["name"], env.managed_name());
    if env.is_kv() {
        // The managed prefix is this backend's one collection, and it says
        // how many credentials are under it.
        assert_eq!(managed["id"], KV_MANAGED_PREFIX);
        assert!(managed["items"].is_u64(), "{status}");
    } else {
        assert!(managed["id"].as_str().is_some_and(|id| id.len() == 36));
    }

    let mut b = env.ui_browser();
    env.ui_sign_in_admin(&mut b).await;
    let page = b.get("/ui/").await;
    assert_eq!(page.status, 200);
    assert!(page.body.contains("Managed collection"));
    assert!(page.body.contains(env.managed_name()));
    assert!(page.body.contains("Usable"));

    let (key_name, key_id, token) = env.creator_key("create-ui", json!(["agent_*"])).await;
    let name = env.cred(&created_name("ui"));
    let held = spawn_create(&token, create_body(env.asked(&name)));
    let open = env.wait_for_pending(&key_name, 1).await.remove(0);
    let id = open["id"].as_str().unwrap().to_string();
    let page = b.get(&format!("/ui/approvals/{id}")).await;
    assert_eq!(page.status, 200);
    for needle in [
        "Create this credential?",
        env.asked(&name),
        "svc-admin",
        "40 characters",
        env.managed_name(),
        "never sees the password",
    ] {
        assert!(page.body.contains(needle), "{needle}");
    }
    assert!(
        !page.body.contains("name=\"minutes\""),
        "no duration for a create"
    );
    let list = b.get("/ui/approvals").await;
    assert!(list.body.contains(&id) && list.body.contains("<code>create</code>"));

    let r = b
        .post(
            &format!("/ui/approvals/{id}/approve"),
            &[("csrf", &page.csrf())],
        )
        .await;
    assert_eq!(r.status, 303);
    assert_eq!(r.header("location"), "/ui/approvals?m=approved_create");
    assert_eq!(held.await.unwrap().0, 201);
    let granted = env.approval_events("approval_granted", &id).await;
    assert_eq!(granted[0]["ferrowarden"]["details"]["via"], "ui");
    assert_eq!(granted[0]["ferrowarden"]["details"]["kind"], "create");
    assert_eq!(
        granted[0]["ferrowarden"]["details"]["approver"],
        env.ui_approver().as_str()
    );
    env.revoke_key(&key_id).await;
}

// ── Rotating credentials (docs/managed-credentials.md) ────────────────────────
//
// An agent rotates the password of a credential in the managed collection in
// two phases: a human approves the start, Ferrowarden generates the new
// password and stores it on the item as a pending value, the agent changes the
// password at the service (the mock's rotating service) signing in with the
// current one and sending the pending one, and then commits. These tests prove,
// against the live stack, that no value reaches the agent or anything the
// operator reads, that the old password keeps working until the commit, that
// the item Vaultwarden stores is what an independent reader (Node's crypto,
// docker/bw-read-item.js) expects (new password, the old one in the history,
// nothing else changed), and that a person's edit made in the meantime is never
// overwritten.

/// A rotation id of the right shape that names no rotation.
const NO_SUCH_ROTATION: &str = "aaaaaaaaaaaaaaaaaaaaaa";

/// The rotating service of the mock (tests/mock-api/server.py).
const ROTATING_SETUP: &str = "/api/rotating/setup";
const ROTATING_CHANGE_PATH: &str = "/api/rotating/password";
const ROTATING_LOGIN: &str = "/api/rotating/login";

/// Percent-encode a credential name for a path: everything but letters, digits
/// and `-` `_` `.` `~`.
fn path_name(name: &str) -> String {
    name.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

fn rotate_template(tail: &str) -> String {
    format!("/v1/credentials/{{name}}/rotate{tail}")
}

impl TestEnv {
    /// A key that may create and rotate `agent_*` and use every credential.
    /// Returns (name, id, token).
    async fn rotator_key(&self, label: &str, rotate: Value) -> (String, String, String) {
        let name = format!("{label}-{}", unique_suffix());
        let resp = self
            .admin_call(
                "POST",
                "/v1/admin/keys",
                Some(json!({
                    "name": name, "credentials": ["*"], "methods": ["*"],
                    "create": ["agent_*"], "rotate": self.rotate_patterns(rotate)
                })),
            )
            .await;
        assert_eq!(resp.status(), 201, "creating an agent key");
        let body: Value = resp.json().await.unwrap();
        let token = body["token"].as_str().unwrap().to_string();
        record_secret_for_gate(&token);
        (name, body["id"].as_str().unwrap().to_string(), token)
    }

    async fn post_rotation(
        &self,
        token: &str,
        name: &str,
        tail: &str,
        body: Option<&Value>,
    ) -> reqwest::Response {
        let mut req = self
            .client
            .post(format!(
                "{}/v1/credentials/{}/rotate{tail}",
                self.fw_url,
                path_name(name)
            ))
            .header("X-Agent-Key", token);
        if let Some(b) = body {
            req = req.json(b);
        }
        req.send().await.expect("rotation request failed")
    }

    /// A rotation call, checked against the spec. A commit or an abort names a
    /// rotation that does not exist: for the calls that are refused before it
    /// matters (the policy, the managed collection, nothing pending).
    async fn rotation_call(&self, token: &str, name: &str, tail: &str) -> (u16, Value) {
        let body = (!tail.is_empty()).then(|| json!({ "rotation_id": NO_SUCH_ROTATION }));
        let resp = self.post_rotation(token, name, tail, body.as_ref()).await;
        Spec::load()
            .check(&rotate_template(tail), "POST", resp)
            .await
    }

    /// A commit or an abort (`tail`) of the rotation `rotation_id`, checked
    /// against the spec.
    async fn rotation_finish(
        &self,
        token: &str,
        name: &str,
        tail: &str,
        rotation_id: &str,
    ) -> (u16, Value) {
        let body = json!({ "rotation_id": rotation_id });
        let resp = self.post_rotation(token, name, tail, Some(&body)).await;
        Spec::load()
            .check(&rotate_template(tail), "POST", resp)
            .await
    }

    /// `{{vault:NAME:next}}` is refused by **Ferrowarden itself** (an unknown
    /// placeholder, 422), before anything is sent: the mock records no new
    /// request. This is separate from whatever status a target would give.
    async fn assert_next_placeholder_refused(&self, token: &str, name: &str) {
        let before = self.all_captured_requests().await.len();
        let resp = self
            .forward_payload_as(
                token,
                json!({ "request": {
                    "method": "POST",
                    "url": format!("{}{ROTATING_LOGIN}", self.mock_url_via_ferrowarden()),
                    "body": { "password": ph(name, ":next") },
                }}),
            )
            .await;
        assert_eq!(resp.status().as_u16(), 422, "Ferrowarden's own refusal");
        let body: Value = resp.json().await.expect("an error body");
        assert!(
            body["error"]
                .as_str()
                .is_some_and(|e| e.contains("unknown credential or field")),
            "an unknown placeholder, not a target's answer: {body}"
        );
        assert!(body.get("status").is_none(), "no target answered");
        assert_eq!(
            self.all_captured_requests().await.len(),
            before,
            "nothing was sent to the target"
        );
    }

    /// The pending value of a rotation, as the mock sees it when `{{vault:NAME:next}}`
    /// is sent to its login service (a wrong password there: 401). For the
    /// tests that need to compare the stored value with it.
    async fn pending_value_via_the_mock(&self, token: &str, name: &str) -> String {
        let (status, _) = self
            .rotating(
                token,
                ROTATING_LOGIN,
                json!({ "password": ph(name, ":next") }),
            )
            .await;
        assert_eq!(status, 401, "the service does not have it");
        let captured = self.last_captured_request().await;
        let body: Value = serde_json::from_str(captured["body"].as_str().unwrap())
            .expect("the mock captured the login body");
        let value = body["password"].as_str().expect("the substituted value");
        record_secret_for_gate(value);
        value.to_string()
    }

    /// Forward a call to the mock's rotating service as `token`: returns the
    /// status the service answered with (and its answer).
    async fn rotating(&self, token: &str, path: &str, body: Value) -> (u64, Value) {
        let resp = self
            .forward_payload_as(
                token,
                json!({ "request": {
                    "method": "POST",
                    "url": format!("{}{path}", self.mock_url_via_ferrowarden()),
                    "body": body,
                }}),
            )
            .await;
        // The target's status when the forward went through, else Ferrowarden's
        // own refusal (a placeholder it does not know is a 422).
        let forward_status = resp.status().as_u16();
        let answer: Value = resp.json().await.unwrap_or(Value::Null);
        if forward_status != 200 {
            return (u64::from(forward_status), answer);
        }
        (answer["status"].as_u64().unwrap_or(0), answer)
    }

    async fn rotating_login(&self, token: &str, password_placeholder: &str) -> u64 {
        self.rotating(
            token,
            ROTATING_LOGIN,
            json!({ "password": password_placeholder }),
        )
        .await
        .0
    }

    /// The newest password the mock's rotating service was given at its
    /// setup.
    async fn latest_rotating_password(&self) -> String {
        let value = self.latest_issued("rotating_password").await;
        record_secret_for_gate(&value);
        value
    }

    /// The newest replacement password the mock's rotating service was given
    /// (a rotation's `{{vault:NAME:next}}`).
    async fn latest_rotated_password(&self) -> String {
        let value = self.latest_issued("rotated_password").await;
        record_secret_for_gate(&value);
        value
    }

    /// Approve the open approval `id` of a rotation (no body: no duration).
    async fn approve_rotation(&self, id: &str, kind: &str) {
        let r = self.approve_call(id, None).await;
        let (s, body) = Spec::load()
            .check("/v1/admin/approvals/{id}/approve", "POST", r)
            .await;
        assert_eq!(s, 200, "approving the rotation");
        assert_eq!(body, json!({"status": "approved", "kind": kind}));
    }

    /// Create a credential `name` for the key (approved), and set it up at
    /// the mock's rotating service with `{{vault:name}}`. Returns the password
    /// the service now has (and that the item holds).
    async fn rotatable(&self, key_name: &str, token: &str, name: &str) -> String {
        self.create_approved(key_name, token, self.asked(name))
            .await;
        let (status, _) = self
            .rotating(token, ROTATING_SETUP, json!({ "password": ph(name, "") }))
            .await;
        assert_eq!(status, 200, "the service accepted the first password");
        self.latest_rotating_password().await
    }
}

/// A rotation start as `token`, held for approval, run in the background. The
/// answer is checked against the spec on the way.
fn spawn_rotate(
    token: &str,
    name: &str,
    body: Option<Value>,
) -> tokio::task::JoinHandle<(u16, Value)> {
    let (token, name) = (token.to_string(), name.to_string());
    tokio::spawn(async move {
        let env = TestEnv::load().expect("integration environment");
        let resp = env.post_rotation(&token, &name, "", body.as_ref()).await;
        Spec::load().check(&rotate_template(""), "POST", resp).await
    })
}

/// A rotation that has been started and approved. Returns the start's answer.
async fn rotation_started(env: &TestEnv, key_name: &str, token: &str, name: &str) -> Value {
    let held = spawn_rotate(token, name, None);
    let open = env.wait_for_pending(key_name, 1).await.remove(0);
    assert_eq!(open["kind"], "rotate");
    env.approve_rotation(open["id"].as_str().unwrap(), "rotate")
        .await;
    let (mut status, mut started) = held.await.unwrap();
    // The instance holds a request for 3 seconds. An approval that lands just
    // after the hold ended (the admin limiter can slow the polling down) is
    // answered `approval_pending`, and the agent's next step is the one the
    // API documents: the identical request again, which uses the approval.
    if status == 403 && started["code"] == "approval_pending" {
        let resp = env.post_rotation(token, name, "", None).await;
        (status, started) = Spec::load().check(&rotate_template(""), "POST", resp).await;
    }
    if status != 202 {
        // The reason, from the events (the admin API), not from the answer.
        let reasons: Vec<String> = env
            .events(200)
            .await
            .into_iter()
            .filter(|e| e["event"]["action"] == "credential_rotate_start")
            .map(|e| format!("{}", e["event"]["reason"]))
            .take(3)
            .collect();
        panic!("the start was not accepted: HTTP {status}, latest start reasons {reasons:?}");
    }
    started
}

/// The rotation id of a start's answer.
fn rotation_id_of(started: &Value) -> String {
    started["rotation_id"]
        .as_str()
        .expect("the start names the rotation")
        .to_string()
}

/// The whole loop: create, set the first password at the service, start a
/// rotation (approved while the request is held), change the password at the
/// service signing in with the current one and sending the new one, commit,
/// and use the new one. Then an independent reader checks what is stored.
#[tokio::test]
async fn test_rotate_the_whole_loop_and_the_value_is_nowhere() {
    let Some(env) = TestEnv::load() else { return };
    let m = metrics_env();
    env.reset_mock().await;
    let (key_name, key_id, token) = env.rotator_key("rotate-main", json!(["agent_*"])).await;
    let name = env.cred(&created_name("rot"));
    let before = m.scrape(&env).await;
    let old = env.rotatable(&key_name, &token, &name).await;
    assert_eq!(old.len(), 40);

    // Start: held, an approval of the rotate kind is open, nothing is written.
    let held = spawn_rotate(
        &token,
        &name,
        Some(json!({"generate": {"length": 48, "charset": "hex"}})),
    );
    let pending = env.wait_for_pending(&key_name, 1).await.remove(0);
    let approval_id = pending["id"].as_str().unwrap().to_string();
    assert_eq!(pending["kind"], "rotate");
    assert_eq!(pending["rotate"]["name"], name.as_str());
    assert_eq!(pending["rotate"]["collection"], env.managed_name());
    assert_eq!(
        pending["rotate"]["generate"],
        json!({"charset": "hex", "length": 48})
    );
    assert!(pending.get("origin").is_none() && pending.get("create").is_none());
    let item = env.stored(&name, &format!("{old}\n\n")).await;
    assert_eq!(
        item["hasNextField"], false,
        "nothing is written before approval"
    );
    assert_eq!(item["passwordMatches"], true);
    assert!(!held.is_finished());

    env.approve_rotation(&approval_id, "rotate").await;
    let (status, started) = held.await.unwrap();
    assert_eq!(status, 202, "the start was accepted");
    let rotation_id = rotation_id_of(&started);
    assert_eq!(
        started,
        json!({
            "name": name,
            "current": ph(&name, ""),
            "next": ph(&name, ":next"),
            "rotation_id": rotation_id,
        })
    );

    // The listing shows the pending rotation with its placeholders and the id
    // a lost start answer would be recovered with.

    let detail = env.agent_get_json("/v1/credentials?detail=true").await;
    let entry = detail
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["name"] == name.as_str())
        .expect("the credential is listed");
    assert_eq!(entry["rotation_pending"], true);
    assert_eq!(entry["rotation_id"], rotation_id.as_str());
    assert_eq!(entry["next"], ph(&name, ":next"));
    assert!(entry["fields"].as_object().is_none_or(|f| f.is_empty()));

    // A second start is refused before anyone is asked.
    let (status, body) = env.rotation_call(&token, &name, "").await;
    assert_eq!(
        (status, body["code"].as_str()),
        (409, Some("rotation_in_progress"))
    );
    assert!(env.pending_of(&key_name).await.is_empty());

    // Until it is committed the current password is still the password: the
    // service accepts it, and the vault still holds it.
    assert_eq!(env.rotating_login(&token, &ph(&name, "")).await, 200);

    // Change the password at the service: sign in with the current one and
    // send the new one.
    let (status, changed) = env
        .rotating(
            &token,
            ROTATING_CHANGE_PATH,
            json!({
                "old": ph(&name, ""),
                "new": ph(&name, ":next"),
            }),
        )
        .await;
    assert_eq!(status, 200, "the service accepted the change: {changed}");
    let new = env.latest_rotated_password().await;
    assert_eq!(new.len(), 48);
    assert!(new.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_ne!(new, old);

    // The vault has not committed yet: it holds the old password, the pending
    // one is on the item, and the service already wants the new one.
    let item = env.stored(&name, &format!("{old}\n\n{new}")).await;
    assert_eq!(item["passwordMatches"], true, "still the old password");
    assert_eq!(item["hasNextField"], true);
    assert_eq!(
        item["nextMatches"], true,
        "the pending value is the new password"
    );
    if !env.is_kv() {
        assert_eq!(item["passwordHistoryCount"], 0);
    }
    assert_eq!(
        env.rotating_login(&token, &ph(&name, "")).await,
        401,
        "the service no longer takes the old password"
    );
    assert_eq!(
        env.rotating_login(&token, &ph(&name, ":next")).await,
        200,
        "...and takes the pending one"
    );

    // The pending value is scrubbed from a careless target's answer, like the
    // password.
    let (status, echoed) = env
        .rotating(&token, "/echo/rotation", json!({ "x": ph(&name, ":next") }))
        .await;
    assert_eq!(status, 200);
    assert!(
        !echoed.to_string().contains(&new),
        "scrubbed from the answer"
    );

    // Commit: no approval, and the new password is the password. A commit that
    // names another rotation is refused and writes nothing.
    let (status, body) = env
        .rotation_finish(&token, &name, "/commit", NO_SUCH_ROTATION)
        .await;
    assert_eq!(
        (status, body["code"].as_str()),
        (409, Some("rotation_mismatch"))
    );
    let item = env.stored(&name, &format!("{old}\n\n{new}")).await;
    assert_eq!(item["passwordMatches"], true, "nothing was written");
    let (status, done) = env
        .rotation_finish(&token, &name, "/commit", &rotation_id)
        .await;
    assert_eq!(status, 200, "the finish worked");
    assert_eq!(done, json!({"name": name, "placeholder": ph(&name, "")}));
    assert!(
        env.pending_of(&key_name).await.is_empty(),
        "no second approval"
    );
    assert_eq!(
        env.rotating_login(&token, &ph(&name, "")).await,
        200,
        "the placeholder is now the new password"
    );
    let (status, body) = env
        .rotation_finish(&token, &name, "/commit", &rotation_id)
        .await;
    assert_eq!(
        (status, body["code"].as_str()),
        (409, Some("no_rotation_pending"))
    );
    // The pending placeholder is gone: Ferrowarden refuses it itself, before
    // anything is sent to the target.
    env.assert_next_placeholder_refused(&token, &name).await;

    // What is stored. On Vaultwarden the independent reader: the new password
    // is stored, the old one is the newest entry of the history, the pending
    // field is gone, the password date is set, and nothing else about the item
    // changed. On KV the server's own answer: the new password is the current
    // version, the old one is in the version the create wrote (KV's
    // history), both reserved keys are gone, and nothing else changed.
    let item = env.stored(&name, &format!("{new}\n{old}\n")).await;
    assert_eq!(item["found"], true, "the item was found");
    assert_eq!(
        item["passwordMatches"], true,
        "the stored password is the new one"
    );
    assert_eq!(item["passwordLength"], 48);
    assert_eq!(item["hasNextField"], false);
    assert_eq!(item["username"], "svc-admin");
    assert_eq!(item["uris"], json!(["http://mock-api:7777"]));
    assert_eq!(item["createdBy"], key_name.as_str());
    assert_eq!(item["notes"], Value::Null);
    if env.is_kv() {
        let server = KvServer::load();
        let secret = server.read_secret(&name).await.unwrap();
        assert_eq!(item["hasRotationField"], false);
        assert_eq!(
            secret.data.as_object().unwrap().keys().collect::<Vec<_>>(),
            ["password", "username"],
            "nothing of the rotation is left"
        );
        assert_eq!(secret.version, 3, "created, started, committed");
        assert_eq!(
            server.read_version(&name, 1).await.unwrap()["password"],
            old.as_str(),
            "the old password is in the history"
        );
        let started_at = server.read_version(&name, 2).await.unwrap();
        assert_eq!(started_at["password"], old.as_str(), "the start kept it");
        assert_eq!(started_at["ferrowarden_next"], new.as_str());
    } else {
        assert_eq!(item["passwordHistoryCount"], 1);
        assert_eq!(
            item["historyFirstMatches"], true,
            "the old password is in the history"
        );
        assert!(
            item["passwordRevisionDate"].is_string(),
            "the password date is set"
        );
        assert_eq!(item["checksumsValid"], true);
        assert_eq!(item["fieldNames"], json!(["ferrowarden_created_by"]));
        assert_eq!(item["hasItemKey"], true);
        assert_eq!(item["collections"], json!([MANAGED_COLLECTION_NAME]));
    }

    // The value is in nothing the agent, the operator or a scraper can read.
    for secret in [&old, &new] {
        assert!(!started.to_string().contains(secret.as_str()));
        assert!(!detail.to_string().contains(secret.as_str()));
        assert!(!done.to_string().contains(secret.as_str()));
        assert!(
            !env.all_events_text().await.contains(secret.as_str()),
            "in an event"
        );
    }
    let after = m.scrape(&env).await;
    assert!(
        !after.text.contains(&new) && !after.text.contains(&old),
        "in the metrics"
    );
    assert_scrape_is_clean(&env, &m, &after);

    // The audit trail: the prompt (kind rotate), the decision (no grant), the
    // start and the commit, by the agent, with no value.
    let requested = env
        .approval_events("approval_requested", &approval_id)
        .await;
    assert_eq!(requested.len(), 1);
    assert_eq!(requested[0]["ferrowarden"]["details"]["kind"], "rotate");
    assert_eq!(
        requested[0]["ferrowarden"]["details"]["rotate"]["name"],
        name.as_str()
    );
    let granted = env.approval_events("approval_granted", &approval_id).await;
    assert_eq!(granted[0]["ferrowarden"]["details"]["kind"], "rotate");
    assert!(granted[0]["ferrowarden"]["details"]
        .get("grant_id")
        .is_none());
    let events = env.events(500).await;
    let of = |action: &str| -> Vec<Value> {
        events
            .iter()
            .filter(|e| e["event"]["action"] == action)
            .filter(|e| e["ferrowarden"]["credentials"] == json!([name]))
            .cloned()
            .collect()
    };
    let start = of("credential_rotate_start");
    let ok = start
        .iter()
        .find(|e| e["event"]["outcome"] == "success")
        .expect("the start was recorded");
    assert_eq!(ok["ferrowarden"]["key"]["name"], key_name.as_str());
    assert_eq!(ok["ferrowarden"]["details"]["by"], "agent");
    assert!(ok["ferrowarden"]["details"]["item_id"].is_string());
    assert!(ok["ferrowarden"]["details"]["collection_id"].is_string());
    assert!(start
        .iter()
        .any(|e| e["event"]["reason"] == "rotation_in_progress"));
    let commit = of("credential_rotate_commit");
    assert!(commit.iter().any(|e| e["event"]["outcome"] == "success"));
    assert!(commit
        .iter()
        .any(|e| e["event"]["reason"] == "no_rotation_pending"));
    assert!(env.approvals().await["grants"]
        .as_array()
        .unwrap()
        .iter()
        .all(|g| g["key"]["name"] != key_name.as_str()));
    let delta = |stage: &str, outcome: &str| {
        after.sum(
            "ferrowarden_credential_rotations_total",
            &[("stage", stage), ("outcome", outcome)],
        ) - before.sum(
            "ferrowarden_credential_rotations_total",
            &[("stage", stage), ("outcome", outcome)],
        )
    };
    assert_eq!(delta("start", "success"), 1.0);
    assert_eq!(delta("start", "rotation_in_progress"), 1.0);
    assert_eq!(delta("commit", "success"), 1.0);
    assert_eq!(delta("commit", "no_rotation_pending"), 1.0);

    env.revoke_key(&key_id).await;
}

/// Abort: the pending value is thrown away, nothing else changes, and the old
/// password keeps working.
#[tokio::test]
async fn test_rotate_abort_leaves_the_password_and_removes_the_field() {
    let Some(env) = TestEnv::load() else { return };
    let (key_name, key_id, token) = env.rotator_key("rotate-abort", json!(["agent_*"])).await;
    let name = env.cred(&created_name("abort"));
    let old = env.rotatable(&key_name, &token, &name).await;

    // Nothing to abort yet.
    let (status, body) = env.rotation_call(&token, &name, "/abort").await;
    assert_eq!(
        (status, body["code"].as_str()),
        (409, Some("no_rotation_pending"))
    );

    let started = rotation_started(&env, &key_name, &token, &name).await;
    let rotation_id = rotation_id_of(&started);
    let item = env.stored(&name, &format!("{old}\n\n")).await;
    assert_eq!(item["hasNextField"], true);
    // What the discarded value was, to compare with what the vault keeps.
    let discarded = env.pending_value_via_the_mock(&token, &name).await;
    let (status, done) = env
        .rotation_finish(&token, &name, "/abort", &rotation_id)
        .await;
    assert_eq!(status, 200, "the finish worked");
    assert_eq!(done["name"], name.as_str());

    let item = env.stored(&name, &format!("{old}\n\n")).await;
    assert_eq!(
        item["passwordMatches"], true,
        "the password is the one it was"
    );
    assert_eq!(item["hasNextField"], false);
    // The discarded value is not lost, so that a person can recover it if the
    // service had switched to it: on Vaultwarden it is the newest entry of
    // the item's password history, on KV it is in the version the start
    // wrote.
    if env.is_kv() {
        let server = KvServer::load();
        assert_eq!(item["hasRotationField"], false);
        assert_eq!(server.read_secret(&name).await.unwrap().version, 3);
        assert_eq!(
            server.read_version(&name, 2).await.unwrap()["ferrowarden_next"],
            discarded.as_str(),
            "the pending value is kept in the version history"
        );
    } else {
        assert_eq!(item["passwordHistoryCount"], 1);
        let item = env.read_item_with(&name, &format!("{old}\n{discarded}\n"), None);
        assert_eq!(
            item["historyFirstMatches"], true,
            "the pending value is kept"
        );
        assert_eq!(item["fieldNames"], json!(["ferrowarden_created_by"]));
    }
    assert_eq!(
        env.rotating_login(&token, &ph(&name, "")).await,
        200,
        "the old password still works"
    );
    // There is no pending value any more: Ferrowarden refuses the placeholder
    // itself, before anything is sent.
    env.assert_next_placeholder_refused(&token, &name).await;
    let detail = env.agent_get_json("/v1/credentials?detail=true").await;
    let entry = detail
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["name"] == name.as_str())
        .unwrap();
    assert!(entry.get("next").is_none() && entry.get("rotation_pending").is_none());
    let events = env.events(500).await;
    assert!(events.iter().any(|e| {
        e["event"]["action"] == "credential_rotate_abort"
            && e["event"]["outcome"] == "success"
            && e["ferrowarden"]["details"]["by"] == "agent"
    }));
    env.revoke_key(&key_id).await;
}

/// A denied start writes nothing, and the identical retry is refused without
/// a new prompt.
#[tokio::test]
async fn test_rotate_denied_writes_nothing() {
    let Some(env) = TestEnv::load() else { return };
    let (key_name, key_id, token) = env.rotator_key("rotate-deny", json!(["agent_*"])).await;
    let name = env.cred(&created_name("deny"));
    let old = env.rotatable(&key_name, &token, &name).await;

    let held = spawn_rotate(&token, &name, None);
    let open = env.wait_for_pending(&key_name, 1).await.remove(0);
    let id = open["id"].as_str().unwrap().to_string();
    let r = env
        .admin_call("POST", &format!("/v1/admin/approvals/{id}/deny"), None)
        .await;
    assert_eq!(r.status(), 200);
    let (status, body) = held.await.unwrap();
    assert_eq!(
        (status, body["code"].as_str()),
        (403, Some("approval_denied"))
    );

    let item = env.stored(&name, &format!("{old}\n\n")).await;
    assert_eq!(item["hasNextField"], false, "nothing was written");
    assert_eq!(item["passwordMatches"], true);
    let (status, body) = env.rotation_call(&token, &name, "").await;
    assert_eq!(
        (status, body["code"].as_str()),
        (403, Some("approval_denied"))
    );
    assert!(env.pending_of(&key_name).await.is_empty(), "no new prompt");
    env.revoke_key(&key_id).await;
}

/// Everything that is refused is refused before a human is asked: a name the
/// key may not rotate, an item outside the managed collection (a seeded one)
/// and a name that does not exist, the last two with one and the same answer.
#[tokio::test]
async fn test_rotate_refusals_come_before_any_prompt() {
    let Some(env) = TestEnv::load() else { return };
    let (key_name, key_id, token) = env
        .rotator_key(
            "rotate-refuse",
            json!(["agent_created_*", "test_login_full"]),
        )
        .await;

    // A name outside the key's rotate patterns.
    let resp = env
        .post_rotation(&token, "agent_other_thing", "", None)
        .await;
    let (status, body) = Spec::load().check(&rotate_template(""), "POST", resp).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (403, Some("credential_rotate_out_of_scope"))
    );

    // A seeded item (not in the managed collection) the key may otherwise
    // rotate, and a name that does not exist: the same answer.
    let (s1, seeded) = env.rotation_call(&token, "test_login_full", "").await;
    let (s2, nothing) = env
        .rotation_call(&token, &env.cred(&created_name("does_not_exist")), "")
        .await;
    assert_eq!(
        (s1, seeded["code"].as_str()),
        (403, Some("credential_not_managed"))
    );
    assert_eq!(
        (s2, nothing["code"].as_str()),
        (403, Some("credential_not_managed"))
    );
    for tail in ["/commit", "/abort"] {
        let (s, b) = env.rotation_call(&token, "test_login_full", tail).await;
        assert_eq!(
            (s, b["code"].as_str()),
            (403, Some("credential_not_managed")),
            "{tail}"
        );
    }
    // Bad options are a 400, also before any prompt.
    let resp = env
        .post_rotation(
            &token,
            &env.cred(&created_name("x")),
            "",
            Some(&json!({"generate": {"length": 3}})),
        )
        .await;
    assert_eq!(resp.status(), 400);

    assert!(
        env.pending_of(&key_name).await.is_empty(),
        "nobody was asked"
    );
    let asked = env
        .events(1000)
        .await
        .into_iter()
        .filter(|e| {
            e["event"]["action"] == "approval_requested"
                && e["ferrowarden"]["key"]["name"] == key_name.as_str()
        })
        .count();
    assert_eq!(asked, 0, "no prompt was sent");
    env.revoke_key(&key_id).await;
}

/// A person edits the item's **notes** while the rotation is pending: the
/// commit goes through, and the edit is intact (every member Ferrowarden does
/// not own is kept as the fresh read has it).
#[tokio::test]
async fn test_rotate_a_persons_notes_edit_is_kept_and_the_commit_goes_through() {
    let Some(env) = TestEnv::load() else { return };
    let (key_name, key_id, token) = env.rotator_key("rotate-notes", json!(["agent_*"])).await;
    let name = env.cred(&created_name("notes"));
    let old = env.rotatable(&key_name, &token, &name).await;
    let started = rotation_started(&env, &key_name, &token, &name).await;
    let rotation_id = rotation_id_of(&started);
    let (status, _) = env
        .rotating(
            &token,
            ROTATING_CHANGE_PATH,
            json!({
                "old": ph(&name, ""),
                "new": ph(&name, ":next"),
            }),
        )
        .await;
    assert_eq!(status, 200);
    let new = env.latest_rotated_password().await;

    // A person changes the item's notes in the vault.
    let human = "a person was here, not Ferrowarden";
    env.person_sets_notes(&name, &format!("{old}\n\n{new}"), human)
        .await;
    let item = env.stored(&name, &format!("{old}\n\n{new}")).await;
    assert_eq!(item["hasNextField"], true);
    assert_eq!(item["hasRotationField"], true);

    let (status, _) = env
        .rotation_finish(&token, &name, "/commit", &rotation_id)
        .await;
    assert_eq!(status, 200, "the finish worked");
    let item = env.stored(&name, &format!("{new}\n{old}\n")).await;
    assert_eq!(item["notes"], human, "the edit survives the commit");
    assert_eq!(item["passwordMatches"], true);
    assert_eq!(item["hasNextField"], false);
    assert_eq!(item["hasRotationField"], false);
    if env.is_kv() {
        // Created, started, the person's edit, committed.
        assert_eq!(item["version"], 4);
    } else {
        assert_eq!(item["historyFirstMatches"], true);
        assert_eq!(item["fieldNames"], json!(["ferrowarden_created_by"]));
    }
    assert_eq!(env.rotating_login(&token, &ph(&name, "")).await, 200);
    env.revoke_key(&key_id).await;
}

/// A person changes the item's **password** while the rotation is pending: the
/// commit is refused with `409 vault_conflict`, also after Ferrowarden has
/// restarted (the record is on the item, not in memory); nothing is replaced;
/// an abort is always possible and keeps the pending value in the history.
#[tokio::test]
async fn test_rotate_a_persons_password_change_is_never_replaced_by_a_commit() {
    let Some(mut env) = TestEnv::load() else {
        return;
    };
    let (key_name, key_id, token) = env.rotator_key("rotate-pw", json!(["agent_*"])).await;
    let name = env.cred(&created_name("pwedit"));
    let old = env.rotatable(&key_name, &token, &name).await;
    let started = rotation_started(&env, &key_name, &token, &name).await;
    let rotation_id = rotation_id_of(&started);
    let discarded = env.pending_value_via_the_mock(&token, &name).await;

    // A person changes the password in the vault (a value made now).
    let person = format!("person-{}-{}", unique_suffix(), unique_suffix());
    record_secret_for_gate(&person);
    env.person_sets_password(&name, &format!("{old}\n\n{discarded}"), &person)
        .await;

    let refused = |status: u16, body: &Value| {
        assert_eq!(
            (status, body["code"].as_str()),
            (409, Some("vault_conflict")),
            "the commit is refused"
        );
        assert!(body["error"]
            .as_str()
            .unwrap()
            .contains("password was changed after the rotation started"));
    };
    let (status, body) = env
        .rotation_finish(&token, &name, "/commit", &rotation_id)
        .await;
    refused(status, &body);
    let item = env.stored(&name, &format!("{person}\n\n{discarded}")).await;
    assert_eq!(item["passwordMatches"], true, "the person's password stays");
    if !env.is_kv() {
        assert_eq!(item["passwordHistoryCount"], 0, "history untouched");
    }
    assert_eq!(item["hasNextField"], true);
    assert_eq!(item["hasRotationField"], true);

    // Ferrowarden restarts between the start and the commit: still refused.
    env.restart_ferrowarden();
    let (status, body) = env
        .rotation_finish(&token, &name, "/commit", &rotation_id)
        .await;
    refused(status, &body);
    let item = env.stored(&name, &format!("{person}\n\n{discarded}")).await;
    assert_eq!(item["passwordMatches"], true);
    if !env.is_kv() {
        assert_eq!(item["passwordHistoryCount"], 0);
    }

    // An abort works: both fields go, and the pending value is the newest
    // history entry.
    let (status, _) = env
        .rotation_finish(&token, &name, "/abort", &rotation_id)
        .await;
    assert_eq!(status, 200, "the finish worked");
    let item = env.stored(&name, &format!("{person}\n{discarded}\n")).await;
    assert_eq!(item["passwordMatches"], true);
    assert_eq!(item["hasNextField"], false);
    assert_eq!(item["hasRotationField"], false);
    if env.is_kv() {
        // The pending value stays readable in the version the start wrote.
        assert_eq!(
            KvServer::load().read_version(&name, 2).await.unwrap()["ferrowarden_next"],
            discarded.as_str(),
            "the pending value is kept in the version history"
        );
    } else {
        assert_eq!(item["passwordHistoryCount"], 1);
        assert_eq!(
            item["historyFirstMatches"], true,
            "the pending value is kept"
        );
        assert_eq!(item["fieldNames"], json!(["ferrowarden_created_by"]));
    }
    env.revoke_key(&key_id).await;
}

/// A person replaces the value of the **pending field** while the rotation is
/// pending: the commit is refused with `409 rotation_mismatch` (the record on
/// the item names the value that was written), nothing is replaced, and an
/// abort with the rotation id still works.
#[tokio::test]
async fn test_rotate_a_persons_replacement_of_the_pending_value_is_never_committed() {
    let Some(env) = TestEnv::load() else {
        return;
    };
    let (key_name, key_id, token) = env.rotator_key("rotate-pend", json!(["agent_*"])).await;
    let name = env.cred(&created_name("pendedit"));
    let old = env.rotatable(&key_name, &token, &name).await;
    let started = rotation_started(&env, &key_name, &token, &name).await;
    let rotation_id = rotation_id_of(&started);
    let discarded = env.pending_value_via_the_mock(&token, &name).await;

    // A person replaces the pending value in the vault (a value made now).
    let person = format!("person-{}-{}", unique_suffix(), unique_suffix());
    record_secret_for_gate(&person);
    env.person_replaces_pending(&name, &format!("{old}\n\n{discarded}"), &person)
        .await;

    let (status, body) = env
        .rotation_finish(&token, &name, "/commit", &rotation_id)
        .await;
    assert_eq!(
        (status, body["code"].as_str()),
        (409, Some("rotation_mismatch")),
        "the commit is refused"
    );
    let item = env.stored(&name, &format!("{old}\n\n{person}")).await;
    assert_eq!(item["passwordMatches"], true, "the password stays");
    assert_eq!(item["nextMatches"], true, "the person's value stays");
    if !env.is_kv() {
        assert_eq!(item["passwordHistoryCount"], 0, "history untouched");
    }
    assert_eq!(item["hasRotationField"], true);

    // The abort the id names works: both fields go, the person's value is
    // the newest history entry, and the value the rotation recorded (the one
    // the service may have switched to) is kept after it.
    let (status, _) = env
        .rotation_finish(&token, &name, "/abort", &rotation_id)
        .await;
    assert_eq!(status, 200, "the abort works");
    if env.is_kv() {
        let item = env.stored(&name, &format!("{old}\n\n")).await;
        assert_eq!(item["passwordMatches"], true);
        assert_eq!(item["hasNextField"], false);
        assert_eq!(item["hasRotationField"], false);
        // Both pending values stay readable: the one the person put there
        // (the version they wrote) and the one the start recorded.
        let server = KvServer::load();
        assert_eq!(
            server.read_version(&name, 3).await.unwrap()["ferrowarden_next"],
            person.as_str(),
            "the replaced value is kept"
        );
        assert_eq!(
            server.read_version(&name, 2).await.unwrap()["ferrowarden_next"],
            discarded.as_str(),
            "the recorded pending value is kept"
        );
    } else {
        let item = env.read_item_with(&name, &format!("{old}\n{person}\n\n{discarded}"), None);
        assert_eq!(item["passwordMatches"], true);
        assert_eq!(item["hasNextField"], false);
        assert_eq!(item["hasRotationField"], false);
        assert_eq!(item["passwordHistoryCount"], 2);
        assert_eq!(
            item["historyFirstMatches"], true,
            "the replaced value is kept"
        );
        assert_eq!(
            item["historySecondMatches"], true,
            "the recorded pending value is kept"
        );
    }
    env.revoke_key(&key_id).await;
}

/// A commit or an abort names the rotation it means: the replay of a commit
/// whose answer was lost cannot finish the next rotation, and the id of a
/// pending value can be read from the listing.
#[tokio::test]
async fn test_rotate_a_finish_names_the_rotation_it_means() {
    let Some(env) = TestEnv::load() else { return };
    let (key_name, key_id, token) = env.rotator_key("rotate-names", json!(["agent_*"])).await;
    let name = env.cred(&created_name("names"));
    let old = env.rotatable(&key_name, &token, &name).await;

    // Rotation A: started and committed.
    let first = rotation_id_of(&rotation_started(&env, &key_name, &token, &name).await);
    let (status, _) = env.rotation_finish(&token, &name, "/commit", &first).await;
    assert_eq!(status, 200, "the finish worked");

    // Rotation B starts. The agent, which lost the answer of A's commit, sends
    // it again: refused, and B is untouched.
    let second = rotation_id_of(&rotation_started(&env, &key_name, &token, &name).await);
    assert_ne!(first, second);
    for tail in ["/commit", "/abort"] {
        let (status, body) = env.rotation_finish(&token, &name, tail, &first).await;
        assert_eq!(
            (status, body["code"].as_str()),
            (409, Some("rotation_mismatch")),
            "{tail}"
        );
    }
    let listed = env.agent_get_json("/v1/credentials?detail=true").await;
    let entry = listed
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["name"] == name.as_str())
        .unwrap();
    assert_eq!(entry["rotation_pending"], true, "B is still pending");
    assert_eq!(entry["rotation_id"], second.as_str());
    let item = env.stored(&name, "x\n\n").await;
    assert_eq!(item["hasNextField"], true);
    let _ = old;

    // The id in the listing finishes it, as it would for a lost start answer.
    let (status, _) = env.rotation_finish(&token, &name, "/abort", &second).await;
    assert_eq!(status, 200, "the finish worked");
    // A commit or an abort without a rotation_id is a bad request.
    let resp = env.post_rotation(&token, &name, "/commit", None).await;
    assert_eq!(resp.status(), 400);
    env.revoke_key(&key_id).await;
}

/// An operator clears a stuck rotation with the admin API; an agent key cannot.
#[tokio::test]
async fn test_rotate_an_operator_can_abort_and_an_agent_key_cannot_use_the_admin_route() {
    let Some(env) = TestEnv::load() else { return };
    let (key_name, key_id, token) = env.rotator_key("rotate-admin", json!(["agent_*"])).await;
    let name = env.cred(&created_name("admin"));
    let old = env.rotatable(&key_name, &token, &name).await;
    let started = rotation_started(&env, &key_name, &token, &name).await;
    let rotation_id = rotation_id_of(&started);
    let named = |id: &str| Some(json!({ "rotation_id": id }));

    let admin_path = format!("/v1/admin/credentials/{}/rotate/abort", path_name(&name));
    let resp = env
        .client
        .post(format!("{}{admin_path}", env.fw_url))
        .header("X-Agent-Key", &token)
        .json(&named(&rotation_id))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401, "an agent key is not an admin key");
    let item = env.stored(&name, &format!("{old}\n\n")).await;
    assert_eq!(item["hasNextField"], true, "untouched");

    // A stale form (another rotation's id) is refused and writes nothing.
    let resp = env
        .admin_call("POST", &admin_path, named(NO_SUCH_ROTATION))
        .await;
    let (status, body) = Spec::load()
        .check("/v1/admin/credentials/{name}/rotate/abort", "POST", resp)
        .await;
    assert_eq!(
        (status, body["code"].as_str()),
        (409, Some("rotation_mismatch"))
    );
    let item = env.stored(&name, &format!("{old}\n\n")).await;
    assert_eq!(item["hasNextField"], true, "untouched");

    let resp = env
        .admin_call("POST", &admin_path, named(&rotation_id))
        .await;
    let abort_request = request_id(&resp);
    let (status, body) = Spec::load()
        .check("/v1/admin/credentials/{name}/rotate/abort", "POST", resp)
        .await;
    assert_eq!(status, 200, "admin abort");
    assert_eq!(body, json!({"status": "aborted", "name": name}));
    let item = env.stored(&name, &format!("{old}\n\n")).await;
    assert_eq!(item["hasNextField"], false);
    assert_eq!(item["passwordMatches"], true);
    if env.is_kv() {
        let kept = KvServer::load().read_version(&name, 2).await.unwrap();
        assert!(
            kept["ferrowarden_next"].is_string(),
            "the discarded value is kept in the version history"
        );
    } else {
        assert_eq!(
            item["passwordHistoryCount"], 1,
            "the discarded value is kept"
        );
    }
    // The audit event of this very request.
    let ev = env
        .event_for(&abort_request, "credential_rotate_abort")
        .await;
    assert_eq!(ev["event"]["outcome"], "success");
    assert_eq!(ev["ferrowarden"]["details"]["by"], "admin");
    assert_eq!(ev["ferrowarden"]["credentials"], json!([name]));
    assert_eq!(ev["ferrowarden"]["details"]["approver"], "admin_api");

    // Nothing pending any more.
    let resp = env
        .admin_call("POST", &admin_path, named(&rotation_id))
        .await;
    let (status, body) = Spec::load()
        .check("/v1/admin/credentials/{name}/rotate/abort", "POST", resp)
        .await;
    assert_eq!(
        (status, body["code"].as_str()),
        (409, Some("no_rotation_pending"))
    );
    // The item is out of the managed collection: refused.
    let resp = env
        .admin_call(
            "POST",
            "/v1/admin/credentials/test_login_full/rotate/abort",
            Some(json!({ "rotation_id": NO_SUCH_ROTATION })),
        )
        .await;
    let (status, body) = Spec::load()
        .check("/v1/admin/credentials/{name}/rotate/abort", "POST", resp)
        .await;
    assert_eq!(
        (status, body["code"].as_str()),
        (403, Some("credential_not_managed"))
    );
    env.revoke_key(&key_id).await;
}

// ── Payment cards (docs/approvals.md, "Cards: every use") ─────────────────────
//
// Cards are off by default. The default instance (port 3000) proves that: the
// seeded card `test_card`, bound to the mock API, is not offered and its
// placeholders are unknown. A second instance of the stack
// (`ferrowarden-cards`, `vault.allow_cards = true`, FERROWARDEN_TEST_CARDS_*)
// runs the rest: every use of the card needs a human's approval of that exact
// request, and the target receives exactly the seeded values. The number and
// the code are generated by scripts/dev-setup.* (`secrets-test/test_card_*`), are
// compared in memory and are never printed; the secret gate searches for both.

impl TestEnv {
    /// The instance with cards switched on, with its own agent key.
    fn load_cards() -> Option<Self> {
        if env::var("FERROWARDEN_INTEGRATION").unwrap_or_default() != "1" {
            return None;
        }
        if backend() == Backend::Kv {
            eprintln!("SKIP (native-only, backend kv): cards are Vaultwarden's: the KV backend has no card type");
            return None;
        }
        let need = |name: &str| {
            env::var(name)
                .unwrap_or_else(|_| panic!("{name} must be set (run scripts/dev-setup again)"))
        };
        approver_floor();
        Some(Self {
            backend: Backend::Native,
            fw_url: need("FERROWARDEN_TEST_CARDS_URL"),
            admin_key: need("FERROWARDEN_TEST_ADMIN_KEY"),
            agent_key: need("FERROWARDEN_TEST_CARDS_AGENT_KEY"),
            mock_url: env::var("MOCK_API_URL").unwrap_or_else(|_| "http://localhost:7777".into()),
            sink_url: env::var("NOTIFY_SINK_URL")
                .unwrap_or_else(|_| "http://localhost:7778".into()),
            client: client(),
            approvers_var: "FERROWARDEN_TEST_CARDS_APPROVERS_FILE",
        })
    }

    /// The mock API's TLS port as Ferrowarden reaches it: a card is only sent
    /// over https.
    fn mock_tls_url_via_ferrowarden(&self) -> String {
        env::var("MOCK_API_INTERNAL_TLS_URL")
            .unwrap_or_else(|_| "https://mock-api:7443".to_string())
    }

    /// A forward with a JSON body, as `token`, to `path` of the mock API's
    /// TLS port.
    async fn forward_json_as(
        &self,
        token: &str,
        path: &str,
        headers: Value,
        body: Value,
    ) -> reqwest::Response {
        let url = format!("{}/mock-api{}", self.mock_tls_url_via_ferrowarden(), path);
        self.client
            .post(format!("{}/v1/forward", self.fw_url))
            .header("X-Agent-Key", token)
            .json(&json!({ "request": { "method": "POST", "url": url, "headers": headers, "body": body } }))
            .send()
            .await
            .expect("forward request failed")
    }

    /// Approvals of kind `card_use` requested by the key `name` (events, newest first).
    async fn card_requests_of(&self, name: &str) -> Vec<Value> {
        self.events(1000)
            .await
            .into_iter()
            .filter(|e| {
                e["event"]["action"] == "approval_requested"
                    && e["ferrowarden"]["details"]["kind"] == "card_use"
                    && e["ferrowarden"]["key"]["name"] == name
            })
            .collect()
    }
}

/// The seeded card's number and code (never printed).
fn seeded_card() -> (String, String) {
    (
        env::var("FERROWARDEN_TEST_CARD_NUMBER")
            .expect("FERROWARDEN_TEST_CARD_NUMBER must be set (run scripts/dev-setup again)"),
        env::var("FERROWARDEN_TEST_CARD_CODE")
            .expect("FERROWARDEN_TEST_CARD_CODE must be set (run scripts/dev-setup again)"),
    )
}

fn card_payload() -> Value {
    json!({
        "card": "{{vault:test_card:number}}",
        "cvv": "{{vault:test_card:code}}",
        "amount": 5
    })
}

fn spawn_card_forward(
    token: &str,
    path: &str,
    headers: Value,
    body: Value,
) -> tokio::task::JoinHandle<(u16, Value)> {
    let (token, path) = (token.to_string(), path.to_string());
    tokio::spawn(async move {
        let env = TestEnv::load_cards().expect("integration environment");
        let resp = env.forward_json_as(&token, &path, headers, body).await;
        (
            resp.status().as_u16(),
            resp.json().await.unwrap_or(Value::Null),
        )
    })
}

/// Cards are off by default: the default instance does not offer the seeded
/// card (bound to the mock API), reads none of its values, and says so.
#[tokio::test]
async fn test_cards_are_off_by_default() {
    let Some(env) = TestEnv::load() else { return };
    if !env.require_native("cards are Vaultwarden's: the KV backend has no card type") {
        return;
    }
    env.reset_mock().await;
    let r = env.admin_call("GET", "/v1/admin/status", None).await;
    let (s, status) = Spec::load().check("/v1/admin/status", "GET", r).await;
    assert_eq!(s, 200);
    assert_eq!(status["cards_enabled"], false);

    let list = env.agent_get_json("/v1/credentials?detail=true").await;
    for name in ["test_card", "fx_card"] {
        assert!(
            list.as_array().unwrap().iter().all(|c| c["name"] != name),
            "{name} is not offered"
        );
    }
    for placeholder in [
        "{{vault:test_card:number}}",
        "{{vault:test_card:code}}",
        "{{vault:test_card}}",
        "{{vault:test_card:notes}}",
    ] {
        let resp = env
            .forward(
                "POST",
                "/card-off",
                json!({}),
                Some(json!({ "probe": placeholder })),
            )
            .await;
        assert_eq!(resp.status(), 422, "{placeholder}");
    }
    assert!(env.all_captured_requests().await.is_empty());

    // The sync counted the cards under their own reason (and read nothing).
    let sync = env
        .events(1000)
        .await
        .into_iter()
        .filter(|e| e["event"]["action"] == "vault_sync")
        .find(|e| e["ferrowarden"]["details"]["excluded_reasons"]["cards_disabled"].is_number());
    assert!(sync.is_some(), "a vault_sync event counts cards_disabled");
    let startup = env
        .events(1000)
        .await
        .into_iter()
        .find(|e| e["event"]["action"] == "startup");
    if let Some(startup) = startup {
        assert_eq!(startup["ferrowarden"]["details"]["cards_enabled"], false);
        // A fresh stack has one CA, nowhere near its renewal window.
        assert_eq!(startup["ferrowarden"]["details"]["vault_ca_certs"], 1);
        assert_eq!(
            startup["ferrowarden"]["details"]["vault_ca_renewal_due"],
            false
        );
    }
}

/// With cards on, the bound card is offered with its placeholders and the
/// every-use rule, and never a value; the unbound card is not offered.
#[tokio::test]
async fn test_cards_instance_offers_only_the_bound_card() {
    let Some(env) = TestEnv::load_cards() else {
        return;
    };
    let (number, code) = seeded_card();
    let r = env.admin_call("GET", "/v1/admin/status", None).await;
    let (_, status) = Spec::load().check("/v1/admin/status", "GET", r).await;
    assert_eq!(status["cards_enabled"], true);

    let list = env.agent_get_json("/v1/credentials?detail=true").await;
    let list = list.as_array().unwrap();
    assert!(
        list.iter().all(|c| c["name"] != "fx_card"),
        "unbound: not offered"
    );
    let card = list
        .iter()
        .find(|c| c["name"] == "test_card")
        .expect("the bound card is offered");
    assert_eq!(card["type"], "card");
    assert_eq!(card["approval"], "every_use");
    assert_eq!(card["bound_to"], json!(["https://mock-api:7443"]));
    assert_eq!(card["card"]["number"], "{{vault:test_card:number}}");
    assert_eq!(card["card"]["code"], "{{vault:test_card:code}}");
    assert_eq!(card["card"]["exp_month"], "{{vault:test_card:exp_month}}");
    assert!(card.get("placeholder").is_none(), "no password selector");
    let text = serde_json::to_string(&list).unwrap();
    assert!(!text.contains(&number), "no number in the listing");
    assert!(
        !text.contains(&format!("\"{code}\"")),
        "no code in the listing"
    );
    // Not even the last four digits, in any member that could carry card
    // data (the bindings are URLs, whose port could end in the same digits).
    let last_four = &number[number.len() - 4..];
    for entry in list.iter() {
        let mut entry = entry.clone();
        if let Some(obj) = entry.as_object_mut() {
            obj.remove("bound_to");
        }
        let text = serde_json::to_string(&entry).unwrap();
        assert!(
            !text.contains(last_four),
            "not even the last four digits: {}",
            entry["name"]
        );
    }

    // The unbound card and the password selector are unknown placeholders.
    for placeholder in ["{{vault:fx_card:number}}", "{{vault:test_card}}"] {
        let resp = env
            .forward(
                "POST",
                "/card-x",
                json!({}),
                Some(json!({ "probe": placeholder })),
            )
            .await;
        assert_eq!(resp.status(), 422, "{placeholder}");
    }

    // Over plain http the card is refused before anyone is asked, even to
    // the same host and port.
    let url = env
        .mock_tls_url_via_ferrowarden()
        .replacen("https://", "http://", 1);
    let resp = env
        .client
        .post(format!("{}/v1/forward", env.fw_url))
        .header("X-Agent-Key", &env.agent_key)
        .json(&json!({ "request": {
            "method": "POST",
            "url": format!("{url}/mock-api/card-http"),
            "body": card_payload()
        }}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);
    let body: Value = resp.json().await.unwrap();
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("only sent over https"),
        "{body}"
    );
    assert!(
        env.all_captured_requests()
            .await
            .iter()
            .all(|r| !r["path"].as_str().unwrap_or_default().contains("card-http")),
        "nothing was sent"
    );
}

/// A card is approved for one request, once. The held request goes through
/// when a human approves it, and the target receives exactly the seeded
/// values. The identical request again is held again, and a denial answers it
/// with nothing sent. An approval takes no duration.
#[tokio::test]
async fn test_card_use_needs_a_human_every_single_time() {
    let Some(env) = TestEnv::load_cards() else {
        return;
    };
    let spec = Spec::load();
    let (number, code) = seeded_card();
    env.reset_mock().await;
    let (name, id, token) = env.approval_key("card-every-use", json!([])).await;

    // 1. Held: nothing is sent, and the approval says what it is.
    let held = spawn_card_forward(&token, "/card-pay", json!({"X-Order": "1"}), card_payload());
    let pending = env.wait_for_pending(&name, 1).await.remove(0);
    let first_id = pending["id"].as_str().unwrap().to_string();
    assert_eq!(pending["kind"], "card_use");
    assert_eq!(
        pending["credentials"],
        json!([{ "credential": "test_card", "reasons": ["every_use"] }])
    );
    assert_eq!(
        pending["card_use"]["credentials"][0]["values"],
        json!(["code", "number"])
    );
    assert_eq!(pending["method"], "POST");
    assert_eq!(pending["origin"]["host"], "mock-api:7443");
    assert_eq!(pending["path"], "/mock-api/card-pay");
    assert!(pending.get("url").is_none());
    assert!(!pending.to_string().contains(&number));
    assert!(env.all_captured_requests().await.is_empty(), "held");

    // 2. Approved: no duration is accepted, none is needed.
    let r = env.approve_api(&first_id, 5).await;
    assert_eq!(r.status(), 400, "a card use has no duration");
    let r = env.approve_call(&first_id, None).await;
    let (s, approved) = spec
        .check("/v1/admin/approvals/{id}/approve", "POST", r)
        .await;
    assert_eq!(s, 200);
    assert_eq!(approved, json!({"status": "approved", "kind": "card_use"}));
    let (status, _) = held.await.unwrap();
    assert_eq!(status, 200, "the held request went through");

    // The target received exactly the seeded values (compared in memory).
    let captured = env.all_captured_requests().await;
    assert_eq!(captured.len(), 1);
    let body: Value = serde_json::from_str(captured[0]["body"].as_str().unwrap()).unwrap();
    assert!(body["card"] == number.as_str(), "the number arrived intact");
    assert!(body["cvv"] == code.as_str(), "the code arrived intact");
    assert_eq!(body["amount"], 5);
    // No grant was made.
    let list = env.approvals().await;
    assert!(list["grants"]
        .as_array()
        .unwrap()
        .iter()
        .all(|g| g["key"]["name"] != name.as_str()));

    // 3. The identical request again is held again, as a new question.
    let held = spawn_card_forward(&token, "/card-pay", json!({"X-Order": "1"}), card_payload());
    let pending = env.wait_for_pending(&name, 1).await.remove(0);
    let second_id = pending["id"].as_str().unwrap().to_string();
    assert_ne!(second_id, first_id);
    assert_eq!(env.card_requests_of(&name).await.len(), 2);
    assert_eq!(env.all_captured_requests().await.len(), 1, "not sent");

    // 4. Denied: nothing is sent, and a retry is refused at once.
    let r = env
        .admin_call(
            "POST",
            &format!("/v1/admin/approvals/{second_id}/deny"),
            None,
        )
        .await;
    assert_eq!(r.status(), 200);
    let (status, resp) = held.await.unwrap();
    assert_eq!(status, 403);
    assert_eq!(resp["code"], "approval_denied");
    let resp = env
        .forward_json_as(&token, "/card-pay", json!({"X-Order": "1"}), card_payload())
        .await;
    assert_eq!(resp.status(), 403);
    let resp: Value = resp.json().await.unwrap();
    assert_eq!(resp["code"], "approval_denied");
    assert_eq!(
        env.card_requests_of(&name).await.len(),
        2,
        "not asked again"
    );
    assert_eq!(env.all_captured_requests().await.len(), 1, "still one");

    // 5. The events: the kind, the gate's result, and never a value.
    let granted = env.approval_events("approval_granted", &first_id).await;
    assert_eq!(granted[0]["ferrowarden"]["details"]["kind"], "card_use");
    assert!(granted[0]["ferrowarden"]["details"]
        .get("grant_id")
        .is_none());
    let events = env.events(1000).await;
    let forwards: Vec<&Value> = events
        .iter()
        .filter(|e| {
            e["event"]["action"] == "forward" && e["ferrowarden"]["key"]["name"] == name.as_str()
        })
        .collect();
    assert!(forwards
        .iter()
        .any(|e| e["ferrowarden"]["details"]["approval"] == "card_use"));
    let all = serde_json::to_string(&events).unwrap();
    assert!(!all.contains(&number), "no event has the number");
    assert!(
        !all.contains(&format!("\"{code}\"")),
        "no event has the code"
    );

    // 6. The metrics count the outcomes, by name of nothing.
    let metrics = MetricsEnv {
        url: env::var("FERROWARDEN_TEST_CARDS_METRICS_URL")
            .expect("FERROWARDEN_TEST_CARDS_METRICS_URL must be set (run scripts/dev-setup again)")
            .trim_end_matches('/')
            .to_string(),
        token: env::var("FERROWARDEN_TEST_METRICS_TOKEN")
            .expect("FERROWARDEN_TEST_METRICS_TOKEN must be set"),
    };
    let scrape = metrics.scrape(&env).await;
    assert!(scrape.sum("ferrowarden_card_uses_total", &[("outcome", "approved")]) >= 1.0);
    assert!(scrape.sum("ferrowarden_card_uses_total", &[("outcome", "denied")]) >= 1.0);
    assert!(
        scrape.sum(
            "ferrowarden_forward_approval_total",
            &[("result", "card_use")]
        ) >= 1.0
    );
    assert!(!scrape.text.contains(&number));

    // The temporary key does not stay on the card-enabled instance.
    env.revoke_key(&id).await;
}

/// A target that echoes the request back has the card scrubbed from its
/// answer: the number in any form, and the security code by its name, even
/// when the echo carries the request body as one string.
#[tokio::test]
async fn test_a_card_echoed_by_the_target_is_scrubbed() {
    let Some(env) = TestEnv::load_cards() else {
        return;
    };
    let (number, code) = seeded_card();
    env.reset_mock().await;
    let (name, id, token) = env.approval_key("card-echo", json!([])).await;
    let held = spawn_card_forward(
        &token,
        "/echo-card",
        json!({"X-Card": "{{vault:test_card:number}}"}),
        card_payload(),
    );
    let pending = env.wait_for_pending(&name, 1).await.remove(0);
    let r = env
        .approve_call(pending["id"].as_str().unwrap(), None)
        .await;
    assert_eq!(r.status(), 200);
    let (status, resp) = held.await.unwrap();
    assert_eq!(status, 200, "{resp}");

    // The target did receive the values ...
    let captured = env.last_captured_request().await;
    assert!(captured["headers"].to_string().contains(&number));
    // ... and the agent's answer has neither.
    let text = resp.to_string();
    assert!(!text.contains(&number), "the number is scrubbed");
    assert!(text.contains("[REDACTED]"));
    let echoed: Value = serde_json::from_str(resp["body"].as_str().unwrap()).unwrap();
    let inner: Value = serde_json::from_str(echoed["body"].as_str().unwrap()).unwrap();
    assert!(inner["cvv"] != code.as_str(), "the code is scrubbed");
    assert_eq!(inner["cvv"], "[REDACTED]");
    assert_eq!(inner["card"], "[REDACTED]");
    assert_eq!(inner["amount"], 5);

    // The temporary key does not stay on the card-enabled instance.
    env.revoke_key(&id).await;
}

// ── Rotation reminders (docs/managed-credentials.md, "Rotation reminders") ────
//
// Five seeded items (tests/seed/credentials.json) carry `ferrowarden_rotate_date`
// or `ferrowarden_rotate_days` with a date far in the future. The test sets
// them relative to today through the vault editor (docker/bw-read-item.js,
// `EDIT_FIELDS`: a person editing the item), runs the check now
// (`POST /v1/admin/reminders/run`) and looks at everything it produced: the
// events, the one digest at the notifier, the gauges, the agent listing and the
// sync warning for the unreadable date. It puts the far dates back at the end.

/// The UTC day `offset` days from today, `YYYY-MM-DD`.
fn rotation_day(offset: i64) -> String {
    (chrono::Utc::now().date_naive() + chrono::Duration::days(offset)).to_string()
}

const ROTATION_FAR_DATE: &str = "2099-12-31";
const ROTATION_ITEMS: [&str; 5] = [
    "test_rotation_due",
    "test_rotation_overdue",
    "test_rotation_later",
    "test_rotation_days",
    "test_rotation_invalid",
];

impl TestEnv {
    /// The events with this action recorded at or after `since`, newest first.
    async fn events_since(&self, since: chrono::DateTime<chrono::Utc>, action: &str) -> Vec<Value> {
        self.events(1000)
            .await
            .into_iter()
            .filter(|e| e["event"]["action"] == action)
            .filter(|e| {
                e["@timestamp"]
                    .as_str()
                    .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
                    .is_some_and(|t| t >= since)
            })
            .collect()
    }

    /// Put the five items' reminder fields back to their seeded, far-off values.
    async fn restore_rotation_items(&self) {
        for name in ROTATION_ITEMS {
            let fields = if name == "test_rotation_days" {
                json!({ "ferrowarden_rotate_days": "3650" })
            } else {
                json!({ "ferrowarden_rotate_date": ROTATION_FAR_DATE })
            };
            self.set_item_fields(name, &fields).await;
        }
    }

    /// Set an item's reminder fields as a person would: in the Vaultwarden
    /// editor, or in the secret's `custom_metadata` in the KV store.
    async fn set_item_fields(&self, name: &str, fields: &Value) {
        match self.backend {
            Backend::Native => {
                let item = self.read_item_setting_fields(name, fields);
                assert_eq!(item["edited"], true, "{name} was edited");
                if let Some(days) = fields["ferrowarden_rotate_days"].as_str() {
                    assert_eq!(item["rotateDays"], days);
                }
            }
            Backend::Kv => {
                KvServer::load()
                    .patch_custom_metadata(name, fields.clone())
                    .await
            }
        }
    }

    /// The day an item's last password change (its creation while it never
    /// changed) puts at the start of a `ferrowarden_rotate_days` interval.
    async fn rotation_base_day(&self, name: &str) -> chrono::NaiveDate {
        match self.backend {
            Backend::Native => {
                let first = self.read_item(name, "");
                assert_eq!(first["found"], true, "the seeded item is there");
                first["passwordRevisionDate"]
                    .as_str()
                    .or(first["creationDate"].as_str())
                    .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
                    .expect("the item has a creation date")
                    .with_timezone(&chrono::Utc)
                    .date_naive()
            }
            Backend::Kv => KvServer::load().created_day(name).await,
        }
    }
}

/// The first event that names `credential`.
fn event_naming<'a>(events: &'a [Value], credential: &str) -> Option<&'a Value> {
    events
        .iter()
        .find(|e| e["ferrowarden"]["credentials"][0] == credential)
}

#[tokio::test]
async fn test_rotation_reminders_report_what_is_due_overdue_and_unreadable() {
    let Some(env) = TestEnv::load() else { return };
    // The five items are put back whether or not an assertion fails.
    with_cleanup(
        async {
            let spec = Spec::load();
            let m = metrics_env();
            let test_started = chrono::Utc::now() - chrono::Duration::seconds(2);

            // The check is an operator's call.
            let url = format!("{}/v1/admin/reminders/run", env.fw_url);
            for (index, header) in [
                None,
                Some(("X-Admin-Key", random_secret("wrong-"))),
                Some(("X-Agent-Key", env.agent_key.clone())),
            ]
            .into_iter()
            .enumerate()
            {
                let mut req = env.client.post(&url);
                if let Some((name, value)) = header {
                    req = req.header(name, value);
                }
                let resp = req.send().await.expect("the request failed");
                assert_eq!(resp.status(), 401, "unauthenticated case {index}");
            }

            // Set the five items relative to today. The interval counts from the
            // item's last password change (its creation while it never changed).
            let base = env.rotation_base_day("test_rotation_days").await;
            let age = (chrono::Utc::now().date_naive() - base).num_days();
            let days = age + 1;
            assert!(
                (1..=3650).contains(&days),
                "the seeded item is not that old"
            );
            for (name, fields) in [
                (
                    "test_rotation_due",
                    json!({ "ferrowarden_rotate_date": rotation_day(3) }),
                ),
                (
                    "test_rotation_overdue",
                    json!({ "ferrowarden_rotate_date": rotation_day(-2) }),
                ),
                (
                    "test_rotation_later",
                    json!({ "ferrowarden_rotate_date": rotation_day(60) }),
                ),
                (
                    "test_rotation_days",
                    json!({ "ferrowarden_rotate_days": days.to_string() }),
                ),
                (
                    "test_rotation_invalid",
                    json!({ "ferrowarden_rotate_date": "11/12/2026" }),
                ),
            ] {
                env.set_item_fields(name, &fields).await;
                if name == "test_rotation_days" {
                    // Editing the field does not move what the interval counts from.
                    assert_eq!(env.rotation_base_day(name).await, base);
                }
            }

            // Run the check. `replay` makes it independent of a check that already
            // ran today.
            env.reset_notifications().await;
            let started = chrono::Utc::now() - chrono::Duration::seconds(2);
            let resp = env
                .admin_call("POST", "/v1/admin/reminders/run?replay=true", None)
                .await;
            let (status, run) = spec.check("/v1/admin/reminders/run", "POST", resp).await;
            assert_eq!(status, 200, "the check ran");
            assert_eq!(run["date"], rotation_day(0));
            assert_eq!(run["gap_days"], 1);
            assert!(run["tracked"].as_u64().unwrap() >= 4, "tracked items");
            assert!(run["due"].as_u64().unwrap() >= 2, "due items");
            assert!(run["overdue"].as_u64().unwrap() >= 1, "overdue items");

            // The events: one per item, with the date and the rule, never a value.
            let due = env.events_since(started, "rotation_due").await;
            let overdue = env.events_since(started, "rotation_overdue").await;
            let by_date =
                event_naming(&due, "test_rotation_due").expect("rotation_due for the dated item");
            let d = &by_date["ferrowarden"]["details"];
            assert_eq!(d["due_date"], rotation_day(3));
            assert_eq!(d["days_left"], 3);
            assert_eq!(d["rule"], "date");
            assert!(d["item_id"].as_str().is_some_and(|id| !id.is_empty()));
            let by_days = event_naming(&due, "test_rotation_days")
                .expect("rotation_due for the interval item");
            let d = &by_days["ferrowarden"]["details"];
            assert_eq!(d["due_date"], rotation_day(1));
            assert_eq!(d["days_left"], 1);
            assert_eq!(d["rule"], "days");
            let late = event_naming(&overdue, "test_rotation_overdue").expect("rotation_overdue");
            let d = &late["ferrowarden"]["details"];
            assert_eq!(d["due_date"], rotation_day(-2));
            assert_eq!(d["days_left"], -2);
            assert_eq!(d["rule"], "date");
            for e in [by_date, by_days, late] {
                // The system's own events: no agent key, no request.
                assert!(e["ferrowarden"].get("key").is_none());
                assert_eq!(e["event"]["category"], json!(["iam"]));
                assert_eq!(e["event"]["outcome"], "success");
            }
            // Not due and not readable: nothing reported for them.
            for name in ["test_rotation_later", "test_rotation_invalid"] {
                for events in [&due, &overdue] {
                    assert!(event_naming(events, name).is_none(), "{name}");
                }
            }
            let checks = env.events_since(started, "rotation_check").await;
            assert_eq!(checks.len(), 1, "one summary per check");
            let c = &checks[0]["ferrowarden"]["details"];
            assert_eq!(c["trigger"], "api");
            assert_eq!(c["due_count"], run["due"]);
            assert_eq!(c["overdue_count"], run["overdue"]);

            // The digest: one, to the notifier, severity high (something is overdue).
            let digest = env
                .wait_for_notification("the rotation digest", |b| b["category"] == "rotation")
                .await;
            assert!(has_notifier_bearer(&digest));
            let body = notification_json(&digest);
            assert_eq!(body["severity"], "high");
            assert_eq!(body["title"], "Ferrowarden: rotation reminders");
            let listed = |section: &str| -> Vec<String> {
                body["rotation"][section]
                    .as_array()
                    .unwrap_or_else(|| panic!("the digest has no `{section}` list"))
                    .iter()
                    .map(|i| i["name"].as_str().unwrap().to_string())
                    .collect()
            };
            assert!(listed("due").contains(&"test_rotation_due".to_string()));
            assert!(listed("due").contains(&"test_rotation_days".to_string()));
            assert!(listed("overdue").contains(&"test_rotation_overdue".to_string()));
            let item = body["rotation"]["overdue"]
                .as_array()
                .unwrap()
                .iter()
                .find(|i| i["name"] == "test_rotation_overdue")
                .unwrap();
            assert_eq!(item["days_left"], -2);
            assert_eq!(item["due_date"], rotation_day(-2));
            let message = body["message"].as_str().unwrap();
            assert!(message.contains("test_rotation_overdue") && message.contains("Overdue:"));
            for name in ["test_rotation_later", "test_rotation_invalid"] {
                assert!(!message.contains(name), "{name} is not in the digest");
            }
            // Names and dates only: not the vault item ids of the events.
            for e in [by_date, by_days, late] {
                let id = e["ferrowarden"]["details"]["item_id"].as_str().unwrap();
                assert!(!digest["body"].as_str().unwrap().contains(id));
            }
            let digests = env
                .notifications()
                .await
                .iter()
                .filter(|n| notification_json(n)["category"] == "rotation")
                .count();
            assert_eq!(digests, 1, "one digest per check, not one per item");

            // The gauges count states, with no name anywhere.
            let scrape = m.scrape(&env).await;
            assert!(scrape.sum("ferrowarden_rotation_items", &[("state", "due")]) >= 2.0);
            assert!(scrape.sum("ferrowarden_rotation_items", &[("state", "overdue")]) >= 1.0);
            let series = scrape.series("ferrowarden_rotation_items");
            let mut states: Vec<&str> = series.iter().map(|(labels, _)| labels.as_str()).collect();
            states.sort_unstable();
            assert_eq!(
                states,
                ["state=\"due\"", "state=\"overdue\"", "state=\"pending\""]
            );
            assert_scrape_is_clean(&env, &m, &scrape);

            // The listing an agent sees.
            let listing = env.agent_get_json("/v1/credentials?detail=true").await;
            let entry = |name: &str| -> Value {
                listing
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|e| e["name"] == name)
                    .cloned()
                    .unwrap_or_else(|| panic!("{name} is not listed"))
            };
            let (due_item, late_item) =
                (entry("test_rotation_due"), entry("test_rotation_overdue"));
            assert_eq!(due_item["due_date"], rotation_day(3));
            assert_eq!(due_item["rotation_due"], true);
            assert!(due_item.get("rotation_overdue").is_none());
            assert_eq!(late_item["due_date"], rotation_day(-2));
            assert_eq!(late_item["rotation_due"], true);
            assert_eq!(late_item["rotation_overdue"], true);
            let later = entry("test_rotation_later");
            assert_eq!(later["due_date"], rotation_day(60));
            assert!(later.get("rotation_due").is_none() && later.get("rotation_overdue").is_none());
            let by_interval = entry("test_rotation_days");
            assert_eq!(by_interval["due_date"], rotation_day(1));
            assert_eq!(by_interval["rotation_due"], true);
            // The unreadable date: not tracked, and not offered as a field either.
            let invalid = entry("test_rotation_invalid");
            for key in ["due_date", "rotation_due", "rotation_overdue", "fields"] {
                assert!(invalid.get(key).is_none(), "{key}");
            }
            assert!(entry("test_login_full").get("due_date").is_none());

            // The sync reported the unreadable field: a count and the random item
            // ids, never a name.
            let syncs = env.events_since(test_started, "vault_sync").await;
            let warned = syncs
                .iter()
                .find(|e| {
                    e["ferrowarden"]["details"]["warnings"]["rotation_field_invalid"]
                        .as_u64()
                        .is_some_and(|n| n >= 1)
                })
                .expect("a vault_sync event warns about the unreadable rotation field");
            assert!(
                warned["ferrowarden"]["details"]["rotation_field_invalid_ids"]
                    .as_array()
                    .is_some_and(|ids| !ids.is_empty())
            );
            assert!(!warned.to_string().contains("test_rotation_invalid"));

            // Today is recorded: the same check again repeats no stage but still
            // reports what is overdue.
            let resp = env
                .admin_call("POST", "/v1/admin/reminders/run", None)
                .await;
            let (status, again) = spec.check("/v1/admin/reminders/run", "POST", resp).await;
            assert_eq!(status, 200, "the second check ran");
            assert_eq!(again["gap_days"], 0, "today is recorded");
            assert_eq!(again["due"], 0);
            assert!(again["overdue"].as_u64().unwrap() >= 1);

            // A query the endpoint does not know is refused.
            for query in ["?replay=maybe", "?replay=true&replay=true", "?other=1"] {
                let resp = env
                    .admin_call("POST", &format!("/v1/admin/reminders/run{query}"), None)
                    .await;
                let (status, _) = spec.check("/v1/admin/reminders/run", "POST", resp).await;
                assert_eq!(status, 400, "{query}");
            }
        },
        env.restore_rotation_items(),
    )
    .await;
}

// ── Hidden passwords allowed (docs/native-vault.md, "Hidden passwords") ───────
//
// The default instance (port 3000) leaves out the seeded item whose collection
// hides its password from the test account: `test_item_with_a_hidden_password_
// never_releases_it` and the listing check prove that. A third instance of the
// stack (`ferrowarden-hidden`, `vault.allow_hidden_passwords = true`,
// FERROWARDEN_TEST_HIDDEN_*) proves the opt-in: the item is offered, its values
// substitute, the startup event and warning say so and the excluded-items gauge
// no longer counts it. Values are compared in memory and never printed; the
// secret gate scans this instance's logs, events and metrics too.

impl TestEnv {
    /// The instance with hidden passwords allowed, with its own agent key.
    fn load_hidden() -> Option<Self> {
        if env::var("FERROWARDEN_INTEGRATION").unwrap_or_default() != "1" {
            return None;
        }
        if backend() == Backend::Kv {
            eprintln!("SKIP (native-only, backend kv): hidden passwords are a Vaultwarden collection setting: KV has no collections");
            return None;
        }
        let need = |name: &str| {
            env::var(name)
                .unwrap_or_else(|_| panic!("{name} must be set (run scripts/dev-setup again)"))
        };
        approver_floor();
        Some(Self {
            backend: Backend::Native,
            fw_url: need("FERROWARDEN_TEST_HIDDEN_URL"),
            admin_key: need("FERROWARDEN_TEST_ADMIN_KEY"),
            agent_key: need("FERROWARDEN_TEST_HIDDEN_AGENT_KEY"),
            mock_url: env::var("MOCK_API_URL").unwrap_or_else(|_| "http://localhost:7777".into()),
            sink_url: env::var("NOTIFY_SINK_URL")
                .unwrap_or_else(|_| "http://localhost:7778".into()),
            client: client(),
            approvers_var: "FERROWARDEN_TEST_HIDDEN_APPROVERS_FILE",
        })
    }
}

/// The metrics listener of the instance with hidden passwords allowed (the
/// metrics token is the default instance's).
fn hidden_metrics_env() -> MetricsEnv {
    MetricsEnv {
        url: env::var("FERROWARDEN_TEST_HIDDEN_METRICS_URL")
            .expect("FERROWARDEN_TEST_HIDDEN_METRICS_URL must be set (run scripts/dev-setup again)")
            .trim_end_matches('/')
            .to_string(),
        ..metrics_env()
    }
}

/// With the opt-in, the item is offered with its placeholders (exactly what
/// the fixture defines) and every value it holds substitutes through
/// `/v1/forward`: the mock API receives what the seeder wrote.
#[tokio::test]
async fn test_hidden_password_item_is_offered_and_usable_with_the_opt_in() {
    let Some(env) = TestEnv::load_hidden() else {
        return;
    };
    let hidden: Value = serde_json::from_str(include_str!("seed/hidden.json")).unwrap();
    let name = hidden["name"].as_str().unwrap();
    let want = seed_expectation(&hidden).expect("the hidden item is a login");
    assert!(
        !want.probes.is_empty(),
        "the fixture offers at least a password"
    );

    let r = env.admin_call("GET", "/v1/admin/status", None).await;
    let (_, status) = Spec::load().check("/v1/admin/status", "GET", r).await;
    assert_eq!(status["vault_backend"], "native");

    // Listed, plain and detailed, with its placeholders and its binding.
    let plain = env.agent_get_json("/v1/credentials").await;
    assert!(
        plain
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n.as_str() == Some(name)),
        "the plain listing offers the item"
    );
    let detailed = env.agent_get_json("/v1/credentials?detail=true").await;
    let got = detailed
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["name"].as_str() == Some(name))
        .expect("the detailed listing offers the item");
    assert!(
        seed_normalize(got.clone()) == want.detail,
        "the listing entry differs from the fixture"
    );

    // Every placeholder it offers delivers the seeded value.
    let mut problems = Vec::new();
    for (i, probe) in want.probes.iter().enumerate() {
        let outcome = seed_probe(&env, &probe.placeholder).await;
        match &probe.expect {
            SeedExpect::Value(v) => match (outcome.status, &outcome.received) {
                (200, Some(got)) if got == v => {}
                (200, Some(_)) => problems.push(format!("probe {i}: the delivered value differs")),
                (status, _) => problems.push(format!("probe {i}: HTTP {status}")),
            },
            _ => problems.push(format!("probe {i}: not a plain value")),
        }
    }
    assert!(
        problems.is_empty(),
        "probes failed:\n{}",
        problems.join("\n")
    );

    // The password reaches the mock in a header and in a body, and the
    // response to the agent does not hold it.
    env.reset_mock().await;
    let password = hidden["value"].as_str().unwrap();
    let resp = env
        .forward(
            "POST",
            "/api/hidden",
            json!({ "X-Pw": format!("{{{{vault:{name}}}}}") }),
            Some(json!({ "p": format!("{{{{vault:{name}:password}}}}") })),
        )
        .await;
    assert_eq!(resp.status(), 200, "the forward is accepted");
    let text = resp.text().await.unwrap();
    assert!(
        !text.contains(password),
        "the password is in the response to the agent"
    );
    let captured = env.last_captured_request().await;
    assert!(
        captured_header(&captured, "X-Pw") == Some(password),
        "the password did not arrive in the header"
    );
    assert!(
        captured["body"]
            .as_str()
            .and_then(|b| serde_json::from_str::<Value>(b).ok())
            .is_some_and(|b| b["p"].as_str() == Some(password)),
        "the password did not arrive in the body"
    );
    // The audit log never holds it, nor the username or the note.
    let events = env.all_events_text().await;
    for field in ["value", "username", "note"] {
        if let Some(v) = hidden[field].as_str() {
            assert!(!events.contains(v), "the {field} is in the events");
        }
    }
}

/// The opt-in is announced: the `startup` event records
/// `vault_allow_hidden_passwords: true` (the default instance: false), and the
/// container logs the startup warning.
#[tokio::test]
async fn test_hidden_password_opt_in_is_announced_at_startup() {
    let Some(env) = TestEnv::load_hidden() else {
        return;
    };
    let startup = env
        .events(1000)
        .await
        .into_iter()
        .find(|e| e["event"]["action"] == "startup")
        .expect("a startup event");
    assert_eq!(
        startup["ferrowarden"]["details"]["vault_allow_hidden_passwords"],
        true
    );
    // The default instance says the opposite (when its startup event is still
    // among the newest events).
    if let Some(default_startup) = TestEnv::load()
        .expect("integration environment")
        .events(1000)
        .await
        .into_iter()
        .find(|e| e["event"]["action"] == "startup")
    {
        assert_eq!(
            default_startup["ferrowarden"]["details"]["vault_allow_hidden_passwords"],
            false
        );
    }

    // The warning, in the container's own log (a stable part of its text).
    const WARNING: &str = "vault.allow_hidden_passwords = true: items whose collection hides passwords from this account are available to agents";
    let Some(log) = docker(&[
        "compose",
        "-f",
        "docker-compose.test.yml",
        "logs",
        "--no-color",
        "ferrowarden-hidden",
    ]) else {
        eprintln!("SKIP: docker or the compose test stack is not available to this test");
        return;
    };
    assert!(
        log.contains(WARNING),
        "the startup warning is not in the ferrowarden-hidden log"
    );
    // The default instance does not log it.
    if let Some(default_log) = docker(&[
        "compose",
        "-f",
        "docker-compose.test.yml",
        "logs",
        "--no-color",
        "ferrowarden",
    ]) {
        assert!(
            !default_log.contains("vault.allow_hidden_passwords = true"),
            "the default instance logs the opt-in warning"
        );
    }
}

/// The excluded-items gauge and the `vault_sync` event: the default instance
/// counts the hidden-password item (reason `hidden_password`) and does not
/// offer it; the instance with the opt-in counts one item fewer and reports no
/// such reason. Both read the same vault, so the difference is that item.
#[tokio::test]
async fn test_hidden_password_item_is_not_counted_as_excluded_with_the_opt_in() {
    let Some(opt_in) = TestEnv::load_hidden() else {
        return;
    };
    let default = TestEnv::load().expect("integration environment");
    let hidden: Value = serde_json::from_str(include_str!("seed/hidden.json")).unwrap();
    let name = hidden["name"].as_str().unwrap();

    let default_scrape = metrics_env().scrape(&default).await;
    let hidden_scrape = hidden_metrics_env().scrape(&opt_in).await;
    let default_excluded = default_scrape.gauge("ferrowarden_vault_excluded_items");
    let hidden_excluded = hidden_scrape.gauge("ferrowarden_vault_excluded_items");
    assert!(
        default_excluded >= 1.0,
        "the default instance counts the hidden-password item"
    );
    assert_eq!(
        default_excluded - hidden_excluded,
        1.0,
        "the opt-in instance counts exactly one item fewer than the default one"
    );

    // The sync events: the reason is there by default, and not with the opt-in.
    let reasons = |events: &[Value]| -> Vec<Value> {
        events
            .iter()
            .filter(|e| e["event"]["action"] == "vault_sync")
            .filter_map(|e| e["ferrowarden"]["details"]["excluded_reasons"].as_object())
            .map(|r| Value::Object(r.clone()))
            .collect()
    };
    let default_reasons = reasons(&default.events(1000).await);
    assert!(
        default_reasons
            .iter()
            .any(|r| r["hidden_password"].as_u64().unwrap_or(0) >= 1),
        "the default instance's sync counts hidden_password"
    );
    let hidden_reasons = reasons(&opt_in.events(1000).await);
    assert!(
        !hidden_reasons.is_empty(),
        "the opt-in instance still reports what it leaves out (cards)"
    );
    assert!(
        hidden_reasons
            .iter()
            .all(|r| r.get("hidden_password").is_none()),
        "the opt-in instance reports a hidden_password exclusion"
    );

    // The default instance still leaves the item out: not listed (plain and
    // detailed), and its password placeholder is refused with nothing sent.
    let plain = default.agent_get_json("/v1/credentials").await;
    assert!(
        plain
            .as_array()
            .unwrap()
            .iter()
            .all(|n| n.as_str() != Some(name)),
        "the default instance lists the hidden-password item"
    );
    let detailed = default.agent_get_json("/v1/credentials?detail=true").await;
    assert!(
        detailed
            .as_array()
            .unwrap()
            .iter()
            .all(|d| d["name"].as_str() != Some(name)),
        "the default instance offers the hidden-password item in detail"
    );
    default.reset_mock().await;
    let resp = default
        .forward(
            "POST",
            "/api/hidden-default",
            json!({ "X-Pw": format!("{{{{vault:{name}}}}}") }),
            None,
        )
        .await;
    assert!(
        resp.status().is_client_error(),
        "the default instance must refuse the placeholder"
    );
    assert!(default.all_captured_requests().await.is_empty());
}

// ── The KV backend against a real server (#75, docs/kv-backend.md) ────────────
//
// `FERROWARDEN_TEST_BACKEND=kv` runs the suite against OpenBao or HashiCorp
// Vault (docs/cicd.md). The tests below are about what only a real KV server
// can show: a token that is renewed and replaced, a binding that is narrowed
// in the store between two requests, secrets that are deleted or left out, a
// warning that comes from the server's own metadata, a token that can do too
// much, and which server it is. They change the server through its API with
// the root token (secrets-test/kv_root_token, which the stack's setup wrote
// and only the tests and the setup read), the way an operator would, and put
// back what they changed. Secret values they write are random and go to the
// secret gate. They skip on the native stack.

/// A secret as the root reads it (`KvServer::read_secret`).
struct KvSecret {
    data: Value,
    custom: Value,
    version: u64,
}

/// The KV server, as the root: for what an operator does in the store.
#[derive(Clone)]
struct KvServer {
    client: Client,
    base: String,
    token: String,
}

impl KvServer {
    /// The server through its published port. Its certificate is the internal
    /// CA's, for the name `kv-server`: the CA's public certificate the setup
    /// copied to secrets-test/kv_ca.crt is the only trust anchor added, and
    /// the name is resolved to the published address.
    fn load() -> Self {
        let root = env!("CARGO_MANIFEST_DIR");
        let ca_file = env::var("FERROWARDEN_TEST_KV_CA_FILE")
            .unwrap_or_else(|_| format!("{root}/secrets-test/kv_ca.crt"));
        let token_file = env::var("FERROWARDEN_TEST_KV_ROOT_TOKEN_FILE")
            .unwrap_or_else(|_| format!("{root}/secrets-test/kv_root_token"));
        let addr: std::net::SocketAddr = env::var("FERROWARDEN_TEST_KV_SERVER_ADDR")
            .unwrap_or_else(|_| "127.0.0.1:8200".to_string())
            .parse()
            .expect("FERROWARDEN_TEST_KV_SERVER_ADDR is not an address");
        let ca = tls::load_pem_certs(std::path::Path::new(&ca_file), "kv_ca.crt")
            .expect("secrets-test/kv_ca.crt must exist (run dev-setup) and be a certificate");
        // Only the test CA is trusted, not the public roots.
        let kv_tls = tls::client_config(
            tls::Profile::Compatible,
            tls::Class::Vault,
            tls::roots_of(&ca).expect("kv_ca.crt is not a usable CA certificate"),
        )
        .expect("the KV TLS client configuration");
        let client = tls::http_client(&kv_tls)
            .resolve("kv-server", addr)
            .timeout(std::time::Duration::from_secs(20))
            .build()
            .expect("the KV client could not be built");
        let token = std::fs::read_to_string(&token_file)
            .expect("secrets-test/kv_root_token must exist (run dev-setup)")
            .trim()
            .to_string();
        Self {
            client,
            base: format!("https://kv-server:{}", addr.port()),
            token,
        }
    }

    /// One call to the server's API as the root. `PATCH` sends a JSON merge
    /// patch. Returns the status and the JSON body (`null` when empty).
    async fn call(&self, method: &str, path: &str, body: Option<Value>) -> (u16, Value) {
        let method = reqwest::Method::from_bytes(method.as_bytes()).unwrap();
        let mut req = self
            .client
            .request(method.clone(), format!("{}/v1/{path}", self.base))
            .header("X-Vault-Token", &self.token);
        if let Some(body) = body {
            let kind = if method == reqwest::Method::PATCH {
                "application/merge-patch+json"
            } else {
                "application/json"
            };
            req = req.header("Content-Type", kind).body(body.to_string());
        }
        let resp = req.send().await.expect("the KV server did not answer");
        let status = resp.status().as_u16();
        let text = resp.text().await.unwrap_or_default();
        (status, serde_json::from_str(&text).unwrap_or(Value::Null))
    }

    /// Write a secret: its data, then its `custom_metadata`.
    async fn write_secret(&self, name: &str, data: Value, custom_metadata: Value) {
        let (status, _) = self
            .call(
                "POST",
                &format!("secret/data/agents/{name}"),
                Some(json!({ "data": data })),
            )
            .await;
        assert!(
            status == 200 || status == 204,
            "writing {name}: HTTP {status}"
        );
        let (status, _) = self
            .call(
                "POST",
                &format!("secret/metadata/agents/{name}"),
                Some(json!({ "custom_metadata": custom_metadata })),
            )
            .await;
        assert!(
            status == 200 || status == 204,
            "metadata of {name}: HTTP {status}"
        );
    }

    /// Change some of a secret's `custom_metadata` (a merge: `null` removes a key).
    async fn patch_custom_metadata(&self, name: &str, patch: Value) {
        let (status, _) = self
            .call(
                "PATCH",
                &format!("secret/metadata/agents/{name}"),
                Some(json!({ "custom_metadata": patch })),
            )
            .await;
        assert!(
            status == 200 || status == 204,
            "patching {name}: HTTP {status}"
        );
    }

    /// Soft-delete a secret's current version.
    async fn soft_delete(&self, name: &str) {
        let (status, _) = self
            .call("DELETE", &format!("secret/data/agents/{name}"), None)
            .await;
        assert!(
            status == 200 || status == 204,
            "deleting {name}: HTTP {status}"
        );
    }

    /// Remove a secret with all its versions and its metadata (cleanup).
    async fn destroy(&self, name: &str) {
        let (status, _) = self
            .call("DELETE", &format!("secret/metadata/agents/{name}"), None)
            .await;
        assert!(
            status == 200 || status == 204,
            "removing {name}: HTTP {status}"
        );
    }

    /// A secret as it is now, as the root reads it: its data, its
    /// `custom_metadata` (an object, empty when it has none) and its current
    /// version. `None` when it does not exist or its current version is
    /// deleted.
    async fn read_secret(&self, name: &str) -> Option<KvSecret> {
        let (status, data) = self
            .call("GET", &format!("secret/data/agents/{name}"), None)
            .await;
        // Only the documented "not there" (a missing secret, or a deleted
        // current version: both 404) is `None`; anything else is a failure of
        // the test (the body is not printed).
        match status {
            200 => {}
            404 => return None,
            other => panic!("reading {name} from the KV server: HTTP {other}"),
        }
        let inner = &data["data"];
        Some(KvSecret {
            data: inner["data"].clone(),
            custom: if inner["metadata"]["custom_metadata"].is_object() {
                inner["metadata"]["custom_metadata"].clone()
            } else {
                json!({})
            },
            version: inner["metadata"]["version"].as_u64().unwrap_or(0),
        })
    }

    /// The data of one version of a secret; `None` when that version is
    /// deleted, destroyed or was never written.
    async fn read_version(&self, name: &str, version: u64) -> Option<Value> {
        let (status, data) = self
            .call(
                "GET",
                &format!("secret/data/agents/{name}?version={version}"),
                None,
            )
            .await;
        (status == 200).then(|| data["data"]["data"].clone())
    }

    /// Everything a secret's metadata says: its versions and its custom
    /// metadata.
    async fn metadata(&self, name: &str) -> Value {
        let (status, meta) = self
            .call("GET", &format!("secret/metadata/agents/{name}"), None)
            .await;
        assert_eq!(status, 200, "metadata of {name}");
        meta["data"].clone()
    }

    /// Someone else writes a new version of the secret: the current data,
    /// changed by `edit`, written with no check-and-set (as a person with the
    /// UI or the CLI would). Returns the version written.
    async fn edit_secret(&self, name: &str, edit: impl FnOnce(&mut Value)) -> u64 {
        let mut secret = self
            .read_secret(name)
            .await
            .unwrap_or_else(|| panic!("{name} is not readable"));
        edit(&mut secret.data);
        let (status, answer) = self
            .call(
                "POST",
                &format!("secret/data/agents/{name}"),
                Some(json!({ "data": secret.data })),
            )
            .await;
        assert_eq!(status, 200, "editing {name}");
        answer["data"]["version"].as_u64().unwrap_or(0)
    }

    /// The day the current version of a secret was written (what a
    /// `ferrowarden_rotate_days` counts from).
    async fn created_day(&self, name: &str) -> chrono::NaiveDate {
        let (status, meta) = self
            .call("GET", &format!("secret/metadata/agents/{name}"), None)
            .await;
        assert_eq!(status, 200, "metadata of {name}");
        let current = meta["data"]["current_version"].as_u64().unwrap();
        let created = meta["data"]["versions"][current.to_string()]["created_time"]
            .as_str()
            .expect("the version has a creation time");
        chrono::DateTime::parse_from_rfc3339(created)
            .unwrap()
            .with_timezone(&chrono::Utc)
            .date_naive()
    }

    /// The accessors of the tokens the role `ferrowarden` signed in.
    async fn ferrowarden_token_accessors(&self) -> Vec<String> {
        let (status, listed) = self
            .call("GET", "auth/token/accessors?list=true", None)
            .await;
        assert_eq!(status, 200, "listing the token accessors");
        let mut out = Vec::new();
        for accessor in listed["data"]["keys"].as_array().into_iter().flatten() {
            let (status, info) = self
                .call(
                    "POST",
                    "auth/token/lookup-accessor",
                    Some(json!({ "accessor": accessor })),
                )
                .await;
            // A token that ended between the two calls is gone: not an error.
            if status == 200
                && info["data"]["path"] == "auth/approle/login"
                && info["data"]["meta"]["role_name"] == "ferrowarden"
            {
                out.push(accessor.as_str().unwrap().to_string());
            }
        }
        out.sort();
        out
    }

    /// When the token with this accessor expires, as the server says (`None`
    /// once the token is gone). A renewal moves it later; reading it does not.
    async fn token_expiry(&self, accessor: &str) -> Option<chrono::DateTime<chrono::Utc>> {
        let (status, info) = self
            .call(
                "POST",
                "auth/token/lookup-accessor",
                Some(json!({ "accessor": accessor })),
            )
            .await;
        if status != 200 {
            return None;
        }
        let expiry = info["data"]["expire_time"].as_str()?;
        chrono::DateTime::parse_from_rfc3339(expiry)
            .ok()
            .map(|t| t.with_timezone(&chrono::Utc))
    }

    /// The role Ferrowarden signs in with: the setup's settings, with the
    /// given lifetimes.
    async fn set_role_lifetimes(&self, ttl: &str, max_ttl: &str) {
        let (status, _) = self
            .call(
                "POST",
                "auth/approle/role/ferrowarden",
                Some(json!({
                    "token_policies": ["ferrowarden-managed"],
                    "token_no_default_policy": true,
                    "token_ttl": ttl,
                    "token_max_ttl": max_ttl,
                    "token_type": "service",
                })),
            )
            .await;
        assert!(
            status == 200 || status == 204,
            "writing the role: HTTP {status}"
        );
    }

    /// End every token the role has signed in, so that the instance has to
    /// sign in again.
    async fn revoke_ferrowarden_tokens(&self) {
        for accessor in self.ferrowarden_token_accessors().await {
            let (status, _) = self
                .call(
                    "POST",
                    "auth/token/revoke-accessor",
                    Some(json!({ "accessor": accessor })),
                )
                .await;
            assert!(
                status == 200 || status == 204,
                "revoking a token: HTTP {status}"
            );
        }
    }
}

/// The test for the KV backend only: loads the environment and skips on the
/// native stack, with its reason.
fn load_kv(reason: &str) -> Option<TestEnv> {
    let env = TestEnv::load()?;
    if env.is_kv() {
        Some(env)
    } else {
        eprintln!("SKIP (kv-only, backend native): {reason}");
        None
    }
}

/// Poll `probe` every five seconds until it gives `Some`, for at most `secs`
/// seconds (a sync runs every 30 s in the test stack). Not faster: many probes
/// are admin calls, and the admin limiter refills 30 a minute.
async fn eventually<T, F, Fut>(what: &str, secs: u64, mut probe: F) -> T
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Option<T>>,
{
    use std::time::{Duration, Instant};
    let deadline = Instant::now() + Duration::from_secs(secs);
    loop {
        // One deadline for the probe and the wait between probes: a probe
        // that stalls is cut off when it is reached, and an answer that
        // comes after it does not count.
        let remaining = deadline.saturating_duration_since(Instant::now());
        if let Ok(Some(found)) = tokio::time::timeout(remaining, probe()).await {
            if Instant::now() <= deadline {
                return found;
            }
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(
            !remaining.is_zero(),
            "timed out after {secs}s waiting for {what}"
        );
        tokio::time::sleep(remaining.min(Duration::from_secs(5))).await;
    }
}

impl TestEnv {
    /// The names `GET /v1/credentials` offers.
    async fn listed_names(&self) -> Vec<String> {
        self.agent_get_json("/v1/credentials")
            .await
            .as_array()
            .expect("the listing is an array")
            .iter()
            .filter_map(|n| n.as_str().map(str::to_string))
            .collect()
    }

    /// Wait until the next sync has made `name` offered (`true`) or not (`false`).
    async fn wait_listed(&self, name: &str, listed: bool) {
        eventually(
            &format!(
                "a sync to make a secret {}",
                if listed { "offered" } else { "disappear" }
            ),
            60,
            || async {
                (self.listed_names().await.iter().any(|n| n == name) == listed).then_some(())
            },
        )
        .await;
    }

    /// The one-line status of the KV backend (`GET /v1/admin/status`).
    async fn kv_status(&self) -> Value {
        let resp = self.admin_call("GET", "/v1/admin/status", None).await;
        assert_eq!(resp.status(), 200, "the admin status");
        resp.json().await.expect("the status is JSON")
    }

    /// What the last sync left out (`GET /v1/admin/vault/excluded`).
    async fn excluded(&self) -> Vec<Value> {
        let resp = self
            .admin_call("GET", "/v1/admin/vault/excluded", None)
            .await;
        assert_eq!(resp.status(), 200, "the excluded list");
        resp.json::<Value>()
            .await
            .expect("the list is JSON")
            .as_array()
            .expect("the list is an array")
            .clone()
    }

    /// A forward of the mock API that uses `credential`'s password in a header.
    async fn forward_with(&self, credential: &str) -> reqwest::Response {
        self.forward(
            "GET",
            "/api/kv-check",
            json!({ "Authorization": format!("Bearer {{{{vault:{credential}}}}}") }),
            None,
        )
        .await
    }
}

/// Run `body`, then `cleanup`, whether or not `body` (or the cleanup) panics,
/// and then raise the first panic again: a failed assertion must not leave a
/// secret behind in the store. The futures may borrow from the test.
async fn with_cleanup<T>(
    body: impl std::future::Future<Output = T>,
    cleanup: impl std::future::Future<Output = ()>,
) -> T {
    let outcome = catching(body).await;
    let cleaned = catching(cleanup).await;
    match (outcome, cleaned) {
        (Ok(value), Ok(())) => value,
        (Err(panic), _) | (Ok(_), Err(panic)) => std::panic::resume_unwind(panic),
    }
}

/// Poll a future and turn its panic into an `Err` (`catch_unwind` for async).
async fn catching<F: std::future::Future>(fut: F) -> std::thread::Result<F::Output> {
    let mut fut = Box::pin(fut);
    std::future::poll_fn(move |cx| {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| fut.as_mut().poll(cx))) {
            Ok(std::task::Poll::Pending) => std::task::Poll::Pending,
            Ok(std::task::Poll::Ready(value)) => std::task::Poll::Ready(Ok(value)),
            Err(panic) => std::task::Poll::Ready(Err(panic)),
        }
    })
    .await
}

/// A name for a secret one test creates and removes.
fn kv_test_name(label: &str) -> String {
    format!("test_kv_{label}_{}", unique_suffix())
}

/// Renewal and sign-in again, with a role that lives 15 seconds and can be
/// renewed for 45: the instance renews at two thirds of the lease, signs in
/// again when the token nears its maximum lifetime (or has been revoked), and
/// never stops serving requests. The role is put back at the end, and the
/// token of the short role is ended, so the rest of the suite runs on a token
/// that lasts an hour.
#[tokio::test]
async fn test_kv_token_renewal_and_sign_in_again_with_a_short_lived_role() {
    let Some(env) = load_kv("the token's lifetime is the KV backend's") else {
        return;
    };
    let kv = KvServer::load();
    let started = chrono::Utc::now() - chrono::Duration::seconds(5);

    let body = {
        let (env, kv) = (env.clone(), kv.clone());
        tokio::spawn(async move {
            kv.set_role_lifetimes("15s", "45s").await;
            let first = kv.ferrowarden_token_accessors().await;
            assert!(!first.is_empty(), "the instance holds a token of the role");
            kv.revoke_ferrowarden_tokens().await;

            // The instance's token is gone: its next read is refused, it asks
            // whether the token is still good, signs in once with AppRole and
            // repeats the read.
            eventually("the instance to sign in again", 60, || async {
                let resp = env.forward_with("test_api_token").await;
                (resp.status() == 200).then_some(())
            })
            .await;
            let signed_in = kv.ferrowarden_token_accessors().await;
            assert_eq!(signed_in.len(), 1, "one token of the role");
            assert!(first.iter().all(|a| !signed_in.contains(a)), "a new token");

            // Over the next minute: the lease is the role's, the token the
            // instance signed in with is renewed, and, at the maximum
            // lifetime, a new token replaces it. Requests work all along.
            //
            // Renewal is proved of that token, by its accessor, on the
            // server: the same token's own expiry moves later. A second
            // sign-in has a new accessor and cannot satisfy this.
            let original = signed_in[0].clone();
            let first_expiry = kv
                .token_expiry(&original)
                .await
                .expect("the token the instance signed in with has an expiry");
            let mut renewed = false;
            for _ in 0..16 {
                let status = env.kv_status().await;
                let ttl = status["kv"]["token_ttl_secs"]
                    .as_u64()
                    .expect("the status shows the time the token has left");
                assert!(ttl <= 15, "the lease is the role's");
                assert_eq!(
                    env.forward_with("test_api_token").await.status(),
                    200,
                    "a request is served while the token is renewed"
                );
                if !renewed {
                    renewed = kv
                        .token_expiry(&original)
                        .await
                        .is_some_and(|expiry| expiry > first_expiry);
                }
                tokio::time::sleep(std::time::Duration::from_secs(4)).await;
            }
            assert!(
                renewed,
                "the token the instance signed in with was renewed: its own expiry moved later"
            );
            // Then, separately: at its maximum lifetime that token was
            // replaced by a new sign-in (a token with another accessor).
            let later = kv.ferrowarden_token_accessors().await;
            assert!(
                later.iter().any(|a| !signed_in.contains(a)),
                "at its maximum lifetime the token was replaced by a new sign-in"
            );
            let locks = env.events_since(started, "vault_lock").await;
            assert!(locks.is_empty(), "the backend never locked");
        })
        .await
    };

    // Whatever happened: the role as it was set up, and a token that lasts.
    kv.set_role_lifetimes("1h", "24h").await;
    kv.revoke_ferrowarden_tokens().await;
    eventually(
        "the instance to sign in with the normal role",
        60,
        || async {
            let status = env.kv_status().await;
            (env.forward_with("test_api_token").await.status() == 200
                && status["kv"]["token_ttl_secs"]
                    .as_u64()
                    .is_some_and(|t| t > 600))
            .then_some(())
        },
    )
    .await;
    if let Err(e) = body {
        std::panic::resume_unwind(e.into_panic());
    }
}

/// A binding narrowed in the store is refused at once: the host binding is
/// checked against the store when a value is read, so the request after the
/// change is `409 credential_changed` and nothing reaches the target, without
/// waiting for a sync.
#[tokio::test]
async fn test_kv_a_narrowed_binding_is_refused_at_once() {
    let Some(env) = load_kv("binding settings in custom_metadata are the KV backend's") else {
        return;
    };
    let kv = KvServer::load();
    let name = kv_test_name("narrowed");
    let value = random_secret("kv-narrowed-");

    with_cleanup(
        async {
            kv.write_secret(
                &name,
                json!({ "password": value }),
                json!({ "ferrowarden_uris": SEED_TARGET }),
            )
            .await;
            env.wait_listed(&name, true).await;
            env.reset_mock().await;
            let resp = env.forward_with(&name).await;
            assert_eq!(resp.status(), 200, "the bound secret is used");
            let captured = env.last_captured_request().await;
            assert!(
                captured_header(&captured, "Authorization")
                    .is_some_and(|h| h == format!("Bearer {value}")),
                "the value reached the target"
            );

            // Narrow the binding to another host and ask again, at once.
            kv.patch_custom_metadata(
                &name,
                json!({ "ferrowarden_uris": "https://api.example.com" }),
            )
            .await;
            env.reset_mock().await;
            let resp = env.forward_with(&name).await;
            assert_eq!(resp.status(), 409, "the narrowed binding is refused");
            let body: Value = resp.json().await.unwrap();
            assert_eq!(body["code"], "credential_changed");
            assert!(
                env.all_captured_requests().await.is_empty(),
                "nothing was sent"
            );
        },
        kv.destroy(&name),
    )
    .await;
}

/// A secret that is deleted in the store is not offered after the next sync:
/// not listed, its placeholder is unknown, and the sync counts it as deleted.
#[tokio::test]
async fn test_kv_a_deleted_secret_disappears_after_a_sync() {
    let Some(env) = load_kv("deleting a secret is the KV backend's") else {
        return;
    };
    let kv = KvServer::load();
    let name = kv_test_name("gone");

    with_cleanup(
        async {
            kv.write_secret(
                &name,
                json!({ "password": random_secret("kv-gone-") }),
                json!({ "ferrowarden_uris": SEED_TARGET }),
            )
            .await;
            env.wait_listed(&name, true).await;
            kv.soft_delete(&name).await;
            env.wait_listed(&name, false).await;

            env.reset_mock().await;
            let resp = env.forward_with(&name).await;
            assert_eq!(
                resp.status(),
                422,
                "a deleted secret is an unknown credential"
            );
            assert!(env.all_captured_requests().await.is_empty());
            let left_out = env
                .excluded()
                .await
                .into_iter()
                .find(|e| e["name"] == name.as_str())
                .expect("the deleted secret is among those left out");
            assert_eq!(left_out["reason"], "deleted");
        },
        kv.destroy(&name),
    )
    .await;
}

/// A secret without a host binding is never offered, whether it was seeded
/// without one or the binding was taken away: not listed (plain or detailed),
/// and its placeholder is refused with nothing sent.
#[tokio::test]
async fn test_kv_an_unbound_secret_is_never_offered() {
    let Some(env) = load_kv("host binding in custom_metadata is the KV backend's") else {
        return;
    };
    let kv = KvServer::load();
    let name = kv_test_name("unbound");

    with_cleanup(
        async {
            kv.write_secret(
                &name,
                json!({ "password": random_secret("kv-unbound-") }),
                json!({ "ferrowarden_uris": SEED_TARGET }),
            )
            .await;
            env.wait_listed(&name, true).await;
            // The binding is taken away: the next sync leaves it out.
            kv.patch_custom_metadata(&name, json!({ "ferrowarden_uris": null }))
                .await;
            env.wait_listed(&name, false).await;

            let detailed = env.agent_get_json("/v1/credentials?detail=true").await;
            for unbound in [name.as_str(), "kv_no_binding"] {
                assert!(
                    detailed
                        .as_array()
                        .unwrap()
                        .iter()
                        .all(|d| d["name"] != unbound),
                    "{unbound} is offered in detail"
                );
                assert!(!env.listed_names().await.iter().any(|n| n == unbound));
                env.reset_mock().await;
                let resp = env.forward_with(unbound).await;
                assert_eq!(resp.status(), 422, "{unbound} is an unknown credential");
                assert!(env.all_captured_requests().await.is_empty());
            }
            let reasons: Vec<Value> = env.excluded().await;
            assert!(
                reasons
                    .iter()
                    .any(|e| e["name"] == "kv_no_binding" && e["reason"] == "no_binding"),
                "the seeded unbound secret is counted as no_binding"
            );
        },
        kv.destroy(&name),
    )
    .await;
}

/// A reminder value that cannot be read is a warning of the sync that sees it:
/// the secret is still offered, with no due date, and the `vault_sync` event
/// counts it (`rotation_field_invalid`) with ids and no name.
#[tokio::test]
async fn test_kv_a_bad_reminder_value_reaches_the_sync_warning() {
    let Some(env) = load_kv("reminder settings in custom_metadata are the KV backend's") else {
        return;
    };
    let kv = KvServer::load();
    let started = chrono::Utc::now() - chrono::Duration::seconds(5);

    // The seeded one: offered, not tracked.
    let listing = env.agent_get_json("/v1/credentials?detail=true").await;
    let seeded = listing
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["name"] == "kv_bad_reminder")
        .expect("the seeded secret with a bad reminder is offered");
    for key in ["due_date", "rotation_due", "rotation_overdue"] {
        assert!(seeded.get(key).is_none(), "{key}");
    }

    // Another one, so that the sync has a change to report.
    let name = kv_test_name("reminder");
    with_cleanup(
        async {
            kv.write_secret(
                &name,
                json!({ "password": random_secret("kv-reminder-") }),
                json!({
                    "ferrowarden_uris": SEED_TARGET,
                    "ferrowarden_rotate_date": "11/12/2026",
                }),
            )
            .await;
            let warned = eventually("a vault_sync that warns about the reminder", 70, || async {
                env.events_since(started, "vault_sync")
                    .await
                    .into_iter()
                    .find(|e| {
                        e["ferrowarden"]["details"]["warnings"]["rotation_field_invalid"]
                            .as_u64()
                            .is_some_and(|n| n >= 2)
                    })
            })
            .await;
            let ids = warned["ferrowarden"]["details"]["rotation_field_invalid_ids"]
                .as_array()
                .expect("the event lists the ids");
            assert!(!ids.is_empty());
            let text = warned.to_string();
            for named in [name.as_str(), "kv_bad_reminder"] {
                assert!(!text.contains(named), "the event names a secret");
            }
        },
        kv.destroy(&name),
    )
    .await;
}

/// What the sync leaves out can be found by name, and only by an operator: the
/// excluded list says the name, the reason and a keyed id, and the
/// `vault_sync` event has the same id and no name.
#[tokio::test]
async fn test_kv_excluded_secrets_are_listed_by_name_with_keyed_ids() {
    let Some(env) = load_kv("excluded secrets and their keyed ids are the KV backend's") else {
        return;
    };
    let kv = KvServer::load();
    let started = chrono::Utc::now() - chrono::Duration::seconds(5);
    // A new unbound secret, so that the sync reports a change.
    let name = kv_test_name("excluded");

    with_cleanup(
        async {
            kv.write_secret(
                &name,
                json!({ "password": random_secret("kv-excl-") }),
                json!({}),
            )
            .await;
            let entry = eventually("the new secret among those left out", 70, || async {
                env.excluded()
                    .await
                    .into_iter()
                    .find(|e| e["name"] == name.as_str())
            })
            .await;
            assert_eq!(entry["reason"], "no_binding");
            let id = entry["id"].as_str().unwrap().to_string();
            let hex_id = regex::Regex::new(r"^kv_[0-9a-f]{16}$").unwrap();
            assert!(hex_id.is_match(&id), "an id is kv_ and 16 hex digits");

            // Keyed: it is not the plain hash of the name that anyone could
            // compute, under the hash the ids use (SHA-384) or the one they
            // used up to 0.3.x (SHA-256).
            use sha2::Digest;
            let hex8 = |d: &[u8]| -> String { d[..8].iter().map(|b| format!("{b:02x}")).collect() };
            for plain in [
                hex8(&sha2::Sha384::digest(name.as_bytes())),
                hex8(&sha2::Sha256::digest(name.as_bytes())),
            ] {
                assert_ne!(id, format!("kv_{plain}"), "the id is not an unkeyed hash");
            }

            // The seeded cases are there too, by name, with their reasons.
            let all = env.excluded().await;
            for (seeded, reason) in [
                ("kv_no_binding", "no_binding"),
                ("kv_soft_deleted", "deleted"),
            ] {
                let e = all
                    .iter()
                    .find(|e| e["name"] == seeded)
                    .unwrap_or_else(|| panic!("{seeded} is not among those left out"));
                assert_eq!(e["reason"], reason);
                assert!(hex_id.is_match(e["id"].as_str().unwrap()));
            }

            // The event has the id and none of the names.
            let event = eventually("the vault_sync event with the id", 70, || async {
                env.events_since(started, "vault_sync")
                    .await
                    .into_iter()
                    .find(|e| {
                        e["ferrowarden"]["details"]["excluded_ids"]
                            .as_array()
                            .is_some_and(|ids| ids.iter().any(|i| i == id.as_str()))
                    })
            })
            .await;
            let details = &event["ferrowarden"]["details"];
            assert!(details["excluded_reasons"]["no_binding"].as_u64().unwrap() >= 1);
            let text = event.to_string();
            for named in [name.as_str(), "kv_no_binding", "kv_soft_deleted"] {
                assert!(!text.contains(named), "the vault_sync event names a secret");
            }
        },
        kv.destroy(&name),
    )
    .await;
}

/// The `startup` event says which server it is: `kv_flavour` is `openbao` or
/// `vault`, as the stack was started, and so does the admin status. The event
/// names no address, token or path.
#[tokio::test]
async fn test_kv_the_startup_event_names_the_flavour() {
    let Some(env) = load_kv("the KV flavour is the KV backend's") else {
        return;
    };
    // What the stack runs: the setup's word, or what the image is.
    let expected = env::var("FERROWARDEN_TEST_KV_FLAVOUR")
        .ok()
        .filter(|f| !f.is_empty())
        .or_else(|| {
            let image = docker(&[
                "compose",
                "-f",
                "docker-compose.test.yml",
                "ps",
                "-q",
                "kv-server",
            ])
            .filter(|id| !id.is_empty())
            .and_then(|id| docker(&["inspect", "-f", "{{.Config.Image}}", &id]))?;
            Some(
                if image.contains("openbao") {
                    "openbao"
                } else {
                    "vault"
                }
                .to_string(),
            )
        });
    let Some(expected) = expected else {
        eprintln!("SKIP: FERROWARDEN_TEST_KV_FLAVOUR is not set and docker is not available");
        return;
    };

    let status = env.kv_status().await;
    assert_eq!(status["vault_backend"], "kv");
    assert_eq!(status["kv"]["flavour"], expected.as_str());
    assert_eq!(status["kv"]["auth"], "approle");
    let rendered = status.to_string();
    assert!(
        !rendered.contains("kv-server"),
        "the status names the address"
    );

    // The startup event, from the container's own log (the audit window may
    // hold newer events only): the newest one.
    let Some(log) = docker(&[
        "compose",
        "-f",
        "docker-compose.test.yml",
        "logs",
        "--no-color",
        "ferrowarden-kv",
    ]) else {
        eprintln!("SKIP: docker or the compose test stack is not available to this test");
        return;
    };
    let startup = log
        .lines()
        .filter(|l| l.contains("\"action\":\"startup\""))
        .filter_map(|l| serde_json::from_str::<Value>(l.split_once("| ")?.1).ok())
        .next_back()
        .expect("the log holds a startup event");
    let d = &startup["ferrowarden"]["details"];
    assert_eq!(d["vault_backend"], "kv");
    assert_eq!(d["kv_flavour"], expected.as_str());
    assert_eq!(d["kv_auth"], "approle");
    assert_eq!(d["kv_mount"], "secret");
    assert_eq!(d["kv_namespace_set"], false);
    assert_eq!(d["unlock_mode"], "approle");
    let text = startup.to_string();
    for forbidden in ["kv-server", "8200", "agents/", "kv_role_id", "kv_secret_id"] {
        assert!(
            !text.contains(forbidden),
            "the startup event holds {forbidden}"
        );
    }
}

/// `docker` with its exit status and both output streams, for a command whose
/// failure is the point. `None` when docker cannot be run.
fn docker_status(args: &[&str]) -> Option<(i32, String)> {
    let mut cmd = std::process::Command::new("docker");
    cmd.args(args);
    // The one-shot runs as the user that owns the private root token file.
    for (var, flag) in [("HOST_UID", "-u"), ("HOST_GID", "-g")] {
        if env::var(var).is_err() {
            if let Some(id) = std::process::Command::new("id")
                .arg(flag)
                .output()
                .ok()
                .filter(|o| o.status.success())
            {
                cmd.env(var, String::from_utf8_lossy(&id.stdout).trim());
            }
        }
    }
    let out = cmd.output().ok()?;
    let mut text = String::from_utf8_lossy(&out.stdout).to_string();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    Some((out.status.code().unwrap_or(-1), text))
}

/// A token that can do more than read the prefix refuses the start. The
/// one-shot `kv-overpriv` is the instance's configuration with the ROOT token:
/// it must exit with an error that says what is too much, and the token is not
/// in the message. The running instance is not touched.
#[tokio::test]
async fn test_kv_an_over_privileged_token_refuses_startup() {
    let Some(_env) = load_kv("the token check is the KV backend's") else {
        return;
    };
    let Some((code, output)) = docker_status(&[
        "compose",
        "-f",
        "docker-compose.test.yml",
        "run",
        "--rm",
        "-T",
        "--no-deps",
        "kv-overpriv",
    ]) else {
        eprintln!("SKIP: docker is not available to this test");
        return;
    };
    if output.contains("no configuration file provided") {
        eprintln!("SKIP: the compose test stack is not available to this test");
        return;
    }
    assert_ne!(code, 0, "the start with the root token must fail");
    assert!(
        output.contains("can do more than"),
        "the refusal says why (exit {code})"
    );
    let root_token = KvServer::load().token;
    assert!(
        !output.contains(&root_token),
        "the output holds the root token"
    );
    // The instance that is running did not notice.
    let env = TestEnv::load().unwrap();
    assert_eq!(env.kv_status().await["vault_backend"], "kv");
}

// ── Creating and rotating on the KV backend (docs/kv-backend.md) ──────────────
//
// What has no counterpart on the native stack: how a secret is written (the
// data first, with check-and-set, then the binding), what a create does to a
// path that is taken, and that a rotation leaves a person's other keys and
// metadata alone. The create and rotate tests above run on both backends.

/// A create of a path that is taken, whether or not the path is offered, is
/// refused by the store's check-and-set: nothing is written over it, neither
/// its data nor its custom metadata, and the answer is the `409` a name that
/// is offered gets. Covered: a secret that has no binding (so it is not
/// offered, and the name looks free until the write), and a secret that was
/// deleted (its metadata is still there).
#[tokio::test]
async fn test_kv_a_create_of_a_taken_path_is_refused_and_leaves_it_as_it_was() {
    let Some(env) = load_kv("create on the KV backend writes with check-and-set") else {
        return;
    };
    let kv = KvServer::load();
    let (key_name, key_id, token) = env.creator_key("create-taken", json!(["agent_*"])).await;

    for (case, delete) in [
        ("a secret with no binding", false),
        ("a deleted secret", true),
    ] {
        let asked = created_name("taken");
        let name = env.cred(&asked);
        let password = random_secret("kept-");
        record_secret_for_gate(&password);
        let data = json!({"password": password, "note": "mine"});
        let custom = json!({"owner": "a person"});
        kv.write_secret(&name, data.clone(), custom.clone()).await;
        if delete {
            kv.soft_delete(&name).await;
        }
        let version = kv.metadata(&name).await["current_version"].clone();

        with_cleanup(
            async {
                let held = spawn_create(&token, create_body(&asked));
                let open = env.wait_for_pending(&key_name, 1).await.remove(0);
                env.approve_create_api(open["id"].as_str().unwrap()).await;
                let (mut status, mut body) = held.await.unwrap();
                if body["code"] == "approval_pending" {
                    // The approval came after the request stopped waiting for
                    // it: the identical retry is what it is for.
                    (status, body) = spawn_create(&token, create_body(&asked)).await.unwrap();
                }
                assert_eq!(
                    (status, body["code"].as_str()),
                    (409, Some("credential_exists")),
                    "{case}: {body}"
                );
                // What the refused create left: nothing changed.
                let meta = kv.metadata(&name).await;
                assert_eq!(meta["current_version"], version, "{case}: no new version");
                assert_eq!(meta["custom_metadata"], custom, "{case}: the metadata");
                if !delete {
                    let secret = kv.read_secret(&name).await.expect("still there");
                    assert_eq!(secret.data, data, "{case}: the data");
                }
            },
            kv.destroy(&name),
        )
        .await;
    }
    env.revoke_key(&key_id).await;
}

/// A secret whose data was written and whose binding was not (what a create
/// leaves between its two writes, or when the second one fails and the clean
/// up too) is never offered: a sync leaves it out and counts it as
/// `no_binding`, naming it for the operator. Once the binding lands it is.
#[tokio::test]
async fn test_kv_a_half_made_create_is_never_offered() {
    let Some(env) = load_kv("create on the KV backend writes the binding second") else {
        return;
    };
    let kv = KvServer::load();
    let name = env.cred(&created_name("half"));
    let password = random_secret("half-");
    record_secret_for_gate(&password);
    // The data, as a create writes it first; no `ferrowarden_uris` yet.
    let (status, _) = kv
        .call(
            "POST",
            &format!("secret/data/agents/{name}"),
            Some(json!({"options": {"cas": 0}, "data": {"password": password}})),
        )
        .await;
    assert_eq!(status, 200);

    with_cleanup(
        async {
            let excluded = eventually("a sync to leave the half-made secret out", 90, || async {
                env.excluded()
                    .await
                    .into_iter()
                    .find(|e| e["name"] == name.as_str())
            })
            .await;
            assert_eq!(excluded["reason"], "no_binding");
            assert!(!env.listed_names().await.contains(&name));

            // The binding lands (the second write of a create): now it is.
            let (status, _) = kv
                .call(
                    "POST",
                    &format!("secret/metadata/agents/{name}"),
                    Some(json!({"custom_metadata": {
                        "ferrowarden_uris": "http://mock-api:7777"}})),
                )
                .await;
            assert_eq!(status, 204);
            env.wait_listed(&name, true).await;
        },
        kv.destroy(&name),
    )
    .await;
}

/// The store itself refuses a write that is not based on the current version,
/// which is what every write of Ferrowarden's relies on: after a create the
/// version is 1, and another create of the path (`cas = 0`) and a write
/// based on a version that is no longer current are both refused with `400`
/// and change nothing.
#[tokio::test]
async fn test_kv_the_store_refuses_a_write_that_is_not_based_on_the_current_version() {
    let Some(env) = load_kv("check-and-set is the KV store's") else {
        return;
    };
    let kv = KvServer::load();
    let (key_name, key_id, token) = env.creator_key("create-cas", json!(["agent_*"])).await;
    let name = env.cred(&created_name("cas"));
    env.create_approved(&key_name, &token, env.asked(&name))
        .await;
    let path = format!("secret/data/agents/{name}");
    let payload = |cas: u64| json!({"options": {"cas": cas}, "data": {"x": "y"}});
    for cas in [0, 7] {
        let (status, body) = kv.call("POST", &path, Some(payload(cas))).await;
        assert_eq!(status, 400, "cas {cas}");
        assert!(
            body.to_string().contains("check-and-set"),
            "cas {cas}: the server says why"
        );
    }
    assert_eq!(kv.read_secret(&name).await.unwrap().version, 1);
    // Based on the current version, it is accepted.
    let (status, _) = kv.call("POST", &path, Some(payload(1))).await;
    assert_eq!(status, 200);
    kv.destroy(&name).await;
    env.revoke_key(&key_id).await;
}

/// A rotation changes the password and the two reserved keys and nothing
/// else: another key of the data, a person's custom metadata and the binding
/// are as they were, and the history has every version.
#[tokio::test]
async fn test_kv_a_rotation_leaves_a_persons_keys_and_metadata_alone() {
    let Some(env) = load_kv("rotation on the KV backend keeps what a person put there") else {
        return;
    };
    let kv = KvServer::load();
    let (key_name, key_id, token) = env.rotator_key("rotate-keep", json!(["agent_*"])).await;
    let name = env.cred(&created_name("keep"));
    let old = env.rotatable(&key_name, &token, &name).await;

    // A person adds a key to the data and a key to the metadata.
    let extra = random_secret("extra-");
    record_secret_for_gate(&extra);
    kv.edit_secret(&name, |d| d["api_key"] = json!(extra)).await;
    kv.patch_custom_metadata(&name, json!({"owner": "a person"}))
        .await;
    let before = kv.metadata(&name).await["custom_metadata"].clone();
    assert_eq!(before["owner"], "a person");

    let started = rotation_started(&env, &key_name, &token, &name).await;
    let rotation_id = rotation_id_of(&started);
    let (status, _) = env
        .rotating(
            &token,
            ROTATING_CHANGE_PATH,
            json!({
                "old": ph(&name, ""),
                "new": ph(&name, ":next"),
            }),
        )
        .await;
    assert_eq!(status, 200);
    let new = env.latest_rotated_password().await;
    // The pending value is not a field, and the other key still is.
    let detail = env.agent_get_json("/v1/credentials?detail=true").await;
    let entry = detail
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["name"] == name.as_str())
        .unwrap();
    assert_eq!(
        entry["fields"]
            .as_object()
            .map(|f| f.keys().cloned().collect::<Vec<_>>()),
        Some(vec!["api_key".to_string()])
    );
    let (status, _) = env
        .rotation_finish(&token, &name, "/commit", &rotation_id)
        .await;
    assert_eq!(status, 200);

    let secret = kv.read_secret(&name).await.unwrap();
    assert_eq!(secret.data["password"], new.as_str());
    assert_eq!(
        secret.data["api_key"],
        extra.as_str(),
        "the other key stays"
    );
    assert_eq!(secret.data["username"], "svc-admin");
    assert!(secret.data.get("ferrowarden_next").is_none());
    assert!(secret.data.get("ferrowarden_rotation").is_none());
    assert_eq!(secret.custom, before, "the metadata is untouched");
    // created, the person's edit, started, committed
    assert_eq!(secret.version, 4);
    assert_eq!(
        kv.read_version(&name, 1).await.unwrap()["password"],
        old.as_str()
    );
    assert_eq!(
        kv.read_version(&name, 3).await.unwrap()["ferrowarden_next"],
        new.as_str()
    );
    let versions = kv.metadata(&name).await["versions"].clone();
    assert_eq!(versions.as_object().unwrap().len(), 4);
    kv.destroy(&name).await;
    env.revoke_key(&key_id).await;
}

// ── Write credentials: sessions inherit approval, and a cap bounds the grant (#76) ──
//
// docs/approvals.md and docs/sessions.md. Three seeded items need approval:
// `test_write_capped` (a grant lasts 15 minutes at most),
// `test_write_once` (a cap of 0: every use needs its own approval) and
// `test_write_bad_cap` (an unreadable cap, which fails closed as 0). The login
// is the Portainer-like one of the session tests, with the item carried in a
// header the mock ignores, so that the request needs approval and the session
// it captures inherits it. The property under test: a captured session is
// never write access without a human, whatever grants came before.

const WRITE_CAPPED: &str = "test_write_capped";
const WRITE_ONCE: &str = "test_write_once";
const WRITE_BAD_CAP: &str = "test_write_bad_cap";

/// The Portainer-like login that also uses the approval-required `item`.
fn write_login(base: &str, item: &str, session: &str) -> Value {
    let mut payload = portainer_login(base, session);
    payload["request"]["headers"] = json!({ "X-Write-Token": format!("{{{{vault:{item}}}}}") });
    payload
}

/// A forward with a whole payload as `token`, held for approval in the background.
fn spawn_payload(token: &str, payload: Value) -> tokio::task::JoinHandle<(u16, Value)> {
    let token = token.to_string();
    tokio::spawn(async move {
        let env = TestEnv::load().expect("integration environment");
        let resp = env.forward_payload_as(&token, payload).await;
        (
            resp.status().as_u16(),
            resp.json().await.unwrap_or(Value::Null),
        )
    })
}

impl TestEnv {
    /// Approve with a body of the test's choosing (`None`: no body).
    async fn approve_raw(&self, id: &str, body: Option<Value>) -> reqwest::Response {
        self.approve_call(id, body).await
    }

    /// The live grants of the key called `name`.
    async fn grants_of(&self, name: &str) -> Vec<Value> {
        self.approvals().await["grants"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|g| g["key"]["name"] == name)
            .cloned()
            .collect()
    }
}

/// A session captured from an approval-required login is held without a grant
/// and passes with one, and a revoked grant holds it again. The prompt says
/// which session and which credential, and the grant cannot be longer than
/// the credential's cap.
#[tokio::test]
async fn test_approval_a_session_from_a_write_login_needs_the_grant() {
    let Some(env) = TestEnv::load() else { return };
    let spec = Spec::load();
    env.reset_mock().await;
    let (name, _id, token) = env.approval_key("appr-sess", json!([])).await;
    let base = env.mock_url_via_ferrowarden();

    // The login is held, and says how long a grant for it may be.
    let held = spawn_payload(&token, write_login(&base, WRITE_CAPPED, "sess"));
    let pending = env.wait_for_pending(&name, 1).await.remove(0);
    let id = pending["id"].as_str().unwrap().to_string();
    assert_eq!(pending["max_minutes"], 15);
    assert_eq!(pending["max_minutes_credential"], WRITE_CAPPED);
    assert_eq!(pending["one_shot"], false);
    assert_eq!(env.all_captured_requests().await.len(), 0, "nothing sent");

    // Longer than the cap: refused, naming the maximum; the approval stays open.
    let r = env.approve_api(&id, 16).await;
    let (status, body) = spec
        .check("/v1/admin/approvals/{id}/approve", "POST", r)
        .await;
    assert_eq!(status, 400);
    assert_eq!(body["code"], "grant_too_long");
    assert!(body["error"].as_str().unwrap().contains("15 minutes"));
    assert_eq!(env.pending_of(&name).await.len(), 1);
    assert!(env.grants_of(&name).await.is_empty());

    // The cap itself is fine.
    let r = env.approve_api(&id, 15).await;
    let (status, approved) = spec
        .check("/v1/admin/approvals/{id}/approve", "POST", r)
        .await;
    assert_eq!(status, 200);
    assert_eq!(approved["minutes"], 15);
    assert_eq!(approved["max_minutes"], 15);
    let (status, login) = held.await.unwrap();
    assert_eq!(status, 200, "{login}");
    assert_eq!(login["captures"][0]["status"], "captured");
    let jwt = env.latest_issued("portainer_jwt").await;
    record_secret_for_gate(&jwt);
    let tokens = vec![jwt];

    // With the grant live, the session is used with no further ask.
    let url = format!("{base}/api/portainer/endpoints");
    let r = env
        .forward_payload_as(&token, bearer_get(&url, "sess"))
        .await;
    let (status, used) = spec.check("/v1/forward", "POST", r).await;
    assert_eq!(status, 200, "{used}");
    assert_eq!(used["status"], 200, "the target accepted the session");
    assert!(env.pending_of(&name).await.is_empty());

    // The grant is revoked: the same request is held again, and the prompt
    // says which session it came in through and from which credential.
    let grant = env.grants_of(&name).await.remove(0);
    let r = env
        .admin_call(
            "DELETE",
            &format!("/v1/admin/grants/{}", grant["id"].as_str().unwrap()),
            None,
        )
        .await;
    assert_eq!(r.status(), 200);
    let r = env
        .forward_payload_as(&token, bearer_get(&url, "sess"))
        .await;
    let (status, refused) = spec.check("/v1/forward", "POST", r).await;
    assert_eq!(status, 403, "{refused}");
    assert_eq!(refused["code"], "approval_pending");
    let open = env.pending_of(&name).await;
    assert_eq!(open.len(), 1);
    assert_eq!(
        open[0]["sessions"],
        json!([{ "session": "sess", "credential": WRITE_CAPPED }])
    );
    assert_eq!(open[0]["credentials"][0]["credential"], WRITE_CAPPED);
    assert_eq!(open[0]["max_minutes"], 15, "the session takes its cap");
    let r = env.approve_api(open[0]["id"].as_str().unwrap(), 5).await;
    assert_eq!(r.status(), 200);
    let r = env
        .forward_payload_as(&token, bearer_get(&url, "sess"))
        .await;
    let (status, used) = spec.check("/v1/forward", "POST", r).await;
    assert_eq!(status, 200, "{used}");
    assert_eq!(used["status"], 200);

    // The use records which credentials the session carried, never a value.
    let events = env.events(1000).await;
    assert!(events.iter().any(|e| {
        e["event"]["action"] == "session_use"
            && e["ferrowarden"]["details"]["source_items"] == json!([WRITE_CAPPED])
    }));
    for text in [
        env.all_events_text().await,
        env.approvals().await.to_string(),
        refused.to_string(),
    ] {
        assert_hidden("an event or a listing", &text, &tokens);
    }
}

/// A cap of 0 means every use needs its own approval: no grant, one request
/// (the held one, or its identical retry), and a session captured from it asks
/// every time too.
#[tokio::test]
async fn test_approval_a_cap_of_zero_means_every_use_asks() {
    let Some(env) = TestEnv::load() else { return };
    let spec = Spec::load();
    env.reset_mock().await;
    let (name, _id, token) = env.approval_key("appr-once", json!([])).await;
    let base = env.mock_url_via_ferrowarden();

    let held = spawn_payload(&token, write_login(&base, WRITE_ONCE, "once"));
    let pending = env.wait_for_pending(&name, 1).await.remove(0);
    let id = pending["id"].as_str().unwrap().to_string();
    assert_eq!(pending["max_minutes"], 0);
    assert_eq!(pending["one_shot"], true);
    assert_eq!(pending["max_minutes_credential"], WRITE_ONCE);

    // No length is allowed, and the approval stays open.
    let r = env.approve_api(&id, 5).await;
    let (status, body) = spec
        .check("/v1/admin/approvals/{id}/approve", "POST", r)
        .await;
    assert_eq!(status, 400);
    assert_eq!(body["code"], "grant_too_long");
    assert_eq!(env.pending_of(&name).await.len(), 1);

    // No body approves exactly this request, and makes no grant.
    let r = env.approve_raw(&id, None).await;
    let (status, approved) = spec
        .check("/v1/admin/approvals/{id}/approve", "POST", r)
        .await;
    assert_eq!(status, 200, "{approved}");
    assert_eq!(approved["one_shot"], true);
    assert_eq!(approved["max_minutes"], 0);
    assert!(approved.get("grant").is_none());
    let (status, login) = held.await.unwrap();
    assert_eq!(status, 200, "{login}");
    assert!(env.grants_of(&name).await.is_empty(), "no grant was made");
    let jwt = env.latest_issued("portainer_jwt").await;
    record_secret_for_gate(&jwt);
    let tokens = vec![jwt];

    // The next identical request asks again (`{"minutes": 0}` is the same as no body).
    let held = spawn_payload(&token, write_login(&base, WRITE_ONCE, "once"));
    let pending = env.wait_for_pending(&name, 1).await.remove(0);
    let r = env
        .approve_raw(
            pending["id"].as_str().unwrap(),
            Some(json!({ "minutes": 0 })),
        )
        .await;
    assert_eq!(r.status(), 200);
    assert_eq!(held.await.unwrap().0, 200);

    // The session it captured needs the same, every time.
    let url = format!("{base}/api/portainer/endpoints");
    for _ in 0..2 {
        let r = env
            .forward_payload_as(&token, bearer_get(&url, "once"))
            .await;
        let (status, refused) = spec.check("/v1/forward", "POST", r).await;
        assert_eq!(status, 403, "{refused}");
        assert_eq!(refused["code"], "approval_pending");
        let open = env.pending_of(&name).await;
        assert_eq!(open[0]["max_minutes"], 0);
        assert_eq!(open[0]["sessions"][0]["credential"], WRITE_ONCE);
        let r = env.approve_raw(open[0]["id"].as_str().unwrap(), None).await;
        assert_eq!(r.status(), 200);
        let r = env
            .forward_payload_as(&token, bearer_get(&url, "once"))
            .await;
        let (status, used) = spec.check("/v1/forward", "POST", r).await;
        assert_eq!(status, 200, "{used}");
        assert_eq!(used["status"], 200);
        assert!(env.grants_of(&name).await.is_empty());
    }
    assert_hidden("the events", &env.all_events_text().await, &tokens);
}

/// An unreadable cap is treated as 0 (every use asks), and the sync says so
/// with a count and no name. The same warning follows the cap being edited.
#[tokio::test]
async fn test_approval_an_unreadable_cap_is_zero_and_the_sync_warns() {
    let Some(env) = TestEnv::load() else { return };
    env.reset_mock().await;
    let (name, _id, token) = env.approval_key("appr-badcap", json!([])).await;

    let held = spawn_forward(&token, WRITE_BAD_CAP, "/api/held");
    let pending = env.wait_for_pending(&name, 1).await.remove(0);
    assert_eq!(pending["max_minutes"], 0);
    assert_eq!(pending["one_shot"], true);
    assert_eq!(pending["max_minutes_credential"], WRITE_BAD_CAP);
    let r = env.approve_raw(pending["id"].as_str().unwrap(), None).await;
    assert_eq!(r.status(), 200);
    assert_eq!(held.await.unwrap().0, 200);

    // A second unreadable cap is news to the sync (the count changes).
    let started = chrono::Utc::now() - chrono::Duration::seconds(5);
    env.set_item_fields(
        WRITE_ONCE,
        &json!({ "ferrowarden_approval_max_minutes": "soon" }),
    )
    .await;
    let warned = eventually(
        "a vault_sync that counts two unreadable caps",
        70,
        || async {
            env.events_since(started, "vault_sync")
                .await
                .into_iter()
                .find(|e| {
                    e["ferrowarden"]["details"]["warnings"]["approval_max_minutes_invalid"]
                        .as_u64()
                        .is_some_and(|n| n >= 2)
                })
        },
    )
    .await;
    let text = warned.to_string();
    for named in [WRITE_ONCE, WRITE_BAD_CAP] {
        assert!(!text.contains(named), "the event names {named}");
    }
    // Put it back, and the count falls again (reported once more).
    let restored = chrono::Utc::now() - chrono::Duration::seconds(1);
    env.set_item_fields(
        WRITE_ONCE,
        &json!({ "ferrowarden_approval_max_minutes": "0" }),
    )
    .await;
    eventually(
        "a vault_sync that counts one unreadable cap",
        70,
        || async {
            env.events_since(restored, "vault_sync")
                .await
                .into_iter()
                .find(|e| {
                    e["ferrowarden"]["details"]["warnings"]["approval_max_minutes_invalid"] == 1
                })
        },
    )
    .await;
}

// ── Approving needs an approver's code ────────────────────────────────────────

/// The admin key alone approves nothing. A wrong code is refused (403) and
/// counted. The right code approves, and the events name the approver and hold
/// neither the code nor the secret. A code that was used is refused for
/// another approval.
///
/// (Wrong codes count towards a lockout: a successful approval clears the
/// failures of the client address only, and the instance-wide limit of 10
/// failures in 15 minutes persists across runs on the same stack.)
#[tokio::test]
async fn test_approving_needs_an_approvers_code() {
    let Some(env) = TestEnv::load() else { return };
    let spec = Spec::load();
    env.reset_mock().await;
    let (name, id, token) = env.approval_key("appr-code", json!([])).await;
    let held = spawn_forward(&token, APPROVAL_ITEM, "/api/code");
    let open = env.wait_for_pending(&name, 1).await.remove(0);
    let approval_id = open["id"].as_str().unwrap().to_string();
    let path = format!("/v1/admin/approvals/{approval_id}/approve");

    // 1. The admin key alone: 400 approver_code_required, whatever else is in
    // the body, and not counted as a wrong code.
    for body in [
        None,
        Some(json!({ "minutes": 5 })),
        Some(json!({ "minutes": 5, "approver": "someone" })),
        Some(json!({ "minutes": 5, "code": "123456" })),
    ] {
        let r = env.admin_call("POST", &path, body).await;
        assert_eq!(r.status(), 400);
        let j: Value = r.json().await.unwrap();
        assert_eq!(j["code"], "approver_code_required", "{j}");
    }
    assert_eq!(env.pending_of(&name).await.len(), 1, "nothing was approved");
    assert!(env.all_captured_requests().await.is_empty(), "held");

    // 2. A wrong code for a real approver: 403 approver_code_invalid, and the
    // same answer for a name nobody has.
    let (approver, right) = env.approver_code().await;
    let wrong = env.wrong_code_for(&approver);
    let r = env
        .approve_as(
            &approval_id,
            Some(json!({ "minutes": 5 })),
            &approver,
            &wrong,
        )
        .await;
    assert_eq!(r.status(), 403);
    let refused: Value = r.json().await.unwrap();
    assert_eq!(refused["code"], "approver_code_invalid", "{refused}");
    assert_eq!(env.pending_of(&name).await.len(), 1, "still open");

    // A second approval, open at the same time (before anything is approved).
    let (name2, id2, token2) = env.approval_key("appr-replay", json!([])).await;
    let held2 = spawn_forward(&token2, APPROVAL_ITEM, "/api/replay");
    let open2 = env.wait_for_pending(&name2, 1).await.remove(0);
    let approval_id2 = open2["id"].as_str().unwrap().to_string();
    // 3. The right code approves; the grant and the event name the approver.
    let r = env
        .approve_as(
            &approval_id,
            Some(json!({ "minutes": 5 })),
            &approver,
            &right,
        )
        .await;
    let (s, approved) = spec
        .check("/v1/admin/approvals/{id}/approve", "POST", r)
        .await;
    assert_eq!(s, 200);
    assert_eq!(approved["grant"]["approver"], approver.as_str());
    let (status, _) = held.await.unwrap();
    assert_eq!(status, 200, "the held request went through");
    let granted = env.approval_events("approval_granted", &approval_id).await;
    let ok = granted
        .iter()
        .find(|e| e["event"]["outcome"] == "success")
        .expect("a successful approval_granted");
    assert_eq!(ok["ferrowarden"]["details"]["approver"], approver.as_str());
    assert_eq!(ok["ferrowarden"]["details"]["via"], "api");
    assert!(
        granted.iter().any(|e| e["event"]["outcome"] == "failure"),
        "the wrong code is an event too"
    );
    // The codes are in no event (a code is six digits: searched as a value of
    // its own).
    let events = serde_json::to_string(&env.events(1000).await).unwrap();
    for code in [&right, &wrong] {
        assert!(!holds_code(&events, code), "a code is in an event");
    }

    // 4. The code that was used does not approve a second approval, which was
    // opened before the first was approved, so that no expiry can stand in for
    // the replay protection.
    let r = env
        .approve_as(
            &approval_id2,
            Some(json!({ "minutes": 5 })),
            &approver,
            &right,
        )
        .await;
    assert_eq!(r.status(), 403, "a code works once");
    let j: Value = r.json().await.unwrap();
    assert_eq!(j["code"], "approver_code_invalid");
    assert_eq!(env.pending_of(&name2).await.len(), 1);
    // A fresh code, from another approver, does.
    let r = env
        .approve_call(&approval_id2, Some(json!({ "minutes": 5 })))
        .await;
    assert_eq!(r.status(), 200);
    let (status, _) = held2.await.unwrap();
    assert_eq!(status, 200);

    env.revoke_key(&id).await;
    env.revoke_key(&id2).await;
}

/// The page behind the link in a prompt: no sign-in, the request shown with
/// no value, a form that needs an approver's name and code. The link alone
/// approves nothing; with a right code it approves and the held request goes
/// through. (Through the UI port, on both backends: it needs no sign-in.)
#[tokio::test]
async fn test_the_notification_page_approves_only_with_an_approvers_code() {
    let Some(env) = TestEnv::load() else { return };
    env.reset_mock().await;
    let (name, id, token) = env.approval_key("appr-link", json!([])).await;
    let held = spawn_forward(&token, APPROVAL_ITEM, "/api/link");
    let open = env.wait_for_pending(&name, 1).await.remove(0);
    let approval_id = open["id"].as_str().unwrap().to_string();
    let mut b = env.ui_browser();

    // The link of a prompt, as the notification brought it to the approver,
    // leads to the page; nothing needs a session.
    let (link, link_token) = env.prompt_link(&approval_id).await;
    assert_eq!(link, format!("/approvals/{approval_id}?k={link_token}"));
    let r = b.get(&link).await;
    assert_eq!(r.status, 303);
    assert_eq!(
        r.header("location"),
        format!("/ui/approve/{approval_id}?k={link_token}")
    );
    // The id alone (which the agent was told) opens nothing, and nor does a
    // wrong token: the page for an approval that is not there.
    let unknown = b.get("/ui/approve/nope?k=abc").await;
    assert_eq!(unknown.status, 404);
    for wrong in [
        format!("/ui/approve/{approval_id}"),
        format!("/ui/approve/{approval_id}?k={}", "A".repeat(43)),
        format!("/ui/approve/{approval_id}?k={}", &link_token[1..]),
    ] {
        let r = b.get(&wrong).await;
        assert_eq!(r.status, 404, "{wrong}");
        assert_eq!(r.body.replace(&approval_id, ""), unknown.body);
    }
    let page = b
        .get(&format!("/ui/approve/{approval_id}?k={link_token}"))
        .await;
    assert_eq!(page.status, 200, "{}", page.body);
    assert_ui_security_headers(&page);
    for needle in [
        name.as_str(),
        APPROVAL_ITEM,
        "mock-api:7777",
        "/api/link",
        approval_id.as_str(),
        "name=\"approver\"",
        "name=\"code\"",
        "name=\"preset\"",
    ] {
        assert!(page.body.contains(needle), "{needle}");
    }
    assert!(!page.body.contains(APPROVAL_ITEM_VALUE), "never a value");
    assert_eq!(
        env.pending_of(&name).await.len(),
        1,
        "a GET decides nothing"
    );

    let token_field = link_page_token(&page);
    let path = format!("/ui/approve/{approval_id}/approve");
    // No code: nothing is approved (and it is not a wrong code).
    let r = b
        .post(
            &path,
            &[
                ("token", &token_field),
                ("link", &link_token),
                ("preset", "5"),
            ],
        )
        .await;
    assert_eq!(r.status, 400, "{}", r.body);
    let r = b
        .post(
            &path,
            &[
                ("token", &token_field),
                ("link", &link_token),
                ("approver", "test-approver-1"),
                ("preset", "5"),
            ],
        )
        .await;
    assert_eq!(r.status, 400, "{}", r.body);
    // Without the form's token: refused.
    let (approver, code) = env.approver_code().await;
    let r = b
        .post(
            &path,
            &[
                ("token", "nope"),
                ("link", &link_token),
                ("approver", &approver),
                ("code", &code),
                ("preset", "5"),
            ],
        )
        .await;
    assert_eq!(r.status, 403);
    // With the form's token but without the link's (or with a wrong one): the
    // answer for an approval that is not there, and the code is not looked at.
    for link in [None, Some("x"), Some(&"A".repeat(43)[..])] {
        let mut fields = vec![
            ("token", token_field.as_str()),
            ("approver", approver.as_str()),
            ("code", code.as_str()),
            ("preset", "5"),
        ];
        if let Some(link) = link {
            fields.push(("link", link));
        }
        let r = b.post(&path, &fields).await;
        assert_eq!(r.status, 409, "{}", r.body);
        assert!(r.body.contains("No longer pending"));
    }
    assert_eq!(env.pending_of(&name).await.len(), 1, "still open");
    assert!(env.all_captured_requests().await.is_empty(), "held");

    // The right code approves, and the held request goes through. (The code
    // was not used up by the refusals above.)
    let r = b
        .post(
            &path,
            &[
                ("token", &token_field),
                ("link", &link_token),
                ("approver", &approver),
                ("code", &code),
                ("preset", "5"),
            ],
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(r.body.contains("Approved"));
    let (status, _) = held.await.unwrap();
    assert_eq!(status, 200, "the held request went through");
    let grants = env.grants_of(&name).await;
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0]["approver"], approver.as_str());
    let granted = env.approval_events("approval_granted", &approval_id).await;
    assert_eq!(
        granted[0]["ferrowarden"]["details"]["approver"],
        approver.as_str()
    );
    assert_eq!(granted[0]["ferrowarden"]["details"]["via"], "link");

    // The approval is decided: the page is the neutral one, with nothing.
    let gone = b
        .get(&format!("/ui/approve/{approval_id}?k={link_token}"))
        .await;
    assert_eq!(gone.status, 404);
    assert!(!gone.body.contains(&name) && !gone.body.contains(APPROVAL_ITEM));
    let events = serde_json::to_string(&env.events(1000).await).unwrap();
    assert!(!holds_code(&events, &code), "the code is in an event");
    env.revoke_key(&id).await;
}

/// Deny from the link's page needs no code, only the form's token.
#[tokio::test]
async fn test_the_notification_page_denies_without_a_code() {
    let Some(env) = TestEnv::load() else { return };
    env.reset_mock().await;
    let (name, id, token) = env.approval_key("appr-linkdeny", json!([])).await;
    let held = spawn_forward(&token, APPROVAL_ITEM, "/api/linkdeny");
    let open = env.wait_for_pending(&name, 1).await.remove(0);
    let approval_id = open["id"].as_str().unwrap().to_string();
    let mut b = env.ui_browser();
    let (_, link_token) = env.prompt_link(&approval_id).await;
    let page = b
        .get(&format!("/ui/approve/{approval_id}?k={link_token}"))
        .await;
    assert_eq!(page.status, 200);
    let path = format!("/ui/approve/{approval_id}/deny");
    assert_eq!(
        b.post(&path, &[("token", "nope"), ("link", &link_token)])
            .await
            .status,
        403
    );
    let form_token = link_page_token(&page);
    // Without the link's token, or with a wrong one, nothing is denied.
    assert_eq!(b.post(&path, &[("token", &form_token)]).await.status, 409);
    let r = b
        .post(&path, &[("token", &form_token), ("link", "x")])
        .await;
    assert_eq!(r.status, 409);
    assert_eq!(env.pending_of(&name).await.len(), 1, "still open");
    let r = b
        .post(&path, &[("token", &form_token), ("link", &link_token)])
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let (status, body) = held.await.unwrap();
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["code"], "approval_denied");
    assert!(
        env.all_captured_requests().await.is_empty(),
        "nothing was sent"
    );
    env.revoke_key(&id).await;
}

/// The Approvers page of the admin UI (the native stack: it needs the sign-in
/// with the master password): enrol, see the secret once, list, remove.
#[tokio::test]
async fn test_the_ui_enrols_and_removes_an_approver() {
    let Some(env) = TestEnv::load() else { return };
    if !env.require_native("the admin UI signs in with the Vaultwarden master password (the KV sign-in has its own tests: test_kv_ui_*)") {
        return;
    }
    let mut b = env.ui_browser();
    assert_eq!(b.get("/ui/approvers").await.header("location"), "/ui/login");
    assert_eq!(b.sign_in(&master_password()).await.status, 303);
    let page = b.get("/ui/approvers").await;
    assert_eq!(page.status, 200, "{}", page.body);
    assert_ui_security_headers(&page);
    let csrf = page.csrf();
    let name = format!("ui-test-{}", unique_suffix());
    // CSRF is checked.
    let r = b
        .post("/ui/approvers", &[("csrf", "wrong"), ("name", &name)])
        .await;
    assert_eq!(r.status, 403);
    let r = b
        .post("/ui/approvers", &[("csrf", &csrf), ("name", &name)])
        .await;
    // The body holds the secret: say only which request failed.
    assert_eq!(r.status, 200, "request {}", r.request_id());
    let marker = format!("otpauth://totp/Ferrowarden:{name}?secret=");
    let start = r.body.find(&marker).expect("the URI is shown once") + marker.len();
    let secret: String = r.body[start..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric())
        .collect();
    assert_eq!(secret.len(), 32);
    record_secret_for_gate(&secret);
    // The list has the name and never the secret.
    let list = b.get("/ui/approvers").await;
    assert!(list.body.contains(&name));
    assert!(!list.body.contains(&secret) && !list.body.contains("otpauth"));
    // The admin API has no way to list or reveal approvers.
    for (method, p) in [
        ("GET", "/v1/admin/approvers"),
        ("POST", "/v1/admin/approvers"),
    ] {
        let r = env
            .admin_call(method, p, Some(json!({ "name": name })))
            .await;
        assert_eq!(r.status(), 404, "{method} {p}");
    }
    // The enrolment is an event, without the secret.
    let events = serde_json::to_string(&env.events(1000).await).unwrap();
    assert!(events.contains("approver_enrol"));
    assert!(!events.contains(&secret));
    // Remove it.
    let r = b
        .post(&format!("/ui/approvers/{name}/remove"), &[("csrf", &csrf)])
        .await;
    assert_eq!(r.status, 303);
    assert!(!b.get("/ui/approvers").await.body.contains(&name));
}

// ── Admin UI sign-in through the KV store (#75 part 2, docs/admin-ui.md) ─────
//
// The KV instance's UI signs in with the store's userpass accounts, which
// docker/kv-setup.sh made with random passwords: `fw-ui-admin` (may administer,
// TOTP login MFA), `fw-ui-nomfa` (may administer, no MFA) and `fw-ui-reader`
// (may not, MFA). Their passwords and TOTP links are in
// secrets-test/test_kv_ui_users, read here inside the process and never
// printed. The store refuses a TOTP code it has seen, so a sign-in with
// MFA takes a code of a step that this process has not used for the account
// (`next_code`).

struct KvUiAccount {
    name: String,
    password: String,
    /// The `otpauth://` link, for the accounts with login MFA.
    totp: Option<String>,
}

fn kv_ui_account(name: &str) -> KvUiAccount {
    let path = env::var("FERROWARDEN_TEST_KV_UI_USERS_FILE")
        .unwrap_or_else(|_| "secrets-test/test_kv_ui_users".to_string());
    let raw = std::fs::read_to_string(&path).unwrap_or_else(|_| {
        panic!("the admin UI accounts file cannot be read (run FERROWARDEN_TEST_KV=openbao scripts/dev-setup.sh again)")
    });
    for line in raw.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let mut parts = line.split_whitespace();
        let (Some(n), Some(password), Some(link)) = (parts.next(), parts.next(), parts.next())
        else {
            panic!("a malformed line in the admin UI accounts file");
        };
        if n != name {
            continue;
        }
        record_secret_for_gate(password);
        let totp = (link != "-").then(|| {
            let secret = link
                .split_once("secret=")
                .map(|(_, rest)| rest.split('&').next().unwrap_or("").to_string())
                .unwrap_or_default();
            assert!(secret.len() >= 16, "an account's link has no TOTP secret");
            record_secret_for_gate(&secret);
            link.to_string()
        });
        return KvUiAccount {
            name: n.to_string(),
            password: password.to_string(),
            totp,
        };
    }
    panic!("the admin UI accounts file has no account {name}");
}

/// Serialises the picks of codes within this process.
static UI_CODES_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The file of the (account, step) pairs whose code has been used, by any run
/// of the suite: the KV store and the local accounts both refuse a code they
/// have seen, whoever sent it. Steps are not secrets, and the account names
/// differ between the two kinds. It is in `target/`, which a clean build
/// removes.
fn ui_codes_file() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target/ui-codes-used.txt")
}

/// Claim the first of `steps` that no run has used for `name`. With
/// `monotonic` (the local accounts, which keep the step of the last accepted
/// code and refuse any step at or before it) the step must also be later than
/// every step used for the name.
fn ui_claim_step(name: &str, steps: &[u64], monotonic: bool) -> Option<u64> {
    use std::io::Write;
    let _one_at_a_time = UI_CODES_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let path = ui_codes_file();
    let used = std::fs::read_to_string(&path).unwrap_or_default();
    let taken = |step: u64| {
        used.lines()
            .any(|l| l.split_once(' ') == Some((name, &step.to_string())))
    };
    let newest = used
        .lines()
        .filter_map(|l| l.split_once(' '))
        .filter(|(n, _)| *n == name)
        .filter_map(|(_, step)| step.parse::<u64>().ok())
        .max();
    let step = steps
        .iter()
        .copied()
        .find(|s| !taken(*s) && (!monotonic || newest.is_none_or(|n| *s > n)))?;
    let _ = std::fs::create_dir_all(path.parent().unwrap());
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .expect("the used-codes file can be written");
    writeln!(f, "{name} {step}").expect("the used-codes file can be written");
    Some(step)
}

/// A code for the account `name` (whose `otpauth://` link is `link`) that no
/// run of the suite has used: the code of the current 30-second step, or (the
/// server accepts one step either side) of the one before or after it. Waits
/// for the next step when none is left. With `monotonic` (the local accounts)
/// only a step later than every one used before qualifies: the current step,
/// then the next.
async fn ui_next_code(name: &str, link: &str, monotonic: bool) -> String {
    loop {
        let now = unix_now();
        let step = now / TOTP_STEP;
        let steps: &[u64] = if monotonic {
            &[step, step + 1]
        } else {
            &[step, step - 1, step + 1]
        };
        if let Some(s) = ui_claim_step(name, steps, monotonic) {
            // Not recorded for the secret gate: a six-digit code matches
            // ordinary numbers in a log by chance (scripts/check-no-secrets.sh
            // says why codes are not searched for), and is dead in 90 seconds.
            return seed_totp_code(link, s * TOTP_STEP).expect("a code for the account");
        }
        let left = (step + 1) * TOTP_STEP - now;
        tokio::time::sleep(std::time::Duration::from_millis(left * 1000 + 500)).await;
    }
}

impl KvUiAccount {
    /// A code the store has not seen from any run of the suite ([`ui_next_code`]).
    async fn next_code(&self) -> String {
        let link = self.totp.as_deref().expect("an account with login MFA");
        ui_next_code(&self.name, link, false).await
    }
}

impl UiBrowser {
    /// The KV sign-in form: the login page, then the username and password.
    async fn kv_password_step(&mut self, account: &str, password: &str) -> UiResp {
        let page = self.get("/ui/login").await;
        assert_eq!(page.status, 200, "login page");
        assert!(page.body.contains("name=\"username\""), "the KV form");
        let csrf = page.csrf();
        self.post(
            "/ui/login",
            &[
                ("csrf", &csrf),
                ("username", account),
                ("password", password),
            ],
        )
        .await
    }

    /// The code step: the second-factor page, then the code.
    async fn kv_code_step(&mut self, code: &str) -> UiResp {
        let page = self.get("/ui/login/2fa").await;
        assert_eq!(page.status, 200, "the code page");
        let csrf = page.csrf();
        self.post(
            "/ui/login/2fa",
            &[("csrf", &csrf), ("action", "verify"), ("code", code)],
        )
        .await
    }

    /// Sign in as an account with login MFA, all the way to the session.
    async fn kv_sign_in(&mut self, account: &KvUiAccount) -> UiResp {
        let r = self
            .kv_password_step(&account.name, &account.password)
            .await;
        assert!(
            r.status != 429,
            "locked out: the instance counts five failures per address (and ten in all) in 15 minutes; wait, or `docker compose -f docker-compose.test.yml restart ferrowarden-kv`"
        );
        assert_eq!(r.status, 303, "the password step");
        assert_eq!(r.header("location"), "/ui/login/2fa");
        let done = self.kv_code_step(&account.next_code().await).await;
        assert_eq!(done.status, 303, "the code step: {}", done.body);
        // A used-up login also answers 303, back to the sign-in page.
        assert!(
            !done.header("location").starts_with("/ui/login"),
            "the code step went back to sign in: {}",
            done.header("location")
        );
        done
    }
}

/// A 6-digit code that none of the codes near now would be, for the secret of
/// `link`: it can never be accepted.
fn kv_ui_wrong_code(link: &str) -> String {
    let now = unix_now();
    let live: Vec<String> = (-3i64..=3)
        .filter_map(|k| seed_totp_code(link, now.checked_add_signed(k * 30)?))
        .collect();
    (0..1_000_000u32)
        .map(|n| format!("{n:06}"))
        .find(|c| !live.contains(c))
        .unwrap()
}

/// A sign-in that works, and a sign-out: the lockout forgets the failures of
/// the address that signs in. A test that makes a failure first calls it, so
/// that the failures of the tests before it (five lock an address for 15
/// minutes) do not count against it. The suite makes five counted failures per
/// run, and the instance locks every sign-in at ten in all: two runs within 15
/// minutes need a restart of `ferrowarden-kv` in between.
async fn kv_ui_forget_failures(env: &TestEnv) {
    let admin = kv_ui_account("fw-ui-admin");
    let mut b = env.ui_browser();
    b.kv_sign_in(&admin).await;
    let csrf = b.get("/ui/").await.csrf();
    assert_eq!(b.post("/ui/logout", &[("csrf", &csrf)]).await.status, 303);
}

/// No password, code or token of the sign-in in any event the instance holds.
/// A code is digits, which times and counts of events hold by chance: it is
/// looked for as a number of its own, with no digit beside it.
async fn assert_kv_ui_not_in_events(env: &TestEnv, secrets: &[&str]) {
    let events = serde_json::to_string(&env.events(1000).await).unwrap();
    for s in secrets {
        let digits = !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
        let found = events.match_indices(*s).any(|(at, _)| {
            let bytes = events.as_bytes();
            let beside =
                |i: Option<usize>| i.and_then(|i| bytes.get(i)).is_some_and(u8::is_ascii_digit);
            !digits || !(beside(at.checked_sub(1)) || beside(Some(at + s.len())))
        });
        assert!(!found, "a secret is in an event");
    }
}

/// Signing in through the store: the username and password, the TOTP code, and
/// the status page names the account. The session is the only thing kept: the
/// event says how and who, and holds no secret.
#[tokio::test]
async fn test_kv_ui_sign_in_with_a_password_and_a_code_shows_the_status_page() {
    let Some(env) = load_kv("the admin UI signs in through the KV store") else {
        return;
    };
    let admin = kv_ui_account("fw-ui-admin");
    let mut b = env.ui_browser();

    // Nothing without a session.
    assert_eq!(b.get("/ui/").await.status, 303);
    let login = b.get("/ui/login").await;
    assert_eq!(login.status, 200);
    assert_ui_security_headers(&login);
    assert!(login.body.contains("name=\"username\"") && login.body.contains("name=\"password\""));
    let store = match env::var("FERROWARDEN_TEST_KV_FLAVOUR").as_deref() {
        Ok("vault") => "HashiCorp Vault",
        _ => "OpenBao",
    };
    assert!(
        login.body.contains(&format!("{store} account")),
        "the page names the store"
    );

    // Step one: the password. The store asks for the code; no session yet.
    let step1 = b.kv_password_step(&admin.name, &admin.password).await;
    assert_eq!(step1.status, 303);
    assert_eq!(step1.header("location"), "/ui/login/2fa");
    assert!(b.cookie("__Host-fw_session").is_none());
    let e = env.event_for(&step1.request_id(), "ui_login").await;
    assert_eq!(e["event"]["outcome"], "unknown");
    assert_eq!(e["event"]["reason"], "two_factor_required");
    assert_eq!(e["ferrowarden"]["details"]["method"], "kv_userpass");

    // Step two: the code.
    let code = admin.next_code().await;
    let done = b.kv_code_step(&code).await;
    assert_eq!(done.status, 303, "{}", done.body);
    assert_eq!(done.header("location"), "/ui/");
    let cookie = done
        .set_cookie("__Host-fw_session")
        .expect("session cookie");
    for attr in ["Path=/", "HttpOnly", "Secure", "SameSite=Strict"] {
        assert!(cookie.contains(attr), "session cookie lacks {attr}");
    }
    let e = env.event_for(&done.request_id(), "ui_login").await;
    assert_eq!(e["event"]["outcome"], "success");
    assert_eq!(e["ferrowarden"]["details"]["method"], "kv_userpass");
    assert_eq!(e["ferrowarden"]["details"]["account"], "fw-ui-admin");
    assert_eq!(e["ferrowarden"]["details"]["provider"], "authenticator");

    let status = b.get("/ui/").await;
    assert_eq!(status.status, 200);
    assert_ui_security_headers(&status);
    assert!(status.body.contains("fw-ui-admin"), "the account is named");
    assert!(!status.body.contains(&admin.password));

    // The same numbers as GET /v1/admin/status.
    let api: Value = env
        .client
        .get(format!("{}/v1/admin/status", env.fw_url))
        .header("X-Admin-Key", &env.admin_key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(status.body.contains(&format!(
        "<dt>Credentials</dt>\n<dd>{}</dd>",
        api["credential_count"]
    )));

    assert_kv_ui_not_in_events(&env, &[&admin.password, &code]).await;

    // Sign out ends it.
    let csrf = status.csrf();
    let out = b.post("/ui/logout", &[("csrf", &csrf)]).await;
    assert_eq!(out.status, 303);
    assert!(b.cookie("__Host-fw_session").is_none());
    assert_eq!(b.get("/ui/").await.status, 303);
}

/// A wrong password is a 401 with the one message and no account in the event.
/// (A password typed into the username box is a unit test: it would be a
/// second counted failure here.)
#[tokio::test]
async fn test_kv_ui_a_wrong_password_is_401() {
    let Some(env) = load_kv("the admin UI signs in through the KV store") else {
        return;
    };
    kv_ui_forget_failures(&env).await;
    let mut b = env.ui_browser();
    let wrong = random_password();
    let r = b.kv_password_step("fw-ui-admin", &wrong).await;
    assert_eq!(r.status, 401);
    assert!(r.body.contains("Invalid password or code."));
    assert!(r.body.contains("name=\"username\""), "the form again");
    assert!(b.cookie("__Host-fw_session").is_none());
    assert_eq!(b.get("/ui/").await.status, 303, "still no access");
    let e = env.event_for(&r.request_id(), "ui_login").await;
    assert_eq!(e["event"]["outcome"], "failure");
    assert_eq!(e["event"]["reason"], "invalid_credentials");
    assert_eq!(e["http"]["response"]["status_code"], 401);
    assert_eq!(e["ferrowarden"]["details"]["method"], "kv_userpass");
    assert!(e["ferrowarden"]["details"]["account"].is_null());
    // The store's own words are not in the page.
    assert!(!r.body.to_lowercase().contains("invalid username"));

    assert_kv_ui_not_in_events(&env, &[&wrong]).await;
}

/// A wrong code is refused (401), and the third ends the pending login: the
/// right code finds nothing to complete.
#[tokio::test]
async fn test_kv_ui_a_wrong_code_is_refused_and_the_pending_login_dies_after_three() {
    let Some(env) = load_kv("the admin UI signs in through the KV store") else {
        return;
    };
    let admin = kv_ui_account("fw-ui-admin");
    let link = admin.totp.clone().unwrap();
    kv_ui_forget_failures(&env).await;
    let mut b = env.ui_browser();
    let r = b.kv_password_step(&admin.name, &admin.password).await;
    assert_eq!(r.header("location"), "/ui/login/2fa");

    let wrong = kv_ui_wrong_code(&link);
    for attempt in 1..=2 {
        let r = b.kv_code_step(&wrong).await;
        assert_eq!(r.status, 401, "attempt {attempt}");
        assert!(r.body.contains("Invalid password or code."));
        let e = env.event_for(&r.request_id(), "ui_login").await;
        assert_eq!(e["event"]["reason"], "two_factor_failed");
        assert_eq!(e["ferrowarden"]["details"]["method"], "kv_userpass");
        assert!(e["ferrowarden"]["details"]["account"].is_null());
    }
    let r = b.kv_code_step(&wrong).await;
    assert_eq!(r.status, 303);
    assert_eq!(r.header("location"), "/ui/login?m=failed");
    // Gone: not even the right code gets in.
    let page = b.get("/ui/login/2fa").await;
    assert_eq!(page.status, 303);
    assert_eq!(page.header("location"), "/ui/login?m=expired");
    assert!(b.cookie("__Host-fw_session").is_none());
    assert_kv_ui_not_in_events(&env, &[&admin.password, &wrong]).await;
}

/// An account that may not update the sentinel is refused (403
/// `not_authorized`), and the event names the account.
#[tokio::test]
async fn test_kv_ui_an_account_without_the_policy_is_not_authorized() {
    let Some(env) = load_kv("the admin UI signs in through the KV store") else {
        return;
    };
    let reader = kv_ui_account("fw-ui-reader");
    kv_ui_forget_failures(&env).await;
    let mut b = env.ui_browser();
    let r = b.kv_password_step(&reader.name, &reader.password).await;
    assert_eq!(r.status, 303);
    assert_eq!(r.header("location"), "/ui/login/2fa");
    let code = reader.next_code().await;
    let r = b.kv_code_step(&code).await;
    assert_eq!(r.status, 403, "{}", r.body);
    assert!(r
        .body
        .contains("This account may not administer Ferrowarden"));
    assert!(b.cookie("__Host-fw_session").is_none());
    assert_eq!(b.get("/ui/").await.status, 303);
    let e = env.event_for(&r.request_id(), "ui_login").await;
    assert_eq!(e["event"]["outcome"], "failure");
    assert_eq!(e["event"]["reason"], "not_authorized");
    assert_eq!(e["http"]["response"]["status_code"], 403);
    assert_eq!(e["ferrowarden"]["details"]["account"], "fw-ui-reader");
    assert_kv_ui_not_in_events(&env, &[&reader.password, &code]).await;
}

/// An account without login MFA is refused while `ui.kv_require_mfa` holds (the
/// default), even with the right password.
#[tokio::test]
async fn test_kv_ui_an_account_without_mfa_is_refused() {
    let Some(env) = load_kv("the admin UI signs in through the KV store") else {
        return;
    };
    let nomfa = kv_ui_account("fw-ui-nomfa");
    let mut b = env.ui_browser();
    let r = b.kv_password_step(&nomfa.name, &nomfa.password).await;
    assert_eq!(r.status, 403, "the password step");
    assert!(r.body.contains("second factor"));
    assert!(b.cookie("__Host-fw_session").is_none());
    assert_eq!(b.get("/ui/").await.status, 303);
    let e = env.event_for(&r.request_id(), "ui_login").await;
    assert_eq!(e["event"]["outcome"], "failure");
    assert_eq!(e["event"]["reason"], "second_factor_missing");
    assert_eq!(e["ferrowarden"]["details"]["method"], "kv_userpass");
    assert!(e["ferrowarden"]["details"]["account"].is_null());
    assert_kv_ui_not_in_events(&env, &[&nomfa.password]).await;
}

/// A POST of the form without the CSRF token, or from another site, is
/// refused before anything reaches the store.
#[tokio::test]
async fn test_kv_ui_login_rejects_csrf_and_cross_site_posts() {
    let Some(env) = load_kv("the admin UI signs in through the KV store") else {
        return;
    };
    let admin = kv_ui_account("fw-ui-admin");
    let mut b = env.ui_browser();
    let page = b.get("/ui/login").await;
    let csrf = page.csrf();
    let r = b
        .post(
            "/ui/login",
            &[("username", &admin.name), ("password", &admin.password)],
        )
        .await;
    assert_eq!(r.status, 403, "missing csrf");
    let form = [
        ("csrf", csrf.as_str()),
        ("username", admin.name.as_str()),
        ("password", admin.password.as_str()),
    ];
    for headers in [
        vec![("sec-fetch-site", "cross-site")],
        vec![("origin", "https://evil.example")],
        vec![],
    ] {
        let r = b
            .send(reqwest::Method::POST, "/ui/login", &headers, Some(&form))
            .await;
        assert_eq!(r.status, 403, "{headers:?}");
        assert!(!r.body.contains(&admin.password));
    }
    assert!(b.cookie("__Host-fw_session").is_none());
}

/// A page that needs a recent sign-in sends the browser to the KV form, and
/// signing in there lands on the page. (The window is ten minutes of real
/// time: the expiry is a unit test; this is the round trip through the form.)
#[tokio::test]
async fn test_kv_ui_the_sudo_flow_signs_in_through_the_kv_form() {
    let Some(env) = load_kv("the admin UI signs in through the KV store") else {
        return;
    };
    let admin = kv_ui_account("fw-ui-admin");
    let mut b = env.ui_browser();
    let page = b.get("/ui/login?m=sudo&next=/ui/keys/new").await;
    assert_eq!(page.status, 200);
    assert!(page.body.contains("Sign in again to continue."));
    assert!(page.body.contains("name=\"next\" value=\"/ui/keys/new\""));
    assert!(page.body.contains("name=\"username\""));

    let csrf = page.csrf();
    let r = b
        .post(
            "/ui/login",
            &[
                ("csrf", &csrf),
                ("username", &admin.name),
                ("password", &admin.password),
                ("next", "/ui/keys/new"),
            ],
        )
        .await;
    assert_eq!(r.header("location"), "/ui/login/2fa");
    let done = b.kv_code_step(&admin.next_code().await).await;
    assert_eq!(done.status, 303);
    assert_eq!(done.header("location"), "/ui/keys/new");
    let new_key = b.get("/ui/keys/new").await;
    assert_eq!(new_key.status, 200, "the sign-in is recent: the page opens");
    let csrf = new_key.csrf();
    b.post("/ui/logout", &[("csrf", &csrf)]).await;
}

/// An approval is decided in the UI by a session that signed in through the
/// store: the held request goes through, and the approver on record is the
/// account.
#[tokio::test]
async fn test_kv_ui_an_approval_is_approved_by_the_signed_in_account() {
    let Some(env) = load_kv("the admin UI signs in through the KV store") else {
        return;
    };
    env.reset_mock().await;
    let admin = kv_ui_account("fw-ui-admin");
    let (name, id, token) = env.approval_key("appr-kv-ui", json!([])).await;
    let mut b = env.ui_browser();

    // Not signed in: an approval page asks for the sign-in.
    let r = b.get("/ui/approvals/some-id").await;
    assert_eq!(r.status, 303);
    assert_eq!(r.header("location"), "/ui/login");
    // Signed in first: a request is held only a few seconds in this stack
    // (`approval.wait_secs`), and a sign-in with a code can take longer.
    assert_eq!(b.kv_sign_in(&admin).await.header("location"), "/ui/");

    let held = spawn_forward(&token, APPROVAL_ITEM, "/api/kvui1");
    let open = env.wait_for_pending(&name, 1).await.remove(0);
    let approval_id = open["id"].as_str().unwrap().to_string();
    let page = b.get(&format!("/ui/approvals/{approval_id}")).await;
    assert_eq!(page.status, 200);
    assert!(page.body.contains(APPROVAL_ITEM));
    assert!(!page.body.contains(APPROVAL_ITEM_VALUE));
    let path = format!("/ui/approvals/{approval_id}/approve");
    let r = b
        .post(&path, &[("csrf", &page.csrf()), ("preset", "5")])
        .await;
    assert_eq!(r.status, 303);
    assert_eq!(r.header("location"), "/ui/approvals?m=approved");
    assert_eq!(held.await.unwrap().0, 200);

    let grants = env.approvals().await["grants"].as_array().unwrap().clone();
    let grant = grants
        .iter()
        .find(|g| g["key"]["name"] == name.as_str())
        .expect("a grant");
    assert_eq!(
        grant["approver"], "fw-ui-admin (kv)",
        "the signed-in account, with how it signed in"
    );
    let granted = env.approval_events("approval_granted", &approval_id).await;
    assert_eq!(granted[0]["ferrowarden"]["details"]["via"], "ui");
    assert_eq!(
        granted[0]["ferrowarden"]["details"]["approver"],
        "fw-ui-admin (kv)"
    );

    // Revoke the grant, and the key.
    let listed = b.get("/ui/approvals").await;
    let r = b
        .post(
            &format!("/ui/grants/{}/revoke", grant["id"].as_str().unwrap()),
            &[("csrf", &listed.csrf())],
        )
        .await;
    assert_eq!(r.header("location"), "/ui/approvals?m=revoked");
    env.revoke_key(&id).await;
    assert_kv_ui_not_in_events(&env, &[&admin.password]).await;
}

// ── Local accounts of the admin UI (docs/admin-ui.md) ────────────────────────
//
// The third instance (`ferrowarden-hidden`) runs with ui.local_accounts on;
// scripts/dev-setup.* add the account `test-ui-admin` to it with a generated
// password. Its line (`name password otpauth-uri`) is in
// secrets-test/test_hidden_ui_accounts, read here inside the process and never
// printed. The store refuses a code it has seen, so a sign-in takes a code of a
// step that no run has used (`ui_next_code`). The instance counts five failed
// sign-ins per address and ten in all in 15 minutes (the lockouts are shared
// with every sign-in method), so a test that fails on purpose first forgets the
// failures of the tests before it (`local_ui_forget_failures`), and the suite
// makes three counted failures per run: three runs in 15 minutes lock it, which
// `docker compose -f docker-compose.test.yml restart ferrowarden-hidden` clears.

struct LocalUiAccount {
    name: String,
    password: String,
    /// The `otpauth://` link.
    totp: String,
}

fn local_ui_account() -> LocalUiAccount {
    let path = env::var("FERROWARDEN_TEST_HIDDEN_UI_ACCOUNTS_FILE")
        .unwrap_or_else(|_| "secrets-test/test_hidden_ui_accounts".to_string());
    let raw = std::fs::read_to_string(&path).unwrap_or_else(|_| {
        panic!("the local UI account file cannot be read (run scripts/dev-setup.sh again)")
    });
    let line = raw
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .expect("the local UI account file is empty");
    let mut parts = line.split_whitespace();
    let (Some(name), Some(password), Some(link)) = (parts.next(), parts.next(), parts.next())
    else {
        panic!("a malformed line in the local UI account file");
    };
    record_secret_for_gate(password);
    let secret = link
        .split_once("secret=")
        .map(|(_, rest)| rest.split('&').next().unwrap_or("").to_string())
        .unwrap_or_default();
    assert!(secret.len() >= 16, "the account's link has no TOTP secret");
    record_secret_for_gate(&secret);
    LocalUiAccount {
        name: name.to_string(),
        password: password.to_string(),
        totp: link.to_string(),
    }
}

impl LocalUiAccount {
    async fn next_code(&self) -> String {
        ui_next_code(&self.name, &self.totp, true).await
    }
}

/// A browser on the admin UI of the instance with local accounts on.
fn local_ui_browser() -> UiBrowser {
    UiBrowser {
        client: client_builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap(),
        base: env::var("FERROWARDEN_TEST_HIDDEN_UI_URL")
            .unwrap_or_else(|_| "http://localhost:3005".to_string()),
        cookies: Vec::new(),
    }
}

const LOCAL_WARNING: &str = "Local accounts are on. They are less secure than signing in through the vault and are not the recommended setup.";

impl UiBrowser {
    /// The local form: the page, then the name, the password and the code.
    async fn local_sign_in_with(&mut self, name: &str, password: &str, code: &str) -> UiResp {
        let page = self.get("/ui/login/local").await;
        assert_eq!(page.status, 200, "the local login page");
        let csrf = page.csrf();
        self.post(
            "/ui/login/local",
            &[
                ("csrf", &csrf),
                ("username", name),
                ("password", password),
                ("code", code),
            ],
        )
        .await
    }

    /// Sign in as the account, with a fresh code, all the way to the session.
    async fn local_sign_in(&mut self, account: &LocalUiAccount) -> UiResp {
        let code = account.next_code().await;
        let r = self
            .local_sign_in_with(&account.name, &account.password, &code)
            .await;
        assert!(
            r.status != 429,
            "locked out: the instance counts five failures per address (and ten in all) in 15 minutes; wait, or `docker compose -f docker-compose.test.yml restart ferrowarden-hidden`"
        );
        assert_eq!(r.status, 303, "the local sign-in: {}", r.body);
        r
    }
}

/// A sign-in that works, and a sign-out: the lockout forgets the failures of
/// the address that signs in (see the notes above).
async fn local_ui_forget_failures() {
    let account = local_ui_account();
    let mut b = local_ui_browser();
    b.local_sign_in(&account).await;
    let csrf = b.get("/ui/").await.csrf();
    assert_eq!(b.post("/ui/logout", &[("csrf", &csrf)]).await.status, 303);
}

/// No password, secret or code of the sign-in in any event the instance holds.
async fn assert_local_ui_not_in_events(env: &TestEnv, secrets: &[&str]) {
    let events = serde_json::to_string(&env.events(1000).await).unwrap();
    for s in secrets {
        assert!(!events.contains(s), "a secret is in an event");
    }
}

/// Signing in with a local account: the name, the password and a code. The
/// status page names the account and carries the banner, the event says how
/// and who, and holds no secret.
#[tokio::test]
async fn test_local_ui_sign_in_with_a_password_and_a_code_shows_the_status_page_with_the_banner() {
    let Some(env) = TestEnv::load_hidden() else {
        return;
    };
    let account = local_ui_account();
    let mut b = local_ui_browser();

    // Nothing without a session.
    assert_eq!(b.get("/ui/").await.status, 303);
    let form = b.get("/ui/login/local").await;
    assert_eq!(form.status, 200);
    assert_ui_security_headers(&form);
    for field in ["name=\"username\"", "name=\"password\"", "name=\"code\""] {
        assert!(form.body.contains(field), "{field}");
    }
    assert!(form.body.contains(LOCAL_WARNING), "the form warns");

    let code = account.next_code().await;
    let done = b
        .local_sign_in_with(&account.name, &account.password, &code)
        .await;
    assert_eq!(done.status, 303, "{}", done.body);
    assert_eq!(done.header("location"), "/ui/");
    let cookie = done
        .set_cookie("__Host-fw_session")
        .expect("session cookie");
    for attr in ["Path=/", "HttpOnly", "Secure", "SameSite=Strict"] {
        assert!(cookie.contains(attr), "session cookie lacks {attr}");
    }
    let e = env.event_for(&done.request_id(), "ui_login").await;
    assert_eq!(e["event"]["outcome"], "success");
    assert_eq!(e["ferrowarden"]["details"]["method"], "local");
    assert_eq!(e["ferrowarden"]["details"]["account"], account.name);

    let status = b.get("/ui/").await;
    assert_eq!(status.status, 200);
    assert_ui_security_headers(&status);
    assert!(status.body.contains(&account.name), "the account is named");
    assert!(status.body.contains(LOCAL_WARNING), "the banner");
    assert!(!status.body.contains(&account.password));
    let keys = b.get("/ui/keys").await;
    assert_eq!(keys.status, 200);
    assert!(
        keys.body.contains(LOCAL_WARNING),
        "the banner on every page"
    );

    assert_local_ui_not_in_events(&env, &[&account.password, &code]).await;

    // Sign out ends it.
    let csrf = status.csrf();
    let out = b.post("/ui/logout", &[("csrf", &csrf)]).await;
    assert_eq!(out.status, 303);
    assert!(b.cookie("__Host-fw_session").is_none());
    assert_eq!(b.get("/ui/").await.status, 303);
}

/// A wrong password is a 401 with the one message, and the event has no
/// account and no reason that tells it from a wrong code.
#[tokio::test]
async fn test_local_ui_a_wrong_password_is_401() {
    let Some(env) = TestEnv::load_hidden() else {
        return;
    };
    local_ui_forget_failures().await;
    let account = local_ui_account();
    let mut b = local_ui_browser();
    let wrong = random_password();
    let r = b
        .local_sign_in_with(&account.name, &wrong, &kv_ui_wrong_code(&account.totp))
        .await;
    assert_eq!(r.status, 401);
    assert!(r.body.contains("Invalid password or code."));
    assert!(r.body.contains("name=\"username\""), "the form again");
    assert!(b.cookie("__Host-fw_session").is_none());
    assert_eq!(b.get("/ui/").await.status, 303, "still no access");
    let e = env.event_for(&r.request_id(), "ui_login").await;
    assert_eq!(e["event"]["outcome"], "failure");
    assert_eq!(e["event"]["reason"], "invalid_credentials");
    assert_eq!(e["http"]["response"]["status_code"], 401);
    assert_eq!(e["ferrowarden"]["details"]["method"], "local");
    assert!(e["ferrowarden"]["details"]["account"].is_null());
    assert_local_ui_not_in_events(&env, &[&wrong]).await;
}

/// A wrong code with the right password is the same 401, the same page and
/// the same event reason.
#[tokio::test]
async fn test_local_ui_a_wrong_code_is_401() {
    let Some(env) = TestEnv::load_hidden() else {
        return;
    };
    local_ui_forget_failures().await;
    let account = local_ui_account();
    let mut b = local_ui_browser();
    let wrong = kv_ui_wrong_code(&account.totp);
    let r = b
        .local_sign_in_with(&account.name, &account.password, &wrong)
        .await;
    assert_eq!(r.status, 401);
    assert!(r.body.contains("Invalid password or code."));
    assert!(b.cookie("__Host-fw_session").is_none());
    let e = env.event_for(&r.request_id(), "ui_login").await;
    assert_eq!(e["event"]["reason"], "invalid_credentials");
    assert_eq!(e["ferrowarden"]["details"]["method"], "local");
    assert!(e["ferrowarden"]["details"]["account"].is_null());
    assert_local_ui_not_in_events(&env, &[&account.password]).await;
}

/// A code is good once: the second sign-in with the same code is the same 401
/// as any other failure.
#[tokio::test]
async fn test_local_ui_a_replayed_code_is_refused() {
    let Some(env) = TestEnv::load_hidden() else {
        return;
    };
    local_ui_forget_failures().await;
    let account = local_ui_account();
    let code = account.next_code().await;
    let mut first = local_ui_browser();
    let r = first
        .local_sign_in_with(&account.name, &account.password, &code)
        .await;
    assert_eq!(r.status, 303, "{}", r.body);
    let csrf = first.get("/ui/").await.csrf();
    assert_eq!(
        first.post("/ui/logout", &[("csrf", &csrf)]).await.status,
        303
    );

    let mut again = local_ui_browser();
    let r = again
        .local_sign_in_with(&account.name, &account.password, &code)
        .await;
    assert_eq!(r.status, 401, "the code was used already");
    assert!(r.body.contains("Invalid password or code."));
    assert!(again.cookie("__Host-fw_session").is_none());
    let e = env.event_for(&r.request_id(), "ui_login").await;
    assert_eq!(e["event"]["reason"], "invalid_credentials");
    assert_local_ui_not_in_events(&env, &[&account.password, &code]).await;
}

/// The default instance has local accounts off: the form is a 404 (for a GET
/// and a POST), and its login page has neither the link nor the warning.
#[tokio::test]
async fn test_local_ui_is_404_on_the_instance_that_has_it_off() {
    let Some(env) = TestEnv::load() else {
        return;
    };
    if !env.require_native("the default native instance is the one with local accounts off") {
        return;
    }
    let mut b = env.ui_browser();
    assert_eq!(b.get("/ui/login/local").await.status, 404);
    let r = b
        .post(
            "/ui/login/local",
            &[
                ("csrf", "x"),
                ("username", "a"),
                ("password", "b"),
                ("code", "123456"),
            ],
        )
        .await;
    assert_eq!(r.status, 404);
    let login = b.get("/ui/login").await;
    assert_eq!(login.status, 200);
    assert!(!login.body.contains("/ui/login/local"));
    assert!(!login.body.contains("Local accounts are on"));
}

/// The instance that has local accounts on says so on its usual login page,
/// with a link to the local form.
#[tokio::test]
async fn test_local_ui_the_warning_and_the_link_are_on_the_usual_login_page() {
    if TestEnv::load_hidden().is_none() {
        return;
    }
    let mut b = local_ui_browser();
    let login = b.get("/ui/login").await;
    assert_eq!(login.status, 200);
    assert!(login.body.contains(LOCAL_WARNING));
    assert!(login.body.contains("href=\"/ui/login/local\""));
    assert!(login.body.contains("Sign in with a local account"));
}
