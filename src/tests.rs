use super::*;
use std::time::Duration;

fn parse(args: &[&str]) -> Cli {
    parse_args(args.iter().map(|a| a.to_string()))
}

#[test]
fn no_arguments_runs() {
    assert_eq!(parse(&[]), Cli::Run);
}

#[test]
fn help_and_version_flags() {
    assert_eq!(parse(&["--help"]), Cli::Help);
    assert_eq!(parse(&["-h"]), Cli::Help);
    assert_eq!(parse(&["--version"]), Cli::Version);
    assert_eq!(parse(&["-V"]), Cli::Version);
}

#[test]
fn healthcheck_is_a_subcommand_without_arguments() {
    assert_eq!(parse(&["healthcheck"]), Cli::Healthcheck);
    assert_eq!(
        parse(&["healthcheck", "--insecure"]),
        Cli::Unknown("--insecure".into())
    );
    assert!(USAGE.contains("healthcheck"));
}

#[test]
fn internal_certs_is_a_subcommand_without_arguments() {
    assert_eq!(parse(&["internal-certs"]), Cli::InternalCerts);
    assert_eq!(
        parse(&["internal-certs", "--force"]),
        Cli::Unknown("--force".into())
    );
    assert!(USAGE.contains("internal-certs"));
}

#[test]
fn anything_else_is_unknown() {
    assert_eq!(parse(&["serve"]), Cli::Unknown("serve".into()));
    assert_eq!(parse(&["-v"]), Cli::Unknown("-v".into()));
    assert_eq!(parse(&["--help2"]), Cli::Unknown("--help2".into()));
}

#[test]
fn usage_starts_with_the_description() {
    assert!(USAGE.starts_with(
            "Ferrowarden \u{2014} proxy authenticated API calls for agents using named vault credentials."
        ));
    assert!(USAGE.contains("docs/setup.md"));
}

// ── The metrics listener ──────────────────────────────────────────────────────

/// A server certificate for 127.0.0.1 / localhost, signed by `TEST_CA`.
const METRICS_CERT: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/src/testdata/tls-test-server.crt"
);
const METRICS_KEY: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/src/testdata/tls-test-server.key"
);
/// The CA that signed `METRICS_CERT` (its private key was not kept).
const TEST_CA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/src/testdata/tls-test-ca.crt");
/// An unrelated CA: a client that trusts only this one must refuse the server.
const OTHER_CA: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/src/testdata/tls-test-other-ca.crt"
);
const METRICS_TEST_TOKEN: &str = "tls-test-metrics-token-0123456789";

/// A metrics router with a bearer token, over a minimal state.
fn test_limits() -> listener::Limits {
    listener::Limits::new(&config::ConnectionsConfig::default(), "")
}

fn metrics_router() -> axum::Router {
    let mut cfg: Config = ::config::Config::builder()
        .add_source(::config::File::from_str(
            "unlock_mode = \"manual\"\n",
            ::config::FileFormat::Toml,
        ))
        .build()
        .unwrap()
        .try_deserialize()
        .unwrap();
    cfg.admin_key = "a".repeat(32).into();
    cfg.metrics.token = config::MetricsToken::from_token(METRICS_TEST_TOKEN);
    let events = Arc::new(EventLog::buffer_only(100));
    let state = Arc::new(AppState::new(cfg.clone(), events));
    let metrics = metrics::Metrics::new("0.0.0", "native", false);
    metrics::server::router(metrics::server::MetricsServer::new(
        state,
        metrics,
        &cfg.metrics,
        None,
    ))
}

fn free_port_addr() -> SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap()
}

async fn wait_until_listening(addr: SocketAddr) {
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("nothing listens on {addr}");
}

/// A client that fully verifies the server against `ca_file` only (no
/// built-in roots) and records the certificate it was shown.
fn verifying_client(ca_file: &str) -> reqwest::Client {
    let certs = crate::tls::load_pem_certs(std::path::Path::new(ca_file), "ca_file").unwrap();
    let tls = crate::tls::client_config(
        crate::tls::Profile::Compatible,
        crate::tls::Class::Vault,
        crate::tls::roots_of(&certs).unwrap(),
    )
    .unwrap();
    crate::tls::http_client(&tls)
        .tls_info(true)
        .build()
        .unwrap()
}

/// The DER bytes of the first certificate in a PEM file.
fn der_of(cert_file: &str) -> Vec<u8> {
    use rustls::pki_types::{pem::PemObject, CertificateDer};
    CertificateDer::from_pem_file(cert_file).unwrap().to_vec()
}

/// The DER of the certificate the server presented for `response`.
fn presented(response: &reqwest::Response) -> Vec<u8> {
    response
        .extensions()
        .get::<reqwest::tls::TlsInfo>()
        .and_then(|t| t.peer_certificate())
        .expect("TLS info")
        .to_vec()
}

#[tokio::test]
async fn the_metrics_listener_serves_tls_with_the_configured_certificate() {
    let addr = free_port_addr();
    let tls = axum_server::tls_rustls::RustlsConfig::from_config(Arc::new(
        crate::tls::server_config_from_files(
            crate::tls::Profile::Compatible,
            std::path::Path::new(METRICS_CERT),
            std::path::Path::new(METRICS_KEY),
        )
        .unwrap(),
    ));
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let server = tokio::spawn(serve(
        "Metrics listening",
        metrics_router(),
        addr,
        Some(tls),
        test_limits(),
        stop_rx,
    ));
    wait_until_listening(addr).await;
    let url = format!("https://{addr}/metrics");

    // A client that trusts the test CA verifies the server in full (chain,
    // name 127.0.0.1, validity) and is shown the configured certificate; the
    // token still decides.
    let client = verifying_client(TEST_CA);
    let ok = client
        .get(&url)
        .bearer_auth(METRICS_TEST_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), 200);
    assert_eq!(presented(&ok), der_of(METRICS_CERT));
    assert_eq!(
        ok.headers()["content-type"],
        "application/openmetrics-text; version=1.0.0; charset=utf-8"
    );
    assert!(ok.text().await.unwrap().contains("ferrowarden_build_info"));
    let denied = client.get(&url).send().await.unwrap();
    assert_eq!(denied.status(), 401);
    assert_eq!(denied.headers()["www-authenticate"], "Bearer");

    // A client that trusts only an unrelated CA refuses the server, and so
    // does one using the system roots; plain HTTP to the TLS port gets
    // nothing.
    assert!(verifying_client(OTHER_CA)
        .get(&url)
        .bearer_auth(METRICS_TEST_TOKEN)
        .send()
        .await
        .is_err());
    assert!(crate::test_tls::public_client()
        .get(&url)
        .bearer_auth(METRICS_TEST_TOKEN)
        .send()
        .await
        .is_err());
    assert!(crate::test_tls::public_client()
        .get(format!("http://{addr}/metrics"))
        .bearer_auth(METRICS_TEST_TOKEN)
        .send()
        .await
        .is_err());

    // The same graceful stop as the other listeners.
    stop_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(15), server)
        .await
        .expect("the listener stops on the shared signal")
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn the_metrics_listener_without_tls_is_plain_http_and_stops_gracefully() {
    let addr = free_port_addr();
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let server = tokio::spawn(serve(
        "Metrics listening",
        metrics_router(),
        addr,
        None,
        test_limits(),
        stop_rx,
    ));
    wait_until_listening(addr).await;
    let client = crate::test_tls::public_client();
    let url = format!("http://{addr}/metrics");
    let ok = client
        .get(&url)
        .bearer_auth(METRICS_TEST_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), 200);
    assert_eq!(
        client
            .get(&url)
            .bearer_auth("wrong-token-0123456789abcdef")
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    // Nothing of the API is on this port.
    for path in ["/health", "/v1/credentials", "/v1/forward"] {
        let r = client
            .get(format!("http://{addr}{path}"))
            .bearer_auth(METRICS_TEST_TOKEN)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 404, "{path}");
    }
    stop_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(15), server)
        .await
        .expect("the listener stops on the shared signal")
        .unwrap()
        .unwrap();
}

// ── The startup event with the KV backend ────────────────────────────────────

fn kv_config(extra: serde_json::Value) -> Config {
    let mut kv = serde_json::json!({
        "address": "https://kvuser:KVPASS@openbao.internal:8200/base",
        "ca_file": "/run/ca/openbao.crt",
        "mount": "kv",
        "prefix": "agents/team-secret-prefix",
        "namespace": "team-a",
        "auth": "token",
        "token_file": "/run/secrets/kv-token-file",
    });
    kv.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    serde_json::from_value(serde_json::json!({
        "unlock_mode": "file",
        "vault": { "backend": "kv", "kv": kv },
    }))
    .unwrap()
}

#[test]
fn the_startup_event_names_the_kv_backend_and_nothing_secret_about_it() {
    let config = kv_config(serde_json::json!({}));
    let event = startup_event(&config, 0);
    let v = serde_json::to_value(&event).unwrap();
    let d = &v["ferrowarden"]["details"];
    assert_eq!(d["vault_backend"], "kv");
    assert_eq!(d["kv_mount"], "kv");
    assert_eq!(d["kv_auth"], "token");
    assert_eq!(d["kv_namespace_set"], true);
    // Until the server has said which it is.
    assert_eq!(d["kv_flavour"], "unknown");
    // The unlock mode is the sign-in method: there is no master password.
    assert_eq!(d["unlock_mode"], "token");
    // Cards and hidden passwords are not a thing here.
    assert_eq!(d["cards_enabled"], false);

    let text = serde_json::to_string(&event).unwrap();
    for needle in [
        "openbao.internal",
        "KVPASS",
        "kvuser",
        "/base",
        "team-a",
        "team-secret-prefix",
        "kv-token-file",
        "openbao.crt",
    ] {
        assert!(!text.contains(needle), "the startup event holds {needle}");
    }
}

#[test]
fn the_kv_flavour_is_added_when_the_server_has_said_it() {
    let config = kv_config(serde_json::json!({"auth": "approle", "namespace": ""}));
    let base = || startup_event(&config, 0);
    for flavour in ["openbao", "vault", "unknown"] {
        let v = serde_json::to_value(with_kv_flavour(base(), Some(flavour))).unwrap();
        assert_eq!(v["ferrowarden"]["details"]["kv_flavour"], flavour);
    }
    // The native backend has no flavour to say.
    let v = serde_json::to_value(with_kv_flavour(base(), None)).unwrap();
    let d = &v["ferrowarden"]["details"];
    assert_eq!(d["kv_flavour"], "unknown");
    assert_eq!(d["kv_auth"], "approle");
    assert_eq!(d["kv_namespace_set"], false);
    assert_eq!(d["unlock_mode"], "approle");
}

#[test]
fn the_native_startup_event_has_no_kv_details_and_keeps_its_unlock_mode() {
    let config: Config = serde_json::from_value(serde_json::json!({
        "unlock_mode": "manual"
    }))
    .unwrap();
    let v = serde_json::to_value(startup_event(&config, 0)).unwrap();
    let d = v["ferrowarden"]["details"].as_object().unwrap();
    assert_eq!(d["vault_backend"], "native");
    assert_eq!(d["unlock_mode"], "manual");
    assert!(d.keys().all(|k| !k.starts_with("kv_")));
}

#[test]
fn the_ca_of_the_startup_event_is_the_one_in_use() {
    // The KV CA is the one whose expiry is reported with the KV backend.
    let dir = tempfile::tempdir().unwrap();
    let ca = dir.path().join("ca.crt");
    std::fs::write(&ca, include_str!("testdata/tls-test-ca.crt")).unwrap();
    let config = kv_config(serde_json::json!({"ca_file": ca.to_str().unwrap()}));
    let v = serde_json::to_value(startup_event(&config, 0)).unwrap();
    assert_eq!(v["ferrowarden"]["details"]["vault_ca_certs"], 1);
    // `vault.ca_file` is the Vaultwarden one: ignored with KV.
    let mut config = kv_config(serde_json::json!({"ca_file": ""}));
    config.vault.ca_file = ca.to_str().unwrap().to_string();
    let v = serde_json::to_value(startup_event(&config, 0)).unwrap();
    assert_eq!(v["ferrowarden"]["details"]["vault_ca_certs"], 0);
}

#[test]
fn approver_is_a_subcommand_that_takes_the_rest_of_the_arguments() {
    assert_eq!(
        parse(&["approver", "add", "alice"]),
        Cli::Approver(vec!["add".into(), "alice".into()])
    );
    assert_eq!(parse(&["approver"]), Cli::Approver(vec![]));
    assert!(USAGE.contains("approver add NAME"));
}

#[test]
fn ui_account_is_a_subcommand_that_takes_the_rest_of_the_arguments() {
    assert_eq!(
        parse(&["ui-account", "add", "alice"]),
        Cli::UiLocal(vec!["add".into(), "alice".into()])
    );
    assert_eq!(parse(&["ui-account"]), Cli::UiLocal(vec![]));
    assert!(USAGE.contains("ui-account add NAME"));
}

#[test]
fn ssh_targets_is_a_subcommand_that_takes_the_rest_of_the_arguments() {
    assert_eq!(
        parse(&["ssh-targets", "remove", "docker1"]),
        Cli::SshTargets(vec!["remove".into(), "docker1".into()])
    );
    assert_eq!(parse(&["ssh-targets"]), Cli::SshTargets(vec![]));
    assert!(USAGE.contains("ssh-targets check"));
    assert!(USAGE.contains("ssh-targets remove NAME"));
}

#[test]
fn keys_is_a_subcommand_that_takes_the_rest_of_the_arguments() {
    assert_eq!(
        parse(&["keys", "untag-sha256"]),
        Cli::Keys(vec!["untag-sha256".into()])
    );
    assert_eq!(parse(&["keys"]), Cli::Keys(vec![]));
    assert!(USAGE.contains("keys untag-sha256"));
}

#[test]
fn the_startup_event_says_whether_local_accounts_are_on() {
    let build = |ui: serde_json::Value| -> Config {
        serde_json::from_value(serde_json::json!({
            "unlock_mode": "manual", "ui": ui
        }))
        .unwrap()
    };
    let detail = |config: &Config| {
        let v = serde_json::to_value(startup_event(config, 0)).unwrap();
        v["ferrowarden"]["details"]["ui_local_accounts"].clone()
    };
    assert_eq!(detail(&build(serde_json::json!({}))), false);
    assert_eq!(
        detail(&build(serde_json::json!({"local_accounts": true}))),
        false,
        "off while the UI itself is off"
    );
    assert_eq!(
        detail(&build(
            serde_json::json!({"bind": "127.0.0.1:3001", "local_accounts": true})
        )),
        true
    );
}

#[test]
fn errors_keep_their_http_status_and_stable_codes() {
    use crate::error::FerroError;
    use axum::http::StatusCode;

    let statuses = [
        (
            FerroError::UnlockFailed("x".into()),
            StatusCode::UNAUTHORIZED,
        ),
        (FerroError::ResponseTooLarge(1), StatusCode::BAD_GATEWAY),
        (FerroError::UnlockEndpointDisabled, StatusCode::NOT_FOUND),
        (FerroError::VaultLocked, StatusCode::SERVICE_UNAVAILABLE),
        (
            FerroError::Config("x".into()),
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
        (FerroError::PolicyChanged, StatusCode::CONFLICT),
    ];
    for (error, status) in statuses {
        assert_eq!(error.status_code(), status, "{error}");
    }
    assert_eq!(
        FerroError::CredentialCreateUnfinished("c".into()).create_code(),
        Some("credential_create_unfinished")
    );
    assert_eq!(
        FerroError::CredentialRotateOutOfScope("c".into()).create_code(),
        Some("credential_rotate_out_of_scope")
    );
    assert_eq!(FerroError::VaultLocked.create_code(), None);
}
