use super::*;
use crate::config::{Config, UnlockMode};

fn test_config() -> Config {
    Config {
        bind_addr: "127.0.0.1:3000".to_string(),
        bw_serve_url: None,
        unlock_mode: UnlockMode::Manual,
        unlock_file: None,
        admin_key: "a".repeat(32).into(),
        keys_file: None,
        approvers_file: None,
        tls_enabled: false,
        tls_cert_file: None,
        tls_key_file: None,
        allow_private_targets: false,
        allowed_targets: String::new(),
        enforce_credential_hosts: true,
        allow_http_credentials: false,
        refresh_interval_secs: 0,
        max_response_bytes: 1024,
        forward_timeout_secs: 30,
        forward_ca_file: String::new(),
        trusted_proxies: String::new(),
        connections: Default::default(),
        api_prefix: String::new(),
        agent_rate_limit_per_minute: 120,
        agent_rate_limit_burst: 20,
        admin_rate_limit_per_minute: 30,
        admin_rate_limit_burst: 5,
        events: Default::default(),
        ui: Default::default(),
        notify: Default::default(),
        vault: crate::config::VaultConfig::default(),
        metrics: Default::default(),
        sessions: Default::default(),
        approval: Default::default(),
        reminders: Default::default(),
        audit: Default::default(),
        crypto: Default::default(),
        ssh: Default::default(),
    }
}

fn test_state() -> AppState {
    AppState::new(test_config(), Arc::new(EventLog::buffer_only(10)))
}

#[tokio::test]
async fn lock_state_starts_locked() {
    let state = test_state();
    assert!(state.is_locked().await);
}

#[tokio::test]
async fn set_unlocked_clears_lock() {
    let state = test_state();
    state.set_unlocked().await;
    assert!(!state.is_locked().await);
}

#[tokio::test]
async fn set_locked_restores_lock() {
    let state = test_state();
    state.set_unlocked().await;
    state.set_locked("test").await;
    assert!(state.is_locked().await);
}

#[tokio::test]
async fn vault_lock_event_is_emitted_on_the_transition_only() {
    let state = test_state();
    // Already locked at start: no transition, no event.
    state.set_locked("vault_locked").await;
    assert!(state.events.recent(10).is_empty());

    state.set_unlocked().await;
    state.set_locked("vault_locked").await;
    state.set_locked("vault_locked").await;
    let events = state.events.recent(10);
    assert_eq!(events.len(), 1);
    let v = serde_json::to_value(&*events[0]).unwrap();
    assert_eq!(v["event"]["action"], "vault_lock");
    assert_eq!(v["ferrowarden"]["details"]["cause"], "vault_locked");
}

#[tokio::test]
async fn authenticate_admin_accepts_correct_key() {
    let state = test_state();
    assert!(state.authenticate_admin(&"a".repeat(32)));
}

#[tokio::test]
async fn authenticate_admin_rejects_wrong_key() {
    let state = test_state();
    assert!(!state.authenticate_admin("wrong_key"));
}

#[tokio::test]
async fn authenticate_admin_rejects_prefix_match() {
    // Constant-time comparison must not accept a prefix of the real key
    let state = test_state();
    assert!(!state.authenticate_admin(&"a".repeat(16)));
}

#[tokio::test]
async fn authenticate_returns_none_on_empty_keyring() {
    let state = test_state();
    assert!(state.authenticate("any_token").await.is_none());
}

#[tokio::test]
async fn authenticate_finds_inserted_key() {
    let state = test_state();
    let key = AgentKey {
        gens: Default::default(),
        session_generation: 0,
        id: "test-id".to_string(),
        name: "test-agent".to_string(),
        created_at: chrono::Utc::now(),
        policy: KeyPolicy::default(),
    };
    // Insert keyed by hash — matches how the admin create_key handler works
    state
        .agent_keys
        .write()
        .await
        .insert(hash_token("secret_token_value_xyz"), key);

    let found = state.authenticate("secret_token_value_xyz").await;
    assert!(found.is_some());
    assert_eq!(found.unwrap().name, "test-agent");
}

#[tokio::test]
async fn a_key_file_written_by_release_0_3_still_authenticates() {
    // A 0.3.x key file stores the bare SHA-256 hex of the token.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys.json");
    let bare = crate::keys::legacy_hash_token("old_release_token")
        .strip_prefix("sha256:")
        .unwrap()
        .to_string();
    std::fs::write(
        &path,
        format!(
            r#"[{{"id":"old-id","name":"old-agent","token_hash":"{bare}","created_at":"2024-01-01T00:00:00Z","credentials":["a_*"],"methods":["GET"]}},{{"id":"new-id","name":"new-agent","token_hash":"{}","created_at":"2024-01-01T00:00:00Z","credentials":["a_*"],"methods":["GET"]}}]"#,
            hash_token("new_release_token")
        ),
    )
    .unwrap();
    let state = test_state();
    state.load_keys(&path).await.unwrap();
    let old = state.authenticate("old_release_token").await.unwrap();
    assert_eq!(old.id, "old-id");
    let new = state.authenticate("new_release_token").await.unwrap();
    assert_eq!(new.id, "new-id");
    assert!(state.authenticate("old_release_token_").await.is_none());
}

#[tokio::test]
async fn authenticate_rejects_wrong_token() {
    let state = test_state();
    let key = AgentKey {
        gens: Default::default(),
        session_generation: 0,
        id: "test-id".to_string(),
        name: "test-agent".to_string(),
        created_at: chrono::Utc::now(),
        policy: KeyPolicy::default(),
    };
    state
        .agent_keys
        .write()
        .await
        .insert(hash_token("correct_token"), key);

    assert!(state.authenticate("wrong_token").await.is_none());
}

#[test]
fn forward_ca_file_is_read_at_start_and_a_bad_one_stops_it() {
    // Not set: the public roots only.
    assert!(forward_tls(&test_config()).is_ok());

    let dir = std::env::temp_dir().join(format!("ferrowarden-ca-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let with = |path: &std::path::Path| {
        let mut c = test_config();
        c.forward_ca_file = path.to_string_lossy().into_owned();
        forward_tls(&c)
    };

    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::default();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let good = dir.join("ca.crt");
    std::fs::write(&good, params.self_signed(&key).unwrap().pem()).unwrap();
    assert!(with(&good).is_ok());

    let empty = dir.join("empty.pem");
    std::fs::write(&empty, "").unwrap();
    let missing = dir.join("missing.pem");
    for (path, why) in [
        (&empty, "contains no certificate"),
        (&missing, "cannot read forward_ca_file"),
    ] {
        match with(path) {
            Err(FerroError::Config(m)) => assert!(m.contains(why), "{m}"),
            other => panic!("{path:?}: {other:?}"),
        }
    }
}

#[test]
fn the_secret_comparison_matches_only_the_same_value() {
    let secret = crate::test_values::random_secret();
    let same = secret.clone();
    assert!(constant_time_eq(&secret, &same));
    let mut longer = secret.clone();
    longer.push('x');
    assert!(!constant_time_eq(&secret, &longer));
    assert!(!constant_time_eq(&secret, &secret[..secret.len() - 1]));
    assert!(!constant_time_eq(
        &secret,
        &crate::test_values::random_secret()
    ));
    let empty = String::new();
    assert!(!constant_time_eq(&secret, &empty));
}

#[test]
fn a_forward_ca_file_that_is_not_pem_stops_the_start_without_showing_it() {
    let dir = std::env::temp_dir().join(format!("ferrowarden-ca-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let marker = crate::test_values::random_secret();
    let bad = dir.join("bad.pem");
    // A certificate block whose body is not base64.
    std::fs::write(
        &bad,
        format!("-----BEGIN CERTIFICATE-----\n{marker}!!!\n-----END CERTIFICATE-----\n"),
    )
    .unwrap();
    let mut c = test_config();
    c.forward_ca_file = bad.to_string_lossy().into_owned();
    match forward_tls(&c) {
        Err(FerroError::Config(m)) => {
            assert!(m.contains("not a PEM certificate bundle"), "{m}");
            assert!(!m.contains(&marker));
        }
        other => panic!("{other:?}"),
    }
}
