use super::*;

fn base_config(mode: UnlockMode) -> Config {
    Config {
        bind_addr: "127.0.0.1:3000".to_string(),
        bw_serve_url: None,
        unlock_mode: mode,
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
        refresh_interval_secs: 300,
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
        vault: VaultConfig {
            credentials: vault_creds(Some("test-id"), Some("test-secret")),
            ..Default::default()
        },
        metrics: Default::default(),
        sessions: Default::default(),
        approval: Default::default(),
        reminders: Default::default(),
        audit: Default::default(),
        crypto: Default::default(),
        ssh: Default::default(),
    }
}

#[test]
fn events_defaults_match_the_documentation() {
    let e = EventsConfig::default();
    assert!(e.stdout);
    assert_eq!(e.buffer_size, 1000);
    assert_eq!(e.queue_size, 10_000);
    assert!(e.file.is_empty() && e.syslog.is_empty() && e.syslog_ca_file.is_empty());
    assert_eq!(e.file_max_bytes, 52_428_800);
    assert_eq!(e.file_keep, 10);
    assert_eq!(e.syslog_facility, "auth");
    assert_eq!(e.enabled_sinks(), vec!["stdout"]);
}

#[test]
fn the_default_backend_needs_its_settings_and_the_error_says_where_to_look() {
    let mut cfg = base_config(UnlockMode::Manual);
    cfg.vault = VaultConfig::default();
    let err = cfg.validate().unwrap_err().to_string();
    assert!(err.contains(ENV_VAULT_CLIENT_ID), "{err}");
    assert!(err.contains(ENV_VAULT_CLIENT_SECRET), "{err}");
    assert!(err.contains("vault.url"), "{err}");
    assert!(err.contains("docs/native-vault.md"), "{err}");
    assert!(!err.contains("bw-serve"), "{err}");
    cfg.vault.credentials = vault_creds(Some("i"), Some("s"));
    assert!(cfg.validate().is_ok());
}

/// Parse `[vault]` the way startup does: from a TOML file's text.
fn from_toml(toml: &str) -> Result<Config, String> {
    config::Config::builder()
        .add_source(config::File::from_str(toml, config::FileFormat::Toml))
        .build()
        .unwrap()
        .try_deserialize()
        .map_err(|e| e.to_string())
}

/// Parse the way startup does: from `FERROWARDEN_*` variables.
fn from_env(vars: &[(&str, &str)]) -> Result<Config, String> {
    let env = vars
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect::<std::collections::HashMap<_, _>>();
    config::Config::builder()
        .add_source(
            config::Environment::with_prefix("FERROWARDEN")
                .prefix_separator("_")
                .separator("__")
                .ignore_empty(true)
                .source(Some(env)),
        )
        .build()
        .unwrap()
        .try_deserialize()
        .map_err(|e| e.to_string())
}

#[test]
fn the_removed_bw_serve_backend_is_a_startup_error_with_a_pointer() {
    // Direct, from a config file and from the environment: never a silent
    // fallback to native.
    let direct = serde_json::from_str::<VaultConfig>(r#"{"backend":"bw-serve"}"#)
        .unwrap_err()
        .to_string();
    let file = from_toml(
        r#"unlock_mode = "manual"
[vault]
backend = "bw-serve"
"#,
    )
    .unwrap_err();
    let env = from_env(&[
        ("FERROWARDEN_UNLOCK_MODE", "manual"),
        ("FERROWARDEN_VAULT__BACKEND", "bw-serve"),
    ])
    .unwrap_err();
    for err in [direct, file, env] {
        assert!(err.contains("removed in 0.3.0"), "{err}");
        assert!(
            err.contains("docs/native-vault.md#upgrading-from-bw-serve"),
            "{err}"
        );
    }
}

#[test]
fn native_is_the_only_accepted_backend_value() {
    let v: VaultConfig = serde_json::from_str(r#"{"backend":"native"}"#).unwrap();
    assert_eq!(v.backend, VaultBackend::Native);
    for bad in ["nope", "Native", "bw_serve", ""] {
        let err = serde_json::from_str::<VaultConfig>(&format!(r#"{{"backend":"{bad}"}}"#))
            .unwrap_err()
            .to_string();
        assert!(err.contains("vault.backend"), "{bad}: {err}");
        assert!(!err.contains("removed in 0.3.0"), "{bad}: {err}");
    }
    let cfg = from_toml(
        r#"unlock_mode = "manual"
[vault]
backend = "native"
"#,
    )
    .unwrap();
    assert_eq!(cfg.vault.backend, VaultBackend::Native);
}

#[test]
fn a_leftover_bw_serve_url_is_a_warning_not_an_error() {
    // From a file and from the environment it is read, so that it can be warned about.
    let cfg = from_toml(
        r#"unlock_mode = "manual"
bw_serve_url = "http://bw-serve:8087"
"#,
    )
    .unwrap();
    assert!(cfg.bw_serve_url.is_some());
    let cfg = from_env(&[
        ("FERROWARDEN_UNLOCK_MODE", "manual"),
        ("FERROWARDEN_BW_SERVE_URL", "http://bw-serve:8087"),
    ])
    .unwrap();
    assert!(cfg.bw_serve_url.is_some());
    assert!(from_toml(r#"unlock_mode = "manual""#)
        .unwrap()
        .bw_serve_url
        .is_none());

    let mut base = base_config(UnlockMode::Manual);
    assert!(base.vault.validate(false).unwrap().is_empty());
    let w = base.vault.validate(true).unwrap();
    assert_eq!(w.len(), 1);
    assert!(
        w[0].contains("bw_serve_url") && w[0].contains("ignored") && w[0].contains("0.3.0"),
        "{w:?}"
    );
    // And the whole configuration still validates with it set.
    base.bw_serve_url = Some("http://bw-serve:8087".to_string());
    assert!(base.validate().is_ok());
}

#[test]
fn events_section_deserializes_partially() {
    let cfg: Config = config::Config::builder()
        .add_source(config::File::from_str(
            "unlock_mode = \"manual\"
[events]
file = \"/tmp/e.jsonl\"
file_keep = 3
",
            config::FileFormat::Toml,
        ))
        .build()
        .unwrap()
        .try_deserialize()
        .unwrap();
    assert_eq!(cfg.events.file, "/tmp/e.jsonl");
    assert_eq!(cfg.events.file_keep, 3);
    assert!(cfg.events.stdout, "unspecified keys keep their defaults");
    assert_eq!(cfg.events.buffer_size, 1000);
}

#[test]
fn invalid_events_settings_fail_validation() {
    type Tweak = Box<dyn Fn(&mut EventsConfig)>;
    let bad: Vec<Tweak> = vec![
        Box::new(|e| e.buffer_size = 0),
        Box::new(|e| e.queue_size = 0),
        Box::new(|e| {
            e.file = "/tmp/e.jsonl".into();
            e.file_keep = 0;
        }),
        Box::new(|e| {
            e.file = "/tmp/e.jsonl".into();
            e.file_max_bytes = 0;
        }),
        Box::new(|e| e.syslog = "http://siem:514".into()),
        Box::new(|e| e.syslog = "udp://siem".into()),
        Box::new(|e| {
            e.syslog = "udp://siem:514".into();
            e.syslog_facility = "nope".into();
        }),
        Box::new(|e| {
            e.syslog = "tcp://siem:514".into();
            e.syslog_ca_file = "/ca.pem".into();
        }),
    ];
    for (i, tweak) in bad.iter().enumerate() {
        let mut cfg = base_config(UnlockMode::Manual);
        tweak(&mut cfg.events);
        assert!(cfg.validate().is_err(), "case {i} should fail");
    }
    let mut ok = base_config(UnlockMode::Manual);
    ok.events.syslog = "tls://siem.example:6514".into();
    ok.events.syslog_ca_file = "/ca.pem".into();
    ok.events.file = "/tmp/e.jsonl".into();
    assert!(ok.validate().is_ok());
}

#[test]
fn zero_rate_limit_fails() {
    let mut cfg = base_config(UnlockMode::Manual);
    cfg.agent_rate_limit_burst = 0;
    assert!(cfg
        .validate()
        .unwrap_err()
        .to_string()
        .contains("rate_limit"));
}

#[test]
fn api_prefix_normalization() {
    assert_eq!(normalize_api_prefix("").unwrap(), "");
    assert_eq!(normalize_api_prefix("/").unwrap(), "");
    assert_eq!(normalize_api_prefix("k7f3q9").unwrap(), "/k7f3q9");
    assert_eq!(normalize_api_prefix("/a-b/c_d/").unwrap(), "/a-b/c_d");
    for bad in ["/a//b", "/a b", "/a?b", "/../x", "/health", "/a.b"] {
        assert!(normalize_api_prefix(bad).is_err(), "{bad} must be rejected");
    }
}

#[test]
fn invalid_trusted_proxy_fails() {
    let mut cfg = base_config(UnlockMode::Manual);
    cfg.trusted_proxies = "10.0.0.0/8, not-an-ip".to_string();
    let err = cfg.validate().unwrap_err();
    assert!(err.to_string().contains("trusted_proxies"));
}

#[test]
fn split_list_trims_and_drops_empty() {
    assert_eq!(
        split_list(" a, ,b ,"),
        vec!["a".to_string(), "b".to_string()]
    );
}

#[test]
fn valid_manual_mode_passes() {
    assert!(base_config(UnlockMode::Manual).validate().is_ok());
}

#[test]
fn valid_file_mode_passes() {
    let mut cfg = base_config(UnlockMode::File);
    cfg.unlock_file = Some(PathBuf::from("/run/secrets/bw_password"));
    assert!(cfg.validate().is_ok());
}

#[test]
fn file_mode_without_unlock_file_fails() {
    let cfg = base_config(UnlockMode::File);
    let err = cfg.validate().unwrap_err();
    assert!(err.to_string().contains("unlock_file"));
}

#[test]
fn short_admin_key_fails() {
    let mut cfg = base_config(UnlockMode::Manual);
    cfg.admin_key = "short".to_string().into();
    let err = cfg.validate().unwrap_err();
    assert!(err.to_string().contains("32 characters"));
}

/// Load through [`Config::load_from`] with a private file location and the
/// given variables only: no `ferrowarden.toml` from the working directory and
/// no inherited `FERROWARDEN_*` variable can reach it.
fn load_isolated(dir: &std::path::Path, vars: &[(&str, String)]) -> FerroResult<Config> {
    let vars = vars
        .iter()
        .map(|(k, v)| (k.to_string(), v.clone()))
        .collect();
    Config::load_from(&dir.join("ferrowarden.toml"), vars, |p| std::fs::read(p))
}

fn isolated_base_vars() -> Vec<(&'static str, String)> {
    vec![
        ("FERROWARDEN_TLS_ENABLED", "false".to_string()),
        ("FERROWARDEN_VAULT_CLIENT_ID", "load-test-id".to_string()),
        (
            "FERROWARDEN_VAULT_CLIENT_SECRET",
            crate::test_values::random_secret(),
        ),
        ("FERROWARDEN_UNLOCK_MODE", "manual".to_string()),
    ]
}

/// A metrics token with the listener off is refused, as a notifier's token
/// without its URL is: somebody meant the metrics to be on. The message names
/// the variable, never the token.
#[test]
fn a_metrics_token_without_metrics_bind_stops_the_start() {
    let dir = tempfile::tempdir().unwrap();
    let mut vars = isolated_base_vars();
    vars.push(("FERROWARDEN_ADMIN_KEY", crate::test_values::random_secret()));
    for name in [
        "FERROWARDEN_METRICS_TOKEN",
        "FERROWARDEN_METRICS_TOKEN_FILE",
    ] {
        let mut with = vars.clone();
        with.push((name, crate::test_values::random_secret()));
        let err = load_isolated(dir.path(), &with).unwrap_err().to_string();
        assert!(
            err.contains(&format!("{name} is set but metrics.bind is not")),
            "the message names the variable and the setting"
        );
        assert!(
            !err.contains(&with.last().unwrap().1),
            "no token in the message"
        );
    }
    // With the listener on it is the listener's token.
    let mut on = vars.clone();
    on.push(("FERROWARDEN_METRICS__BIND", "127.0.0.1:9095".to_string()));
    on.push((
        "FERROWARDEN_METRICS_TOKEN",
        crate::test_values::random_secret(),
    ));
    assert_eq!(
        load_isolated(dir.path(), &on).unwrap().metrics.auth(),
        MetricsAuth::Token
    );
    // Neither: the listener is off, and that is all.
    assert!(load_isolated(dir.path(), &vars).is_ok());
}

#[test]
fn the_admin_key_file_is_read_without_touching_the_environment() {
    let key = crate::test_values::random_secret();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("admin_key");
    std::fs::write(&path, format!("{key}\n")).unwrap();
    let mut vars = isolated_base_vars();
    vars.push(("FERROWARDEN_ADMIN_KEY_FILE", path.display().to_string()));
    // Whatever the environment holds (a developer may export an admin key),
    // loading leaves it as it was.
    let inherited = std::env::var_os("FERROWARDEN_ADMIN_KEY");
    let loaded = load_isolated(dir.path(), &vars);
    // The key stays out of the process environment.
    assert!(std::env::var_os("FERROWARDEN_ADMIN_KEY") == inherited);
    // vars_os: another variable that is not Unicode must not panic the scan.
    assert!(!std::env::vars_os().any(|(_, v)| v == std::ffi::OsStr::new(key.as_str())));
    assert_eq!(loaded.unwrap().admin_key.as_str(), key);

    // The removed backend fails the whole load, from the environment too.
    let mut removed_vars = vars.clone();
    removed_vars.push(("FERROWARDEN_VAULT__BACKEND", "bw-serve".to_string()));
    let removed = load_isolated(dir.path(), &removed_vars)
        .unwrap_err()
        .to_string();
    assert!(
        removed.contains("removed in 0.3.0") && removed.contains("#upgrading-from-bw-serve"),
        "{removed}"
    );

    // A missing file is an error, not a silent empty key.
    let mut missing_vars = isolated_base_vars();
    missing_vars.push((
        "FERROWARDEN_ADMIN_KEY_FILE",
        dir.path().join("nope").display().to_string(),
    ));
    let missing = load_isolated(dir.path(), &missing_vars)
        .unwrap_err()
        .to_string();
    assert!(missing.contains("does not exist"), "{missing}");

    // A direct variable takes precedence over the file.
    let direct = crate::test_values::random_secret();
    let mut direct_vars = vars.clone();
    direct_vars.push(("FERROWARDEN_ADMIN_KEY", direct.clone()));
    assert_eq!(
        load_isolated(dir.path(), &direct_vars)
            .unwrap()
            .admin_key
            .as_str(),
        direct
    );
}

#[test]
fn a_local_config_file_is_read_only_from_the_given_path() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("ferrowarden.toml"),
        "bind_addr = \"127.0.0.1:4999\"\n",
    )
    .unwrap();
    let mut vars = isolated_base_vars();
    vars.push(("FERROWARDEN_ADMIN_KEY", crate::test_values::random_secret()));
    assert_eq!(
        load_isolated(dir.path(), &vars).unwrap().bind_addr,
        "127.0.0.1:4999"
    );
    // Another directory has no file: the default applies.
    let other = tempfile::tempdir().unwrap();
    assert_eq!(
        load_isolated(other.path(), &vars).unwrap().bind_addr,
        "0.0.0.0:3000"
    );
}

#[test]
fn an_explicit_vault_url_equal_to_the_default_beats_the_deprecated_alias() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("ferrowarden.toml"),
        "[ui]\nvaultwarden_url = \"https://old.example\"\n",
    )
    .unwrap();
    let mut vars = isolated_base_vars();
    vars.push(("FERROWARDEN_ADMIN_KEY", crate::test_values::random_secret()));

    // Not set: the alias is adopted.
    let adopted = load_isolated(dir.path(), &vars).unwrap();
    assert_eq!(adopted.vault.url, "https://old.example");

    // Set to the default value: it still wins, and both places agree.
    vars.push(("FERROWARDEN_VAULT__URL", DEFAULT_VAULT_URL.to_string()));
    let explicit = load_isolated(dir.path(), &vars).unwrap();
    assert_eq!(explicit.vault.url, DEFAULT_VAULT_URL);
    assert_eq!(explicit.ui.vaultwarden_url, DEFAULT_VAULT_URL);
}

#[test]
fn exactly_32_char_admin_key_passes() {
    let cfg = base_config(UnlockMode::Manual);
    assert_eq!(cfg.admin_key.len(), 32);
    assert!(cfg.validate().is_ok());
}

#[test]
fn tls_enabled_without_cert_fails() {
    let mut cfg = base_config(UnlockMode::Manual);
    cfg.tls_enabled = true;
    cfg.tls_key_file = Some(PathBuf::from("/certs/server.key"));
    let err = cfg.validate().unwrap_err();
    assert!(err.to_string().contains("tls_cert_file"));
}

#[test]
fn tls_enabled_without_key_fails() {
    let mut cfg = base_config(UnlockMode::Manual);
    cfg.tls_enabled = true;
    cfg.tls_cert_file = Some(PathBuf::from("/certs/server.crt"));
    let err = cfg.validate().unwrap_err();
    assert!(err.to_string().contains("tls_key_file"));
}

#[test]
fn tls_enabled_with_both_files_passes() {
    let mut cfg = base_config(UnlockMode::Manual);
    cfg.tls_enabled = true;
    cfg.tls_cert_file = Some(PathBuf::from("/certs/server.crt"));
    cfg.tls_key_file = Some(PathBuf::from("/certs/server.key"));
    assert!(cfg.validate().is_ok());
}

#[test]
fn tls_disabled_no_files_passes() {
    let cfg = base_config(UnlockMode::Manual);
    assert!(!cfg.tls_enabled);
    assert!(cfg.validate().is_ok());
}

#[test]
fn ui_is_disabled_by_default_with_the_documented_defaults() {
    let ui = UiConfig::default();
    assert!(!ui.enabled());
    assert_eq!(ui.bind, "");
    assert_eq!(ui.vaultwarden_url, "https://vaultwarden");
    assert_eq!(ui.vaultwarden_ca_file, "");
    assert!(!ui.insecure_http);
    assert_eq!(ui.session_idle_minutes, 15);
    assert_eq!(ui.session_max_hours, 8);
    assert!(base_config(UnlockMode::Manual).validate().is_ok());
}

#[test]
fn ui_section_deserializes_partially() {
    let ui: UiConfig = serde_json::from_str(r#"{"bind":"0.0.0.0:3001"}"#).unwrap();
    assert!(ui.enabled());
    assert_eq!(ui.session_idle_minutes, 15);
}

#[test]
fn invalid_ui_settings_fail_validation() {
    let with = |f: &dyn Fn(&mut UiConfig)| {
        let mut cfg = base_config(UnlockMode::Manual);
        cfg.ui.bind = "0.0.0.0:3001".to_string();
        f(&mut cfg.ui);
        cfg.validate()
    };
    assert!(with(&|_| {}).is_ok());
    assert!(with(&|u| u.bind = "not an address".into()).is_err());
    assert!(with(&|u| u.session_idle_minutes = 0).is_err());
    assert!(with(&|u| u.session_max_hours = 0).is_err());
    assert!(with(&|u| u.session_idle_minutes = u64::MAX).is_err());
    assert!(with(&|u| u.session_max_hours = u64::MAX).is_err());
    // HTTPS only, except loopback (tests).
    assert!(with(&|u| u.vaultwarden_url = "http://vaultwarden".into()).is_err());
    assert!(with(&|u| u.vaultwarden_url = "http://10.0.0.5".into()).is_err());
    assert!(with(&|u| u.vaultwarden_url = "http://127.0.0.1:8080".into()).is_ok());
    assert!(with(&|u| u.vaultwarden_url = "http://localhost:8080".into()).is_ok());
    assert!(with(&|u| u.vaultwarden_url = "https://vault.example.com".into()).is_ok());
    assert!(with(&|u| u.vaultwarden_url = "ftp://vault".into()).is_err());
    assert!(with(&|u| u.vaultwarden_url = "https://vault/?x=1".into()).is_err());
    assert!(with(&|u| u.vaultwarden_url = "not a url".into()).is_err());
}

// ── [notify] ──────────────────────────────────────────────────────────────

fn tokens_from(env: &[(&str, &str)], files: &[(&str, &[u8])]) -> FerroResult<NotifyTokens> {
    let env: std::collections::HashMap<String, String> = env
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    let files: std::collections::HashMap<String, Vec<u8>> = files
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_vec()))
        .collect();
    NotifyTokens::load(
        |name| env.get(name).cloned(),
        |path| {
            files
                .get(path.to_str().unwrap())
                .cloned()
                .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))
        },
    )
}

#[test]
fn notify_defaults_match_the_documentation() {
    let n = NotifyConfig::default();
    assert!(!n.enabled());
    assert_eq!(
        n.events,
        [
            "blocked",
            "auth_failure",
            "vault",
            "system",
            "approval",
            "rotation"
        ]
    );
    assert_eq!(n.min_interval_secs, 60);
    assert_eq!(n.max_per_hour, 60);
    assert_eq!(n.auth_failure_threshold, 5);
    assert_eq!(n.auth_failure_window_secs, 300);
    assert!(!n.allow_http);
    assert!(n.ca_file.is_empty());
    assert!(base_config(UnlockMode::Manual).validate().is_ok());
}

#[test]
fn notify_section_deserializes_from_a_list_or_a_comma_separated_string() {
    let from = |text: &str| -> Config {
        config::Config::builder()
            .add_source(config::File::from_str(text, config::FileFormat::Toml))
            .build()
            .unwrap()
            .try_deserialize()
            .unwrap()
    };
    let cfg = from(
            "unlock_mode = \"manual\"\n[notify]\nwebhook_url = \"https://hooks.example.com/x\"\nevents = [\"blocked\", \"admin\"]\nmax_per_hour = 5\n",
        );
    assert_eq!(cfg.notify.events, ["blocked", "admin"]);
    assert_eq!(cfg.notify.max_per_hour, 5);
    assert_eq!(
        cfg.notify.min_interval_secs, 60,
        "unspecified keys keep their defaults"
    );
    let cfg = from("unlock_mode = \"manual\"\n[notify]\nevents = \"blocked, vault\"\n");
    assert_eq!(cfg.notify.events, ["blocked", "vault"]);
}

#[test]
fn notify_settings_come_from_the_environment_too() {
    // The same builder the real loader uses, with a fake environment.
    let mut env = std::collections::HashMap::new();
    env.insert("FERROWARDEN_UNLOCK_MODE".to_string(), "manual".to_string());
    env.insert(
        "FERROWARDEN_NOTIFY__WEBHOOK_URL".to_string(),
        "https://hooks.example.com/x".to_string(),
    );
    env.insert(
        "FERROWARDEN_NOTIFY__EVENTS".to_string(),
        "blocked,auth_failure".to_string(),
    );
    env.insert(
        "FERROWARDEN_NOTIFY__MIN_INTERVAL_SECS".to_string(),
        "5".to_string(),
    );
    env.insert(
        "FERROWARDEN_NOTIFY__ALLOW_HTTP".to_string(),
        "true".to_string(),
    );
    // Token variables share the prefix: they are no settings, and not
    // unknown either.
    env.insert(
        "FERROWARDEN_NOTIFY_GOTIFY_TOKEN".to_string(),
        "not-a-setting".to_string(),
    );
    let (env, unknown) = settings_of(env);
    assert!(unknown.is_empty());
    let cfg: Config = config::Config::builder()
        .add_source(
            config::Environment::with_prefix("FERROWARDEN")
                .prefix_separator("_")
                .separator("__")
                .ignore_empty(true)
                .source(Some(env)),
        )
        .build()
        .unwrap()
        .try_deserialize()
        .unwrap();
    assert_eq!(cfg.notify.webhook_url, "https://hooks.example.com/x");
    assert_eq!(cfg.notify.events, ["blocked", "auth_failure"]);
    assert_eq!(cfg.notify.min_interval_secs, 5);
    assert!(cfg.notify.allow_http);
    assert!(cfg.notify.tokens.gotify.is_none());
}

#[test]
fn notifier_tokens_come_from_the_environment_or_a_file_never_both() {
    assert!(tokens_from(&[], &[]).unwrap().gotify.is_none());
    let t = tokens_from(&[(ENV_GOTIFY_TOKEN, "  direct-token-1 \n")], &[]).unwrap();
    assert_eq!(
        t.gotify.as_deref().map(String::as_str),
        Some("direct-token-1")
    );
    let t = tokens_from(
        &[("FERROWARDEN_NOTIFY_NTFY_TOKEN_FILE", "/run/secrets/ntfy")],
        &[("/run/secrets/ntfy", b"file-token-2\r\n")],
    )
    .unwrap();
    assert_eq!(t.ntfy.as_deref().map(String::as_str), Some("file-token-2"));
    assert!(t.gotify.is_none() && t.webhook.is_none());

    let both = tokens_from(
        &[
            (ENV_WEBHOOK_TOKEN, "tok-one-secret-value"),
            ("FERROWARDEN_NOTIFY_WEBHOOK_TOKEN_FILE", "/f"),
        ],
        &[("/f", b"tok-two-secret-value")],
    )
    .unwrap_err()
    .to_string();
    assert!(both.contains("only one of"), "{both}");
    assert!(!both.contains("secret-value"), "{both}");
}

#[test]
fn bad_token_sources_are_errors_that_never_echo_the_value() {
    let spaced = "s3cr3t token with spaces";
    type Case<'a> = (Vec<(&'a str, &'a str)>, Vec<(&'a str, &'a [u8])>);
    let cases: Vec<Case> = vec![
        // A missing file.
        (
            vec![("FERROWARDEN_NOTIFY_GOTIFY_TOKEN_FILE", "/nope")],
            vec![],
        ),
        // An empty file, a whitespace-only value.
        (
            vec![("FERROWARDEN_NOTIFY_GOTIFY_TOKEN_FILE", "/e")],
            vec![("/e", b"\n")],
        ),
        (vec![(ENV_GOTIFY_TOKEN, "   ")], vec![]),
        // Not valid UTF-8.
        (
            vec![("FERROWARDEN_NOTIFY_GOTIFY_TOKEN_FILE", "/b")],
            vec![("/b", &[0xff, 0xfe, 0x41])],
        ),
        // Not a valid header value: spaces inside, control characters.
        (vec![(ENV_GOTIFY_TOKEN, spaced)], vec![]),
        (vec![(ENV_GOTIFY_TOKEN, "ab\u{1}cd")], vec![]),
        (vec![(ENV_GOTIFY_TOKEN, "tok\u{e9}n")], vec![]),
    ];
    for (env, files) in cases {
        let err = tokens_from(&env, &files).unwrap_err().to_string();
        assert!(err.contains("FERROWARDEN_NOTIFY_GOTIFY_TOKEN"), "{err}");
        for (_, v) in &env {
            if v.len() > 6 && !v.starts_with('/') {
                assert!(!err.contains(v), "{err}");
            }
        }
    }
}

#[test]
fn tokens_are_redacted_in_debug_output_and_not_read_from_the_config_file() {
    let t = tokens_from(&[(ENV_GOTIFY_TOKEN, "gotify-secret-123456")], &[]).unwrap();
    let shown = format!("{t:?}");
    assert!(!shown.contains("gotify-secret"), "{shown}");
    assert!(shown.contains("[redacted]"));
    let mut cfg = base_config(UnlockMode::Manual);
    cfg.notify.tokens = t;
    assert!(!format!("{cfg:?}").contains("gotify-secret"));

    // A `tokens` key in the file is refused, and its value is not repeated.
    let err =
        from_toml("unlock_mode = \"manual\"\n[notify.tokens]\ngotify = \"from-the-file-12345\"\n")
            .unwrap_err();
    assert!(err.contains("unknown field `tokens`"), "{err}");
    assert!(!err.contains("from-the-file"), "{err}");
}

fn notify_cfg(f: impl Fn(&mut NotifyConfig)) -> FerroResult<()> {
    let mut cfg = base_config(UnlockMode::Manual);
    cfg.notify.webhook_url = "https://hooks.example.com/ferrowarden".into();
    f(&mut cfg.notify);
    cfg.validate()
}

#[test]
fn notify_validation_covers_urls_categories_limits_and_tokens() {
    assert!(notify_cfg(|_| {}).is_ok());
    type Tweak = Box<dyn Fn(&mut NotifyConfig)>;
    let bad: Vec<(&str, Tweak)> = vec![
        (
            "not a url",
            Box::new(|n| n.webhook_url = "not a url".into()),
        ),
        ("no host", Box::new(|n| n.webhook_url = "https://".into())),
        (
            "ftp",
            Box::new(|n| n.webhook_url = "ftp://hooks.example.com/x".into()),
        ),
        (
            "http",
            Box::new(|n| n.webhook_url = "http://hooks.example.com/x".into()),
        ),
        (
            "userinfo",
            Box::new(|n| n.webhook_url = "https://u:p@hooks.example.com/x".into()),
        ),
        (
            "query",
            Box::new(|n| n.webhook_url = "https://hooks.example.com/x?token=abc".into()),
        ),
        (
            "fragment",
            Box::new(|n| n.webhook_url = "https://hooks.example.com/x#f".into()),
        ),
        (
            "bad ntfy",
            Box::new(|n| n.ntfy_url = "ntfy.example.com/topic".into()),
        ),
        (
            "gotify without token",
            Box::new(|n| n.gotify_url = "https://gotify.example.com".into()),
        ),
        (
            "unknown category",
            Box::new(|n| n.events = vec!["blocked".into(), "everything".into()]),
        ),
        ("no categories", Box::new(|n| n.events = vec![])),
        ("zero cap", Box::new(|n| n.max_per_hour = 0)),
        ("zero threshold", Box::new(|n| n.auth_failure_threshold = 0)),
        ("zero window", Box::new(|n| n.auth_failure_window_secs = 0)),
        (
            "huge window",
            Box::new(|n| n.auth_failure_window_secs = 100_000),
        ),
        ("huge interval", Box::new(|n| n.min_interval_secs = 100_000)),
        (
            "missing ca file",
            Box::new(|n| n.ca_file = "/no/such/ca.pem".into()),
        ),
    ];
    for (name, tweak) in &bad {
        assert!(notify_cfg(tweak).is_err(), "{name} should fail");
    }
    // http is fine for this machine, and anywhere with allow_http.
    for url in [
        "http://localhost:8080/x",
        "http://127.0.0.1/x",
        "http://[::1]:9/x",
    ] {
        assert!(notify_cfg(|n| n.webhook_url = url.into()).is_ok(), "{url}");
    }
    assert!(notify_cfg(|n| {
        n.webhook_url = "http://hooks.example.com/x".into();
        n.allow_http = true;
    })
    .is_ok());
    // Gotify with its token.
    assert!(notify_cfg(|n| {
        n.gotify_url = "https://gotify.example.com".into();
        n.tokens.gotify = Some(Zeroizing::new("tok".into()));
    })
    .is_ok());
    // Unknown categories are an error even with no sender.
    let mut cfg = base_config(UnlockMode::Manual);
    cfg.notify.events = vec!["nope".into()];
    assert!(cfg.validate().unwrap_err().to_string().contains("nope"));
    // A disabled notifier with a stray CA file is a mistake worth saying.
    let mut cfg = base_config(UnlockMode::Manual);
    cfg.notify.ca_file = "/x.pem".into();
    assert!(cfg.validate().is_err());
}

#[test]
fn a_url_without_a_host_is_refused_by_name_before_its_scheme() {
    // A scheme with no host (mailto:, data:) parses; the host check names
    // the problem before the scheme check would.
    for raw in ["mailto:ops@example.com", "data:,x"] {
        let mut cfg = base_config(UnlockMode::Manual);
        cfg.ui.public_url = raw.to_string();
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("ui.public_url has no host"), "{raw}: {err}");

        let err = notify_cfg(|n| n.webhook_url = raw.into())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("notify.webhook_url has no host"),
            "{raw}: {err}"
        );
    }
}

#[test]
fn notify_endpoints_list_each_notifier_host_and_port() {
    let n = NotifyConfig {
        gotify_url: "https://Gotify.Example.com/".into(),
        ntfy_url: "https://ntfy.example.com:8443/topic".into(),
        webhook_url: "http://[::1]:7777/n".into(),
        ..NotifyConfig::default()
    };
    assert_eq!(
        n.endpoints(),
        [
            ("gotify.example.com".to_string(), 443),
            ("ntfy.example.com".to_string(), 8443),
            ("::1".to_string(), 7777)
        ]
    );
    assert!(NotifyConfig::default().endpoints().is_empty());
}

#[test]
fn a_disabled_ui_ignores_the_rest_of_its_section() {
    let mut cfg = base_config(UnlockMode::Manual);
    cfg.ui.vaultwarden_url = "garbage".into();
    cfg.ui.session_idle_minutes = 0;
    assert!(cfg.validate().is_ok());
}

// ── [vault] ───────────────────────────────────────────────────────────────

fn vault_creds(id: Option<&str>, secret: Option<&str>) -> VaultCredentials {
    VaultCredentials {
        client_id: id.map(|v| Zeroizing::new(v.to_string())),
        client_secret: secret.map(|v| Zeroizing::new(v.to_string())),
    }
}

#[test]
fn vault_defaults_to_native_and_the_documented_url() {
    let v = VaultConfig::default();
    assert_eq!(v.backend, VaultBackend::Native);
    assert_eq!(v.url, "https://vaultwarden");
    assert_eq!(v.ca_file, "");
    assert_eq!(VaultBackend::Native.as_str(), "native");
    assert!(base_config(UnlockMode::Manual).validate().is_ok());
}

#[test]
fn vault_backend_comes_from_the_file_or_the_environment() {
    let v: VaultConfig =
        serde_json::from_str(r#"{"backend":"native","url":"https://vw.example"}"#).unwrap();
    assert_eq!(v.backend, VaultBackend::Native);
    assert_eq!(v.url, "https://vw.example");
    assert!(serde_json::from_str::<VaultConfig>(r#"{"backend":"nope"}"#).is_err());

    let mut env = std::collections::HashMap::new();
    env.insert("FERROWARDEN_UNLOCK_MODE".to_string(), "manual".to_string());
    env.insert(
        "FERROWARDEN_VAULT__BACKEND".to_string(),
        "native".to_string(),
    );
    env.insert(
        "FERROWARDEN_VAULT__CA_FILE".to_string(),
        "/ca/ca.crt".to_string(),
    );
    // The API key variables share the prefix: they must be ignored here.
    env.insert(
        "FERROWARDEN_VAULT_CLIENT_SECRET".to_string(),
        "not-a-setting".to_string(),
    );
    let (env, unknown) = settings_of(env);
    assert!(unknown.is_empty());
    let cfg: Config = config::Config::builder()
        .add_source(
            config::Environment::with_prefix("FERROWARDEN")
                .prefix_separator("_")
                .separator("__")
                .ignore_empty(true)
                .source(Some(env)),
        )
        .build()
        .unwrap()
        .try_deserialize()
        .unwrap();
    assert_eq!(cfg.vault.backend, VaultBackend::Native);
    assert_eq!(cfg.vault.ca_file, "/ca/ca.crt");
    assert!(cfg.vault.credentials.client_secret.is_none());

    // And unset, the default is native.
    assert_eq!(VaultBackend::default(), VaultBackend::Native);
}

#[test]
fn hidden_passwords_are_refused_unless_the_operator_opts_in() {
    assert!(!VaultConfig::default().allow_hidden_passwords);
    let from_file: VaultConfig =
        serde_json::from_str(r#"{"allow_hidden_passwords":true}"#).unwrap();
    assert!(from_file.allow_hidden_passwords);
    assert!(
        !serde_json::from_str::<VaultConfig>("{}")
            .unwrap()
            .allow_hidden_passwords
    );

    let mut env = std::collections::HashMap::new();
    env.insert("FERROWARDEN_UNLOCK_MODE".to_string(), "manual".to_string());
    env.insert(
        "FERROWARDEN_VAULT__ALLOW_HIDDEN_PASSWORDS".to_string(),
        "true".to_string(),
    );
    let cfg: Config = config::Config::builder()
        .add_source(
            config::Environment::with_prefix("FERROWARDEN")
                .prefix_separator("_")
                .separator("__")
                .ignore_empty(true)
                .source(Some(env)),
        )
        .build()
        .unwrap()
        .try_deserialize()
        .unwrap();
    assert!(cfg.vault.allow_hidden_passwords);
}

#[test]
fn native_mode_needs_a_valid_url_and_the_api_key() {
    let native = |url: &str, id: Option<&str>, secret: Option<&str>| {
        let mut cfg = base_config(UnlockMode::Manual);
        cfg.vault.backend = VaultBackend::Native;
        cfg.vault.url = url.to_string();
        cfg.vault.credentials = vault_creds(id, secret);
        cfg.validate()
    };
    assert!(native("https://vaultwarden", Some("i"), Some("s")).is_ok());
    assert!(native("http://localhost:8000", Some("i"), Some("s")).is_ok());
    for bad in [
        "http://vaultwarden",
        "ftp://x",
        "not a url",
        "https://vw/?a=b",
        "https://vw/#f",
    ] {
        let err = native(bad, Some("i"), Some("s")).unwrap_err().to_string();
        assert!(err.contains("vault.url"), "{bad}: {err}");
    }
    for (id, secret) in [(None, Some("s")), (Some("i"), None), (None, None)] {
        let err = native("https://vaultwarden", id, secret)
            .unwrap_err()
            .to_string();
        assert!(err.contains(ENV_VAULT_CLIENT_ID), "{err}");
        assert!(err.contains(ENV_VAULT_CLIENT_SECRET), "{err}");
    }
}

#[test]
fn the_api_key_comes_from_the_environment_or_a_file_and_is_redacted() {
    let load = |vars: &[(&str, &str)], files: &[(&str, &str)]| {
        let vars: std::collections::HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let files: std::collections::HashMap<String, String> = files
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        VaultCredentials::load(
            |n| vars.get(n).cloned(),
            |p| {
                files
                    .get(p.to_str().unwrap())
                    .map(|v| v.clone().into_bytes())
                    .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))
            },
        )
    };
    let c = load(
        &[
            ("FERROWARDEN_VAULT_CLIENT_ID_FILE", "/run/secrets/id"),
            ("FERROWARDEN_VAULT_CLIENT_SECRET", "direct-secret-value"),
        ],
        &[("/run/secrets/id", "user.abc\n")],
    )
    .unwrap();
    assert_eq!(c.client_id.as_ref().unwrap().as_str(), "user.abc");
    assert_eq!(
        c.client_secret.as_ref().unwrap().as_str(),
        "direct-secret-value"
    );
    // Never in Debug output.
    let dbg = format!("{c:?}");
    assert!(!dbg.contains("direct-secret-value") && !dbg.contains("user.abc"));
    assert!(dbg.contains("[redacted]"));
    // A missing file is an error that names the variable, not the value.
    let err = load(&[("FERROWARDEN_VAULT_CLIENT_ID_FILE", "/nope")], &[])
        .unwrap_err()
        .to_string();
    assert!(err.contains("FERROWARDEN_VAULT_CLIENT_ID_FILE"), "{err}");
    // Nothing set: both absent.
    let none = load(&[], &[]).unwrap();
    assert!(none.client_id.is_none() && none.client_secret.is_none());
}

#[test]
fn deprecated_ui_settings_are_aliases_for_the_vault_settings() {
    // Only the old names set: they are adopted, with a deprecation note.
    let mut vault = VaultConfig::default();
    let mut ui = UiConfig {
        vaultwarden_url: "https://old.example".to_string(),
        vaultwarden_ca_file: "/ca/old.crt".to_string(),
        ..UiConfig::default()
    };
    let notes = vault.resolve_aliases(&mut ui, false);
    assert_eq!(vault.url, "https://old.example");
    assert_eq!(vault.ca_file, "/ca/old.crt");
    assert_eq!(notes.len(), 2);
    assert!(notes.iter().all(|n| n.contains("deprecated")));

    // New names win when both are set and differ.
    let mut vault = VaultConfig {
        url: "https://new.example".to_string(),
        ca_file: "/ca/new.crt".to_string(),
        ..VaultConfig::default()
    };
    let mut ui = UiConfig {
        vaultwarden_url: "https://old.example".to_string(),
        vaultwarden_ca_file: "/ca/old.crt".to_string(),
        ..UiConfig::default()
    };
    let notes = vault.resolve_aliases(&mut ui, true);
    assert_eq!(vault.url, "https://new.example");
    assert_eq!(ui.vaultwarden_url, "https://new.example", "written back");
    assert_eq!(ui.vaultwarden_ca_file, "/ca/new.crt");
    assert_eq!(notes.len(), 2);

    // Only the new names, or nothing: no notes.
    let mut vault = VaultConfig {
        ca_file: "/ca/new.crt".to_string(),
        ..VaultConfig::default()
    };
    let mut ui = UiConfig::default();
    assert!(vault.resolve_aliases(&mut ui, false).is_empty());
    assert_eq!(ui.vaultwarden_ca_file, "/ca/new.crt");
}

// ── Metrics ───────────────────────────────────────────────────────────────────

const METRICS_TOKEN: &str = "0123456789abcdef0123456789abcdef";

fn metrics_cfg(bind: &str, token: Option<&str>, allow: bool) -> MetricsConfig {
    MetricsConfig {
        bind: bind.to_string(),
        allow_unauthenticated: allow,
        credential_labels: false,
        token: token.map(MetricsToken::from_token).unwrap_or_default(),
    }
}

fn load_metrics_token(env: &[(&str, &str)], files: &[(&str, &[u8])]) -> FerroResult<MetricsToken> {
    let env: std::collections::HashMap<String, String> = env
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    let files: std::collections::HashMap<String, Vec<u8>> = files
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_vec()))
        .collect();
    MetricsToken::load(
        |name| env.get(name).cloned(),
        |path| {
            files
                .get(path.to_str().unwrap())
                .cloned()
                .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))
        },
    )
}

#[test]
fn metrics_are_off_by_default() {
    let m = MetricsConfig::default();
    assert!(!m.enabled());
    assert!(!m.allow_unauthenticated && !m.credential_labels);
    assert_eq!(m.auth(), MetricsAuth::None);
    assert!(base_config(UnlockMode::Manual).validate().is_ok());
}

#[test]
fn metrics_settings_come_from_the_file_and_the_environment() {
    let from_file: Config = config::Config::builder()
        .add_source(config::File::from_str(
            "unlock_mode = \"manual\"
[metrics]
bind = \"0.0.0.0:9095\"
credential_labels = true
",
            config::FileFormat::Toml,
        ))
        .build()
        .unwrap()
        .try_deserialize()
        .unwrap();
    assert_eq!(from_file.metrics.bind, "0.0.0.0:9095");
    assert!(from_file.metrics.credential_labels);
    assert!(!from_file.metrics.allow_unauthenticated);

    // FERROWARDEN_METRICS__BIND, as the server reads it.
    let env: std::collections::HashMap<String, String> = [
        ("FERROWARDEN_UNLOCK_MODE", "manual"),
        ("FERROWARDEN_METRICS__BIND", "127.0.0.1:9095"),
        ("FERROWARDEN_METRICS__ALLOW_UNAUTHENTICATED", "true"),
        // The token variables are not settings: they must not be picked up
        // as one (and the token is never a field of the file or environment).
        ("FERROWARDEN_METRICS_TOKEN", METRICS_TOKEN),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    let (env, unknown) = settings_of(env);
    assert!(unknown.is_empty());
    let from_env: Config = config::Config::builder()
        .add_source(
            config::Environment::with_prefix("FERROWARDEN")
                .prefix_separator("_")
                .separator("__")
                .ignore_empty(true)
                .source(Some(env)),
        )
        .build()
        .unwrap()
        .try_deserialize()
        .unwrap();
    assert_eq!(from_env.metrics.bind, "127.0.0.1:9095");
    assert!(from_env.metrics.allow_unauthenticated);
    assert_eq!(from_env.metrics.auth(), MetricsAuth::None);
}

#[test]
fn a_token_cannot_be_set_in_the_config_file() {
    let err = from_toml(
        "unlock_mode = \"manual\"\n[metrics]\nbind = \"127.0.0.1:9095\"\ntoken = \"from-the-file-0123456789\"\n",
    )
    .unwrap_err();
    assert!(err.contains("unknown field `token`"), "{err}");
    assert!(!err.contains("from-the-file"), "{err}");
}

#[test]
fn metrics_startup_rules() {
    let api = "0.0.0.0:3000";
    let ui = "";
    let ok = |c: MetricsConfig| c.validate(api, ui);
    // Off: nothing is checked.
    assert!(ok(metrics_cfg("", None, false)).is_ok());
    // A token: any address.
    assert!(ok(metrics_cfg("0.0.0.0:9095", Some(METRICS_TOKEN), false)).is_ok());
    assert!(ok(metrics_cfg("127.0.0.1:9095", Some(METRICS_TOKEN), false)).is_ok());
    // No token: loopback is fine, anything else is refused ...
    assert!(ok(metrics_cfg("127.0.0.1:9095", None, false)).is_ok());
    assert!(ok(metrics_cfg("[::1]:9095", None, false)).is_ok());
    for bind in [
        "0.0.0.0:9095",
        "[::]:9095",
        "10.1.2.3:9095",
        "192.168.1.5:9095",
    ] {
        let err = ok(metrics_cfg(bind, None, false)).unwrap_err().to_string();
        assert!(err.contains("no token is set"), "{bind}: {err}");
        assert!(err.contains("allow_unauthenticated"), "{err}");
        // ... unless the operator said so.
        assert!(ok(metrics_cfg(bind, None, true)).is_ok(), "{bind}");
    }
    // A token and the flag together are contradictory.
    assert!(ok(metrics_cfg("127.0.0.1:9095", Some(METRICS_TOKEN), true)).is_err());
    // Not an address.
    for bind in ["9095", "localhost:9095", "0.0.0.0", "nonsense"] {
        assert!(ok(metrics_cfg(bind, None, true)).is_err(), "{bind}");
    }
}

#[test]
fn the_metrics_port_must_be_its_own() {
    let cfg = metrics_cfg("0.0.0.0:3000", Some(METRICS_TOKEN), false);
    assert!(cfg
        .validate("0.0.0.0:3000", "")
        .unwrap_err()
        .to_string()
        .contains("bind_addr"));
    assert!(cfg
        .validate("127.0.0.1:3000", "")
        .unwrap_err()
        .to_string()
        .contains("same port"));
    let cfg = metrics_cfg("127.0.0.1:3001", Some(METRICS_TOKEN), false);
    assert!(cfg
        .validate("0.0.0.0:3000", "0.0.0.0:3001")
        .unwrap_err()
        .to_string()
        .contains("ui.bind"));
    assert!(cfg.validate("0.0.0.0:3000", "0.0.0.0:3002").is_ok());
}

#[test]
fn the_full_config_validates_metrics() {
    let mut cfg = base_config(UnlockMode::Manual);
    cfg.metrics = metrics_cfg("0.0.0.0:9095", None, false);
    assert!(cfg.validate().is_err());
    cfg.metrics.allow_unauthenticated = true;
    assert!(cfg.validate().is_ok());
}

#[test]
fn the_metrics_token_comes_from_the_variable_or_the_file() {
    let direct = load_metrics_token(&[("FERROWARDEN_METRICS_TOKEN", METRICS_TOKEN)], &[]).unwrap();
    assert!(direct.digest() == MetricsToken::from_token(METRICS_TOKEN).digest());
    assert!(direct.is_set());

    // A file: trailing newlines are removed, nothing else.
    let file_bytes = format!("{METRICS_TOKEN}\r\n").into_bytes();
    let from_file = load_metrics_token(
        &[("FERROWARDEN_METRICS_TOKEN_FILE", "/run/secrets/metrics")],
        &[("/run/secrets/metrics", &file_bytes)],
    )
    .unwrap();
    assert!(from_file.digest() == MetricsToken::from_token(METRICS_TOKEN).digest());

    // Neither: no token.
    assert!(!load_metrics_token(&[], &[]).unwrap().is_set());
}

#[test]
fn metrics_token_errors_never_contain_the_token() {
    let both = load_metrics_token(
        &[
            ("FERROWARDEN_METRICS_TOKEN", METRICS_TOKEN),
            ("FERROWARDEN_METRICS_TOKEN_FILE", "/run/secrets/metrics"),
        ],
        &[("/run/secrets/metrics", METRICS_TOKEN.as_bytes())],
    )
    .unwrap_err()
    .to_string();
    assert!(both.contains("only one of"), "{both}");
    assert!(!both.contains(METRICS_TOKEN));

    let short = load_metrics_token(&[("FERROWARDEN_METRICS_TOKEN", "short-token")], &[])
        .unwrap_err()
        .to_string();
    assert!(short.contains("at least 16"), "{short}");
    assert!(!short.contains("short-token"));

    for bad in [
        "has a space in the middle 1234567890",
        "tab\tinside-the-token-1234567890",
        "non-ascii-\u{e9}-0123456789abcdef",
    ] {
        let err = load_metrics_token(&[("FERROWARDEN_METRICS_TOKEN", bad)], &[])
            .unwrap_err()
            .to_string();
        assert!(err.contains("printable"), "{err}");
        assert!(!err.contains(bad));
    }

    // A missing file names the variable, an empty one says so.
    let missing = load_metrics_token(
        &[("FERROWARDEN_METRICS_TOKEN_FILE", "/run/secrets/none")],
        &[],
    )
    .unwrap_err()
    .to_string();
    assert!(
        missing.contains("FERROWARDEN_METRICS_TOKEN_FILE"),
        "{missing}"
    );
    let empty = load_metrics_token(
        &[("FERROWARDEN_METRICS_TOKEN_FILE", "/run/secrets/empty")],
        &[("/run/secrets/empty", b"\n")],
    )
    .unwrap_err()
    .to_string();
    assert!(empty.contains("empty"), "{empty}");
}

#[test]
fn the_metrics_token_is_redacted_in_debug_output() {
    let cfg = metrics_cfg("127.0.0.1:9095", Some(METRICS_TOKEN), false);
    let shown = format!("{cfg:?}");
    assert!(!shown.contains(METRICS_TOKEN));
    assert!(shown.contains("[redacted]"));
    assert_eq!(cfg.auth(), MetricsAuth::Token);
    assert_eq!(cfg.auth().as_str(), "token");
    assert_eq!(MetricsAuth::None.as_str(), "none");
}

// ── Captured sessions ─────────────────────────────────────────────────────────

#[test]
fn sessions_defaults_match_the_documentation() {
    let s = SessionsConfig::default();
    assert!(s.enabled);
    assert_eq!(s.default_ttl_secs, 1800);
    assert_eq!(s.max_ttl_secs, 86_400);
    assert_eq!(s.max_per_key, 32);
    assert!(base_config(UnlockMode::Manual).validate().is_ok());
}

#[test]
fn sessions_settings_come_from_the_file_and_the_environment() {
    let from_file: Config = config::Config::builder()
        .add_source(config::File::from_str(
            "unlock_mode = \"manual\"\n[sessions]\nenabled = false\ndefault_ttl_secs = 60\nmax_ttl_secs = 120\nmax_per_key = 4\n",
            config::FileFormat::Toml,
        ))
        .build()
        .unwrap()
        .try_deserialize()
        .unwrap();
    assert_eq!(
        from_file.sessions,
        SessionsConfig {
            enabled: false,
            default_ttl_secs: 60,
            max_ttl_secs: 120,
            max_per_key: 4
        }
    );
    let mut env = std::collections::HashMap::new();
    env.insert("FERROWARDEN_UNLOCK_MODE".to_string(), "manual".to_string());
    env.insert(
        "FERROWARDEN_SESSIONS__MAX_PER_KEY".to_string(),
        "8".to_string(),
    );
    env.insert(
        "FERROWARDEN_SESSIONS__ENABLED".to_string(),
        "false".to_string(),
    );
    let from_env: Config = config::Config::builder()
        .add_source(
            config::Environment::with_prefix("FERROWARDEN")
                .prefix_separator("_")
                .separator("__")
                .ignore_empty(true)
                .source(Some(env)),
        )
        .build()
        .unwrap()
        .try_deserialize()
        .unwrap();
    assert!(!from_env.sessions.enabled);
    assert_eq!(from_env.sessions.max_per_key, 8);
    assert_eq!(
        from_env.sessions.default_ttl_secs, 1800,
        "the rest keeps its default"
    );
}

#[test]
fn invalid_sessions_settings_fail_validation() {
    let check = |s: SessionsConfig| {
        let mut cfg = base_config(UnlockMode::Manual);
        cfg.sessions = s;
        cfg.validate()
    };
    let ok = SessionsConfig::default();
    assert!(check(ok.clone()).is_ok());
    // Edges that are allowed.
    assert!(check(SessionsConfig {
        default_ttl_secs: 1,
        max_ttl_secs: 1,
        ..ok.clone()
    })
    .is_ok());
    assert!(check(SessionsConfig {
        max_ttl_secs: 7 * 24 * 3600,
        ..ok.clone()
    })
    .is_ok());
    assert!(check(SessionsConfig {
        max_per_key: 1,
        ..ok.clone()
    })
    .is_ok());
    assert!(check(SessionsConfig {
        max_per_key: 256,
        ..ok.clone()
    })
    .is_ok());
    for (what, bad) in [
        (
            "default_ttl_secs",
            SessionsConfig {
                default_ttl_secs: 0,
                ..ok.clone()
            },
        ),
        (
            "max_ttl_secs",
            SessionsConfig {
                default_ttl_secs: 100,
                max_ttl_secs: 99,
                ..ok.clone()
            },
        ),
        (
            "max_ttl_secs",
            SessionsConfig {
                max_ttl_secs: 7 * 24 * 3600 + 1,
                ..ok.clone()
            },
        ),
        (
            "max_per_key",
            SessionsConfig {
                max_per_key: 0,
                ..ok.clone()
            },
        ),
        (
            "max_per_key",
            SessionsConfig {
                max_per_key: 257,
                ..ok.clone()
            },
        ),
    ] {
        let e = check(bad).unwrap_err().to_string();
        assert!(e.contains(&format!("sessions.{what}")), "{what}: {e}");
    }
    // Switched off, the numbers still have to make sense (a typo is not hidden).
    assert!(check(SessionsConfig {
        enabled: false,
        max_per_key: 0,
        ..ok
    })
    .is_err());
}

// ── [approval] and ui.public_url ──────────────────────────────────────────

#[test]
fn approval_defaults_match_the_documentation() {
    let a = ApprovalConfig::default();
    assert_eq!(a.wait_secs, 60);
    assert_eq!(a.pending_ttl_secs, 600);
    assert_eq!(a.max_grant_minutes, 480);
    assert_eq!(a.max_pending_per_key, 3);
    assert_eq!(a.max_requests_per_key_per_hour, 20);
    assert_eq!(a.max_waiters_per_key, 8);
    assert_eq!(a.time_zone, "UTC");
    assert_eq!(a.zone(), chrono_tz::UTC);
    assert!(base_config(UnlockMode::Manual).validate().is_ok());
    assert_eq!(UiConfig::default().public_url, "");
}

#[test]
fn the_approval_section_comes_from_the_file_and_the_environment() {
    let from_file = from_toml(
        r#"
        unlock_mode = "manual"
        [approval]
        wait_secs = 90
        max_waiters_per_key = 2
        time_zone = "America/Chicago"
        [ui]
        public_url = "https://fw.example.com/"
        "#,
    )
    .unwrap();
    assert_eq!(from_file.approval.wait_secs, 90);
    assert_eq!(from_file.approval.max_waiters_per_key, 2);
    assert_eq!(from_file.approval.time_zone, "America/Chicago");
    assert_eq!(from_file.approval.zone(), chrono_tz::America::Chicago);
    assert_eq!(
        from_file.approval.pending_ttl_secs, 600,
        "the rest keeps its default"
    );
    assert_eq!(from_file.ui.public_url, "https://fw.example.com/");
    let from_env = from_env(&[
        ("FERROWARDEN_UNLOCK_MODE", "manual"),
        ("FERROWARDEN_APPROVAL__WAIT_SECS", "5"),
        ("FERROWARDEN_APPROVAL__PENDING_TTL_SECS", "50"),
        ("FERROWARDEN_APPROVAL__MAX_GRANT_MINUTES", "30"),
        ("FERROWARDEN_APPROVAL__MAX_PENDING_PER_KEY", "4"),
        ("FERROWARDEN_APPROVAL__MAX_REQUESTS_PER_KEY_PER_HOUR", "7"),
        ("FERROWARDEN_APPROVAL__TIME_ZONE", "Europe/London"),
        ("FERROWARDEN_UI__PUBLIC_URL", "https://fw.example.com"),
    ])
    .unwrap();
    assert_eq!(from_env.approval.wait_secs, 5);
    assert_eq!(from_env.approval.pending_ttl_secs, 50);
    assert_eq!(from_env.approval.max_grant_minutes, 30);
    assert_eq!(from_env.approval.max_pending_per_key, 4);
    assert_eq!(from_env.approval.max_requests_per_key_per_hour, 7);
    assert_eq!(from_env.approval.time_zone, "Europe/London");
    assert_eq!(from_env.ui.public_url, "https://fw.example.com");
    // An unknown key is not silently accepted as a value.
    let bad = from_toml(
        r#"
        unlock_mode = "manual"
        [approval]
        wait_secs = "soon"
        "#,
    );
    assert!(bad.is_err());
}

#[test]
fn invalid_approval_settings_fail_validation() {
    let check = |f: &dyn Fn(&mut ApprovalConfig)| {
        let mut cfg = base_config(UnlockMode::Manual);
        f(&mut cfg.approval);
        cfg.validate()
    };
    // Every edge that is allowed.
    assert!(check(&|a| {
        a.wait_secs = 1;
        a.pending_ttl_secs = 1;
    })
    .is_ok());
    assert!(check(&|a| {
        a.wait_secs = 300;
        a.pending_ttl_secs = 3600;
    })
    .is_ok());
    assert!(check(&|a| a.pending_ttl_secs = a.wait_secs).is_ok());
    assert!(check(&|a| a.max_grant_minutes = 1).is_ok());
    assert!(check(&|a| a.max_grant_minutes = 10_080).is_ok());
    assert!(check(&|a| a.max_pending_per_key = 50).is_ok());
    assert!(check(&|a| a.max_requests_per_key_per_hour = 1000).is_ok());
    assert!(check(&|a| a.max_waiters_per_key = 100).is_ok());
    // And one step beyond each.
    let msg = |f: &dyn Fn(&mut ApprovalConfig)| check(f).unwrap_err().to_string();
    assert!(msg(&|a| a.wait_secs = 0).contains("approval.wait_secs"));
    assert!(msg(&|a| a.wait_secs = 301).contains("approval.wait_secs"));
    assert!(msg(&|a| a.pending_ttl_secs = a.wait_secs - 1).contains("at least approval.wait_secs"));
    assert!(msg(&|a| a.pending_ttl_secs = 3601).contains("approval.pending_ttl_secs"));
    assert!(msg(&|a| a.max_grant_minutes = 0).contains("approval.max_grant_minutes"));
    assert!(msg(&|a| a.max_grant_minutes = 10_081).contains("approval.max_grant_minutes"));
    assert!(msg(&|a| a.max_pending_per_key = 0).contains("approval.max_pending_per_key"));
    assert!(msg(&|a| a.max_pending_per_key = 51).contains("approval.max_pending_per_key"));
    assert!(msg(&|a| a.max_requests_per_key_per_hour = 0).contains("max_requests_per_key_per_hour"));
    assert!(
        msg(&|a| a.max_requests_per_key_per_hour = 1001).contains("max_requests_per_key_per_hour")
    );
    assert!(msg(&|a| a.max_waiters_per_key = 0).contains("approval.max_waiters_per_key"));
    assert!(msg(&|a| a.max_waiters_per_key = 101).contains("approval.max_waiters_per_key"));
    // The time zone is an IANA name: known names are accepted, anything else
    // stops the start with a message that names the key.
    for ok in ["UTC", "America/Chicago", "Europe/London", "Asia/Kolkata"] {
        assert!(check(&|a| a.time_zone = ok.to_string()).is_ok(), "{ok}");
    }
    for bad in ["", "Chicago", "CST", "America/Nowhere", " UTC", "utc/utc"] {
        let m = msg(&|a| a.time_zone = bad.to_string());
        assert!(
            m.contains("approval.time_zone") && m.contains("IANA"),
            "{bad:?}: {m}"
        );
    }
    // The wait must fit under the open time: raising it past the default open
    // time alone is fine (300 < 600), past it is an error.
    assert!(check(&|a| a.wait_secs = 300).is_ok());
    assert!(msg(&|a| {
        a.wait_secs = 200;
        a.pending_ttl_secs = 199;
    })
    .contains("at least approval.wait_secs"));
}

#[test]
fn the_public_url_is_validated_and_makes_the_approval_link() {
    let check = |url: &str, insecure: bool| {
        let mut cfg = base_config(UnlockMode::Manual);
        cfg.ui.public_url = url.to_string();
        cfg.ui.insecure_http = insecure;
        cfg.validate()
    };
    for ok in [
        "",
        "https://fw.example.com",
        "https://fw.example.com/",
        "https://fw.example.com:8443/base",
        "https://[2001:db8::1]:3001",
    ] {
        assert!(check(ok, false).is_ok(), "{ok}");
    }
    // `http://` only with `ui.insecure_http`.
    assert!(check("http://fw.lan:3001", false).is_err());
    assert!(check("http://fw.lan:3001", true).is_ok());
    for bad in [
        "fw.example.com",
        "/approvals",
        "ftp://fw.example.com",
        "https://",
        "https://u:p@fw.example.com",
        "https://fw.example.com/?x=1",
        "https://fw.example.com/#f",
        "not a url",
    ] {
        assert!(check(bad, true).is_err(), "{bad}");
    }
    // Validated even when the UI is off (the setting is still wrong).
    assert!(check("nope", false).is_err());
    let err = check("http://fw.lan", false).unwrap_err().to_string();
    assert!(
        err.contains("ui.public_url") && err.contains("insecure_http"),
        "{err}"
    );

    let mut ui = UiConfig::default();
    assert_eq!(ui.approval_link("abc", "tok"), None);
    ui.public_url = "https://fw.example.com/".into();
    assert_eq!(
        ui.approval_link("abc", "tok").as_deref(),
        Some("https://fw.example.com/approvals/abc?k=tok")
    );
    ui.public_url = "https://fw.example.com/base".into();
    assert_eq!(
        ui.approval_link("abc", "tok").as_deref(),
        Some("https://fw.example.com/base/approvals/abc?k=tok")
    );
}

#[test]
fn the_approval_category_is_valid_and_on_by_default() {
    let mut cfg = base_config(UnlockMode::Manual);
    cfg.notify.events = vec!["approval".into()];
    assert!(cfg.validate().is_ok());
    assert!(cfg
        .notify
        .categories()
        .contains(crate::notify::Category::Approval));
    cfg.notify.events = vec!["nope".into()];
    assert!(cfg.validate().unwrap_err().to_string().contains("approval"));
    assert!(NotifyConfig::default()
        .categories()
        .contains(crate::notify::Category::Approval));
}

// ── The managed collection ────────────────────────────────────────────────────

fn config_from_env(pairs: &[(&str, &str)]) -> Config {
    let mut env = std::collections::HashMap::new();
    env.insert("FERROWARDEN_UNLOCK_MODE".to_string(), "manual".to_string());
    for (k, v) in pairs {
        env.insert((*k).to_string(), (*v).to_string());
    }
    config::Config::builder()
        .add_source(
            config::Environment::with_prefix("FERROWARDEN")
                .prefix_separator("_")
                .separator("__")
                .ignore_empty(true)
                .source(Some(env)),
        )
        .build()
        .unwrap()
        .try_deserialize()
        .unwrap()
}

#[test]
fn the_managed_collection_is_off_unless_set() {
    assert_eq!(VaultConfig::default().managed.setting(), None);
    assert_eq!(ManagedConfig::default().collection, "");
    let empty: VaultConfig = serde_json::from_str("{}").unwrap();
    assert_eq!(empty.managed.setting(), None);
    // Blank is unset.
    let blank = ManagedConfig {
        collection: "  \t ".to_string(),
    };
    assert_eq!(blank.setting(), None);
}

#[test]
fn the_managed_collection_comes_from_the_file_or_the_environment() {
    let from_file: VaultConfig =
        serde_json::from_str(r#"{"managed":{"collection":" Ferrowarden managed "}}"#).unwrap();
    assert_eq!(from_file.managed.setting(), Some("Ferrowarden managed"));

    let cfg = config_from_env(&[(
        "FERROWARDEN_VAULT__MANAGED__COLLECTION",
        "0f9b3a52-1c1e-4a0e-9d57-1a2b3c4d5e6f",
    )]);
    assert_eq!(
        cfg.vault.managed.setting(),
        Some("0f9b3a52-1c1e-4a0e-9d57-1a2b3c4d5e6f")
    );
    // Unset in the environment: still off.
    assert_eq!(config_from_env(&[]).vault.managed.setting(), None);
}

#[test]
fn the_managed_collection_setting_is_bounded() {
    let check = |collection: &str| {
        let mut cfg = base_config(UnlockMode::Manual);
        cfg.vault.managed.collection = collection.to_string();
        cfg.validate()
    };
    assert!(check("").is_ok());
    assert!(check("Ferrowarden managed").is_ok());
    assert!(check(&"x".repeat(MAX_MANAGED_COLLECTION_CHARS)).is_ok());
    let e = check(&"x".repeat(MAX_MANAGED_COLLECTION_CHARS + 1)).unwrap_err();
    assert!(e.to_string().contains("vault.managed.collection"), "{e}");
    assert!(check("a\u{7}b").is_err());
    assert!(check("a\nb").is_err());
}

#[test]
fn cards_are_off_unless_the_operator_switches_them_on_at_startup() {
    assert!(!VaultConfig::default().allow_cards);
    assert!(
        !serde_json::from_str::<VaultConfig>("{}")
            .unwrap()
            .allow_cards
    );
    let from_file: VaultConfig = serde_json::from_str(r#"{"allow_cards":true}"#).unwrap();
    assert!(from_file.allow_cards);
    // Only a real boolean: no word that could be taken for yes.
    for bad in [r#"{"allow_cards":"yes"}"#, r#"{"allow_cards":1}"#] {
        assert!(serde_json::from_str::<VaultConfig>(bad).is_err(), "{bad}");
    }

    let mut env = std::collections::HashMap::new();
    env.insert("FERROWARDEN_UNLOCK_MODE".to_string(), "manual".to_string());
    let load = |env: &std::collections::HashMap<String, String>| -> Config {
        config::Config::builder()
            .add_source(
                config::Environment::with_prefix("FERROWARDEN")
                    .prefix_separator("_")
                    .separator("__")
                    .ignore_empty(true)
                    .source(Some(env.clone())),
            )
            .build()
            .unwrap()
            .try_deserialize()
            .unwrap()
    };
    assert!(!load(&env).vault.allow_cards, "unset: off");
    env.insert(
        "FERROWARDEN_VAULT__ALLOW_CARDS".to_string(),
        "true".to_string(),
    );
    assert!(load(&env).vault.allow_cards);
    env.insert(
        "FERROWARDEN_VAULT__ALLOW_CARDS".to_string(),
        "false".to_string(),
    );
    assert!(!load(&env).vault.allow_cards);
}

#[test]
fn switching_cards_on_warns_off_says_nothing_and_both_are_valid() {
    let mut cfg = base_config(UnlockMode::Manual);
    assert!(cfg.validate().is_ok());
    assert!(cfg.card_warnings().is_empty(), "off: nothing to say");

    cfg.vault.allow_cards = true;
    assert!(cfg.validate().is_ok(), "on is a valid choice");
    let warnings = cfg.card_warnings();
    assert!(
        warnings[0].contains("Every single use of a card needs a human"),
        "{warnings:?}"
    );
    // No notifier: approvals are only seen in the admin UI.
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("no notifier is configured")
                && w.contains("only be visible in the admin UI")),
        "{warnings:?}"
    );

    // A notifier that announces approvals: no such warning.
    cfg.notify.webhook_url = "https://hooks.example.com/x".to_string();
    let warnings = cfg.card_warnings();
    assert!(
        !warnings.iter().any(|w| w.contains("no notifier")),
        "{warnings:?}"
    );
    assert!(
        !warnings.iter().any(|w| w.contains("leaves out")),
        "{warnings:?}"
    );
    // One that leaves approvals out says so.
    cfg.notify.events = vec!["blocked".to_string()];
    assert!(
        cfg.card_warnings()
            .iter()
            .any(|w| w.contains("leaves out `approval`")),
        "{:?}",
        cfg.card_warnings()
    );
    cfg.notify.events = vec!["approval".to_string()];
    assert!(!cfg.card_warnings().iter().any(|w| w.contains("leaves out")));
    // No admin UI: said too.
    cfg.ui.bind = String::new();
    assert!(cfg
        .card_warnings()
        .iter()
        .any(|w| w.contains("admin UI is off")));
}

// ── [reminders] ───────────────────────────────────────────────────────────────

#[test]
fn reminders_defaults_match_the_documentation() {
    let r = RemindersConfig::default();
    assert!(r.enabled);
    assert_eq!(r.check_at, "09:00");
    assert_eq!(
        r.check_time(),
        chrono::NaiveTime::from_hms_opt(9, 0, 0),
        "09:00 UTC"
    );
    assert!(base_config(UnlockMode::Manual).validate().is_ok());
}

#[test]
fn the_reminders_section_comes_from_the_file_and_the_environment() {
    let from_file = from_toml(
        r#"
        unlock_mode = "manual"
        [reminders]
        enabled = false
        check_at = "06:30"
        "#,
    )
    .unwrap();
    assert!(!from_file.reminders.enabled);
    assert_eq!(from_file.reminders.check_at, "06:30");
    let from_env = from_env(&[
        ("FERROWARDEN_UNLOCK_MODE", "manual"),
        ("FERROWARDEN_REMINDERS__ENABLED", "false"),
        ("FERROWARDEN_REMINDERS__CHECK_AT", "23:59"),
    ])
    .unwrap();
    assert!(!from_env.reminders.enabled);
    assert_eq!(
        from_env.reminders.check_time(),
        chrono::NaiveTime::from_hms_opt(23, 59, 0)
    );
    // The rest keeps its default.
    let only_time = from_toml(
        r#"
        unlock_mode = "manual"
        [reminders]
        check_at = "00:00"
        "#,
    )
    .unwrap();
    assert!(only_time.reminders.enabled);
    assert_eq!(
        only_time.reminders.check_time(),
        chrono::NaiveTime::from_hms_opt(0, 0, 0)
    );
}

#[test]
fn check_at_is_hh_mm_and_anything_else_is_a_startup_error() {
    for (good, h, m) in [
        ("00:00", 0, 0),
        ("09:00", 9, 0),
        ("23:59", 23, 59),
        (" 07:05 ", 7, 5),
    ] {
        let r = RemindersConfig {
            check_at: good.to_string(),
            ..Default::default()
        };
        assert_eq!(
            r.check_time(),
            chrono::NaiveTime::from_hms_opt(h, m, 0),
            "{good:?}"
        );
        assert!(r.validate().is_ok(), "{good:?}");
    }
    for (i, bad) in [
        "",
        "9:00",
        "09:0",
        "24:00",
        "12:60",
        "09-00",
        "0900",
        "09:00:00",
        "9am",
        "noon",
        "09:00 UTC",
        "+9:00",
        "09:6o",
        "٠٩:٠٠",
    ]
    .into_iter()
    .enumerate()
    {
        let mut cfg = base_config(UnlockMode::Manual);
        cfg.reminders.check_at = bad.to_string();
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("reminders.check_at"), "case {i}: {err}");
        assert!(err.contains("HH:MM"), "case {i}: {err}");
    }
}

#[test]
fn a_bad_check_at_stops_the_config_from_loading_even_when_reminders_are_off() {
    // Validated like every other setting, so a typo is found at startup, not
    // the day someone turns the reminders on.
    let mut cfg = base_config(UnlockMode::Manual);
    cfg.reminders.enabled = false;
    cfg.reminders.check_at = "25:00".to_string();
    assert!(cfg.validate().is_err());
}

#[test]
fn the_approver_store_may_not_be_the_key_file() {
    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("agent_keys.json");
    let mut c = base_config(UnlockMode::Manual);
    c.keys_file = Some(keys.clone());
    c.approvers_file = Some(keys.clone());
    assert!(c.validate().is_err());
    // The default name collides when the key file is itself `approvers.json`.
    c.keys_file = Some(dir.path().join("approvers.json"));
    c.approvers_file = None;
    assert!(c.validate().is_err());
    c.approvers_file = Some(dir.path().join("a.json"));
    assert!(c.validate().is_ok());
}

// ── ui.kv_login_mount and ui.kv_require_mfa ────────────────────────────────

fn kv_ui_config() -> Config {
    let mut cfg = base_config(UnlockMode::File);
    cfg.vault.backend = VaultBackend::Kv;
    cfg.vault.kv = KvConfig {
        address: "https://kv.example.test:8200".to_string(),
        role_id_file: "/run/secrets/role_id".to_string(),
        secret_id_file: "/run/secrets/secret_id".to_string(),
        ..Default::default()
    };
    cfg
}

#[test]
fn the_kv_sign_in_defaults_are_the_documented_ones() {
    let ui = UiConfig::default();
    assert_eq!(ui.kv_login_mount, "userpass");
    assert!(ui.kv_require_mfa);
    assert_eq!(ui.kv_login_mount(), "userpass");
    assert!(kv_ui_config().validate().is_ok());
    assert!(base_config(UnlockMode::Manual).validate().is_ok());
}

#[test]
fn the_kv_sign_in_settings_come_from_the_file_and_the_environment() {
    let from_file = from_toml(
        r#"
        unlock_mode = "manual"
        [ui]
        kv_login_mount = "/people/"
        kv_require_mfa = false
        "#,
    )
    .unwrap();
    assert_eq!(from_file.ui.kv_login_mount, "/people/");
    assert_eq!(from_file.ui.kv_login_mount(), "people");
    assert!(!from_file.ui.kv_require_mfa);
    let from_env = from_env(&[
        ("FERROWARDEN_UNLOCK_MODE", "manual"),
        ("FERROWARDEN_UI__KV_LOGIN_MOUNT", "corp/ldap"),
        ("FERROWARDEN_UI__KV_REQUIRE_MFA", "false"),
    ])
    .unwrap();
    assert_eq!(from_env.ui.kv_login_mount(), "corp/ldap");
    assert!(!from_env.ui.kv_require_mfa);
}

#[test]
fn the_login_mount_follows_the_path_rules_of_the_other_kv_settings() {
    for ok in ["userpass", "corp/people", "a.b_c-d", "/userpass/"] {
        let mut cfg = kv_ui_config();
        cfg.ui.kv_login_mount = ok.to_string();
        assert!(cfg.validate().is_ok(), "{ok}");
    }
    for bad in [
        "", "  ", "..", "a/../b", "a//b", "a b", "a%2fb", "a?b", "a#b", r"a\b",
    ] {
        let mut cfg = kv_ui_config();
        cfg.ui.kv_login_mount = bad.to_string();
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("ui.kv_login_mount"), "{bad:?}: {err}");
    }
}

#[test]
fn the_kv_sign_in_settings_are_for_the_kv_backend_only() {
    let mut cfg = base_config(UnlockMode::Manual);
    cfg.ui.kv_login_mount = "people".to_string();
    let err = cfg.validate().unwrap_err().to_string();
    assert!(
        err.contains("ui.kv_login_mount") && err.contains("kv"),
        "{err}"
    );
    let mut cfg = base_config(UnlockMode::Manual);
    cfg.ui.kv_require_mfa = false;
    assert!(cfg.validate().is_err());
}

#[test]
fn switching_the_mfa_requirement_off_is_allowed_with_the_kv_backend() {
    let mut cfg = kv_ui_config();
    cfg.ui.kv_require_mfa = false;
    cfg.ui.bind = "127.0.0.1:3001".to_string();
    assert!(cfg.validate().is_ok());
    let warnings = cfg.ui.validate_kv_login(VaultBackend::Kv).unwrap();
    assert_eq!(warnings.len(), 1);
    assert!(warnings[0].contains("ui.kv_require_mfa"));
    cfg.ui.kv_require_mfa = true;
    assert!(cfg
        .ui
        .validate_kv_login(VaultBackend::Kv)
        .unwrap()
        .is_empty());
}

// ── ui.local_accounts and ui.local_accounts_file ───────────────────────────

#[test]
fn local_accounts_are_off_by_default_and_come_from_the_file_and_the_environment() {
    let ui = UiConfig::default();
    assert!(!ui.local_accounts);
    assert!(ui.local_accounts_file.is_none());
    let from_file = from_toml(
        r#"
        unlock_mode = "manual"
        [ui]
        local_accounts = true
        local_accounts_file = "/data/accounts.json"
        "#,
    )
    .unwrap();
    assert!(from_file.ui.local_accounts);
    assert_eq!(
        from_file.ui.local_accounts_file,
        Some(PathBuf::from("/data/accounts.json"))
    );
    let from_env = from_env(&[
        ("FERROWARDEN_UNLOCK_MODE", "manual"),
        ("FERROWARDEN_UI__LOCAL_ACCOUNTS", "true"),
        ("FERROWARDEN_UI__LOCAL_ACCOUNTS_FILE", "/data/other.json"),
    ])
    .unwrap();
    assert!(from_env.ui.local_accounts);
    assert_eq!(
        from_env.ui.local_accounts_file,
        Some(PathBuf::from("/data/other.json"))
    );
}

#[test]
fn the_local_accounts_store_may_not_be_the_key_file_or_the_approver_store() {
    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("agent_keys.json");
    let mut c = base_config(UnlockMode::Manual);
    c.keys_file = Some(keys.clone());
    // The default is its own file next to the approvers'.
    assert!(c.validate().is_ok());
    c.ui.local_accounts_file = Some(keys.clone());
    let err = c.validate().unwrap_err().to_string();
    assert!(
        err.contains("ui.local_accounts_file") && err.contains("keys_file"),
        "{err}"
    );
    // A path that only resolves to it.
    c.ui.local_accounts_file = Some(dir.path().join("sub").join("..").join("agent_keys.json"));
    std::fs::create_dir(dir.path().join("sub")).unwrap();
    std::fs::write(&keys, "[]").unwrap();
    assert!(c.validate().is_err());
    // The approver store.
    let approvers = dir.path().join("approvers.json");
    c.approvers_file = Some(approvers.clone());
    c.ui.local_accounts_file = Some(approvers);
    let err = c.validate().unwrap_err().to_string();
    assert!(err.contains("approver store"), "{err}");
    c.ui.local_accounts_file = Some(dir.path().join("accounts.json"));
    assert!(c.validate().is_ok());
}

#[test]
fn each_store_command_checks_only_the_pairs_that_hold_its_own_store() {
    let dir = tempfile::tempdir().unwrap();
    let at = |name: &str| dir.path().join(name);
    let mut c = base_config(UnlockMode::Manual);
    c.keys_file = Some(at("agent_keys.json"));
    c.approvers_file = Some(at("approvers.json"));
    c.ui.local_accounts_file = Some(at("accounts.json"));
    for only in [None, Some(Store::Approvers), Some(Store::LocalAccounts)] {
        assert!(c.check_store_paths(only).is_ok(), "{only:?}");
    }

    // The local accounts on the key file: the approver command can still
    // manage its own, separate store.
    c.ui.local_accounts_file = c.keys_file.clone();
    assert!(c.check_store_paths(None).is_err());
    assert!(c.check_store_paths(Some(Store::LocalAccounts)).is_err());
    assert!(c.check_store_paths(Some(Store::Approvers)).is_ok());

    // The approvers on the key file: the account command still works.
    c.ui.local_accounts_file = Some(at("accounts.json"));
    c.approvers_file = c.keys_file.clone();
    assert!(c.check_store_paths(None).is_err());
    assert!(c.check_store_paths(Some(Store::Approvers)).is_err());
    assert!(c.check_store_paths(Some(Store::LocalAccounts)).is_ok());

    // The local accounts on the approver store: neither command writes it.
    c.approvers_file = Some(at("approvers.json"));
    c.ui.local_accounts_file = c.approvers_file.clone();
    for only in [None, Some(Store::Approvers), Some(Store::LocalAccounts)] {
        assert!(c.check_store_paths(only).is_err(), "{only:?}");
    }
    // The keys command writes neither of them, so it still runs.
    assert!(c.check_store_paths(Some(Store::Keys)).is_ok());
}

#[test]
fn no_store_may_be_another_stores_lock() {
    let dir = tempfile::tempdir().unwrap();
    let at = |name: &str| dir.path().join(name);
    let mut c = base_config(UnlockMode::Manual);
    c.keys_file = Some(at("agent_keys.json"));
    c.approvers_file = Some(at("approvers.json"));
    c.ui.local_accounts_file = Some(at("accounts.json"));
    for only in [
        None,
        Some(Store::Keys),
        Some(Store::Approvers),
        Some(Store::LocalAccounts),
    ] {
        assert!(c.check_store_paths(only).is_ok(), "{only:?}");
    }

    // The approver store at the key file's lock: an approver save would
    // replace the file the server holds its lock on.
    c.approvers_file = Some(at("agent_keys.json.lock"));
    let err = c.check_store_paths(None).unwrap_err().to_string();
    assert!(err.contains("the lock of keys_file"), "{err}");
    assert!(c.check_store_paths(Some(Store::Keys)).is_err());
    assert!(c.check_store_paths(Some(Store::Approvers)).is_err());
    assert!(c.check_store_paths(Some(Store::LocalAccounts)).is_ok());
    assert!(c.validate().is_err());

    // The key file at the approver store's lock.
    c.approvers_file = Some(at("approvers.json"));
    c.keys_file = Some(at("approvers.json.lock"));
    assert!(c.check_store_paths(Some(Store::Keys)).is_err());
    assert!(c.check_store_paths(Some(Store::Approvers)).is_err());

    // The local accounts at the key file's lock.
    c.keys_file = Some(at("agent_keys.json"));
    c.ui.local_accounts_file = Some(at("agent_keys.json.lock"));
    assert!(c.check_store_paths(Some(Store::LocalAccounts)).is_err());
    assert!(c.check_store_paths(Some(Store::Keys)).is_err());
    assert!(c.check_store_paths(Some(Store::Approvers)).is_ok());
}

#[test]
fn the_event_file_and_the_files_beside_the_key_file_are_their_own() {
    let dir = tempfile::tempdir().unwrap();
    let at = |name: &str| dir.path().join(name);
    let mut c = base_config(UnlockMode::Manual);
    c.keys_file = Some(at("agent_keys.json"));
    c.events.file = at("events.jsonl").to_string_lossy().into_owned();
    assert!(c.check_store_paths(None).is_ok());

    // The event file at the key file's lock: a rotation would rename the
    // file the server holds its lock on.
    c.events.file = at("agent_keys.json.lock").to_string_lossy().into_owned();
    let err = c.check_store_paths(None).unwrap_err().to_string();
    assert!(err.contains("the lock of keys_file"), "{err}");
    assert!(c.check_store_paths(Some(Store::Keys)).is_err());
    assert!(c.validate().is_err());

    // A rotated copy of the event file on the approver store.
    c.events.file = at("events.jsonl").to_string_lossy().into_owned();
    c.approvers_file = Some(at("events.jsonl.3"));
    let err = c.check_store_paths(None).unwrap_err().to_string();
    assert!(err.contains("copy .3"), "{err}");
    assert!(c.check_store_paths(Some(Store::Approvers)).is_err());
    c.approvers_file = None;

    // The approver store on the reminder state beside the key file.
    c.approvers_file = Some(at("reminders_state.json"));
    assert!(c.check_store_paths(Some(Store::Approvers)).is_err());
}

#[test]
fn the_event_file_retention_stops_at_1000_copies_and_each_is_checked() {
    let dir = tempfile::tempdir().unwrap();
    let at = |name: &str| dir.path().join(name);
    let mut c = base_config(UnlockMode::Manual);
    c.keys_file = Some(at("agent_keys.json"));
    c.events.file = at("events.jsonl").to_string_lossy().into_owned();
    c.events.file_keep = crate::config::MAX_FILE_KEEP;
    assert!(c.check_store_paths(None).is_ok());
    // The last copy is still checked.
    c.approvers_file = Some(at("events.jsonl.1000"));
    let err = c.check_store_paths(None).unwrap_err().to_string();
    assert!(err.contains("copy .1000"), "{err}");
    c.approvers_file = None;

    // One more stops the server at startup...
    c.events.file_keep = crate::config::MAX_FILE_KEEP + 1;
    let err = c.check_store_paths(None).unwrap_err().to_string();
    assert!(err.contains("at most 1000"), "{err}");
    assert!(c.validate().is_err());
    // ...but not a store command, which does not rotate the event file: an
    // operator can still revoke a key or remove an approver.
    for only in [
        Some(Store::Keys),
        Some(Store::Approvers),
        Some(Store::LocalAccounts),
    ] {
        assert!(c.check_store_paths(only).is_ok(), "{only:?}");
    }
    // It still sees a store on a copy within the limit.
    c.approvers_file = Some(at("events.jsonl.7"));
    assert!(c.check_store_paths(Some(Store::Approvers)).is_err());
}

#[test]
fn no_written_file_may_be_inside_another() {
    let dir = tempfile::tempdir().unwrap();
    let at = |name: &str| dir.path().join(name);
    let mut c = base_config(UnlockMode::Manual);
    c.keys_file = Some(at("agent_keys.json"));
    // The approver store below the key file's lock: that path would have
    // to be a directory, and the lock a file.
    c.approvers_file = Some(at("agent_keys.json.lock").join("approvers.json"));
    let err = c.check_store_paths(None).unwrap_err().to_string();
    assert!(err.contains("would be a directory holding"), "{err}");
    assert!(c.check_store_paths(Some(Store::Approvers)).is_err());
    assert!(c.check_store_paths(Some(Store::Keys)).is_err());
    // The other way round: the key file below the approver store.
    c.approvers_file = Some(at("approvers.json"));
    c.keys_file = Some(at("approvers.json").join("agent_keys.json"));
    let err = c.check_store_paths(None).unwrap_err().to_string();
    assert!(err.contains("approvers.json"), "{err}");
    // Files side by side in one directory are fine.
    c.keys_file = Some(at("agent_keys.json"));
    assert!(c.check_store_paths(None).is_ok());
}

/// The written-paths store is registered as a store, as the SSH targets file
/// is: its directory is synced at start and its clash with another store is
/// found.
#[test]
fn the_written_paths_file_is_a_registered_store() {
    let dir = tempfile::tempdir().unwrap();
    let at = |name: &str| dir.path().join(name);
    let mut c = base_config(UnlockMode::Manual);
    c.keys_file = Some(at("agent_keys.json"));
    let files = c.written_files();
    let mine: Vec<_> = files
        .iter()
        .filter(|(_, name, _)| name.contains("written-paths") || name == "ssh.written_file")
        .collect();
    assert_eq!(mine.len(), 2, "the file and its lock");
    assert!(mine.iter().all(|(s, _, _)| *s == Some(Store::SshWritten)));
    // Another store at its place is a clash that names the store.
    c.approvers_file = Some(at("ssh_written.json"));
    assert!(c.check_store_paths(Some(Store::SshWritten)).is_err());
    assert!(c.check_store_paths(Some(Store::Approvers)).is_err());
}

/// A hard link is one file under two names: its path does not show it.
#[cfg(unix)]
#[test]
fn a_hard_link_to_a_written_file_is_the_same_file() {
    let dir = tempfile::tempdir().unwrap();
    let at = |name: &str| dir.path().join(name);
    std::fs::write(at("agent_keys.json"), "{}").unwrap();
    std::fs::hard_link(at("agent_keys.json"), at("events.jsonl")).unwrap();
    let mut c = base_config(UnlockMode::Manual);
    c.keys_file = Some(at("agent_keys.json"));
    c.events.file = at("events.jsonl").to_string_lossy().into_owned();
    let err = c.check_store_paths(None).unwrap_err().to_string();
    assert!(err.contains("is the same file as"), "{err}");
    assert!(c.check_store_paths(Some(Store::Keys)).is_err());
}

#[test]
fn debug_of_the_whole_config_shows_no_secret() {
    let admin = crate::test_values::random_secret();
    let metrics = crate::test_values::random_secret();
    let gotify = crate::test_values::random_secret();
    let ntfy = crate::test_values::random_secret();
    let webhook = crate::test_values::random_secret();
    let client_id = crate::test_values::random_secret();
    let client_secret = crate::test_values::random_secret();

    let mut cfg = base_config(UnlockMode::Manual);
    cfg.admin_key = admin.clone().into();
    cfg.metrics.token = MetricsToken::from_token(&metrics);
    cfg.notify.tokens = NotifyTokens {
        gotify: Some(Zeroizing::new(gotify.clone())),
        ntfy: Some(Zeroizing::new(ntfy.clone())),
        webhook: Some(Zeroizing::new(webhook.clone())),
    };
    cfg.vault.credentials = VaultCredentials {
        client_id: Some(Zeroizing::new(client_id.clone())),
        client_secret: Some(Zeroizing::new(client_secret.clone())),
    };

    let shown = format!("{cfg:?}\n{cfg:#?}");
    for secret in [
        &admin,
        &metrics,
        &gotify,
        &ntfy,
        &webhook,
        &client_id,
        &client_secret,
    ] {
        assert!(!shown.contains(secret.as_str()), "a secret was printed");
    }
    // The values are still there for the code that needs them.
    assert!(cfg.admin_key.as_str() == admin);
    assert!(shown.contains("[redacted]"));
}

#[test]
fn only_a_digest_of_the_metrics_token_is_held() {
    use sha2::{Digest, Sha384};
    let token = crate::test_values::random_secret();
    let held = MetricsToken::from_token(&token);
    let digest: [u8; 48] = Sha384::digest(token.as_bytes()).into();
    assert!(held.digest() == Some(digest));
    // A presented token is compared by digest, in constant time.
    assert!(crate::metrics::server::token_matches(&digest, &token));
    let other = crate::test_values::random_secret();
    assert!(!crate::metrics::server::token_matches(&digest, &other));
    // Nothing of the plaintext is in the struct's memory image or its Debug.
    assert!(!format!("{held:?}").contains(token.as_str()));
    assert!(!held
        .0
        .as_ref()
        .unwrap()
        .windows(token.len())
        .any(|w| w == token.as_bytes()));
}

#[test]
fn the_admin_key_cannot_be_set_in_the_config_file() {
    let from_file = crate::test_values::random_secret();
    let err = from_toml(&format!(
        "unlock_mode = \"manual\"\nadmin_key = \"{from_file}\"\n"
    ))
    .unwrap_err();
    assert!(err.contains("unknown field `admin_key`"), "{err}");
    assert!(!err.contains(&from_file), "the value is in the message");
}

#[test]
fn a_listener_on_port_zero_is_refused() {
    for (field, set) in [
        (
            "bind_addr",
            (|c: &mut Config| c.bind_addr = "127.0.0.1:0".into()) as fn(&mut Config),
        ),
        ("ui.bind", |c: &mut Config| c.ui.bind = "127.0.0.1:0".into()),
        ("metrics.bind", |c: &mut Config| {
            c.metrics.bind = "127.0.0.1:0".into()
        }),
    ] {
        let mut cfg = base_config(UnlockMode::Manual);
        set(&mut cfg);
        let err = cfg.validate().unwrap_err().to_string();
        assert!(
            err.contains(field) && err.contains("port other than 0"),
            "{field}: {err}"
        );
    }
}

/// The Vaultwarden and KV address checks rely on this: under the WHATWG URL
/// rules that `url` follows, an `http` or `https` URL without a host does not
/// parse, so a parsed one always has a host and needs no separate check.
#[test]
fn http_urls_always_have_a_host() {
    for raw in [
        "https://",
        "https:///",
        "https:///path",
        "https://:443",
        "https://?q",
        "https://#f",
        "https://user@",
        "http://",
        "http:///x",
        "https:/x",
        "https:x",
    ] {
        if let Ok(url) = reqwest::Url::parse(raw) {
            assert!(
                url.host_str().is_some_and(|h| !h.is_empty()),
                "{raw:?} parsed without a host"
            );
        }
    }
}

#[test]
fn zero_limits_are_refused_by_name() {
    type Tweak = fn(&mut Config);
    let tweaks: [(&str, Tweak); 5] = [
        ("max_response_bytes", |c| c.max_response_bytes = 0),
        ("forward_timeout_secs", |c| c.forward_timeout_secs = 0),
        ("rate_limit", |c| c.agent_rate_limit_per_minute = 0),
        ("rate_limit", |c| c.admin_rate_limit_per_minute = 0),
        ("rate_limit", |c| c.admin_rate_limit_burst = 0),
    ];
    for (name, tweak) in tweaks {
        let mut cfg = base_config(UnlockMode::Manual);
        tweak(&mut cfg);
        let message = cfg.validate().unwrap_err().to_string();
        assert!(message.contains(name), "{name}: {message}");
    }
}

#[test]
fn an_invalid_kv_login_mount_falls_back_to_the_default_mount() {
    let ui = UiConfig {
        kv_login_mount: "../escape".to_string(),
        ..Default::default()
    };
    assert_eq!(ui.kv_login_mount(), DEFAULT_KV_LOGIN_MOUNT);
}

// ── [crypto] ──────────────────────────────────────────────────────────────────

use crate::tls::Profile;

const MANUAL: &str = "unlock_mode = \"manual\"\n";

#[test]
fn every_class_is_compatible_unless_the_crypto_section_says_otherwise() {
    let c = from_toml(MANUAL).unwrap().crypto;
    for profile in [
        c.listeners(),
        c.vault(),
        c.forward(),
        c.notify(),
        c.syslog(),
        c.ssh(),
    ] {
        assert_eq!(profile, Profile::Compatible);
    }
    assert_eq!(c, CryptoConfig::default());
}

#[test]
fn the_crypto_profile_applies_to_every_class() {
    let c = from_toml(&format!("{MANUAL}[crypto]\nprofile = \"cnsa2\"\n"))
        .unwrap()
        .crypto;
    for profile in [
        c.listeners(),
        c.vault(),
        c.forward(),
        c.notify(),
        c.syslog(),
        c.ssh(),
    ] {
        assert_eq!(profile, Profile::Cnsa2);
    }
    // The same from the environment.
    let c = from_env(&[
        ("FERROWARDEN_UNLOCK_MODE", "manual"),
        ("FERROWARDEN_CRYPTO__PROFILE", "cnsa1"),
    ])
    .unwrap()
    .crypto;
    assert_eq!(c.listeners(), Profile::Cnsa1);
    assert_eq!(c.forward(), Profile::Cnsa1);
    assert_eq!(c.ssh(), Profile::Cnsa1);
    // A class of its own, from the environment too.
    let c = from_env(&[
        ("FERROWARDEN_UNLOCK_MODE", "manual"),
        ("FERROWARDEN_CRYPTO__PROFILE", "cnsa1"),
        ("FERROWARDEN_CRYPTO__SSH", "cnsa2"),
    ])
    .unwrap()
    .crypto;
    assert_eq!(c.ssh(), Profile::Cnsa2);
    assert_eq!(c.forward(), Profile::Cnsa1);
    // Empty, as `"${FERROWARDEN_CRYPTO__SSH:-}"` in a Compose file gives when
    // `.env` does not set it (docs/operations.md): the class follows the
    // profile.
    let c = from_env(&[
        ("FERROWARDEN_UNLOCK_MODE", "manual"),
        ("FERROWARDEN_CRYPTO__PROFILE", "cnsa1"),
        ("FERROWARDEN_CRYPTO__SSH", ""),
    ])
    .unwrap()
    .crypto;
    assert_eq!(c.ssh(), Profile::Cnsa1);
}

#[test]
fn a_class_override_wins_over_the_profile_for_that_class_only() {
    let c = from_toml(&format!(
        "{MANUAL}[crypto]\nprofile = \"cnsa2\"\nforward = \"compatible\"\nvault = \"cnsa1\"\n"
    ))
    .unwrap()
    .crypto;
    assert_eq!(c.forward(), Profile::Compatible);
    assert_eq!(c.vault(), Profile::Cnsa1);
    assert_eq!(c.listeners(), Profile::Cnsa2);
    assert_eq!(c.notify(), Profile::Cnsa2);
    assert_eq!(c.syslog(), Profile::Cnsa2);
    assert_eq!(c.ssh(), Profile::Cnsa2);

    // An override without a profile leaves the other classes compatible.
    let c = from_toml(&format!("{MANUAL}[crypto]\nlisteners = \"cnsa2\"\n"))
        .unwrap()
        .crypto;
    assert_eq!(c.listeners(), Profile::Cnsa2);
    assert_eq!(c.vault(), Profile::Compatible);

    // The SSH class follows `profile`, or is set on its own.
    let c = from_toml(&format!("{MANUAL}[crypto]\nssh = \"cnsa1\"\n"))
        .unwrap()
        .crypto;
    assert_eq!(c.ssh(), Profile::Cnsa1);
    assert_eq!(c.forward(), Profile::Compatible);
}

#[test]
fn an_unknown_crypto_key_or_profile_name_is_an_error() {
    let err = from_toml(&format!("{MANUAL}[crypto]\nprofil = \"cnsa2\"\n")).unwrap_err();
    assert!(err.contains("profil"), "{err}");
    let err = from_toml(&format!("{MANUAL}[crypto]\nsyslogg = \"cnsa2\"\n")).unwrap_err();
    assert!(err.contains("syslogg"), "{err}");
    let err = from_toml(&format!("{MANUAL}[crypto]\nssh = \"fips\"\n")).unwrap_err();
    assert!(
        err.contains("unknown variant") || err.contains("ssh"),
        "{err}"
    );
    for bad in ["CNSA2", "cnsa3", "", "fips"] {
        let err = from_toml(&format!("{MANUAL}[crypto]\nprofile = \"{bad}\"\n")).unwrap_err();
        assert!(
            err.contains("unknown variant") || err.contains("profile"),
            "{bad}: {err}"
        );
        let err = from_toml(&format!("{MANUAL}[crypto]\nforward = \"{bad}\"\n")).unwrap_err();
        assert!(
            err.contains("unknown variant") || err.contains("forward"),
            "{bad}: {err}"
        );
    }
}

// ── [ssh] ─────────────────────────────────────────────────────────────────────

/// A public key line made at run time.
fn ssh_pin(algorithm: russh::keys::Algorithm) -> String {
    russh::keys::PrivateKey::random(&mut rand::rng(), algorithm)
        .unwrap()
        .public_key()
        .to_openssh()
        .unwrap()
}

fn ssh_target_toml(name: &str, host: &str, user: &str, pin: &str, extra: &str) -> String {
    format!(
        "\n[[ssh.targets]]\nname = \"{name}\"\nhost = \"{host}\"\nuser = \"{user}\"\nkey = \"docker1_ssh\"\nhost_keys = [\"{pin} operator@laptop\"]\n{extra}"
    )
}

#[test]
fn there_are_no_ssh_targets_and_the_file_has_no_setting_unless_the_configuration_says_so() {
    let c = from_toml(MANUAL).unwrap();
    assert_eq!(c.ssh, SshConfig::default());
    assert!(c.ssh.targets.is_empty());
    assert_eq!(c.ssh.targets_file, None);
}

#[test]
fn ssh_targets_are_read_from_the_configuration_file() {
    let ed = ssh_pin(russh::keys::Algorithm::Ed25519);
    let toml = format!(
        "{MANUAL}[ssh]\ntargets_file = \"/data/t.json\"\n{}{}",
        ssh_target_toml("docker1-ro", "docker1.lab", "agent-ro", &ed, ""),
        ssh_target_toml(
            "docker1-rw",
            "docker1.lab",
            "agent-rw",
            &ed,
            "port = 2222\nprofile = \"cnsa1\"\n"
        ),
    );
    let c = from_toml(&toml).unwrap();
    assert_eq!(c.ssh.targets_file, Some(PathBuf::from("/data/t.json")));
    assert_eq!(c.ssh.targets.len(), 2);
    assert_eq!(c.ssh.targets[0].name, "docker1-ro");
    assert_eq!(c.ssh.targets[0].port, 22, "the default port");
    assert_eq!(c.ssh.targets[0].profile, None);
    assert_eq!(c.ssh.targets[1].port, 2222);
    assert_eq!(c.ssh.targets[1].profile, Some(Profile::Cnsa1));
    assert_eq!(
        c.ssh.targets[1].host_keys,
        vec![format!("{ed} operator@laptop")]
    );
}

#[test]
fn ssh_target_rules_and_protected_paths_are_read_from_the_configuration_file() {
    let ed = ssh_pin(russh::keys::Algorithm::Ed25519);
    let extra = concat!(
        "protected_paths = [\"/opt/stacks/*/.env\", \"/srv/**/secrets\"]
",
        "[[ssh.targets.rules]]
allow = \"ls **\"
kind = \"read\"
reads = [\"/srv\"]
",
        "[[ssh.targets.rules]]
allow = \"tee /var/log/x\"
stdin = true
",
    );
    let toml = format!(
        "{MANUAL}{}{}",
        ssh_target_toml("t1", "t1.lab", "agent", &ed, extra),
        ssh_target_toml("t2", "t2.lab", "agent", &ed, ""),
    );
    let c = from_toml(&toml).unwrap();
    let t = &c.ssh.targets[0];
    assert_eq!(t.rules.len(), 2);
    assert_eq!(t.rules[0].allow, "ls **");
    assert_eq!(t.rules[0].kind, Some(crate::ssh::rules::Kind::Read));
    assert!(!t.rules[0].stdin);
    assert_eq!(
        t.rules[1].kind, None,
        "left out: a write, decided when compiled"
    );
    assert!(t.rules[1].stdin);
    assert_eq!(t.protected_paths, ["/opt/stacks/*/.env", "/srv/**/secrets"]);
    // The second target has none, and the rules did not leak into it.
    assert!(c.ssh.targets[1].rules.is_empty() && c.ssh.targets[1].protected_paths.is_empty());

    for (bad, why) in [
        (
            "[[ssh.targets.rules]]
allow = \"ls\"
colour = \"x\"
",
            "colour",
        ),
        (
            "[[ssh.targets.rules]]
allow = \"ls\"
kind = \"admin\"
",
            "admin",
        ),
        (
            "[[ssh.targets.rules]]
kind = \"read\"
",
            "allow",
        ),
    ] {
        let toml = format!(
            "{MANUAL}{}",
            ssh_target_toml("t", "t.lab", "agent", &ed, bad)
        );
        let err = from_toml(&toml).unwrap_err();
        assert!(err.contains(why), "{why}: {err}");
    }
}

#[test]
fn ssh_target_profiles_are_read_from_the_configuration_file() {
    let ed = ssh_pin(russh::keys::Algorithm::Ed25519);
    // Tables under the target, and inline tables: the same thing.
    let extra = concat!(
        "[[ssh.targets.rules]]\nallow = \"terraform plan\"\nkind = \"read\"\nprofile = \"tf-read\"\n",
        "[ssh.targets.profiles.tf-read]\n",
        "cwd = \"/srv/iac/sgc\"\n",
        "env = { VAULT_TOKEN = \"{{vault:vault_ro}}\", TF_IN_AUTOMATION = \"1\" }\n",
        "[ssh.targets.profiles.tf-read.pin_env]\n",
        "set = { TF_LOG = \"\" }\n",
        "unset = [\"ANSIBLE_DEBUG\"]\n",
        "[ssh.targets.profiles.bare]\n",
    );
    let toml = format!(
        "{MANUAL}{}{}",
        ssh_target_toml("t1", "t1.lab", "agent", &ed, extra),
        ssh_target_toml("t2", "t2.lab", "agent", &ed, ""),
    );
    let c = from_toml(&toml).unwrap();
    let t = &c.ssh.targets[0];
    assert_eq!(t.rules[0].profile.as_deref(), Some("tf-read"));
    assert_eq!(t.profiles.len(), 2);
    let p = &t.profiles["tf-read"];
    assert_eq!(p.cwd.as_deref(), Some("/srv/iac/sgc"));
    // Variable names keep their case (they are case sensitive on the target).
    assert_eq!(p.env["VAULT_TOKEN"], "{{vault:vault_ro}}");
    assert_eq!(p.env["TF_IN_AUTOMATION"], "1");
    assert_eq!(p.pin_env.set["TF_LOG"], "");
    assert_eq!(p.pin_env.unset, ["ANSIBLE_DEBUG"]);
    assert_eq!(t.profiles["bare"], Default::default());
    // The second target has none, and nothing leaked into it.
    assert!(c.ssh.targets[1].profiles.is_empty());

    for (bad, why) in [
        ("[ssh.targets.profiles.p]\ncolour = \"x\"\n", "colour"),
        ("[ssh.targets.profiles.p]\ncwd = [\"x\"]\n", "cwd"),
        ("[ssh.targets.profiles.p.pin_env]\nx = 1\n", "x"),
        ("[ssh.targets.profiles.p]\nenv = \"x\"\n", "env"),
    ] {
        let toml = format!(
            "{MANUAL}{}",
            ssh_target_toml("t", "t.lab", "agent", &ed, bad)
        );
        let err = from_toml(&toml).unwrap_err();
        assert!(err.contains(why), "{why}: {err}");
    }
}

#[test]
fn startup_refuses_a_profile_that_fails_its_checks_and_names_it() {
    let ed = ssh_pin(russh::keys::Algorithm::Ed25519);
    let dir = tempfile::tempdir().unwrap();
    for (extra, why) in [
        (
            "[ssh.targets.profiles.p]\nenv = { \"1BAD\" = \"/x\" }\n",
            "profile p of target t",
        ),
        (
            "[ssh.targets.profiles.p]\ncwd = \"relative\"\n",
            "cwd must be an absolute path",
        ),
        (
            "[[ssh.targets.rules]]\nallow = \"ls\"\nprofile = \"nope\"\n",
            "rules[0]: profile nope is not a profile of target t",
        ),
    ] {
        std::fs::write(
            dir.path().join("ferrowarden.toml"),
            ssh_target_toml("t", "t.lab", "agent", &ed, extra),
        )
        .unwrap();
        let mut vars = isolated_base_vars();
        vars.push(("FERROWARDEN_ADMIN_KEY", crate::test_values::random_secret()));
        let err = load_isolated(dir.path(), &vars).unwrap_err().to_string();
        assert!(
            err.contains("ssh.targets[0]") && err.contains(why),
            "{why}: {err}"
        );
    }
}

#[test]
fn startup_refuses_a_rule_the_hard_coded_list_forbids_and_names_it() {
    let ed = ssh_pin(russh::keys::Algorithm::Ed25519);
    let dir = tempfile::tempdir().unwrap();
    for (extra, why) in [
        (
            "[[ssh.targets.rules]]
allow = \"ls\"
[[ssh.targets.rules]]
allow = \"ls; id\"
",
            "rules[1]",
        ),
        (
            "protected_paths = [\"relative\"]
",
            "protected_paths[0]",
        ),
    ] {
        let toml = format!(
            "{}{}",
            "",
            ssh_target_toml("t", "t.lab", "agent", &ed, extra)
        );
        std::fs::write(dir.path().join("ferrowarden.toml"), toml).unwrap();
        let mut vars = isolated_base_vars();
        vars.push(("FERROWARDEN_ADMIN_KEY", crate::test_values::random_secret()));
        let err = load_isolated(dir.path(), &vars).unwrap_err().to_string();
        assert!(
            err.contains("ssh.targets[0]") && err.contains(why),
            "{why}: {err}"
        );
    }
}

#[test]
fn startup_accepts_a_rule_or_profile_a_fixed_list_refuses_and_loads_the_target_disabled() {
    let ed = ssh_pin(russh::keys::Algorithm::Ed25519);
    let dir = tempfile::tempdir().unwrap();
    for extra in [
        "[[ssh.targets.rules]]
allow = \"sudo ls\"
",
        "[[ssh.targets.rules]]
allow = \"docker run --volumes-from ferrowarden **\"
",
        "[ssh.targets.profiles.p]
env = { LD_PRELOAD = \"/x\" }
",
    ] {
        std::fs::write(
            dir.path().join("ferrowarden.toml"),
            ssh_target_toml("t", "t.lab", "agent", &ed, extra),
        )
        .unwrap();
        let mut vars = isolated_base_vars();
        vars.push(("FERROWARDEN_ADMIN_KEY", crate::test_values::random_secret()));
        let config = load_isolated(dir.path(), &vars).unwrap_or_else(|e| panic!("{extra}: {e}"));
        let seeds =
            crate::ssh::targets::check_seeds(&config.ssh.targets, config.crypto.ssh()).unwrap();
        assert!(seeds[0].disabled.is_some(), "{extra}");
    }
}

#[test]
fn an_unknown_ssh_key_or_target_field_is_an_error() {
    let ed = ssh_pin(russh::keys::Algorithm::Ed25519);
    let err = from_toml(&format!("{MANUAL}[ssh]\ntarget_file = \"x\"\n")).unwrap_err();
    assert!(err.contains("target_file"), "{err}");
    let toml = format!(
        "{MANUAL}{}",
        ssh_target_toml("t", "t.lab", "agent", &ed, "colour = \"red\"\n")
    );
    let err = from_toml(&toml).unwrap_err();
    assert!(err.contains("colour"), "{err}");
    let toml = format!(
        "{MANUAL}{}",
        ssh_target_toml("t", "t.lab", "agent", &ed, "profile = \"fips\"\n")
    );
    assert!(from_toml(&toml).is_err());
}

#[test]
fn the_ssh_targets_file_moves_with_its_environment_variable() {
    let c = from_env(&[
        ("FERROWARDEN_UNLOCK_MODE", "manual"),
        ("FERROWARDEN_SSH__TARGETS_FILE", "/data/elsewhere.json"),
    ])
    .unwrap();
    assert_eq!(
        c.ssh.targets_file,
        Some(PathBuf::from("/data/elsewhere.json"))
    );
}

#[test]
fn startup_checks_the_targets_of_the_configuration_file() {
    let ed = ssh_pin(russh::keys::Algorithm::Ed25519);
    let p384 = ssh_pin(russh::keys::Algorithm::Ecdsa {
        curve: russh::keys::EcdsaCurve::NistP384,
    });
    let dir = tempfile::tempdir().unwrap();
    let load = |toml: String| -> FerroResult<Config> {
        std::fs::write(dir.path().join("ferrowarden.toml"), toml).unwrap();
        let mut vars = isolated_base_vars();
        vars.push(("FERROWARDEN_ADMIN_KEY", crate::test_values::random_secret()));
        load_isolated(dir.path(), &vars)
    };

    // A good one loads.
    let good = ssh_target_toml("t", "t.lab", "agent", &ed, "");
    let c = load(good.clone()).unwrap();
    assert_eq!(c.ssh.targets.len(), 1);

    // Each refusal of the API stops the start, and the message names the entry.
    for (toml, why) in [
        (ssh_target_toml("t", "t.lab", "root", &ed, ""), "root"),
        (ssh_target_toml("t", "bad host", "agent", &ed, ""), "host"),
        (
            ssh_target_toml("t", "t.lab", "agent", "junk", ""),
            "host_keys[0]",
        ),
        (
            ssh_target_toml("t", "t.lab", "agent", &ed, "profile = \"cnsa1\"\n"),
            "cnsa1",
        ),
        (
            format!("{good}{}", ssh_target_toml("T", "u.lab", "agent", &ed, "")),
            "exists already",
        ),
        (
            format!("{good}{}", ssh_target_toml("u", "T.lab", "agent", &ed, "")),
            "one target",
        ),
    ] {
        let err = load(toml).unwrap_err().to_string();
        assert!(
            err.contains("ssh.targets[") && err.contains(why),
            "{why}: {err}"
        );
    }

    // The class applies: under cnsa2 an Ed25519 pin is refused and a P-384
    // one is too; raising the target's profile above the class is fine.
    let err = load(format!("[crypto]\nssh = \"cnsa1\"\n{good}"))
        .unwrap_err()
        .to_string();
    assert!(err.contains("cnsa1") && err.contains("SHA256:"), "{err}");
    assert!(load(format!(
        "[crypto]\nssh = \"cnsa1\"\n{}",
        ssh_target_toml("t", "t.lab", "agent", &p384, "")
    ))
    .is_ok());
    let err = load(format!(
        "[crypto]\nssh = \"cnsa1\"\n{}",
        ssh_target_toml("t", "t.lab", "agent", &p384, "profile = \"compatible\"\n")
    ))
    .unwrap_err()
    .to_string();
    assert!(err.contains("lower"), "{err}");
}

#[test]
fn the_ssh_targets_file_is_its_own_file() {
    let dir = tempfile::tempdir().unwrap();
    let at = |name: &str| dir.path().join(name);
    let mut c = base_config(UnlockMode::Manual);
    c.keys_file = Some(at("agent_keys.json"));
    // By default beside the key file, and not in the way of anything.
    assert!(c.check_store_paths(None).is_ok());
    assert_eq!(
        crate::ssh::targets::store_path(c.ssh.targets_file.as_deref(), c.keys_file.as_deref()),
        Some(at("ssh_targets.json"))
    );
    for (name, other) in [
        ("keys_file", at("agent_keys.json")),
        ("the lock of keys_file", at("agent_keys.json.lock")),
        ("the approver store", at("approvers.json")),
        ("the lock of the approver store", at("approvers.json.lock")),
        ("the reminder state", at("reminders_state.json")),
        ("events.file", at("events.jsonl")),
    ] {
        let mut c = base_config(UnlockMode::Manual);
        c.keys_file = Some(at("agent_keys.json"));
        c.events.file = at("events.jsonl").to_string_lossy().into_owned();
        c.ssh.targets_file = Some(other);
        let err = c.check_store_paths(None).unwrap_err().to_string();
        assert!(
            (err.contains("ssh.targets_file") || err.contains("SSH targets file"))
                && err.contains(name),
            "{name}: {err}"
        );
    }
    // And the other way round: a store set on the default of the targets file.
    let mut c = base_config(UnlockMode::Manual);
    c.keys_file = Some(at("agent_keys.json"));
    c.approvers_file = Some(at("ssh_targets.json"));
    let err = c.check_store_paths(None).unwrap_err().to_string();
    assert!(
        err.contains("ssh.targets_file") || err.contains("SSH targets file"),
        "{err}"
    );
    // Without a key file and a setting there is no file (memory only).
    let c = base_config(UnlockMode::Manual);
    assert_eq!(
        crate::ssh::targets::store_path(c.ssh.targets_file.as_deref(), c.keys_file.as_deref()),
        None
    );
}

/// A store directory the process can write but not read would let every save
/// through without the directory sync that makes it last: it stops the start.
#[cfg(unix)]
#[test]
fn a_store_directory_that_cannot_be_read_stops_the_start() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let place = dir.path().join("keys");
    std::fs::create_dir(&place).unwrap();
    let mut c = base_config(UnlockMode::Manual);
    c.keys_file = Some(place.join("agent_keys.json"));
    assert!(c.check_store_dirs_syncable().is_ok());
    std::fs::set_permissions(&place, std::fs::Permissions::from_mode(0o300)).unwrap();
    let refused = c.check_store_dirs_syncable();
    std::fs::set_permissions(&place, std::fs::Permissions::from_mode(0o700)).unwrap();
    // As root the directory opens anyway, and there is nothing to refuse.
    if unsafe { libc::geteuid() } != 0 {
        let e = refused.unwrap_err().to_string();
        assert!(e.contains("read access"), "{e}");
    }
    // A directory that is not there yet is made at the first save.
    c.keys_file = Some(dir.path().join("later").join("agent_keys.json"));
    assert!(c.check_store_dirs_syncable().is_ok());
}

/// The local accounts store's directory is checked only when the start uses
/// that store: with local sign-in off, a file of it left in place asks
/// nothing of the start.
#[cfg(unix)]
#[test]
fn an_unused_local_accounts_directory_does_not_stop_the_start() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let place = dir.path().join("accounts");
    std::fs::create_dir(&place).unwrap();
    let mut c = base_config(UnlockMode::Manual);
    c.ui.local_accounts_file = Some(place.join("ui_accounts.json"));
    c.ui.bind = "127.0.0.1:0".to_string();
    std::fs::set_permissions(&place, std::fs::Permissions::from_mode(0o300)).unwrap();
    // Root, or a process with CAP_DAC_OVERRIDE, opens it anyway: then there
    // is nothing to refuse, and nothing to test.
    let opens = std::fs::File::open(&place).is_ok();
    c.ui.local_accounts = false;
    let off = c.check_store_dirs_syncable();
    c.ui.local_accounts = true;
    let on = c.check_store_dirs_syncable();
    std::fs::set_permissions(&place, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(off.is_ok(), "{off:?}");
    if !opens {
        let e = on.unwrap_err().to_string();
        assert!(e.contains("read access"), "{e}");
    }
}

#[test]
fn nothing_else_may_be_written_in_the_audit_journal_directory() {
    let dir = tempfile::tempdir().unwrap();
    let at = |name: &str| dir.path().join(name);
    let mut c = base_config(UnlockMode::Manual);
    c.keys_file = Some(at("agent_keys.json"));
    c.events.file = at("events.jsonl").to_string_lossy().into_owned();
    assert!(c.check_store_paths(None).is_ok());

    // The event file at the journal's lock, or at a segment's name: a
    // rotation would move the journal's own file away.
    for name in [
        "audit/journal.lock",
        "audit/segment-00000000000000000000.jsonl",
    ] {
        c.events.file = at(name).to_string_lossy().into_owned();
        let err = c.check_store_paths(None).unwrap_err().to_string();
        assert!(err.contains("the audit journal directory"), "{err}");
    }

    // A journal directory set elsewhere frees the default one.
    c.audit.journal_dir = Some(at("journal"));
    assert!(c.check_store_paths(None).is_ok());
}

/// A valid archive configuration on top of `base_config` (which has no
/// `keys_file`): the journal directory is set so the archive has a journal.
fn archive_config() -> Config {
    let mut c = base_config(UnlockMode::Manual);
    c.audit.journal_dir = Some("/data/audit".into());
    c.audit.s3 = ArchiveConfig {
        endpoint: "https://s3.example.test:9000".to_string(),
        bucket: "ferrowarden-audit".to_string(),
        recipients_file: Some("/run/recipients.txt".into()),
        ..ArchiveConfig::default()
    };
    c
}

#[test]
fn the_archive_is_off_by_default_and_a_valid_one_passes() {
    let c = base_config(UnlockMode::Manual);
    assert!(!c.audit.s3.enabled());
    assert!(c.validate().is_ok());
    let c = archive_config();
    assert!(c.audit.s3.enabled());
    assert!(c.validate().is_ok(), "{:?}", c.validate().unwrap_err());
    // The defaults: a locked archive, every five minutes, 90 days.
    assert!(c.audit.s3.object_lock && c.audit.s3.path_style);
    assert_eq!(
        (c.audit.s3.upload_interval_secs, c.audit.s3.retention_days),
        (300, 90)
    );
}

#[test]
fn an_archive_setting_out_of_bounds_is_refused_by_name() {
    type Change = Box<dyn Fn(&mut ArchiveConfig)>;
    let cases: Vec<(Change, &str)> = vec![
        (
            Box::new(|a| a.endpoint = "http://s3.example.test".into()),
            "must be https",
        ),
        (
            Box::new(|a| a.endpoint = "https://s3.example.test/bucket".into()),
            "without a path",
        ),
        (
            Box::new(|a| a.endpoint = "https://user:pw@s3.example.test".into()),
            "must not hold credentials",
        ),
        (
            Box::new(|a| a.endpoint = "not a url".into()),
            "is not a URL",
        ),
        (Box::new(|a| a.bucket = "Audit".into()), "bucket"),
        (Box::new(|a| a.bucket = "ab".into()), "bucket"),
        (Box::new(|a| a.bucket = "-audit".into()), "bucket"),
        (Box::new(|a| a.prefix = "/abs/".into()), "prefix"),
        (Box::new(|a| a.prefix = "a/../b/".into()), "prefix"),
        (Box::new(|a| a.prefix = "a b/".into()), "prefix"),
        (Box::new(|a| a.region = "us east".into()), "region"),
        (Box::new(|a| a.recipients_file = None), "recipients_file"),
        (
            Box::new(|a| a.upload_interval_secs = 9),
            "upload_interval_secs",
        ),
        (
            Box::new(|a| a.upload_interval_secs = 86_401),
            "upload_interval_secs",
        ),
        (Box::new(|a| a.retention_days = 0), "retention_days"),
        (Box::new(|a| a.retention_days = 36_501), "retention_days"),
    ];
    for (change, want) in cases {
        let mut c = archive_config();
        change(&mut c.audit.s3);
        let err = c.validate().unwrap_err().to_string();
        assert!(err.contains(want), "{want}: {err}");
    }
}

#[test]
fn an_archive_with_no_journal_to_archive_is_refused() {
    let mut c = archive_config();
    c.audit.journal_dir = None;
    c.keys_file = None;
    let err = c.validate().unwrap_err().to_string();
    assert!(err.contains("no audit journal"), "{err}");
}

#[test]
fn the_archive_credentials_come_from_the_environment_only_when_it_is_on() {
    let get_none = |_: &str| None;
    let read_none = |_: &std::path::Path| Err(std::io::Error::other("no file"));
    // Off: nothing is asked for, and a credential that is there anyway is
    // an error that names the variable.
    let mut off = ArchiveConfig::default();
    off.load_credentials(get_none, read_none).unwrap();
    assert!(off.credentials.is_none());
    for name in [
        "FERROWARDEN_AUDIT_S3_ACCESS_KEY_ID",
        "FERROWARDEN_AUDIT_S3_SECRET_ACCESS_KEY_FILE",
    ] {
        let value = crate::test_values::random_secret();
        let err = off
            .load_credentials(|n| (n == name).then(|| value.clone()), read_none)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains(name) && err.contains("audit.s3.endpoint"),
            "{err}"
        );
        assert!(!err.contains(&value), "the value is in the message");
    }

    // On without them: refused, naming the variables.
    let mut on = archive_config().audit.s3;
    let err = on
        .load_credentials(get_none, read_none)
        .unwrap_err()
        .to_string();
    assert!(err.contains("FERROWARDEN_AUDIT_S3_ACCESS_KEY_ID"), "{err}");

    let secret = crate::test_values::random_secret();
    let id = crate::test_values::random_secret();
    let vars: HashMap<String, String> = [
        ("FERROWARDEN_AUDIT_S3_ACCESS_KEY_ID".to_string(), id.clone()),
        (
            "FERROWARDEN_AUDIT_S3_SECRET_ACCESS_KEY".to_string(),
            secret.clone(),
        ),
    ]
    .into();
    on.load_credentials(|n| vars.get(n).cloned(), read_none)
        .unwrap();
    let c = on.credentials.as_ref().unwrap();
    assert!(c.access_key_id == id && c.secret_access_key.as_str() == secret);
    // The secret never shows in the configuration's debug output.
    assert!(!format!("{on:?}").contains(secret.as_str()));

    // A value with a space is refused.
    let spaced: HashMap<String, String> = [
        (
            "FERROWARDEN_AUDIT_S3_ACCESS_KEY_ID".to_string(),
            "a b".to_string(),
        ),
        ("FERROWARDEN_AUDIT_S3_SECRET_ACCESS_KEY".to_string(), secret),
    ]
    .into();
    let mut on = archive_config().audit.s3;
    assert!(on
        .load_credentials(|n| spaced.get(n).cloned(), read_none)
        .is_err());
}

#[test]
fn the_archive_section_loads_from_the_environment() {
    let dir = tempfile::tempdir().unwrap();
    let mut vars = isolated_base_vars();
    vars.extend([
        (
            "FERROWARDEN_KEYS_FILE",
            dir.path().join("keys.json").to_string_lossy().into_owned(),
        ),
        (
            "FERROWARDEN_ADMIN_KEY",
            crate::test_values::random_secret() + &crate::test_values::random_secret(),
        ),
        (
            "FERROWARDEN_AUDIT__S3__ENDPOINT",
            "https://minio.test:9000".to_string(),
        ),
        (
            "FERROWARDEN_AUDIT__S3__BUCKET",
            "ferrowarden-audit".to_string(),
        ),
        (
            "FERROWARDEN_AUDIT__S3__RECIPIENTS_FILE",
            "/run/r.txt".to_string(),
        ),
        (
            "FERROWARDEN_AUDIT__S3__UPLOAD_INTERVAL_SECS",
            "10".to_string(),
        ),
        ("FERROWARDEN_AUDIT__S3__OBJECT_LOCK", "false".to_string()),
        (
            "FERROWARDEN_AUDIT_S3_ACCESS_KEY_ID",
            crate::test_values::random_secret(),
        ),
        (
            "FERROWARDEN_AUDIT_S3_SECRET_ACCESS_KEY",
            crate::test_values::random_secret(),
        ),
    ]);
    let c = load_isolated(dir.path(), &vars).unwrap();
    assert_eq!(c.audit.s3.endpoint, "https://minio.test:9000");
    assert_eq!(c.audit.s3.upload_interval_secs, 10);
    assert!(!c.audit.s3.object_lock);
    assert!(c.audit.s3.credentials.is_some());
}

// ── Unknown settings ──────────────────────────────────────────────────────────

/// A misspelled key, or one in the wrong section, would leave a default in
/// force with nothing said.
#[test]
fn an_unknown_key_in_the_file_is_refused_in_every_section() {
    for (toml, key) in [
        ("allowed_target = \"10.0.0.1\"", "allowed_target"),
        ("[connections]\nper_address = 1", "per_address"),
        ("[events]\nfiles = \"x\"", "files"),
        ("[ui]\nbind_addr = \"x\"", "bind_addr"),
        ("[notify]\nmax_per_hours = 1", "max_per_hours"),
        (
            "[metrics]\nallow_unauthenticate = true",
            "allow_unauthenticate",
        ),
        ("[vault]\nallow_card = true", "allow_card"),
        ("[vault.kv]\nadress = \"x\"", "adress"),
        ("[vault.managed]\ncollections = \"x\"", "collections"),
        ("[sessions]\nenable = false", "enable"),
        ("[approval]\nwait_sec = 5", "wait_sec"),
        ("[reminders]\ncheck = \"09:00\"", "check"),
        ("[audit]\njournal = \"x\"", "journal"),
        ("[audit.s3]\nlock = false", "lock"),
        ("[crypto]\nprofiles = \"cnsa2\"", "profiles"),
        ("[ssh]\ntarget_file = \"x\"", "target_file"),
        // A setting of the root that slid under a table.
        (
            "[events]\nkeys_file = \"/data/agent_keys.json\"",
            "keys_file",
        ),
    ] {
        let err = from_toml(&format!("unlock_mode = \"manual\"\n{toml}\n")).unwrap_err();
        assert!(err.contains(&format!("unknown field `{key}`")), "{err}");
    }
    // And the start itself refuses it.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("ferrowarden.toml"),
        "[notify]\nmax_per_hours = 1\n",
    )
    .unwrap();
    let mut vars = isolated_base_vars();
    vars.push(("FERROWARDEN_ADMIN_KEY", crate::test_values::random_secret()));
    let err = load_isolated(dir.path(), &vars).unwrap_err().to_string();
    assert!(err.contains("max_per_hours"), "{err}");
}

#[test]
fn an_unknown_variable_is_named_and_does_not_stop_the_start() {
    let dir = tempfile::tempdir().unwrap();
    let mut vars = isolated_base_vars();
    vars.push(("FERROWARDEN_ADMIN_KEY", crate::test_values::random_secret()));
    vars.push(("FERROWARDEN_NOTIFY__MAX_PER_HOUR", "7".into()));
    let known = vars.len();
    let unknown = [
        "FERROWARDEN_ALLOWED_TARGET",
        "FERROWARDEN_EVENTS_FILE",
        "FERROWARDEN_NOTIFY__GOTIFY_TOKEN",
        "FERROWARDEN_PORT_3000_TCP",
        "FERROWARDEN_URL",
    ];
    for name in unknown {
        vars.push((name, crate::test_values::random_secret()));
    }
    // Empty counts as not set, and another program's is not looked at.
    vars.push(("FERROWARDEN_EMPTY", String::new()));
    vars.push(("PATH", "/bin".into()));
    let (settings, found) = settings_of(
        vars.iter()
            .map(|(k, v)| ((*k).to_string(), v.clone()))
            .collect(),
    );
    assert_eq!(found, unknown);
    // The admin key and the API key are no settings.
    assert_eq!(settings.len(), known - 3);
    let cfg = load_isolated(dir.path(), &vars).unwrap();
    assert_eq!(cfg.notify.max_per_hour, 7);

    // In the sections that always refused one, the start still stops.
    for name in [
        "FERROWARDEN_CRYPTO__PROFILES",
        "FERROWARDEN_AUDIT__S3__LOCK",
    ] {
        let mut vars = vars.clone();
        vars.push((name, "x".into()));
        let err = load_isolated(dir.path(), &vars).unwrap_err().to_string();
        assert!(err.contains("unknown field"), "{err}");
    }
}

#[test]
fn a_notifiers_token_without_its_url_stops_the_start() {
    let dir = tempfile::tempdir().unwrap();
    for (name, setting) in [
        (ENV_GOTIFY_TOKEN, "notify.gotify_url"),
        (ENV_WEBHOOK_TOKEN, "notify.webhook_url"),
        ("FERROWARDEN_NOTIFY_NTFY_TOKEN_FILE", "notify.ntfy_url"),
    ] {
        let mut vars = isolated_base_vars();
        vars.push(("FERROWARDEN_ADMIN_KEY", crate::test_values::random_secret()));
        let token = crate::test_values::random_secret();
        vars.push((name, token.clone()));
        let err = load_isolated(dir.path(), &vars).unwrap_err().to_string();
        assert!(err.contains(name) && err.contains(setting), "{err}");
        assert!(!err.contains(&token), "the value is in the message");
    }
    let mut vars = isolated_base_vars();
    vars.push(("FERROWARDEN_ADMIN_KEY", crate::test_values::random_secret()));
    vars.push((ENV_WEBHOOK_TOKEN, crate::test_values::random_secret()));
    vars.push((
        "FERROWARDEN_NOTIFY__WEBHOOK_URL",
        "https://hooks.example.com/x".into(),
    ));
    assert!(load_isolated(dir.path(), &vars).is_ok());
}

/// What this repository ships has no key or variable the start would refuse
/// or warn about, commented-out ones included.
#[test]
fn the_shipped_examples_use_settings_that_exist() {
    let example = include_str!("../../ferrowarden.toml.example").replace("\r\n", "\n");
    let mut section = String::new();
    let mut seen = 0;
    for line in example.lines() {
        let line = line.strip_prefix('#').unwrap_or(line).trim();
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            if !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b"._3[]".contains(&b))
            {
                section = format!("{name}.");
            }
            continue;
        }
        let Some((key, _)) = line.split_once(" = ") else {
            continue;
        };
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') {
            continue;
        }
        // A setting that was removed, named in a sentence.
        if line.starts_with("backend = \"bw-serve\"") {
            continue;
        }
        // The list of targets is checked by the tests of the targets.
        if section.starts_with("[ssh") || section.starts_with("ssh.") {
            continue;
        }
        let key = format!("{section}{key}");
        assert!(is_setting(&key), "ferrowarden.toml.example: {key}");
        seen += 1;
    }
    assert!(seen > 60, "{seen} keys");

    for (file, text) in [
        (
            "docker-compose.yml",
            include_str!("../../docker-compose.yml"),
        ),
        (
            "docker-compose.test.yml",
            include_str!("../../docker-compose.test.yml"),
        ),
        (
            "examples/kv/docker-compose.yml",
            include_str!("../../examples/kv/docker-compose.yml"),
        ),
    ] {
        let vars: HashMap<String, String> = text
            .lines()
            .filter_map(|l| l.trim().trim_start_matches(['#', ' ']).split_once(':'))
            .filter(|(name, _)| {
                name.starts_with("FERROWARDEN_")
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
            })
            .map(|(name, _)| (name.to_string(), "x".to_string()))
            .collect();
        assert!(vars.len() > 5, "{file}: {} variables", vars.len());
        let (_, unknown) = settings_of(vars);
        assert!(unknown.is_empty(), "{file}: {unknown:?}");
    }
}
