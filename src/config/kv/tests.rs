use super::*;
use crate::config::{Config, UnlockMode, VaultBackend, VaultConfig};

fn valid() -> KvConfig {
    KvConfig {
        address: "https://openbao.internal:8200".to_string(),
        role_id_file: "/run/secrets/kv_role_id".to_string(),
        secret_id_file: "/run/secrets/kv_secret_id".to_string(),
        ..Default::default()
    }
}

fn fails(kv: &KvConfig) -> String {
    kv.validate().unwrap_err().to_string()
}

/// Load the way startup does, from a private directory and the given
/// variables only (no `ferrowarden.toml` of the working directory, no
/// inherited `FERROWARDEN_*` variable).
fn load(dir: &std::path::Path, toml: &str, vars: &[(&str, &str)]) -> Result<Config, String> {
    let file = dir.join("ferrowarden.toml");
    std::fs::write(&file, toml).unwrap();
    let mut env: std::collections::HashMap<String, String> = vars
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    env.insert(
        "FERROWARDEN_ADMIN_KEY".to_string(),
        crate::test_values::random_secret(),
    );
    env.insert("FERROWARDEN_TLS_ENABLED".to_string(), "false".to_string());
    Config::load_from(&file, env, |p| std::fs::read(p)).map_err(|e| e.to_string())
}

const KV_TOML: &str = r#"
[vault]
backend = "kv"

[vault.kv]
address = "https://openbao.internal:8200"
ca_file = "/ca/openbao-ca.crt"
mount = "kv"
prefix = "agents"
namespace = "team-a"
auth = "token"
token_file = "/run/secrets/kv_token"
managed_prefix = "agents/managed"
allow_extra_privilege = true
"#;

#[test]
fn the_defaults_are_the_documented_ones() {
    let kv = KvConfig::default();
    assert_eq!(kv.mount(), "secret");
    assert_eq!(kv.prefix(), "");
    assert_eq!(kv.auth, KvAuth::AppRole);
    assert!(!kv.allow_extra_privilege);
    assert!(kv.namespace().is_none());
    assert_eq!(VaultConfig::default().backend, VaultBackend::Native);
}

#[test]
fn the_kv_section_parses_from_a_config_file() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = load(dir.path(), KV_TOML, &[]).unwrap();
    assert_eq!(cfg.vault.backend, VaultBackend::Kv);
    let kv = &cfg.vault.kv;
    assert_eq!(kv.address(), "https://openbao.internal:8200");
    assert_eq!(kv.ca_file, "/ca/openbao-ca.crt");
    assert_eq!(kv.mount(), "kv");
    // A trailing slash is added.
    assert_eq!(kv.prefix(), "agents/");
    assert_eq!(kv.namespace(), Some("team-a"));
    assert_eq!(kv.auth, KvAuth::Token);
    assert_eq!(kv.token_file, "/run/secrets/kv_token");
    assert!(kv.allow_extra_privilege);
}

#[test]
fn every_setting_has_an_environment_override() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = load(
        dir.path(),
        "",
        &[
            ("FERROWARDEN_VAULT__BACKEND", "kv"),
            (
                "FERROWARDEN_VAULT__KV__ADDRESS",
                "https://vault.internal:8200/",
            ),
            ("FERROWARDEN_VAULT__KV__CA_FILE", "/ca/ca.crt"),
            ("FERROWARDEN_VAULT__KV__MOUNT", "kv2"),
            ("FERROWARDEN_VAULT__KV__PREFIX", "/apps/agents/"),
            ("FERROWARDEN_VAULT__KV__NAMESPACE", "ns1"),
            ("FERROWARDEN_VAULT__KV__AUTH", "approle"),
            ("FERROWARDEN_VAULT__KV__ROLE_ID_FILE", "/run/role"),
            ("FERROWARDEN_VAULT__KV__SECRET_ID_FILE", "/run/secret"),
            (
                "FERROWARDEN_VAULT__KV__MANAGED_PREFIX",
                "apps/agents/managed/",
            ),
            ("FERROWARDEN_VAULT__KV__ALLOW_EXTRA_PRIVILEGE", "true"),
        ],
    )
    .unwrap();
    let kv = &cfg.vault.kv;
    // The trailing slash of the address is not part of it.
    assert_eq!(kv.address(), "https://vault.internal:8200");
    assert_eq!(kv.ca_file, "/ca/ca.crt");
    assert_eq!(kv.mount(), "kv2");
    assert_eq!(kv.prefix(), "apps/agents/");
    assert_eq!(kv.namespace(), Some("ns1"));
    assert_eq!(kv.auth, KvAuth::AppRole);
    assert_eq!(kv.role_id_file, "/run/role");
    assert_eq!(kv.secret_id_file, "/run/secret");
    assert_eq!(kv.managed_prefix, "apps/agents/managed/");
    assert!(kv.allow_extra_privilege);
}

#[test]
fn the_kv_backend_needs_no_unlock_mode_and_the_default_is_file() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = load(dir.path(), KV_TOML, &[]).unwrap();
    assert_eq!(cfg.unlock_mode, UnlockMode::File);
    assert!(cfg.unlock_file.is_none());
    // `file` stated outright is the same.
    let cfg = load(dir.path(), KV_TOML, &[("FERROWARDEN_UNLOCK_MODE", "file")]).unwrap();
    assert_eq!(cfg.unlock_mode, UnlockMode::File);
}

#[test]
fn the_native_backend_still_needs_an_explicit_unlock_mode() {
    let dir = tempfile::tempdir().unwrap();
    let err = load(
        dir.path(),
        "",
        &[
            ("FERROWARDEN_VAULT_CLIENT_ID", "id"),
            ("FERROWARDEN_VAULT_CLIENT_SECRET", "secret"),
        ],
    )
    .unwrap_err();
    assert!(err.contains("unlock_mode"), "{err}");
}

#[test]
fn manual_unlock_with_the_kv_backend_is_a_startup_error() {
    let dir = tempfile::tempdir().unwrap();
    let err = load(
        dir.path(),
        KV_TOML,
        &[("FERROWARDEN_UNLOCK_MODE", "manual")],
    )
    .unwrap_err();
    assert!(err.contains("unlock_mode = manual"), "{err}");
    assert!(err.contains("kv"), "{err}");
    assert!(err.contains("master password"), "{err}");
}

#[test]
fn an_unlock_file_with_the_kv_backend_is_ignored() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = load(
        dir.path(),
        KV_TOML,
        &[("FERROWARDEN_UNLOCK_FILE", "/run/secrets/master")],
    )
    .unwrap();
    assert!(cfg.unlock_file.is_some());
}

#[test]
fn an_unknown_backend_or_auth_names_the_values() {
    let dir = tempfile::tempdir().unwrap();
    let err = load(
        dir.path(),
        "",
        &[
            ("FERROWARDEN_UNLOCK_MODE", "file"),
            ("FERROWARDEN_VAULT__BACKEND", "consul"),
        ],
    )
    .unwrap_err();
    assert!(
        err.contains("\"native\"") && err.contains("\"kv\""),
        "{err}"
    );
    let err = load(
        dir.path(),
        KV_TOML,
        &[("FERROWARDEN_VAULT__KV__AUTH", "userpass")],
    )
    .unwrap_err();
    assert!(
        err.contains("\"approle\"") && err.contains("\"token\""),
        "{err}"
    );
    // The removed backend keeps its own message.
    let err = load(
        dir.path(),
        "",
        &[
            ("FERROWARDEN_UNLOCK_MODE", "file"),
            ("FERROWARDEN_VAULT__BACKEND", "bw-serve"),
        ],
    )
    .unwrap_err();
    assert!(err.contains("removed in 0.3.0"), "{err}");
}

#[test]
fn a_valid_configuration_has_no_warnings() {
    assert!(valid().validate().unwrap().is_empty());
}

#[test]
fn the_address_is_required_and_must_be_https() {
    let mut kv = valid();
    kv.address.clear();
    assert!(fails(&kv).contains("vault.kv.address"));

    // Plain http is refused, loopback included.
    for address in [
        "http://openbao.internal:8200",
        "http://127.0.0.1:8200",
        "http://localhost:8200",
        "ftp://openbao",
        "openbao.internal:8200",
        "not a url",
    ] {
        kv.address = address.to_string();
        let err = fails(&kv);
        assert!(
            err.contains("vault.kv.address"),
            "case {address:?} is refused with a message about the address"
        );
    }
    kv.address = "http://openbao.internal:8200".to_string();
    assert!(fails(&kv).contains("https://"));
    for address in [
        "https://openbao.internal:8200",
        "https://openbao.internal",
        "https://[::1]:8200",
        "https://proxy.internal/vault",
    ] {
        kv.address = address.to_string();
        assert!(kv.validate().is_ok(), "case {address:?} is accepted");
    }
}

#[test]
fn an_address_with_credentials_is_refused_without_echoing_them() {
    let secret = crate::test_values::random_secret();
    let mut kv = valid();
    for address in [
        format!("https://user:{secret}@openbao.internal:8200"),
        format!("https://{secret}@openbao.internal:8200"),
        format!("https://openbao.internal:8200/?token={secret}"),
        format!("https://openbao.internal:8200/#{secret}"),
    ] {
        kv.address = address;
        let err = fails(&kv);
        assert!(err.contains("vault.kv.address"));
        assert!(!err.contains(&secret), "the message leaks the credential");
    }
}

#[test]
fn the_mount_and_the_prefix_are_checked_and_normalised() {
    for (raw, mount) in [
        ("secret", "secret"),
        ("/secret/", "secret"),
        (" kv ", "kv"),
        ("team/kv", "team/kv"),
        ("kv-2.x_y", "kv-2.x_y"),
    ] {
        assert_eq!(normalize_mount(raw).unwrap(), mount, "case {raw:?}");
    }
    for raw in [
        "", "/", "..", "a/../b", "a//b", ".", "a b", "a%2fb", "a\\b", "a?b", "a#b", "sécret",
        "a\nb",
    ] {
        assert!(normalize_mount(raw).is_err(), "case {raw:?} is refused");
    }
    for (raw, prefix) in [
        ("", ""),
        ("/", ""),
        ("agents", "agents/"),
        ("agents/", "agents/"),
        ("/agents//", "agents/"),
        ("apps/agents", "apps/agents/"),
        (" apps/agents/ ", "apps/agents/"),
    ] {
        assert_eq!(
            normalize_prefix("vault.kv.prefix", raw).unwrap(),
            prefix,
            "case {raw:?}"
        );
    }
    for raw in [
        "..", "../x", "a/..", "a/../b", "a//b", "a/./b", "a b", "a%2e%2e", "a\\b", "a\0b",
    ] {
        let err = normalize_prefix("vault.kv.prefix", raw)
            .unwrap_err()
            .to_string();
        assert!(err.contains("vault.kv.prefix"), "case {raw:?}");
    }
    // Through validate.
    let mut kv = valid();
    kv.mount = "a/../b".to_string();
    assert!(fails(&kv).contains("vault.kv.mount"));
    kv.mount = "secret".to_string();
    kv.prefix = "agents/../root".to_string();
    assert!(fails(&kv).contains("vault.kv.prefix"));
}

#[test]
fn the_auth_methods_files_have_to_be_present() {
    let mut kv = valid();
    kv.role_id_file.clear();
    assert!(fails(&kv).contains("role_id_file"));
    kv = valid();
    kv.secret_id_file = "  ".to_string();
    assert!(fails(&kv).contains("secret_id_file"));

    let mut token = valid();
    token.auth = KvAuth::Token;
    assert!(fails(&token).contains("token_file"));
    token.token_file = "/run/secrets/kv_token".to_string();
    // The AppRole files are then ignored, and the operator is told.
    let warnings = token.validate().unwrap();
    assert!(
        warnings.iter().any(|w| w.contains("role_id_file")),
        "{warnings:?}"
    );
    token.role_id_file.clear();
    token.secret_id_file.clear();
    assert!(token.validate().unwrap().is_empty());

    // The reverse: a token file next to AppRole is ignored.
    let mut approle = valid();
    approle.token_file = "/run/secrets/kv_token".to_string();
    let warnings = approle.validate().unwrap();
    assert!(
        warnings.iter().any(|w| w.contains("token_file")),
        "{warnings:?}"
    );
}

#[test]
fn the_managed_prefix_is_checked_and_makes_no_warning() {
    let mut kv = valid();
    kv.prefix = "agents/".to_string();
    kv.managed_prefix = "agents/managed".to_string();
    let warnings = kv.validate().unwrap();
    assert!(
        warnings.iter().all(|w| !w.contains("managed_prefix")),
        "{warnings:?}"
    );
    assert_eq!(kv.managed_prefix(), "agents/managed/");
    // It must be under the prefix.
    kv.managed_prefix = "other/managed/".to_string();
    assert!(fails(&kv).contains("vault.kv.managed_prefix"));
    kv.managed_prefix = "agents/../x".to_string();
    assert!(fails(&kv).contains("vault.kv.managed_prefix"));
    // ... and below it, not the prefix itself.
    for same in ["agents", "agents/", " /agents/ "] {
        kv.managed_prefix = same.to_string();
        assert!(fails(&kv).contains("not the prefix itself"), "{same:?}");
    }
    // With no prefix, any path of the mount is under it.
    kv.prefix.clear();
    kv.managed_prefix = "managed".to_string();
    assert!(kv.validate().is_ok());
    // Unset: off.
    kv.managed_prefix.clear();
    assert_eq!(kv.managed_prefix(), "");
}

#[test]
fn extra_privilege_is_announced_when_it_is_allowed() {
    let mut kv = valid();
    kv.allow_extra_privilege = true;
    let warnings = kv.validate().unwrap();
    assert!(warnings.iter().any(|w| w.contains("allow_extra_privilege")));
}

#[test]
fn the_namespace_must_be_a_plain_header_value() {
    let mut kv = valid();
    for namespace in ["team-a", "team-a/sub", "  ns  ", ""] {
        kv.namespace = namespace.to_string();
        assert!(kv.validate().is_ok(), "case {namespace:?}");
    }
    for namespace in ["a b", "a\nb", "é", &"n".repeat(300)] {
        kv.namespace = namespace.to_string();
        assert!(
            fails(&kv).contains("vault.kv.namespace"),
            "case {namespace:?}"
        );
    }
}

#[test]
fn cards_and_hidden_passwords_are_errors_with_the_kv_backend() {
    let vault = |allow_cards, allow_hidden_passwords| VaultConfig {
        backend: VaultBackend::Kv,
        kv: valid(),
        allow_cards,
        allow_hidden_passwords,
        ..Default::default()
    };
    assert!(vault(false, false).validate(false).is_ok());
    let err = vault(true, false).validate(false).unwrap_err().to_string();
    assert!(
        err.contains("vault.allow_cards") && err.contains("kv"),
        "{err}"
    );
    let err = vault(false, true).validate(false).unwrap_err().to_string();
    assert!(
        err.contains("vault.allow_hidden_passwords") && err.contains("kv"),
        "{err}"
    );
    // With the native backend nothing changes.
    let native = VaultConfig {
        allow_cards: true,
        allow_hidden_passwords: true,
        credentials: crate::config::VaultCredentials {
            client_id: Some("i".to_string().into()),
            client_secret: Some("s".to_string().into()),
        },
        ..Default::default()
    };
    assert!(native.validate(false).is_ok());
}

#[test]
fn vaultwarden_settings_next_to_the_kv_backend_are_ignored_with_a_warning() {
    let mut vault = VaultConfig {
        backend: VaultBackend::Kv,
        kv: valid(),
        ..Default::default()
    };
    assert!(vault.validate(false).unwrap().is_empty());
    vault.url = "https://vaultwarden.internal".to_string();
    let warnings = vault.validate(false).unwrap();
    assert!(
        warnings.iter().any(|w| w.contains("vault.url")),
        "{warnings:?}"
    );
    vault.url = crate::config::DEFAULT_VAULT_URL.to_string();
    vault.managed.collection = "agents".to_string();
    let warnings = vault.validate(false).unwrap();
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("vault.managed.collection")),
        "{warnings:?}"
    );
}

#[test]
fn the_protected_address_and_the_ca_follow_the_backend() {
    let mut vault = VaultConfig {
        backend: VaultBackend::Kv,
        kv: valid(),
        ca_file: "/ca/vaultwarden.crt".to_string(),
        ..Default::default()
    };
    vault.kv.ca_file = "/ca/kv.crt".to_string();
    assert_eq!(vault.protected_url(), "https://openbao.internal:8200");
    assert_eq!(vault.ca_file_in_use(), "/ca/kv.crt");
    vault.backend = VaultBackend::Native;
    assert_eq!(vault.protected_url(), crate::config::DEFAULT_VAULT_URL);
    assert_eq!(vault.ca_file_in_use(), "/ca/vaultwarden.crt");
}

#[test]
fn the_kv_backend_is_not_started_without_its_address() {
    let dir = tempfile::tempdir().unwrap();
    let err = load(dir.path(), "", &[("FERROWARDEN_VAULT__BACKEND", "kv")]).unwrap_err();
    assert!(err.contains("vault.kv.address"), "{err}");
}

#[test]
fn the_vaultwarden_api_key_files_are_not_read_with_the_kv_backend() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("no-such-file").display().to_string();
    let vars = [
        ("FERROWARDEN_VAULT_CLIENT_ID_FILE", missing.as_str()),
        ("FERROWARDEN_VAULT_CLIENT_SECRET_FILE", missing.as_str()),
    ];
    // KV: the files are ignored, not opened, so they cannot stop the start.
    let cfg = load(dir.path(), KV_TOML, &vars).unwrap();
    assert!(cfg.vault.credentials.client_id.is_none());
    assert!(cfg.vault.credentials.client_secret.is_none());
    // Native: the same files are read, and a missing one is an error.
    let err = load(
        dir.path(),
        "",
        &[("FERROWARDEN_UNLOCK_MODE", "manual"), vars[0], vars[1]],
    )
    .unwrap_err();
    assert!(err.contains("FERROWARDEN_VAULT_CLIENT_ID_FILE"), "{err}");
}
