//! The KV backend against a mock KV server (`mock`): signing in, the startup
//! checks, sync, values, the token's life and what must never leak. No test
//! needs a network beyond the loopback.

mod gaps;
pub(crate) mod mock;
mod review;
mod service;
mod ssh_key;
mod write;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value as Json};

use self::mock::{
    openbao_health, openbao_health_25, openbao_seal_status, vault_health, vault_seal_status,
    ManualClock, Mock, Override, Renew,
};
use super::*;
use crate::config::KvConfig;
use crate::test_values::{random_bytes, random_secret};
use crate::vault::model::ItemKind;

/// A deletion time an hour before the test clock's now, as the store writes it.
fn deleted_an_hour_ago(clock: &ManualClock) -> String {
    use crate::vault::kv::auth::Clock;
    (clock.utc_now() - chrono::Duration::hours(1))
        .to_rfc3339_opts(chrono::SecondsFormat::Nanos, true)
}

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// `custom_metadata` with a binding.
fn bound(uris: &str) -> Json {
    json!({ "ferrowarden_uris": uris })
}

const API: &str = "https://api.example";

struct Rig {
    mock: Mock,
    _dir: tempfile::TempDir,
    clock: Arc<ManualClock>,
    kv: KvConfig,
    vault: KvVault,
}

async fn rig() -> Rig {
    rig_with(|_, _| {}).await
}

/// An AppRole backend on a manual clock, with `tweak` run on the mock and the
/// settings first.
async fn rig_with(tweak: impl FnOnce(&Mock, &mut KvConfig)) -> Rig {
    let mock = Mock::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut kv = mock.approle_files(dir.path());
    tweak(&mock, &mut kv);
    let clock = ManualClock::new();
    let vault = KvVault::from_settings(&kv, clock.clone(), false).unwrap();
    Rig {
        mock,
        _dir: dir,
        clock,
        kv,
        vault,
    }
}

/// A static-token backend: the token has `lease` seconds (0: none).
async fn token_rig(lease: u64, renewable: bool) -> (Rig, String) {
    let mock = Mock::start().await;
    let dir = tempfile::tempdir().unwrap();
    let (kv, token) = mock.token_config(dir.path(), lease, renewable);
    let clock = ManualClock::new();
    let vault = KvVault::from_settings(&kv, clock.clone(), false).unwrap();
    (
        Rig {
            mock,
            _dir: dir,
            clock,
            kv,
            vault,
        },
        token,
    )
}

impl Rig {
    async fn unlocked(self) -> Self {
        self.vault.self_unlock().await.unwrap();
        self
    }

    async fn synced(self) -> Self {
        self.vault.self_unlock().await.unwrap();
        self.vault.sync().await.unwrap();
        self
    }

    async fn listing(&self) -> Listing {
        self.vault.list_credentials().await.unwrap()
    }

    async fn id(&self, name: &str) -> String {
        self.listing().await.map[name][0].id.clone()
    }

    /// The id of the secret `name` (under the prefix `agents/`) as it is in
    /// the mock now: its name and when it was made.
    fn item_of(&self, name: &str) -> String {
        self.vault
            .item_id(name, &self.mock.made(&format!("agents/{name}")))
    }

    async fn value(&self, name: &str, which: Builtin) -> FerroResult<Zeroizing<String>> {
        let id = self.id(name).await;
        self.vault.get_value(which, &id, name).await
    }

    async fn field(&self, name: &str, field: &str) -> FerroResult<Zeroizing<String>> {
        let id = self.id(name).await;
        self.vault.get_field(&id, field, name).await
    }

    async fn status(&self) -> String {
        self.vault.status().await.unwrap().status
    }

    fn data_reads(&self, name: &str) -> usize {
        self.mock
            .count(&format!("GET /v1/secret/data/agents/{name}"))
    }

    fn every_token(&self) -> Vec<String> {
        self.mock.with(|s| s.tokens.keys().cloned().collect())
    }
}

fn msg(e: &FerroError) -> String {
    format!("{e} / {e:?}")
}

// ── Before and after unlocking ────────────────────────────────────────────────

#[tokio::test]
async fn locked_until_it_signs_in() {
    let r = rig().await;
    assert_eq!(r.status().await, "locked");
    assert!(matches!(r.vault.sync().await, Err(FerroError::VaultLocked)));
    assert!(matches!(
        r.vault.list_credentials().await,
        Err(FerroError::VaultLocked)
    ));
    assert!(matches!(
        r.vault.get_value(Builtin::Password, "kv_x", "x").await,
        Err(FerroError::VaultLocked)
    ));
    assert!(matches!(
        r.vault.get_field("kv_x", "f", "x").await,
        Err(FerroError::VaultLocked)
    ));
    assert!(matches!(
        r.vault.managed_collection().await,
        Err(FerroError::VaultLocked)
    ));
    assert_eq!(r.vault.name(), "kv");
    assert_eq!(r.vault.self_unlock_mode(), Some("approle"));
    assert_eq!(
        r.mock.log().len(),
        0,
        "nothing is asked before the first sign-in"
    );

    let r = r.unlocked().await;
    assert_eq!(r.status().await, "unlocked");
    assert!(r.vault.status().await.unwrap().user_email.is_none());
    assert!(matches!(
        r.vault.managed_collection().await.unwrap(),
        ManagedState::Off
    ));
}

#[tokio::test]
async fn a_password_does_not_unlock_it() {
    let r = rig().await;
    let err = r.vault.unlock(random_secret().into()).await.unwrap_err();
    assert!(matches!(err, FerroError::UnlockFailed(_)));
    assert!(err.to_string().contains("does not unlock with a password"));
    assert_eq!(r.status().await, "locked");
    assert!(r.mock.log().is_empty());
}

#[tokio::test]
async fn the_token_method_names_itself() {
    let (r, _) = token_rig(600, true).await;
    assert_eq!(r.vault.self_unlock_mode(), Some("token"));
    let r = r.unlocked().await;
    assert_eq!(r.status().await, "unlocked");
    assert_eq!(r.mock.count("approle/login"), 0);
}

#[tokio::test]
async fn creating_and_rotating_are_refused_like_a_backend_without_a_managed_collection() {
    let r = rig().await.unlocked().await;
    let new = NewLogin {
        collection_id: "c".to_string(),
        name: "n".to_string(),
        username: None,
        password: random_secret().into(),
        uris: vec![API.to_string()],
        created_by: "k".to_string(),
        approval_required: false,
    };
    assert!(matches!(
        r.vault.create_login(new).await,
        Err(FerroError::CredentialCreateDisabled)
    ));
    assert!(matches!(
        r.vault
            .rotate_start("id", "n", random_secret().into())
            .await,
        Err(FerroError::CredentialCreateDisabled)
    ));
    assert!(matches!(
        r.vault.rotate_commit("id", "n", "r").await,
        Err(FerroError::CredentialCreateDisabled)
    ));
    assert!(matches!(
        r.vault.rotate_abort("id", "n", "r").await,
        Err(FerroError::CredentialCreateDisabled)
    ));
    assert!(r
        .mock
        .log()
        .iter()
        .all(|l| !l.starts_with("POST /v1/secret")));
}

// ── Which server it is ────────────────────────────────────────────────────────

#[tokio::test]
async fn the_flavour_comes_from_what_each_server_sends() {
    let r = rig().await;
    assert_eq!(r.vault.server_flavour().await, Some("openbao"));
    r.mock.with(|s| {
        s.health = vault_health();
        s.seal_status = vault_seal_status();
    });
    assert_eq!(r.vault.server_flavour().await, Some("vault"));
    // Vault's health alone settles it, whatever the seal status says.
    r.mock.with(|s| s.seal_status = json!({"sealed": false}));
    assert_eq!(r.vault.server_flavour().await, Some("vault"));
    // No Vault member and no `commit_date`: not known.
    r.mock.with(|s| {
        s.health = openbao_health();
        s.seal_status = json!({"sealed": false});
    });
    assert_eq!(r.vault.server_flavour().await, Some("unknown"));
    // Both dates: not known either (it is neither's answer).
    r.mock.with(|s| {
        s.seal_status = json!({"build_date": "x", "commit_date": "y"});
    });
    assert_eq!(r.vault.server_flavour().await, Some("unknown"));
    // The version number says nothing: both projects have a 2.x.
    r.mock.with(|s| {
        s.health = json!({"sealed": false, "version": "2.2.1"});
        s.seal_status = openbao_seal_status();
    });
    assert_eq!(r.vault.server_flavour().await, Some("openbao"));
    // OpenBao 2.5 also sends `performance_standby`, so it says nothing.
    r.mock.with(|s| {
        s.health = openbao_health_25();
        s.seal_status = openbao_seal_status();
    });
    assert_eq!(r.vault.server_flavour().await, Some("openbao"));
    // `echo_duration_ms` alone is Vault's.
    r.mock
        .with(|s| s.health = json!({"sealed": false, "version": "2.2.1", "echo_duration_ms": 0}));
    assert_eq!(r.vault.server_flavour().await, Some("vault"));
    // Unreachable: unknown, and nothing is thrown.
    r.mock.with(|s| s.down = true);
    assert_eq!(r.vault.server_flavour().await, Some("unknown"));
}

#[tokio::test]
async fn the_status_names_the_flavour_after_it_was_asked() {
    let r = rig().await;
    assert_eq!(
        r.vault.backend_status().await.unwrap()["flavour"],
        "unknown"
    );
    r.vault.server_flavour().await;
    assert_eq!(
        r.vault.backend_status().await.unwrap()["flavour"],
        "openbao"
    );
    // Signing in asks again.
    r.mock.with(|s| {
        s.health = vault_health();
        s.seal_status = vault_seal_status();
    });
    let r = r.unlocked().await;
    assert_eq!(r.vault.backend_status().await.unwrap()["flavour"], "vault");
}

// ── Startup checks ────────────────────────────────────────────────────────────

fn config_error(e: &FerroError) -> &str {
    match e {
        FerroError::Config(m) => m,
        other => panic!("not a configuration error: {other}"),
    }
}

#[tokio::test]
async fn a_mount_that_is_not_kv_version_2_refuses_startup() {
    for (case, kind, version) in [
        ("kv v1", "kv", None),
        ("kv v1 spelled out", "kv", Some("1")),
        ("older name, v1", "generic", None),
        ("another engine", "cubbyhole", Some("2")),
        ("a database engine", "database", None),
    ] {
        let r = rig().await;
        r.mock.with(|s| {
            s.mount_kind = kind.to_string();
            s.mount_version = version.map(str::to_string);
        });
        let err = r.vault.self_unlock().await.unwrap_err();
        let m = config_error(&err);
        assert!(
            m.contains("not a KV version 2 mount") && m.contains("\"secret\""),
            "case {case}"
        );
        assert_eq!(r.status().await, "locked", "case {case}");
        assert_eq!(
            r.vault.backend_status().await.unwrap()["token_ttl_secs"],
            Json::Null
        );
    }
    // KV v2 under either of its names is fine.
    let r = rig().await;
    r.mock.with(|s| s.mount_kind = "generic".to_string());
    assert!(r.vault.self_unlock().await.is_ok());
}

#[tokio::test]
async fn a_mount_the_token_cannot_see_is_named() {
    let r = rig_with(|_, kv| kv.mount = "other".to_string()).await;
    let err = r.vault.self_unlock().await.unwrap_err();
    let m = config_error(&err);
    assert!(
        m.contains("vault.kv.mount") && m.contains("\"other\""),
        "{m}"
    );
    assert_eq!(r.status().await, "locked");
}

#[tokio::test]
async fn the_capabilities_asked_about_are_the_prefix_and_its_children() {
    let r = rig().await.unlocked().await;
    assert_eq!(r.mock.count("capabilities-self"), 1);
    let log = r.mock.log();
    assert!(log
        .iter()
        .any(|l| l == "GET /v1/sys/internal/ui/mounts/secret"));
}

#[tokio::test]
async fn missing_read_or_list_refuses_startup_and_names_the_capability_and_the_path() {
    for (case, path, caps, missing) in [
        (
            "no read on metadata",
            "secret/metadata/agents/*",
            vec!["list"],
            "read",
        ),
        (
            "no list on metadata",
            "secret/metadata/agents/*",
            vec!["read"],
            "list",
        ),
        (
            "no read on data",
            "secret/data/agents/*",
            vec!["list"],
            "read",
        ),
        (
            "denied on data",
            "secret/data/agents/*",
            vec!["deny"],
            "read",
        ),
        (
            "nothing on metadata",
            "secret/metadata/agents/*",
            vec![],
            "read",
        ),
    ] {
        let r = rig().await;
        r.mock.with(|s| {
            s.caps.insert(
                path.to_string(),
                caps.iter().map(|c| c.to_string()).collect(),
            );
        });
        let err = r.vault.self_unlock().await.unwrap_err();
        let m = config_error(&err);
        assert!(
            m.contains(&format!("no `{missing}` capability")) && m.contains(path),
            "case {case}"
        );
        assert_eq!(r.status().await, "locked", "case {case}");
    }
}

#[tokio::test]
async fn more_than_read_and_list_refuses_startup_unless_it_is_allowed() {
    for extra in ["create", "update", "patch", "delete", "sudo"] {
        for path in [
            "secret/metadata/agents/",
            "secret/metadata/agents/*",
            "secret/data/agents/",
            "secret/data/agents/*",
        ] {
            let r = rig().await;
            r.mock.with(|s| {
                s.caps.insert(
                    path.to_string(),
                    vec!["read".into(), "list".into(), extra.to_string()],
                );
            });
            let err = r.vault.self_unlock().await.unwrap_err();
            let m = config_error(&err);
            assert!(
                m.contains(&format!("`{extra}` on `{path}`"))
                    && m.contains("allow_extra_privilege"),
                "capability {extra} on {path}"
            );
            assert_eq!(r.status().await, "locked", "capability {extra} on {path}");
        }
    }
    // Allowed: it starts, and reads.
    let r = rig_with(|_, kv| kv.allow_extra_privilege = true).await;
    r.mock.with(|s| {
        s.caps.insert(
            "secret/data/agents/*".to_string(),
            vec!["read".into(), "list".into(), "delete".into(), "sudo".into()],
        );
    });
    r.vault.self_unlock().await.unwrap();
    assert_eq!(r.status().await, "unlocked");
}

#[tokio::test]
async fn a_root_token_is_over_privileged() {
    let r = rig().await;
    r.mock.with(|s| s.default_caps = vec!["root".to_string()]);
    let err = r.vault.self_unlock().await.unwrap_err();
    assert!(config_error(&err).contains("`root` on"), "{err}");

    let r = rig_with(|_, kv| kv.allow_extra_privilege = true).await;
    r.mock.with(|s| s.default_caps = vec!["root".to_string()]);
    r.vault.self_unlock().await.unwrap();
}

#[tokio::test]
async fn every_extra_capability_is_named_once_per_path() {
    let r = rig().await;
    r.mock.with(|s| {
        s.caps.insert(
            "secret/data/agents/*".to_string(),
            vec!["read".into(), "create".into(), "update".into()],
        );
        s.caps.insert(
            "secret/metadata/agents/*".to_string(),
            vec!["read".into(), "list".into(), "delete".into()],
        );
    });
    let err = r.vault.self_unlock().await.unwrap_err();
    let m = config_error(&err);
    assert!(
        m.contains("`create`, `update` on `secret/data/agents/*`"),
        "{m}"
    );
    assert!(m.contains("`delete` on `secret/metadata/agents/*`"), "{m}");
}

#[tokio::test]
async fn the_probes_follow_the_prefix_and_the_mount() {
    let r = rig_with(|m, kv| {
        kv.mount = "team/kv".to_string();
        kv.prefix = "apps/agents".to_string();
        m.with(|s| s.mount = "team/kv".to_string());
    })
    .await;
    r.mock.with(|s| {
        s.caps.insert(
            "team/kv/data/apps/agents/*".to_string(),
            vec!["read".into(), "patch".into()],
        );
    });
    let err = r.vault.self_unlock().await.unwrap_err();
    assert!(config_error(&err).contains("`patch` on `team/kv/data/apps/agents/*`"));
    // No prefix: the whole mount.
    let r = rig_with(|_, kv| kv.prefix.clear()).await;
    r.mock.with(|s| {
        s.caps
            .insert("secret/metadata/*".to_string(), vec!["read".into()]);
    });
    let err = r.vault.self_unlock().await.unwrap_err();
    assert!(config_error(&err).contains("no `list` capability on `secret/metadata/*`"));
}

#[tokio::test]
async fn a_token_that_cannot_look_itself_up_or_ask_for_its_capabilities_says_so() {
    let r = rig().await;
    r.mock.with(|s| s.deny_lookup = true);
    let err = r.vault.self_unlock().await.unwrap_err();
    assert!(
        config_error(&err).contains("auth/token/lookup-self"),
        "{err}"
    );

    let r = rig().await;
    r.mock.with(|s| {
        s.overrides.push(Override {
            prefix: "sys/capabilities-self".into(),
            status: 403,
            body: r#"{"errors":["permission denied"]}"#.into(),
            location: None,
        })
    });
    let err = r.vault.self_unlock().await.unwrap_err();
    assert!(
        config_error(&err).contains("sys/capabilities-self"),
        "{err}"
    );
}

#[tokio::test]
async fn an_unexpected_answer_to_a_check_is_an_error_not_a_pass() {
    for prefix in ["sys/capabilities-self", "sys/internal/ui/mounts/"] {
        let r = rig().await;
        r.mock.with(|s| {
            s.overrides.push(Override {
                prefix: prefix.into(),
                status: 200,
                body: r#"{"data":{"unrelated":true}}"#.into(),
                location: None,
            })
        });
        let err = r.vault.self_unlock().await.unwrap_err();
        assert!(
            matches!(err, FerroError::UnlockFailed(_)),
            "{prefix}: {err}"
        );
        assert_eq!(r.status().await, "locked");
    }
}

#[tokio::test]
async fn signing_in_fails_with_a_reason_that_names_no_secret() {
    // The server rejects the secret ID.
    let r = rig().await;
    r.mock.with(|s| s.secret_id = random_secret());
    let err = r.vault.self_unlock().await.unwrap_err();
    assert!(matches!(&err, FerroError::UnlockFailed(m) if m.contains("AppRole")));
    assert_eq!(r.status().await, "locked");

    // The server is down.
    let r = rig().await;
    r.mock.with(|s| s.down = true);
    assert!(matches!(
        r.vault.self_unlock().await,
        Err(FerroError::VaultUnavailable)
    ));

    // A credential file is missing, or empty: the setting is named.
    let r = rig().await;
    std::fs::remove_file(&r.kv.secret_id_file).unwrap();
    let err = r.vault.self_unlock().await.unwrap_err();
    assert!(config_error(&err).contains("vault.kv.secret_id_file"));
    std::fs::write(&r.kv.secret_id_file, "\n").unwrap();
    let err = r.vault.self_unlock().await.unwrap_err();
    assert!(config_error(&err).contains("is empty"));

    // A token the server does not know.
    let (r, _) = token_rig(600, true).await;
    std::fs::write(&r.kv.token_file, random_secret()).unwrap();
    let err = r.vault.self_unlock().await.unwrap_err();
    assert!(matches!(&err, FerroError::UnlockFailed(m) if m.contains("token")));
}

#[tokio::test]
async fn the_namespace_goes_with_every_request() {
    let r = rig_with(|_, kv| kv.namespace = "team-a".to_string()).await;
    r.vault.self_unlock().await.unwrap();
    r.vault.sync().await.unwrap();
    let seen = r.mock.with(|s| s.namespaces.clone());
    assert!(seen.len() > 5);
    assert!(seen.iter().all(|n| n.as_deref() == Some("team-a")));
    assert!(r.mock.with(|s| s.all_marked));
}

#[tokio::test]
async fn a_server_whose_certificate_the_ca_does_not_vouch_for_is_never_signed_in_to() {
    let r = rig_with(|_, kv| kv.ca_file = mock::OTHER_CA_FILE.to_string()).await;
    assert!(matches!(
        r.vault.self_unlock().await,
        Err(FerroError::VaultUnavailable)
    ));
    assert!(r.mock.log().is_empty(), "no request got past the handshake");
    assert_eq!(r.status().await, "locked");
}

// ── Sync ──────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn the_first_sync_lists_the_secrets_under_the_prefix_by_their_path_below_it() {
    let r = rig().await;
    let pw = random_secret();
    r.mock.put(
        "agents/db",
        json!({"password": pw, "username": "svc"}),
        bound(API),
    );
    r.mock.put(
        "agents/apps/web",
        json!({"token": random_secret()}),
        bound("https://web.example https://alt.example:8443"),
    );
    r.mock.put(
        "agents/apps/deep/er/x",
        json!({"notes": "n", "k": "v"}),
        bound(API),
    );
    // Outside the prefix: not visible.
    r.mock
        .put("other/db", json!({"password": random_secret()}), bound(API));
    let r = r.synced().await;
    let l = r.listing().await;
    assert_eq!(
        l.map.keys().map(String::as_str).collect::<Vec<_>>(),
        ["apps/deep/er/x", "apps/web", "db"]
    );
    assert!(l.excluded.is_none() && l.excluded_count == 0);

    let db = &l.map["db"][0];
    assert!(db.has_password && db.has_username && !db.has_totp && !db.has_notes);
    assert_eq!(db.uris, [API]);
    assert_eq!(db.kind, ItemKind::Login);
    assert!(db.fields.is_empty());
    let web = &l.map["apps/web"][0];
    // The only key is the password.
    assert!(web.has_password && !web.has_username);
    assert_eq!(
        web.uris,
        ["https://web.example", "https://alt.example:8443"]
    );
    let deep = &l.map["apps/deep/er/x"][0];
    assert!(!deep.has_password && deep.has_notes);
    assert_eq!(deep.fields.len(), 1);
    assert_eq!(deep.fields[0].name, "k");
    // The id is opaque: `kv_` and 16 hex digits of a keyed hash (whether it
    // can be guessed from the name is the keyed-id tests' job). Not "does not
    // contain the name": `d` and `b` are hex digits, so 16 random hex digits
    // hold "db" now and then.
    let hex = db.id.strip_prefix("kv_").unwrap_or_default();
    assert!(hex.len() == 16 && hex.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(db.id, r.item_of("db"));
    assert_eq!(
        db.revision_date.unwrap().to_rfc3339(),
        "2026-11-01T10:00:00+00:00"
    );

    let status = r.vault.status().await.unwrap();
    assert!(status.last_sync.is_some());
}

#[tokio::test]
async fn the_sync_reads_no_secret_value_into_anything_it_keeps() {
    let r = rig().await;
    let marker = random_secret();
    r.mock.put(
        "agents/db",
        json!({"password": marker, "username": marker, "totp": marker, "notes": marker, "f": marker}),
        bound(API),
    );
    let r = r.synced().await;
    let l = r.listing().await;
    assert!(!format!("{:?}", l.map).contains(&marker));
    // Nor does anything the backend holds: its Debug-able parts.
    let report = format!("{:?}", l.excluded);
    assert!(!report.contains(&marker));
    // It did read the data to learn the key names (and nothing but names).
    assert_eq!(r.data_reads("db"), 1);
}

#[tokio::test]
async fn custom_metadata_maps_to_bindings_approval_and_reminders() {
    let r = rig().await;
    let v = json!({"password": random_secret()});
    r.mock.put("agents/plain", v.clone(), bound(API));
    r.mock.put(
        "agents/approve",
        v.clone(),
        json!({"ferrowarden_uris": API, "ferrowarden_approval": "required"}),
    );
    r.mock.put(
        "agents/approve-typo",
        v.clone(),
        json!({"ferrowarden_uris": API, "Ferrowarden_Approval": "yes please"}),
    );
    r.mock.put(
        "agents/days",
        v.clone(),
        json!({"ferrowarden_uris": API, "ferrowarden_rotate_days": "90"}),
    );
    r.mock.put(
        "agents/date",
        v.clone(),
        json!({"ferrowarden_uris": API, "ferrowarden_rotate_date": "2027-03-15"}),
    );
    r.mock.put(
        "agents/bad-days",
        v.clone(),
        json!({"ferrowarden_uris": API, "ferrowarden_rotate_days": "ninety"}),
    );
    r.mock.put(
        "agents/bad-date",
        v.clone(),
        json!({"ferrowarden_uris": API, "ferrowarden_rotate_date": "15/03/2027"}),
    );
    r.mock.put(
        "agents/extra-keys",
        v.clone(),
        json!({"ferrowarden_uris": API, "team": "payments", "owner": "x"}),
    );
    let r = r.synced().await;
    let l = r.listing().await;
    assert!(l.excluded.is_none());
    let e = |n: &str| &l.map[n][0];

    assert!(!e("plain").approval_required && !e("plain").approval_field_invalid);
    assert!(e("plain").due.is_none() && !e("plain").rotation_field_invalid);
    assert!(e("approve").approval_required && !e("approve").approval_field_invalid);
    // A value that is not `required` still requires approval, and is flagged.
    assert!(e("approve-typo").approval_required && e("approve-typo").approval_field_invalid);

    let due = e("days").due.unwrap();
    assert_eq!(due.rule, crate::vault::rotation::RotationRule::Days);
    assert_eq!(due.date.to_string(), "2027-01-30");
    let due = e("date").due.unwrap();
    assert_eq!(due.rule, crate::vault::rotation::RotationRule::Date);
    assert_eq!(due.date.to_string(), "2027-03-15");
    for bad in ["bad-days", "bad-date"] {
        assert!(
            e(bad).rotation_field_invalid && e(bad).due.is_none(),
            "{bad}"
        );
    }
    // Other keys are of no interest.
    assert_eq!(e("extra-keys").uris, [API]);
}

#[tokio::test]
async fn a_secret_that_cannot_be_offered_is_left_out_with_its_reason_and_counted() {
    let r = rig().await;
    let v = || json!({"password": random_secret()});
    r.mock.put("agents/good", v(), bound(API));
    // Deleted (soft) and destroyed versions.
    r.mock.put("agents/deleted", v(), bound(API));
    let deleted_at = deleted_an_hour_ago(&r.clock);
    r.mock
        .with(|s| s.secrets.get_mut("agents/deleted").unwrap().deletion_time = deleted_at.clone());
    r.mock.put("agents/destroyed", v(), bound(API));
    r.mock
        .with(|s| s.secrets.get_mut("agents/destroyed").unwrap().destroyed = true);
    // No binding: absent, empty, a misspelt name, other keys only, no metadata.
    r.mock.put("agents/nobind-a", v(), json!({}));
    r.mock
        .put("agents/nobind-b", v(), json!({"ferrowarden_uris": ""}));
    r.mock
        .put("agents/nobind-c", v(), json!({"ferrowarden_uri": API}));
    r.mock.put("agents/nobind-d", v(), json!({"team": "x"}));
    r.mock.with(|s| {
        s.secrets.insert(
            "agents/nobind-e".into(),
            mock::secret(json!({"password": "x"}), None),
        );
    });
    // A metadata the server would not write.
    let many: serde_json::Map<String, Json> =
        (0..65).map(|i| (format!("k{i}"), json!("v"))).collect();
    r.mock.put("agents/toomany", v(), Json::Object(many));
    // A token that may list but not read.
    r.mock.put("agents/nodata", v(), bound(API));
    r.mock
        .with(|s| s.secrets.get_mut("agents/nodata").unwrap().deny_data = true);
    r.mock.put("agents/nometa", v(), bound(API));
    r.mock
        .with(|s| s.secrets.get_mut("agents/nometa").unwrap().deny_metadata = true);
    // Data that is not a map of keys.
    r.mock.put("agents/baddata", json!(["a", "b"]), bound(API));
    // A name Ferrowarden will not use.
    r.mock.put("agents/bad\u{7}name", v(), bound(API));
    // A secret with a metadata entry and no version yet: nothing to say.
    r.mock.put("agents/noversion", v(), bound(API));
    r.mock.with(|s| {
        let x = s.secrets.get_mut("agents/noversion").unwrap();
        x.version = 0;
    });

    let r = r.synced().await;
    let l = r.listing().await;
    assert_eq!(l.map.keys().collect::<Vec<_>>(), ["good"]);
    let report = l.excluded.expect("something was left out");
    let counts: std::collections::BTreeMap<&str, usize> = report.counts.clone();
    assert_eq!(counts[map::reason::DELETED], 2);
    assert_eq!(counts[map::reason::NO_BINDING], 5);
    assert_eq!(counts[map::reason::MALFORMED_METADATA], 1);
    assert_eq!(counts[map::reason::UNREADABLE], 2);
    assert_eq!(counts[map::reason::MALFORMED_DATA], 1);
    assert_eq!(counts[map::reason::INVALID_PATH], 1);
    assert_eq!(counts.len(), 6, "{counts:?}");
    assert_eq!(report.total(), 12);
    assert_eq!(l.excluded_count, 12);

    // The ids are the opaque ones of the names: stable, and never a path.
    assert_eq!(report.ids.len(), 12);
    let names = [
        "deleted",
        "destroyed",
        "nobind-a",
        "nobind-b",
        "nobind-c",
        "nobind-d",
        "nobind-e",
        "toomany",
        "nodata",
        "nometa",
        "baddata",
    ];
    for id in &report.ids {
        assert!(id.starts_with("kv_") && id.len() == 19, "{id}");
        for n in names {
            assert!(!id.contains(n));
        }
    }
    for n in names {
        // A secret whose metadata could not be read has the id of its name;
        // the others the id of the secret (its name and when it was made).
        let id = if n == "nometa" {
            r.vault.name_id(n)
        } else {
            r.item_of(n)
        };
        assert!(report.ids.contains(&id), "the id of {n} is reported");
    }
    // A secret with no binding is not offered, and its data is not read.
    for n in [
        "nobind-a",
        "nobind-b",
        "nobind-c",
        "nobind-d",
        "nobind-e",
        "deleted",
        "destroyed",
    ] {
        assert_eq!(r.data_reads(n), 0, "{n}");
    }
    // Deleted and destroyed are `GET data` answers of 404 when asked: not
    // asked here, since the metadata says so.
    assert_eq!(r.data_reads("good"), 1);
}

#[tokio::test]
async fn an_undeleted_secret_comes_back_and_a_deleted_one_goes() {
    let r = rig().await;
    r.mock
        .put("agents/a", json!({"password": random_secret()}), bound(API));
    r.mock
        .put("agents/b", json!({"password": random_secret()}), bound(API));
    let r = r.synced().await;
    assert_eq!(r.listing().await.map.len(), 2);

    let deleted_at = deleted_an_hour_ago(&r.clock);
    r.mock
        .with(|s| s.secrets.get_mut("agents/a").unwrap().deletion_time = deleted_at.clone());
    r.vault.sync().await.unwrap();
    let l = r.listing().await;
    assert_eq!(l.map.keys().collect::<Vec<_>>(), ["b"]);
    assert_eq!(l.excluded.unwrap().counts[map::reason::DELETED], 1);
    // The id of a secret that is gone answers "not found".
    let gone = r.item_of("a");
    assert!(matches!(
        r.vault.get_value(Builtin::Password, &gone, "a").await,
        Err(FerroError::CredentialNotFound(_))
    ));

    r.mock
        .with(|s| s.secrets.get_mut("agents/a").unwrap().deletion_time.clear());
    r.vault.sync().await.unwrap();
    assert_eq!(r.listing().await.map.len(), 2);
}

#[tokio::test]
async fn folders_are_followed_and_the_bounds_are_reported() {
    let r = rig().await;
    let v = || json!({"password": random_secret()});
    for name in [
        "agents/a",
        "agents/b",
        "agents/f1/c",
        "agents/f1/f2/d",
        "agents/f1/f2/f3/e",
        "agents/f1/f2/f3/f4/g",
    ] {
        r.mock.put(name, v(), bound(API));
    }
    let limits = Limits {
        max_depth: 2,
        max_secrets: 100,
        max_folders: 100,
    };
    let vault = KvVault::with_limits(&r.kv, r.clock.clone(), false, limits).unwrap();
    vault.self_unlock().await.unwrap();
    vault.sync().await.unwrap();
    let l = vault.list_credentials().await.unwrap();
    // f1 (1) and f2 (2) are listed; f3 would be the third level.
    assert_eq!(
        l.map.keys().map(String::as_str).collect::<Vec<_>>(),
        ["a", "b", "f1/c", "f1/f2/d"]
    );
    let report = l.excluded.unwrap();
    assert_eq!(report.counts[map::reason::TOO_DEEP], 1);
    assert_eq!(report.ids, [vault.name_id("f1/f2/f3")]);

    // Too many secrets: the first ones, in name order, are read.
    let limits = Limits {
        max_depth: 16,
        max_secrets: 3,
        max_folders: 100,
    };
    let vault = KvVault::with_limits(&r.kv, r.clock.clone(), false, limits).unwrap();
    vault.self_unlock().await.unwrap();
    vault.sync().await.unwrap();
    let l = vault.list_credentials().await.unwrap();
    assert_eq!(
        l.map.keys().map(String::as_str).collect::<Vec<_>>(),
        ["a", "b", "f1/c"]
    );
    assert_eq!(l.excluded.unwrap().counts[map::reason::LIMIT_REACHED], 3);

    // Too many folders: the rest are not listed.
    let limits = Limits {
        max_depth: 16,
        max_secrets: 100,
        max_folders: 2,
    };
    let vault = KvVault::with_limits(&r.kv, r.clock.clone(), false, limits).unwrap();
    vault.self_unlock().await.unwrap();
    vault.sync().await.unwrap();
    let l = vault.list_credentials().await.unwrap();
    assert_eq!(
        l.map.keys().map(String::as_str).collect::<Vec<_>>(),
        ["a", "b", "f1/c"]
    );
    assert!(l.excluded.unwrap().counts[map::reason::LIMIT_REACHED] >= 1);
}

#[tokio::test]
async fn a_secret_that_vanishes_between_the_listing_and_its_metadata_is_not_reported() {
    let r = rig().await;
    r.mock.put(
        "agents/ghost",
        json!({"password": random_secret()}),
        bound(API),
    );
    r.mock.put(
        "agents/real",
        json!({"password": random_secret()}),
        bound(API),
    );
    r.mock.with(|s| {
        s.overrides.push(Override {
            prefix: "secret/metadata/agents/ghost".into(),
            status: 404,
            body: r#"{"errors":[]}"#.into(),
            location: None,
        })
    });
    let r = r.synced().await;
    let l = r.listing().await;
    assert_eq!(l.map.keys().collect::<Vec<_>>(), ["real"]);
    assert!(l.excluded.is_none());
}

#[tokio::test]
async fn data_is_read_again_only_when_a_secret_changed() {
    let r = rig().await;
    r.mock
        .put("agents/a", json!({"password": random_secret()}), bound(API));
    r.mock
        .put("agents/b", json!({"token": random_secret()}), bound(API));
    let r = r.synced().await;
    assert_eq!((r.data_reads("a"), r.data_reads("b")), (1, 1));
    r.vault.sync().await.unwrap();
    r.vault.sync().await.unwrap();
    assert_eq!(
        (r.data_reads("a"), r.data_reads("b")),
        (1, 1),
        "unchanged: not read again"
    );
    assert_eq!(
        r.mock.count("GET /v1/secret/metadata/agents/a"),
        3,
        "its metadata is read every time"
    );
    // A new version of `a` gains a key: read again, and the entry follows.
    r.mock.bump(
        "agents/a",
        json!({"password": random_secret(), "username": "u"}),
    );
    r.vault.sync().await.unwrap();
    assert_eq!((r.data_reads("a"), r.data_reads("b")), (2, 1));
    assert!(r.listing().await.map["a"][0].has_username);
}

#[tokio::test]
async fn what_was_left_out_is_reported_once_and_the_count_stays() {
    let r = rig().await;
    r.mock
        .put("agents/a", json!({"password": random_secret()}), json!({}));
    let r = r.synced().await;
    let first = r.listing().await;
    assert_eq!(first.excluded.as_ref().unwrap().total(), 1);
    assert_eq!(first.excluded_count, 1);
    // The same report at the next sync is not handed out again; the count is.
    r.vault.sync().await.unwrap();
    let second = r.listing().await;
    assert!(second.excluded.is_none());
    assert_eq!(second.excluded_count, 1);
    // Reading the listing twice without a sync gives nothing the second time.
    assert!(r.listing().await.excluded.is_none());
    // A change in what is left out is reported.
    r.mock
        .put("agents/b", json!({"password": random_secret()}), json!({}));
    r.vault.sync().await.unwrap();
    let third = r.listing().await;
    assert_eq!(third.excluded.unwrap().total(), 2);
    // Fixing everything: nothing to report, and a count of none.
    r.mock
        .put("agents/a", json!({"password": random_secret()}), bound(API));
    r.mock
        .put("agents/b", json!({"password": random_secret()}), bound(API));
    r.vault.sync().await.unwrap();
    let fourth = r.listing().await;
    assert!(fourth.excluded.is_none() && fourth.excluded_count == 0);
}

#[tokio::test]
async fn a_failed_sync_keeps_the_copy_it_had() {
    let r = rig().await;
    r.mock
        .put("agents/a", json!({"password": random_secret()}), bound(API));
    let r = r.synced().await;
    r.mock.with(|s| s.down = true);
    assert!(matches!(
        r.vault.sync().await,
        Err(FerroError::VaultUnavailable)
    ));
    assert_eq!(r.listing().await.map.len(), 1);
    // Still unlocked: a server that is down is not a locked vault.
    assert_eq!(r.status().await, "unlocked");
    r.mock.with(|s| s.down = false);
    r.vault.sync().await.unwrap();

    // A listing that is not the documented shape is no listing.
    r.mock.with(|s| {
        s.overrides.push(Override {
            prefix: "secret/metadata/agents/".into(),
            status: 200,
            body: r#"{"data":{"keys":"a"}}"#.into(),
            location: None,
        })
    });
    assert!(matches!(
        r.vault.sync().await,
        Err(FerroError::VaultUnavailable)
    ));
    assert_eq!(r.listing().await.map.len(), 1);
}

#[tokio::test]
async fn values_follow_the_mapping_table() {
    let (pw, user, notes, field, other, pending) = (
        random_secret(),
        random_secret(),
        random_secret(),
        random_secret(),
        random_secret(),
        random_secret(),
    );
    let seed: String = random_bytes::<16>()
        .iter()
        .map(|b| char::from(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[usize::from(b & 31)]))
        .collect();
    let r = rig().await;
    r.mock.put(
        "agents/full",
        json!({"password": pw, "username": user, "notes": notes, "totp": seed,
               "api_key": field, "other key": other,
               "ferrowarden_next": pending, "ferrowarden_rotation": "{}",
               "port": 5432, "flag": true, "nothing": null, "blank": "  ", "empty": ""}),
        bound(API),
    );
    let r = r.synced().await;

    assert_eq!(
        r.value("full", Builtin::Password).await.unwrap().as_str(),
        pw
    );
    assert_eq!(
        r.value("full", Builtin::Username).await.unwrap().as_str(),
        user
    );
    assert_eq!(
        r.value("full", Builtin::Notes).await.unwrap().as_str(),
        notes
    );
    assert_eq!(r.field("full", "api_key").await.unwrap().as_str(), field);
    assert_eq!(r.field("full", "other key").await.unwrap().as_str(), other);
    // The code, not the seed.
    let now = unix_now();
    let got = r.value("full", Builtin::Totp).await.unwrap();
    assert_eq!(got.len(), 6);
    assert!(got.bytes().all(|b| b.is_ascii_digit()));
    assert!([totp::code(&seed, now), totp::code(&seed, unix_now())]
        .iter()
        .any(|c| c.as_ref().map(|c| c.as_str()) == Some(got.as_str())));
    assert_ne!(got.as_str(), seed);

    // Which fields are offered: text with characters, never a built-in's
    // key and never Ferrowarden's own.
    let l = r.listing().await;
    let names: Vec<&str> = l.map["full"][0]
        .fields
        .iter()
        .map(|f| f.name.as_str())
        .collect();
    assert_eq!(names, ["api_key", "other key"]);

    // Not found, and nothing else: reserved keys, keys that are not text,
    // built-in keys as fields, a key that is not there.
    for (case, f) in [
        ("rotation's pending value", "ferrowarden_next"),
        ("rotation's record", "ferrowarden_rotation"),
        ("the record in another case", " Ferrowarden_Rotation"),
        ("a number", "port"),
        ("a boolean", "flag"),
        ("null", "nothing"),
        ("white space", "blank"),
        ("empty", "empty"),
        ("a built-in key as a field", "password"),
        ("another", "username"),
        ("absent", "nope"),
    ] {
        assert!(
            matches!(
                r.field("full", f).await,
                Err(FerroError::CredentialNotFound(_))
            ),
            "case {case}"
        );
    }
    // A rotation's pending value is a built-in value (`:next`) ...
    assert_eq!(
        r.value("full", Builtin::Next).await.unwrap().as_str(),
        pending
    );
    // ... and cards are not a thing here.
    assert!(matches!(
        r.value(
            "full",
            Builtin::Card(crate::vault::model::CardValue::Number)
        )
        .await,
        Err(FerroError::CredentialNotFound(_))
    ));
}

#[tokio::test]
async fn the_only_key_is_the_password_and_two_keys_without_one_are_none() {
    let r = rig().await;
    let t = random_secret();
    let (pw, other) = (random_secret(), random_secret());
    r.mock.put("agents/one", json!({"token": t}), bound(API));
    r.mock.put(
        "agents/two",
        json!({"token": random_secret(), "other": random_secret()}),
        bound(API),
    );
    r.mock
        .put("agents/user-only", json!({"username": "u"}), bound(API));
    r.mock.put(
        "agents/blank-pw",
        json!({"password": " ", "other": random_secret()}),
        bound(API),
    );
    r.mock.put(
        "agents/with-pw",
        json!({"password": pw, "token": other}),
        bound(API),
    );
    let r = r.synced().await;
    assert_eq!(r.value("one", Builtin::Password).await.unwrap().as_str(), t);
    assert_eq!(r.field("one", "token").await.unwrap().as_str(), t);
    for n in ["two", "user-only", "blank-pw"] {
        assert!(
            matches!(
                r.value(n, Builtin::Password).await,
                Err(FerroError::CredentialNotFound(_))
            ),
            "{n}"
        );
    }
    assert_eq!(
        r.value("user-only", Builtin::Username)
            .await
            .unwrap()
            .as_str(),
        "u"
    );
    assert_eq!(
        r.value("with-pw", Builtin::Password)
            .await
            .unwrap()
            .as_str(),
        pw
    );
    assert_eq!(r.field("with-pw", "token").await.unwrap().as_str(), other);
    // A TOTP that is not a specification is no code.
    r.mock.put(
        "agents/badtotp",
        json!({"totp": "not base32 !!", "password": random_secret()}),
        bound(API),
    );
    r.vault.sync().await.unwrap();
    assert!(matches!(
        r.value("badtotp", Builtin::Totp).await,
        Err(FerroError::CredentialNotFound(_))
    ));
}

#[tokio::test]
async fn a_value_is_read_when_it_is_used_so_a_change_applies_at_once() {
    let r = rig().await;
    let (old, new) = (random_secret(), random_secret());
    r.mock.put("agents/a", json!({"password": old}), bound(API));
    let r = r.synced().await;
    assert_eq!(r.value("a", Builtin::Password).await.unwrap().as_str(), old);
    let reads = r.data_reads("a");
    // Another request, another read.
    r.value("a", Builtin::Password).await.unwrap();
    assert_eq!(r.data_reads("a"), reads + 1);

    // Changed since the sync: the new value, with no sync in between.
    r.mock.bump("agents/a", json!({"password": new}));
    assert_eq!(r.value("a", Builtin::Password).await.unwrap().as_str(), new);
    // The password is gone from the data since the sync: not found.
    r.mock.bump("agents/a", json!({"other": "x", "more": "y"}));
    assert!(matches!(
        r.value("a", Builtin::Password).await,
        Err(FerroError::CredentialNotFound(_))
    ));
}

#[tokio::test]
async fn a_secret_deleted_since_the_sync_is_not_found() {
    let r = rig().await;
    r.mock
        .put("agents/a", json!({"password": random_secret()}), bound(API));
    r.mock
        .put("agents/b", json!({"password": random_secret()}), bound(API));
    r.mock
        .put("agents/c", json!({"password": random_secret()}), bound(API));
    let r = r.synced().await;
    let ids: std::collections::BTreeMap<&str, String> = [
        ("a", r.id("a").await),
        ("b", r.id("b").await),
        ("c", r.id("c").await),
    ]
    .into();
    let deleted_at = deleted_an_hour_ago(&r.clock);
    r.mock.with(|s| {
        s.secrets.get_mut("agents/a").unwrap().deletion_time = deleted_at.clone();
        s.secrets.get_mut("agents/b").unwrap().destroyed = true;
        s.secrets.remove("agents/c");
    });
    for n in ["a", "b", "c"] {
        let id = ids[n].clone();
        assert!(
            matches!(
                r.vault.get_value(Builtin::Password, &id, n).await,
                Err(FerroError::CredentialNotFound(_))
            ),
            "{n}"
        );
        assert!(matches!(
            r.vault.get_field(&id, "f", n).await,
            Err(FerroError::CredentialNotFound(_))
        ));
    }
    // Still unlocked: that is the secret's state, not the token's.
    assert_eq!(r.status().await, "unlocked");
    // An id the backend never listed is not found either, without a request.
    let before = r.mock.log().len();
    assert!(matches!(
        r.vault
            .get_value(Builtin::Password, "kv_0000000000000000", "x")
            .await,
        Err(FerroError::CredentialNotFound(_))
    ));
    assert_eq!(r.mock.log().len(), before);
}

// ── A secret made again is a new item ────────────────────────────────────────

#[tokio::test]
async fn a_new_version_keeps_the_id_and_a_secret_made_again_gets_a_new_one() {
    let r = rig().await;
    r.mock
        .put("agents/a", json!({"password": random_secret()}), bound(API));
    let r = r.synced().await;
    let first = r.id("a").await;

    // A new version is the same secret.
    r.mock
        .bump("agents/a", json!({"password": random_secret()}));
    r.vault.sync().await.unwrap();
    assert_eq!(r.id("a").await, first, "a new version is the same item");

    // Deleted with its metadata and written again at the same path: another
    // secret, with another id.
    let new = random_secret();
    r.mock
        .remake("agents/a", json!({"password": new}), bound(API));
    r.vault.sync().await.unwrap();
    let second = r.id("a").await;
    assert_ne!(second, first, "a secret made again is a new item");
    assert_eq!(second, r.item_of("a"));
    assert!(matches!(
        r.vault.get_value(Builtin::Password, &first, "a").await,
        Err(FerroError::CredentialNotFound(_))
    ));
    let read = r
        .vault
        .get_value(Builtin::Password, &second, "a")
        .await
        .unwrap();
    assert!(read.as_str() == new, "the new secret is read by its own id");
}

#[tokio::test]
async fn a_secret_made_again_since_the_sync_is_not_read_under_the_old_id() {
    for omit_metadata in [false, true] {
        let r = rig().await;
        r.mock
            .put("agents/a", json!({"password": random_secret()}), bound(API));
        let r = r.synced().await;
        r.mock.with(|s| s.omit_data_metadata = omit_metadata);
        let id = r.id("a").await;
        // A new version since the sync is the same secret: read. Without
        // the metadata in the data answer, which version was read is not
        // known: refused until the next sync, then read.
        let bumped = random_secret();
        r.mock.bump("agents/a", json!({"password": bumped}));
        if omit_metadata {
            assert!(matches!(
                r.vault.get_value(Builtin::Password, &id, "a").await,
                Err(FerroError::CredentialChanged(_))
            ));
            r.vault.sync().await.unwrap();
            assert_eq!(r.id("a").await, id, "the same secret");
        }
        let read = r
            .vault
            .get_value(Builtin::Password, &id, "a")
            .await
            .unwrap();
        assert!(read.as_str() == bumped, "a new version is read");

        // Made again, with the same binding: refused under the old id.
        r.mock
            .remake("agents/a", json!({"password": random_secret()}), bound(API));
        assert!(
            matches!(
                r.vault.get_value(Builtin::Password, &id, "a").await,
                Err(FerroError::CredentialChanged(_))
            ),
            "omit_metadata={omit_metadata}"
        );
        assert!(matches!(
            r.vault.get_field(&id, "password", "a").await,
            Err(FerroError::CredentialChanged(_))
        ));
    }
}

#[tokio::test]
async fn a_secret_made_again_at_the_synced_version_with_the_same_settings_is_refused() {
    for omit_metadata in [false, true] {
        let r = rig().await;
        r.mock
            .put("agents/a", json!({"password": random_secret()}), bound(API));
        let r = r.synced().await;
        r.mock.with(|s| s.omit_data_metadata = omit_metadata);
        let id = r.id("a").await;
        // Deleted and made again: version 1 again, the same settings, only
        // written later (and made later).
        r.mock
            .remake("agents/a", json!({"password": random_secret()}), bound(API));
        assert_eq!(r.mock.with(|s| s.secrets["agents/a"].version), 1);
        assert!(
            matches!(
                r.vault.get_value(Builtin::Password, &id, "a").await,
                Err(FerroError::CredentialChanged(_))
            ),
            "omit_metadata={omit_metadata}"
        );
    }
}

#[tokio::test]
async fn the_settings_judged_are_those_that_came_with_the_values() {
    let r = rig().await;
    r.mock
        .put("agents/a", json!({"password": random_secret()}), bound(API));
    let r = r.synced().await;
    let id = r.id("a").await;
    // A new version is marked as an SSH key, with key text where the
    // password was ...
    r.mock
        .bump("agents/a", json!({"password": random_secret()}));
    r.mock.with(|s| {
        s.secrets.get_mut("agents/a").unwrap().custom =
            Some(json!({"ferrowarden_uris": API, "ferrowarden_kind": "ssh_key"}));
        // ... and right after the data is read, the next version is
        // ordinary again: the metadata read that follows sees that one.
        s.after_read_custom.push(("agents/a".into(), bound(API)));
    });
    assert!(matches!(
        r.vault.get_value(Builtin::Password, &id, "a").await,
        Err(FerroError::CredentialChanged(_))
    ));
    assert_eq!(
        r.mock.with(|s| s.secrets["agents/a"].version),
        3,
        "the later version was written"
    );
}

#[tokio::test]
async fn a_secret_made_again_with_the_same_version_and_time_is_read_again() {
    let r = rig().await;
    r.mock
        .put("agents/a", json!({"password": random_secret()}), bound(API));
    let r = r.synced().await;
    assert!(r.listing().await.map["a"][0].fields.is_empty());
    // Made again with other keys, at the version and update time the old one
    // had: only when it was made tells the two apart.
    let (version, updated) = r.mock.with(|s| {
        let x = &s.secrets["agents/a"];
        (x.version, x.updated.clone())
    });
    r.mock
        .remake("agents/a", json!({"region": random_secret()}), bound(API));
    r.mock.with(|s| {
        let x = s.secrets.get_mut("agents/a").unwrap();
        x.version = version;
        x.updated = updated;
    });
    r.vault.sync().await.unwrap();
    let entry = &r.listing().await.map["a"][0];
    assert!(
        entry.fields.iter().any(|f| f.name == "region"),
        "the new secret's keys, not the cached ones"
    );
}

#[tokio::test]
async fn metadata_without_its_creation_time_is_malformed() {
    for created in [None, Some("")] {
        let r = rig().await;
        r.mock
            .put("agents/a", json!({"password": random_secret()}), bound(API));
        r.mock
            .put("agents/b", json!({"password": random_secret()}), bound(API));
        let mut body = json!({"data": {"current_version": 1,
            "custom_metadata": bound(API), "updated_time": "2026-11-01T10:00:00Z",
            "versions": {"1": {"created_time": "2026-11-01T10:00:00Z",
                "deletion_time": "", "destroyed": false}}}});
        if let Some(t) = created {
            body["data"]["created_time"] = json!(t);
        }
        r.mock.with(|s| {
            s.overrides.push(Override {
                prefix: "secret/metadata/agents/a".into(),
                status: 200,
                body: body.to_string(),
                location: None,
            })
        });
        let r = r.synced().await;
        let l = r.listing().await;
        assert_eq!(l.map.keys().collect::<Vec<_>>(), ["b"], "{created:?}");
        let report = l.excluded.unwrap();
        assert_eq!(report.counts[map::reason::MALFORMED_METADATA], 1);
        assert_eq!(report.ids, [r.vault.name_id("a")]);
    }
}

#[tokio::test]
async fn a_policy_that_refuses_a_secret_is_an_error_and_not_a_lock() {
    let r = rig().await;
    for n in ["a", "b", "c"] {
        r.mock.put(
            &format!("agents/{n}"),
            json!({"password": random_secret()}),
            bound(API),
        );
    }
    let r = r.synced().await;
    r.mock.with(|s| {
        for n in ["a", "b", "c"] {
            s.secrets.get_mut(&format!("agents/{n}")).unwrap().deny_data = true;
        }
    });
    r.mock.clear_log();
    for n in ["a", "b", "c"] {
        let err = r.value(n, Builtin::Password).await.unwrap_err();
        assert!(matches!(err, FerroError::Internal(_)), "{n}");
    }
    assert_eq!(r.status().await, "unlocked");
    // The token was confirmed once, not once per refusal.
    assert_eq!(r.mock.count("lookup-self"), 1);
    // After the confirmation has aged, one look-up serves the next refusals.
    r.clock.advance(secs(120));
    r.mock.clear_log();
    for n in ["a", "b", "c"] {
        r.value(n, Builtin::Password).await.unwrap_err();
    }
    assert_eq!(r.mock.count("lookup-self"), 1);
    assert_eq!(
        r.mock.count("approle/login"),
        0,
        "a good token is never replaced"
    );
}

#[tokio::test]
async fn data_that_is_not_a_map_is_an_error_not_a_value() {
    let r = rig().await;
    r.mock
        .put("agents/a", json!({"password": random_secret()}), bound(API));
    let r = r.synced().await;
    r.mock
        .with(|s| s.secrets.get_mut("agents/a").unwrap().data = json!("just text"));
    let err = r.value("a", Builtin::Password).await.unwrap_err();
    assert!(matches!(err, FerroError::Internal(_)));
}

// ── The token's life ──────────────────────────────────────────────────────────

fn ttl(v: &Json) -> Option<u64> {
    v["token_ttl_secs"].as_u64()
}

#[tokio::test]
async fn the_status_shows_the_mount_the_method_and_the_time_left_and_never_the_token() {
    let r = rig().await.unlocked().await;
    let status = r.vault.backend_status().await.unwrap();
    assert_eq!(status["mount"], "secret");
    assert_eq!(status["auth"], "approle");
    assert_eq!(ttl(&status), Some(3600));
    r.clock.advance(secs(600));
    assert_eq!(ttl(&r.vault.backend_status().await.unwrap()), Some(3000));
    let text = status.to_string();
    for t in r.every_token() {
        assert!(!text.contains(&t));
    }
    assert!(!text.contains(&r.mock.address()), "not the address either");

    // A token that does not end has no time left to show; a locked vault has none.
    let (r, _) = token_rig(0, false).await;
    let r = r.unlocked().await;
    assert_eq!(
        r.vault.backend_status().await.unwrap()["token_ttl_secs"],
        Json::Null
    );
    r.vault.lock().await;
    assert_eq!(
        r.vault.backend_status().await.unwrap()["token_ttl_secs"],
        Json::Null
    );
}

#[tokio::test]
async fn the_token_is_renewed_at_two_thirds_of_its_lease() {
    let r = rig().await;
    r.mock.with(|s| {
        s.login_lease = 90;
        s.renew_lease = 90;
    });
    let r = r.unlocked().await;
    r.clock.advance(secs(59));
    r.vault.maintain().await;
    assert_eq!(r.mock.count("renew-self"), 0, "not yet");
    r.clock.advance(secs(2));
    r.vault.maintain().await;
    assert_eq!(r.mock.count("renew-self"), 1);
    // The lease starts over from the renewal.
    assert_eq!(ttl(&r.vault.backend_status().await.unwrap()), Some(90));
    r.clock.advance(secs(59));
    r.vault.maintain().await;
    assert_eq!(r.mock.count("renew-self"), 1);
    r.clock.advance(secs(2));
    r.vault.maintain().await;
    assert_eq!(r.mock.count("renew-self"), 2);
    // No new login was needed.
    assert_eq!(
        (r.vault.login_count(), r.mock.count("approle/login")),
        (1, 1)
    );
    assert_eq!(r.status().await, "unlocked");
}

#[tokio::test]
async fn a_refused_renewal_means_an_approle_login_again() {
    let r = rig().await;
    r.mock.with(|s| {
        s.login_lease = 90;
        s.renew = Renew::Refuse;
    });
    let r = r.synced_with_one_item().await;
    r.clock.advance(secs(61));
    r.vault.maintain().await;
    assert_eq!(r.mock.count("renew-self"), 1);
    assert_eq!(r.vault.login_count(), 2);
    assert_eq!(r.mock.count("approle/login"), 2);
    // The new token works, and the state was not touched by it.
    assert_eq!(r.status().await, "unlocked");
    assert!(r.value("a", Builtin::Password).await.is_ok());
    assert_eq!(ttl(&r.vault.backend_status().await.unwrap()), Some(90));
}

impl Rig {
    /// Synced, with one item `a` (a KV secret holding a random password).
    async fn synced_with_one_item(self) -> Self {
        self.mock
            .put("agents/a", json!({"password": random_secret()}), bound(API));
        self.synced().await
    }
}

#[tokio::test]
async fn the_maximum_lifetime_means_an_approle_login_again_before_the_token_ends() {
    let r = rig().await;
    r.mock.with(|s| {
        s.login_lease = 3600;
        // The renewal comes back with what is left of the maximum.
        s.renew_lease = 1200;
    });
    let r = r.unlocked().await;
    r.clock.advance(secs(2401));
    r.vault.maintain().await;
    assert_eq!(r.mock.count("renew-self"), 1);
    assert_eq!(
        r.vault.login_count(),
        2,
        "logged in again at once, not when it ended"
    );
    assert_eq!(r.status().await, "unlocked");
    assert_eq!(ttl(&r.vault.backend_status().await.unwrap()), Some(3600));
}

#[tokio::test]
async fn a_renewal_that_could_not_be_made_is_tried_again_soon() {
    let r = rig().await;
    r.mock.with(|s| {
        s.login_lease = 90;
        s.renew = Renew::Fail;
    });
    let r = r.unlocked().await;
    r.clock.advance(secs(61));
    r.vault.maintain().await;
    assert_eq!(r.mock.count("renew-self"), 1);
    // Not a refusal: no new login, and still unlocked.
    assert_eq!(r.vault.login_count(), 1);
    r.clock.advance(secs(9));
    r.vault.maintain().await;
    assert_eq!(r.mock.count("renew-self"), 1, "ten seconds have not passed");
    r.clock.advance(secs(2));
    r.mock.with(|s| s.renew = Renew::Grant);
    r.vault.maintain().await;
    assert_eq!(r.mock.count("renew-self"), 2);
    assert_eq!(ttl(&r.vault.backend_status().await.unwrap()), Some(3600));
}

#[tokio::test]
async fn an_expired_approle_token_is_replaced_by_the_next_request() {
    let r = rig().await;
    r.mock.with(|s| s.login_lease = 100);
    let r = r.synced_with_one_item().await;
    r.clock.advance(secs(101));
    assert!(r.value("a", Builtin::Password).await.is_ok());
    assert_eq!(r.vault.login_count(), 2);
    assert_eq!(r.status().await, "unlocked");
    // The same through the upkeep pass.
    r.clock.advance(secs(101));
    r.vault.maintain().await;
    assert_eq!(r.vault.login_count(), 3);
}

#[tokio::test]
async fn an_approle_login_that_is_refused_locks_with_the_cause() {
    let r = rig().await;
    r.mock.with(|s| s.login_lease = 100);
    let r = r.synced_with_one_item().await;
    r.mock.with(|s| s.secret_id = random_secret());
    r.clock.advance(secs(101));
    let err = r.value("a", Builtin::Password).await.unwrap_err();
    assert!(matches!(err, FerroError::VaultLocked));
    assert_eq!(r.vault.lock_cause(), "token_expired");
    assert_eq!(r.status().await, "locked");
    assert_eq!(ttl(&r.vault.backend_status().await.unwrap()), None);

    // Putting it right and signing in again recovers.
    let secret = random_secret();
    std::fs::write(&r.kv.secret_id_file, &secret).unwrap();
    r.mock.with(|s| s.secret_id = secret);
    r.vault.self_unlock().await.unwrap();
    assert_eq!(r.status().await, "unlocked");
    assert_eq!(r.vault.lock_cause(), "vault_locked");
}

#[tokio::test]
async fn a_static_token_that_expires_locks_the_backend() {
    let (r, _) = token_rig(100, true).await;
    r.mock
        .put("agents/a", json!({"password": random_secret()}), bound(API));
    let r = r.synced().await;
    r.mock.with(|s| s.renew = Renew::Refuse);
    // The renewal is refused: nothing to do about it, no login.
    r.clock.advance(secs(67));
    r.vault.maintain().await;
    assert_eq!(r.mock.count("renew-self"), 1);
    assert_eq!(r.mock.count("approle/login"), 0);
    r.clock.advance(secs(20));
    r.vault.maintain().await;
    assert_eq!(r.mock.count("renew-self"), 1, "it stopped asking");
    assert!(
        r.value("a", Builtin::Password).await.is_ok(),
        "used until it ends"
    );
    r.clock.advance(secs(20));
    let err = r.value("a", Builtin::Password).await.unwrap_err();
    assert!(matches!(err, FerroError::VaultLocked));
    assert_eq!(r.vault.lock_cause(), "token_expired");
    assert_eq!(r.status().await, "locked");
    assert!(matches!(r.vault.sync().await, Err(FerroError::VaultLocked)));
    // The expired token is gone from memory: nothing more is asked with it.
    r.mock.clear_log();
    assert!(r.vault.get_field("kv_x", "f", "x").await.is_err());
    assert!(r.mock.log().is_empty());
}

#[tokio::test]
async fn a_renewable_static_token_is_renewed_and_lasts() {
    let (r, _) = token_rig(90, true).await;
    r.mock.with(|s| s.renew_lease = 90);
    let r = r.unlocked().await;
    for _ in 0..3 {
        r.clock.advance(secs(61));
        r.vault.maintain().await;
    }
    assert_eq!(r.mock.count("renew-self"), 3);
    assert_eq!(r.status().await, "unlocked");
    assert_eq!(r.mock.count("approle/login"), 0);
}

#[tokio::test]
async fn a_static_token_near_its_maximum_lifetime_is_not_replaced() {
    let (r, _) = token_rig(3600, true).await;
    r.mock.with(|s| s.renew_lease = 600);
    let r = r.unlocked().await;
    r.clock.advance(secs(2401));
    r.vault.maintain().await;
    assert_eq!(r.mock.count("renew-self"), 1);
    assert_eq!(r.mock.count("approle/login"), 0);
    assert_eq!(r.status().await, "unlocked");
}

#[tokio::test]
async fn a_token_that_does_not_expire_is_never_renewed() {
    let (r, _) = token_rig(0, false).await;
    let r = r.unlocked().await;
    r.clock.advance(secs(10_000_000));
    r.vault.maintain().await;
    assert_eq!(r.mock.count("renew-self"), 0);
    assert_eq!(r.status().await, "unlocked");
}

#[tokio::test]
async fn a_revoked_approle_token_is_replaced_by_one_login() {
    let r = rig().await.synced_with_one_item().await;
    r.mock.revoke_all();
    // The read is refused; the token is confirmed gone; one login; it works.
    assert!(r.value("a", Builtin::Password).await.is_ok());
    assert_eq!(r.vault.login_count(), 2);
    assert_eq!(r.status().await, "unlocked");
    // A sync after a revocation does the same.
    r.mock.revoke_all();
    r.vault.sync().await.unwrap();
    assert_eq!(r.vault.login_count(), 3);
    assert_eq!(r.listing().await.map.len(), 1);
}

#[tokio::test]
async fn a_revoked_token_locks_with_the_cause_when_nothing_can_replace_it() {
    // A static token.
    let (r, _) = token_rig(600, true).await;
    r.mock
        .put("agents/a", json!({"password": random_secret()}), bound(API));
    let r = r.synced().await;
    r.mock.revoke_all();
    let err = r.value("a", Builtin::Password).await.unwrap_err();
    assert!(matches!(err, FerroError::VaultLocked));
    assert_eq!(r.vault.lock_cause(), "token_revoked");
    assert_eq!(r.status().await, "locked");

    // AppRole, with a login that is now refused.
    let r = rig().await.synced_with_one_item().await;
    r.mock.revoke_all();
    r.mock.with(|s| s.secret_id = random_secret());
    assert!(matches!(r.vault.sync().await, Err(FerroError::VaultLocked)));
    assert_eq!(r.vault.lock_cause(), "token_revoked");
    assert_eq!(r.status().await, "locked");
    // A server that is down is not a revoked token.
    let r = rig().await.synced_with_one_item().await;
    r.mock.revoke_all();
    r.mock.with(|s| s.down = true);
    assert!(matches!(
        r.value("a", Builtin::Password).await,
        Err(FerroError::VaultUnavailable)
    ));
    assert_eq!(r.status().await, "unlocked");
}

#[tokio::test]
async fn locking_drops_the_token_and_revokes_nothing() {
    let r = rig().await.synced_with_one_item().await;
    r.mock.clear_log();
    r.vault.lock().await;
    assert!(
        r.mock.log().is_empty(),
        "locking asks the server for nothing"
    );
    assert_eq!(r.status().await, "locked");
    assert_eq!(ttl(&r.vault.backend_status().await.unwrap()), None);
    assert!(matches!(
        r.vault.list_credentials().await,
        Err(FerroError::VaultLocked)
    ));
    assert!(matches!(r.vault.sync().await, Err(FerroError::VaultLocked)));
    assert!(matches!(
        r.vault
            .get_value(Builtin::Password, &r.item_of("a"), "a")
            .await,
        Err(FerroError::VaultLocked)
    ));
    assert!(r.mock.log().is_empty());
    // The token is still valid at the server: nothing was revoked.
    assert!(r.mock.with(|s| s.tokens.values().all(|t| t.valid)));
    // Signing in again is "unlock again".
    r.vault.self_unlock().await.unwrap();
    r.vault.sync().await.unwrap();
    assert!(r.value("a", Builtin::Password).await.is_ok());
}

#[tokio::test]
async fn a_forbidden_read_during_the_upkeep_is_not_a_lock() {
    // The upkeep pass of a locked backend does nothing.
    let r = rig().await;
    r.vault.maintain().await;
    assert!(r.mock.log().is_empty());
    let r = r.synced_with_one_item().await;
    r.vault.lock().await;
    r.mock.clear_log();
    r.clock.advance(secs(100_000));
    r.vault.maintain().await;
    assert!(r.mock.log().is_empty());
}

// ── Reunlock, events and the rest of Ferrowarden ──────────────────────────────

fn state_for(r: &Rig) -> Arc<crate::state::AppState> {
    state_with(r, json!({}))
}

/// The state of the whole service over this backend; `extra` adds settings of
/// the top level.
fn state_with(r: &Rig, extra: Json) -> Arc<crate::state::AppState> {
    state_result(r, extra).unwrap()
}

/// [`state_with`], and the error when the state cannot be built.
fn state_result(r: &Rig, extra: Json) -> FerroResult<Arc<crate::state::AppState>> {
    let mut cfg = json!({
        "unlock_mode": "file",
        "vault": {
            "backend": "kv",
            "kv": {
                "address": r.kv.address,
                "ca_file": r.kv.ca_file,
                "prefix": "agents/",
                "auth": r.kv.auth.as_str(),
                "role_id_file": r.kv.role_id_file,
                "secret_id_file": r.kv.secret_id_file,
                "token_file": r.kv.token_file,
            }
        }
    });
    cfg.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    let mut cfg: crate::config::Config = serde_json::from_value(cfg).unwrap();
    // Never read from a config file: set as the loader would.
    cfg.admin_key = "a".repeat(32).into();
    crate::state::AppState::try_new(cfg, Arc::new(crate::events::EventLog::buffer_only(200)))
        .map(Arc::new)
}

/// The id the KV backend of `state` gives the secret of this name (under the
/// prefix `agents/`) as it is in the mock of `r` now.
fn id_in(r: &Rig, state: &crate::state::AppState, name: &str) -> String {
    match &*state.vault {
        crate::vault::ActiveVault::Kv(v) => {
            v.item_id(name, &r.mock.made(&format!("agents/{name}")))
        }
        _ => panic!("not the KV backend"),
    }
}

fn events_text(state: &crate::state::AppState) -> String {
    state
        .events
        .recent(200)
        .iter()
        .map(|e| serde_json::to_string(&**e).unwrap())
        .collect::<Vec<_>>()
        .join("\n")
}

fn actions(state: &crate::state::AppState, action: &str) -> Vec<Json> {
    state
        .events
        .recent(200)
        .iter()
        .map(|e| serde_json::to_value(&**e).unwrap())
        .filter(|v| v["event"]["action"] == action)
        .collect()
}

#[tokio::test]
async fn unlocking_runs_through_the_refresher_and_reports_the_method() {
    let r = rig().await;
    r.mock.put(
        "agents/apps/db-admin",
        json!({"password": random_secret()}),
        bound(API),
    );
    r.mock.put(
        "agents/unbound-thing",
        json!({"password": random_secret()}),
        json!({}),
    );
    let state = state_for(&r);
    crate::vault::refresh::unlock_from_file(&state, "file")
        .await
        .unwrap();
    assert!(!state.is_locked().await);
    assert_eq!(state.credentials.read().await.len(), 1);

    let unlocks = actions(&state, "vault_unlock");
    assert_eq!(unlocks.len(), 1);
    assert_eq!(unlocks[0]["ferrowarden"]["details"]["mode"], "approle");
    let syncs = actions(&state, "vault_sync");
    assert_eq!(syncs.len(), 1);
    let d = &syncs[0]["ferrowarden"]["details"];
    assert_eq!(d["credential_count"], 1);
    assert_eq!(d["excluded"], 1);
    assert_eq!(d["excluded_reasons"]["no_binding"], 1);
    assert_eq!(
        d["excluded_ids"],
        json!([id_in(&r, &state, "unbound-thing")])
    );

    // Not a name, not a path, not a value, not a token, in any event.
    let text = events_text(&state);
    for needle in ["unbound-thing", "db-admin", "apps/", "agents/"] {
        assert!(!text.contains(needle), "an event names a secret: {needle}");
    }
    for t in r.every_token() {
        assert!(!text.contains(&t));
    }
    let (role, secret_id) = r.mock.with(|s| (s.role_id.clone(), s.secret_id.clone()));
    assert!(!text.contains(&role) && !text.contains(&secret_id));
    assert!(!text.contains(&r.mock.address()));
}

#[tokio::test]
async fn a_failed_sign_in_is_a_failed_unlock_event_without_a_secret() {
    let r = rig().await;
    let wrong = random_secret();
    r.mock.with(|s| s.secret_id = wrong.clone());
    let state = state_for(&r);
    assert!(crate::vault::refresh::unlock_from_file(&state, "file")
        .await
        .is_err());
    let unlocks = actions(&state, "vault_unlock");
    assert_eq!(unlocks[0]["event"]["outcome"], "failure");
    assert_eq!(unlocks[0]["ferrowarden"]["details"]["mode"], "approle");
    assert!(state.is_locked().await);
    assert!(!events_text(&state).contains(&wrong));
}

#[tokio::test]
async fn the_reunlock_path_logs_in_again_after_the_token_went() {
    let r = rig().await;
    r.mock
        .put("agents/a", json!({"password": random_secret()}), bound(API));
    let state = state_for(&r);
    crate::vault::refresh::unlock_from_file(&state, "file")
        .await
        .unwrap();

    // The refresher found the vault locked (a revoked token, no login).
    state.set_locked("token_revoked").await;
    assert!(state.is_locked().await);
    assert!(state.credentials.read().await.is_empty());
    assert_eq!(
        actions(&state, "vault_lock")[0]["ferrowarden"]["details"]["cause"],
        "token_revoked"
    );

    assert!(crate::vault::refresh::reunlock_if_possible(&state).await);
    assert!(!state.is_locked().await);
    assert_eq!(state.credentials.read().await.len(), 1);
    let unlocks = actions(&state, "vault_unlock");
    assert_eq!(unlocks.len(), 2);
    assert!(unlocks
        .iter()
        .all(|u| u["ferrowarden"]["details"]["mode"] == "approle"));

    // With the secret ID wrong, it stays locked and says so.
    state.set_locked("vault_locked").await;
    r.mock.with(|s| s.secret_id = random_secret());
    assert!(!crate::vault::refresh::reunlock_if_possible(&state).await);
    assert!(state.is_locked().await);
}

#[tokio::test]
async fn a_token_that_goes_while_a_request_runs_is_a_vault_lock_event_with_its_cause() {
    let (r, _) = token_rig(600, true).await;
    r.mock
        .put("agents/a", json!({"password": random_secret()}), bound(API));
    let state = state_for(&r);
    crate::vault::refresh::unlock_from_file(&state, "file")
        .await
        .unwrap();
    assert_eq!(
        actions(&state, "vault_unlock")[0]["ferrowarden"]["details"]["mode"],
        "token"
    );
    r.mock.revoke_all();
    // The refresher's sync finds the token gone.
    let err = crate::vault::refresh::refresh_credentials(&state)
        .await
        .unwrap_err();
    assert!(matches!(err, FerroError::VaultLocked));
    assert!(state.is_locked().await);
    let locks = actions(&state, "vault_lock");
    assert_eq!(locks.len(), 1);
    assert_eq!(locks[0]["ferrowarden"]["details"]["cause"], "token_revoked");
    // The token file still holds the revoked token: a re-login fails.
    assert!(!crate::vault::refresh::reunlock_if_possible(&state).await);
    // A new token in the file recovers it.
    let fresh = r.mock.with(|s| s.mint(600, true));
    std::fs::write(&r.kv.token_file, &fresh).unwrap();
    assert!(crate::vault::refresh::reunlock_if_possible(&state).await);
    assert!(!state.is_locked().await);
}

// ── Nothing leaks ─────────────────────────────────────────────────────────────

/// Every secret the scenarios below use, to look for in what they produce.
struct Secrets(Vec<String>);

impl Secrets {
    fn leaked_in(&self, text: &str) -> Vec<usize> {
        self.0
            .iter()
            .enumerate()
            .filter(|(_, s)| text.contains(s.as_str()))
            .map(|(i, _)| i)
            .collect()
    }
}

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
    type Writer = Capture;
    fn make_writer(&'a self) -> Capture {
        self.clone()
    }
}

#[tokio::test]
async fn no_token_value_or_credential_is_in_any_error_event_or_log_line() {
    let logs = Capture::default();
    let _guard = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_env_filter("ferrowarden=trace")
            .finish(),
    );

    let (pw, user, note, field) = (
        random_secret(),
        random_secret(),
        random_secret(),
        random_secret(),
    );
    let r = rig().await;
    r.mock.put(
        "agents/payments/stripe",
        json!({"password": pw, "username": user, "notes": note, "f": field}),
        bound(API),
    );
    r.mock.put(
        "agents/payments/denied",
        json!({"password": random_secret()}),
        bound(API),
    );
    r.mock.with(|s| {
        s.secrets
            .get_mut("agents/payments/denied")
            .unwrap()
            .deny_data = true
    });
    let state = state_for(&r);

    // Every kind of failure and success, collecting what they say.
    let mut said: Vec<String> = Vec::new();
    let mut note_err = |e: &FerroError| said.push(msg(e));

    // Bad credentials, then good ones.
    let (role, secret_id) = r.mock.with(|s| (s.role_id.clone(), s.secret_id.clone()));
    let wrong = random_secret();
    r.mock.with(|s| s.secret_id = wrong.clone());
    note_err(&r.vault.self_unlock().await.unwrap_err());
    r.mock.with(|s| s.secret_id = secret_id.clone());
    // Over-privileged and with the wrong mount.
    r.mock
        .with(|s| s.default_caps = vec!["read".into(), "list".into(), "delete".into()]);
    note_err(&r.vault.self_unlock().await.unwrap_err());
    r.mock
        .with(|s| s.default_caps = vec!["read".into(), "list".into()]);
    r.mock.with(|s| s.mount_version = None);
    note_err(&r.vault.self_unlock().await.unwrap_err());
    r.mock.with(|s| s.mount_version = Some("2".into()));
    note_err(&r.vault.unlock(random_secret().into()).await.unwrap_err());
    // Unreachable.
    r.mock.with(|s| s.down = true);
    note_err(&r.vault.self_unlock().await.unwrap_err());
    r.mock.with(|s| s.down = false);

    crate::vault::refresh::unlock_from_file(&state, "file")
        .await
        .unwrap();
    let id = id_in(&r, &state, "payments/stripe");
    for which in [
        Builtin::Password,
        Builtin::Username,
        Builtin::Notes,
        Builtin::Totp,
        Builtin::Next,
    ] {
        if let Err(e) = state.vault.get_value(which, &id, "payments/stripe").await {
            note_err(&e);
        }
    }
    note_err(
        &state
            .vault
            .get_field(&id, "nope", "payments/stripe")
            .await
            .unwrap_err(),
    );
    note_err(
        &state
            .vault
            .get_value(
                Builtin::Password,
                &id_in(&r, &state, "payments/denied"),
                "payments/denied",
            )
            .await
            .unwrap_err(),
    );
    // A revoked token, a lock, a server that went away.
    r.mock.revoke_all();
    r.mock.with(|s| s.secret_id = random_secret());
    note_err(
        &state
            .vault
            .get_value(Builtin::Password, &id, "payments/stripe")
            .await
            .unwrap_err(),
    );
    note_err(&state.vault.sync().await.unwrap_err());
    state.set_locked("token_revoked").await;
    note_err(
        &state
            .vault
            .get_value(Builtin::Password, &id, "payments/stripe")
            .await
            .unwrap_err(),
    );

    let mut every = vec![pw.clone(), user, note, field, role, secret_id, wrong];
    every.extend(r.every_token());
    let secrets = Secrets(every);
    let mut all = said.join("\n");
    all.push_str(&events_text(&state));
    all.push_str(&String::from_utf8_lossy(&logs.0.lock().unwrap()));
    assert!(!said.is_empty());
    // Which secret leaked is a number, not the secret.
    assert_eq!(
        secrets.leaked_in(&all),
        Vec::<usize>::new(),
        "an error, event or log line holds a secret"
    );
    // The names, the paths and the address are not in the events either.
    let events = events_text(&state);
    for needle in ["payments", "stripe", "agents/", r.mock.address().as_str()] {
        assert!(!events.contains(needle), "an event holds {needle}");
    }
    // ... nor in the log lines.
    let log_text = String::from_utf8_lossy(&logs.0.lock().unwrap()).into_owned();
    for needle in ["payments", "stripe", "agents/", r.mock.address().as_str()] {
        assert!(!log_text.contains(needle), "a log line holds {needle}");
    }
    assert!(!log_text.is_empty(), "the capture works");
}

#[tokio::test]
async fn shutting_down_revokes_the_approle_token_and_locks() {
    let r = rig().await.synced_with_one_item().await;
    let token = r.vault.current_token().expect("signed in");
    r.vault.shutdown().await;
    // The server was told to end exactly that token, and it no longer works.
    assert!(r.mock.with(|s| s.revoked == vec![token.clone()]));
    assert!(r.mock.with(|s| !s.tokens[&token].valid));
    assert_eq!(r.status().await, "locked");
    assert_eq!(r.vault.lock_cause(), "shutdown");
    assert!(r.vault.current_token().is_none());
    // A second call has nothing left to revoke.
    r.vault.shutdown().await;
    assert_eq!(r.mock.with(|s| s.revoked.len()), 1);
}

#[tokio::test]
async fn shutting_down_leaves_an_operators_own_token_alone() {
    let (r, token) = token_rig(600, true).await;
    let r = r.synced().await;
    r.vault.shutdown().await;
    assert!(r.mock.with(|s| s.revoked.is_empty()));
    assert!(r.mock.with(|s| s.tokens[&token].valid));
    assert_eq!(r.status().await, "locked");
}

#[tokio::test]
async fn a_revocation_that_fails_or_cannot_reach_the_server_does_not_stop_the_shutdown() {
    let r = rig().await.synced_with_one_item().await;
    r.mock.with(|s| s.revoke_fails = true);
    r.vault.shutdown().await;
    assert_eq!(r.status().await, "locked");

    let r = rig().await.synced_with_one_item().await;
    r.mock.with(|s| s.down = true);
    r.vault.shutdown().await;
    assert_eq!(r.status().await, "locked");
    assert!(r.mock.with(|s| s.revoked.is_empty()));
}

#[tokio::test]
async fn a_busy_backend_does_not_hold_up_the_stop_beyond_the_deadline() {
    // A sync or a reminder check holds the gate: the stop waits for it only
    // within its one budget, and then leaves the token to run out.
    let r = rig().await.synced_with_one_item().await;
    let held = r.vault.inner.gate.lock().await;
    let started = std::time::Instant::now();
    r.vault
        .inner
        .revoke_within(Duration::from_millis(150))
        .await;
    assert!(started.elapsed() < Duration::from_secs(3));
    drop(held);
    assert!(r.mock.with(|s| s.revoked.is_empty()));
    assert_eq!(r.status().await, "unlocked");
}

#[tokio::test]
async fn a_sign_in_in_flight_is_waited_for_within_the_same_deadline() {
    // `relogin` holds the login gate while it signs in. The stop takes the
    // gates in the order a sync does, so it neither deadlocks with it nor waits
    // past its budget; once the sign-in is done the stop revokes that token.
    let r = rig().await.synced_with_one_item().await;
    let login = r.vault.inner.login_gate.lock().await;
    let started = std::time::Instant::now();
    r.vault
        .inner
        .revoke_within(Duration::from_millis(150))
        .await;
    assert!(started.elapsed() < Duration::from_secs(3));
    assert!(r.mock.with(|s| s.revoked.is_empty()));
    drop(login);
    // With the sign-in finished, the next stop revokes the token in place.
    let token = r.vault.current_token().expect("signed in");
    r.vault.shutdown().await;
    assert!(r.mock.with(|s| s.revoked == vec![token.clone()]));
}
