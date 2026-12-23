use serde::Deserialize;
use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

use crate::error::{FerroError, FerroResult};

pub mod kv;
pub mod secrets;
pub use kv::{KvAuth, KvConfig};
use secrets::Both;

/// A secret that prints as `[redacted]` under `{:?}`, wiped when dropped. It
/// dereferences to the text, so reading it is as before; only formatting it
/// hides it. Every secret held in [`Config`] is of this kind, or of a type that
/// redacts itself ([`MetricsToken`], [`NotifyTokens`], [`VaultCredentials`]).
#[derive(Clone, Default)]
pub struct RedactedSecret(Zeroizing<String>);

impl fmt::Debug for RedactedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

impl std::ops::Deref for RedactedSecret {
    type Target = String;
    fn deref(&self) -> &String {
        &self.0
    }
}

// Tests build secrets from plain strings; the service builds them from
// `Zeroizing<String>` only, so a value is never held unzeroized.
#[cfg(test)]
impl From<String> for RedactedSecret {
    fn from(value: String) -> Self {
        Self(Zeroizing::new(value))
    }
}

impl From<Zeroizing<String>> for RedactedSecret {
    fn from(value: Zeroizing<String>) -> Self {
        Self(value)
    }
}

/// How the vault master password is supplied at startup.
/// The operator chooses one mode; both result in the same unlocked runtime state.
#[derive(Debug, Deserialize, Clone, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum UnlockMode {
    /// Read the master password from a file once at startup, then zero it.
    /// The file should be a Docker secret or a chmod 400 bind mount.
    File,
    /// Start locked. The operator POSTs the master password to POST /v1/unlock
    /// once after boot. The password is zeroed immediately after unlock.
    Manual,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Address the ferrowarden HTTP server binds to.
    /// Default: 0.0.0.0:3000. Ferrowarden normally runs in a container, where
    /// a loopback default would be unreachable from the published port. The
    /// Compose files publish that port on all of the host's interfaces by
    /// default (`FERROWARDEN_PUBLISH=127.0.0.1` narrows it). When running
    /// directly on a host, set 127.0.0.1:3000 unless the network is trusted.
    #[serde(default = "default_bind_addr")]
    pub bind_addr: String,

    /// Leftover `bw_serve_url` / `FERROWARDEN_BW_SERVE_URL` from the removed
    /// bw-serve backend. Read only to warn that it is ignored.
    #[serde(default)]
    pub bw_serve_url: Option<String>,

    /// Unlock mode. Required — the operator must make an explicit choice.
    pub unlock_mode: UnlockMode,

    /// Path to the master password file. Required when unlock_mode = file.
    /// Ignored when unlock_mode = manual.
    pub unlock_file: Option<PathBuf>,

    /// Admin API key for managing agent keys and viewing audit logs.
    /// Comes from FERROWARDEN_ADMIN_KEY or, in a container, from the file
    /// named by FERROWARDEN_ADMIN_KEY_FILE (read here, never exported into
    /// the process environment). Never a config file.
    #[serde(skip)]
    pub admin_key: RedactedSecret,

    /// Path to the agent key store file.
    /// When set, agent keys survive container restarts. The file stores only
    /// hashes of the tokens, tagged with their algorithm: `sha384:` for keys
    /// made by 0.4.0 or later, `sha256:` for keys made before (a bare hex
    /// hash in a 0.3.x file). Plaintext tokens are never written to disk.
    /// The server locks `<keys_file>.lock` while it runs.
    /// Omit to use in-memory-only storage (keys lost on restart).
    pub keys_file: Option<PathBuf>,

    /// Path to the approver store (docs/read-write-credentials.md): the
    /// approvers whose one-time code an approval through the admin API or a
    /// notification link needs. Default: `approvers.json` in the directory of
    /// `keys_file`. With neither set the store is in memory only: approvers
    /// last until the next start. `FERROWARDEN_APPROVERS_FILE`.
    #[serde(default)]
    pub approvers_file: Option<PathBuf>,

    /// Whether to enable TLS. Defaults to true.
    /// Set to false ONLY when ferrowarden runs on the same host as the agent
    /// (e.g. both in the same Docker network on the same machine). Any other
    /// plaintext deployment exposes credentials to network interception.
    #[serde(default = "default_tls_enabled")]
    pub tls_enabled: bool,

    /// Path to the TLS certificate file (PEM format).
    /// Required when tls_enabled = true.
    pub tls_cert_file: Option<PathBuf>,

    /// Path to the TLS private key file (PEM format).
    /// Required when tls_enabled = true.
    pub tls_key_file: Option<PathBuf>,

    /// Allow forwarding to private, loopback, link-local and other
    /// non-public addresses. Default: false. Prefer `allowed_targets` to open
    /// only the specific internal hosts or ranges an agent needs. Vaultwarden
    /// (`vault.url`) and the notifier endpoints are always blocked regardless
    /// of this setting.
    #[serde(default)]
    pub allow_private_targets: bool,

    /// Comma-separated list of internal targets the agent may reach even
    /// though they resolve to non-public addresses. Each entry is a CIDR
    /// (`192.168.1.0/24`), a single IP (`10.0.0.5`) or a hostname
    /// (`proxmox.lan`). Example: `"192.168.1.0/24,nas.lan"`.
    #[serde(default)]
    pub allowed_targets: String,

    /// Require every credential to be bound to the hosts listed in its vault
    /// item's URIs. A credential is only substituted into a request whose
    /// target host (and port/scheme, when the URI specifies them) matches one
    /// of those URIs. Default: true. Disabling this lets any agent send any
    /// credential to any host it can reach — including one that echoes it back.
    #[serde(default = "default_true")]
    pub enforce_credential_hosts: bool,

    /// Let credentials be sent over plain `http`. Default: false, and then a
    /// request that uses a vault credential must go to an `https://` URL.
    /// Read at startup only. Even when it is on, a credential goes over
    /// `http` only to a host its vault item names with an explicit
    /// `http://` URI (a URI without a scheme matches `https` only), and a
    /// payment card never does.
    #[serde(default)]
    pub allow_http_credentials: bool,

    /// How often (seconds) to sync with Vaultwarden, refresh the
    /// credential cache and re-check the lock state. 0 disables the refresh.
    #[serde(default = "default_refresh_interval_secs")]
    pub refresh_interval_secs: u64,

    /// Maximum size of a forwarded response body, in bytes. Larger responses
    /// are rejected with 502 rather than buffered. Default: 10 MiB.
    #[serde(default = "default_max_response_bytes")]
    pub max_response_bytes: usize,

    /// Timeout for forwarded requests, in seconds. Default: 30.
    #[serde(default = "default_forward_timeout_secs")]
    pub forward_timeout_secs: u64,

    /// A PEM file of extra CA certificates that forwarded requests trust, in
    /// addition to the public roots: for targets behind a private CA. Empty
    /// (the default): the public roots only. Read at startup; a file that
    /// can't be read or holds no certificate stops the start.
    #[serde(default)]
    pub forward_ca_file: String,

    /// Comma-separated CIDRs/IPs of reverse proxies in front of ferrowarden.
    /// When a request arrives from one of these, the client IP used for rate
    /// limiting is taken from `X-Forwarded-For`. Leave empty when clients
    /// connect directly — otherwise clients could spoof the header.
    #[serde(default)]
    pub trusted_proxies: String,

    /// How many connections each listener holds open (src/listener.rs).
    /// `[connections]` in the TOML file, `FERROWARDEN_CONNECTIONS__*` in the
    /// environment.
    #[serde(default)]
    pub connections: ConnectionsConfig,

    /// Optional path prefix for every API route except `/health`, e.g.
    /// `/k7f3q9` serves the API at `/k7f3q9/v1/forward`. Empty (default)
    /// serves it at `/v1/...`. Use a hard-to-guess value to keep generic
    /// scanners off the API and to give a reverse proxy (e.g. an SSO bypass
    /// rule) a non-obvious path to match. This is obscurity, not
    /// authentication: the agent and admin keys remain the real controls.
    #[serde(default)]
    pub api_prefix: String,

    /// Sustained request rate allowed per client IP on the agent endpoints
    /// (`/v1/forward`, `/v1/credentials`), in requests per minute. Default 120.
    #[serde(default = "default_agent_rate_limit_per_minute")]
    pub agent_rate_limit_per_minute: u32,

    /// Burst size for the agent endpoints: how many requests a client may
    /// make back-to-back before the sustained rate applies. Default 20.
    #[serde(default = "default_agent_rate_limit_burst")]
    pub agent_rate_limit_burst: u32,

    /// Sustained request rate per client IP on the admin endpoints
    /// (`/v1/admin/*`, `/v1/unlock`), in requests per minute. Default 30 —
    /// deliberately low, to slow down admin key guessing.
    #[serde(default = "default_admin_rate_limit_per_minute")]
    pub admin_rate_limit_per_minute: u32,

    /// Burst size for the admin endpoints. Default 5.
    #[serde(default = "default_admin_rate_limit_burst")]
    pub admin_rate_limit_burst: u32,

    /// Security event stream: sinks, queue and in-memory buffer. `[events]`
    /// in the TOML file, `FERROWARDEN_EVENTS__*` in the environment.
    #[serde(default)]
    pub events: EventsConfig,

    /// Admin web UI: its own listener, Vaultwarden sign-in. `[ui]` in the
    /// TOML file, `FERROWARDEN_UI__*` in the environment. Disabled unless
    /// `ui.bind` is set (see docs/admin-ui.md).
    #[serde(default)]
    pub ui: UiConfig,

    /// Push notifications for security events: Gotify, ntfy and a generic
    /// webhook. `[notify]` in the TOML file, `FERROWARDEN_NOTIFY__*` in the
    /// environment; the tokens only ever come from `FERROWARDEN_NOTIFY_*_TOKEN`
    /// (or `_FILE`). Disabled unless a sender URL is set (docs/notifications.md).
    #[serde(default)]
    pub notify: NotifyConfig,

    /// Prometheus metrics: their own listener, bearer token by default.
    /// `[metrics]` in the TOML file, `FERROWARDEN_METRICS__*` in the
    /// environment; the token only ever comes from `FERROWARDEN_METRICS_TOKEN`
    /// (or `_FILE`). Disabled unless `metrics.bind` is set (docs/metrics.md).
    #[serde(default)]
    pub metrics: MetricsConfig,

    /// Which vault backend Ferrowarden reads credentials from, and how it
    /// reaches Vaultwarden. `[vault]` in the TOML file, `FERROWARDEN_VAULT__*`
    /// in the environment (docs/native-vault.md).
    #[serde(default)]
    pub vault: VaultConfig,

    /// Captured login sessions kept server-side for `{{session:NAME}}`.
    /// `[sessions]` in the TOML file, `FERROWARDEN_SESSIONS__*` in the
    /// environment (docs/sessions.md).
    #[serde(default)]
    pub sessions: SessionsConfig,

    /// Human approval of sensitive credentials: how long a request is held,
    /// how long an approval stays open, the longest grant and the limits that
    /// keep an agent from flooding the operator. `[approval]` in the TOML
    /// file, `FERROWARDEN_APPROVAL__*` in the environment (docs/approvals.md).
    #[serde(default)]
    pub approval: ApprovalConfig,

    /// The daily rotation reminder check (docs/managed-credentials.md,
    /// "Rotation reminders"). `[reminders]` in the TOML file,
    /// `FERROWARDEN_REMINDERS__*` in the environment.
    #[serde(default)]
    pub reminders: RemindersConfig,

    /// The audit journal (docs/events.md): where it is kept and when
    /// to warn about its size. `[audit]` in the TOML file,
    /// `FERROWARDEN_AUDIT__*` in the environment.
    #[serde(default)]
    pub audit: AuditConfig,

    /// The crypto profile of each kind of TLS connection (src/tls.rs,
    /// docs/tls.md). `[crypto]` in the TOML file, `FERROWARDEN_CRYPTO__*` in
    /// the environment.
    #[serde(default)]
    pub crypto: CryptoConfig,

    /// The SSH client's targets (docs/design/ssh-v0.5.0.md): where the
    /// targets file is, and the targets the configuration file itself defines.
    #[serde(default)]
    pub ssh: SshConfig,
}

/// `[connections]`: the most connections each listener (the API, the admin
/// UI, the metrics) has open at once. One over a limit is closed unread.
#[derive(Debug, Deserialize, Clone, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct ConnectionsConfig {
    /// In all. `FERROWARDEN_CONNECTIONS__MAX`.
    pub max: usize,
    /// From one address (an IPv6 /64 counts as one). The addresses of
    /// `trusted_proxies` have only the limit in all: what comes from one is
    /// many clients. `FERROWARDEN_CONNECTIONS__MAX_PER_ADDRESS`.
    pub max_per_address: usize,
}

impl Default for ConnectionsConfig {
    fn default() -> Self {
        Self {
            max: 512,
            // Not small: behind Docker's port mapping or a proxy that isn't
            // configured, every client can have the same address.
            max_per_address: 256,
        }
    }
}

/// `[ssh]`: the SSH targets agents can run commands on, through
/// `POST /v1/ssh/exec`.
#[derive(Debug, Deserialize, Clone, PartialEq, Default)]
#[serde(default, deny_unknown_fields)]
pub struct SshConfig {
    /// The file the targets made through the admin API are kept in. Default:
    /// `ssh_targets.json` in the directory of `keys_file` (`ssh_targets_store.json`
    /// if the key file is itself called `ssh_targets.json`); with neither set,
    /// those targets last until the next start.
    /// `FERROWARDEN_SSH__TARGETS_FILE`.
    pub targets_file: Option<PathBuf>,
    /// The ML-DSA-87 private key (PKCS#8 DER) that signs the install tickets
    /// of `POST /v1/ssh/write-file` (`src/ssh/install_key.rs`). Default:
    /// `install_key.pk8` in the directory of `keys_file`, made at the first
    /// start if it is not there; with neither set there is no key, and
    /// write-file is unavailable. The hosts hold its public half.
    /// `FERROWARDEN_SSH__INSTALL_KEY_FILE`.
    pub install_key_file: Option<PathBuf>,
    /// The file of the paths `write-file` has put secrets in (`ssh_written.json`
    /// by default, beside `keys_file`; in memory only without one): they
    /// become protected paths of every target of the host
    /// (`src/ssh/written.rs`). `FERROWARDEN_SSH__WRITTEN_FILE`.
    pub written_file: Option<PathBuf>,
    /// Targets defined here, `[[ssh.targets]]`, for a deployment from code.
    /// The admin API lists them and cannot change or delete them.
    pub targets: Vec<crate::ssh::targets::TargetSpec>,
}

/// Which crypto profile each kind of connection uses. `profile` is the
/// default; a class set to a profile overrides it for that class only.
#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct CryptoConfig {
    /// The profile of every class not set below. Default `compatible`.
    #[serde(default)]
    pub profile: crate::tls::Profile,
    /// The API, admin UI and metrics listeners (always TLS 1.3), and the
    /// container health check that connects to them.
    #[serde(default)]
    pub listeners: Option<crate::tls::Profile>,
    /// Vaultwarden, the KV store, and the admin UI's sign-in through them.
    #[serde(default)]
    pub vault: Option<crate::tls::Profile>,
    /// The targets agents' requests are forwarded to.
    #[serde(default)]
    pub forward: Option<crate::tls::Profile>,
    /// The notifiers (Gotify, ntfy, the webhook).
    #[serde(default)]
    pub notify: Option<crate::tls::Profile>,
    /// The syslog-over-TLS event sink.
    #[serde(default)]
    pub syslog: Option<crate::tls::Profile>,
    /// The audit archive's S3-compatible store (docs/audit-archive.md).
    #[serde(default)]
    pub archive: Option<crate::tls::Profile>,
    /// The SSH client's connections to targets (src/ssh, docs/design/ssh-v0.5.0.md).
    #[serde(default)]
    pub ssh: Option<crate::tls::Profile>,
}

impl CryptoConfig {
    pub fn listeners(&self) -> crate::tls::Profile {
        self.listeners.unwrap_or(self.profile)
    }
    pub fn vault(&self) -> crate::tls::Profile {
        self.vault.unwrap_or(self.profile)
    }
    pub fn forward(&self) -> crate::tls::Profile {
        self.forward.unwrap_or(self.profile)
    }
    pub fn notify(&self) -> crate::tls::Profile {
        self.notify.unwrap_or(self.profile)
    }
    pub fn syslog(&self) -> crate::tls::Profile {
        self.syslog.unwrap_or(self.profile)
    }
    pub fn archive(&self) -> crate::tls::Profile {
        self.archive.unwrap_or(self.profile)
    }
    pub fn ssh(&self) -> crate::tls::Profile {
        self.ssh.unwrap_or(self.profile)
    }
}

/// Settings of the daily rotation reminder check.
#[derive(Debug, Deserialize, Clone, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct RemindersConfig {
    /// Run the check once a day. Default true. Without a notifier the check
    /// still emits its events and sets the gauges.
    pub enabled: bool,
    /// The time of day, UTC, as `HH:MM` (24 hours). Default `09:00`.
    pub check_at: String,
}

impl Default for RemindersConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            check_at: "09:00".to_string(),
        }
    }
}

impl RemindersConfig {
    /// `check_at` as a time of day: exactly `HH:MM`, two digits each, hours
    /// 00 to 23 and minutes 00 to 59.
    pub fn check_time(&self) -> Option<chrono::NaiveTime> {
        let b = self.check_at.trim().as_bytes();
        if b.len() != 5 || b[2] != b':' {
            return None;
        }
        let digit = |i: usize| b[i].is_ascii_digit().then(|| u32::from(b[i] - b'0'));
        let hour = digit(0)? * 10 + digit(1)?;
        let minute = digit(3)? * 10 + digit(4)?;
        chrono::NaiveTime::from_hms_opt(hour, minute, 0)
    }

    fn validate(&self) -> FerroResult<()> {
        if self.check_time().is_none() {
            return Err(FerroError::Config(
                "reminders.check_at must be a time of day in UTC as HH:MM (24 hours), for example 09:00"
                    .to_string(),
            ));
        }
        Ok(())
    }
}

/// `[audit]`: the audit journal, a local write-ahead record of the
/// audit-critical changes (#35).
#[derive(Debug, Deserialize, Clone, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct AuditConfig {
    /// The directory of the journal's segments. Unset: `audit` next to
    /// `keys_file`, and with no `keys_file` either, no journal (the `startup`
    /// event says so).
    pub journal_dir: Option<std::path::PathBuf>,
    /// The size of all segments together past which the status shows
    /// `over_limit` and a warning is logged, in bytes. At least 1. Default 1
    /// GiB. Ferrowarden deletes a segment only once the archive (`s3`) has
    /// stored it.
    pub journal_warn_bytes: u64,
    /// The archive: complete segments, encrypted to age recipients and
    /// uploaded to S3-compatible storage (docs/audit-archive.md). Off unless
    /// `endpoint` is set. `[audit.s3]`, `FERROWARDEN_AUDIT__S3__*`.
    pub s3: ArchiveConfig,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            journal_dir: None,
            journal_warn_bytes: 1 << 30,
            s3: ArchiveConfig::default(),
        }
    }
}

/// Settings of the audit archive (docs/audit-archive.md).
#[derive(Debug, Deserialize, Clone, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct ArchiveConfig {
    /// The store's address, `https://host[:port]` (no path). Empty: the
    /// archive is off. Plain `http` is refused: TLS with a verified
    /// certificate is required.
    pub endpoint: String,
    /// The region the requests are signed for. Default `us-east-1` (what
    /// MinIO and most other stores accept).
    pub region: String,
    /// The bucket. Required with `endpoint`.
    pub bucket: String,
    /// The start of every object key. Default `ferrowarden/`.
    pub prefix: String,
    /// `https://host/bucket/key` (true, the default: every store takes it)
    /// or `https://bucket.host/key`.
    pub path_style: bool,
    /// A PEM file of extra CA certificates for the store (a private CA).
    /// The public roots are trusted as well.
    pub ca_file: String,
    /// A file of age recipients, one `age1pq1…` per line (`#` comments and
    /// blank lines allowed): what `age-keygen -pq -y` prints. Required with
    /// `endpoint`. Only post-quantum recipients are taken.
    pub recipients_file: Option<PathBuf>,
    /// Upload every this many seconds: the segment being written is ended
    /// and everything complete is uploaded. 10 to 86400. Default 300.
    pub upload_interval_secs: u64,
    /// Upload under Object Lock in compliance mode until `retention_days`
    /// from the upload. Default true. False is for stores without Object
    /// Lock: the `startup` event and the status say the archive is not
    /// locked.
    pub object_lock: bool,
    /// Days each object is locked for. 1 to 36500. Default 90.
    pub retention_days: u32,
    /// The writer's credentials, from the environment only.
    #[serde(skip)]
    pub credentials: Option<crate::archive::s3::Credentials>,
}

impl PartialEq for crate::archive::s3::Credentials {
    fn eq(&self, other: &Self) -> bool {
        self.access_key_id == other.access_key_id
            && self.secret_access_key == other.secret_access_key
    }
}

impl Default for ArchiveConfig {
    fn default() -> Self {
        Self {
            endpoint: String::new(),
            region: "us-east-1".to_string(),
            bucket: String::new(),
            prefix: "ferrowarden/".to_string(),
            path_style: true,
            ca_file: String::new(),
            recipients_file: None,
            upload_interval_secs: 300,
            object_lock: true,
            retention_days: 90,
            credentials: None,
        }
    }
}

impl ArchiveConfig {
    pub fn enabled(&self) -> bool {
        !self.endpoint.trim().is_empty()
    }

    /// The endpoint as a URL: `https`, a host, no path, query or user.
    pub fn endpoint_url(&self) -> FerroResult<reqwest::Url> {
        let bad = |why: &str| FerroError::Config(format!("audit.s3.endpoint {why}"));
        let url = reqwest::Url::parse(self.endpoint.trim()).map_err(|_| bad("is not a URL"))?;
        if url.scheme() != "https" {
            return Err(bad(
                "must be https: the archive needs TLS with a verified certificate",
            ));
        }
        if url.host_str().is_none_or(str::is_empty) {
            return Err(bad("has no host"));
        }
        if !matches!(url.path(), "" | "/") || url.query().is_some() || url.fragment().is_some() {
            return Err(bad(
                "must be only https://host[:port], without a path or query",
            ));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(bad(
                "must not hold credentials: they come from FERROWARDEN_AUDIT_S3_*",
            ));
        }
        Ok(url)
    }

    /// Load the writer's credentials. With the archive off they must not be
    /// set: somebody meant it to be on, and nothing else would say that no
    /// segment leaves the host.
    pub fn load_credentials(
        &mut self,
        get: impl Fn(&str) -> Option<String> + Copy,
        read: impl Fn(&std::path::Path) -> std::io::Result<Vec<u8>> + Copy,
    ) -> FerroResult<()> {
        use crate::archive::s3::{ENV_ACCESS_KEY_ID, ENV_SECRET_ACCESS_KEY};
        if !self.enabled() {
            return match [ENV_ACCESS_KEY_ID, ENV_SECRET_ACCESS_KEY]
                .iter()
                .find_map(|name| secrets::given(name, get))
            {
                Some(given) => Err(FerroError::Config(format!(
                    "{given} is set but audit.s3.endpoint is not, so the audit archive is off: set audit.s3.endpoint, or remove {given}"
                ))),
                None => Ok(()),
            };
        }
        let one = |name: &'static str| -> FerroResult<Zeroizing<String>> {
            let value = secrets::load_secret(name, Both::Error, get, read)?.ok_or_else(|| {
                FerroError::Config(format!(
                    "the audit archive is on (audit.s3.endpoint): set {name} (or {name}_FILE)"
                ))
            })?;
            let value = Zeroizing::new(value.trim().to_string());
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_graphic()) {
                return Err(FerroError::Config(format!(
                    "{name} (or {name}_FILE) must be printable ASCII without spaces"
                )));
            }
            Ok(value)
        };
        let id = one(ENV_ACCESS_KEY_ID)?;
        let secret = one(ENV_SECRET_ACCESS_KEY)?;
        self.credentials = Some(crate::archive::s3::Credentials {
            access_key_id: id.to_string(),
            secret_access_key: secret,
        });
        Ok(())
    }

    fn validate(&self, journal_on: bool) -> FerroResult<()> {
        if !self.enabled() {
            return Ok(());
        }
        let bad = |m: &str| Err(FerroError::Config(format!("audit.s3.{m}")));
        if !journal_on {
            return Err(FerroError::Config(
                "audit.s3.endpoint is set but there is no audit journal to archive: set audit.journal_dir or keys_file".to_string(),
            ));
        }
        self.validate_location()?;
        if self.recipients_file.is_none() {
            return bad(
                "recipients_file must be set: the age recipients the segments are encrypted to",
            );
        }
        if !(10..=86_400).contains(&self.upload_interval_secs) {
            return bad("upload_interval_secs must be 10 to 86400");
        }
        if !(1..=36_500).contains(&self.retention_days) {
            return bad("retention_days must be 1 to 36500");
        }
        Ok(())
    }

    /// Where the archive is: the endpoint, region, bucket and prefix rules,
    /// which the review (`ferrowarden audit`) checks the same way.
    pub fn validate_location(&self) -> FerroResult<()> {
        let bad = |m: &str| Err(FerroError::Config(format!("audit.s3.{m}")));
        self.endpoint_url()?;
        if self.region.trim().is_empty()
            || !self
                .region
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return bad("region must be letters, digits and dashes");
        }
        // S3's bucket naming rules, the part that matters for a URL.
        let b = self.bucket.as_str();
        if !(3..=63).contains(&b.len())
            || !b
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'.')
            || !b.as_bytes()[0].is_ascii_alphanumeric()
            || !b.as_bytes()[b.len() - 1].is_ascii_alphanumeric()
        {
            return bad("bucket must be 3 to 63 lowercase letters, digits, dots and dashes");
        }
        let p = self.prefix.as_str();
        if p.len() > 256
            || p.starts_with('/')
            || p.contains("//")
            || p.split('/').any(|s| s == "." || s == "..")
            || !p
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b'/'))
        {
            return bad("prefix must be letters, digits, `-`, `_`, `.` and `/`, at most 256, not starting with `/`");
        }
        Ok(())
    }
}

impl AuditConfig {
    /// The journal directory in effect: `journal_dir`, else `audit` beside
    /// `keys_file`, else none.
    pub fn dir(&self, keys_file: Option<&std::path::Path>) -> Option<std::path::PathBuf> {
        if let Some(dir) = &self.journal_dir {
            return Some(dir.clone());
        }
        let keys = keys_file?;
        Some(
            keys.parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| std::path::Path::new("."))
                .join("audit"),
        )
    }

    fn validate(&self, keys_file: Option<&std::path::Path>) -> FerroResult<()> {
        if self.journal_warn_bytes == 0 {
            return Err(FerroError::Config(
                "audit.journal_warn_bytes must be at least 1".to_string(),
            ));
        }
        self.s3.validate(self.dir(keys_file).is_some())
    }
}

/// Settings of human approval (see docs/approvals.md).
#[derive(Debug, Deserialize, Clone, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct ApprovalConfig {
    /// How long a forward request that needs approval is held, waiting for a
    /// decision, in seconds. 1 to 300. Default 60. A reverse proxy in front
    /// of the API needs a read timeout above it.
    pub wait_secs: u64,
    /// How long a pending approval stays open after it was created, and how
    /// long a denial stands, in seconds. At least `wait_secs`, at most 3600.
    /// Default 600.
    pub pending_ttl_secs: u64,
    /// The longest grant an approver may give, in minutes. 1 to 10080 (7
    /// days). Default 480.
    pub max_grant_minutes: u32,
    /// Distinct pending approvals one agent key may have open. 1 to 50.
    /// Default 3.
    pub max_pending_per_key: usize,
    /// New approval prompts one agent key may cause in any rolling hour. 1 to
    /// 1000. Default 20.
    pub max_requests_per_key_per_hour: usize,
    /// Held requests one agent key may have at a time; beyond that a request
    /// is answered `approval_pending` at once. 1 to 100. Default 8.
    pub max_waiters_per_key: usize,
    /// The time zone of the time conditions on approvals (windows, and the
    /// "not before" an approver sets), an IANA name such as
    /// `America/Chicago`. Default `UTC`. An unknown name stops the start.
    pub time_zone: String,
}

/// The longest `approval.pending_ttl_secs` that is accepted: one hour.
pub const MAX_APPROVAL_PENDING_TTL_SECS: u64 = 3600;
/// The longest `approval.wait_secs` that is accepted.
pub const MAX_APPROVAL_WAIT_SECS: u64 = 300;
/// The longest `approval.max_grant_minutes` that is accepted: 7 days.
pub const MAX_APPROVAL_GRANT_MINUTES_CEILING: u32 = 10_080;

impl Default for ApprovalConfig {
    fn default() -> Self {
        Self {
            wait_secs: 60,
            pending_ttl_secs: 600,
            max_grant_minutes: 480,
            max_pending_per_key: 3,
            max_requests_per_key_per_hour: 20,
            max_waiters_per_key: 8,
            time_zone: "UTC".to_string(),
        }
    }
}

impl ApprovalConfig {
    /// The zone of the time conditions. Validated at start
    /// ([`validate`](Self::validate)), so the fallback to UTC is never reached
    /// for a configuration that was accepted.
    pub fn zone(&self) -> chrono_tz::Tz {
        self.time_zone.parse().unwrap_or(chrono_tz::UTC)
    }

    fn validate(&self) -> FerroResult<()> {
        let err = |m: String| Err(FerroError::Config(m));
        if self.time_zone.parse::<chrono_tz::Tz>().is_err() {
            return err(
                "approval.time_zone must be an IANA time zone name, such as UTC or America/Chicago"
                    .to_string(),
            );
        }
        if self.wait_secs == 0 || self.wait_secs > MAX_APPROVAL_WAIT_SECS {
            return err(format!(
                "approval.wait_secs must be between 1 and {MAX_APPROVAL_WAIT_SECS}"
            ));
        }
        if self.pending_ttl_secs < self.wait_secs {
            return err(
                "approval.pending_ttl_secs must be at least approval.wait_secs".to_string(),
            );
        }
        if self.pending_ttl_secs > MAX_APPROVAL_PENDING_TTL_SECS {
            return err(format!(
                "approval.pending_ttl_secs may be at most {MAX_APPROVAL_PENDING_TTL_SECS} (1 hour)"
            ));
        }
        if self.max_grant_minutes == 0
            || self.max_grant_minutes > MAX_APPROVAL_GRANT_MINUTES_CEILING
        {
            return err(format!(
                "approval.max_grant_minutes must be between 1 and {MAX_APPROVAL_GRANT_MINUTES_CEILING}"
            ));
        }
        if self.max_pending_per_key == 0 || self.max_pending_per_key > 50 {
            return err("approval.max_pending_per_key must be between 1 and 50".to_string());
        }
        if self.max_requests_per_key_per_hour == 0 || self.max_requests_per_key_per_hour > 1000 {
            return err(
                "approval.max_requests_per_key_per_hour must be between 1 and 1000".to_string(),
            );
        }
        if self.max_waiters_per_key == 0 || self.max_waiters_per_key > 100 {
            return err("approval.max_waiters_per_key must be between 1 and 100".to_string());
        }
        Ok(())
    }
}

/// Settings of captured sessions (see docs/sessions.md).
#[derive(Debug, Deserialize, Clone, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct SessionsConfig {
    /// Accept `capture` and `{{session:NAME}}`. When false both are refused
    /// with a 400. Default true.
    pub enabled: bool,
    /// Lifetime of a captured value when the request gives no `ttl_secs`, in
    /// seconds. Default 1800 (30 minutes).
    pub default_ttl_secs: u64,
    /// The longest `ttl_secs` a request may ask for, in seconds. At least
    /// `default_ttl_secs`, at most 7 days. Default 86400 (24 hours).
    pub max_ttl_secs: u64,
    /// Live sessions one agent key may hold. 1 to 256. Default 32.
    pub max_per_key: usize,
}

/// The longest `sessions.max_ttl_secs` that is accepted: 7 days.
pub const MAX_SESSION_TTL_CEILING_SECS: u64 = 7 * 24 * 60 * 60;
/// The most live sessions `sessions.max_per_key` may allow.
pub const MAX_SESSIONS_PER_KEY_CEILING: usize = 256;

impl Default for SessionsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            default_ttl_secs: 1800,
            max_ttl_secs: 86_400,
            max_per_key: 32,
        }
    }
}

impl SessionsConfig {
    fn validate(&self) -> FerroResult<()> {
        if self.default_ttl_secs == 0 {
            return Err(FerroError::Config(
                "sessions.default_ttl_secs must be greater than 0".to_string(),
            ));
        }
        if self.max_ttl_secs < self.default_ttl_secs {
            return Err(FerroError::Config(
                "sessions.max_ttl_secs must be at least sessions.default_ttl_secs".to_string(),
            ));
        }
        if self.max_ttl_secs > MAX_SESSION_TTL_CEILING_SECS {
            return Err(FerroError::Config(format!(
                "sessions.max_ttl_secs may be at most {MAX_SESSION_TTL_CEILING_SECS} (7 days)"
            )));
        }
        if self.max_per_key == 0 || self.max_per_key > MAX_SESSIONS_PER_KEY_CEILING {
            return Err(FerroError::Config(format!(
                "sessions.max_per_key must be between 1 and {MAX_SESSIONS_PER_KEY_CEILING}"
            )));
        }
        Ok(())
    }
}

/// Settings of the admin web UI.
#[derive(Debug, Deserialize, Clone, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct UiConfig {
    /// Address of the UI listener, e.g. `0.0.0.0:3001`. Empty (default)
    /// disables the UI. It is a separate server: the agent and admin API
    /// router is never reachable on this port, and the UI is not reachable on
    /// the API port.
    pub bind: String,
    /// Vaultwarden base URL used to verify the master password at sign-in.
    /// Must be `https://` (plain `http://` is accepted for loopback hosts
    /// only, for tests).
    pub vaultwarden_url: String,
    /// PEM file with the CA certificate to trust for `vaultwarden_url`: the
    /// only trust anchor when set. Deprecated alias of `vault.ca_file`.
    pub vaultwarden_ca_file: String,
    /// Serve the sign-in form over plain HTTP too. Off by default: without
    /// TLS (here or at a trusted reverse proxy) the master password would
    /// cross the network in clear text.
    pub insecure_http: bool,
    /// A session ends after this many minutes without a request. Default 15.
    pub session_idle_minutes: u64,
    /// A session ends this many hours after sign-in, whatever its activity.
    /// Default 8.
    pub session_max_hours: u64,
    /// The address operators reach the admin UI at, for the link in an
    /// approval prompt (`<public_url>/approvals/<id>`): an absolute `https://`
    /// URL, or `http://` with `insecure_http`. Empty (default): the prompt
    /// says to open the Approvals page of the admin UI instead.
    pub public_url: String,
    /// `vault.backend = "kv"` only: the mount of the userpass auth method the
    /// admin UI signs in through (`auth/<mount>/login/<username>`). Default
    /// `userpass`.
    pub kv_login_mount: String,
    /// `vault.backend = "kv"` only: a sign-in that completes without a
    /// login-MFA step is refused (`second_factor_missing`) and its token
    /// revoked. Default `true`; `false` is logged at startup.
    pub kv_require_mfa: bool,
    /// Local accounts: sign in to the admin UI with a name, a password
    /// (Argon2id) and an authenticator code, kept in a file of Ferrowarden's
    /// own, with either backend. Off by default; less secure than signing in
    /// through the vault. `FERROWARDEN_UI__LOCAL_ACCOUNTS`.
    pub local_accounts: bool,
    /// The file of the local accounts. Default: `ui_accounts.json` in the
    /// directory of the approver store. `FERROWARDEN_UI__LOCAL_ACCOUNTS_FILE`.
    pub local_accounts_file: Option<PathBuf>,
}

/// The userpass mount the admin UI signs in through unless `ui.kv_login_mount`
/// says another.
pub const DEFAULT_KV_LOGIN_MOUNT: &str = "userpass";

impl Default for UiConfig {
    fn default() -> Self {
        Self {
            bind: String::new(),
            vaultwarden_url: "https://vaultwarden".to_string(),
            vaultwarden_ca_file: String::new(),
            insecure_http: false,
            session_idle_minutes: 15,
            session_max_hours: 8,
            public_url: String::new(),
            kv_login_mount: DEFAULT_KV_LOGIN_MOUNT.to_string(),
            kv_require_mfa: true,
            local_accounts: false,
            local_accounts_file: None,
        }
    }
}

impl UiConfig {
    pub fn enabled(&self) -> bool {
        !self.bind.trim().is_empty()
    }

    /// The userpass mount, normalised. Only call it on a validated
    /// configuration.
    pub fn kv_login_mount(&self) -> String {
        kv::normalize_login_mount(&self.kv_login_mount)
            .unwrap_or_else(|_| DEFAULT_KV_LOGIN_MOUNT.to_string())
    }

    /// The sign-in through the KV store's userpass settings: valid with the KV
    /// backend, and not set to anything but their defaults without it.
    fn validate_kv_login(&self, backend: VaultBackend) -> FerroResult<Vec<String>> {
        let mut warnings = Vec::new();
        if backend != VaultBackend::Kv {
            if self.kv_login_mount != DEFAULT_KV_LOGIN_MOUNT || !self.kv_require_mfa {
                return Err(FerroError::Config(
                    "ui.kv_login_mount and ui.kv_require_mfa apply only with vault.backend = \"kv\""
                        .to_string(),
                ));
            }
            return Ok(warnings);
        }
        kv::normalize_login_mount(&self.kv_login_mount)?;
        if self.enabled() && !self.kv_require_mfa {
            warnings.push(
                "ui.kv_require_mfa = false: an account of the KV store that has no login MFA \
                 can sign in to the admin UI with its password alone"
                    .to_string(),
            );
        }
        Ok(warnings)
    }

    /// The link in the prompt of one approval,
    /// `<public_url>/approvals/<id>?k=<token>`, or `None` without
    /// `ui.public_url`. `id` and `token` are URL-safe. The token is the
    /// approval's own secret ([`crate::approvals::LinkToken`]): the page
    /// behind the link needs it as well as the id. It is in the query, not the
    /// path, so that the path stays the one every log and metric already
    /// treats as non-secret; the UI answers every page with
    /// `Referrer-Policy: no-referrer` and `Cache-Control: no-store`, and
    /// Ferrowarden logs no request URL.
    pub fn approval_link(&self, id: &str, token: &str) -> Option<String> {
        let base = self.public_url.trim().trim_end_matches('/');
        (!base.is_empty()).then(|| format!("{base}/approvals/{id}?k={token}"))
    }

    fn validate_public_url(&self) -> FerroResult<()> {
        let raw = self.public_url.trim();
        if raw.is_empty() {
            return Ok(());
        }
        let err = |m: &str| Err(FerroError::Config(format!("ui.public_url {m}")));
        let Ok(url) = reqwest::Url::parse(raw) else {
            return err("is not an absolute URL");
        };
        if url.host_str().is_none() {
            return err("has no host");
        }
        if !url.username().is_empty() || url.password().is_some() {
            return err("must not contain a user name or password");
        }
        if url.query().is_some() || url.fragment().is_some() {
            return err("must not have a query or fragment");
        }
        match url.scheme() {
            "https" => Ok(()),
            "http" if self.insecure_http => Ok(()),
            "http" => err("must be https:// (http:// only with ui.insecure_http = true)"),
            _ => err("must be an https:// URL"),
        }
    }

    fn validate(&self) -> FerroResult<()> {
        self.validate_public_url()?;
        if !self.enabled() {
            return Ok(());
        }
        self.bind
            .trim()
            .parse::<std::net::SocketAddr>()
            .map_err(|e| {
                FerroError::Config(format!(
                    "ui.bind {:?} is not an address:port ({e})",
                    self.bind
                ))
            })?;
        if self.session_idle_minutes == 0 || self.session_max_hours == 0 {
            return Err(FerroError::Config(
                "ui.session_idle_minutes and ui.session_max_hours must be greater than 0"
                    .to_string(),
            ));
        }
        // Bounded so the arithmetic on them cannot overflow.
        if self.session_idle_minutes > 7 * 24 * 60 || self.session_max_hours > 30 * 24 {
            return Err(FerroError::Config(
                "ui.session_idle_minutes (max 10080) or ui.session_max_hours (max 720) is too large"
                    .to_string(),
            ));
        }
        validate_vaultwarden_url("ui.vaultwarden_url", &self.vaultwarden_url)?;
        Ok(())
    }
}

// ── Metrics ───────────────────────────────────────────────────────────────────

/// Environment variable the metrics bearer token is read from; the `_FILE`
/// variant names a file holding it.
pub const ENV_METRICS_TOKEN: &str = "FERROWARDEN_METRICS_TOKEN";

/// The shortest metrics token accepted.
pub const MIN_METRICS_TOKEN_LEN: usize = 16;

/// The metrics bearer token, kept only as its SHA-384 digest: the plaintext is
/// wiped as soon as it has been read, and nothing after start can read it
/// back. Never read from a config file (serde skips the field), `[redacted]`
/// in `Debug` output.
#[derive(Clone, Default)]
pub struct MetricsToken(Option<crate::digest::Digest>);

impl fmt::Debug for MetricsToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.0.is_some() {
            "[redacted]"
        } else {
            "none"
        })
    }
}

impl MetricsToken {
    /// The digest of `token`. The caller's copy is the caller's to wipe.
    pub fn from_token(token: &str) -> Self {
        Self(Some(crate::digest::sha384(token.as_bytes())))
    }

    /// Whether a token is set (the endpoint then needs it).
    pub fn is_set(&self) -> bool {
        self.0.is_some()
    }

    /// The SHA-384 digest of the token, for the comparison of a presented one.
    pub fn digest(&self) -> Option<crate::digest::Digest> {
        self.0
    }

    /// Read the token through [`secrets::load_secret`]: `NAME` or `NAME_FILE`
    /// (both set is an error), lookups injected for tests. Error messages
    /// carry names and error kinds, never the value.
    pub fn load(
        get: impl Fn(&str) -> Option<String>,
        read: impl Fn(&std::path::Path) -> std::io::Result<Vec<u8>>,
    ) -> FerroResult<Self> {
        let Some(raw) = secrets::load_secret(ENV_METRICS_TOKEN, Both::Error, get, read)? else {
            return Ok(Self(None));
        };
        let token = Zeroizing::new(raw.trim().to_string());
        if token.len() < MIN_METRICS_TOKEN_LEN {
            return Err(FerroError::Config(format!(
                "the token from {ENV_METRICS_TOKEN} (or {ENV_METRICS_TOKEN}_FILE) must be at least {MIN_METRICS_TOKEN_LEN} characters"
            )));
        }
        // It travels in an Authorization header: visible ASCII only.
        if !token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(FerroError::Config(format!(
                "the token from {ENV_METRICS_TOKEN} (or {ENV_METRICS_TOKEN}_FILE) must be printable ASCII without spaces"
            )));
        }
        Ok(Self::from_token(&token))
    }
}

/// How the metrics listener authenticates scrapes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetricsAuth {
    Token,
    None,
}

impl MetricsAuth {
    pub fn as_str(self) -> &'static str {
        match self {
            MetricsAuth::Token => "token",
            MetricsAuth::None => "none",
        }
    }
}

/// Settings of the Prometheus endpoint (see docs/metrics.md).
#[derive(Debug, Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct MetricsConfig {
    /// Address of the metrics listener, e.g. `0.0.0.0:9095`. Empty (default)
    /// disables metrics. A separate server: it serves `GET /metrics` and
    /// nothing else, and the metrics are never reachable on the API or UI port.
    pub bind: String,
    /// Serve `/metrics` without a token on a non-loopback address. Off by
    /// default: such a bind without a token is refused at startup.
    pub allow_unauthenticated: bool,
    /// Add `ferrowarden_forward_credential_uses_total{credential=...}`.
    /// Credential names reveal what the vault holds, so this is opt-in.
    pub credential_labels: bool,
    /// The bearer token (`FERROWARDEN_METRICS_TOKEN` / `_FILE`).
    #[serde(skip)]
    pub token: MetricsToken,
}

impl MetricsConfig {
    pub fn enabled(&self) -> bool {
        !self.bind.trim().is_empty()
    }

    pub fn auth(&self) -> MetricsAuth {
        if self.token.is_set() {
            MetricsAuth::Token
        } else {
            MetricsAuth::None
        }
    }

    /// The listener address, once validated.
    pub fn addr(&self) -> Option<std::net::SocketAddr> {
        self.bind.trim().parse().ok()
    }

    /// `api_bind` and `ui_bind` are the other listeners' addresses: the
    /// metrics listener must not share a port with them.
    fn validate(&self, api_bind: &str, ui_bind: &str) -> FerroResult<()> {
        if !self.enabled() {
            return Ok(());
        }
        let err = |msg: String| Err(FerroError::Config(msg));
        let Some(addr) = self.addr() else {
            return err(format!(
                "metrics.bind {:?} is not an address:port",
                self.bind
            ));
        };
        for (name, other) in [("bind_addr", api_bind), ("ui.bind", ui_bind)] {
            if let Ok(other) = other.trim().parse::<std::net::SocketAddr>() {
                if other.port() == addr.port()
                    && (other.ip() == addr.ip()
                        || other.ip().is_unspecified()
                        || addr.ip().is_unspecified())
                {
                    return err(format!(
                        "metrics.bind uses the same port as {name}; the metrics listener needs its own"
                    ));
                }
            }
        }
        match self.auth() {
            MetricsAuth::Token if self.allow_unauthenticated => err(format!(
                "metrics.allow_unauthenticated is set, but {ENV_METRICS_TOKEN} (or {ENV_METRICS_TOKEN}_FILE) is too: use one or the other"
            )),
            MetricsAuth::None if !addr.ip().is_loopback() && !self.allow_unauthenticated => err(format!(
                "metrics.bind {:?} is not a loopback address and no token is set: set {ENV_METRICS_TOKEN} or {ENV_METRICS_TOKEN}_FILE, or metrics.allow_unauthenticated = true to serve the metrics to anyone who can reach that address",
                self.bind
            )),
            _ => Ok(()),
        }
    }
}

/// The device and inode of an existing file, so two names of one file (a
/// hard link) are seen as one. `None` where it does not exist, and on
/// systems without inodes, where the resolved path is the only comparison.
fn file_identity(path: &Path) -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(path).ok().map(|m| (m.dev(), m.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// The most rotated copies of `events.file` that are kept.
pub const MAX_FILE_KEEP: u32 = 1000;

/// Settings of the security event stream (see docs/events.md).
#[derive(Debug, Deserialize, Clone, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct EventsConfig {
    /// Write events as JSON lines to stdout (alongside the application logs;
    /// events carry `event.dataset = "ferrowarden.security"`). Default: true.
    pub stdout: bool,
    /// Events kept in memory for `GET /v1/admin/audit`. Default 1000.
    pub buffer_size: usize,
    /// Events that may wait for the sink writer. When full, new events are
    /// dropped (and reported) instead of blocking requests. Default 10000.
    pub queue_size: usize,
    /// Path of a JSON-lines event file. Empty (default) disables it.
    pub file: String,
    /// Rotate the event file when it would exceed this many bytes. Default 50 MiB.
    pub file_max_bytes: u64,
    /// Rotated files to keep (`events.jsonl.1` ... `.N`). Default 10.
    pub file_keep: u32,
    /// Syslog destination: `udp://host:port`, `tcp://host:port` or
    /// `tls://host:port`. Empty (default) disables it.
    pub syslog: String,
    /// Syslog facility name or number. Default `auth`.
    pub syslog_facility: String,
    /// Extra CA bundle (PEM) trusted for `tls://` syslog, besides the public
    /// roots. Empty (default) means public roots only.
    pub syslog_ca_file: String,
}

impl Default for EventsConfig {
    fn default() -> Self {
        Self {
            stdout: true,
            buffer_size: 1000,
            queue_size: 10_000,
            file: String::new(),
            file_max_bytes: 50 * 1024 * 1024,
            file_keep: 10,
            syslog: String::new(),
            syslog_facility: "auth".to_string(),
            syslog_ca_file: String::new(),
        }
    }
}

impl EventsConfig {
    /// Names of the enabled sinks, for the startup event.
    pub fn enabled_sinks(&self) -> Vec<&'static str> {
        let mut sinks = Vec::new();
        if self.stdout {
            sinks.push("stdout");
        }
        if !self.file.is_empty() {
            sinks.push("file");
        }
        if !self.syslog.is_empty() {
            sinks.push("syslog");
        }
        sinks
    }

    /// `events.file_keep` is at most [`MAX_FILE_KEEP`]. Startup checks that
    /// each rotated copy is its own file before anything else, so the bound
    /// also bounds that check.
    fn check_file_keep(&self) -> FerroResult<()> {
        if !self.file.is_empty() && self.file_keep > MAX_FILE_KEEP {
            return Err(FerroError::Config(format!(
                "events.file_keep is {}: at most {MAX_FILE_KEEP} rotated copies are kept",
                self.file_keep
            )));
        }
        Ok(())
    }

    fn validate(&self) -> FerroResult<()> {
        if self.buffer_size == 0 || self.queue_size == 0 {
            return Err(FerroError::Config(
                "events.buffer_size and events.queue_size must be greater than 0".to_string(),
            ));
        }
        if !self.file.is_empty() && (self.file_max_bytes == 0 || self.file_keep == 0) {
            return Err(FerroError::Config(
                "events.file_max_bytes and events.file_keep must be greater than 0".to_string(),
            ));
        }
        self.check_file_keep()?;
        if !self.syslog.is_empty() {
            crate::events::sinks::parse_syslog_url(&self.syslog).map_err(FerroError::Config)?;
            crate::events::sinks::parse_facility(&self.syslog_facility)
                .map_err(FerroError::Config)?;
        }
        if !self.syslog_ca_file.is_empty() && !self.syslog.starts_with("tls://") {
            return Err(FerroError::Config(
                "events.syslog_ca_file is only used with a tls:// syslog URL".to_string(),
            ));
        }
        Ok(())
    }
}

// ── Vault backend ─────────────────────────────────────────────────────────────

/// The vault backend, chosen once at startup. `native` (Vaultwarden) is the
/// default; `kv` reads a KV version 2 secrets engine of OpenBao or HashiCorp
/// Vault. A config that still names the removed `bw-serve` fails loudly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VaultBackend {
    /// The Bitwarden client protocol implemented in Rust directly against
    /// Vaultwarden: no `bw`, no Node. Needs `vault.url` and an API key.
    #[default]
    Native,
    /// The KV v2 secrets engine of OpenBao or HashiCorp Vault, over its HTTP
    /// API (docs/kv-backend.md). Needs `[vault.kv]`.
    Kv,
}

/// Startup error for `vault.backend = "bw-serve"` (deprecated in 0.2.0,
/// removed in 0.3.0).
pub const BW_SERVE_REMOVED: &str = "vault.backend = \"bw-serve\" was removed in 0.3.0: use \"native\" (Vaultwarden) or \"kv\" (OpenBao or HashiCorp Vault). See docs/native-vault.md#upgrading-from-bw-serve";

impl<'de> Deserialize<'de> for VaultBackend {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        match value.as_str() {
            "native" => Ok(VaultBackend::Native),
            "kv" => Ok(VaultBackend::Kv),
            "bw-serve" => Err(serde::de::Error::custom(BW_SERVE_REMOVED)),
            other => Err(serde::de::Error::custom(format!(
                "unknown vault.backend {other:?}: the values are \"native\" and \"kv\""
            ))),
        }
    }
}

impl VaultBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            VaultBackend::Native => "native",
            VaultBackend::Kv => "kv",
        }
    }
}

/// Environment variables the native backend's API key is read from. Each also
/// has a `_FILE` variant that names a file holding the value.
pub const ENV_VAULT_CLIENT_ID: &str = "FERROWARDEN_VAULT_CLIENT_ID";
pub const ENV_VAULT_CLIENT_SECRET: &str = "FERROWARDEN_VAULT_CLIENT_SECRET";

/// The Vaultwarden API key (personal API key: `client_id` and
/// `client_secret`). Never from a config file, wiped when dropped, and
/// `[redacted]` in `Debug` output.
#[derive(Clone, Default)]
pub struct VaultCredentials {
    pub client_id: Option<Zeroizing<String>>,
    pub client_secret: Option<Zeroizing<String>>,
}

impl fmt::Debug for VaultCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let show = |t: &Option<Zeroizing<String>>| if t.is_some() { "[redacted]" } else { "none" };
        f.debug_struct("VaultCredentials")
            .field("client_id", &show(&self.client_id))
            .field("client_secret", &show(&self.client_secret))
            .finish()
    }
}

impl VaultCredentials {
    pub fn load(
        get: impl Fn(&str) -> Option<String>,
        read: impl Fn(&std::path::Path) -> std::io::Result<Vec<u8>>,
    ) -> FerroResult<Self> {
        Ok(Self {
            client_id: secrets::load_secret(ENV_VAULT_CLIENT_ID, Both::DirectWins, &get, &read)?,
            client_secret: secrets::load_secret(
                ENV_VAULT_CLIENT_SECRET,
                Both::DirectWins,
                &get,
                &read,
            )?,
        })
    }
}

/// Settings of the vault backend. `[vault]` in the TOML file.
#[derive(Debug, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct VaultConfig {
    /// `native` (Vaultwarden, the default) or `kv` (OpenBao or HashiCorp
    /// Vault, `[vault.kv]`). `bw-serve` was removed in 0.3.0 and is a startup
    /// error.
    pub backend: VaultBackend,
    /// Vaultwarden base URL: how Ferrowarden reaches the server. Used by the
    /// native backend and, with the admin UI, to verify the master password at
    /// sign-in. Must be `https://` (plain `http://` only for loopback hosts).
    /// Replaces `ui.vaultwarden_url`, which still works as an alias.
    pub url: String,
    /// PEM file with the CA certificate to trust for `url`. When it is set it
    /// is the only trust anchor for that connection (the public roots are not
    /// used); certificate verification is never switched off. Replaces
    /// `ui.vaultwarden_ca_file`, which still works as an alias.
    pub ca_file: String,
    /// Keep items whose collection hides passwords from this account
    /// ("Hide passwords", `viewPassword: false`). Default `false`: such items
    /// are left out (reason `hidden_password` in the `vault_sync` event),
    /// because Ferrowarden would hand the password to an agent that the
    /// collection's owner meant to keep from it. `FERROWARDEN_VAULT__ALLOW_HIDDEN_PASSWORDS`.
    pub allow_hidden_passwords: bool,
    /// Let agents use payment **card** items (docs/approvals.md, "Cards:
    /// every use"). Default `false`: cards are never offered and no card
    /// value is ever read (the sync counts them under `cards_disabled`).
    /// Read **at startup only**: nothing at runtime (no API, no UI control)
    /// can change it, so switching cards on takes a change of the
    /// configuration and a restart. Switched on, every single use of a card
    /// still needs a human's approval of that exact request.
    /// `FERROWARDEN_VAULT__ALLOW_CARDS`.
    pub allow_cards: bool,
    /// The one collection Ferrowarden may create items in
    /// (`[vault.managed]`, docs/managed-credentials.md).
    pub managed: ManagedConfig,
    /// The KV backend (`[vault.kv]`, docs/kv-backend.md). Used only with
    /// `backend = "kv"`.
    pub kv: KvConfig,
    /// The native backend's API key (`FERROWARDEN_VAULT_CLIENT_ID[_FILE]`,
    /// `FERROWARDEN_VAULT_CLIENT_SECRET[_FILE]`).
    #[serde(skip)]
    pub credentials: VaultCredentials,
}

pub const DEFAULT_VAULT_URL: &str = "https://vaultwarden";

impl Default for VaultConfig {
    fn default() -> Self {
        Self {
            backend: VaultBackend::default(),
            url: DEFAULT_VAULT_URL.to_string(),
            ca_file: String::new(),
            allow_hidden_passwords: false,
            allow_cards: false,
            managed: ManagedConfig::default(),
            kv: KvConfig::default(),
            credentials: VaultCredentials::default(),
        }
    }
}

/// The longest `vault.managed.collection` accepted, in characters.
pub const MAX_MANAGED_COLLECTION_CHARS: usize = 256;

/// `[vault.managed]`: the managed collection (docs/managed-credentials.md).
#[derive(Debug, Deserialize, Clone, Default, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct ManagedConfig {
    /// An organisation collection, by **id** (a UUID) or by **name**: the only
    /// place Ferrowarden creates items. Unset (the default): creating
    /// credentials is off. When it is set but the collection cannot be
    /// written to (missing, "View only", "Hide passwords", an ambiguous
    /// name), Ferrowarden refuses to start with the vault unlocked from a
    /// file, and answers create requests `503` otherwise.
    /// `FERROWARDEN_VAULT__MANAGED__COLLECTION`.
    pub collection: String,
}

impl ManagedConfig {
    /// The collection to use, trimmed; `None` when unset or blank.
    pub fn setting(&self) -> Option<&str> {
        Some(self.collection.trim()).filter(|c| !c.is_empty())
    }

    fn validate(&self) -> FerroResult<()> {
        let c = self.collection.trim();
        if c.chars().count() > MAX_MANAGED_COLLECTION_CHARS || c.chars().any(char::is_control) {
            return Err(FerroError::Config(format!(
                "vault.managed.collection must be a collection id or name of at most \
                 {MAX_MANAGED_COLLECTION_CHARS} characters, without control characters"
            )));
        }
        Ok(())
    }
}

/// Check a Vaultwarden base URL: https, or http for loopback hosts only; no
/// query or fragment. `name` is the setting's name for the message.
fn validate_vaultwarden_url(name: &str, value: &str) -> FerroResult<()> {
    let url = reqwest::Url::parse(value)
        .map_err(|e| FerroError::Config(format!("{name} {value:?} is not a URL ({e})")))?;
    let loopback = url.host_str().is_some_and(|h| {
        h == "localhost"
            || h.trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    });
    match url.scheme() {
        "https" => {}
        "http" if loopback => {}
        _ => {
            return Err(FerroError::Config(format!(
                "{name} must be an https:// URL (http:// only for localhost)"
            )))
        }
    }
    // An http(s) URL always has a host once it parses (WHATWG URL rules,
    // pinned by `http_urls_always_have_a_host` in the tests).
    if url.query().is_some() || url.fragment().is_some() {
        return Err(FerroError::Config(format!(
            "{name} must be a plain base URL (no query or fragment)"
        )));
    }
    Ok(())
}

impl VaultConfig {
    /// What the operator set as the place credentials are created in and
    /// rotated: `vault.managed.collection` (native) or
    /// `vault.kv.managed_prefix` (KV), trimmed; `None` when unset or empty.
    pub fn managed_setting(&self) -> Option<String> {
        match self.backend {
            VaultBackend::Native => self.managed.setting().map(str::to_string),
            VaultBackend::Kv => Some(self.kv.managed_prefix()).filter(|p| !p.is_empty()),
        }
    }

    /// Settle `vault.url` / `vault.ca_file` against their deprecated aliases
    /// `ui.vaultwarden_url` / `ui.vaultwarden_ca_file`, and write the result
    /// back to both places so every user of Vaultwarden sees one value.
    /// Returns the deprecation notices to log.
    ///
    /// `url_explicit` is whether the operator set `vault.url` at all (file or
    /// environment), whatever its value: one that happens to equal the default
    /// must still win over the deprecated `ui.vaultwarden_url`.
    pub(crate) fn resolve_aliases(&mut self, ui: &mut UiConfig, url_explicit: bool) -> Vec<String> {
        let mut notes = Vec::new();
        if ui.vaultwarden_url != DEFAULT_VAULT_URL {
            if !url_explicit {
                self.url = ui.vaultwarden_url.clone();
                notes.push(
                    "ui.vaultwarden_url is deprecated: use vault.url (FERROWARDEN_VAULT__URL)"
                        .to_string(),
                );
            } else if self.url != ui.vaultwarden_url {
                notes.push(
                    "both vault.url and the deprecated ui.vaultwarden_url are set and differ: \
                     vault.url is used"
                        .to_string(),
                );
            }
        }
        if !ui.vaultwarden_ca_file.is_empty() {
            if self.ca_file.is_empty() {
                self.ca_file = ui.vaultwarden_ca_file.clone();
                notes.push(
                    "ui.vaultwarden_ca_file is deprecated: use vault.ca_file \
                     (FERROWARDEN_VAULT__CA_FILE)"
                        .to_string(),
                );
            } else if self.ca_file != ui.vaultwarden_ca_file {
                notes.push(
                    "both vault.ca_file and the deprecated ui.vaultwarden_ca_file are set and \
                     differ: vault.ca_file is used"
                        .to_string(),
                );
            }
        }
        ui.vaultwarden_url = self.url.clone();
        ui.vaultwarden_ca_file = self.ca_file.clone();
        notes
    }

    /// The address of the store Ferrowarden reads: Vaultwarden's `vault.url`,
    /// or `vault.kv.address`. Agents may never be forwarded to it.
    pub fn protected_url(&self) -> &str {
        match self.backend {
            VaultBackend::Native => &self.url,
            VaultBackend::Kv => self.kv.address(),
        }
    }

    /// The CA file the store's certificate is checked against: `vault.ca_file`
    /// or `vault.kv.ca_file`.
    pub fn ca_file_in_use(&self) -> &str {
        match self.backend {
            VaultBackend::Native => &self.ca_file,
            VaultBackend::Kv => &self.kv.ca_file,
        }
    }

    /// The chosen backend's settings are required. Returns warnings for
    /// settings that are set but ignored.
    pub(crate) fn validate(&self, bw_serve_url_set: bool) -> FerroResult<Vec<String>> {
        let mut warnings = Vec::new();
        self.managed.validate()?;
        match self.backend {
            VaultBackend::Native => {
                validate_vaultwarden_url("vault.url", &self.url)?;
                if self.credentials.client_id.is_none() || self.credentials.client_secret.is_none()
                {
                    return Err(FerroError::Config(format!(
                        "the native vault backend requires the Vaultwarden API key: set {ENV_VAULT_CLIENT_ID} (or {ENV_VAULT_CLIENT_ID}_FILE) and {ENV_VAULT_CLIENT_SECRET} (or {ENV_VAULT_CLIENT_SECRET}_FILE), and vault.url (FERROWARDEN_VAULT__URL) if Vaultwarden is not at {DEFAULT_VAULT_URL}. See docs/native-vault.md"
                    )));
                }
            }
            VaultBackend::Kv => {
                // Cards and the hidden-password rule are Vaultwarden's. They
                // are errors, not ignored settings: a switch that does
                // nothing would still be reported (the startup event, the
                // status, the card warnings) as if it did, and an operator
                // who moved from Vaultwarden would believe cards work.
                if self.allow_cards {
                    return Err(FerroError::Config(
                        "vault.allow_cards cannot be used with vault.backend = \"kv\": KV has no card items. Remove the setting (FERROWARDEN_VAULT__ALLOW_CARDS)"
                            .to_string(),
                    ));
                }
                if self.allow_hidden_passwords {
                    return Err(FerroError::Config(
                        "vault.allow_hidden_passwords cannot be used with vault.backend = \"kv\": it belongs to Vaultwarden collections. Remove the setting (FERROWARDEN_VAULT__ALLOW_HIDDEN_PASSWORDS)"
                            .to_string(),
                    ));
                }
                warnings.extend(self.kv.validate()?);
                if self.managed.setting().is_some() {
                    warnings.push(
                        "vault.managed.collection is ignored with vault.backend = \"kv\" (it names a Vaultwarden collection)"
                            .to_string(),
                    );
                }
                if self.url != DEFAULT_VAULT_URL || !self.ca_file.is_empty() {
                    warnings.push(
                        "vault.url and vault.ca_file are ignored with vault.backend = \"kv\" (use vault.kv.address and vault.kv.ca_file)"
                            .to_string(),
                    );
                }
            }
        }
        if bw_serve_url_set {
            warnings.push(
                "bw_serve_url (FERROWARDEN_BW_SERVE_URL) is ignored: the bw-serve backend was removed in 0.3.0; delete the setting"
                    .to_string(),
            );
        }
        Ok(warnings)
    }
}

// ── Notifications ─────────────────────────────────────────────────────────────

/// Environment variables the notifier tokens are read from. Each also has a
/// `_FILE` variant that names a file holding the token.
pub const ENV_GOTIFY_TOKEN: &str = "FERROWARDEN_NOTIFY_GOTIFY_TOKEN";
pub const ENV_NTFY_TOKEN: &str = "FERROWARDEN_NOTIFY_NTFY_TOKEN";
pub const ENV_WEBHOOK_TOKEN: &str = "FERROWARDEN_NOTIFY_WEBHOOK_TOKEN";

/// Notifier tokens. They never come from the config file (the field is
/// skipped by serde), are wiped from memory when dropped, and print as
/// `[redacted]` in `Debug` output.
#[derive(Clone, Default)]
pub struct NotifyTokens {
    pub gotify: Option<Zeroizing<String>>,
    pub ntfy: Option<Zeroizing<String>>,
    pub webhook: Option<Zeroizing<String>>,
}

impl fmt::Debug for NotifyTokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let show = |t: &Option<Zeroizing<String>>| if t.is_some() { "[redacted]" } else { "none" };
        f.debug_struct("NotifyTokens")
            .field("gotify", &show(&self.gotify))
            .field("ntfy", &show(&self.ntfy))
            .field("webhook", &show(&self.webhook))
            .finish()
    }
}

impl NotifyTokens {
    /// Read the tokens through the lookups given (`Config::load_from`). Setting
    /// both `NAME` and `NAME_FILE` is an error; so is an empty token file or a
    /// token that is not a valid header value. Error messages carry names and
    /// error kinds, never a value.
    pub fn load(
        get: impl Fn(&str) -> Option<String>,
        read: impl Fn(&std::path::Path) -> std::io::Result<Vec<u8>>,
    ) -> FerroResult<Self> {
        let one = |name: &'static str| -> FerroResult<Option<Zeroizing<String>>> {
            let Some(raw) = secrets::load_secret(name, Both::Error, &get, &read)? else {
                return Ok(None);
            };
            let token = Zeroizing::new(raw.trim().to_string());
            if token.is_empty() {
                return Err(FerroError::Config(format!(
                    "the token from {name} (or {name}_FILE) is empty"
                )));
            }
            // Becomes a header value: visible ASCII only.
            if !token.bytes().all(|b| b.is_ascii_graphic()) {
                return Err(FerroError::Config(format!(
                    "the token from {name} (or {name}_FILE) must be printable ASCII without spaces"
                )));
            }
            Ok(Some(token))
        };
        Ok(Self {
            gotify: one(ENV_GOTIFY_TOKEN)?,
            ntfy: one(ENV_NTFY_TOKEN)?,
            webhook: one(ENV_WEBHOOK_TOKEN)?,
        })
    }
}

/// Settings of the notifier (see docs/notifications.md).
#[derive(Debug, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct NotifyConfig {
    /// Gotify base URL, e.g. `https://gotify.example.com`. Needs
    /// `FERROWARDEN_NOTIFY_GOTIFY_TOKEN`. Empty (default) disables it.
    pub gotify_url: String,
    /// ntfy topic URL, e.g. `https://ntfy.example.com/ferrowarden`. A token
    /// (`FERROWARDEN_NOTIFY_NTFY_TOKEN`) is optional. Empty disables it.
    pub ntfy_url: String,
    /// Generic webhook URL (JSON POST). A token
    /// (`FERROWARDEN_NOTIFY_WEBHOOK_TOKEN`) is optional. Empty disables it.
    pub webhook_url: String,
    /// Categories to notify about: `blocked`, `auth_failure`, `vault`,
    /// `admin`, `system`, `approval`, `rotation`. A TOML list, or a
    /// comma-separated string in the environment. Default: all but `admin`.
    #[serde(deserialize_with = "string_or_list")]
    pub events: Vec<String>,
    /// At most one notification per category and subject in this many
    /// seconds; the rest are counted and summarised. Default 60.
    pub min_interval_secs: u64,
    /// At most this many notifications per hour in total. Default 60.
    pub max_per_hour: u32,
    /// Failed authentications from one IP address that make a notification.
    /// Default 5.
    pub auth_failure_threshold: u32,
    /// The window those failures are counted in, in seconds. Default 300.
    pub auth_failure_window_secs: u64,
    /// Allow `http://` notifier URLs for hosts other than loopback. Off by
    /// default: a notification crossing the network in clear text can be read
    /// and altered.
    pub allow_http: bool,
    /// PEM file with an extra CA certificate to trust for the notifier URLs,
    /// on top of the public roots.
    pub ca_file: String,
    /// The tokens, from the environment. Never read from the config file.
    #[serde(skip)]
    pub tokens: NotifyTokens,
}

impl Default for NotifyConfig {
    fn default() -> Self {
        Self {
            gotify_url: String::new(),
            ntfy_url: String::new(),
            webhook_url: String::new(),
            events: crate::notify::Category::DEFAULT
                .iter()
                .map(|c| c.as_str().to_string())
                .collect(),
            min_interval_secs: 60,
            max_per_hour: 60,
            auth_failure_threshold: 5,
            auth_failure_window_secs: 300,
            allow_http: false,
            ca_file: String::new(),
            tokens: NotifyTokens::default(),
        }
    }
}

/// Accept a list, or one comma-separated string (what an environment
/// variable can carry).
fn string_or_list<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Either {
        One(String),
        Many(Vec<String>),
    }
    Ok(match Either::deserialize(d)? {
        Either::One(s) => split_list(&s),
        Either::Many(v) => v.into_iter().map(|s| s.trim().to_string()).collect(),
    })
}

/// A host that is this machine: `localhost` or a loopback address.
pub fn is_loopback_host(host: &str) -> bool {
    let host = host.trim_matches(['[', ']']);
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.to_canonical().is_loopback())
}

impl NotifyConfig {
    /// The configured sender URLs as `(name, url)`, for the senders that are
    /// enabled.
    pub fn urls(&self) -> Vec<(&'static str, &str)> {
        [
            ("gotify", self.gotify_url.trim()),
            ("ntfy", self.ntfy_url.trim()),
            ("webhook", self.webhook_url.trim()),
        ]
        .into_iter()
        .filter(|(_, u)| !u.is_empty())
        .collect()
    }

    /// At least one sender is configured.
    pub fn enabled(&self) -> bool {
        !self.urls().is_empty()
    }

    /// The enabled categories (valid after validation).
    pub fn categories(&self) -> crate::notify::CategorySet {
        crate::notify::CategorySet::from_names(&self.events).unwrap_or_default()
    }

    /// `(host, port)` of every configured notifier URL, lower-cased, for the
    /// outbound target policy's deny list.
    pub fn endpoints(&self) -> Vec<(String, u16)> {
        self.urls()
            .into_iter()
            .filter_map(|(_, raw)| {
                let url = reqwest::Url::parse(raw).ok()?;
                let host = url
                    .host_str()?
                    .trim_matches(['[', ']'])
                    .to_ascii_lowercase();
                Some((host, url.port_or_known_default()?))
            })
            .collect()
    }

    fn validate(&self) -> FerroResult<()> {
        let err = |m: String| Err(FerroError::Config(m));
        if crate::notify::CategorySet::from_names(&self.events).is_err() {
            let bad: Vec<&str> = self
                .events
                .iter()
                .map(String::as_str)
                .filter(|n| crate::notify::Category::parse(n).is_none())
                .collect();
            return err(format!(
                "notify.events has unknown categories {bad:?}; valid: blocked, auth_failure, vault, admin, system, approval, rotation"
            ));
        }
        if self.max_per_hour == 0 || self.auth_failure_threshold == 0 {
            return err(
                "notify.max_per_hour and notify.auth_failure_threshold must be greater than 0"
                    .to_string(),
            );
        }
        if self.auth_failure_window_secs == 0 || self.auth_failure_window_secs > 86_400 {
            return err("notify.auth_failure_window_secs must be between 1 and 86400".to_string());
        }
        if self.min_interval_secs > 86_400 {
            return err("notify.min_interval_secs must be at most 86400".to_string());
        }
        for (name, raw) in self.urls() {
            let key = format!("notify.{name}_url");
            let Ok(url) = reqwest::Url::parse(raw) else {
                return err(format!("{key} is not a valid URL"));
            };
            let Some(host) = url.host_str() else {
                return err(format!("{key} has no host"));
            };
            // Secrets belong in the token variables, not in a URL that ends
            // up in the config file and in logs.
            if !url.username().is_empty() || url.password().is_some() {
                return err(format!(
                    "{key} must not contain a user name or password; use the *_TOKEN variable"
                ));
            }
            if url.query().is_some() || url.fragment().is_some() {
                return err(format!(
                    "{key} must not have a query or fragment; use the *_TOKEN variable for secrets"
                ));
            }
            match url.scheme() {
                "https" => {}
                "http" if is_loopback_host(host) || self.allow_http => {}
                "http" => {
                    return err(format!(
                        "{key} must be https:// (http:// only for localhost, or with notify.allow_http = true)"
                    ))
                }
                _ => return err(format!("{key} must be an https:// URL")),
            }
        }
        if !self.gotify_url.trim().is_empty() && self.tokens.gotify.is_none() {
            return err(format!(
                "notify.gotify_url needs a token: set {ENV_GOTIFY_TOKEN} or {ENV_GOTIFY_TOKEN}_FILE"
            ));
        }
        if self.enabled() && self.events.is_empty() {
            return err("notify.events must list at least one category".to_string());
        }
        if !self.ca_file.trim().is_empty() {
            if !self.enabled() {
                return err("notify.ca_file is set but no notifier URL is".to_string());
            }
            crate::notify::senders::load_ca(self.ca_file.trim()).map_err(FerroError::Config)?;
        }
        Ok(())
    }
}

/// The config file looked for in the working directory.
const CONFIG_FILE: &str = "ferrowarden.toml";

/// The variables that aren't settings: the log level, the server's secrets,
/// which never come from the configuration file, and those of the `audit`
/// command, which may run in the server's container. Each secret has a
/// `_FILE` form.
const OTHER_VARIABLES: [&str; 12] = [
    "FERROWARDEN_LOG_LEVEL",
    "FERROWARDEN_ADMIN_KEY",
    ENV_VAULT_CLIENT_ID,
    ENV_VAULT_CLIENT_SECRET,
    ENV_METRICS_TOKEN,
    ENV_GOTIFY_TOKEN,
    ENV_NTFY_TOKEN,
    ENV_WEBHOOK_TOKEN,
    crate::archive::s3::ENV_ACCESS_KEY_ID,
    crate::archive::s3::ENV_SECRET_ACCESS_KEY,
    crate::archive::review_cli::ENV_READER_ACCESS_KEY_ID,
    crate::archive::review_cli::ENV_READER_SECRET_ACCESS_KEY,
];

/// The sections in which an unknown variable stops the start, as it did from
/// their first release: a setting that is missed there weakens the
/// cryptography, or leaves the archive not as meant.
const STRICT_SECTIONS: [&str; 3] = ["ssh__", "crypto__", "audit__s3__"];

/// Whether `key` (`section.key`) is a setting: whether [`Config`] has a field
/// of that name. Asked of the deserializer itself, so that no second list of
/// the settings has to be kept in step. The value tried isn't the
/// variable's, which may be a secret.
fn is_setting(key: &str) -> bool {
    let tried = config::Config::builder()
        .set_default("unlock_mode", "file")
        .and_then(|b| b.set_override(key, "0"))
        .and_then(|b| b.build())
        .and_then(config::Config::try_deserialize::<Config>);
    match tried {
        Ok(_) => true,
        Err(e) => !e.to_string().contains("unknown field"),
    }
}

/// The `FERROWARDEN_*` variables that are settings, and the names of those
/// that are nothing Ferrowarden reads. Those are told to the operator and
/// otherwise ignored: the environment is shared with other programs (the MCP
/// bridge's `FERROWARDEN_URL`, the variables Kubernetes makes for a service
/// called `ferrowarden`), so one of them doesn't stop the start.
fn settings_of(vars: HashMap<String, String>) -> (HashMap<String, String>, Vec<String>) {
    let mut settings = HashMap::new();
    let mut unknown = Vec::new();
    for (name, value) in vars {
        let upper = name.to_ascii_uppercase();
        let Some(key) = upper.strip_prefix("FERROWARDEN_") else {
            continue;
        };
        // An empty variable counts as not set.
        if value.is_empty() || OTHER_VARIABLES.contains(&upper.trim_end_matches("_FILE")) {
            continue;
        }
        let key = key.to_ascii_lowercase();
        if STRICT_SECTIONS.iter().any(|s| key.starts_with(s)) || is_setting(&key.replace("__", "."))
        {
            settings.insert(name, value);
        } else {
            unknown.push(name);
        }
    }
    unknown.sort();
    (settings, unknown)
}

/// The process environment as plain text pairs (non-Unicode entries are skipped).
fn process_env() -> HashMap<String, String> {
    std::env::vars_os()
        .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
        .collect()
}

fn default_bind_addr() -> String {
    "0.0.0.0:3000".to_string()
}

fn default_tls_enabled() -> bool {
    true
}

fn default_true() -> bool {
    true
}

fn default_refresh_interval_secs() -> u64 {
    300
}

fn default_max_response_bytes() -> usize {
    10 * 1024 * 1024
}

fn default_agent_rate_limit_per_minute() -> u32 {
    120
}

fn default_agent_rate_limit_burst() -> u32 {
    20
}

fn default_admin_rate_limit_per_minute() -> u32 {
    30
}

fn default_admin_rate_limit_burst() -> u32 {
    5
}

fn default_forward_timeout_secs() -> u64 {
    30
}

/// Normalize and validate an API prefix. Returns "" for no prefix, otherwise
/// a string like "/a/b": leading slash, no trailing slash, segments of
/// letters, digits, '-' and '_' only.
pub fn normalize_api_prefix(raw: &str) -> FerroResult<String> {
    let trimmed = raw.trim().trim_matches('/');
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    for segment in trimmed.split('/') {
        let valid = !segment.is_empty()
            && segment
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
        if !valid {
            return Err(FerroError::Config(format!(
                "api_prefix {raw:?} is invalid: use path segments of letters, digits, '-' and '_' (e.g. \"/k7f3q9\")"
            )));
        }
    }
    if trimmed == "health" {
        return Err(FerroError::Config(
            "api_prefix may not be \"/health\"".to_string(),
        ));
    }
    Ok(format!("/{trimmed}"))
}

/// Split a comma-separated config value into trimmed, non-empty entries.
pub fn split_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// A store of secrets that a command writes: see [`Config::check_store_paths`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Store {
    Keys,
    Approvers,
    LocalAccounts,
    SshTargets,
    SshWritten,
}

impl Config {
    /// The settings from `ferrowarden.toml` and `FERROWARDEN_*` variables,
    /// without secrets and without validation.
    fn load_settings() -> FerroResult<Self> {
        let (settings, _) = settings_of(process_env());
        Self::load_settings_from(Path::new(CONFIG_FILE), settings).map(|(cfg, _)| cfg)
    }

    /// [`load_settings`](Self::load_settings) with its two sources injected:
    /// the TOML file (optional) and the variables ([`settings_of`]). Also
    /// returns whether `vault.url` was given at all. A key in the file that is
    /// no setting is an error: a misspelled one would otherwise leave its
    /// default in force with nothing said.
    fn load_settings_from(file: &Path, vars: HashMap<String, String>) -> FerroResult<(Self, bool)> {
        let settings = config::Config::builder()
            // Base config from file — ferrowarden.toml in the working directory.
            // The full file name matters: with_name("ferrowarden") also matches
            // a file named exactly "ferrowarden" (config >= 0.15), which in the
            // Docker image is the binary itself in /app.
            .add_source(
                config::File::new(&file.to_string_lossy(), config::FileFormat::Toml)
                    .required(false),
            )
            // Environment variables override file values.
            // FERROWARDEN_BIND_ADDR, FERROWARDEN_UNLOCK_MODE, etc.
            .add_source(
                config::Environment::with_prefix("FERROWARDEN")
                    .prefix_separator("_") // single _ between prefix and key (FERROWARDEN_FIELD)
                    .separator("__") // double __ for nested keys (FERROWARDEN_SECTION__KEY)
                    .ignore_empty(true)
                    .source(Some(vars)),
            )
            .build()
            .map_err(|e| FerroError::Config(e.to_string()))?;

        // The KV backend signs in with its own files, so `unlock_mode` (the
        // master password's source) is not required with it: it is `file`
        // unless the operator says otherwise, and `manual` is refused by
        // `validate`.
        let settings = if matches!(settings.get_string("vault.backend").as_deref(), Ok("kv"))
            && settings.get_string("unlock_mode").is_err()
        {
            config::Config::builder()
                .add_source(settings)
                .set_default("unlock_mode", "file")
                .map_err(|e| FerroError::Config(e.to_string()))?
                .build()
                .map_err(|e| FerroError::Config(e.to_string()))?
        } else {
            settings
        };

        // Before the defaults fill in: was vault.url given at all?
        let vault_url_set = settings.get_string("vault.url").is_ok();
        let mut cfg: Config = settings
            .try_deserialize()
            .map_err(|e| FerroError::Config(e.to_string()))?;
        cfg.api_prefix = normalize_api_prefix(&cfg.api_prefix)?;
        Ok((cfg, vault_url_set))
    }

    pub fn load() -> FerroResult<Self> {
        Self::load_from(Path::new(CONFIG_FILE), process_env(), |path| {
            std::fs::read(path)
        })
    }

    /// [`load`](Self::load) with every source injected: the TOML file, the
    /// variables and the reader for the files the `*_FILE` variables name.
    /// Nothing is read from the process environment or the working directory.
    pub(crate) fn load_from(
        file: &Path,
        vars: HashMap<String, String>,
        read: impl Fn(&Path) -> std::io::Result<Vec<u8>>,
    ) -> FerroResult<Self> {
        let get = |name: &str| vars.get(name).filter(|v| !v.is_empty()).cloned();
        let (settings, unknown) = settings_of(vars.clone());
        for name in &unknown {
            // The name only: a misspelled variable may hold a secret.
            tracing::warn!(
                "{name} is set but is nothing Ferrowarden reads: it is ignored. Check its spelling (docs/setup.md, \"Configuration reference\")"
            );
        }
        let (mut cfg, vault_url_set) = Self::load_settings_from(file, settings)?;

        // The admin key never comes from a config file: from the environment,
        // or from the file FERROWARDEN_ADMIN_KEY_FILE names. A direct variable
        // wins. Either way the value stays in this struct (zeroed on drop) and
        // is not exported into the process environment.
        cfg.admin_key =
            secrets::load_secret("FERROWARDEN_ADMIN_KEY", Both::DirectWins, get, &read)?
                .ok_or_else(|| {
                    FerroError::Config(
                    "FERROWARDEN_ADMIN_KEY must be set (directly or via FERROWARDEN_ADMIN_KEY_FILE)"
                        .to_string(),
                )
                })?
                .into();

        for (name, url, setting) in [
            (ENV_GOTIFY_TOKEN, &cfg.notify.gotify_url, "gotify_url"),
            (ENV_NTFY_TOKEN, &cfg.notify.ntfy_url, "ntfy_url"),
            (ENV_WEBHOOK_TOKEN, &cfg.notify.webhook_url, "webhook_url"),
        ] {
            if let (true, Some(given)) = (url.trim().is_empty(), secrets::given(name, get)) {
                return Err(FerroError::Config(format!(
                    "{given} is set but notify.{setting} is not, so that notifier is off: set notify.{setting}, or remove {given}"
                )));
            }
        }
        cfg.notify.tokens = NotifyTokens::load(get, &read)?;
        cfg.audit.s3.load_credentials(get, &read)?;

        // A token for a listener that is off is refused, as a notifier's token
        // without its URL is: somebody meant the metrics to be on.
        if cfg.metrics.enabled() {
            cfg.metrics.token = MetricsToken::load(get, &read)?;
        } else if let Some(given) = secrets::given(ENV_METRICS_TOKEN, get) {
            return Err(FerroError::Config(format!(
                "{given} is set but metrics.bind is not, so the metrics listener is off: set metrics.bind, or remove {given}"
            )));
        }

        let notes = cfg.vault.resolve_aliases(&mut cfg.ui, vault_url_set);
        for note in &notes {
            tracing::warn!("{note}");
        }
        if cfg.vault.backend == VaultBackend::Kv {
            // The Vaultwarden API key is not used here: its files are not
            // read (an unreadable one must not stop a KV start), and an
            // operator who left the variables behind is told they are ignored.
            let set = |name: &str| get(name).is_some() || get(&format!("{name}_FILE")).is_some();
            if set(ENV_VAULT_CLIENT_ID) || set(ENV_VAULT_CLIENT_SECRET) {
                tracing::warn!(
                    "The Vaultwarden API key ({ENV_VAULT_CLIENT_ID}, {ENV_VAULT_CLIENT_SECRET} and their _FILE variants) is ignored with vault.backend = \"kv\""
                );
            }
        } else {
            cfg.vault.credentials = VaultCredentials::load(get, &read)?;
        }

        cfg.validate()?;

        Ok(cfg)
    }

    /// The settings `ferrowarden healthcheck` needs (bind address, TLS
    /// certificate): no secrets are read and nothing is validated, so the
    /// check works with the same environment as the server and no more.
    pub fn load_for_healthcheck() -> FerroResult<Self> {
        Self::load_settings()
    }

    /// What to tell the operator at startup when cards are switched on
    /// (`vault.allow_cards`): always that they are, and where the approvals
    /// they need will be seen. Empty when cards are off.
    pub fn card_warnings(&self) -> Vec<String> {
        if !self.vault.allow_cards {
            return Vec::new();
        }
        let mut out = vec![
            "vault.allow_cards = true: payment cards can be used by agents. Every single use of a card needs a human's approval of that exact request; there is no approval window"
                .to_string(),
        ];
        if self.notify.urls().is_empty() {
            out.push(
                "vault.allow_cards = true and no notifier is configured: card approvals will only be visible in the admin UI (Approvals) and through the admin API"
                    .to_string(),
            );
        } else if !self.notify.events.is_empty()
            && crate::notify::CategorySet::from_names(&self.notify.events)
                .is_ok_and(|set| !set.contains(crate::notify::Category::Approval))
        {
            out.push(
                "vault.allow_cards = true and notify.events leaves out `approval`: card approvals will not be announced by the notifier"
                    .to_string(),
            );
        }
        if !self.ui.enabled() {
            out.push(
                "vault.allow_cards = true and the admin UI is off (ui.bind is empty): card approvals can only be decided with the admin API"
                    .to_string(),
            );
        }
        out
    }

    /// The files the server writes at a configured place, each with the
    /// store it belongs to (`None`: the server's own) and a name for messages:
    /// the key, approver, local-account, SSH target and SSH written-paths
    /// stores and their locks, the install key, the reminder state and the KV
    /// id key beside the key file, the audit journal directory, and the event
    /// file with its rotated copies (docs/data-inventory.md).
    fn written_files(&self) -> Vec<(Option<Store>, String, PathBuf)> {
        let approvers =
            crate::approvers::store_path(self.approvers_file.as_deref(), self.keys_file.as_deref());
        let accounts = crate::ui::local_accounts::store_path(
            self.ui.local_accounts_file.as_deref(),
            self.approvers_file.as_deref(),
            self.keys_file.as_deref(),
        );
        let mut files = Vec::new();
        for (store, name, path) in [
            (Store::Keys, "keys_file", self.keys_file.clone()),
            (Store::Approvers, "the approver store", approvers),
            (Store::LocalAccounts, "ui.local_accounts_file", accounts),
        ] {
            let Some(path) = path else { continue };
            if let Ok(lock) = crate::keys::lock_path(&path) {
                files.push((Some(store), format!("the lock of {name}"), lock));
            }
            files.push((Some(store), name.to_string(), path));
        }
        // The SSH targets file and its lock: a command that writes one of the
        // stores above is not stopped by a clash between it and a file that
        // is neither, but no store may be at its path.
        if let Some(path) = crate::ssh::targets::store_path(
            self.ssh.targets_file.as_deref(),
            self.keys_file.as_deref(),
        ) {
            if let Ok(lock) = crate::keys::lock_path(&path) {
                files.push((
                    Some(Store::SshTargets),
                    "the lock of the SSH targets file".to_string(),
                    lock,
                ));
            }
            files.push((
                Some(Store::SshTargets),
                "ssh.targets_file".to_string(),
                path,
            ));
        }
        // The paths write-file has put secrets in, and its lock.
        if let Some(path) = crate::ssh::written::store_path(
            self.ssh.written_file.as_deref(),
            self.keys_file.as_deref(),
        ) {
            if let Ok(lock) = crate::keys::lock_path(&path) {
                files.push((
                    Some(Store::SshWritten),
                    "the lock of the SSH written-paths file".to_string(),
                    lock,
                ));
            }
            files.push((
                Some(Store::SshWritten),
                "ssh.written_file".to_string(),
                path,
            ));
        }
        // The key that signs install tickets.
        if let Some(path) = crate::ssh::install_key::store_path(
            self.ssh.install_key_file.as_deref(),
            self.keys_file.as_deref(),
        ) {
            files.push((None, "ssh.install_key_file".to_string(), path));
        }
        if let Some(keys) = self.keys_file.as_deref() {
            let dir = keys
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            files.push((
                None,
                "the reminder state".to_string(),
                dir.join(crate::reminders::STATE_FILE_NAME),
            ));
            if self.vault.backend == VaultBackend::Kv {
                files.push((
                    None,
                    "the KV id key".to_string(),
                    dir.join(crate::vault::kv::map::ID_KEY_FILE),
                ));
            }
        }
        // The audit journal's directory, which is the journal's alone: any
        // other file in it (or the directory inside another file's place)
        // collides. A file at its lock would let a second process open the
        // same journal, and one at a segment's name could be rotated or
        // removed under the journal.
        if let Some(dir) = self.audit.dir(self.keys_file.as_deref()) {
            files.push((None, "the audit journal directory".to_string(), dir));
        }
        if !self.events.file.is_empty() {
            let file = PathBuf::from(&self.events.file);
            // A file_keep above the limit stops the server at startup, so no
            // running server writes a copy past it.
            for n in 1..=self.events.file_keep.min(MAX_FILE_KEEP) {
                let mut rotated = file.clone().into_os_string();
                rotated.push(format!(".{n}"));
                files.push((None, format!("events.file's copy .{n}"), rotated.into()));
            }
            files.push((None, "events.file".to_string(), file));
        }
        files
    }

    /// The key store, the approver store and the local accounts are three
    /// different files, and every file the server writes at a configured
    /// place ([`Self::written_files`]: these, their sidecar locks
    /// `<file>.lock`, the reminder state, the KV id key, the event file and
    /// its rotated copies) is its own. Startup checks every pair (`None`); the `approver`,
    /// `ui-account` and `keys` commands check the pairs that hold the store
    /// they write, so a mistake in two other paths does not stop them.
    pub fn check_store_paths(&self, only: Option<Store>) -> FerroResult<()> {
        // A server cannot start with more copies; a store command, which
        // does not rotate the event file, still runs (the list below stops at
        // the limit either way).
        if only.is_none() {
            self.events.check_file_keep()?;
        }
        let checks = |store: Store| only.is_none_or(|o| o == store);
        // The approver store holds TOTP secrets and the key store holds token
        // hashes: one file must never be both.
        if let (true, Some(keys), Some(approvers)) = (
            checks(Store::Approvers),
            self.keys_file.as_deref(),
            crate::approvers::store_path(self.approvers_file.as_deref(), self.keys_file.as_deref()),
        ) {
            if crate::approvers::same_file(keys, &approvers) {
                return Err(FerroError::Config(
                    "approvers_file resolves to the same file as keys_file: set approvers_file to a different path"
                        .to_string(),
                ));
            }
        }

        // The local accounts hold password hashes and TOTP secrets: never the
        // file of the agent keys or of the approvers.
        if let Some(accounts) = crate::ui::local_accounts::store_path(
            self.ui.local_accounts_file.as_deref(),
            self.approvers_file.as_deref(),
            self.keys_file.as_deref(),
        ) {
            let approvers = crate::approvers::store_path(
                self.approvers_file.as_deref(),
                self.keys_file.as_deref(),
            );
            if checks(Store::LocalAccounts)
                && self
                    .keys_file
                    .as_deref()
                    .is_some_and(|keys| crate::approvers::same_file(keys, &accounts))
            {
                return Err(FerroError::Config(
                    "ui.local_accounts_file resolves to the same file as keys_file: set ui.local_accounts_file to a different path"
                        .to_string(),
                ));
            }
            if (checks(Store::Approvers) || checks(Store::LocalAccounts))
                && approvers
                    .as_deref()
                    .is_some_and(|a| crate::approvers::same_file(a, &accounts))
            {
                return Err(FerroError::Config(
                    "ui.local_accounts_file resolves to the same file as the approver store: set ui.local_accounts_file to a different path"
                        .to_string(),
                ));
            }
        }

        // Every file the server writes at a configured place must be its own.
        // Each store is replaced by a rename under its sidecar lock
        // (`<file>.lock`, [`crate::keys::lock_path`]): a store, or the event
        // file (which rotation renames), at another's lock would replace the
        // file that lock is held on, and two processes could then hold "the"
        // lock at once.
        // Two files collide when they resolve to the same path, are the same
        // file under two names (a hard link: same device and inode), or one
        // would be inside the other (`a.lock/x.json` needs `a.lock` to be a
        // directory). Each path is resolved once and the collisions found by
        // maps, so the cost grows with the number of files, not of pairs.
        let files = self.written_files();
        let mut by_path: HashMap<PathBuf, Vec<usize>> = HashMap::new();
        let mut by_identity: HashMap<(u64, u64), Vec<usize>> = HashMap::new();
        let mut below: HashMap<PathBuf, Vec<usize>> = HashMap::new();
        for (i, (store_b, name_b, b)) in files.iter().enumerate() {
            let key = crate::approvers::resolved(b).unwrap_or_else(|| b.clone());
            let identity = file_identity(b);
            let same = by_path
                .get(&key)
                .into_iter()
                .chain(identity.and_then(|id| by_identity.get(&id)))
                .flatten()
                .map(|&j| (j, "is the same file as"));
            let outer = key
                .ancestors()
                .skip(1)
                .filter_map(|dir| by_path.get(dir))
                .flatten()
                .map(|&j| (j, "would be a directory holding"));
            let inner = below
                .get(&key)
                .into_iter()
                .flatten()
                .map(|&j| (j, "would be inside"));
            for (j, relation) in same.chain(outer).chain(inner) {
                let (store_a, name_a, a) = &files[j];
                if only.is_none() || store_a.is_some_and(&checks) || store_b.is_some_and(&checks) {
                    return Err(FerroError::Config(format!(
                        "{name_a} ({}) {relation} {name_b} ({}): give each file its own path",
                        a.display(),
                        b.display()
                    )));
                }
            }
            by_path.entry(key.clone()).or_default().push(i);
            if let Some(id) = identity {
                by_identity.entry(id).or_default().push(i);
            }
            for dir in key.ancestors().skip(1) {
                below.entry(dir.to_path_buf()).or_default().push(i);
            }
        }
        Ok(())
    }

    /// Every store is saved by a rename and then a sync of its directory
    /// ([`crate::keys::write_atomic`]), which needs the directory to be
    /// openable for reading. A directory the process can write but not read
    /// would let the rename through and fail the sync, every time: each save
    /// would then hold only until the next power failure (a revoked key could
    /// come back). So such a directory stops the start. A directory that is
    /// not there yet is made, readable, at the first save. A store the start
    /// does not use is not checked (`store_in_use`). Unix only:
    /// Windows does not sync directories.
    ///
    /// This only checks; the start syncs them later, once it holds the key
    /// file's lock ([`Config::sync_store_dirs`]).
    pub fn check_store_dirs_syncable(&self) -> FerroResult<()> {
        #[cfg(unix)]
        for (store, name, path) in self.written_files() {
            if !self.store_in_use(store) {
                continue;
            }
            let dir = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            match crate::keys::open_dir_chain(dir) {
                Ok(()) => {}
                Err((_, e)) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err((failed, e)) => {
                    return Err(FerroError::Config(format!(
                        "the directory {} (holding {name}, or above it on the same filesystem) cannot be opened ({e}): Ferrowarden syncs a store's directory and those above it, up to the filesystem's mount point, at start and after each save so that the save survives a power failure. Give the process read access to it",
                        failed.display()
                    )))
                }
            }
        }
        Ok(())
    }

    /// Sync every store's directory, and each directory above it on the same
    /// filesystem ([`crate::keys::sync_dir_chain`], as every save does), so
    /// whatever rename and whatever new directory survived to this start is on
    /// disk from now on. A save the last run (or an offline
    /// command) reported as not confirmed (`durability: uncertain`) is then
    /// confirmed if it is still there, and `stores_unconfirmed`, which starts
    /// empty, is true: it lists only the saves of this run.
    ///
    /// The start calls it once it holds the key file's lock, the lock the
    /// offline commands that write the key file or the SSH targets take
    /// (`ssh-targets remove`, `keys untag-sha256`): a command that ran before
    /// the start has then finished its last rename, and one that runs later
    /// is refused. `approver` and `ui-account` may run beside the server and
    /// lock only their own store, so the sync also takes the lock of each
    /// store this start uses that is there (`lock_stores_for_sync`): one of them that was
    /// saving then finishes first, and its rename is synced here too. A
    /// change one of them makes after this sync is its own to confirm: it
    /// warns on stderr when its sync fails. A directory that is not there yet
    /// has nothing to sync. Unix only, as
    /// [`Config::check_store_dirs_syncable`].
    pub fn sync_store_dirs(&self) -> FerroResult<()> {
        #[cfg(unix)]
        let _locks = self.lock_stores_for_sync()?;
        #[cfg(unix)]
        for (store, name, path) in self.written_files() {
            if !self.store_in_use(store) {
                continue;
            }
            let dir = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            match crate::keys::sync_dir_chain(dir) {
                // What an uncertain save of this start (the KV id key, beside
                // the key file) left there is on disk now.
                Ok(()) => crate::durability::confirm_dir(dir),
                Err((_, e)) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err((failed, e)) => {
                    return Err(FerroError::Config(format!(
                        "the directory {} (holding {name}, or above it) cannot be synced ({e}): Ferrowarden syncs a store's directory and those above it on the same filesystem, at start and after each save, so that the save survives a power failure. Check the disk and the process's read access to it",
                        failed.display()
                    )))
                }
            }
        }
        Ok(())
    }

    /// Whether the start uses `store`, so that its directory is checked and
    /// synced at start: every store, except the local accounts when the admin
    /// UI or `ui.local_accounts` is off (a file of that store left in place
    /// then asks nothing of the start). `None` is a file that is not a store.
    #[cfg(unix)]
    fn store_in_use(&self, store: Option<Store>) -> bool {
        match store {
            None => false,
            Some(Store::LocalAccounts) => self.ui.enabled() && self.ui.local_accounts,
            Some(_) => true,
        }
    }

    /// The sidecar locks of the approver store, the local accounts and the
    /// SSH targets file, each taken (waiting for a command that holds it)
    /// when its store file is there, for [`Config::sync_store_dirs`]. The key
    /// file's lock is the caller's already. A store with no file has no
    /// rename to wait for, and its lock is not made here. Only the stores
    /// this start uses are locked, so no lock is asked of one it would not
    /// open: the approver store and the SSH targets, whose checks at start
    /// take the same lock, and the local accounts only with the admin UI and
    /// `ui.local_accounts` on.
    #[cfg(unix)]
    fn lock_stores_for_sync(&self) -> FerroResult<Vec<std::fs::File>> {
        use std::os::unix::fs::OpenOptionsExt;
        let paths = [
            crate::approvers::store_path(self.approvers_file.as_deref(), self.keys_file.as_deref()),
            self.store_in_use(Some(Store::LocalAccounts))
                .then(|| {
                    crate::ui::local_accounts::store_path(
                        self.ui.local_accounts_file.as_deref(),
                        self.approvers_file.as_deref(),
                        self.keys_file.as_deref(),
                    )
                })
                .flatten(),
            crate::ssh::targets::store_path(
                self.ssh.targets_file.as_deref(),
                self.keys_file.as_deref(),
            ),
            crate::ssh::written::store_path(
                self.ssh.written_file.as_deref(),
                self.keys_file.as_deref(),
            ),
        ];
        let mut locks = Vec::new();
        for path in paths.into_iter().flatten() {
            if !path.is_file() {
                continue;
            }
            let lock = crate::keys::lock_path(&path)
                .and_then(|lock_path| {
                    // data-inventory: approvers-lock, ui-accounts-lock, ssh-targets-lock, ssh-written-lock
                    std::fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .create(true)
                        .truncate(false)
                        .mode(0o600)
                        .open(lock_path)
                })
                .and_then(|f| f.lock().map(|()| f))
                .map_err(|e| {
                    FerroError::Config(format!(
                        "{}: cannot take its lock to sync its directory: {e}",
                        path.display()
                    ))
                })?;
            locks.push(lock);
        }
        Ok(locks)
    }

    fn validate(&self) -> FerroResult<()> {
        if self.vault.backend == VaultBackend::Kv {
            if self.unlock_mode == UnlockMode::Manual {
                return Err(FerroError::Config(
                    "unlock_mode = manual cannot be used with vault.backend = \"kv\": there is no master password to POST. Ferrowarden signs in with the AppRole or token files of vault.kv. Remove unlock_mode, or set it to file"
                        .to_string(),
                ));
            }
            if self.unlock_file.is_some() {
                tracing::warn!(
                    "unlock_file is ignored with vault.backend = \"kv\": there is no master password"
                );
            }
        } else if self.unlock_mode == UnlockMode::File && self.unlock_file.is_none() {
            return Err(FerroError::Config(
                "unlock_mode = file requires unlock_file to be set".to_string(),
            ));
        }

        self.check_store_paths(None)?;
        self.check_store_dirs_syncable()?;

        // The targets the configuration file defines must pass every check
        // that the admin API's do, against the `ssh` crypto profile.
        crate::ssh::targets::check_seeds(&self.ssh.targets, self.crypto.ssh())
            .map_err(FerroError::Config)?;

        if self.admin_key.len() < 32 {
            return Err(FerroError::Config(
                "FERROWARDEN_ADMIN_KEY must be at least 32 characters".to_string(),
            ));
        }

        if self.max_response_bytes == 0 {
            return Err(FerroError::Config(
                "max_response_bytes must be greater than 0".to_string(),
            ));
        }

        if self.agent_rate_limit_per_minute == 0
            || self.agent_rate_limit_burst == 0
            || self.admin_rate_limit_per_minute == 0
            || self.admin_rate_limit_burst == 0
        {
            return Err(FerroError::Config(
                "agent_rate_limit_* and admin_rate_limit_* settings must be greater than 0"
                    .to_string(),
            ));
        }

        if self.forward_timeout_secs == 0 {
            return Err(FerroError::Config(
                "forward_timeout_secs must be greater than 0".to_string(),
            ));
        }

        if self.connections.max == 0 || self.connections.max_per_address == 0 {
            return Err(FerroError::Config(
                "connections.max and connections.max_per_address must be greater than 0"
                    .to_string(),
            ));
        }

        for entry in split_list(&self.trusted_proxies) {
            if crate::net::Cidr::parse(&entry).is_none() {
                return Err(FerroError::Config(format!(
                    "trusted_proxies entry {entry:?} is not a valid IP or CIDR"
                )));
            }
        }

        self.events.validate()?;
        self.ui.validate()?;
        for warning in self.ui.validate_kv_login(self.vault.backend)? {
            tracing::warn!("{warning}");
        }
        self.notify.validate()?;
        self.metrics.validate(&self.bind_addr, &self.ui.bind)?;
        // Every listener has a fixed port: the target policy refuses forwards
        // to Ferrowarden's own ports, and cannot know one the OS assigns.
        for (name, bind, on) in [
            ("bind_addr", self.bind_addr.as_str(), true),
            ("ui.bind", self.ui.bind.as_str(), self.ui.enabled()),
            (
                "metrics.bind",
                self.metrics.bind.as_str(),
                self.metrics.enabled(),
            ),
        ] {
            if on
                && bind
                    .trim()
                    .parse::<std::net::SocketAddr>()
                    .is_ok_and(|a| a.port() == 0)
            {
                return Err(FerroError::Config(format!(
                    "{name} {bind:?} must name a port other than 0: the outbound policy refuses forwards to Ferrowarden's own ports, and cannot know one the system assigns"
                )));
            }
        }
        self.sessions.validate()?;
        self.approval.validate()?;
        self.reminders.validate()?;
        self.audit.validate(self.keys_file.as_deref())?;
        for warning in self.vault.validate(self.bw_serve_url.is_some())? {
            tracing::warn!("{warning}");
        }

        if self.tls_enabled {
            if self.tls_cert_file.is_none() {
                return Err(FerroError::Config(
                    "tls_enabled = true requires tls_cert_file to be set".to_string(),
                ));
            }
            if self.tls_key_file.is_none() {
                return Err(FerroError::Config(
                    "tls_enabled = true requires tls_key_file to be set".to_string(),
                ));
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests;
