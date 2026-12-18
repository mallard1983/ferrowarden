mod api;
mod approvals;
mod approvers;
mod archive;
mod card_use;
mod config;
mod create;
mod digest;
#[cfg(test)]
mod docs_tests;
mod durability;
mod error;
mod events;
mod generate;
mod healthcheck;
mod journal;
mod keys;
mod metrics;
mod middleware;
mod net;
mod notify;
mod pki;
mod policy;
mod proxy;
mod redact;
mod reminders;
mod rotate;
mod secret_buf;
mod sessions;
mod ssh;
mod state;
#[cfg(test)]
mod test_tls;
#[cfg(test)]
mod test_values;
mod tls;
mod ui;
mod vault;
mod windows;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

use config::{split_list, Config, UnlockMode};
use events::{Action, EventLog, Outcome, SecurityEvent};
use state::AppState;
use vault::refresh::{spawn_refresher, unlock_from_file};
use vault::Vault;

/// The one `startup` event: security-relevant settings, never secrets.
fn startup_event(config: &Config, agent_key_count: usize) -> SecurityEvent {
    startup_event_at(config, agent_key_count, std::time::SystemTime::now())
}

/// [`startup_event`] with the clock given (the CA renewal check reads it).
fn startup_event_at(
    config: &Config,
    agent_key_count: usize,
    now: std::time::SystemTime,
) -> SecurityEvent {
    let ca = pki::ca_file_status(config.vault.ca_file_in_use(), now);
    let mut event = SecurityEvent::new(Action::Startup)
        .detail("version", env!("CARGO_PKG_VERSION"))
        .detail("tls_enabled", config.tls_enabled)
        .detail("vault_backend", config.vault.backend.as_str())
        .detail(
            "vault_allow_hidden_passwords",
            config.vault.allow_hidden_passwords,
        )
        .detail("cards_enabled", config.vault.allow_cards)
        .detail(
            "unlock_mode",
            match (config.vault.backend, &config.unlock_mode) {
                // The KV backend has no master password: it signs in with
                // the AppRole or token files.
                (config::VaultBackend::Kv, _) => config.vault.kv.auth.as_str(),
                (_, UnlockMode::File) => "file",
                (_, UnlockMode::Manual) => "manual",
            },
        )
        .detail("enforce_credential_hosts", config.enforce_credential_hosts)
        .detail("allow_http_credentials", config.allow_http_credentials)
        .detail("allow_private_targets", config.allow_private_targets)
        .detail("allowed_targets", split_list(&config.allowed_targets).len())
        .detail("trusted_proxies", split_list(&config.trusted_proxies).len())
        .detail("api_prefix_set", !config.api_prefix.is_empty())
        .detail("agent_key_count", agent_key_count)
        .detail("sinks", config.events.enabled_sinks())
        .detail(
            "notify_senders",
            config
                .notify
                .urls()
                .into_iter()
                .map(|(name, _)| name)
                .collect::<Vec<_>>(),
        )
        .detail(
            "notify_allow_http",
            config.notify.enabled() && config.notify.allow_http,
        )
        .detail("ui_enabled", config.ui.enabled())
        .detail("ui_tls", config.ui.enabled() && config.tls_enabled)
        .detail(
            "ui_insecure_http",
            config.ui.enabled() && config.ui.insecure_http,
        )
        .detail(
            "ui_local_accounts",
            config.ui.enabled() && config.ui.local_accounts,
        )
        .detail(
            "managed_collection_set",
            config.vault.managed_setting().is_some(),
        )
        .detail("sessions_enabled", config.sessions.enabled)
        .detail("reminders_enabled", config.reminders.enabled)
        .detail("reminders_check_at", config.reminders.check_at.trim())
        .detail("approval_wait_secs", config.approval.wait_secs)
        .detail(
            "approval_pending_ttl_secs",
            config.approval.pending_ttl_secs,
        )
        .detail(
            "approval_max_grant_minutes",
            config.approval.max_grant_minutes,
        )
        .detail("ui_public_url_set", !config.ui.public_url.trim().is_empty())
        .detail("metrics_enabled", config.metrics.enabled())
        .detail("metrics_auth", config.metrics.auth().as_str())
        .detail(
            "metrics_tls",
            config.metrics.enabled() && config.tls_enabled,
        )
        .detail(
            "metrics_credential_labels",
            config.metrics.enabled() && config.metrics.credential_labels,
        )
        .detail("vault_ca_certs", ca.as_ref().map_or(0, |c| c.certs))
        .detail(
            "vault_ca_renewal_due",
            ca.as_ref().is_some_and(|c| c.renewal_due),
        );
    if let Some(not_after) = ca
        .as_ref()
        .and_then(pki::CaBundleStatus::latest_not_after_rfc3339)
    {
        event = event.detail("vault_ca_not_after", not_after);
    }
    if config.vault.backend == config::VaultBackend::Kv {
        // What the operator configured about the KV store: never its address
        // (it can name an internal host), never a token. `kv_flavour` is
        // learned from the server, so `main` adds it ([`with_kv_flavour`]).
        event = event
            .detail("kv_mount", config.vault.kv.mount())
            .detail("kv_auth", config.vault.kv.auth.as_str())
            .detail("kv_namespace_set", config.vault.kv.namespace().is_some())
            .detail("ui_kv_require_mfa", config.ui.kv_require_mfa)
            .detail("kv_flavour", "unknown");
    }
    event
}

/// The `startup` event with the KV server's flavour (`openbao`, `vault` or
/// `unknown`), which only the server can say.
fn with_kv_flavour(event: SecurityEvent, flavour: Option<&str>) -> SecurityEvent {
    match flavour {
        Some(flavour) => event.detail("kv_flavour", flavour),
        None => event,
    }
}

/// What the command line asks for. Ferrowarden takes no options: configuration
/// comes from `ferrowarden.toml` and `FERROWARDEN_*` environment variables.
/// The subcommands are `healthcheck`, `internal-certs`, `approver`,
/// `ui-account`, `keys`, `ssh-targets` and `audit`.
#[derive(Debug, PartialEq, Eq)]
enum Cli {
    /// No arguments: run the proxy.
    Run,
    Help,
    Version,
    /// `healthcheck`: probe the running server's `/health` and exit 0 or 1.
    /// This is the container health check (the image has no `curl`).
    Healthcheck,
    /// `internal-certs`: create or renew the internal CA and the Vaultwarden
    /// certificate, then exit. The one-shot service of the default deployment.
    InternalCerts,
    /// `approver add NAME | list | remove NAME | unlock NAME`: manage the approvers from
    /// inside the container (docs/read-write-credentials.md). The arguments
    /// after `approver`.
    Approver(Vec<String>),
    /// `ui-account add NAME | list | remove NAME`: manage the local accounts
    /// of the admin UI (docs/admin-ui.md). The arguments after `ui-account`.
    UiLocal(Vec<String>),
    /// `keys untag-sha256`: take the `sha256:` tag off the key file's old
    /// keys, to go back to 0.3.x (docs/operations.md). The arguments after
    /// `keys`.
    Keys(Vec<String>),
    /// `ssh-targets check | remove NAME`: check the SSH targets under the
    /// configuration as it is now, and remove one the store refuses
    /// (docs/operations.md). The arguments after `ssh-targets`.
    SshTargets(Vec<String>),
    /// `audit verify | show ...`: read the audit archive and the journal
    /// back and check the whole chain (docs/audit-archive.md). The arguments
    /// after `audit`.
    Audit(Vec<String>),
    /// An argument that is not recognised.
    Unknown(String),
}

/// Parse the arguments after the program name. The first argument decides.
/// `healthcheck` and `internal-certs` take no arguments of their own;
/// `approver`, `ui-account`, `keys` and `ssh-targets` pass the rest to their
/// own parsers.
fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Cli {
    let mut args = args.into_iter();
    match args.next().as_deref() {
        None => Cli::Run,
        Some("--help" | "-h") => Cli::Help,
        Some("--version" | "-V") => Cli::Version,
        Some("healthcheck") => match args.next() {
            None => Cli::Healthcheck,
            Some(extra) => Cli::Unknown(extra),
        },
        Some("internal-certs") => match args.next() {
            None => Cli::InternalCerts,
            Some(extra) => Cli::Unknown(extra),
        },
        Some("approver") => Cli::Approver(args.collect()),
        Some("ui-account") => Cli::UiLocal(args.collect()),
        Some("keys") => Cli::Keys(args.collect()),
        Some("ssh-targets") => Cli::SshTargets(args.collect()),
        Some("audit") => Cli::Audit(args.collect()),
        Some(other) => Cli::Unknown(other.to_string()),
    }
}

const USAGE: &str = "\
Ferrowarden \u{2014} proxy authenticated API calls for agents using named vault credentials.

Usage: ferrowarden [healthcheck | internal-certs | approver ... | ui-account ... | keys ... | ssh-targets ... | audit ... | --help | --version]

Ferrowarden takes no other options. Configuration comes from ferrowarden.toml
and FERROWARDEN_* environment variables; see docs/setup.md for the full list.

Commands:
  healthcheck    Check that the running server answers GET /health (HTTP 200
                 within 3 seconds). Exits 0 if healthy, 1 if not, with one
                 line on stderr. Uses the same configuration as the server,
                 needs no secrets, and verifies the server's TLS certificate.
                 This is the container health check.
  internal-certs Create or renew the private CA and the Vaultwarden certificate
                 for the internal Docker network, then exit (0 on success).
                 Reads PKI_DIR (default /pki), CA_PUBLIC_DIR (default
                 /ca-public), VW_HOSTNAME (default vaultwarden) and
                 VW_EXTRA_SANS (comma-separated names and IPs). It normally
                 keeps the existing CA, but prepares a replacement and
                 switches to it on a later run when the CA expires within a
                 year, the configured algorithm changed, or a configured name
                 or domain is not permitted by its constraints: clients must
                 then take the published ca.crt bundle. A new CA permits only
                 those names and the domains in PKI_PERMITTED_DOMAINS (name
                 constraints). This is the one-shot service of the default
                 deployment; see docs/tls.md.
  approver       Manage the approvers, whose one-time code an approval through
                 the admin API or a notification link needs. Run it inside the
                 container (docker compose exec), where it reads the same
                 configuration as the server:
                   approver add NAME     Enrol NAME and print its otpauth://
                                         URI, once, on stdout
                   approver list         Print the names and dates
                   approver remove NAME  Remove NAME
                   approver unlock NAME  Clear NAME's lock and its count of
                                         wrong codes
                 See docs/read-write-credentials.md.
  ui-account     Manage the local accounts of the admin UI (off unless
                 ui.local_accounts is set; less secure than signing in through
                 the vault). Run it inside the container:
                   ui-account add NAME     Add NAME with the password read from
                                           standard input (one line, at least
                                           12 characters, never an argument);
                                           prints its otpauth:// URI, once,
                                           on stdout
                   ui-account list         Print the names and dates
                   ui-account remove NAME  Remove NAME
                 See docs/admin-ui.md.
  keys           Work on the agent key file (keys_file) offline:
                   keys untag-sha256  Take the sha256: tag off the keys made
                                      before 0.4.0, so release 0.3.x
                                      authenticates them again. Run it with
                                      Ferrowarden stopped (docker compose run
                                      --rm --no-deps ferrowarden keys
                                      untag-sha256), before going back
                 See docs/operations.md.
  ssh-targets    Work on the SSH targets with the configuration as it is now:
                   ssh-targets check        Check every target (the
                                            configuration file's and the
                                            targets file's) as the server does
                                            at start: run it after changing
                                            [crypto] ssh, before restarting
                   ssh-targets remove NAME  Remove a target the API made, even
                                            one the store refuses. Run it with
                                            Ferrowarden stopped (docker compose
                                            run --rm --no-deps ferrowarden
                                            ssh-targets remove NAME); it
                                            refuses while a server holds the
                                            key file
                   ssh-targets install-key  Print, as one line of base64, the
                                            public key that signs the install
                                            tickets of POST /v1/ssh/write-file:
                                            a host stores it with
                                            base64 -d > /etc/ferrowarden-exec/install.pub
                                            (the key is made at the first
                                            start)
                 See docs/operations.md.
  audit          Read the audit journal back and check its whole hash chain:
                 the archive (with the reader's credentials and the age
                 identity) and the host's journal directory. Runs on the
                 reviewer's machine and reads no ferrowarden.toml:
                   audit verify ...  Report problems, unknown outcomes and
                                     open changes; exit 1 on a problem
                   audit show ...    Print the checked records, filtered by
                                     time, action, key or target
                 See ferrowarden audit --help and docs/audit-archive.md.

Options:
  -h, --help     Print this help and exit
  -V, --version  Print the version and exit
";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    match parse_args(std::env::args().skip(1)) {
        Cli::Run => {}
        Cli::Help => {
            print!("{USAGE}");
            return Ok(());
        }
        Cli::Version => {
            println!("ferrowarden {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        Cli::Healthcheck => std::process::exit(healthcheck::run().await),
        Cli::InternalCerts => std::process::exit(pki::run_from_env()),
        Cli::Approver(args) => std::process::exit(approvers::run_cli(&args)),
        Cli::UiLocal(args) => std::process::exit(ui::local_accounts::run_cli(&args)),
        Cli::Keys(args) => std::process::exit(keys::run_cli(&args)),
        Cli::SshTargets(args) => std::process::exit(ssh::targets::run_cli(&args)),
        Cli::Audit(args) => std::process::exit(archive::review_cli::run_cli(&args).await),
        Cli::Unknown(arg) => {
            eprintln!("ferrowarden: unrecognized argument {arg:?}\n\n{USAGE}");
            std::process::exit(2);
        }
    }

    // Structured JSON logging — compatible with Loki/Grafana.
    // Level is controlled by FERROWARDEN_LOG_LEVEL (default: info).
    // Valid levels: trace, debug, info, warn, error.
    // Module-scoped filtering is supported: "ferrowarden=debug,tower_http=warn".
    //
    // Requires a container restart to change — this is intentional. A log level
    // change produces a container restart event in Docker logs, creating an audit
    // trail. An attacker who gains access cannot silently suppress logging.
    let log_filter = std::env::var("FERROWARDEN_LOG_LEVEL").unwrap_or_else(|_| "info".to_string());
    let filter = EnvFilter::try_new(&log_filter).unwrap_or_else(|_| {
        eprintln!(
            "Invalid FERROWARDEN_LOG_LEVEL {:?}, falling back to info",
            log_filter
        );
        EnvFilter::new("info")
    });

    tracing_subscriber::registry()
        .with(filter)
        .with(tracing_subscriber::fmt::layer().json())
        .init();

    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        "Ferrowarden {} starting \u{2014} the credential boundary for AI agents",
        env!("CARGO_PKG_VERSION")
    );

    let config = Config::load()?;
    tracing::info!(
        profile = config.crypto.profile.name(),
        listeners = config.crypto.listeners().name(),
        vault = config.crypto.vault().name(),
        forward = config.crypto.forward().name(),
        notify = config.crypto.notify().name(),
        syslog = config.crypto.syslog().name(),
        ssh = config.crypto.ssh().name(),
        "TLS crypto profiles"
    );

    // Security events: ring buffer for /v1/admin/audit plus the configured
    // sinks (stdout by default). Application logs stay on tracing.
    let events = EventLog::start(&config.events, config.crypto.syslog())?;

    // From here on, a start or a run that fails still gets its events out: the
    // ones already queued are flushed, and once `startup` was written a
    // `shutdown` (outcome failure) ends it, so a stream never shows a start
    // with no end (#136). `started` is true from `startup` until a `shutdown`
    // was written.
    let started = Arc::new(AtomicBool::new(false));
    // The audit journal, once `run` has opened it: the failed start or run
    // below still ends its segment.
    let journal: Arc<OnceLock<Arc<journal::Journal>>> = Arc::new(OnceLock::new());
    let result = run(config, events.clone(), started.clone(), journal.clone()).await;
    if result.is_err() {
        let stopped = started.load(Ordering::Acquire).then(|| {
            SecurityEvent::new(Action::Shutdown)
                .outcome(Outcome::Failure)
                .detail("signal", "none")
                .detail("cause", "error")
        });
        if let Some(journal) = journal.get() {
            end_journal(journal, stopped.as_ref()).await;
        }
        if let Some(stopped) = stopped {
            events.emit(stopped);
        }
        events.flush().await;
    }
    result
}

/// End the journal's segment: the `shutdown` event (when one is written) and
/// the seal. A failure is logged; the stop goes on.
async fn end_journal(journal: &journal::Journal, shutdown: Option<&SecurityEvent>) {
    if let Some(event) = shutdown {
        if let Err(e) = journal.record(event).await {
            tracing::error!(error = %e, "the shutdown event could not be written to the audit journal");
        }
    }
    if let Err(e) = journal.seal().await {
        tracing::error!(error = %e, "the audit journal could not be sealed");
    }
}

/// Open the audit journal in `dir`, report the changes the last run left with
/// no outcome, and have it record the `events_dropped` events. A directory
/// that cannot be used stops the start: every change that widens access would
/// be refused.
fn open_journal(
    dir: &std::path::Path,
    warn_bytes: u64,
    events: &Arc<EventLog>,
) -> anyhow::Result<(Arc<journal::Journal>, journal::Recovery)> {
    let (journal, recovery) = journal::Journal::open(dir, warn_bytes, events.clone())
        .map_err(|e| {
            anyhow::anyhow!(
                "the audit journal directory {} cannot be used: {e} (set audit.journal_dir, or make the directory writable)",
                dir.display()
            )
        })?;
    let journal = Arc::new(journal);
    journal.record_events_dropped();
    for (op, intent) in &recovery.unknown {
        let mut event = SecurityEvent::new(Action::JournalOutcomeUnknown)
            .outcome(Outcome::Unknown)
            .detail("op", op.as_str())
            .detail(
                "for_action",
                intent["event"]["action"].as_str().unwrap_or("unknown"),
            );
        if let Some(name) = intent["ferrowarden"]["key"]["name"].as_str() {
            event = event.detail_str("key_name", name);
        }
        if let Some(target) = intent["ferrowarden"]["details"]["target"].as_str() {
            event = event.detail_str("target", target);
        }
        tracing::warn!(
            for_action = intent["event"]["action"].as_str().unwrap_or("unknown"),
            "a change the last run began has no recorded outcome: it may or may not have been made"
        );
        events.emit(event);
    }
    Ok((journal, recovery))
}

/// The start after the event log, and the run until the stop. `started` is
/// true from the `startup` event until a `shutdown` event was written.
async fn run(
    config: Config,
    events: Arc<EventLog>,
    started: Arc<AtomicBool>,
    journal_slot: Arc<OnceLock<Arc<journal::Journal>>>,
) -> anyhow::Result<()> {
    // Push notifications: another consumer of the event stream, with its own
    // queue and workers. Nothing starts unless a sender URL is configured.
    let notify = notify::start(&config.notify, &events, config.crypto.notify())?;
    if config.notify.enabled() && config.notify.allow_http {
        tracing::warn!(
            "notify.allow_http = true: notifications to http:// URLs cross the network in clear text"
        );
    }

    // Prometheus metrics: one more consumer of the event stream, started
    // before the first event so `startup` is counted. Nothing starts unless
    // `metrics.bind` is set.
    let metrics = metrics::start(&config.metrics, config.vault.backend.as_str(), &events);

    {
        // Either backend keeps its secrets in this process (the native one the
        // vault's keys, the KV one its token): no core dumps, no ptrace by
        // other unprivileged processes (Linux; best effort).
        let failed = vault::native::hardening::apply();
        if failed.is_empty() {
            tracing::info!("Process hardened: core dumps disabled");
        } else {
            tracing::warn!(failed = ?failed, "Process hardening was only partly applied");
        }
    }

    if config.vault.allow_hidden_passwords {
        tracing::warn!(
            "vault.allow_hidden_passwords = true: items whose collection hides passwords from this account are available to agents"
        );
    }

    for warning in config.card_warnings() {
        tracing::warn!("{warning}");
    }

    // The key that signs the install tickets of POST /v1/ssh/write-file: one
    // that is there and must not be used (not a key, or open to change by
    // others) stops the start; one that cannot be made (a read-only data
    // volume) leaves write-file unavailable and does not.
    let install_key = match ssh::install_key::start(&config) {
        Ok(key) => key,
        Err(e) => {
            events.flush().await;
            return Err(anyhow::anyhow!("{e}"));
        }
    };
    let state = AppState::try_new(config.clone(), events.clone())?
        .with_notify(notify)
        .with_install_key(install_key);

    // The approver store must be readable (or not there yet): an approval is
    // only ever as good as the codes it is checked against.
    if let Err(e) = state.approvers.check() {
        events.flush().await;
        return Err(anyhow::anyhow!("approver store: {e}"));
    }
    if state.approvers.count().unwrap_or(0) == 0 {
        tracing::info!(
            "No approver is enrolled: approvals through the admin API and notification links need one (ferrowarden approver add NAME, or the admin UI); the admin UI approves without"
        );
    }

    // The SSH targets (the configuration file's and the targets file's) must
    // all pass their checks: a target that is silently missing, or a pin the
    // profile refuses, is found now and not at the first run.
    if let Err(e) = state.ssh_targets.check() {
        events.flush().await;
        return Err(anyhow::anyhow!(
            "ssh targets: {e} (fix the configuration file's targets there; remove a target of the targets file with `ferrowarden ssh-targets remove NAME`, with Ferrowarden stopped: docs/operations.md)"
        ));
    }

    // The paths write-file has put secrets in become protected paths of every
    // target of their host: a list that silently came up empty would hand
    // those files back, so one that cannot be read stops the start.
    if let Err(e) = state.ssh_written.check() {
        events.flush().await;
        return Err(anyhow::anyhow!(
            "ssh written paths: {e} (docs/operations.md)"
        ));
    }

    // The audit journal: opened before the `startup` event and before any
    // change can be made. One that cannot be written stops the start. What the
    // last run left with no outcome is reported now.
    let mut journal_recovery = None;
    let state = match config.audit.dir(config.keys_file.as_deref()) {
        Some(dir) => {
            let (journal, recovery) =
                match open_journal(&dir, config.audit.journal_warn_bytes, &events) {
                    Ok(opened) => opened,
                    Err(e) => {
                        events.flush().await;
                        return Err(e);
                    }
                };
            let _ = journal_slot.set(journal.clone());
            journal_recovery = Some(recovery);
            let state = state.with_journal(journal.clone());
            // The archive: a configured one that cannot work stops the start.
            if config.audit.s3.enabled() {
                let archive = match archive::upload::Archive::new(
                    &config.audit.s3,
                    config.crypto.archive(),
                    journal,
                    events.clone(),
                ) {
                    Ok(a) => Arc::new(a),
                    Err(e) => {
                        events.flush().await;
                        return Err(anyhow::anyhow!(
                            "audit archive: {e} (docs/audit-archive.md)"
                        ));
                    }
                };
                if !config.audit.s3.object_lock {
                    tracing::warn!(
                        "audit.s3.object_lock is off: the archive's objects can be deleted by anyone with delete rights on the bucket (docs/audit-archive.md)"
                    );
                }
                Arc::new(state.with_archive(archive))
            } else {
                Arc::new(state)
            }
        }
        None => {
            tracing::warn!(
                "no audit journal: set audit.journal_dir or keys_file. Audit-critical changes are not recorded ahead of the event stream"
            );
            Arc::new(state)
        }
    };

    // The configuration file's targets, with their policy and version, into
    // the audit stream: they have no change events of their own.
    api::ssh_targets::report_config_targets_at_startup(&state);
    // A target whose rules or profiles this version refuses starts disabled:
    // say which, so that an upgrade does not leave one unnoticed.
    api::ssh_targets::warn_disabled_at_startup(&state);

    // An approver that is locked stays locked across restarts: say so, so that
    // a lock is visible even if the event that made it was lost.
    api::approval_service::report_locked_at_startup(&state);

    // Load persisted agent keys if a key file is configured. An entry
    // written by release 0.1.0 (no policy) makes this fail: startup fails
    // closed and the error names the entry. The key file's lock is taken
    // first and held until the process exits, so no other Ferrowarden and no
    // `keys untag-sha256` uses the same file while this one runs.
    let _key_file_lock = match config.keys_file {
        Some(ref path) => {
            let lock = keys::lock(path)?;
            state.load_keys(path).await?;
            Some(lock)
        }
        None => None,
    };
    // Now that no offline command can be writing a store (they take the lock
    // held above), make whatever the last run left on disk durable, so the
    // empty `stores_unconfirmed` this run starts with is true.
    config.sync_store_dirs()?;

    let ca_status =
        pki::ca_file_status(config.vault.ca_file_in_use(), std::time::SystemTime::now());
    pki::record_startup_ca_status(ca_status.clone());
    if ca_status.is_some_and(|c| c.renewal_due) {
        tracing::warn!(
            "the newest CA in vault.ca_file (vault.kv.ca_file with the KV backend) ends within a year and has not been renewed. If it is the generated CA, check that the internal-certs service runs; if it is your own, renew it and update the configured bundle (docs/tls.md)"
        );
    }

    // One startup event with the security-relevant settings (never secrets;
    // the API prefix is reported only as set / not set).
    let kv_flavour = state.vault.server_flavour().await;
    let mut startup = with_kv_flavour(
        startup_event(&config, state.agent_keys.read().await.len()),
        kv_flavour,
    );
    startup = startup.detail("journal", if state.journal.is_on() { "on" } else { "off" });
    match &state.archive {
        Some(archive) => {
            startup = startup
                .detail("archive", "on")
                .detail("archive_object_lock", config.audit.s3.object_lock)
                .detail("archive_recipients", archive.recipients_short());
        }
        None => startup = startup.detail("archive", "off"),
    }
    if let Some(recovery) = &journal_recovery {
        startup = startup.detail("journal_previous_end", recovery.previous_end.as_str());
        if let Some(at) = recovery.broken_at {
            startup = startup.detail("journal_broken_at", at);
        }
        if recovery.previous_end != journal::PreviousEnd::Sealed
            && recovery.previous_end != journal::PreviousEnd::None
        {
            tracing::warn!(
                previous_end = recovery.previous_end.as_str(),
                "the last run did not end the audit journal cleanly"
            );
        }
    }
    // The journal has it first: a start that cannot be recorded stops.
    if let Err(e) = state.journal.record(&startup).await {
        events.flush().await;
        return Err(anyhow::anyhow!(
            "the startup event could not be written to the audit journal: {e}"
        ));
    }
    events.emit(startup);
    started.store(true, Ordering::Release);

    // File mode: read and use the password before accepting any requests.
    // unlock_from_file also syncs the vault and loads the credential cache.
    if config.unlock_mode == UnlockMode::File {
        match state.vault.self_unlock_mode() {
            Some(method) => tracing::info!(
                "Signing in to the KV store ({method}) and checking the mount and the token's capabilities"
            ),
            None => tracing::info!(
                "File unlock mode: reading password from {:?}",
                config.unlock_file
            ),
        }
        if let Err(e) = unlock_from_file(&state, "file").await {
            // The failure event is already queued; get it out before exiting.
            events.flush().await;
            return Err(e.into());
        }
        // A managed collection that was asked for has to be writable now: a
        // service that was set up to create credentials does not start in a
        // state where it cannot.
        let managed = vault::Vault::managed_collection(&*state.vault).await;
        if let Err(message) = managed
            .map_err(|e| e.to_string())
            .and_then(|m| vault::refresh::check_managed_at_startup(&m))
        {
            tracing::error!("{message}");
            events.flush().await;
            return Err(error::FerroError::Config(message).into());
        }
        tracing::info!("Vault unlocked via file mode");
    } else {
        tracing::info!("Manual unlock mode: POST /v1/unlock with admin key to unlock the vault");
    }

    // Periodic sync/refresh; also re-unlocks in file mode after the vault locks.
    spawn_refresher(state.clone());

    // Captured sessions: remove the expired ones every minute.
    sessions::spawn_sweeper(state.clone());
    // Approvals: expire open ones and grants, wake the requests held on them.
    approvals::spawn_sweeper(state.clone());

    if config.enforce_credential_hosts {
        tracing::info!("Credential host binding enforced: credentials are only sent to hosts in their vault item URIs");
    } else {
        tracing::warn!("enforce_credential_hosts = false: any agent can send any credential to any reachable host");
    }
    if config.allow_http_credentials {
        tracing::warn!("allow_http_credentials = true: credentials can be sent over plain http, in clear text, to hosts whose vault item URI says http://");
    }
    if config.api_prefix.is_empty() {
        tracing::info!("API served at /v1/... (no api_prefix set)");
    } else {
        // The prefix value is deliberately not logged (or put in any event):
        // it is a secret-by-obscurity setting, and operators already have it
        // in their own configuration.
        tracing::info!("API served under the configured api_prefix");
    }
    if config.allow_private_targets {
        tracing::warn!("allow_private_targets = true: agents may reach private/internal addresses (Vaultwarden is still blocked)");
    }

    let router = api::router(state.clone());

    // The admin UI is a separate server on its own port: never merged into
    // the API router above. Disabled unless `ui.bind` is set.
    let mut ui_for_metrics = None;
    let ui_server = if config.ui.enabled() {
        let addr: SocketAddr = config.ui.bind.trim().parse()?;
        let ui_state = ui::UiState::new(state.clone()).map_err(|e| anyhow::anyhow!(e))?;
        ui_for_metrics = Some(ui_state.clone());
        if config.ui.local_accounts {
            if ui_state
                .local
                .as_ref()
                .is_some_and(|l| l.count().unwrap_or(0) == 0)
            {
                tracing::info!(
                    "No local account exists yet: add one with `ferrowarden ui-account add NAME` (the password is read from standard input)"
                );
            }
            tracing::warn!(
                "ui.local_accounts = true: the admin UI accepts sign-in with a local account (a name, a password and an authenticator code kept in Ferrowarden's own file). This is less secure than signing in through the vault and is not the recommended setup"
            );
        }
        if config.ui.insecure_http {
            tracing::warn!(
                "ui.insecure_http = true: the admin UI serves its sign-in form over plain HTTP. \
                 The vault master password crosses the network unencrypted unless a TLS proxy \
                 sits in front. Use only for local testing."
            );
        }
        Some((addr, ui::router(ui_state)))
    } else {
        None
    };

    // The metrics endpoint is a third server on its own port, serving
    // `GET /metrics` only. Never merged into the API or UI router.
    let metrics_server = match (&metrics, config.metrics.addr()) {
        (Some(metrics), Some(addr)) => {
            match config.metrics.auth() {
                config::MetricsAuth::Token => {
                    if !config.tls_enabled {
                        tracing::warn!(
                            "tls_enabled = false: the metrics bearer token crosses the network in clear text. Keep the metrics port on an internal-only network."
                        );
                    }
                }
                config::MetricsAuth::None if config.metrics.allow_unauthenticated => {
                    tracing::warn!(
                        "metrics.allow_unauthenticated = true: anyone who can reach {addr} can read the metrics"
                    );
                }
                config::MetricsAuth::None => {
                    tracing::info!(
                        "No metrics token set: the metrics listener is on a loopback address"
                    );
                }
            }
            if config.metrics.credential_labels {
                tracing::warn!(
                    "metrics.credential_labels = true: credential names appear as metric labels and reveal what the vault holds"
                );
            }
            let server = metrics::server::MetricsServer::new(
                state.clone(),
                metrics.clone(),
                &config.metrics,
                ui_for_metrics,
            );
            Some((addr, metrics::server::router(server)))
        }
        _ => None,
    };

    // Set by the signal handler, read after the servers stop.
    let signal: Arc<OnceLock<&'static str>> = Arc::new(OnceLock::new());
    // One stop signal for every listener.
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let stop_tx = Arc::new(stop_tx);
    tokio::spawn({
        let signal = signal.clone();
        let state = state.clone();
        let stop_tx = stop_tx.clone();
        async move {
            let _ = signal.set(shutdown_signal().await);
            // Held approval requests answer now instead of delaying the stop.
            state.approvals.shutdown();
            let _ = stop_tx.send(true);
        }
    });

    // The daily rotation check: stops with the servers.
    let reminders = reminders::spawn(state.clone(), stop_rx.clone());
    // The rechecks of Compose projects: stop with the servers.
    let rechecks = api::ssh_compose::spawn(state.clone(), stop_rx.clone());
    // The audit archive's uploads: stop with the servers (an upload in
    // progress is cut off; what is left goes at the next start).
    let archiver = state.archive.clone().map(|a| a.spawn(stop_rx.clone()));

    let addr: std::net::SocketAddr = config.bind_addr.parse()?;

    // The same certificate serves the API and, if enabled, the UI.
    let tls_config = if config.tls_enabled {
        let cert = config
            .tls_cert_file
            .as_ref()
            .expect("tls_cert_file required when tls_enabled");
        let key = config
            .tls_key_file
            .as_ref()
            .expect("tls_key_file required when tls_enabled");
        let server = tls::server_config_from_files(config.crypto.listeners(), cert, key)
            .map_err(anyhow::Error::msg)?;
        Some(axum_server::tls_rustls::RustlsConfig::from_config(
            Arc::new(server),
        ))
    } else {
        // TLS is disabled. This is only safe when the agent and ferrowarden
        // run on the same host (e.g. same Docker network, same machine).
        tracing::warn!("╔══════════════════════════════════════════════════════════╗");
        tracing::warn!("║  WARNING: TLS IS DISABLED                                ║");
        tracing::warn!("║  Ferrowarden is serving plaintext HTTP.                  ║");
        tracing::warn!("║  Credential values will be transmitted unencrypted.      ║");
        tracing::warn!("║  This is ONLY acceptable when the agent and ferrowarden  ║");
        tracing::warn!("║  run on the SAME HOST with no network hop between them.  ║");
        tracing::warn!("╚══════════════════════════════════════════════════════════╝");
        None
    };

    let api = serve(
        "Listening",
        router,
        addr,
        tls_config.clone(),
        stop_rx.clone(),
    );
    let (ui_tls, ui_stop) = (tls_config.clone(), stop_rx.clone());
    let ui = async move {
        match ui_server {
            Some((ui_addr, ui_router)) => {
                serve("Admin UI listening", ui_router, ui_addr, ui_tls, ui_stop).await
            }
            None => Ok(()),
        }
    };
    let metrics_listener = async {
        match metrics_server {
            Some((metrics_addr, metrics_router)) => {
                serve(
                    "Metrics listening",
                    metrics_router,
                    metrics_addr,
                    tls_config,
                    stop_rx,
                )
                .await
            }
            None => Ok(()),
        }
    };
    let served = tokio::try_join!(api, ui, metrics_listener);
    if served.is_err() {
        // A listener failed and the others were dropped with it: stop the rest
        // as a signal would, and go through the same stop, so the requests
        // still running get to their events before `shutdown`.
        state.approvals.shutdown();
        let _ = stop_tx.send(true);
    }
    // A request whose connection was closed (by its client, or cut by the
    // grace period above) is still running in its own task: let it reach its
    // answer and its event before `shutdown` is written. One still running
    // after this is counted in `shutdown`, never left out silently.
    let requests_cut = state.requests.wait_idle(SHUTDOWN_GRACE).await;
    if requests_cut > 0 {
        tracing::warn!(
            "{requests_cut} request(s) were still running at the stop; their events may be missing"
        );
    }
    if let Some(task) = reminders {
        // It is told to stop with the listeners; a check in the middle of a
        // vault call gets the same grace period as an open request.
        if tokio::time::timeout(SHUTDOWN_GRACE, task).await.is_err() {
            tracing::warn!("The rotation check did not stop within the shutdown grace period");
        }
    }
    // A recheck in progress is given up at the stop; its outcome is written
    // before the journal's seal below.
    let abort = rechecks.abort_handle();
    if tokio::time::timeout(SHUTDOWN_GRACE, rechecks)
        .await
        .is_err()
    {
        // Ended, so that nothing is written to the journal after its seal:
        // the next start reports its intent as an outcome unknown.
        abort.abort();
        tracing::warn!("A Compose recheck did not stop within the shutdown grace period");
    }
    if let Some(task) = archiver {
        // It ends as soon as it sees the stop: wait for it, so that it does
        // not end a segment after the journal's seal below.
        let _ = task.await;
    }

    // The backend lets go of what it holds on a server (the KV backend revokes
    // its token), now that nothing is using it any more.
    state.vault.shutdown().await;

    // One last sweep: what has expired since the sweepers last ran gets its
    // `session_expire`, `approval_expired` and `grant_expired` now, not never.
    let now = chrono::Utc::now();
    sessions::sweep_once(&state, now);
    approvals::sweep_once(&state, now);

    // Graceful stop: tell the stream, then flush the sinks before exiting.
    let mut stopped = SecurityEvent::new(Action::Shutdown)
        .detail("signal", signal.get().copied().unwrap_or("none"));
    if served.is_err() {
        stopped = stopped.outcome(Outcome::Failure).detail("cause", "error");
    }
    if requests_cut > 0 {
        stopped = stopped.detail("requests_cut", requests_cut);
    }
    // The journal's last records: the stop and the seal.
    end_journal(&state.journal, Some(&stopped)).await;
    events.emit(stopped);
    // Written: the caller does not write another one for the error.
    started.store(false, Ordering::Release);
    let flushed = events.flush().await;
    match served {
        // `shutdown` is already written and cannot say this: the exit status
        // does, so a stop whose events may not have reached the sinks is not
        // a clean one (#136).
        Ok(_) if !flushed.is_complete() => Err(anyhow::anyhow!(
            "stopped, but the security events may not all have reached the sinks ({flushed:?})"
        )),
        Ok(_) => {
            tracing::info!("Ferrowarden stopped");
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// Serve `router` on `addr` (with TLS when a config is given) until the stop
/// signal fires, then let in-flight requests finish.
async fn serve(
    name: &'static str,
    router: axum::Router,
    addr: SocketAddr,
    tls: Option<axum_server::tls_rustls::RustlsConfig>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let make_service = router.into_make_service_with_connect_info::<SocketAddr>();
    match tls {
        Some(tls) => {
            tracing::info!("{name} on https://{} (TLS)", addr);
            let handle = axum_server::Handle::new();
            tokio::spawn({
                let handle = handle.clone();
                async move {
                    let _ = stop.wait_for(|stopped| *stopped).await;
                    handle.graceful_shutdown(Some(SHUTDOWN_GRACE));
                }
            });
            axum_server::bind_rustls(addr, tls)
                .handle(handle)
                .serve(make_service)
                .await?;
        }
        None => {
            let listener = tokio::net::TcpListener::bind(addr).await?;
            tracing::info!("{name} on http://{} (plaintext)", addr);
            let mut deadline_stop = stop.clone();
            let server = axum::serve(listener, make_service).with_graceful_shutdown(async move {
                let _ = stop.wait_for(|stopped| *stopped).await;
            });
            // Graceful shutdown waits for every open connection; bound it with
            // the same deadline the TLS branch has, so a stuck request cannot
            // keep the process (and the final event flush) hanging.
            let deadline = async move {
                let _ = deadline_stop.wait_for(|stopped| *stopped).await;
                tokio::time::sleep(SHUTDOWN_GRACE).await;
            };
            tokio::select! {
                result = server => result?,
                () = deadline => {
                    tracing::warn!("{name}: open connections cut after the shutdown grace period");
                }
            }
        }
    }
    Ok(())
}

/// How long in-flight requests get to finish after a shutdown signal.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(10);

/// Resolves when the process is asked to stop: Ctrl-C (SIGINT), or SIGTERM on
/// Unix (what `docker stop` sends). Returns the signal's name.
async fn shutdown_signal() -> &'static str {
    let ctrl_c = async {
        match tokio::signal::ctrl_c().await {
            Ok(()) => "SIGINT",
            // Could not install the handler: never resolve rather than
            // shutting down immediately.
            Err(_) => std::future::pending().await,
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                sigterm.recv().await;
                "SIGTERM"
            }
            Err(_) => std::future::pending().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<&'static str>();

    tokio::select! {
        name = ctrl_c => name,
        name = terminate => name,
    }
}

#[cfg(test)]
mod tests;
