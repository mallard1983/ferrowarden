use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;

use crate::approvals::ApprovalStore;
use crate::config::Config;
use crate::error::{FerroError, FerroResult};
use crate::events::{Action, EventLog, SecurityEvent};
use crate::journal::Effect;
use crate::keys::{hash_token, is_legacy_hash, legacy_hash_token};
use crate::net::TargetPolicy;
use crate::notify::NotifyHandle;
use crate::policy::KeyPolicy;
use crate::sessions::{DeleteCause, SessionStore};
use crate::vault::model::SyncStats;
use crate::vault::{ActiveVault, CredentialMap, Vault};

/// A single agent API key entry.
/// The token itself is never stored here — only metadata. The HashMap is
/// keyed by the token's stored hash (`sha384:<hex>`, or `sha256:<hex>` for a
/// key made by release 0.3.x or earlier), so authentication hashes the
/// incoming token and does an O(1) lookup.
#[derive(Debug, Clone)]
pub struct AgentKey {
    pub id: String,
    pub name: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
    /// What this key may do.
    pub policy: KeyPolicy,
    /// How many times the key's approvals, and all approvals, had been
    /// cleared when this snapshot of the key was taken
    /// ([`crate::approvals::Gens`]). Filled by [`AppState::authenticate`] and
    /// [`AppState::live_key`], under the lock the key ring is read with; the
    /// entries of the key ring itself carry the default.
    pub gens: crate::approvals::Gens,
    /// The same for its captured sessions
    /// ([`crate::sessions::SessionStore::key_generation`]).
    pub session_generation: u64,
}

/// Lock state of the vault.
#[derive(Debug, Clone, PartialEq)]
pub enum LockState {
    Locked,
    Unlocked,
}

/// Shared application state passed to every axum handler via Extension.
/// All mutable fields are behind RwLock — reads are cheap and concurrent,
/// writes (unlock, key rotation, cache refresh) are exclusive.
#[derive(Clone)]
pub struct AppState {
    pub config: Config,

    /// Current vault lock state. Handlers check this before any vault call.
    pub lock_state: Arc<RwLock<LockState>>,

    /// Active agent API keys, keyed by the token's stored hash for O(1) auth
    /// lookup.
    /// Token plaintext is never stored — authentication hashes the incoming
    /// token and looks it up here.
    pub agent_keys: Arc<RwLock<HashMap<String, AgentKey>>>,

    /// The vault backend chosen at startup (`vault.backend`). Everything that
    /// reads the vault goes through it.
    pub vault: Arc<ActiveVault>,

    /// Credential cache — item names, ids, URIs and which values exist, from
    /// the vault backend. Refreshed on unlock and every
    /// `refresh_interval_secs`. Never holds credential values.
    pub credentials: Arc<RwLock<CredentialMap>>,

    /// Serializes read-modify-write cycles on the agent key file so that
    /// concurrent create/revoke calls cannot drop each other's changes.
    pub keys_file_lock: Arc<tokio::sync::Mutex<()>>,

    /// Serializes vault re-unlock attempts, so a burst of requests arriving
    /// while the vault is locked triggers one unlock, not one per request.
    pub unlock_lock: Arc<tokio::sync::Mutex<()>>,

    /// Outbound target policy (SSRF protection), built once from config.
    pub target_policy: Arc<TargetPolicy>,

    /// The TLS client configuration of forwarded requests: the public roots
    /// plus `forward_ca_file`, with the `forward` crypto profile. Built once at
    /// startup.
    pub forward_tls: Arc<rustls::ClientConfig>,

    /// Security event stream (ring buffer + sinks) — the one emitter, also
    /// read by the admin audit endpoint.
    pub events: Arc<EventLog>,

    /// The audit journal: the write-ahead record of the audit-critical
    /// changes (`crate::journal`). Off until `main` opens it
    /// ([`AppState::with_journal`]).
    pub journal: Arc<crate::journal::Journal>,

    /// The audit archive's uploader, when `audit.s3` is on
    /// ([`AppState::with_archive`]).
    pub archive: Option<Arc<crate::archive::upload::Archive>>,

    /// The push notifier: what is enabled, its counters and the test
    /// notification. Disabled until `main` starts it.
    pub notify: Arc<NotifyHandle>,

    /// When the vault was last synced and how many items it left out, for the
    /// metrics endpoint. Numbers only.
    pub sync_stats: Arc<SyncStats>,

    /// Captured login sessions (`{{session:NAME}}`), per agent key. In memory
    /// only: never written to disk, a restart empties it, and the vault
    /// locking clears it.
    pub sessions: Arc<SessionStore>,

    /// Pending approvals, grants and denials (docs/approvals.md). In memory
    /// only, like captured sessions: a restart empties it, and the vault
    /// locking clears it.
    pub approvals: Arc<ApprovalStore>,

    /// The plans that runs of `makes_bind_file` rules made, which a
    /// `bind_file` rule's approval binds to (docs/design/ssh-v0.5.0.md,
    /// "Approving a plan"). In memory only: a restart empties it.
    pub plans: Arc<crate::ssh::plans::PlanStore>,

    /// The approvers, whose one-time code an approval through the admin API
    /// or a notification link needs, and the lockout of wrong codes
    /// (docs/read-write-credentials.md).
    pub approvers: Arc<crate::approvers::ApproverStore>,
    /// The SSH targets agents can name (docs/design/ssh-v0.5.0.md): those of
    /// the configuration file and those made through the admin API.
    /// Commands run on them through `POST /v1/ssh/exec`.
    pub ssh_targets: Arc<crate::ssh::targets::TargetStore>,
    /// The paths `POST /v1/ssh/write-file` has put (or may have put) secrets
    /// in, kept per host: they are protected paths of every target of the
    /// host ([`crate::ssh::written`]).
    pub ssh_written: Arc<crate::ssh::written::WrittenStore>,
    /// The protected paths that go with each call of a host's
    /// `ferrowarden-compose`, and how the last recheck of each target went
    /// ([`crate::ssh::compose`]).
    pub ssh_compose: Arc<crate::ssh::compose::HostLists>,
    /// The key that signs install tickets, if there is one
    /// ([`crate::ssh::install_key`]). Set by [`AppState::with_install_key`]
    /// at start; none makes `write-file` answer `ssh_write_unavailable`. Read
    /// with [`AppState::install_key`].
    install_key: Arc<std::sync::RwLock<Option<Arc<crate::ssh::install_key::InstallKey>>>>,
    pub approver_lockouts: Arc<std::sync::Mutex<crate::ui::lockout::Lockouts>>,

    /// Serializes creating credentials past the approval: the name check, the
    /// write and the cache refresh of one create happen while it is held, so
    /// two approved requests for one name cannot both pass the check.
    pub create_lock: Arc<tokio::sync::Mutex<()>>,

    /// The daily rotation reminder check and the record of its last run
    /// (docs/managed-credentials.md, "Rotation reminders").
    pub reminders: Arc<crate::reminders::Runner>,

    /// The API and admin UI requests still running: each runs to its end in
    /// a task of its own, and the stop waits for them before `shutdown`
    /// (`middleware::run_to_end`).
    pub requests: Arc<crate::middleware::run_to_end::InFlight>,
}

/// The TLS client configuration of forwarded requests: the public roots plus
/// the certificates of `forward_ca_file` (when set), with the `forward` crypto
/// profile. The error never holds file content.
fn forward_tls(config: &Config) -> FerroResult<Arc<rustls::ClientConfig>> {
    let mut roots = crate::tls::public_roots();
    let path = config.forward_ca_file.trim();
    if !path.is_empty() {
        let certs = crate::tls::load_pem_certs(std::path::Path::new(path), "forward_ca_file")
            .map_err(FerroError::Config)?;
        crate::tls::add_roots(&mut roots, &certs).map_err(|_| {
            FerroError::Config("forward_ca_file holds a certificate that cannot be a CA".into())
        })?;
    }
    let tls = crate::tls::client_config(config.crypto.forward(), crate::tls::Class::Forward, roots)
        .map_err(FerroError::Config)?;
    Ok(Arc::new(tls))
}

impl AppState {
    /// The state for tests that do not need a real vault: backed by the
    /// in-memory [`FakeVault`](crate::vault::fake::FakeVault), which never
    /// connects anywhere. Test builds only; tests of the native backend build
    /// theirs with [`try_new`](Self::try_new).
    #[cfg(test)]
    pub fn new(config: Config, events: Arc<EventLog>) -> Self {
        let vault = ActiveVault::Fake(Default::default());
        let tls = forward_tls(&config).expect("the test's forward_ca_file is usable");
        Self::with_vault(config, events, vault, tls)
    }

    /// Build the state, including the configured vault backend. Fails when the
    /// native backend's settings are unusable (unreadable CA file, no API key).
    pub fn try_new(config: Config, events: Arc<EventLog>) -> FerroResult<Self> {
        let vault = ActiveVault::from_config(&config)?;
        let tls = forward_tls(&config)?;
        Ok(Self::with_vault(config, events, vault, tls))
    }

    fn with_vault(
        config: Config,
        events: Arc<EventLog>,
        vault: ActiveVault,
        forward_tls: Arc<rustls::ClientConfig>,
    ) -> Self {
        let vault = Arc::new(vault);
        // Start locked regardless of unlock mode — unlock happens during
        // startup (file mode) or on first POST /v1/unlock (manual mode).
        let target_policy = Arc::new(TargetPolicy::from_config(&config));
        let notify = Arc::new(NotifyHandle::disabled(config.notify.categories()));
        let config_keys_file = config.keys_file.clone();
        let config_written_file = config.ssh.written_file.clone();
        let approvers = crate::approvers::ApproverStore::new(crate::approvers::store_path(
            config.approvers_file.as_deref(),
            config.keys_file.as_deref(),
        ));
        let ssh_targets = crate::ssh::targets::TargetStore::new(
            crate::ssh::targets::store_path(
                config.ssh.targets_file.as_deref(),
                config.keys_file.as_deref(),
            ),
            config.crypto.ssh(),
            &config.ssh.targets,
        );
        // Every SSH target has a live version from the start: the approval
        // store compares a request's target version with it. A store that
        // cannot be read registers none (and `main` refuses to start on it).
        let approvals = ApprovalStore::default();
        if let Ok(all) = ssh_targets.list() {
            approvals.register_targets(all.iter().map(|t| (t.name.as_str(), t.version())));
        }
        let journal = Arc::new(crate::journal::Journal::off(events.clone()));
        Self {
            config,
            vault,
            lock_state: Arc::new(RwLock::new(LockState::Locked)),
            agent_keys: Arc::new(RwLock::new(HashMap::new())),
            credentials: Arc::new(RwLock::new(CredentialMap::new())),
            keys_file_lock: Arc::new(tokio::sync::Mutex::new(())),
            unlock_lock: Arc::new(tokio::sync::Mutex::new(())),
            target_policy,
            forward_tls,
            events,
            journal,
            archive: None,
            notify,
            sync_stats: Arc::new(SyncStats::default()),
            sessions: Arc::new(SessionStore::default()),
            approvals: Arc::new(approvals),
            plans: Arc::new(crate::ssh::plans::PlanStore::default()),
            approvers: Arc::new(approvers),
            ssh_targets: Arc::new(ssh_targets),
            ssh_compose: Arc::default(),
            ssh_written: Arc::new(crate::ssh::written::WrittenStore::new(
                crate::ssh::written::store_path(
                    config_written_file.as_deref(),
                    config_keys_file.as_deref(),
                ),
            )),
            install_key: Arc::new(std::sync::RwLock::new(None)),
            approver_lockouts: Arc::new(std::sync::Mutex::new(crate::ui::lockout::Lockouts::new())),
            create_lock: Arc::new(tokio::sync::Mutex::new(())),
            reminders: Arc::new(crate::reminders::Runner::new(config_keys_file.as_deref())),
            requests: Arc::new(crate::middleware::run_to_end::InFlight::default()),
        }
    }

    /// Use `journal` as the audit journal (`main` opens it before the start).
    pub fn with_journal(mut self, journal: Arc<crate::journal::Journal>) -> Self {
        self.journal = journal;
        self
    }

    pub fn with_archive(mut self, archive: Arc<crate::archive::upload::Archive>) -> Self {
        self.archive = Some(archive);
        self
    }

    /// What the status shows of the archive.
    pub fn archive_status(&self) -> crate::archive::upload::Status {
        self.archive
            .as_ref()
            .map_or_else(crate::archive::upload::Status::off, |a| a.status())
    }

    /// Sign install tickets with `key` (`None`: write-file is unavailable).
    pub fn with_install_key(self, key: Option<Arc<crate::ssh::install_key::InstallKey>>) -> Self {
        self.set_install_key(key);
        self
    }

    /// The key that signs install tickets, if there is one.
    pub fn install_key(&self) -> Option<Arc<crate::ssh::install_key::InstallKey>> {
        self.install_key
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Sets the key that signs install tickets (the start sets it once; the
    /// tests of write-file set it on a state they built).
    pub fn set_install_key(&self, key: Option<Arc<crate::ssh::install_key::InstallKey>>) {
        *self.install_key.write().unwrap_or_else(|e| e.into_inner()) = key;
    }

    /// Use `notify` as the notifier (the one `main` started).
    pub fn with_notify(mut self, notify: Arc<NotifyHandle>) -> Self {
        // Before each attempt to send a prompt, the sender checks whether its
        // approval is gone (decided, expired, cleared) and skips it if so.
        // The check is not atomic with the delivery: an approval removed
        // between the check and the send can still have its prompt delivered.
        let approvals = self.approvals.clone();
        notify.attach_approvals(Arc::new(move |id| {
            approvals.get(id, chrono::Utc::now()).is_some()
        }));
        self.notify = notify;
        self
    }

    /// Load the persisted agent keys from `path` into the key ring. A key
    /// file that is malformed, has an entry without a policy (written by
    /// release 0.1.0, no longer supported), or has `null` or invalid policy
    /// values, is an error (startup fails closed).
    pub async fn load_keys(&self, path: &std::path::Path) -> std::io::Result<()> {
        let stored = crate::keys::load(path)?;
        let legacy = stored
            .iter()
            .filter(|k| is_legacy_hash(&k.token_hash))
            .count();
        let mut map = self.agent_keys.write().await;
        for k in stored {
            let policy = k.policy();
            map.insert(
                k.token_hash,
                AgentKey {
                    id: k.id,
                    name: k.name,
                    created_at: k.created_at,
                    policy,
                    gens: crate::approvals::Gens::default(),
                    session_generation: 0,
                },
            );
        }
        tracing::info!("Loaded {} agent key(s) from {:?}", map.len(), path);
        if legacy > 0 {
            tracing::warn!(
                "{legacy} agent key(s) were made by release 0.3.x or earlier and are stored as SHA-256 hashes; they still work, and replacing them (create a new key, then revoke the old one) stores SHA-384 instead"
            );
        }
        Ok(())
    }

    pub async fn is_locked(&self) -> bool {
        *self.lock_state.read().await == LockState::Locked
    }

    pub async fn set_unlocked(&self) {
        *self.lock_state.write().await = LockState::Unlocked;
    }

    /// Mark the vault locked. Emits a `vault_lock` event on the transition
    /// from unlocked only — repeated checks of an already-locked vault are
    /// silent. `cause` is a fixed code such as `vault_locked`. Locking also
    /// drops the backend's keys and the credential map.
    pub async fn set_locked(&self, cause: &'static str) {
        let event = SecurityEvent::new(Action::VaultLock).detail("cause", cause);
        // The intent, when this is a lock of an unlocked vault. Locking only
        // takes access away: it is made whatever the journal does.
        let op = if self.is_locked().await {
            None
        } else {
            self.journal.intent(Effect::Reduces, &event).await.ok()
        };
        self.vault.lock().await;
        self.credentials.write().await.clear();
        // A captured session is a credential too: it does not outlive the
        // unlocked vault.
        crate::sessions::clear_all(self, DeleteCause::VaultLock);
        // Grants and open approvals end with it: what a human allowed while
        // the vault was unlocked is not carried into the next unlock.
        crate::approvals::clear_all(self, crate::approvals::ClearCause::VaultLock);
        let was_unlocked = {
            let mut state = self.lock_state.write().await;
            let was_unlocked = *state == LockState::Unlocked;
            *state = LockState::Locked;
            was_unlocked
        };
        // The journal records what happened, whichever way two calls raced:
        // the lock that was made (with its intent, or on its own when the
        // check above saw the vault already locked) and, for an intent taken
        // by a call that found the vault locked after all, that nothing
        // changed.
        match (op, was_unlocked) {
            (Some(op), true) => self.journal.outcome(op, &event).await,
            (None, true) => self.journal.record_reduced(&event).await,
            (Some(op), false) => {
                self.journal
                    .outcome(op, &event.clone().detail("changed", false))
                    .await;
            }
            (None, false) => {}
        }
        if was_unlocked {
            self.events.emit(event);
        }
    }

    /// Emit an event that also gets a record of its own in the audit journal
    /// ([`Journal::note`](crate::journal::Journal::note)): the changes of
    /// state nobody waits for an answer to, and the sign-ins. Which events
    /// those are is in docs/events.md, "Event by event". Never blocks, never
    /// logs, refuses nothing.
    pub fn emit_noted(&self, event: SecurityEvent) {
        self.journal.note(&event);
        self.events.emit(event);
    }

    /// Validate a bearer token and return the matching key entry if found.
    /// Hashes the token before lookup — never does a plaintext comparison.
    /// Both hashes are computed every time, so the time does not say whether
    /// the key is an old SHA-256 one.
    pub async fn authenticate(&self, token: &str) -> Option<AgentKey> {
        let hash = hash_token(token);
        let legacy = legacy_hash_token(token);
        let keys = self.agent_keys.read().await;
        keys.get(&hash)
            .or_else(|| keys.get(&legacy))
            .map(|key| self.snapshot(key))
    }

    /// `key` as it is now, with the lifecycle generations of its approvals and
    /// of the vault taken **while the key ring is held** by the caller: a
    /// revoke or a policy change takes the ring's write lock before it clears
    /// the key's approvals, so a snapshot that has the old key or policy also
    /// has the old generation, and the approval store refuses it once the
    /// clearing has happened ([`crate::approvals::Gens`]).
    fn snapshot(&self, key: &AgentKey) -> AgentKey {
        AgentKey {
            gens: self.approvals.generations(&key.id),
            session_generation: self.sessions.key_generation(&key.id),
            ..key.clone()
        }
    }

    /// The key `id` as it is **now** (its policy included), or `None` when it
    /// was revoked. For a request that waited (for a human, for a lock) and
    /// must not act on a policy that has since been changed or removed.
    pub async fn live_key(&self, id: &str) -> Option<AgentKey> {
        let keys = self.agent_keys.read().await;
        keys.values().find(|k| k.id == id).map(|k| self.snapshot(k))
    }

    /// Validate the admin key. Uses constant-time comparison.
    pub fn authenticate_admin(&self, token: &str) -> bool {
        constant_time_eq(self.config.admin_key.as_str(), token)
    }
}

/// Constant-time comparison of two secrets: both are hashed with SHA-384 and
/// the fixed-size digests compared with `subtle`, so there is no early exit on
/// a matching prefix or on a length difference. (Hashing itself takes time in
/// steps of SHA-384's 128-byte block, so the length shows at that grain.)
fn constant_time_eq(a: &str, b: &str) -> bool {
    use subtle::ConstantTimeEq;
    let a = crate::digest::sha384(a.as_bytes());
    let b = crate::digest::sha384(b.as_bytes());
    bool::from(a.ct_eq(&b))
}

#[cfg(test)]
mod tests;
