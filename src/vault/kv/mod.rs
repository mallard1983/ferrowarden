//! The KV backend: secrets of the KV version 2 engine of OpenBao and
//! HashiCorp Vault, over their HTTP API (docs/kv-backend.md). It reads
//! everything under `vault.kv.prefix`, and writes only under
//! `vault.kv.managed_prefix` (creating and rotating credentials: [`write`]).
//!
//! How it holds the store:
//!
//! - **A token, in memory only.** There is no master password. "Unlocked"
//!   means Ferrowarden holds a token the server accepts ([`auth`]). It is
//!   renewed by a background timer, replaced by a new AppRole login when it
//!   cannot be renewed, and dropped by `lock()` (which revokes nothing). A graceful
//!   stop revokes an AppRole token (`Vault::shutdown`), and so does a new login
//!   for the token it replaces and for a new token it does not keep.
//! - **Metadata, never values, between requests.** A sync lists the prefix
//!   recursively and reads each secret's metadata and the names of its data
//!   keys ([`map`] says why the keys are read and the values are not kept).
//!   Nothing a request could substitute is held between requests.
//! - **A secret is read when a request uses it** (`GET :mount/data/:path`),
//!   one value is returned in a `Zeroizing` string, and the rest is dropped.
//!   A change in the store applies on the next request, not the next sync.
//! - **Fail closed, per secret:** see [`map`]. A secret without
//!   `ferrowarden_uris`, one that is deleted and one that cannot be read as
//!   the documented shape is left out, and the reason is counted.
//! - **Writes only under `managed_prefix`, and never over someone else's
//!   change:** every write names the version it is based on (`options.cas`),
//!   so a secret that changed in between is a conflict, not overwritten.
//!
//! Lifecycle: `self_unlock` signs in, checks the mount and the token's
//! capabilities (and refuses an over-privileged token), and holds the token.
//! `sync` (the refresher's tick) rebuilds the credential map. A token the
//! server stops accepting locks the backend with the cause `token_expired` or
//! `token_revoked`, after one new login for AppRole.

pub mod api;
pub mod auth;
pub mod map;
mod write;

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use tokio::sync::{Mutex, Notify, RwLock};
use zeroize::Zeroizing;

use self::api::{Api, ApiError, SecretMetadata};
use self::auth::{Clock, Credentials, LoginError, Renewal, Session, SystemClock};
use self::map::{reason, Mapping, Shape, Value};
use super::model::{is_next_field_name, NEXT_FIELD};
use super::model::{
    Builtin, CredentialMap, ExcludedItem, ExclusionReport, Listing, ManagedCollection,
    ManagedState, NewLogin, VaultStatus,
};
use super::ssh_key::SshKeyText;
use super::{totp, ItemAccess, ValueRead, Vault};
use crate::config::{Config, KvAuth, KvConfig};
use crate::error::{FerroError, FerroResult};

/// Folders nested deeper than this under the prefix are not listed.
pub const MAX_DEPTH: usize = 16;
/// Secrets beyond this many are not read.
pub const MAX_SECRETS: usize = 5_000;
/// Folders beyond this many are not listed.
pub const MAX_FOLDERS: usize = 5_000;
/// How much of a prefix one sync reads.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_depth: usize,
    pub max_secrets: usize,
    pub max_folders: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_depth: MAX_DEPTH,
            max_secrets: MAX_SECRETS,
            max_folders: MAX_FOLDERS,
        }
    }
}

/// How long the revocation of the token at shutdown may take.
const SHUTDOWN_REVOKE_TIMEOUT: Duration = Duration::from_secs(5);

/// A token the server confirmed this recently is not asked about again when a
/// read is refused.
const VERIFIED_FOR: Duration = Duration::from_secs(30);

/// What a sync remembers about a secret between two syncs, to skip reading
/// its data again while the version has not changed.
#[derive(Clone)]
struct Cached {
    version: u64,
    updated: Option<String>,
    /// Whether the secret was an SSH key when its mapping was kept. An SSH
    /// key's mapping is empty (its data is not read at a sync), and a
    /// metadata-only edit changes neither the version nor the update time, so
    /// without this a secret edited from an SSH key to a login would be
    /// listed with no values until its data next changed.
    ssh_key: bool,
    /// When the secret was made (the metadata's top-level `created_time`): a
    /// secret made again at the same path is another secret, and its data is
    /// read again even if its version and update time look the same.
    created: String,
    mapping: Mapping,
}

/// What the sync saw of one secret it offers: its name (the path under the
/// prefix), when it was made, and its current version with the time that
/// version was written. A read by id checks it is still that secret.
#[derive(Clone)]
struct Known {
    name: String,
    created: String,
    version: u64,
    version_created: String,
}

/// Everything held while unlocked.
struct Unlocked {
    /// What the rest of Ferrowarden sees.
    meta: CredentialMap,
    /// Secret id to its name (the path under the prefix) and what tells that
    /// secret apart from one made again at the same path.
    paths: HashMap<String, Known>,
    cache: HashMap<String, Cached>,
    last_sync: Option<DateTime<Utc>>,
    /// Exclusions of the last sync as they were reported, so that an
    /// unchanged report is not emitted again at every sync.
    last_report: Option<ExclusionReport>,
    /// Exclusions from the last sync, handed out once.
    pending_report: Option<ExclusionReport>,
    excluded_count: usize,
    /// How many of the synced credentials are under the managed prefix.
    managed_items: usize,
    /// The bindings and approval of each secret as the listing last handed
    /// them out, which is what the requests in flight were checked against:
    /// a value is released only while the store still says the same.
    served: HashMap<String, Served>,
}

/// What a request's checks were made against: where the secret may be sent
/// (sorted), whether a person has to approve it and the longest grant for it
/// (`ferrowarden_approval_max_minutes`).
#[derive(Clone, PartialEq, Eq)]
struct Served {
    uris: Vec<String>,
    approval: bool,
    cap: crate::vault::model::ApprovalCap,
    /// `ferrowarden_windows`: when the secret may be used.
    windows: crate::windows::ItemWindows,
    /// `ferrowarden_redact`: extra output redaction rules.
    redact: crate::redact::ItemRedact,
    /// The secret is an SSH key (`ferrowarden_kind`): only the SSH client
    /// reads it, and no other read may.
    ssh_key: bool,
}

enum State {
    Locked,
    Unlocked(Box<Unlocked>),
}

/// Why a request to the store failed, for the callers that map it to their
/// own errors.
#[derive(Debug, PartialEq, Eq)]
enum Fail {
    /// The token is gone and could not be replaced: the backend is locked.
    Locked,
    Api(ApiError),
}

impl From<Fail> for FerroError {
    fn from(e: Fail) -> Self {
        match e {
            Fail::Locked => FerroError::VaultLocked,
            Fail::Api(_) => FerroError::VaultUnavailable,
        }
    }
}

enum Verdict {
    /// The token is good: the policy does not allow this path.
    Denied,
    /// The token was replaced: try again with this one.
    Retry(Zeroizing<String>),
}

enum TokenState {
    Locked,
    Live(Zeroizing<String>),
    Expired(Zeroizing<String>),
}

struct Inner {
    api: Api,
    clock: Arc<dyn Clock>,
    creds: Credentials,
    mount: String,
    /// `agents/`, or empty.
    prefix: String,
    allow_extra_privilege: bool,
    /// `vault.kv.managed_prefix` (`agents/managed/`), or empty: where
    /// creating and rotating are allowed.
    managed_prefix: String,
    limits: Limits,
    /// Makes the ids of secrets unguessable (see [`map::IdKey`]).
    id_key: map::IdKey,
    /// Serializes unlock, lock and sync, like the native backend.
    gate: Mutex<()>,
    /// One login at a time.
    login_gate: Mutex<()>,
    session: StdMutex<Option<Session>>,
    state: RwLock<State>,
    cause: StdMutex<&'static str>,
    flavour: StdMutex<&'static str>,
    spawn_renewer: bool,
    renewer: AtomicBool,
    /// Counts every session installed or cleared. A login that finishes after
    /// a lock or a newer unlock sees the number moved and installs nothing.
    generation: AtomicU64,
    /// Wakes the renewal timer when a session is installed or cleared, so it
    /// never sleeps by the schedule of a token that is gone.
    wake: Arc<Notify>,
    /// Passes of the renewal timer, for the tests.
    #[cfg(test)]
    ticks: std::sync::atomic::AtomicUsize,
    /// Logins since start, for the tests.
    #[cfg(test)]
    logins: std::sync::atomic::AtomicUsize,
}

#[derive(Clone)]
pub struct KvVault {
    inner: Arc<Inner>,
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn lock<T>(m: &StdMutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl KvVault {
    /// Build the backend from the configuration. Fails when its settings
    /// cannot be used (an unreadable CA file, an unusable id key file).
    pub fn new(config: &Config) -> FerroResult<Self> {
        Self::for_run(config)
    }

    /// A backend with a key of its own, the clock given and the renewal timer
    /// optional (the tests drive renewal by hand).
    #[cfg(test)]
    pub fn from_settings(
        kv: &KvConfig,
        clock: Arc<dyn Clock>,
        spawn_renewer: bool,
    ) -> FerroResult<Self> {
        Self::build(
            kv,
            clock,
            spawn_renewer,
            Limits::default(),
            map::IdKey::random()?,
            crate::tls::Profile::Compatible,
        )
    }

    /// The backend for a run of the service: its ids are made with the key
    /// kept beside `keys_file`, or a key of this process alone without one.
    pub fn for_run(config: &Config) -> FerroResult<Self> {
        let key = map::IdKey::for_run(config.keys_file.as_deref())?;
        Self::build(
            &config.vault.kv,
            Arc::new(SystemClock),
            true,
            Limits::default(),
            key,
            config.crypto.vault(),
        )
    }

    /// [`from_settings`](Self::from_settings) with the bounds of a sync given
    /// (the tests make them small).
    #[cfg(test)]
    pub fn with_limits(
        kv: &KvConfig,
        clock: Arc<dyn Clock>,
        spawn_renewer: bool,
        limits: Limits,
    ) -> FerroResult<Self> {
        Self::build(
            kv,
            clock,
            spawn_renewer,
            limits,
            map::IdKey::random()?,
            crate::tls::Profile::Compatible,
        )
    }

    /// [`with_limits`](Self::with_limits) with the id key given.
    pub fn build(
        kv: &KvConfig,
        clock: Arc<dyn Clock>,
        spawn_renewer: bool,
        limits: Limits,
        id_key: map::IdKey,
        profile: crate::tls::Profile,
    ) -> FerroResult<Self> {
        let api = Api::new(kv.address(), &kv.ca_file, kv.namespace(), profile)
            .map_err(FerroError::Config)?;
        Ok(Self {
            inner: Arc::new(Inner {
                api,
                clock,
                creds: Credentials::from_config(kv),
                mount: kv.mount(),
                prefix: kv.prefix(),
                allow_extra_privilege: kv.allow_extra_privilege,
                managed_prefix: kv.managed_prefix(),
                limits,
                id_key,
                gate: Mutex::new(()),
                login_gate: Mutex::new(()),
                session: StdMutex::new(None),
                state: RwLock::new(State::Locked),
                cause: StdMutex::new("vault_locked"),
                flavour: StdMutex::new("unknown"),
                spawn_renewer,
                renewer: AtomicBool::new(false),
                generation: AtomicU64::new(0),
                wake: Arc::new(Notify::new()),
                #[cfg(test)]
                ticks: Default::default(),
                #[cfg(test)]
                logins: Default::default(),
            }),
        })
    }

    /// Run one pass of the token upkeep: renew when it is due, log in again
    /// when it cannot be renewed. The timer calls it; the tests call it after
    /// moving their clock.
    #[cfg(test)]
    pub(crate) async fn maintain(&self) {
        self.inner.maintain().await;
    }

    /// The id this backend gives a name whose secret it could not tell
    /// apart (left out before its metadata was read: a folder, an invalid
    /// name, a secret over the limits, metadata it may not read or parse).
    #[cfg(test)]
    pub(crate) fn name_id(&self, name: &str) -> String {
        map::secret_id(&self.inner.id_key, name)
    }

    /// The id this backend gives the secret of this name that was made at
    /// `created` (its metadata's top-level `created_time`).
    #[cfg(test)]
    pub(crate) fn item_id(&self, name: &str, created: &str) -> String {
        map::item_id(&self.inner.id_key, name, created)
    }

    /// The token held now (tests compare it with what the mock issued).
    #[cfg(test)]
    pub(crate) fn current_token(&self) -> Option<String> {
        lock(&self.inner.session)
            .as_ref()
            .map(|s| s.token.as_str().to_string())
    }

    /// Wake the renewal timer, as installing a session does.
    #[cfg(test)]
    pub(crate) fn wake_timer(&self) {
        self.inner.wake.notify_one();
    }

    /// How many times the renewal timer has gone round.
    #[cfg(test)]
    pub(crate) fn timer_ticks(&self) -> usize {
        self.inner.ticks.load(Ordering::SeqCst)
    }

    #[cfg(test)]
    pub(crate) fn login_count(&self) -> usize {
        self.inner.logins.load(Ordering::SeqCst)
    }

    /// Start the renewal timer (once). It holds only a weak reference, so it
    /// ends when the backend is dropped.
    fn start_renewer(&self) {
        if !self.inner.spawn_renewer || self.inner.renewer.swap(true, Ordering::SeqCst) {
            return;
        }
        let weak = Arc::downgrade(&self.inner);
        tokio::spawn(async move {
            loop {
                let Some(inner) = weak.upgrade() else {
                    return;
                };
                inner.maintain().await;
                #[cfg(test)]
                inner.ticks.fetch_add(1, Ordering::SeqCst);
                let wait = inner.sleep_for();
                let wake = inner.wake.clone();
                drop(inner);
                // Until the deadline, or until a session is installed or
                // cleared (a stored wake-up is not lost). Only a weak
                // reference is held while asleep.
                tokio::select! {
                    () = tokio::time::sleep(wait) => {}
                    () = wake.notified() => {}
                }
            }
        });
    }
}

impl Inner {
    fn set_cause(&self, cause: &'static str) {
        *lock(&self.cause) = cause;
    }

    fn sleep_for(&self) -> Duration {
        let now = self.clock.now();
        lock(&self.session)
            .as_ref()
            .map_or(auth::MAX_SLEEP, |s| s.next_wake(now))
    }

    /// Run `f` on the session when it still holds `token`.
    fn with_session<R>(
        &self,
        token: &str,
        f: impl FnOnce(&mut Session, std::time::Instant) -> R,
    ) -> Option<R> {
        let now = self.clock.now();
        lock(&self.session)
            .as_mut()
            .filter(|s| s.token.as_str() == token)
            .map(|s| f(s, now))
    }

    fn token_state(&self) -> TokenState {
        let now = self.clock.now();
        match &*lock(&self.session) {
            None => TokenState::Locked,
            Some(s) if s.expired(now) => TokenState::Expired(s.token.clone()),
            Some(s) => TokenState::Live(s.token.clone()),
        }
    }

    /// Lock the backend because the token `failed` is no good any more. A
    /// token that has been replaced since is left alone.
    async fn invalidate(&self, failed: &str, cause: &'static str) {
        let cleared = {
            let mut session = lock(&self.session);
            match &*session {
                Some(s) if s.token.as_str() != failed => false,
                _ => {
                    *session = None;
                    true
                }
            }
        };
        if cleared {
            self.generation.fetch_add(1, Ordering::SeqCst);
            self.wake.notify_one();
            self.set_cause(cause);
            *self.state.write().await = State::Locked;
        }
    }

    /// The process is stopping: end the token Ferrowarden signed in with, on
    /// the server, so it cannot outlive the process (and a change made to the
    /// role's policy takes effect at the next start, not when an old token's
    /// lease ends). Only a token this backend got by AppRole login: a static
    /// `token` is the operator's own, is not Ferrowarden's to revoke, and is
    /// needed again at the next start. Bounded by [`SHUTDOWN_REVOKE_TIMEOUT`],
    /// logged without the token, and never an error: a token that is not
    /// revoked simply runs out.
    async fn revoke_on_shutdown(&self) {
        self.revoke_within(SHUTDOWN_REVOKE_TIMEOUT).await;
    }

    /// [`revoke_on_shutdown`](Self::revoke_on_shutdown) with one deadline for
    /// everything: waiting for the gate (a sync or a reminder check that is
    /// running holds it), waiting for a login in flight, and the revocation.
    ///
    /// The locks are taken in the order a sync takes them (the gate, then the
    /// login gate that `relogin` holds): a login in flight then finishes and
    /// installs its token before it is captured here, so that token is the one
    /// revoked, and neither side can wait for the other. If the deadline
    /// passes first nothing is changed (the process is ending anyway) and the
    /// token runs out at the end of its lease.
    async fn revoke_within(&self, budget: Duration) {
        let deadline = tokio::time::Instant::now() + budget;
        let Ok(_gate) = tokio::time::timeout_at(deadline, self.gate.lock()).await else {
            tracing::warn!(
                "Stopping: the KV backend was busy for too long to revoke its token; it runs out at the end of its lease"
            );
            return;
        };
        let Ok(_login) = tokio::time::timeout_at(deadline, self.login_gate.lock()).await else {
            tracing::warn!(
                "Stopping: a KV sign-in was still running; its token runs out at the end of its lease"
            );
            return;
        };
        let token = lock(&self.session).as_ref().map(|s| s.token.clone());
        // Locked from here on: nothing renews or uses the token meanwhile.
        self.lock_inner("shutdown").await;
        let Some(token) = token else { return };
        if self.creds.method() != KvAuth::AppRole {
            tracing::info!("Stopping: the KV token is the operator's own and is left as it is");
            return;
        }
        let outcome = tokio::time::timeout_at(deadline, self.api.revoke_self(&token)).await;
        match outcome {
            Ok(Ok(())) => tracing::info!("Stopping: the KV token was revoked"),
            Ok(Err(e)) => tracing::warn!(
                reason = ?e,
                "Stopping: the KV token could not be revoked; it runs out at the end of its lease"
            ),
            Err(_) => tracing::warn!(
                "Stopping: revoking the KV token took too long; it runs out at the end of its lease"
            ),
        }
    }

    /// Revoke an AppRole token this backend made and no longer uses: one a
    /// new login made that the checks refused or that came too late, and one
    /// a new login replaced. Best effort, in a task of its own with the
    /// shutdown's time limit: nothing waits for it and no lock is held, and a
    /// token that cannot be revoked runs out at the end of its lease.
    fn revoke_unused(&self, token: Zeroizing<String>) {
        let api = self.api.clone();
        tokio::spawn(async move {
            match tokio::time::timeout(SHUTDOWN_REVOKE_TIMEOUT, api.revoke_self(&token)).await {
                Ok(Ok(())) => tracing::debug!("A KV token that is no longer used was revoked"),
                Ok(Err(e)) => tracing::debug!(
                    reason = ?e,
                    "A KV token that is no longer used could not be revoked; it runs out at the end of its lease"
                ),
                Err(_) => tracing::debug!(
                    "Revoking a KV token that is no longer used took too long; it runs out at the end of its lease"
                ),
            }
        });
    }

    /// Drop the token and the metadata. The caller holds the gate.
    async fn lock_inner(&self, cause: &'static str) {
        self.set_cause(cause);
        *lock(&self.session) = None;
        self.generation.fetch_add(1, Ordering::SeqCst);
        self.wake.notify_one();
        *self.state.write().await = State::Locked;
    }

    /// Sign in again (AppRole), unless the token `failed` has been replaced
    /// meanwhile, which is then the answer.
    async fn relogin(&self, failed: &str) -> Result<Zeroizing<String>, LoginError> {
        let _login = self.login_gate.lock().await;
        let generation = self.generation.load(Ordering::SeqCst);
        match &*lock(&self.session) {
            None => return Err(LoginError::Rejected),
            Some(s) if s.token.as_str() != failed => return Ok(s.token.clone()),
            Some(_) => {}
        }
        let session = self.creds.login(&self.api, &*self.clock).await?;
        #[cfg(test)]
        self.logins.fetch_add(1, Ordering::SeqCst);
        // The same checks as at start, on the new token, before anything uses
        // it: a policy that has since gained a write capability, or a mount
        // that is no longer KV 2, is not carried over by signing in again. A
        // check that failed for a reason that may pass (the server is busy)
        // can be tried again.
        // A token that is not kept is revoked: it was made for nothing.
        match self.preflight(&session.token).await {
            Ok(()) => {}
            Err(FerroError::Config(why)) => {
                tracing::warn!("A new KV token was refused: {why}");
                self.revoke_unused(session.token);
                return Err(LoginError::Rejected);
            }
            Err(_) => {
                self.revoke_unused(session.token);
                return Err(LoginError::Unavailable);
            }
        }
        // Install it only if nothing was locked or unlocked while it was
        // being made: a token that arrives after `lock()`, or after a newer
        // unlock, must not bring a locked backend back.
        let token = session.token.clone();
        let replaced = {
            let mut current = lock(&self.session);
            match &*current {
                Some(s)
                    if s.token.as_str() == failed
                        && self.generation.load(Ordering::SeqCst) == generation =>
                {
                    let old = current.replace(session).map(|s| s.token);
                    self.generation.fetch_add(1, Ordering::SeqCst);
                    old
                }
                // A newer session is in place: it is the answer, and the
                // token made here is not used.
                Some(s) => {
                    let newer = s.token.clone();
                    drop(current);
                    self.revoke_unused(session.token);
                    return Ok(newer);
                }
                None => {
                    drop(current);
                    self.revoke_unused(session.token);
                    return Err(LoginError::Rejected);
                }
            }
        };
        // The token it replaces is not used again: revoked too (the server may
        // have ended it already, and then the revocation fails, which is fine).
        if let Some(old) = replaced {
            self.revoke_unused(old);
        }
        self.wake.notify_one();
        tracing::info!("Signed in to the KV store again");
        Ok(token)
    }

    /// The token has expired by the clock: a new login for AppRole; locked
    /// for a static token, which cannot be replaced.
    async fn recover_expired(&self, expired: Zeroizing<String>) -> Result<Zeroizing<String>, Fail> {
        if self.creds.method() == KvAuth::AppRole {
            match self.relogin(&expired).await {
                Ok(token) => return Ok(token),
                Err(LoginError::Unavailable) => return Err(Fail::Api(ApiError::Unavailable)),
                Err(_) => {}
            }
        }
        self.invalidate(&expired, "token_expired").await;
        Err(Fail::Locked)
    }

    async fn token(&self) -> Result<Zeroizing<String>, Fail> {
        match self.token_state() {
            TokenState::Locked => Err(Fail::Locked),
            TokenState::Live(token) => Ok(token),
            TokenState::Expired(token) => self.recover_expired(token).await,
        }
    }

    /// A read was refused (`403`). Ask the server whether the token is still
    /// good: if it is, the policy does not allow the path; if it is not, the
    /// token expired or was revoked, and AppRole signs in once more.
    async fn after_forbidden(&self, failed: &str) -> Result<Verdict, Fail> {
        let now = self.clock.now();
        let recent = lock(&self.session)
            .as_ref()
            .filter(|s| s.token.as_str() == failed)
            .and_then(|s| s.verified_at)
            .is_some_and(|at| now.saturating_duration_since(at) < VERIFIED_FOR);
        if recent {
            return Ok(Verdict::Denied);
        }
        match self.api.lookup_self(failed).await {
            Ok(_) => {
                self.with_session(failed, |s, now| s.verified_at = Some(now));
                Ok(Verdict::Denied)
            }
            Err(ApiError::Forbidden | ApiError::Rejected | ApiError::NotFound) => {
                let expired = self
                    .with_session(failed, |s, now| s.expired(now))
                    .unwrap_or(false);
                let cause = if expired {
                    "token_expired"
                } else {
                    "token_revoked"
                };
                if self.creds.method() == KvAuth::AppRole {
                    match self.relogin(failed).await {
                        Ok(token) => return Ok(Verdict::Retry(token)),
                        Err(LoginError::Unavailable) => {
                            return Err(Fail::Api(ApiError::Unavailable))
                        }
                        Err(_) => {}
                    }
                }
                self.invalidate(failed, cause).await;
                Err(Fail::Locked)
            }
            Err(e) => Err(Fail::Api(e)),
        }
    }

    /// Call the API with the current token. A refusal with a token the server
    /// no longer knows is handled as [`after_forbidden`](Self::after_forbidden)
    /// says, and the call is made once more with the new token; a second
    /// refusal is the policy's.
    async fn authed<T, F, Fut>(&self, f: F) -> Result<T, Fail>
    where
        F: Fn(Zeroizing<String>) -> Fut,
        Fut: Future<Output = Result<T, ApiError>>,
    {
        let token = self.token().await?;
        match f(token.clone()).await {
            Err(ApiError::Forbidden) => match self.after_forbidden(&token).await? {
                Verdict::Denied => Err(Fail::Api(ApiError::Forbidden)),
                Verdict::Retry(new) => f(new).await.map_err(Fail::Api),
            },
            other => other.map_err(Fail::Api),
        }
    }

    /// One pass of the token upkeep.
    async fn maintain(&self) {
        let now = self.clock.now();
        let (token, expired, due) = match &*lock(&self.session) {
            None => return,
            Some(s) => (s.token.clone(), s.expired(now), s.renewal_due(now)),
        };
        if expired {
            let _ = self.recover_expired(token).await;
            return;
        }
        if !due {
            return;
        }
        match self.api.renew_self(&token).await {
            Ok(grant) => {
                let outcome = self.with_session(&token, |s, now| s.renewed(now, &grant));
                if outcome == Some(Renewal::MaxTtlNear) && self.creds.method() == KvAuth::AppRole {
                    // The token cannot live much longer whatever is done:
                    // sign in again now, not when it has ended.
                    self.replace_token(&token).await;
                }
            }
            Err(ApiError::Forbidden | ApiError::Rejected | ApiError::NotFound) => {
                if self.creds.method() == KvAuth::AppRole {
                    self.replace_token(&token).await;
                } else {
                    // A static token cannot be replaced: it is used until it
                    // ends, and then the backend locks.
                    self.with_session(&token, |s, _| s.stop_renewing());
                    tracing::warn!(
                        "The KV token could not be renewed any more; it will stop working when its lease ends and the vault will lock"
                    );
                }
            }
            Err(_) => {
                self.with_session(&token, |s, now| s.retry_renewal(now));
                tracing::warn!("The KV token could not be renewed; trying again soon");
            }
        }
    }

    /// AppRole: sign in to replace `old`. A login the server rejects locks the
    /// backend; one that could not be tried again is tried again soon.
    async fn replace_token(&self, old: &str) {
        match self.relogin(old).await {
            Ok(_) => {}
            Err(LoginError::Unavailable) => {
                self.with_session(old, |s, now| s.retry_renewal(now));
            }
            Err(_) => {
                self.invalidate(old, "token_expired").await;
            }
        }
    }

    // ── Startup checks ────────────────────────────────────────────────────────

    /// Which server this is, from two unauthenticated answers: HashiCorp
    /// Vault's health has members OpenBao's does not (`enterprise`,
    /// `performance_standby`, `echo_duration_ms`); OpenBao's seal status has a
    /// `commit_date` where Vault's has a `build_date`. The version number
    /// cannot say: both projects are at 2.x. Anything else is `unknown`.
    async fn detect_flavour(&self) -> &'static str {
        let flavour = match self.api.health().await {
            Ok(h) if h.vault_members => "vault",
            Ok(_) => match self.api.seal_status().await {
                Ok(s) if s.commit_date && !s.build_date => "openbao",
                _ => "unknown",
            },
            Err(_) => "unknown",
        };
        *lock(&self.flavour) = flavour;
        flavour
    }

    /// The checks every sign-in passes before the backend is unlocked: the
    /// token can read its own lease, the mount is KV version 2, and the token
    /// can read and list under the prefix and do nothing more.
    async fn preflight(&self, token: &str) -> FerroResult<()> {
        let unreadable = |what: &str| {
            FerroError::Config(format!(
                "the token cannot {what}. Add it to the token's policy (docs/kv-backend.md has a \
                 minimal one)"
            ))
        };
        let down = |e: ApiError| match e {
            ApiError::BadResponse => FerroError::UnlockFailed(
                "the KV store answered a startup check with something unexpected".to_string(),
            ),
            _ => FerroError::VaultUnavailable,
        };

        match self.api.lookup_self(token).await {
            Ok(_) => {}
            Err(ApiError::Forbidden) => return Err(unreadable("read auth/token/lookup-self")),
            Err(e) => return Err(down(e)),
        }

        let mount = &self.mount;
        let info = match self.api.mount_info(token, mount).await {
            Ok(info) => info,
            Err(ApiError::Forbidden | ApiError::NotFound) => {
                return Err(FerroError::Config(format!(
                    "vault.kv.mount {mount:?}: the token cannot read sys/internal/ui/mounts/{mount}, \
                     which means the mount does not exist or the token has no access under it. \
                     Check the mount and the token's policy (docs/kv-backend.md)"
                )))
            }
            Err(e) => return Err(down(e)),
        };
        let is_kv = matches!(info.kind.as_str(), "kv" | "generic");
        if info.path.trim_end_matches('/') != mount
            || !is_kv
            || info.version.as_deref() != Some("2")
        {
            return Err(FerroError::Config(format!(
                "vault.kv.mount {mount:?} is not a KV version 2 mount (it is type {:?}, version {:?}). \
                 Only KV version 2 is supported (docs/kv-backend.md)",
                info.kind,
                info.version.as_deref().unwrap_or("1")
            )));
        }

        let p = &self.prefix;
        let mut probes = vec![
            format!("{mount}/metadata/{p}"),
            format!("{mount}/metadata/{p}*"),
            format!("{mount}/data/{p}"),
            format!("{mount}/data/{p}*"),
        ];
        // With a managed prefix, two more: what Ferrowarden writes under it.
        let managed = !self.managed_prefix.is_empty();
        if managed {
            let m = &self.managed_prefix;
            probes.push(format!("{mount}/data/{m}*"));
            probes.push(format!("{mount}/metadata/{m}*"));
        }
        let caps = match self.api.capabilities(token, &probes).await {
            Ok(c) => c,
            Err(ApiError::Forbidden) => return Err(unreadable("call sys/capabilities-self")),
            Err(e) => return Err(down(e)),
        };
        check_capabilities(&probes, &caps, self.allow_extra_privilege, managed)
    }

    /// Is the secret `name` (its path below the prefix) under the managed
    /// prefix? Always false when there is none.
    fn is_managed(&self, name: &str) -> bool {
        self.managed_rel().is_some_and(|rel| name.starts_with(rel))
    }

    /// The managed prefix below `prefix` (`managed/`), or `None` when
    /// creating and rotating are off.
    fn managed_rel(&self) -> Option<&str> {
        self.managed_prefix
            .strip_prefix(self.prefix.as_str())
            .filter(|rel| !rel.is_empty())
    }

    // ── Sync ──────────────────────────────────────────────────────────────────

    /// List the prefix recursively and read each secret's metadata (and its
    /// data's key names when its version changed). An `Err` means no usable
    /// listing: the caller keeps the copy it has.
    async fn walk(&self, cache: &HashMap<String, Cached>) -> FerroResult<Walked> {
        let mount = self.mount.as_str();
        let mut report = ExclusionReport::default();

        // 1. The names, breadth first, bounded in depth and in count.
        let mut names: Vec<String> = Vec::new();
        let mut folders: VecDeque<(String, usize)> = VecDeque::from([(String::new(), 0)]);
        let mut listed = 0usize;
        while let Some((folder, depth)) = folders.pop_front() {
            listed += 1;
            if listed > self.limits.max_folders {
                report.add_named(
                    reason::LIMIT_REACHED,
                    &map::secret_id(&self.id_key, &folder),
                    &folder,
                );
                continue;
            }
            let path = format!("{}{folder}", self.prefix);
            let path = path.as_str();
            let keys = self
                .authed(|t| async move { self.api.list(&t, mount, path).await })
                .await
                .map_err(FerroError::from)?;
            for key in keys {
                let (entry, is_folder) = match key.strip_suffix('/') {
                    Some(dir) => (dir, true),
                    None => (key.as_str(), false),
                };
                let name = format!("{folder}{entry}");
                if !map::valid_segment(entry) {
                    report.add_named(
                        reason::INVALID_PATH,
                        &map::secret_id(&self.id_key, &name),
                        &name,
                    );
                } else if is_folder {
                    if depth + 1 > self.limits.max_depth {
                        report.add_named(
                            reason::TOO_DEEP,
                            &map::secret_id(&self.id_key, &name),
                            &name,
                        );
                    } else {
                        folders.push_back((format!("{name}/"), depth + 1));
                    }
                } else if map::valid_name(&name) {
                    names.push(name);
                } else {
                    report.add_named(
                        reason::INVALID_PATH,
                        &map::secret_id(&self.id_key, &name),
                        &name,
                    );
                }
            }
        }
        names.sort();
        if names.len() > self.limits.max_secrets {
            for extra in names.split_off(self.limits.max_secrets) {
                report.add_named(
                    reason::LIMIT_REACHED,
                    &map::secret_id(&self.id_key, &extra),
                    &extra,
                );
            }
        }
        if report.counts.contains_key(reason::LIMIT_REACHED)
            || report.counts.contains_key(reason::TOO_DEEP)
        {
            tracing::warn!(
                max_depth = self.limits.max_depth,
                max_secrets = self.limits.max_secrets,
                "The KV prefix is bigger than Ferrowarden reads: part of it is left out (see the excluded reasons of the vault_sync event)"
            );
        }

        // 2. Each secret's metadata, and the key names of its data.
        let mut out = Walked {
            meta: CredentialMap::new(),
            paths: HashMap::new(),
            cache: HashMap::new(),
            report: ExclusionReport::default(),
            managed_items: 0,
        };
        out.report = report;
        for name in names {
            // Until the metadata is read, the name is all there is to go by.
            let name_id = map::secret_id(&self.id_key, &name);
            let path = format!("{}{name}", self.prefix);
            let path = path.as_str();
            let metadata = match self
                .authed(|t| async move { self.api.metadata(&t, mount, path).await })
                .await
            {
                Ok(m) => m,
                // Gone since it was listed.
                Err(Fail::Api(ApiError::NotFound)) => continue,
                Err(Fail::Api(ApiError::Forbidden)) => {
                    out.report.add_named(reason::UNREADABLE, &name_id, &name);
                    continue;
                }
                Err(Fail::Api(ApiError::BadResponse)) => {
                    out.report
                        .add_named(reason::MALFORMED_METADATA, &name_id, &name);
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            // When the secret was made tells it apart from one made again at
            // the same path. An answer without it does not say which secret
            // this is: not a thing to guess about.
            if metadata.created_time.trim().is_empty() {
                out.report
                    .add_named(reason::MALFORMED_METADATA, &name_id, &name);
                continue;
            }
            let id = map::item_id(&self.id_key, &name, &metadata.created_time);
            if out.paths.contains_key(&id) {
                // The same id for two secrets: not a thing to guess about.
                out.report.add_named(reason::INVALID_PATH, &id, &name);
                continue;
            }
            let created = match map::version_of(&metadata, self.clock.utc_now()) {
                Err(code) => {
                    out.report.add_named(code, &id, &name);
                    continue;
                }
                // No data was ever written: nothing to offer, nothing to say.
                Ok(map::Version::None) => continue,
                Ok(map::Version::Gone) => {
                    out.report.add_named(reason::DELETED, &id, &name);
                    continue;
                }
                Ok(map::Version::Live { created }) => created,
            };
            let reserved = match map::read_custom_metadata(metadata.custom_metadata.as_ref()) {
                Ok(r) => r,
                Err(code) => {
                    out.report.add_named(code, &id, &name);
                    continue;
                }
            };
            // Bound to no host: never offered, and its data is not read. An
            // SSH key is bound to nothing: it is never sent to a host.
            if reserved.uris.is_empty() && !reserved.ssh_key {
                out.report.add_named(reason::NO_BINDING, &id, &name);
                continue;
            }
            let mapping = match cache
                .get(&name)
                .filter(|c| is_current(c, &metadata) && c.ssh_key == reserved.ssh_key)
            {
                Some(c) => c.mapping.clone(),
                // An SSH key's data is not read at all at a sync: it has no
                // values to offer, and the key is read when the SSH client
                // uses it.
                None if reserved.ssh_key => Mapping::default(),
                None => match self.read_mapping(path).await {
                    Ok(m) => m,
                    Err(Skip::Gone) => {
                        out.report.add_named(reason::DELETED, &id, &name);
                        continue;
                    }
                    Err(Skip::Unreadable) => {
                        out.report.add_named(reason::UNREADABLE, &id, &name);
                        continue;
                    }
                    Err(Skip::Malformed) => {
                        out.report.add_named(reason::MALFORMED_DATA, &id, &name);
                        continue;
                    }
                    Err(Skip::Fail(e)) => return Err(e.into()),
                },
            };
            let mut entry = map::build_entry(&id, &reserved, &mapping, created);
            if self.is_managed(&name) {
                // The one "collection" of this backend: what a rotation is
                // allowed to touch (`rotate::check_item`).
                entry.collection_ids = vec![self.managed_prefix.clone()];
                out.managed_items += 1;
            }
            out.cache.insert(
                name.clone(),
                Cached {
                    version: metadata.current_version,
                    updated: metadata.updated_time.clone(),
                    ssh_key: reserved.ssh_key,
                    created: metadata.created_time.clone(),
                    mapping,
                },
            );
            out.paths.insert(
                id,
                Known {
                    name: name.clone(),
                    created: metadata.created_time.clone(),
                    version: metadata.current_version,
                    version_created: metadata
                        .current()
                        .map(|v| v.created_time.clone())
                        .unwrap_or_default(),
                },
            );
            out.meta.entry(name).or_default().push(entry);
        }
        Ok(out)
    }

    /// Read a secret's data to learn which keys it has, and keep nothing else.
    async fn read_mapping(&self, path: &str) -> Result<Mapping, Skip> {
        let mount = self.mount.as_str();
        let body = match self
            .authed(|t| async move { self.api.data(&t, mount, path).await })
            .await
        {
            Ok(body) => body,
            Err(Fail::Api(ApiError::NotFound)) => return Err(Skip::Gone),
            Err(Fail::Api(ApiError::Forbidden)) => return Err(Skip::Unreadable),
            Err(Fail::Api(ApiError::BadResponse)) => return Err(Skip::Malformed),
            Err(e) => return Err(Skip::Fail(e)),
        };
        match map::parse_probe(&body) {
            Ok(probed) => Ok(map::mapping_of_probe(&probed)),
            Err(map::DataError::NoData) => Err(Skip::Gone),
            Err(map::DataError::Malformed) => Err(Skip::Malformed),
        }
    }

    // ── Values ────────────────────────────────────────────────────────────────

    /// One secret's data, read now, for one request, and the approval
    /// setting the secret has in the same read (the metadata that was checked
    /// before the values were released). A secret that is an SSH key is read
    /// only when `ssh_key` asks for one, and any other only when it does not:
    /// the other kind is `CredentialNotFound`, before anything is read.
    async fn read_values_live(
        &self,
        id: &str,
        label: &str,
        ssh_key: bool,
    ) -> FerroResult<(BTreeMap<String, Value>, ItemAccess)> {
        let (known, served_ssh) = match &*self.state.read().await {
            State::Locked => return Err(FerroError::VaultLocked),
            State::Unlocked(u) => (
                u.paths.get(id).cloned(),
                u.served.get(id).map(|s| s.ssh_key),
            ),
        };
        // An SSH key is read only as one, and nothing else is: asked the
        // other way, the secret is not read at all.
        if served_ssh != Some(ssh_key) {
            return Err(FerroError::CredentialNotFound(label.to_string()));
        }
        let known = known.ok_or_else(|| FerroError::CredentialNotFound(label.to_string()))?;
        let path = format!("{}{}", self.prefix, known.name);
        let mount = self.mount.as_str();
        let body = match self
            .authed(|t| {
                let path = path.clone();
                async move { self.api.data(&t, mount, &path).await }
            })
            .await
        {
            Ok(body) => body,
            // Deleted or destroyed since the sync.
            Err(Fail::Api(ApiError::NotFound)) => {
                return Err(FerroError::CredentialNotFound(label.to_string()))
            }
            Err(Fail::Api(ApiError::Forbidden)) => return Err(unreadable("permission_denied")),
            Err(Fail::Api(ApiError::BadResponse)) => return Err(unreadable("bad_response")),
            Err(e) => return Err(e.into()),
        };
        let (values, live) = match map::parse_values_live(&body) {
            Ok(parsed) => parsed,
            Err(map::DataError::NoData) => {
                return Err(FerroError::CredentialNotFound(label.to_string()))
            }
            Err(map::DataError::Malformed) => return Err(unreadable("malformed_data")),
        };
        let access = self
            .check_unchanged(id, label, &path, &known, live, ssh_key)
            .await?;
        Ok((values, access))
    }

    /// The pending value of a rotation (`{{vault:NAME:next}}`): the
    /// `ferrowarden_next` key of the secret, read now. More than one spelling
    /// of the key is ambiguous (a person has to fix the secret), and a value
    /// with nothing in it is none, like the password.
    async fn pending_value(&self, id: &str, label: &str) -> FerroResult<ValueRead> {
        let not_found = || FerroError::CredentialNotFound(label.to_string());
        let (mut values, access) = self.read_values_live(id, label, false).await?;
        let mut keys = values.keys().filter(|k| is_next_field_name(k));
        let (Some(key), None) = (keys.next().cloned(), keys.next()) else {
            return Err(if values.keys().any(|k| is_next_field_name(k)) {
                FerroError::AmbiguousField {
                    item: label.to_string(),
                    field: NEXT_FIELD.to_string(),
                }
            } else {
                not_found()
            });
        };
        match values.remove(&key) {
            Some(Value::Text(text)) if !text.trim().is_empty() => Ok(ValueRead {
                value: text,
                access,
            }),
            _ => Err(not_found()),
        }
    }

    /// The binding and the approval setting that were checked for this
    /// request are the ones in the store **now**, and the secret read is the
    /// one the sync gave this id. The data answer carries the secret's
    /// `custom_metadata` as it was at that read (it belongs to the secret, not
    /// to a version: a binding changed without new data changes it), and the
    /// number of the version read and when it was written; an answer that
    /// does not, or one of another version than the sync saw, is followed by
    /// a read of the metadata, whose `created_time` must be the one the sync
    /// saw (a secret deleted and made again at the same path since is another
    /// item). The metadata is read after the data, so a secret made again
    /// before the data was read shows a new time. The version the sync saw,
    /// with the time it was written, is that secret's: a secret made again
    /// later writes its versions later. The settings judged are always those
    /// of the data answer when it carries them (they came with the values);
    /// the metadata's only when the answer has none and the metadata is still
    /// at the version the sync saw. A difference (the secret made again,
    /// a host removed from `ferrowarden_uris`, approval switched on, a setting
    /// that no longer parses) refuses the request before any value leaves,
    /// and starts a refresh through the caller.
    ///
    /// The kind is checked against what **this read asked for** (`ssh_key`:
    /// an SSH read, or an ordinary one), not against the listing, which a
    /// concurrent sync may have replaced since the read began. An ordinary
    /// read is refused if the secret is an SSH key now, and an SSH read if it
    /// is not, so private-key text cannot reach the field mapper by a race.
    ///
    /// Returns the approval setting of the live metadata.
    /// The secret's metadata, read now, when it is still the secret the sync
    /// gave this id (the same `created_time`). One deleted and made again at
    /// the path since is another item: `CredentialChanged`, which refreshes
    /// the cache.
    async fn same_secret(
        &self,
        path: &str,
        label: &str,
        known: &Known,
    ) -> FerroResult<SecretMetadata> {
        let mount = self.mount.as_str();
        match self
            .authed(|t| async move { self.api.metadata(&t, mount, path).await })
            .await
        {
            Ok(meta) if meta.created_time == known.created => Ok(meta),
            Ok(_) => {
                tracing::warn!(
                    reason = "secret_made_again",
                    "A KV secret was deleted and made again at its path since the last sync: it is another item, and the request is refused"
                );
                Err(FerroError::CredentialChanged(label.to_string()))
            }
            Err(Fail::Api(ApiError::NotFound)) => {
                Err(FerroError::CredentialNotFound(label.to_string()))
            }
            Err(Fail::Api(ApiError::Forbidden)) => Err(unreadable("permission_denied")),
            Err(Fail::Api(ApiError::BadResponse)) => Err(unreadable("bad_response")),
            Err(e) => Err(e.into()),
        }
    }

    /// [`check_unchanged`](Self::check_unchanged) of a data answer without
    /// its metadata, against what the last sync saw of `id`.
    #[cfg(test)]
    pub(crate) async fn check_unchanged_synced(
        &self,
        id: &str,
        label: &str,
        path: &str,
        ssh_key: bool,
    ) -> FerroResult<ItemAccess> {
        let known = match &*self.state.read().await {
            State::Locked => return Err(FerroError::VaultLocked),
            State::Unlocked(u) => u.paths.get(id).cloned(),
        }
        .ok_or_else(|| FerroError::CredentialNotFound(label.to_string()))?;
        self.check_unchanged(id, label, path, &known, None, ssh_key)
            .await
    }

    async fn check_unchanged(
        &self,
        id: &str,
        label: &str,
        path: &str,
        known: &Known,
        live: Option<map::LiveSeen>,
        ssh_key: bool,
    ) -> FerroResult<ItemAccess> {
        let synced_version = |seen: &map::LiveSeen| {
            seen.stamp
                .as_ref()
                .is_some_and(|(v, t)| *v == known.version && *t == known.version_created)
        };
        let live = match live {
            // The version the sync saw: that secret, judged by the settings
            // that came with its values.
            Some(seen) if synced_version(&seen) => seen.custom,
            // Another version: the metadata, read after the data, only says
            // whether it is still that secret. What is judged stays the data
            // answer's own settings, which came with the values: the secret's
            // `custom_metadata` (and its version) may have changed since.
            Some(seen) => {
                self.same_secret(path, label, known).await?;
                seen.custom
            }
            // No metadata in the answer: which version the values are is not
            // known. The metadata's settings are judged only when its current
            // version is the one the sync saw: the values were read after the
            // sync and before the metadata, from one secret, so they are of
            // that version. Otherwise the request is refused and the cache
            // refreshed, and the next request is judged against the new sync.
            None => {
                let meta = self.same_secret(path, label, known).await?;
                if meta.current_version != known.version {
                    tracing::warn!(
                        reason = "version_not_known",
                        "A KV data answer did not say its version and the secret has a new one since the last sync; the request is refused"
                    );
                    return Err(FerroError::CredentialChanged(label.to_string()));
                }
                meta.custom_metadata.unwrap_or_default()
            }
        };
        let served = match &*self.state.read().await {
            State::Locked => return Err(FerroError::VaultLocked),
            State::Unlocked(u) => u.served.get(id).cloned(),
        }
        .ok_or_else(|| FerroError::CredentialNotFound(label.to_string()))?;
        let now = map::read_custom_metadata(Some(&live)).ok();
        let access = now.as_ref().map(|n| ItemAccess {
            approval_required: n.approval_required,
            approval_cap: n.approval_cap,
            windows: n.windows,
            redact: n.redact.clone(),
            uris: n.uris.clone(),
        });
        let unchanged = now.is_some_and(|now| {
            let mut uris = now.uris;
            uris.sort();
            uris == served.uris
                && now.approval_required == served.approval
                && now.approval_cap == served.cap
                && now.windows == served.windows
                && now.redact == served.redact
                && now.ssh_key == ssh_key
                && served.ssh_key == ssh_key
        });
        if let (true, Some(access)) = (unchanged, access) {
            Ok(access)
        } else {
            tracing::warn!(
                reason = "binding_or_approval_changed",
                "A KV secret's host binding or approval setting changed since the last sync; the request is refused"
            );
            Err(FerroError::CredentialChanged(label.to_string()))
        }
    }
}

/// Why one secret could not be turned into a credential.
enum Skip {
    Gone,
    Unreadable,
    Malformed,
    /// Not about this secret: the sync as a whole failed.
    Fail(Fail),
}

/// A failure while reading a requested value. The cause is not shown to the
/// agent (one generic error); the log gets the fixed code, never a name or
/// any data.
fn unreadable(code: &'static str) -> FerroError {
    tracing::warn!(reason = code, "A KV secret could not be read");
    FerroError::Internal("vault returned an error".to_string())
}

fn is_current(cached: &Cached, meta: &SecretMetadata) -> bool {
    cached.version == meta.current_version
        && cached.updated == meta.updated_time
        && cached.created == meta.created_time
}

/// The result of one walk of the prefix.
struct Walked {
    meta: CredentialMap,
    paths: HashMap<String, Known>,
    cache: HashMap<String, Cached>,
    report: ExclusionReport,
    managed_items: usize,
}

/// What Ferrowarden needs on the paths it reads: `read` and `list`, and
/// nothing more. `probes` are the paths asked about (the four of the prefix:
/// metadata and data, the prefix itself and `prefix*`; then, when
/// `managed`, the data and the metadata of `managed_prefix*`), `caps` what the
/// token may do on each, in the same order.
///
/// Under the managed prefix the token also needs to write: `create`, `update`
/// and `read` on the data, and `read`, `list` and `patch` on the metadata (`patch` merges a new secret's binding into its custom
/// metadata). Those are not extra there. Anything else still is: the
/// four paths of the prefix may not write at all, the managed data may not have
/// `patch` or `delete`, and neither managed path may have `sudo` or `root`.
fn check_capabilities(
    probes: &[String],
    caps: &[Vec<String>],
    allow_extra: bool,
    managed: bool,
) -> FerroResult<()> {
    const READ: [&str; 2] = ["read", "list"];
    const MANAGED_DATA: [&str; 3] = ["create", "update", "read"];
    const MANAGED_METADATA: [&str; 3] = ["read", "list", "patch"];
    let has = |i: usize, cap: &str| {
        caps[i].iter().any(|c| c == cap || c == "root") && !caps[i].iter().any(|c| c == "deny")
    };
    // (the probe, the capability): list on the prefix itself, read and list
    // under it on the metadata, read on the data under it.
    let mut needed: Vec<(usize, &str, bool)> = vec![
        (0, "list", false),
        (1, "read", false),
        (1, "list", false),
        (3, "read", false),
    ];
    if managed {
        needed.extend(MANAGED_DATA.iter().map(|c| (4usize, *c, true)));
        needed.extend(MANAGED_METADATA.iter().map(|c| (5usize, *c, true)));
    }
    for (i, cap, writes) in needed {
        if !has(i, cap) {
            return Err(FerroError::Config(format!(
                "the token has no `{cap}` capability on `{}`, which Ferrowarden needs {}. Grant it \
                 in the token's policy (docs/kv-backend.md has a minimal one)",
                probes[i],
                if writes {
                    "to create and rotate credentials under vault.kv.managed_prefix"
                } else {
                    "to read the secrets under vault.kv.prefix"
                }
            )));
        }
    }
    let mut extra: Vec<String> = Vec::new();
    for (i, (probe, caps)) in probes.iter().zip(caps).enumerate() {
        let allowed: &[&str] = match i {
            4 => &MANAGED_DATA,
            5 => &MANAGED_METADATA,
            _ => &READ,
        };
        let more: Vec<&str> = caps
            .iter()
            .map(String::as_str)
            .filter(|c| !allowed.contains(c) && !(i >= 4 && READ.contains(c)) && *c != "deny")
            .collect();
        if !more.is_empty() {
            extra.push(format!("`{}` on `{probe}`", more.join("`, `")));
        }
    }
    if extra.is_empty() {
        return Ok(());
    }
    if allow_extra {
        tracing::warn!(
            "The KV token can do more than Ferrowarden needs (allowed by vault.kv.allow_extra_privilege)"
        );
        return Ok(());
    }
    let extra = extra.join("; ");
    Err(FerroError::Config(if managed {
        format!(
            "the token can do more than Ferrowarden needs: {extra}. Ferrowarden reads and lists \
             under vault.kv.prefix and writes only under vault.kv.managed_prefix, with the \
             capabilities docs/kv-backend.md lists there: a token that can do more is more than \
             it needs and more than a leak should give. Use that policy, or set \
             vault.kv.allow_extra_privilege = true to start anyway. This check asks the server \
             about six paths only: it catches a mistake, it does not audit the policy"
        )
    } else {
        format!(
            "the token can do more than read and list under vault.kv.prefix: {extra}. Ferrowarden \
             only reads here, so a token that can write is more than it needs and more than a \
             leak should give. Use a policy that grants read and list only (docs/kv-backend.md), \
             or set vault.kv.allow_extra_privilege = true to start anyway. This check asks the \
             server about four paths only: it catches a mistake, it does not audit the policy"
        )
    }))
}

impl Vault for KvVault {
    fn name(&self) -> &'static str {
        "kv"
    }

    fn lock_cause(&self) -> &'static str {
        *lock(&self.inner.cause)
    }

    async fn status(&self) -> FerroResult<VaultStatus> {
        Ok(match &*self.inner.state.read().await {
            State::Unlocked(u) => VaultStatus {
                status: "unlocked".to_string(),
                user_email: None,
                last_sync: u.last_sync.map(|t| t.to_rfc3339()),
            },
            State::Locked => VaultStatus {
                status: "locked".to_string(),
                user_email: None,
                last_sync: None,
            },
        })
    }

    async fn unlock(&self, _password: Zeroizing<String>) -> FerroResult<()> {
        Err(FerroError::UnlockFailed(
            "the KV backend does not unlock with a password: it signs in with the AppRole or \
             token files of vault.kv"
                .to_string(),
        ))
    }

    fn self_unlock_mode(&self) -> Option<&'static str> {
        Some(self.inner.creds.method().as_str())
    }

    async fn self_unlock(&self) -> FerroResult<()> {
        let inner = &self.inner;
        let _gate = inner.gate.lock().await;
        inner.detect_flavour().await;

        let session = inner
            .creds
            .login(&inner.api, &*inner.clock)
            .await
            .map_err(|e| match e {
                LoginError::Rejected => FerroError::UnlockFailed(match inner.creds.method() {
                    KvAuth::AppRole => {
                        "the KV store rejected the AppRole login: check the role ID and \
                    the secret ID (a secret ID may be single-use or expired)"
                            .to_string()
                    }
                    KvAuth::Token => "the KV store does not accept the token".to_string(),
                }),
                LoginError::Unavailable => FerroError::VaultUnavailable,
                LoginError::BadResponse => FerroError::UnlockFailed(
                    "the KV store answered the login with something unexpected".to_string(),
                ),
                LoginError::Files(message) => FerroError::Config(message),
            })?;
        #[cfg(test)]
        inner.logins.fetch_add(1, Ordering::SeqCst);
        inner.preflight(&session.token).await?;

        *lock(&inner.session) = Some(session);
        inner.generation.fetch_add(1, Ordering::SeqCst);
        *inner.state.write().await = State::Unlocked(Box::new(Unlocked {
            meta: CredentialMap::new(),
            paths: HashMap::new(),
            cache: HashMap::new(),
            last_sync: None,
            last_report: None,
            pending_report: None,
            excluded_count: 0,
            managed_items: 0,
            served: HashMap::new(),
        }));
        inner.set_cause("vault_locked");
        inner.wake.notify_one();
        self.start_renewer();
        Ok(())
    }

    async fn lock(&self) {
        let _gate = self.inner.gate.lock().await;
        self.inner.lock_inner("vault_locked").await;
    }

    async fn shutdown(&self) {
        self.inner.revoke_on_shutdown().await;
    }

    async fn sync(&self) -> FerroResult<()> {
        let inner = &self.inner;
        let _gate = inner.gate.lock().await;
        let cache = match &*inner.state.read().await {
            State::Locked => return Err(FerroError::VaultLocked),
            State::Unlocked(u) => u.cache.clone(),
        };
        let walked = inner.walk(&cache).await?;

        let mut guard = inner.state.write().await;
        let State::Unlocked(u) = &mut *guard else {
            return Err(FerroError::VaultLocked);
        };
        let report = walked.report;
        u.meta = walked.meta;
        u.paths = walked.paths;
        u.cache = walked.cache;
        u.last_sync = Some(Utc::now());
        u.excluded_count = report.total();
        u.managed_items = walked.managed_items;
        // Reported when it changes, not at every sync.
        u.pending_report =
            (!report.is_empty() && u.last_report.as_ref() != Some(&report)).then(|| report.clone());
        u.last_report = Some(report);
        Ok(())
    }

    async fn list_credentials(&self) -> FerroResult<Listing> {
        let mut guard = self.inner.state.write().await;
        let State::Unlocked(u) = &mut *guard else {
            return Err(FerroError::VaultLocked);
        };
        u.served = u
            .meta
            .values()
            .flatten()
            .map(|e| {
                let mut uris = e.uris.clone();
                uris.sort();
                (
                    e.id.clone(),
                    Served {
                        uris,
                        approval: e.approval_required,
                        cap: e.approval_cap,
                        windows: e.windows,
                        redact: e.redact.clone(),
                        ssh_key: e.kind == crate::vault::model::ItemKind::SshKey,
                    },
                )
            })
            .collect();
        Ok(Listing {
            map: u.meta.clone(),
            excluded: u.pending_report.take(),
            excluded_count: u.excluded_count,
        })
    }

    async fn read_value(&self, value: Builtin, id: &str, label: &str) -> FerroResult<ValueRead> {
        let not_found = || FerroError::CredentialNotFound(label.to_string());
        if value == Builtin::Next {
            return self.inner.pending_value(id, label).await;
        }
        let key = match value {
            Builtin::Password => None,
            Builtin::Username => Some(map::KEY_USERNAME),
            Builtin::Totp => Some(map::KEY_TOTP),
            Builtin::Notes => Some(map::KEY_NOTES),
            // Cards do not exist in KV, and the pending value was answered
            // above.
            Builtin::Card(_) | Builtin::Next => return Err(not_found()),
        };
        let (mut values, access) = self.inner.read_values_live(id, label, false).await?;
        let shape: BTreeMap<String, Shape> =
            values.iter().map(|(k, v)| (k.clone(), v.shape())).collect();
        let mapping = map::resolve_mapping(&shape);
        let key = match key {
            None => mapping.password.ok_or_else(not_found)?,
            Some(k) => {
                let present = match value {
                    Builtin::Username => mapping.username,
                    Builtin::Totp => mapping.totp,
                    _ => mapping.notes,
                };
                if !present {
                    return Err(not_found());
                }
                k.to_string()
            }
        };
        let Some(Value::Text(text)) = values.remove(&key) else {
            return Err(not_found());
        };
        if value == Builtin::Totp {
            // The code, never the stored secret. A specification that cannot
            // produce a code is the same as no TOTP.
            let value = totp::code(&text, unix_now()).ok_or_else(not_found)?;
            return Ok(ValueRead { value, access });
        }
        Ok(ValueRead {
            value: text,
            access,
        })
    }

    async fn read_field(&self, id: &str, field: &str, label: &str) -> FerroResult<ValueRead> {
        let not_found = || FerroError::CredentialNotFound(label.to_string());
        // Ferrowarden's own keys are never a field to read: the same answer as
        // for a key the secret does not have, before anything is read.
        if crate::vault::model::is_reserved_field_name(field) {
            return Err(not_found());
        }
        let (mut values, access) = self.inner.read_values_live(id, label, false).await?;
        let shape: BTreeMap<String, Shape> =
            values.iter().map(|(k, v)| (k.clone(), v.shape())).collect();
        if !map::resolve_mapping(&shape)
            .fields
            .iter()
            .any(|f| f == field)
        {
            return Err(not_found());
        }
        match values.remove(field) {
            Some(Value::Text(text)) => Ok(ValueRead {
                value: text,
                access,
            }),
            _ => Err(not_found()),
        }
    }

    async fn get_ssh_key(&self, id: &str, label: &str) -> FerroResult<SshKeyText> {
        let not_found = || FerroError::CredentialNotFound(label.to_string());
        let (mut values, access) = self.inner.read_values_live(id, label, true).await?;
        let private = match values.remove(map::KEY_SSH_PRIVATE) {
            Some(Value::Text(text)) if !text.trim().is_empty() => text,
            _ => return Err(not_found()),
        };
        // Not a secret, but kept as it was read: a value that is not text is
        // none.
        let public = match values.remove(map::KEY_SSH_PUBLIC) {
            Some(Value::Text(text)) => Some(text.as_str().to_string()),
            _ => None,
        };
        Ok(SshKeyText {
            private,
            public,
            approval_required: access.approval_required,
            approval_cap: access.approval_cap,
            windows: access.windows,
            redact: access.redact,
        })
    }

    async fn managed_collection(&self) -> FerroResult<ManagedState> {
        match &*self.inner.state.read().await {
            State::Locked => Err(FerroError::VaultLocked),
            State::Unlocked(_) if self.inner.managed_prefix.is_empty() => Ok(ManagedState::Off),
            // The managed prefix is this backend's one "collection": its id
            // and its name are the prefix, and the mount stands where the
            // organisation does (nothing here uses it).
            State::Unlocked(u) => Ok(ManagedState::Usable(ManagedCollection {
                id: self.inner.managed_prefix.clone(),
                organization_id: self.inner.mount.clone(),
                name: self.inner.managed_prefix.clone(),
                items: u.managed_items,
            })),
        }
    }

    fn prepare_create(&self, name: &str, uris: &[String]) -> FerroResult<String> {
        self.inner.credential_name(name, uris)
    }

    async fn create_login(&self, new: NewLogin) -> FerroResult<Option<String>> {
        self.inner.create(new).await
    }

    async fn rotate_start(
        &self,
        id: &str,
        label: &str,
        next: Zeroizing<String>,
    ) -> FerroResult<String> {
        self.inner.rotate_start(id, label, next).await
    }

    async fn rotate_commit(&self, id: &str, label: &str, rotation_id: &str) -> FerroResult<()> {
        self.inner.rotate_commit(id, label, rotation_id).await
    }

    async fn rotate_abort(&self, id: &str, label: &str, rotation_id: &str) -> FerroResult<()> {
        self.inner.rotate_abort(id, label, rotation_id).await
    }

    async fn excluded_items(&self) -> FerroResult<Vec<ExcludedItem>> {
        match &*self.inner.state.read().await {
            State::Locked => Err(FerroError::VaultLocked),
            // This backend knows every name: an id is a keyed hash, so the
            // operator needs the name to find the secret.
            State::Unlocked(u) => Ok(u
                .last_report
                .as_ref()
                .map(|r| r.items.clone())
                .unwrap_or_default()),
        }
    }

    async fn server_flavour(&self) -> Option<&'static str> {
        Some(self.inner.detect_flavour().await)
    }

    async fn backend_status(&self) -> Option<serde_json::Value> {
        let now = self.inner.clock.now();
        let ttl = lock(&self.inner.session)
            .as_ref()
            .and_then(|s| s.remaining(now))
            .map(|d| d.as_secs());
        Some(serde_json::json!({
            "mount": self.inner.mount,
            "auth": self.inner.creds.method().as_str(),
            "flavour": *lock(&self.inner.flavour),
            // Seconds the token has left; null when it does not expire or the
            // vault is locked. Never the token.
            "token_ttl_secs": ttl,
        }))
    }
}

#[cfg(test)]
pub(crate) mod tests;
