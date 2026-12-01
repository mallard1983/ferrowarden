//! Signing in to the store, and keeping the token alive.
//!
//! The KV backend has no master password. "Unlocked" means **Ferrowarden holds
//! a token the server accepts**:
//!
//! - **AppRole:** `auth/approle/login` with the role ID and the secret ID,
//!   read from their files at every login (so a secret ID that is replaced
//!   on disk is used at the next one) and wiped at once.
//! - **Token:** read from its file, and looked up, to learn how long it has.
//!
//! The token is renewed (`auth/token/renew-self`) at two thirds of its
//! lease. A renewal the server refuses, or one that shows the token is at its
//! maximum lifetime (the lease comes back much shorter than before), means an
//! AppRole backend logs in again; a static token cannot be replaced, so when it
//! can no longer be renewed it runs to its end and the backend locks.
//!
//! Time comes from a [`Clock`], so that tests move it instead of waiting.
//! Everything secret is a [`Zeroizing`] string, and no `Debug` output shows a
//! token.

use std::fmt;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use super::api::{Api, ApiError, TokenGrant};
use crate::config::{KvAuth, KvConfig};

/// A source of the current time.
pub trait Clock: Send + Sync + 'static {
    fn now(&self) -> Instant;

    /// The calendar time, for what the store dates (a version's deletion
    /// time). The tests move it with `now`.
    fn utc_now(&self) -> chrono::DateTime<chrono::Utc> {
        chrono::Utc::now()
    }
}

/// The real clock.
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// How long after a renewal that could not be made (the server was
/// unreachable) the next try is.
const RETRY_AFTER: Duration = Duration::from_secs(10);
/// The renewal timer wakes at least this often, even when a deadline is
/// further away (and at once when a session is installed or cleared).
pub const MAX_SLEEP: Duration = Duration::from_secs(30);
/// How long it waits when a deadline has already passed and could not be
/// acted on (the server is down): not a busy loop. A deadline still ahead is
/// never slept past, however close.
pub const MIN_SLEEP: Duration = Duration::from_secs(1);

/// When to renew a token of `lease`: two thirds of the way through it.
pub fn renew_after(lease: Duration) -> Duration {
    lease * 2 / 3
}

/// A token and when it has to be renewed and when it stops working.
pub struct Session {
    pub token: Zeroizing<String>,
    /// When the server stops accepting it. `None`: it never does.
    pub expires_at: Option<Instant>,
    /// When to renew. `None`: not renewable (or never expires).
    pub renew_at: Option<Instant>,
    pub renewable: bool,
    /// The longest lease seen for this token, to notice a renewal that comes
    /// back short because the token has reached its maximum lifetime.
    base_lease: Duration,
    /// The last time a refused read made the server confirm the token
    /// (`lookup-self`) and it was good, so that a policy that refuses many
    /// secrets does not cost a look-up each.
    pub verified_at: Option<Instant>,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("renewable", &self.renewable)
            .finish_non_exhaustive()
    }
}

/// What a renewal did to the lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Renewal {
    /// The lease is as long as before: the next renewal is at two thirds of it.
    Extended,
    /// The lease came back shorter than 90% of the longest one seen: the
    /// token's maximum lifetime is near, and it will not be extended again.
    MaxTtlNear,
}

impl Session {
    /// A token with `lease` left (`0`: it does not expire) at `now`.
    pub fn new(token: Zeroizing<String>, lease: Duration, renewable: bool, now: Instant) -> Self {
        let mut s = Self {
            token,
            expires_at: None,
            renew_at: None,
            renewable,
            base_lease: lease,
            verified_at: None,
        };
        s.schedule(now, lease);
        s
    }

    fn schedule(&mut self, now: Instant, lease: Duration) {
        if lease.is_zero() {
            self.expires_at = None;
            self.renew_at = None;
            return;
        }
        self.expires_at = Some(now + lease);
        self.renew_at = self.renewable.then(|| now + renew_after(lease));
    }

    pub fn expired(&self, now: Instant) -> bool {
        self.expires_at.is_some_and(|e| now >= e)
    }

    pub fn renewal_due(&self, now: Instant) -> bool {
        self.renew_at.is_some_and(|r| now >= r)
    }

    /// How long the token has left; `None` when it does not expire.
    pub fn remaining(&self, now: Instant) -> Option<Duration> {
        self.expires_at.map(|e| e.saturating_duration_since(now))
    }

    /// Record a successful renewal at `now`.
    pub fn renewed(&mut self, now: Instant, grant: &TokenGrant) -> Renewal {
        let lease = Duration::from_secs(grant.lease_secs);
        self.renewable = grant.renewable;
        let short = !lease.is_zero() && lease < self.base_lease.mul_f64(0.9);
        self.base_lease = self.base_lease.max(lease);
        self.schedule(now, lease);
        if short {
            Renewal::MaxTtlNear
        } else {
            Renewal::Extended
        }
    }

    /// The server could not be reached to renew: try again soon, and before
    /// the token ends.
    pub fn retry_renewal(&mut self, now: Instant) {
        let wait = self
            .remaining(now)
            .map_or(RETRY_AFTER, |left| RETRY_AFTER.min(left / 2));
        self.renew_at = Some(now + wait);
    }

    /// The server refused to renew (or the token cannot be): stop trying. The
    /// token is used until it ends.
    pub fn stop_renewing(&mut self) {
        self.renew_at = None;
    }

    /// How long the renewal timer sleeps from `now`: until the earliest
    /// deadline (a renewal, a retry or the token's end), at most
    /// [`MAX_SLEEP`], never past a deadline that is still ahead. A deadline
    /// that has passed without being met waits [`MIN_SLEEP`].
    pub fn next_wake(&self, now: Instant) -> Duration {
        match [self.renew_at, self.expires_at].into_iter().flatten().min() {
            None => MAX_SLEEP,
            Some(t) => match t.saturating_duration_since(now) {
                d if d.is_zero() => MIN_SLEEP,
                d => d.min(MAX_SLEEP),
            },
        }
    }
}

/// Why a sign-in did not produce a token.
#[derive(Debug, PartialEq, Eq)]
pub enum LoginError {
    /// The server does not accept the credentials (a wrong or used secret ID,
    /// a revoked or unknown token).
    Rejected,
    /// The server could not be reached, or is busy or sealed.
    Unavailable,
    /// The server answered with something that is not the documented shape.
    BadResponse,
    /// A credential file that cannot be used. The message names the setting
    /// and the kind of error, never the content.
    Files(String),
}

/// The configured way to sign in: where the credentials are.
pub struct Credentials {
    method: KvAuth,
    role_id_file: String,
    secret_id_file: String,
    token_file: String,
}

impl Credentials {
    pub fn from_config(kv: &KvConfig) -> Self {
        Self {
            method: kv.auth,
            role_id_file: kv.role_id_file.trim().to_string(),
            secret_id_file: kv.secret_id_file.trim().to_string(),
            token_file: kv.token_file.trim().to_string(),
        }
    }

    pub fn method(&self) -> KvAuth {
        self.method
    }

    /// Sign in. AppRole: a new token. Token: the token of the file, looked up
    /// for its lease.
    pub async fn login(&self, api: &Api, clock: &dyn Clock) -> Result<Session, LoginError> {
        match self.method {
            KvAuth::AppRole => {
                let role_id = read_secret_file("vault.kv.role_id_file", &self.role_id_file)?;
                let secret_id = read_secret_file("vault.kv.secret_id_file", &self.secret_id_file)?;
                let grant = api
                    .approle_login(&role_id, &secret_id)
                    .await
                    .map_err(login_error)?;
                drop((role_id, secret_id));
                Ok(Session::new(
                    grant.token,
                    Duration::from_secs(grant.lease_secs),
                    grant.renewable,
                    clock.now(),
                ))
            }
            KvAuth::Token => {
                let token = read_secret_file("vault.kv.token_file", &self.token_file)?;
                // It travels in a header: visible ASCII only.
                if !token.bytes().all(|b| b.is_ascii_graphic()) {
                    return Err(LoginError::Files(
                        "vault.kv.token_file must hold a token of printable ASCII without spaces"
                            .to_string(),
                    ));
                }
                let info = api.lookup_self(&token).await.map_err(login_error)?;
                Ok(Session::new(
                    token,
                    Duration::from_secs(info.ttl_secs),
                    info.renewable,
                    clock.now(),
                ))
            }
        }
    }
}

fn login_error(e: ApiError) -> LoginError {
    match e {
        ApiError::Forbidden | ApiError::Rejected | ApiError::NotFound | ApiError::Conflict => {
            LoginError::Rejected
        }
        ApiError::RateLimited | ApiError::Unavailable => LoginError::Unavailable,
        ApiError::BadResponse => LoginError::BadResponse,
    }
}

/// Read a credential file: text, without its trailing line end, not empty.
/// The setting's name is in the message; the content never is.
fn read_secret_file(setting: &str, path: &str) -> Result<Zeroizing<String>, LoginError> {
    let bytes = Zeroizing::new(
        std::fs::read(path)
            .map_err(|e| LoginError::Files(format!("cannot read {setting} ({:?})", e.kind())))?,
    );
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| LoginError::Files(format!("{setting} does not hold valid UTF-8 text")))?;
    let value = Zeroizing::new(crate::config::secrets::strip_line_end(text).to_string());
    if value.is_empty() {
        return Err(LoginError::Files(format!("{setting} is empty")));
    }
    Ok(value)
}

#[cfg(test)]
mod tests;
