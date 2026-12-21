//! Server-side state of the admin UI: sessions and the pending sign-ins.
//!
//! Everything is in memory and lost on restart, which is fine: the operator
//! signs in again. Nothing here talks to Vaultwarden and no Vaultwarden token
//! is ever stored — a session only proves that the master password (and second
//! factor) were accepted once.
//!
//! Secrets and how they are kept:
//!
//! * **session id** (32 random bytes, base64url, in the `__Host-fw_session`
//!   cookie): only its SHA-384 is stored, so a memory dump yields no usable
//!   cookie. Lookup is by that hash.
//! * **CSRF token** (32 random bytes): lives in the session, `Zeroizing`.
//! * **pending login** (a correct password, waiting for the second factor):
//!   holds the master password hash (Vaultwarden) or the MFA request id (KV
//!   store) in a `Zeroizing` string and wipes it when removed or dropped.
//!
//! These types deliberately have no `Debug`, so they cannot end up in a log
//! line by accident. Time is passed in, so expiry is tested without sleeping.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::digest::Digest;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use subtle::ConstantTimeEq;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::ui::vw_login::{Provider, TwoFactorRequired};

/// Most concurrent sessions; the oldest is evicted for a new one.
pub const MAX_SESSIONS: usize = 8;
/// Vaultwarden forgets an incomplete two-factor login after this long.
pub const PENDING_TTL: Duration = Duration::from_secs(180);
/// Pending sign-ins held at once, one per user. A new password step of a user
/// replaces only that user's own; a user with none is refused once this many
/// are in progress (never by evicting another user's, which would let any
/// account that can reach the second factor keep the others out). Real use is
/// one operator; 16 leaves room for a few admins and stragglers, and the
/// 3-minute TTL frees the room again.
pub const MAX_PENDING_LOGINS: usize = 16;
/// Wrong second-factor codes allowed per pending login.
pub const MAX_CODE_ATTEMPTS: u8 = 3;
/// Minimum time between two "send the email code" requests.
pub const EMAIL_RESEND_INTERVAL: Duration = Duration::from_secs(60);
/// Sensitive actions (creating or revoking a key, saving a policy) need a
/// sign-in this recent: the "sudo window". Not configurable.
pub const SUDO_WINDOW: Duration = Duration::from_secs(10 * 60);
/// Single-use form ids a session may hold at once (the create-key form). The
/// oldest is dropped for a new one; they end with the session.
pub const MAX_FORM_IDS: usize = 8;

// ── Random tokens ─────────────────────────────────────────────────────────────

/// 32 random bytes from the operating system, base64url without padding.
/// `None` only if the OS RNG fails; callers fail the request then.
pub fn random_token() -> Option<Zeroizing<String>> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *bytes).ok()?;
    let mut out = Zeroizing::new(String::with_capacity(43));
    URL_SAFE_NO_PAD.encode_string(*bytes, &mut out);
    Some(out)
}

/// What the stores key on instead of the secret itself.
pub fn digest(token: &str) -> Digest {
    crate::digest::sha384(token.as_bytes())
}

/// Constant-time equality of two secret strings. Different lengths are
/// unequal at once (the length of a token is not a secret).
pub fn secrets_equal(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

// ── Sessions ──────────────────────────────────────────────────────────────────

/// How the operator signed in. Decides where a stale sign-in (the sudo
/// window) sends the browser, and what the events say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// The vault master password, checked by Vaultwarden.
    Vaultwarden,
    /// A userpass account of the KV store (OpenBao, HashiCorp Vault).
    KvUserpass,
    /// A local Ferrowarden account (`ui.local_accounts`).
    Local,
}

impl Method {
    /// Name used in events (`details.method`).
    pub fn name(self) -> &'static str {
        match self {
            Method::Vaultwarden => "vaultwarden",
            Method::KvUserpass => "kv_userpass",
            Method::Local => "local",
        }
    }

    /// The sign-in page of this method.
    pub fn login_path(self) -> &'static str {
        match self {
            Method::Vaultwarden | Method::KvUserpass => "/ui/login",
            Method::Local => "/ui/login/local",
        }
    }
}

struct Session {
    /// Creation order, so "oldest" is never a tie.
    seq: u64,
    method: Method,
    /// The username shown and recorded; `None` for Vaultwarden, whose account
    /// is the vault's own email.
    account: Option<String>,
    created: Instant,
    /// When the password (and second factor) were last accepted. Equal to
    /// `created`: a re-sign-in makes a new session. Never moved by activity.
    authenticated_at: Instant,
    last_seen: Instant,
    csrf: Zeroizing<String>,
    /// Digests of the issued, not yet used form ids, oldest first.
    form_ids: Vec<Digest>,
}

/// What a handler may know about a valid session.
pub struct SessionView {
    /// The CSRF token to put in forms and to expect in POSTs.
    pub csrf: Zeroizing<String>,
    /// When the session ends if it stays idle, capped by the absolute limit.
    pub expires_at: Instant,
    /// When this session's sign-in happened.
    pub authenticated_at: Instant,
    /// How this session signed in.
    pub method: Method,
    /// The signed-in username (KV and local sign-in); `None` for Vaultwarden.
    pub account: Option<String>,
    /// Which session this is (the digest of its id), for the store's
    /// per-session state such as form ids. Not a secret on its own.
    handle: Digest,
}

impl SessionView {
    /// Whole minutes since the sign-in.
    pub fn signed_in_minutes(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.authenticated_at)
            .as_secs()
            / 60
    }

    /// Is the sign-in recent enough for a sensitive action?
    pub fn sudo_active(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.authenticated_at) < SUDO_WINDOW
    }
}

pub enum Lookup {
    Valid(SessionView),
    /// The session existed but ran out (idle or absolute). It is removed.
    Expired,
    Missing,
}

pub struct SessionStore {
    sessions: HashMap<Digest, Session>,
    next_seq: u64,
    idle: Duration,
    max_age: Duration,
}

impl SessionStore {
    pub fn new(idle: Duration, max_age: Duration) -> Self {
        Self {
            sessions: HashMap::new(),
            next_seq: 0,
            idle,
            max_age,
        }
    }

    fn is_live(&self, s: &Session, now: Instant) -> bool {
        now.duration_since(s.last_seen) < self.idle && now.duration_since(s.created) < self.max_age
    }

    /// Start a session. Returns the session id (for the cookie) and its CSRF
    /// token. Expired sessions are dropped first; at the cap the oldest goes.
    #[cfg(test)]
    pub fn create(&mut self, now: Instant) -> Option<(Zeroizing<String>, Zeroizing<String>)> {
        self.create_for(now, Method::Vaultwarden, None)
    }

    /// [`create`](Self::create) for a sign-in by `method` as `account`.
    pub fn create_for(
        &mut self,
        now: Instant,
        method: Method,
        account: Option<String>,
    ) -> Option<(Zeroizing<String>, Zeroizing<String>)> {
        let id = random_token()?;
        let csrf = random_token()?;

        let live: Vec<Digest> = self
            .sessions
            .iter()
            .filter(|(_, s)| self.is_live(s, now))
            .map(|(k, _)| *k)
            .collect();
        self.sessions.retain(|k, _| live.contains(k));
        while self.sessions.len() >= MAX_SESSIONS {
            let Some(oldest) = self
                .sessions
                .iter()
                .min_by_key(|(_, s)| s.seq)
                .map(|(k, _)| *k)
            else {
                break;
            };
            self.sessions.remove(&oldest);
        }

        self.next_seq += 1;
        self.sessions.insert(
            digest(&id),
            Session {
                seq: self.next_seq,
                method,
                account,
                created: now,
                authenticated_at: now,
                last_seen: now,
                csrf: csrf.clone(),
                form_ids: Vec::new(),
            },
        );
        Some((id, csrf))
    }

    /// Find the session for a cookie value and, if it is live, refresh its
    /// idle timer.
    pub fn lookup(&mut self, id: &str, now: Instant) -> Lookup {
        let key = digest(id);
        let Some(session) = self.sessions.get(&key) else {
            return Lookup::Missing;
        };
        if !self.is_live(session, now) {
            self.sessions.remove(&key);
            return Lookup::Expired;
        }
        let session = self.sessions.get_mut(&key).expect("checked above");
        session.last_seen = now;
        let expires_at = (now + self.idle).min(session.created + self.max_age);
        Lookup::Valid(SessionView {
            csrf: session.csrf.clone(),
            expires_at,
            authenticated_at: session.authenticated_at,
            method: session.method,
            account: session.account.clone(),
            handle: key,
        })
    }

    /// Issue a single-use form id for the session: 32 random bytes,
    /// base64url. At most [`MAX_FORM_IDS`] stay outstanding. `None` if the
    /// session is gone or the OS RNG fails.
    pub fn issue_form_id(&mut self, view: &SessionView) -> Option<Zeroizing<String>> {
        let id = random_token()?;
        let session = self.sessions.get_mut(&view.handle)?;
        while session.form_ids.len() >= MAX_FORM_IDS {
            session.form_ids.remove(0);
        }
        session.form_ids.push(digest(&id));
        Some(id)
    }

    /// Is this form id issued to the session and still unused? Does not use
    /// it up.
    pub fn form_id_valid(&self, view: &SessionView, id: &str) -> bool {
        let d = digest(id);
        self.sessions
            .get(&view.handle)
            .is_some_and(|s| s.form_ids.contains(&d))
    }

    /// Use a form id up. `true` exactly once per issued id: of two racing
    /// submissions only one gets `true`.
    pub fn consume_form_id(&mut self, view: &SessionView, id: &str) -> bool {
        let d = digest(id);
        let Some(session) = self.sessions.get_mut(&view.handle) else {
            return false;
        };
        match session.form_ids.iter().position(|x| *x == d) {
            Some(i) => {
                session.form_ids.remove(i);
                true
            }
            None => false,
        }
    }

    /// Put a form id back after a submission that created nothing (a
    /// validation error), so the form still on screen keeps working.
    pub fn restore_form_id(&mut self, view: &SessionView, id: &str) {
        let d = digest(id);
        if let Some(session) = self.sessions.get_mut(&view.handle) {
            if !session.form_ids.contains(&d) {
                while session.form_ids.len() >= MAX_FORM_IDS {
                    session.form_ids.remove(0);
                }
                session.form_ids.push(d);
            }
        }
    }

    pub fn destroy(&mut self, id: &str) -> bool {
        self.sessions.remove(&digest(id)).is_some()
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    /// Sessions that have not expired at `now` (expired ones stay stored
    /// until they are next looked up or a session is created).
    pub fn live(&self, now: Instant) -> usize {
        self.sessions
            .values()
            .filter(|s| self.is_live(s, now))
            .count()
    }
}

// ── The pending sign-in ───────────────────────────────────────────────────────

/// What a pending login is waiting to finish, and who it is for. The secret
/// it needs lives beside it, in [`PendingLogin`], wiped on drop.
pub enum PendingKind {
    /// Vaultwarden: the secret is the master password hash, which the second
    /// token request re-sends.
    Vaultwarden {
        email: String,
        providers: Vec<Provider>,
        email_hint: Option<String>,
    },
    /// The KV store: the secret is the MFA request id, which
    /// `sys/mfa/validate` takes with the code of the one TOTP method.
    Kv { method_id: String, username: String },
}

/// A correct password waiting for its second factor. The secret is what the
/// second request needs to re-send (a Vaultwarden hash, or a KV MFA request
/// id); the password itself was wiped right after the first step.
#[derive(ZeroizeOnDrop)]
pub struct PendingLogin {
    secret: Zeroizing<String>,
    /// Whose sign-in this is, normalised: see [`normalise_user`].
    #[zeroize(skip)]
    user: String,
    #[zeroize(skip)]
    kind: PendingKind,
    #[zeroize(skip)]
    client_ip: IpAddr,
    #[zeroize(skip)]
    created: Instant,
    #[zeroize(skip)]
    attempts: u8,
    #[zeroize(skip)]
    last_email_sent: Option<Instant>,
    /// A KV code check is in flight. A second one is refused (`Busy`) until the
    /// first has a verdict: two overlapping checks could otherwise use up the
    /// attempts, and remove the login before the first answer is known.
    #[zeroize(skip)]
    checking: bool,
    /// Where to go after the sign-in: already validated by
    /// `web::safe_next`, kept here (not in a URL) through the second step.
    #[zeroize(skip)]
    pub next: Option<String>,
}

impl PendingLogin {
    pub fn new(
        auth_hash: Zeroizing<String>,
        email: String,
        two_factor: TwoFactorRequired,
        client_ip: IpAddr,
        now: Instant,
    ) -> Self {
        Self {
            secret: auth_hash,
            user: normalise_user(&email),
            kind: PendingKind::Vaultwarden {
                email,
                providers: two_factor.providers,
                email_hint: two_factor.email_hint,
            },
            client_ip,
            created: now,
            attempts: 0,
            last_email_sent: None,
            checking: false,
            next: None,
        }
    }

    /// A KV sign-in that needs its TOTP code.
    pub fn kv(
        request_id: Zeroizing<String>,
        method_id: String,
        username: String,
        client_ip: IpAddr,
        now: Instant,
    ) -> Self {
        Self {
            secret: request_id,
            user: normalise_user(&username),
            kind: PendingKind::Kv {
                method_id,
                username,
            },
            client_ip,
            created: now,
            attempts: 0,
            last_email_sent: None,
            checking: false,
            next: None,
        }
    }

    /// Is this a KV sign-in?
    pub fn is_kv(&self) -> bool {
        matches!(self.kind, PendingKind::Kv { .. })
    }

    /// The Vaultwarden providers on offer (none for a KV sign-in).
    pub fn providers(&self) -> &[Provider] {
        match &self.kind {
            PendingKind::Vaultwarden { providers, .. } => providers,
            PendingKind::Kv { .. } => &[],
        }
    }

    /// The obscured address the email code goes to.
    pub fn email_hint(&self) -> Option<&str> {
        match &self.kind {
            PendingKind::Vaultwarden { email_hint, .. } => email_hint.as_deref(),
            PendingKind::Kv { .. } => None,
        }
    }

    /// Remember where the sign-in should end up.
    pub fn with_next(mut self, next: Option<String>) -> Self {
        self.next = next;
        self
    }

    pub fn offers(&self, provider: Provider) -> bool {
        self.providers().contains(&provider)
    }

    #[cfg(test)]
    pub fn attempts(&self) -> u8 {
        self.attempts
    }
}

/// The key of a user's pending login: the account name (the KV username or
/// the Vaultwarden email) folded to lower case, because the stores treat the
/// same account alike whatever the case typed, so no spelling gives a second
/// entry.
fn normalise_user(name: &str) -> String {
    name.trim().to_ascii_lowercase()
}

/// Why a pending login could not be stored.
#[derive(Debug, PartialEq, Eq)]
pub enum PendingSetError {
    /// No random id could be made.
    Random,
    /// [`MAX_PENDING_LOGINS`] other users are signing in.
    Full,
}

/// What a request learns about the pending login it presented.
#[derive(Debug)]
pub enum PendingCheck {
    /// There is none it may use, and the request is not told why: no login
    /// has the id (or not of this kind), it ran out (and was removed), or it
    /// was presented from another IP than the password step (refused, kept).
    Gone,
    /// A code check of this login is still running: refused, kept, not counted.
    Busy,
}

/// The pending sign-ins: at most one per user (a new password step of the
/// same user replaces the older one, which is wiped), at most
/// [`MAX_PENDING_LOGINS`] in all. One user's steps never remove another's.
#[derive(Default)]
pub struct PendingSlot {
    entries: Vec<(Digest, PendingLogin)>,
}

impl PendingSlot {
    pub fn new() -> Self {
        Self::default()
    }

    /// Store a pending login, wiping the older one of the same user. Returns
    /// the id for the `__Host-fw_pending` cookie. Expired entries go first; if
    /// the map is still full and this user has no entry, nothing is stored and
    /// no other user's entry is touched.
    pub fn set(&mut self, login: PendingLogin) -> Result<Zeroizing<String>, PendingSetError> {
        let now = login.created;
        self.entries
            .retain(|(_, p)| now.saturating_duration_since(p.created) < PENDING_TTL);
        let own = self.entries.iter().position(|(_, p)| p.user == login.user);
        if own.is_none() && self.entries.len() >= MAX_PENDING_LOGINS {
            return Err(PendingSetError::Full);
        }
        let id = random_token().ok_or(PendingSetError::Random)?;
        let entry = (digest(&id), login);
        match own {
            // Dropping the old value zeroizes it.
            Some(i) => self.entries[i] = entry,
            None => self.entries.push(entry),
        }
        Ok(id)
    }

    /// The entry the cookie value `id` names. Every digest is compared in
    /// constant time, and the whole list is always walked.
    fn find(&self, id: &str) -> Option<usize> {
        let wanted = digest(id);
        let mut found = None;
        for (i, (key, _)) in self.entries.iter().enumerate() {
            if bool::from(key.ct_eq(&wanted)) {
                found = Some(i);
            }
        }
        found
    }

    /// Remove (and wipe) the entry `id` names if its TTL ran out.
    fn expire(&mut self, id: &str, now: Instant) -> bool {
        let Some(i) = self.find(id) else {
            return false;
        };
        let expired = now.duration_since(self.entries[i].1.created) >= PENDING_TTL;
        if expired {
            self.entries.swap_remove(i);
        }
        expired
    }

    /// Match the presented cookie value against the entries; returns the
    /// index of the one it names.
    fn locate(&mut self, id: &str, ip: IpAddr, now: Instant) -> Result<usize, PendingCheck> {
        // An expired login is removed; one presented from another IP is kept.
        // Either way the request learns only that nothing is pending.
        if self.expire(id, now) {
            return Err(PendingCheck::Gone);
        }
        match self.find(id) {
            Some(i) if self.entries[i].1.client_ip == ip => Ok(i),
            _ => Err(PendingCheck::Gone),
        }
    }

    /// Read access for rendering the second-factor page.
    pub fn peek(
        &mut self,
        id: &str,
        ip: IpAddr,
        now: Instant,
    ) -> Result<&PendingLogin, PendingCheck> {
        let i = self.locate(id, ip, now)?;
        Ok(&self.entries[i].1)
    }

    /// Validate (id, IP, TTL) and consume the pending login in one step, under
    /// the caller's lock: the login comes back only if it matches and has not
    /// expired, and its entry is gone afterwards. A second caller for the same
    /// login finds nothing. A mismatch (wrong id or IP) leaves every entry alone.
    pub fn take(
        &mut self,
        id: &str,
        ip: IpAddr,
        now: Instant,
    ) -> Result<PendingLogin, PendingCheck> {
        let i = self.locate(id, ip, now)?;
        Ok(self.entries.swap_remove(i).1)
    }

    /// Reserve one code attempt before the upstream call, so concurrent
    /// requests cannot exceed the limit. Returns the hash and email to send.
    /// `None` when the attempts are used up (the login is removed).
    pub fn begin_code_attempt(
        &mut self,
        id: &str,
        ip: IpAddr,
        now: Instant,
    ) -> Result<(Zeroizing<String>, String), PendingCheck> {
        let p = self.reserve_attempt(id, ip, now)?;
        match &p.kind {
            PendingKind::Vaultwarden { email, .. } => Ok((p.secret.clone(), email.clone())),
            // Not this kind of login: nothing is sent.
            PendingKind::Kv { .. } => Err(PendingCheck::Gone),
        }
    }

    /// [`begin_code_attempt`](Self::begin_code_attempt) for a KV sign-in: the
    /// MFA request id, the method id and the username.
    pub fn begin_kv_code_attempt(
        &mut self,
        id: &str,
        ip: IpAddr,
        now: Instant,
    ) -> Result<(Zeroizing<String>, String, String), PendingCheck> {
        let i = self.locate(id, ip, now)?;
        // Before the attempts are looked at: a check in flight is the first
        // answer to wait for, and a refused second one costs nothing.
        let p = &self.entries[i].1;
        if p.is_kv() && p.checking {
            return Err(PendingCheck::Busy);
        }
        let p = self.reserve_attempt(id, ip, now)?;
        match &p.kind {
            PendingKind::Kv {
                method_id,
                username,
            } => {
                let parts = (p.secret.clone(), method_id.clone(), username.clone());
                p.checking = true;
                Ok(parts)
            }
            PendingKind::Vaultwarden { .. } => Err(PendingCheck::Gone),
        }
    }

    /// The check of `id` ended (verdict, no verdict, or the request went
    /// away): the next one may start. Does nothing if `id` is not a pending
    /// login any more.
    pub fn finish_check(&mut self, id: &str) {
        if let Some(i) = self.find(id) {
            self.entries[i].1.checking = false;
        }
    }

    /// Count one code attempt against the pending login `id`, or find that
    /// the attempts are used up (the login is removed).
    fn reserve_attempt(
        &mut self,
        id: &str,
        ip: IpAddr,
        now: Instant,
    ) -> Result<&mut PendingLogin, PendingCheck> {
        let i = self.locate(id, ip, now)?;
        if self.entries[i].1.attempts >= MAX_CODE_ATTEMPTS {
            self.entries.swap_remove(i);
            return Err(PendingCheck::Gone);
        }
        let p = &mut self.entries[i].1;
        p.attempts += 1;
        Ok(p)
    }

    /// The reserved attempt did not reach a verdict (Vaultwarden was down or
    /// rate-limited): give it back. Does nothing if `id` is no longer a
    /// pending login (it was replaced meanwhile).
    pub fn refund_code_attempt(&mut self, id: &str) {
        if let Some(i) = self.find(id) {
            let p = &mut self.entries[i].1;
            p.attempts = p.attempts.saturating_sub(1);
            p.checking = false;
        }
    }

    /// A wrong code was counted. Removes (and zeroizes) the login when the
    /// attempts are used up; returns whether it did.
    pub fn code_rejected(&mut self, id: &str) -> bool {
        self.finish_check(id);
        match self.find(id) {
            Some(i) if self.entries[i].1.attempts >= MAX_CODE_ATTEMPTS => {
                self.entries.swap_remove(i);
                true
            }
            _ => false,
        }
    }

    /// May an email code be requested now? Reserves the slot (the 60 s
    /// interval starts) and returns the hash and email to send.
    pub fn begin_email_send(
        &mut self,
        id: &str,
        ip: IpAddr,
        now: Instant,
    ) -> Result<Option<(Zeroizing<String>, String)>, PendingCheck> {
        let i = self.locate(id, ip, now)?;
        let p = &mut self.entries[i].1;
        let PendingKind::Vaultwarden { email, .. } = &p.kind else {
            return Ok(None);
        };
        let email = email.clone();
        if !p.offers(Provider::Email) {
            return Ok(None);
        }
        if p.last_email_sent
            .is_some_and(|t| now.duration_since(t) < EMAIL_RESEND_INTERVAL)
        {
            return Ok(None);
        }
        p.last_email_sent = Some(now);
        Ok(Some((p.secret.clone(), email)))
    }

    /// Remove and wipe every pending login.
    #[cfg(test)]
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Remove and wipe the pending login that the cookie value `id` names, and
    /// only that one: a pending login of another user or browser stays.
    pub fn clear_if(&mut self, id: &str) {
        if let Some(i) = self.find(id) {
            self.entries.swap_remove(i);
        }
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }
}

#[cfg(test)]
mod tests;
