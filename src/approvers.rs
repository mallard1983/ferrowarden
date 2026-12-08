//! Approvers: the people whose one-time code an approval needs.
//!
//! An approval to use a credential, to create one, to rotate one or to use a
//! card is a human's decision. Holding the admin key is not enough to make it:
//! the admin API and the page behind a notification link both need the code of
//! an enrolled **approver**. (The admin UI needs a signed-in vault account in
//! the sudo window instead, and records that account.)
//!
//! An approver is a name and a TOTP secret (RFC 6238: SHA-1, 6 digits, 30
//! seconds, 160 random bits), enrolled in an authenticator app. The codes are
//! checked with [`crate::vault::totp`], the code that reads TOTP fields of
//! vault items; nothing here computes one a second way.
//!
//! * **A code is good once.** The step of the last accepted code is kept for
//!   each approver, in the store, and a code at or before it is refused: no
//!   replay, also across a restart.
//! * **The current step and the ones either side are accepted**, for a phone
//!   clock that is a little off. Every candidate is compared, in constant
//!   time, without stopping at the first.
//! * **Ten wrong codes in 30 days lock an approver.** The times of the
//!   approver's recent wrong codes are kept with it, in the store (at most
//!   [`MAX_FAILED_CODES`] of them; one older than [`FAILURE_WINDOW_SECS`] is
//!   dropped on the next check). A correct code does **not** clear them. At
//!   [`MAX_FAILED_CODES`] inside the window the approver is locked: it refuses
//!   every code, a correct one included, and the caller is told what it is
//!   told for a wrong code. The lock does not expire. Only the signed-in admin
//!   UI's reset ([`ApproverStore::unlock`]), the container (`ferrowarden
//!   approver unlock NAME`), or removing the approver and enrolling it again
//!   clears it: no admin API call can. The global lockout of the sign-in's
//!   limits stays in force beside it; this is what bounds an admin-key holder
//!   who guesses slowly, over weeks: at most 10 wrong codes in any 30 days.
//! * **Enrolling is not an admin API operation.** It takes the signed-in admin
//!   UI inside the sudo window, or access to the container (`ferrowarden
//!   approver add NAME`). The secret is shown once, when it is made, and never
//!   again: lists carry names and dates.
//!
//! # The store
//!
//! A JSON array in the data volume, next to the agent key store
//! (`approvers_file`, `FERROWARDEN_APPROVERS_FILE`; by default
//! `approvers.json` beside `keys_file`), written atomically with mode 0600
//! ([`crate::keys::write_atomic`]). Unlike agent tokens, which are stored as
//! hashes, a TOTP secret has to be stored in a form the server can compute
//! with: it is **not encrypted at rest**. The key store has no encryption
//! mechanism to reuse (it holds hashes only), so the protection is the file
//! mode and the volume, like the key file's. An attacker who can read the
//! volume can read the secrets, and then make codes. The file is read on every
//! use, under a lock shared with the command line (`flock` on a sidecar
//! file), so an approver added or removed with the CLI takes effect at once
//! and two writers cannot lose each other's changes.
//!
//! The secrets are held in memory only while a call runs and are wiped when
//! dropped. They are in no event, log line, response or `Debug` output.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::durability::{Durability, Store};
use crate::vault::totp;

/// The TOTP step, in seconds (RFC 6238's default, what every app assumes).
pub const STEP_SECS: u64 = 30;
/// Digits of a code.
pub const CODE_DIGITS: usize = 6;
/// Bytes of a secret: 160 bits.
pub const SECRET_BYTES: usize = 20;
/// The most approvers one store holds.
pub const MAX_APPROVERS: usize = 64;
/// The longest approver name.
pub const MAX_NAME_LEN: usize = 64;
/// Wrong codes within [`FAILURE_WINDOW_SECS`] after which an approver is
/// locked, until it is reset or enrolled again. Also the most failure times
/// the store keeps for one approver.
pub const MAX_FAILED_CODES: u32 = 10;
/// How long a wrong code counts towards the lock: 30 days, in seconds.
pub const FAILURE_WINDOW_SECS: u64 = 30 * 24 * 60 * 60;
/// The issuer shown in an authenticator app.
pub const ISSUER: &str = "Ferrowarden";

/// Is `name` a name an approver may have? 1 to 64 ASCII letters, digits, `-`,
/// `_` and `.`: safe in a URI label, an event and a log line as it stands.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        // `.` and `..` are not names: they read as path segments in the
        // remove route.
        && !name.bytes().all(|b| b == b'.')
}

/// The name for an event: the name as given when it is one an approver can
/// have, `invalid` otherwise, so that whatever a caller typed never reaches an
/// event.
pub fn name_for_event(name: &str) -> &str {
    if valid_name(name) {
        name
    } else {
        "invalid"
    }
}

/// Is `code` shaped like a code: exactly six ASCII digits?
pub fn valid_code_shape(code: &str) -> bool {
    code.len() == CODE_DIGITS && code.bytes().all(|b| b.is_ascii_digit())
}

/// What a caller may see of an approver: no secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApproverInfo {
    pub name: String,
    pub created_at: DateTime<Utc>,
    /// Locked by wrong codes: it refuses every code until it is reset or
    /// enrolled again.
    pub locked: bool,
}

/// One entry of the file.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredApprover {
    name: String,
    /// The secret, base32. Written to the file and nowhere else.
    secret: Zeroizing<String>,
    created_at: DateTime<Utc>,
    /// The step (seconds since the epoch / 30) of the last code accepted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_step: Option<u64>,
    /// When the approver's recent wrong codes were sent (unix seconds), oldest
    /// first, at most [`MAX_FAILED_CODES`]. Entries older than
    /// [`FAILURE_WINDOW_SECS`] are dropped on the next check. A correct code
    /// does not clear them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    failed_at: Vec<u64>,
    /// Locked: [`MAX_FAILED_CODES`] wrong codes inside the window were sent.
    /// Stays until the approver is reset or enrolled again, whatever the
    /// times in `failed_at` say.
    #[serde(default, skip_serializing_if = "is_false")]
    locked: bool,
    /// **Legacy, read only.** The count of wrong codes in a row that an older
    /// version kept. It carries no time, so on the first check it is turned
    /// into that many failures at that moment (and a count of
    /// [`MAX_FAILED_CODES`] or more into a lock), and the member is no longer
    /// written. Until then it is written back as it was: a save of the whole
    /// list for another approver (enrolling one, say) must not drop it.
    #[serde(default, skip_serializing_if = "is_zero")]
    failed_codes: u32,
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

impl StoredApprover {
    /// Bring the failure record up to `now`: migrate a legacy count, drop
    /// failures older than the window (unless locked: a lock does not
    /// expire), keep the newest [`MAX_FAILED_CODES`]. Returns whether
    /// anything changed, so the file is saved.
    fn refresh(&mut self, now: u64) -> bool {
        let before = (self.failed_at.clone(), self.locked, self.failed_codes);
        if self.failed_codes > 0 {
            // No time was kept: the failures count from now, so they age out
            // like any other (a locked one stays locked).
            let n = (self.failed_codes as usize).min(MAX_FAILED_CODES as usize);
            self.failed_at.extend(std::iter::repeat_n(now, n));
            self.failed_codes = 0;
        }
        if !self.locked {
            self.failed_at
                .retain(|&t| now.saturating_sub(t) < FAILURE_WINDOW_SECS);
        }
        let max = MAX_FAILED_CODES as usize;
        if self.failed_at.len() > max {
            let extra = self.failed_at.len() - max;
            self.failed_at.drain(..extra);
        }
        if self.failed_at.len() >= max {
            self.locked = true;
        }
        before != (self.failed_at.clone(), self.locked, self.failed_codes)
    }
}

impl std::fmt::Debug for StoredApprover {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredApprover")
            .field("name", &self.name)
            .field("secret", &"<redacted>")
            .field("created_at", &self.created_at)
            .field("last_step", &self.last_step)
            .field("failed_recent", &self.failed_at.len())
            .field("locked", &self.locked)
            .finish()
    }
}

/// What enrolling returns, once: the `otpauth://` URI (with the secret) for an
/// authenticator app. No `Debug`, so it cannot reach a log by accident.
pub struct Enrolment {
    pub name: String,
    pub uri: Zeroizing<String>,
    /// The secret alone, base32, for an app that is typed into.
    pub secret: Zeroizing<String>,
    /// Whether the approver store's save is confirmed on disk.
    pub durability: Durability,
}

/// Why a name could not be enrolled.
#[derive(Debug, PartialEq, Eq)]
pub enum EnrolError {
    /// Not a name an approver can have (see [`valid_name`]).
    InvalidName,
    /// An approver of that name exists (names differing only in case count).
    Exists,
    /// The store is full ([`MAX_APPROVERS`]).
    Full,
    /// No store is configured, or it could not be read or written.
    Unavailable,
}

impl EnrolError {
    pub fn message(&self) -> &'static str {
        match self {
            EnrolError::InvalidName => {
                "an approver name is 1 to 64 letters, digits, '-', '_' or '.'"
            }
            EnrolError::Exists => "an approver with that name exists already",
            EnrolError::Full => "there are as many approvers as the store holds",
            EnrolError::Unavailable => {
                "the approver store is not available (set approvers_file or keys_file, and check the volume)"
            }
        }
    }
}

/// Why a code was not accepted. The caller says one thing for all of the
/// first three, so that the answer never tells whether the approver exists.
#[derive(Debug, PartialEq, Eq)]
pub enum VerifyError {
    /// No such approver, or no approver enrolled at all.
    Invalid,
    /// Not a code, or the wrong one, or one at or before the last accepted.
    Replay,
    /// The approver is locked (see [`MAX_FAILED_CODES`]): nothing was
    /// checked. The caller records that the code was refused for this.
    Locked,
    /// This wrong code was the one that locked the approver. Refused like
    /// any wrong code; the caller records the lock.
    JustLocked,
    /// The store could not be read or written. Nothing was accepted.
    Unavailable,
}

/// The approver store: the file, and a lock for this process.
pub struct ApproverStore {
    path: Option<PathBuf>,
    /// Serialises this process's use of the file (the file lock serialises
    /// processes, but two threads of one process are not excluded by it).
    local: Mutex<()>,
    /// Used when there is no file: tests, and a deployment without a data
    /// volume (approvers then last until the next start).
    memory: Mutex<Vec<StoredApprover>>,
}

impl std::fmt::Debug for ApproverStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApproverStore")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

/// The store's file: the setting if there is one, else `approvers.json` in the
/// directory of the agent key store, else none.
pub fn store_path(approvers_file: Option<&Path>, keys_file: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = approvers_file {
        return Some(p.to_path_buf());
    }
    let keys = keys_file?;
    Some(
        keys.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .join("approvers.json"),
    )
}

/// Run `f` on the store on a blocking thread: the store reads and writes a file
/// under a file lock, which must not stall an async worker. `None` only if the
/// task was lost (a panic), which callers treat as the store being unavailable.
pub async fn blocking<T: Send + 'static>(
    store: &std::sync::Arc<ApproverStore>,
    f: impl FnOnce(&ApproverStore) -> T + Send + 'static,
) -> Option<T> {
    let store = store.clone();
    tokio::task::spawn_blocking(move || f(&store)).await.ok()
}

/// Do two paths name the same file? Compared as written and by where each
/// [`resolved`]s to (so a link or `..` does not hide it, even below a
/// directory that does not exist yet).
pub fn same_file(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    // For paths that exist this compares their canonical paths; for one
    // that does not exist yet, where it would be.
    matches!((resolved(a), resolved(b)), (Some(x), Some(y)) if x == y)
}

/// Where `path` is or would be. A relative path is taken from the current
/// directory, so `data/x` and its absolute form resolve alike even when
/// `data` does not exist yet. The path is walked one component at a time:
/// each prefix that exists is canonicalized (symlinks resolved) before the
/// next component is applied, so `..` after a symlink goes to the parent of
/// the symlink's target, as the filesystem does. Below the last existing
/// directory nothing can be a symlink, and the rest is applied as written.
/// For a path that exists, this is its canonical path.
pub(crate) fn resolved(path: &Path) -> Option<PathBuf> {
    use std::path::Component;
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(path)
    };
    let mut base = PathBuf::new();
    for part in absolute.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                base.pop();
            }
            Component::Normal(name) => {
                base.push(name);
                if let Ok(found) = std::fs::canonicalize(&base) {
                    base = found;
                }
            }
            root => base.push(root),
        }
    }
    Some(base)
}

fn lock_of(c: &Mutex<()>) -> std::sync::MutexGuard<'_, ()> {
    c.lock().unwrap_or_else(|e| e.into_inner())
}

/// RFC 4648 base32 without padding.
pub(crate) fn base32_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::with_capacity((bytes.len() * 8).div_ceil(5));
    let (mut bits, mut have) = (0u32, 0u32);
    for &b in bytes {
        bits = (bits << 8) | u32::from(b);
        have += 8;
        while have >= 5 {
            have -= 5;
            out.push(ALPHABET[((bits >> have) & 0x1f) as usize] as char);
        }
        bits &= (1 << have) - 1;
    }
    if have > 0 {
        out.push(ALPHABET[((bits << (5 - have)) & 0x1f) as usize] as char);
    }
    out
}

/// The `otpauth://` URI for `name` and the base32 `secret`.
fn otpauth_uri(name: &str, secret: &str) -> String {
    format!(
        "otpauth://totp/{ISSUER}:{name}?secret={secret}&issuer={ISSUER}&algorithm=SHA1&digits={CODE_DIGITS}&period={STEP_SECS}"
    )
}

/// The steps a code is checked at: the one `now` is in, and one either side.
fn candidate_steps(now: u64) -> [u64; 3] {
    let step = now / STEP_SECS;
    [step.saturating_sub(1), step, step + 1]
}

/// The step `code` is the code of, among the candidates, if any. All three are
/// computed and compared in constant time, none skipped; when more than one
/// matches (one chance in a million), the latest wins, which can only make the
/// code harder to use again.
pub(crate) fn matching_step(secret: &str, code: &str, now: u64) -> Option<u64> {
    let mut found: Option<u64> = None;
    for step in candidate_steps(now) {
        let expected = totp::code(secret, step * STEP_SECS);
        let hit = match &expected {
            Some(e) => e.len() == code.len() && bool::from(e.as_bytes().ct_eq(code.as_bytes())),
            None => false,
        };
        if hit {
            found = Some(found.map_or(step, |f| f.max(step)));
        }
    }
    found
}

impl ApproverStore {
    /// A store in `path`, or in memory alone without one.
    pub fn new(path: Option<PathBuf>) -> Self {
        Self {
            path,
            local: Mutex::new(()),
            memory: Mutex::new(Vec::new()),
        }
    }

    /// The file this store uses, if any.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Run `f` on the list with the file locked against other processes and
    /// threads. The list is saved afterwards when `f` returns `Ok(true)`. For
    /// a call whose caller has nothing to say about the save: a read, or the
    /// bookkeeping of a check of a code. The save is counted and listed as
    /// unconfirmed all the same ([`crate::durability`]).
    fn with_list<R>(
        &self,
        f: impl FnOnce(&mut Vec<StoredApprover>) -> Result<(R, bool), R>,
    ) -> io::Result<R> {
        self.with_list_saved(f).map(|(r, _)| r)
    }

    /// [`with_list`](Self::with_list) with the [`Durability`] of the save
    /// (`Confirmed` when nothing was saved), for the calls that change the
    /// store on someone's request.
    fn with_list_saved<R>(
        &self,
        f: impl FnOnce(&mut Vec<StoredApprover>) -> Result<(R, bool), R>,
    ) -> io::Result<(R, Durability)> {
        let _local = lock_of(&self.local);
        let Some(path) = &self.path else {
            let mut mem = self.memory.lock().unwrap_or_else(|e| e.into_inner());
            return Ok((
                match f(&mut mem) {
                    Ok((r, _)) | Err(r) => r,
                },
                Durability::Confirmed,
            ));
        };
        // The sidecar lock file: the store itself is replaced by a rename, so
        // it cannot be the thing that is locked.
        crate::keys::refuse_aliases(path)?;
        let lock_path = crate::keys::lock_path(path)?;
        if let Some(dir) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            // data-inventory: approvers-file
            std::fs::create_dir_all(dir)?;
        }
        // data-inventory: approvers-lock
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let lock_file = opts.open(&lock_path)?;
        lock_file.lock()?;
        // Released when `lock_file` is dropped, on every path out.
        let mut list = load(path)?;
        match f(&mut list) {
            Ok((r, changed)) => {
                let durability = if changed {
                    save(path, &list)?
                } else {
                    Durability::Confirmed
                };
                Ok((r, durability))
            }
            Err(r) => Ok((r, Durability::Confirmed)),
        }
    }

    /// Is the store readable (or absent)? Startup fails on a file that is
    /// there and is not a valid store, as it does for the key file.
    pub fn check(&self) -> io::Result<()> {
        self.with_list(|_| Err(()))
    }

    /// The approvers: names, dates and whether each is locked. A legacy
    /// failure count is migrated here too (and saved).
    pub fn list(&self) -> io::Result<Vec<ApproverInfo>> {
        self.list_at(unix_now())
    }

    /// [`list`](Self::list) at unix time `now`.
    pub fn list_at(&self, now: u64) -> io::Result<Vec<ApproverInfo>> {
        self.with_list(|list| {
            let changed = list.iter_mut().fold(false, |c, a| a.refresh(now) | c);
            let infos = list
                .iter()
                .map(|a| ApproverInfo {
                    name: a.name.clone(),
                    created_at: a.created_at,
                    locked: a.locked,
                })
                .collect();
            Ok((infos, changed))
        })
    }

    /// The names of the approvers that are locked now.
    pub fn locked_names(&self) -> io::Result<Vec<String>> {
        Ok(self
            .list()?
            .into_iter()
            .filter(|a| a.locked)
            .map(|a| a.name)
            .collect())
    }

    /// Clear the lock and the failure history of `name`: it accepts codes
    /// again and has its full budget of [`MAX_FAILED_CODES`] wrong codes.
    /// `Ok(None)` if there is no such approver; `Ok(Some(was_locked))`
    /// otherwise, with the [`Durability`] of the save. Only the admin UI
    /// (signed in, in the sudo window) and the command line call this: no
    /// admin API route does, which is the point.
    pub fn unlock_saved(&self, name: &str) -> io::Result<(Option<bool>, Durability)> {
        self.with_list_saved(|list| {
            let Some(a) = list.iter_mut().find(|a| a.name == name) else {
                return Err(None);
            };
            let was_locked = a.locked;
            let dirty = was_locked || !a.failed_at.is_empty() || a.failed_codes > 0;
            a.locked = false;
            a.failed_at.clear();
            a.failed_codes = 0;
            Ok((Some(was_locked), dirty))
        })
    }

    /// [`unlock_saved`](Self::unlock_saved) for the tests that do not look at
    /// the durability.
    #[cfg(test)]
    pub fn unlock(&self, name: &str) -> io::Result<Option<bool>> {
        self.unlock_saved(name).map(|(unlocked, _)| unlocked)
    }

    /// How many approvers are enrolled.
    pub fn count(&self) -> io::Result<usize> {
        self.with_list(|list| Err(list.len()))
    }

    /// Enrol `name` with a new secret. The secret and the URI are returned
    /// once, here.
    /// The [`Enrolment`] says whether the save is confirmed on disk.
    pub fn enrol(&self, name: &str, now: DateTime<Utc>) -> Result<Enrolment, EnrolError> {
        self.enrol_up_to(name, now, MAX_APPROVERS)
    }

    /// [`enrol`](Self::enrol) without the limit on how many there are: the
    /// tests of the decisions make an approver for every call, so that no two
    /// of them share a step.
    #[cfg(test)]
    pub fn enrol_unbounded(&self, name: &str, now: DateTime<Utc>) -> Result<Enrolment, EnrolError> {
        self.enrol_up_to(name, now, usize::MAX)
    }

    fn enrol_up_to(
        &self,
        name: &str,
        now: DateTime<Utc>,
        limit: usize,
    ) -> Result<Enrolment, EnrolError> {
        if !valid_name(name) {
            return Err(EnrolError::InvalidName);
        }
        let mut raw = Zeroizing::new([0u8; SECRET_BYTES]);
        getrandom::fill(&mut *raw).map_err(|_| EnrolError::Unavailable)?;
        let secret = Zeroizing::new(base32_encode(&*raw));
        let (result, durability) = self
            .with_list_saved(|list| {
                if list.iter().any(|a| a.name.eq_ignore_ascii_case(name)) {
                    return Err(Err(EnrolError::Exists));
                }
                if list.len() >= limit {
                    return Err(Err(EnrolError::Full));
                }
                list.push(StoredApprover {
                    name: name.to_string(),
                    secret: secret.clone(),
                    created_at: now,
                    last_step: None,
                    failed_at: Vec::new(),
                    locked: false,
                    failed_codes: 0,
                });
                Ok((Ok(()), true))
            })
            .map_err(|_| EnrolError::Unavailable)?;
        result?;
        Ok(Enrolment {
            name: name.to_string(),
            uri: Zeroizing::new(otpauth_uri(name, &secret)),
            secret,
            durability,
        })
    }

    /// Remove `name`. `Ok(false)` if there is no such approver. With the
    /// [`Durability`] of the save.
    pub fn remove_saved(&self, name: &str) -> io::Result<(bool, Durability)> {
        self.with_list_saved(|list| {
            let before = list.len();
            list.retain(|a| a.name != name);
            let removed = list.len() != before;
            Ok((removed, removed))
        })
    }

    /// [`remove_saved`](Self::remove_saved) for the tests that do not look at
    /// the durability.
    #[cfg(test)]
    pub fn remove(&self, name: &str) -> io::Result<bool> {
        self.remove_saved(name).map(|(removed, _)| removed)
    }

    /// Check `code` for the approver `name` at unix time `now`, and use it up.
    ///
    /// Fails closed: with no store, no such approver, a code that is not six
    /// digits, a code that is wrong, outside the three steps, or at or before
    /// the step of the last accepted one, nothing is accepted. A code is
    /// accepted only after the step that used it has been written to the
    /// store; if that cannot be done, it is not accepted.
    ///
    /// Every code that is not accepted counts against the approver: its time
    /// is written down before the answer is given. At [`MAX_FAILED_CODES`]
    /// within [`FAILURE_WINDOW_SECS`] the approver is locked
    /// ([`VerifyError::JustLocked`] once, then [`VerifyError::Locked`]), and
    /// stays locked. A correct code does not clear the count.
    pub fn verify(&self, name: &str, code: &str, now: u64) -> Result<(), VerifyError> {
        // The same work whether or not the approver exists, so that the time
        // taken does not say.
        const DUMMY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let shaped = valid_code_shape(code);
        let outcome = self
            .with_list(|list| {
                let found = list.iter_mut().find(|a| a.name == name);
                let secret = found.as_ref().map_or(DUMMY, |a| a.secret.as_str());
                let step = matching_step(secret, code, now);
                let Some(approver) = found else {
                    return Err(Err(VerifyError::Invalid));
                };
                let mut changed = approver.refresh(now);
                if approver.locked {
                    return Ok((Err(VerifyError::Locked), changed));
                }
                let refused = match step.filter(|_| shaped) {
                    None => VerifyError::Invalid,
                    Some(step) if approver.last_step.is_some_and(|last| step <= last) => {
                        VerifyError::Replay
                    }
                    Some(step) => {
                        approver.last_step = Some(step);
                        changed = true;
                        return Ok((Ok(()), changed));
                    }
                };
                approver.failed_at.push(now);
                approver.refresh(now);
                let refused = if approver.locked {
                    VerifyError::JustLocked
                } else {
                    refused
                };
                // The time is saved with the refusal.
                Ok((Err(refused), true))
            })
            .map_err(|_| VerifyError::Unavailable)?;
        outcome
    }
}

// ── The file ──────────────────────────────────────────────────────────────────

/// Read a file that holds secrets. On Unix the opened file must not grant any
/// access to group or other (`mode & 0o077 == 0`): a restored copy with mode
/// 0644 would otherwise be read, and keep exposing its secrets until the next
/// write. A missing file is `NotFound`; every other failure carries a message
/// naming the file (and, for the mode, the chmod that fixes it), never its
/// contents.
pub(crate) fn read_private(path: &Path, what: &str) -> io::Result<Vec<u8>> {
    use std::io::Read;
    let cannot = |e: io::Error| {
        // Only the kind is shown (no operating system detail), except for
        // "not a regular file", which is worded for the reader.
        let why = if e.kind() == io::ErrorKind::InvalidData {
            e.to_string()
        } else {
            e.kind().to_string()
        };
        io::Error::new(
            e.kind(),
            format!("{what} {}: cannot read: {why}", path.display()),
        )
    };
    let mut file = crate::keys::open_regular(path).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            e
        } else {
            cannot(e)
        }
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = file.metadata().map_err(cannot)?.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{what} {}: mode {mode:03o} lets other users read it, refusing to use it. Run: chmod 600 {}",
                    path.display(),
                    path.display()
                ),
            ));
        }
    }
    let mut raw = Vec::new();
    file.read_to_end(&mut raw).map_err(cannot)?;
    Ok(raw)
}

/// Read the store. A file that is not there is an empty store; any other
/// failure, or a file that is not valid, is an error (the store is never
/// treated as empty because it could not be read).
fn load(path: &Path) -> io::Result<Vec<StoredApprover>> {
    let raw = match read_private(path, "approver file") {
        Ok(raw) => raw,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let raw = Zeroizing::new(raw);
    let list: Vec<StoredApprover> = crate::api::strict_json::parse_strict(&raw)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("approver file: {e}")))?;
    if list.len() > MAX_APPROVERS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "approver file: more approvers than the store allows",
        ));
    }
    for (i, a) in list.iter().enumerate() {
        if list[..i]
            .iter()
            .any(|b| b.name.eq_ignore_ascii_case(&a.name))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "approver file: two entries have the same name",
            ));
        }
        if !valid_name(&a.name) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "approver file: an entry has an invalid name",
            ));
        }
        if totp::code(&a.secret, 0).is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "approver file: an entry has an invalid secret",
            ));
        }
    }
    Ok(list)
}

/// Write the store atomically, mode 0600.
fn save(path: &Path, list: &[StoredApprover]) -> io::Result<Durability> {
    let json = Zeroizing::new(
        serde_json::to_string_pretty(list)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
    );
    // data-inventory: approvers-file
    crate::keys::write_atomic(Store::Approvers, path, json.as_bytes())
}

/// A code of the right shape that is not the code of any step near `now` (two
/// either side, to cover a step that turns while a test runs), so it can never
/// be accepted and never collides by chance. Tests only.
#[cfg(test)]
pub fn wrong_code_for(secret: &str, now: u64) -> String {
    let step = now / STEP_SECS;
    let live: Vec<String> = (step.saturating_sub(2)..=step + 2)
        .filter_map(|s| totp::code(secret, s * STEP_SECS))
        .map(|c| c.to_string())
        .collect();
    (0..1_000_000u32)
        .map(|n| format!("{n:06}"))
        .find(|c| !live.contains(c))
        .expect("a million codes, five live")
}

/// Seconds since the epoch.
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

// ── The command line ──────────────────────────────────────────────────────────

/// `ferrowarden approver add NAME | list | remove NAME | unlock NAME`: manage the store
/// from inside the container (`docker compose exec`), which takes more than
/// the admin key. Returns the exit code.
///
/// `add` prints the `otpauth://` URI on stdout, once, and nothing else there,
/// so that it can be read or redirected; messages go to stderr. `list` prints
/// one name and date per line. No secret is printed except by `add`.
pub fn run_cli(args: &[String]) -> i32 {
    let config = match crate::config::Config::load_for_healthcheck() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ferrowarden approver: cannot load the configuration: {e}");
            return 1;
        }
    };
    let path = store_path(
        config.approvers_file.as_deref(),
        config.keys_file.as_deref(),
    );
    if let Err(e) = config.check_store_paths(Some(crate::config::Store::Approvers)) {
        eprintln!("ferrowarden approver: {e}");
        return 1;
    }
    run_cli_at(args, path, &mut std::io::stdout(), &mut std::io::stderr())
}

/// [`run_cli`] with the store's path and the output streams given.
pub fn run_cli_at(
    args: &[String],
    path: Option<PathBuf>,
    out: &mut dyn io::Write,
    err: &mut dyn io::Write,
) -> i32 {
    let usage = "usage: ferrowarden approver add NAME | list | remove NAME | unlock NAME";
    let Some(path) = path else {
        let _ = writeln!(
            err,
            "ferrowarden approver: no approver store: set approvers_file (FERROWARDEN_APPROVERS_FILE) or keys_file"
        );
        return 1;
    };
    let store = ApproverStore::new(Some(path));
    let rest: Vec<&str> = args.iter().map(String::as_str).collect();
    match rest.as_slice() {
        ["add", name] => match store.enrol(name, Utc::now()) {
            Ok(enrolment) => {
                let shown = writeln!(out, "{}", *enrolment.uri).and_then(|()| out.flush());
                warn_unconfirmed(enrolment.durability, err);
                if shown.is_err() {
                    let _ = writeln!(
                        err,
                        "ferrowarden approver: {name} was enrolled but its link could not be written. Remove it (approver remove {name}) before enrolling again."
                    );
                    return 1;
                }
                let _ = writeln!(
                    err,
                    "Enrolled {name}. The line above is shown once: add it to an authenticator app (SHA-1, 6 digits, 30 seconds)."
                );
                0
            }
            Err(e) => {
                let _ = writeln!(err, "ferrowarden approver: {}", e.message());
                1
            }
        },
        ["list"] => match store.list() {
            Ok(list) => {
                for a in list {
                    let _ = writeln!(
                        out,
                        "{}\t{}{}",
                        a.name,
                        a.created_at.format("%Y-%m-%d %H:%M UTC"),
                        if a.locked { "\tlocked" } else { "" }
                    );
                }
                0
            }
            Err(e) => {
                let _ = writeln!(
                    err,
                    "ferrowarden approver: cannot read the store: {}",
                    e.kind()
                );
                1
            }
        },
        ["remove", name] => match store.remove_saved(name) {
            Ok((true, durability)) => {
                let _ = writeln!(err, "Removed {name}.");
                warn_unconfirmed(durability, err);
                0
            }
            Ok((false, _)) => {
                let _ = writeln!(err, "ferrowarden approver: there is no approver {name}");
                1
            }
            Err(e) => {
                let _ = writeln!(
                    err,
                    "ferrowarden approver: cannot update the store: {}",
                    e.kind()
                );
                1
            }
        },
        ["unlock", name] => match store.unlock_saved(name) {
            Ok((Some(true), durability)) => {
                let _ = writeln!(
                    err,
                    "Unlocked {name}: its wrong-code count is cleared. The server picks this up at once."
                );
                warn_unconfirmed(durability, err);
                0
            }
            Ok((Some(false), durability)) => {
                let _ = writeln!(
                    err,
                    "{name} was not locked: its wrong-code count is cleared anyway."
                );
                warn_unconfirmed(durability, err);
                0
            }
            Ok((None, _)) => {
                let _ = writeln!(err, "ferrowarden approver: there is no approver {name}");
                1
            }
            Err(e) => {
                let _ = writeln!(
                    err,
                    "ferrowarden approver: cannot update the store: {}",
                    e.kind()
                );
                1
            }
        },
        _ => {
            let _ = writeln!(err, "{usage}");
            2
        }
    }
}

/// Tell the person at the command line that a change is made but not
/// confirmed on disk.
fn warn_unconfirmed(durability: Durability, err: &mut dyn io::Write) {
    if durability.is_uncertain() {
        let _ = writeln!(
            err,
            "ferrowarden approver: the store is written, but its directory could not be synced: after a power failure the previous store may come back. Check the disk, and check this change is still there after the restart."
        );
    }
}

#[cfg(test)]
mod tests;
