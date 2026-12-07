//! Local accounts of the admin UI: a name, a password and an authenticator
//! app, kept in a file of Ferrowarden's own (`ui.local_accounts`, off by
//! default, with either backend).
//!
//! They are **less secure than signing in through the vault**: the vault
//! (Vaultwarden, OpenBao, HashiCorp Vault) has its own lockouts, audit trail
//! and policy, and a stolen copy of this file lets an attacker try passwords
//! offline and, with the TOTP secrets in it, skip the second factor. The
//! feature exists for deployments that have no other way to sign in, and says
//! so on every page it touches.
//!
//! * **The password** is stored as an Argon2id PHC string (m = 64 MiB, t = 3,
//!   p = 1, a random salt). It is checked on a blocking thread, holding the
//!   login gate, with the same work for a name that does not exist (against a
//!   dummy hash of a random password), so the time taken does not say which names exist.
//! * **The second factor** is a TOTP secret (RFC 6238: SHA-1, 6 digits, 30
//!   seconds, 160 random bits), checked with the code the approvers use
//!   ([`crate::approvers`]): the step of the last accepted code is kept and a
//!   code at or before it is refused, also across a restart.
//! * **The store** is a JSON array, mode 0600, written atomically with the
//!   same code, the same file lock (`flock` on a sidecar file) and the same
//!   rules as the approver store, so an account added with the command line
//!   takes effect at once. It is **not encrypted at rest**: the TOTP secrets
//!   have to be usable by the server. The protection is the file mode and the
//!   volume, as for the approvers' secrets.
//!
//! The secrets are held in memory only while a call runs and are wiped when
//! dropped. The types that hold one have no `Debug` (or a redacted one).

use argon2::{
    password_hash::{phc::PasswordHash, PasswordHasher, PasswordVerifier},
    Algorithm, Argon2, Params, Version,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::io::{self, BufRead};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use zeroize::Zeroizing;

use crate::approvers::{base32_encode, matching_step, valid_code_shape};
use crate::durability::{Durability, Store};
use crate::ui::kv_login::valid_username;

/// Argon2id memory in KiB (64 MiB), iterations and lanes.
const ARGON2_MEMORY_KIB: u32 = 64 * 1024;
const ARGON2_ITERATIONS: u32 = 3;
const ARGON2_LANES: u32 = 1;

/// The shortest password `ui-account add` takes, in characters.
pub const MIN_PASSWORD_CHARS: usize = 12;
/// The longest password, in bytes: a bound on what is hashed, not a policy.
pub const MAX_PASSWORD_BYTES: usize = 1024;
/// The most accounts one store holds.
pub const MAX_ACCOUNTS: usize = 32;
/// Bytes of a TOTP secret: 160 bits.
const SECRET_BYTES: usize = 20;
/// The issuer shown in an authenticator app (not the approvers' one, so the
/// two kinds of entry cannot be mixed up).
pub const ISSUER: &str = "Ferrowarden-UI";
/// The file name used next to the approver store.
pub const DEFAULT_FILE_NAME: &str = "ui_accounts.json";

/// A hash of a random throwaway password, with the parameters above, made
/// once per process. A name that is not in the store is checked against it,
/// so that the work is the same. Nothing about it is written in the source.
fn dummy_hash() -> &'static str {
    static HASH: OnceLock<Zeroizing<String>> = OnceLock::new();
    HASH.get_or_init(|| {
        let mut raw = Zeroizing::new([0u8; 24]);
        if getrandom::fill(&mut *raw).is_err() {
            return Zeroizing::new(String::new());
        }
        let password = Zeroizing::new(base32_encode(&*raw));
        hash_password(&password).unwrap_or_default()
    })
    .as_str()
}

/// A random TOTP secret, made once per process, that a code for a name not in
/// the store is checked against, so that the work is the same.
fn dummy_secret() -> &'static str {
    static SECRET: OnceLock<Zeroizing<String>> = OnceLock::new();
    SECRET
        .get_or_init(|| {
            let mut raw = Zeroizing::new([0u8; SECRET_BYTES]);
            if getrandom::fill(&mut *raw).is_err() {
                return Zeroizing::new(String::new());
            }
            Zeroizing::new(base32_encode(&*raw))
        })
        .as_str()
}

/// The store's file: the setting if there is one, else `ui_accounts.json` in
/// the directory of the approver store (which is itself next to the key
/// store), else none.
pub fn store_path(
    local_accounts_file: Option<&Path>,
    approvers_file: Option<&Path>,
    keys_file: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(p) = local_accounts_file {
        return Some(p.to_path_buf());
    }
    let approvers = crate::approvers::store_path(approvers_file, keys_file)?;
    Some(
        approvers
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .join(DEFAULT_FILE_NAME),
    )
}

/// What a caller may see of an account: no secret, no hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AccountInfo {
    pub name: String,
    pub created_at: DateTime<Utc>,
}

/// One entry of the file.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredAccount {
    name: String,
    /// The Argon2id PHC string.
    password_hash: Zeroizing<String>,
    /// The TOTP secret, base32.
    secret: Zeroizing<String>,
    created_at: DateTime<Utc>,
    /// The step (seconds since the epoch / 30) of the last code accepted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_step: Option<u64>,
}

impl std::fmt::Debug for StoredAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredAccount")
            .field("name", &self.name)
            .field("password_hash", &"<redacted>")
            .field("secret", &"<redacted>")
            .field("created_at", &self.created_at)
            .field("last_step", &self.last_step)
            .finish()
    }
}

/// What adding an account returns, once: the `otpauth://` URI (with the
/// secret) for an authenticator app. No `Debug`.
pub struct Enrolment {
    pub uri: Zeroizing<String>,
    /// Whether the account store's save is confirmed on disk.
    pub durability: Durability,
}

/// Why an account could not be added.
#[derive(Debug, PartialEq, Eq)]
pub enum AddError {
    /// Not a name a local account can have ([`valid_username`]).
    InvalidName,
    /// The password is shorter than [`MIN_PASSWORD_CHARS`] (or too long).
    BadPassword,
    /// An account of that name exists (names differing only in case count).
    Exists,
    /// The store is full ([`MAX_ACCOUNTS`]).
    Full,
    /// No store is configured, or it could not be read or written.
    Unavailable,
}

impl AddError {
    pub fn message(&self) -> &'static str {
        match self {
            AddError::InvalidName => {
                "an account name is 1 to 64 letters, digits, '.', '_', '@' or '-'"
            }
            AddError::BadPassword => {
                "the password must be at least 12 characters (and at most 1024 bytes)"
            }
            AddError::Exists => "an account with that name exists already",
            AddError::Full => "there are as many accounts as the store holds",
            AddError::Unavailable => {
                "the account store is not available (check ui.local_accounts_file and the volume)"
            }
        }
    }
}

/// Why a code was not accepted. The caller says one thing for both of the
/// first two.
#[derive(Debug, PartialEq, Eq)]
pub enum CodeError {
    /// No such account, not a code, or the wrong one.
    Invalid,
    /// A code at or before the last accepted step.
    Replay,
    /// The store could not be read or written. Nothing was accepted.
    Unavailable,
}

/// The account store: the file, and a lock for this process.
pub struct LocalAccounts {
    path: Option<PathBuf>,
    /// Serialises this process's use of the file.
    local: Mutex<()>,
    /// Used when there is no file (tests, a deployment without a data
    /// volume): accounts then last until the next start.
    memory: Mutex<Vec<StoredAccount>>,
}

impl std::fmt::Debug for LocalAccounts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalAccounts")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

fn lock_of(c: &Mutex<()>) -> std::sync::MutexGuard<'_, ()> {
    c.lock().unwrap_or_else(|e| e.into_inner())
}

fn hasher() -> Option<Argon2<'static>> {
    let params = Params::new(ARGON2_MEMORY_KIB, ARGON2_ITERATIONS, ARGON2_LANES, None).ok()?;
    Some(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

/// Hash `password` with a fresh random salt: the PHC string.
fn hash_password(password: &str) -> Option<Zeroizing<String>> {
    let hash = hasher()?.hash_password(password.as_bytes()).ok()?;
    Some(Zeroizing::new(hash.to_string()))
}

/// Does `password` match the PHC string `hash`? A hash that cannot be parsed
/// or whose parameters are not ours matches nothing.
fn password_matches(password: &str, hash: &str) -> bool {
    let Some(argon2) = hasher() else {
        return false;
    };
    let Ok(parsed) = PasswordHash::new(hash) else {
        return false;
    };
    argon2.verify_password(password.as_bytes(), &parsed).is_ok()
}

/// Is `hash` an Argon2id hash with exactly our parameters? Checked when the
/// file is read, so a file cannot make a sign-in allocate more than 64 MiB.
fn hash_is_ours(hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(hash) else {
        return false;
    };
    parsed.algorithm.as_str() == "argon2id"
        && parsed.version == Some(0x13)
        && parsed.params.get_decimal("m") == Some(ARGON2_MEMORY_KIB)
        && parsed.params.get_decimal("t") == Some(ARGON2_ITERATIONS)
        && parsed.params.get_decimal("p") == Some(ARGON2_LANES)
        && parsed.salt.is_some()
        && parsed.hash.is_some()
}

/// The `otpauth://` URI for `name` and the base32 `secret`.
fn otpauth_uri(name: &str, secret: &str) -> String {
    format!(
        "otpauth://totp/{ISSUER}:{name}?secret={secret}&issuer={ISSUER}&algorithm=SHA1&digits=6&period=30"
    )
}

impl LocalAccounts {
    /// A store in `path`, or in memory alone without one.
    pub fn new(path: Option<PathBuf>) -> Self {
        Self {
            path,
            local: Mutex::new(()),
            memory: Mutex::new(Vec::new()),
        }
    }

    /// Run `f` on the list with the file locked against other processes and
    /// threads. The list is saved afterwards when `f` returns `Ok(true)`.
    /// Mirrors the approver store. For a call whose caller has nothing to say
    /// about the save; the save is counted and listed as unconfirmed all the
    /// same ([`crate::durability`]).
    fn with_list<R>(
        &self,
        f: impl FnOnce(&mut Vec<StoredAccount>) -> Result<(R, bool), R>,
    ) -> io::Result<R> {
        self.with_list_saved(f).map(|(r, _)| r)
    }

    /// [`with_list`](Self::with_list) with the [`Durability`] of the save
    /// (`Confirmed` when nothing was saved).
    fn with_list_saved<R>(
        &self,
        f: impl FnOnce(&mut Vec<StoredAccount>) -> Result<(R, bool), R>,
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
            // data-inventory: ui-accounts-file
            std::fs::create_dir_all(dir)?;
        }
        // data-inventory: ui-accounts-lock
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
    /// there and is not a valid store.
    pub fn check(&self) -> io::Result<()> {
        self.with_list(|_| Err(()))
    }

    /// The accounts: names and dates.
    pub fn list(&self) -> io::Result<Vec<AccountInfo>> {
        self.with_list(|list| {
            Err(list
                .iter()
                .map(|a| AccountInfo {
                    name: a.name.clone(),
                    created_at: a.created_at,
                })
                .collect())
        })
    }

    /// How many accounts there are.
    pub fn count(&self) -> io::Result<usize> {
        self.with_list(|list| Err(list.len()))
    }

    /// Add `name` with `password` and a new TOTP secret. The URI of the
    /// secret is returned once, here. Hashing takes a moment and a lot of
    /// memory: call it off the async workers.
    pub fn add(
        &self,
        name: &str,
        password: &str,
        now: DateTime<Utc>,
    ) -> Result<Enrolment, AddError> {
        if !valid_username(name) {
            return Err(AddError::InvalidName);
        }
        if password.chars().count() < MIN_PASSWORD_CHARS || password.len() > MAX_PASSWORD_BYTES {
            return Err(AddError::BadPassword);
        }
        let mut raw = Zeroizing::new([0u8; SECRET_BYTES]);
        getrandom::fill(&mut *raw).map_err(|_| AddError::Unavailable)?;
        let secret = Zeroizing::new(base32_encode(&*raw));
        // Before the lock: the file is not held for the length of a hash.
        let hash = hash_password(password).ok_or(AddError::Unavailable)?;
        let (result, durability) = self
            .with_list_saved(|list| {
                if list.iter().any(|a| a.name.eq_ignore_ascii_case(name)) {
                    return Err(Err(AddError::Exists));
                }
                if list.len() >= MAX_ACCOUNTS {
                    return Err(Err(AddError::Full));
                }
                list.push(StoredAccount {
                    name: name.to_string(),
                    password_hash: hash.clone(),
                    secret: secret.clone(),
                    created_at: now,
                    last_step: None,
                });
                Ok((Ok(()), true))
            })
            .map_err(|_| AddError::Unavailable)?;
        result?;
        Ok(Enrolment {
            uri: Zeroizing::new(otpauth_uri(name, &secret)),
            durability,
        })
    }

    /// Remove `name`. `Ok(false)` if there is no such account. With the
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

    /// Does the password match the account `name`? The same work whether or
    /// not the account exists: a name that is not in the store is checked
    /// against the dummy hash, and the answer is `false`. `Err` when the store
    /// cannot be read; nothing is accepted then.
    ///
    /// Slow (one Argon2id): call it on a blocking thread, never under a lock
    /// of this store.
    pub fn check_password(&self, name: &str, password: &str) -> io::Result<bool> {
        let found: Option<Zeroizing<String>> = self.with_list(|list| {
            Err(list
                .iter()
                .find(|a| a.name == name)
                .map(|a| a.password_hash.clone()))
        })?;
        let too_long = password.len() > MAX_PASSWORD_BYTES;
        let matched = match &found {
            Some(hash) => password_matches(password, hash),
            None => {
                let _ = password_matches(password, dummy_hash());
                false
            }
        };
        Ok(found.is_some() && matched && !too_long)
    }

    /// Check `code` for the account `name` at unix time `now`, and use it up:
    /// the approvers' rules (the step before, this one and the next, compared
    /// in constant time; a code at or before the last accepted step is
    /// refused; accepted only after the step is written to the store).
    pub fn verify_code(&self, name: &str, code: &str, now: u64) -> Result<(), CodeError> {
        let shaped = valid_code_shape(code);
        self.with_list(|list| {
            let found = list.iter_mut().find(|a| a.name == name);
            let secret = found.as_ref().map_or(dummy_secret(), |a| a.secret.as_str());
            let step = matching_step(secret, code, now);
            let (Some(account), Some(step), true) = (found, step, shaped) else {
                return Err(Err(CodeError::Invalid));
            };
            if account.last_step.is_some_and(|last| step <= last) {
                return Err(Err(CodeError::Replay));
            }
            account.last_step = Some(step);
            Ok((Ok(()), true))
        })
        .map_err(|_| CodeError::Unavailable)?
    }
}

/// Run `f` on the store on a blocking thread: the store reads and writes a
/// file under a file lock and hashes with Argon2id, none of which may stall an
/// async worker. `None` only if the task was lost (a panic), which callers
/// treat as the store being unavailable.
pub async fn blocking<T: Send + 'static>(
    store: &std::sync::Arc<LocalAccounts>,
    f: impl FnOnce(&LocalAccounts) -> T + Send + 'static,
) -> Option<T> {
    let store = store.clone();
    tokio::task::spawn_blocking(move || f(&store)).await.ok()
}

// ── The file ──────────────────────────────────────────────────────────────────

/// Read the store. A file that is not there is an empty store; any other
/// failure, or a file that is not valid, is an error (never an empty store).
fn load(path: &Path) -> io::Result<Vec<StoredAccount>> {
    let raw = match crate::approvers::read_private(path, "local accounts file") {
        Ok(raw) => raw,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let raw = Zeroizing::new(raw);
    let list: Vec<StoredAccount> = crate::api::strict_json::parse_strict(&raw).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("local accounts file: {e}"),
        )
    })?;
    let bad = |m: &str| {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("local accounts file: {m}"),
        ))
    };
    if list.len() > MAX_ACCOUNTS {
        return bad("more accounts than the store allows");
    }
    for (i, a) in list.iter().enumerate() {
        if list[..i]
            .iter()
            .any(|b| b.name.eq_ignore_ascii_case(&a.name))
        {
            return bad("two entries have the same name");
        }
        if !valid_username(&a.name) {
            return bad("an entry has an invalid name");
        }
        if crate::vault::totp::code(&a.secret, 0).is_none() {
            return bad("an entry has an invalid secret");
        }
        if !hash_is_ours(&a.password_hash) {
            return bad(
                "an entry has a password hash that is not Argon2id with the expected parameters",
            );
        }
    }
    Ok(list)
}

/// Write the store atomically, mode 0600.
fn save(path: &Path, list: &[StoredAccount]) -> io::Result<Durability> {
    let json = Zeroizing::new(
        serde_json::to_string_pretty(list)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
    );
    // data-inventory: ui-accounts-file
    crate::keys::write_atomic(Store::UiAccounts, path, json.as_bytes())
}

// ── The command line ──────────────────────────────────────────────────────────

/// Read one line (the password) from `input`, without its newline. At most
/// [`MAX_PASSWORD_BYTES`] + 2 bytes are read, so a stream without a newline
/// cannot fill the memory.
fn read_password(input: &mut dyn BufRead) -> io::Result<Zeroizing<String>> {
    use std::io::Read;
    let mut raw = Zeroizing::new(Vec::new());
    input
        .take(MAX_PASSWORD_BYTES as u64 + 2)
        .read_until(b'\n', &mut raw)?;
    if raw.last() == Some(&b'\n') {
        raw.pop();
        if raw.last() == Some(&b'\r') {
            raw.pop();
        }
    }
    let text = String::from_utf8(std::mem::take(&mut *raw))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "not UTF-8"))?;
    Ok(Zeroizing::new(text))
}

/// `ferrowarden ui-account add NAME | list | remove NAME`: manage the local
/// accounts from inside the container (`docker compose exec`). Returns the
/// exit code.
///
/// `add` reads the password from standard input (one line), never from the
/// arguments; it prints the `otpauth://` URI on stdout, once, and nothing else
/// there, and its instructions go to stderr. The store is managed whether or
/// not `ui.local_accounts` is on; a note says when it is off.
pub fn run_cli(args: &[String]) -> i32 {
    let config = match crate::config::Config::load_for_healthcheck() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ferrowarden ui-account: cannot load the configuration: {e}");
            return 1;
        }
    };
    let path = store_path(
        config.ui.local_accounts_file.as_deref(),
        config.approvers_file.as_deref(),
        config.keys_file.as_deref(),
    );
    if let Err(e) = config.check_store_paths(Some(crate::config::Store::LocalAccounts)) {
        eprintln!("ferrowarden ui-account: {e}");
        return 1;
    }
    run_cli_at(
        args,
        path,
        config.ui.local_accounts,
        &mut std::io::stdin().lock(),
        &mut std::io::stdout(),
        &mut std::io::stderr(),
    )
}

/// [`run_cli`] with the store's path, whether local accounts are on, and the
/// streams given.
pub fn run_cli_at(
    args: &[String],
    path: Option<PathBuf>,
    enabled: bool,
    input: &mut dyn BufRead,
    out: &mut dyn io::Write,
    err: &mut dyn io::Write,
) -> i32 {
    let usage = "usage: ferrowarden ui-account add NAME | list | remove NAME  (add reads the password from standard input)";
    let Some(path) = path else {
        let _ = writeln!(
            err,
            "ferrowarden ui-account: no account store: set ui.local_accounts_file (FERROWARDEN_UI__LOCAL_ACCOUNTS_FILE), approvers_file or keys_file"
        );
        return 1;
    };
    let store = LocalAccounts::new(Some(path));
    let rest: Vec<&str> = args.iter().map(String::as_str).collect();
    let note_off = |err: &mut dyn io::Write| {
        if !enabled {
            let _ = writeln!(
                err,
                "Note: local accounts are off (ui.local_accounts = false): the store is managed, but nobody can sign in with it until it is switched on."
            );
        }
    };
    match rest.as_slice() {
        ["add", name] => {
            let password = match read_password(input) {
                Ok(p) => p,
                Err(e) => {
                    let _ = writeln!(
                        err,
                        "ferrowarden ui-account: cannot read the password from standard input: {}",
                        e.kind()
                    );
                    return 1;
                }
            };
            match store.add(name, &password, Utc::now()) {
                Ok(enrolment) => {
                    drop(password);
                    warn_unconfirmed(enrolment.durability, err);
                    let shown = writeln!(out, "{}", *enrolment.uri).and_then(|()| out.flush());
                    if shown.is_err() {
                        let _ = writeln!(
                            err,
                            "ferrowarden ui-account: {name} was added but its link could not be written. Remove it (ui-account remove {name}) before adding it again."
                        );
                        return 1;
                    }
                    let _ = writeln!(
                        err,
                        "Added {name}. The line above is shown once: add it to an authenticator app (SHA-1, 6 digits, 30 seconds). Signing in needs the name, the password and a code."
                    );
                    note_off(err);
                    0
                }
                Err(e) => {
                    let _ = writeln!(err, "ferrowarden ui-account: {}", e.message());
                    1
                }
            }
        }
        ["list"] => match store.list() {
            Ok(list) => {
                for a in list {
                    let _ = writeln!(
                        out,
                        "{}\t{}",
                        a.name,
                        a.created_at.format("%Y-%m-%d %H:%M UTC")
                    );
                }
                note_off(err);
                0
            }
            Err(e) => {
                let _ = writeln!(
                    err,
                    "ferrowarden ui-account: cannot read the store: {}",
                    e.kind()
                );
                1
            }
        },
        ["remove", name] => match store.remove_saved(name) {
            Ok((true, durability)) => {
                let _ = writeln!(err, "Removed {name}.");
                warn_unconfirmed(durability, err);
                note_off(err);
                0
            }
            Ok((false, _)) => {
                let _ = writeln!(err, "ferrowarden ui-account: there is no account {name}");
                1
            }
            Err(e) => {
                let _ = writeln!(
                    err,
                    "ferrowarden ui-account: cannot update the store: {}",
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
            "ferrowarden ui-account: the store is written, but its directory could not be synced: after a power failure the previous store may come back. Check the disk, and check this change is still there after the restart."
        );
    }
}

#[cfg(test)]
mod tests;
