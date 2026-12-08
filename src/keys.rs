//! Persistent agent key store.
//!
//! Agent tokens are **never** stored in plaintext — only their hashes are
//! written to disk or held in the runtime HashMap. The plaintext token is
//! returned once at creation time and never stored after that.
//!
//! # File format
//!
//! A JSON array written atomically (write to a fresh temporary file, rename):
//! ```json
//! [
//!   {
//!     "id": "uuid",
//!     "name": "homelab-claude",
//!     "token_hash": "sha384:<96 lowercase hex digits>",
//!     "created_at": "2026-11-21T01:00:00Z",
//!     "credentials": ["uptime_*"],
//!     "methods": ["GET"],
//!     "approval": []
//!   }
//! ]
//! ```
//!
//! `credentials` and `methods` are the key's policy (see [`crate::policy`])
//! and are required in every entry. An entry without them was written by
//! release 0.1.0, which is no longer supported: loading the key file fails,
//! naming the entry, so the operator revokes it (removes the entry) and
//! creates a new key. `null` is rejected too, so startup fails rather than
//! guessing what was meant.
//!
//! `approval` (credential patterns that need a human's approval for this key,
//! docs/approvals.md) is the one optional list: entries written before
//! approvals existed lack it and load as `[]`, which only means "no extra
//! requirement". `null` is rejected like every other policy value.
//!
//! `token_hash` names its algorithm ([`crate::digest::Tagged`]). New keys get
//! SHA-384. A bare 64-digit hex value is the SHA-256 that releases up to 0.3.x
//! wrote: it still authenticates, and is written back as `sha256:<hex>` the
//! next time the file is saved. It cannot become SHA-384 without the token, so
//! such a key keeps SHA-256 until it is replaced (startup logs how many there
//! are). Any other value fails startup, naming the entry.
//!
//! # Key rotation
//!
//! Done entirely via the admin API — no container access required:
//!   1. `POST /v1/admin/keys`  → new token (shown once), configure the agent
//!   2. `DELETE /v1/admin/keys/{old_id}` → old key revoked immediately

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::io;
use std::path::Path;

use crate::digest::{Algorithm, Tagged};
use crate::durability::{Durability, Store};
use crate::policy::{self, KeyPolicy};

/// One entry in the on-disk key file.
#[derive(Debug, Clone, Serialize)]
pub struct StoredKey {
    pub id: String,
    pub name: String,
    /// The hash of the plaintext token, `<algorithm>:<hex>`.
    pub token_hash: String,
    pub created_at: DateTime<Utc>,
    /// Credential name patterns.
    pub credentials: Vec<String>,
    /// Allowed HTTP methods.
    pub methods: Vec<String>,
    /// Credential patterns that need approval for this key. Absent in
    /// entries written before approvals existed: `[]`.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "policy::stored_approval"
    )]
    pub approval: Option<Vec<String>>,
    /// Credential name patterns this key may create in the managed
    /// collection. Absent in entries written before creating existed: `[]`.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "policy::stored_create"
    )]
    pub create: Option<Vec<String>>,
    /// Credential name patterns this key may rotate in the managed
    /// collection. Absent in entries written before rotating existed: `[]`.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "policy::stored_rotate"
    )]
    pub rotate: Option<Vec<String>>,
}

/// An entry as read from the key file. `credentials` and `methods` are
/// optional here only so that a missing one (an entry written by release
/// 0.1.0) can be reported with the entry's name instead of a bare "missing
/// field"; [`load`] turns every entry into a [`StoredKey`] or fails.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawKey {
    id: String,
    name: String,
    token_hash: String,
    created_at: DateTime<Utc>,
    #[serde(default, deserialize_with = "policy::stored_credentials")]
    credentials: Option<Vec<String>>,
    #[serde(default, deserialize_with = "policy::stored_methods")]
    methods: Option<Vec<String>>,
    #[serde(default, deserialize_with = "policy::stored_approval")]
    approval: Option<Vec<String>>,
    #[serde(default, deserialize_with = "policy::stored_create")]
    create: Option<Vec<String>>,
    #[serde(default, deserialize_with = "policy::stored_rotate")]
    rotate: Option<Vec<String>>,
}

impl RawKey {
    fn into_stored(self) -> io::Result<StoredKey> {
        let (Some(credentials), Some(methods)) = (self.credentials, self.methods) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "key file: key {:?} ({:?}) has no policy (`credentials` and `methods`): keys written by release 0.1.0 are no longer supported; revoke it (remove the entry from the key file) and create a new key",
                    self.id, self.name
                ),
            ));
        };
        let Some(token_hash) = Tagged::parse(&self.token_hash, Some(Algorithm::Sha256)) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "key file: key {:?} ({:?}): `token_hash` is not a hash Ferrowarden wrote (`sha384:` or `sha256:` and lowercase hex, or the bare SHA-256 hex of release 0.3.x and earlier); revoke it (remove the entry from the key file) and create a new key",
                    self.id, self.name
                ),
            ));
        };
        Ok(StoredKey {
            id: self.id,
            name: self.name,
            token_hash: token_hash.to_string(),
            created_at: self.created_at,
            credentials,
            methods,
            approval: self.approval,
            create: self.create,
            rotate: self.rotate,
        })
    }
}

impl StoredKey {
    /// An entry with an explicit policy.
    pub fn new(
        id: String,
        name: String,
        token_hash: String,
        created_at: DateTime<Utc>,
        policy: &KeyPolicy,
    ) -> Self {
        Self {
            id,
            name,
            token_hash,
            created_at,
            credentials: policy.credentials.clone(),
            methods: policy.methods.clone(),
            approval: Some(policy.approval.clone()),
            create: Some(policy.create.clone()),
            rotate: Some(policy.rotate.clone()),
        }
    }

    /// The policy in effect: the stored one, with an absent `approval`,
    /// `create` or `rotate` (entries written before those existed) as `[]`.
    pub fn policy(&self) -> KeyPolicy {
        KeyPolicy {
            credentials: self.credentials.clone(),
            methods: self.methods.clone(),
            approval: self.approval.clone().unwrap_or_default(),
            create: self.create.clone().unwrap_or_default(),
            rotate: self.rotate.clone().unwrap_or_default(),
        }
    }

    /// Store `policy` explicitly (all five lists).
    pub fn set_policy(&mut self, policy: &KeyPolicy) {
        self.credentials = policy.credentials.clone();
        self.methods = policy.methods.clone();
        self.approval = Some(policy.approval.clone());
        self.create = Some(policy.create.clone());
        self.rotate = Some(policy.rotate.clone());
    }
}

/// The hash a new key stores, and the one a presented token is looked up by
/// first: `sha384:<hex>`. SHA-384 rather than a password hash because the
/// token is not a password: 48 random alphanumeric characters (about 286
/// bits), so guessing one is infeasible whatever the hash costs.
pub fn hash_token(token: &str) -> String {
    Tagged::new(token.as_bytes()).to_string()
}

/// The hash a key made by release 0.3.x or earlier stores for `token`:
/// `sha256:<hex>`. Looked up only when [`hash_token`] finds nothing.
pub fn legacy_hash_token(token: &str) -> String {
    Tagged::of(Algorithm::Sha256, token.as_bytes()).to_string()
}

/// Whether a stored `token_hash` (as [`load`] returns it) is a SHA-256 one.
pub fn is_legacy_hash(token_hash: &str) -> bool {
    token_hash.starts_with("sha256:")
}

/// Load all stored keys from the key file.
/// Returns an empty vec only if the file genuinely does not exist (first run).
/// Any other failure to read it (permissions, an unreachable directory, ...)
/// is an error: treating an unreadable store as empty would start the server
/// without the persisted agent keys.
pub fn load(path: &Path) -> io::Result<Vec<StoredKey>> {
    let raw = match read_regular(path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(io::Error::new(
                e.kind(),
                format!("key file {}: cannot read: {e}", path.display()),
            ));
        }
    };
    parse(&raw)
}

/// The keys in `raw`, the key file's contents, checked as [`load`] checks
/// them.
fn parse(raw: &[u8]) -> io::Result<Vec<StoredKey>> {
    // Same strictness as request bodies: duplicate keys and unknown fields make
    // the file ambiguous, so startup fails closed instead of guessing.
    let raw_keys: Vec<RawKey> = crate::api::strict_json::parse_strict(raw)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("key file: {e}")))?;
    let mut keys = raw_keys
        .into_iter()
        .map(RawKey::into_stored)
        .collect::<io::Result<Vec<StoredKey>>>()?;
    // Policies are validated (and normalised) like API input; an invalid one
    // fails startup instead of being loaded in some guessed form.
    for key in &mut keys {
        let id = key.id.clone();
        let bad = |e: crate::error::FerroError| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("key file: key {id:?}: {e}"),
            )
        };
        key.credentials =
            policy::validate_credentials(std::mem::take(&mut key.credentials)).map_err(bad)?;
        key.methods = policy::validate_methods(std::mem::take(&mut key.methods)).map_err(bad)?;
        if let Some(list) = key.approval.take() {
            key.approval = Some(policy::validate_approval(list).map_err(bad)?);
        }
        if let Some(list) = key.create.take() {
            key.create = Some(policy::validate_create(list).map_err(bad)?);
        }
        if let Some(list) = key.rotate.take() {
            key.rotate = Some(policy::validate_rotate(list).map_err(bad)?);
        }
    }
    Ok(keys)
}

/// Write all keys to disk atomically.
/// Writes to a fresh, randomly named temporary file in the same directory
/// (created exclusively, so an existing entry or symlink is never opened),
/// syncs it, then renames it over the key file. A crash mid-write cannot
/// produce a corrupted key file, and the temporary file never collides with
/// the live store whatever the store is called. It is removed on failure.
/// The [`Durability`] says whether the rename is confirmed on disk
/// ([`write_atomic`]).
pub fn save(path: &Path, keys: &[StoredKey]) -> io::Result<Durability> {
    let json = serde_json::to_string_pretty(keys)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    // data-inventory: agent-keys-file
    write_atomic(Store::AgentKeys, path, json.as_bytes())
}

/// What [`untag_sha256`] found and did.
#[derive(Debug, PartialEq, Eq)]
pub struct Untagged {
    /// Keys in the file.
    pub keys: usize,
    /// Keys made before 0.4.0 (SHA-256).
    pub sha256: usize,
    /// Whether the file was rewritten: only when an entry in it was tagged
    /// `sha256:`.
    pub written: bool,
    /// Whether the key file is confirmed on disk: its directory is synced
    /// whether or not the file was rewritten.
    pub durability: Durability,
}

/// Write the key file at `path` so that release 0.3.x, which compares
/// `token_hash` with a bare SHA-256 hex, authenticates the keys made before
/// 0.4.0 again: their `sha256:` tag is taken off (docs/operations.md, going
/// back to 0.3.x).
///
/// It takes the key file's [`lock`] first, so it refuses to run while
/// Ferrowarden (which holds that lock while it runs) uses the file, and no
/// save of the server can land between its read and its write. The file is
/// read once and checked as at startup, and written by [`save`]'s private
/// writer: every other field is kept, and the new file is owner-only and
/// replaces the old one in one step. `sha384:` entries (keys made by this
/// release) are left as they are: 0.3.x loads them but they never
/// authenticate there. A file with no `sha256:` tag in it is not written,
/// whatever its layout. A missing key file is an error, not an empty store.
pub fn untag_sha256(path: &Path) -> io::Result<Untagged> {
    if !path.try_exists()? {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("key file {}: does not exist", path.display()),
        ));
    }
    let _lock = lock(path)?;
    let raw = read_regular(path).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("key file {}: cannot read: {e}", path.display()),
        )
    })?;
    let mut keys = parse(&raw)?;
    // `parse` reads a bare SHA-256 as `sha256:`, so what the file itself
    // holds is read from the entries as written.
    let tagged = serde_json::from_slice::<Vec<serde_json::Value>>(&raw)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("key file: {e}")))?
        .iter()
        .filter(|entry| {
            entry["token_hash"]
                .as_str()
                .is_some_and(|hash| hash.starts_with("sha256:"))
        })
        .count();
    let mut sha256 = 0;
    for key in &mut keys {
        if let Some(bare) = key.token_hash.strip_prefix("sha256:") {
            key.token_hash = bare.to_string();
            sha256 += 1;
        }
    }
    let written = tagged > 0;
    // A run that writes nothing still syncs the directory, under the lock: an
    // earlier run whose sync failed is confirmed by running it again.
    let durability = if written {
        save(path, &keys)?
    } else {
        confirm_dir_of(path)
    };
    Ok(Untagged {
        keys: keys.len(),
        sha256,
        written,
        durability,
    })
}

/// The lock on a key file: an exclusive advisory lock (`flock`) on
/// `<name>.lock` beside it, as the approver store's lock, released when this is dropped (or the process ends). The
/// server holds it from before it reads the key file until it exits, so a
/// second Ferrowarden, or `keys untag-sha256`, cannot use the same file
/// meanwhile.
#[derive(Debug)]
pub struct KeyFileLock {
    _file: std::fs::File,
}

/// The sidecar lock of the store at `path`: `.lock` added to its name
/// (`agent_keys.json.lock`), in its directory as resolved (symlinks, `..`,
/// a relative path), so every spelling of one file has the same lock. A
/// store is replaced by a rename, so it cannot itself be what is locked. The
/// key file, the approver store and the local accounts all lock this way;
/// [`refuse_aliases`] refuses the names a lock path cannot cover, and startup
/// refuses a configuration in which any of these files is another one
/// ([`crate::config::Config::check_store_paths`]).
pub fn lock_path(path: &Path) -> io::Result<std::path::PathBuf> {
    let mut lock_name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "file has no name"))?
        .to_os_string();
    lock_name.push(".lock");
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let dir = crate::approvers::resolved(dir).unwrap_or_else(|| dir.to_path_buf());
    Ok(dir.join(lock_name))
}

/// Open the store at `path` for reading, only if it is a regular file.
///
/// A plain `File::open` (or `std::fs::read`) on a FIFO with no writer never
/// returns, and the stores read their file while holding a lock, so a FIFO
/// planted at the path would hang every operation on the store with no error.
/// On Linux the file is opened with `O_NONBLOCK`, which makes that open return
/// at once and has no effect on reads of a regular file, and the type is
/// checked on the open handle, so a swap between a check and the open cannot
/// get past it. Anything that is not a regular file is `InvalidData`. A file
/// that is not there is `NotFound`, as `File::open` reports it.
pub(crate) fn open_regular(path: &Path) -> io::Result<std::fs::File> {
    // This only reads: it is listed because the scan of the inventory counts
    // every open with options, and these are the stores it opens.
    // data-inventory: agent-keys-file, approvers-file, ui-accounts-file, ssh-targets-file
    let mut opts = std::fs::File::options();
    opts.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NONBLOCK);
    }
    // Where the flag is not available (`libc` is a Linux-only dependency),
    // the type is checked before the open as well; the check on the handle
    // below stays, and only a swap in between could still block.
    #[cfg(all(unix, not(target_os = "linux")))]
    if !std::fs::metadata(path)?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a regular file (a directory, FIFO, socket or device)",
        ));
    }
    let file = opts.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a regular file (a directory, FIFO, socket or device)",
        ));
    }
    Ok(file)
}

/// The whole of the store at `path`, read through [`open_regular`].
pub(crate) fn read_regular(path: &Path) -> io::Result<Vec<u8>> {
    use std::io::Read;
    let mut raw = Vec::new();
    open_regular(path)?.read_to_end(&mut raw)?;
    Ok(raw)
}

/// Refuse a store at `path` that is a symlink, or (Unix) a file with more
/// than one name (a hard link). A save replaces the file by a rename, which
/// would turn the link into a file of its own and leave two copies that
/// drift apart, each with its own lock. Nothing there yet is fine.
pub fn refuse_aliases(path: &Path) -> io::Result<()> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if meta.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "{} is a symlink: a save would replace the link with a file of its own. Set the path to the file it points to",
                path.display()
            ),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() > 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "{} has {} names (hard links): a save would split them into two files. Remove the other names",
                    path.display(),
                    meta.nlink()
                ),
            ));
        }
    }
    Ok(())
}

/// Take the [`KeyFileLock`] of the key file at `path`, without waiting: if
/// another process holds it, this fails and says so. The lock file is
/// created if missing (owner-only, empty; its directory too) and never
/// removed: it holds nothing, and removing it would let two processes lock
/// two different files.
pub fn lock(path: &Path) -> io::Result<KeyFileLock> {
    refuse_aliases(path)?;
    let lock_path = lock_path(path)?;
    if let Some(dir) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        // data-inventory: agent-keys-lock
        std::fs::create_dir_all(dir)?;
    }

    // data-inventory: agent-keys-lock
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // A symlink planted at the lock's name is refused, not followed.
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(&lock_path).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("key file lock {}: cannot open: {e}", lock_path.display()),
        )
    })?;
    match file.try_lock() {
        Ok(()) => Ok(KeyFileLock { _file: file }),
        Err(std::fs::TryLockError::WouldBlock) => Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            format!(
                "key file {}: another process holds its lock ({}): Ferrowarden is running with this key file; stop it first",
                path.display(),
                lock_path.display()
            ),
        )),
        Err(std::fs::TryLockError::Error(e)) => Err(io::Error::new(
            e.kind(),
            format!("key file lock {}: cannot lock: {e}", lock_path.display()),
        )),
    }
}

/// Sync the directory of the file at `path`, with the directories above it
/// ([`sync_dir_chain`]), when nothing is written: whether a file an earlier
/// run renamed into place is now on disk.
fn confirm_dir_of(path: &Path) -> Durability {
    #[cfg(unix)]
    {
        let dir = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        if let Err((d, e)) = sync_dir_chain(dir) {
            tracing::warn!(
                "{}: the directory {} could not be synced ({e}): after a power failure the previous version may come back",
                path.display(),
                d.display()
            );
            return Durability::Uncertain;
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Durability::Confirmed
}

/// `ferrowarden keys untag-sha256`: [`untag_sha256`] on the configured key
/// file. Run with Ferrowarden stopped, from this release's image
/// (`docker compose run --rm --no-deps ferrowarden keys untag-sha256`).
pub fn run_cli(args: &[String]) -> i32 {
    if args != ["untag-sha256"] {
        // The usage, before reading any configuration.
        return run_cli_at(args, None, &mut io::stdout(), &mut io::stderr());
    }
    let config = match crate::config::Config::load_for_healthcheck() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ferrowarden keys: cannot load the configuration: {e}");
            return 1;
        }
    };
    if let Err(e) = config.check_store_paths(Some(crate::config::Store::Keys)) {
        eprintln!("ferrowarden keys: {e}");
        return 1;
    }
    run_cli_at(
        args,
        config.keys_file.as_deref(),
        &mut io::stdout(),
        &mut io::stderr(),
    )
}

/// [`run_cli`] with the key file's path and the output streams given.
pub fn run_cli_at(
    args: &[String],
    path: Option<&Path>,
    out: &mut dyn io::Write,
    err: &mut dyn io::Write,
) -> i32 {
    let rest: Vec<&str> = args.iter().map(String::as_str).collect();
    if rest != ["untag-sha256"] {
        let _ = writeln!(err, "usage: ferrowarden keys untag-sha256");
        return 2;
    }
    let Some(path) = path else {
        let _ = writeln!(
            err,
            "ferrowarden keys: no key file: keys_file (FERROWARDEN_KEYS_FILE) is not set"
        );
        return 1;
    };
    let result = untag_sha256(path);
    if result.as_ref().is_ok_and(|u| u.durability.is_uncertain()) {
        let _ = writeln!(
            err,
            "ferrowarden keys: the key file's directory could not be synced: after a power failure the previous file may come back. Check the disk, and run this again before starting 0.3.x: a run without this warning has confirmed the file."
        );
    }
    match result {
        Ok(Untagged {
            keys, sha256: 0, ..
        }) => {
            let _ = writeln!(
                out,
                "{keys} key(s), none made before 0.4.0: the key file is unchanged. Keys made by 0.4.0 (sha384:) do not work in 0.3.x."
            );
            0
        }
        Ok(Untagged {
            keys,
            sha256,
            written,
            ..
        }) => {
            let done = if written {
                "took the sha256: tag off"
            } else {
                "the key file already has no sha256: tag on"
            };
            let _ = writeln!(
                out,
                "{keys} key(s); {done} the {sha256} made before 0.4.0, which work in 0.3.x. Keys made by 0.4.0 (sha384:) do not."
            );
            0
        }
        Err(e) => {
            let _ = writeln!(err, "ferrowarden keys: {e}");
            1
        }
    }
}

/// Replace the file at `path` with `data`, atomically: the data goes to a
/// fresh, randomly named, owner-only temporary file next to it (created
/// exclusively, so an existing entry or symlink is never opened), is synced,
/// and is renamed over `path`. Then the directory is synced (Unix), so the
/// rename itself survives a power failure: without it, a change the caller
/// was told is saved (a revoked key, a removed target) could come back at the
/// next start. Shared by the key store, the approver store, the SSH targets
/// store and the reminders' state file ([`crate::reminders`]).
///
/// Once the rename is done the new file is what every reader sees, so the
/// write has happened: a failed directory sync after it is not an error.
/// Returning one would tell the caller nothing changed when the file did, and
/// a caller that then skips its own step (taking a revoked key out of
/// memory) would leave the two disagreeing. The lasting cause, a directory
/// the process cannot open, stops the start instead
/// ([`crate::config::Config::check_store_dirs_syncable`]), so what is left
/// here is a disk that starts failing while the server runs. The save is
/// then [`Durability::Uncertain`]: it is logged, counted
/// (`ferrowarden_store_sync_failures_total{store}`), kept in the status
/// until the next confirmed save of `store`, and returned, so the caller can
/// say so in its answer and its event. On Windows the rename is a journaled
/// metadata change and the result is always [`Durability::Confirmed`].
///
/// `store` is the store being written, from a fixed list: it is only a label.
pub fn write_atomic(store: Store, path: &Path, data: &[u8]) -> io::Result<Durability> {
    // Create parent directories if they don't exist. Each one made here is an
    // entry in its own parent, which has to reach the disk too: the sync after
    // the rename covers every directory up to the filesystem's root
    // ([`sync_dir_chain`]).
    let dir = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => {
            // data-inventory: helper-keys-write-atomic
            std::fs::create_dir_all(parent)?;
            parent
        }
        _ => Path::new("."),
    };
    let file_name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "file has no name"))?;

    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(file_name);
    tmp_name.push(format!(".{}.tmp", uuid::Uuid::new_v4().simple()));
    let tmp = dir.join(tmp_name);

    // data-inventory: helper-keys-write-atomic
    let result = write_private(&tmp, data).and_then(|()| std::fs::rename(&tmp, path));
    if let Err(e) = result {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    // On Windows the rename is a journaled metadata change of NTFS, and a
    // directory cannot be opened as a file to sync it.
    #[cfg(unix)]
    let durability = match sync_dir_chain(dir) {
        Ok(()) => Durability::Confirmed,
        Err((d, e)) => {
            tracing::warn!(
                "{}: saved, but the directory {} could not be synced ({e}): after a power failure the previous version may come back. Give the process read access to it",
                path.display(),
                d.display()
            );
            Durability::Uncertain
        }
    };
    #[cfg(not(unix))]
    let durability = Durability::Confirmed;
    crate::durability::record(store, path, durability);
    Ok(durability)
}

/// Sync `dir` and every directory above it on the same device, deepest
/// first, stopping where the device number changes (a filesystem's mount
/// point; a bind mount of a directory whose parent is on the same device
/// does not stop it). The rename lives in `dir`, and
/// each directory's own entry lives in its parent, so the file is reachable
/// after a power failure only when all of them are on disk. Checking the
/// whole chain on every save, rather than only what this save made, means a
/// directory whose sync failed once (a save then `Uncertain`) is synced again
/// by the next save, and confirmed only then. Directories are synced when
/// nothing in them changed too; that costs little, and saves are rare.
///
/// The error names the directory that failed.
#[cfg(unix)]
pub(crate) fn sync_dir_chain(dir: &Path) -> Result<(), (std::path::PathBuf, io::Error)> {
    walk_dir_chain(dir, true)
}

/// [`sync_dir_chain`] without the syncs: whether each of those directories
/// can be opened for reading, which the start checks before it syncs them
/// ([`crate::config::Config::check_store_dirs_syncable`]).
#[cfg(unix)]
pub(crate) fn open_dir_chain(dir: &Path) -> Result<(), (std::path::PathBuf, io::Error)> {
    walk_dir_chain(dir, false)
}

#[cfg(unix)]
fn walk_dir_chain(dir: &Path, sync: bool) -> Result<(), (std::path::PathBuf, io::Error)> {
    use std::os::unix::fs::MetadataExt;
    let named = |d: &Path| {
        let d = d.to_path_buf();
        move |e| (d, e)
    };
    // A store directory that is not there yet is made by the first save,
    // below its nearest existing ancestor: the chain starts there, so an
    // ancestor that cannot be opened is found before that save.
    // Only a directory that is not there is skipped: any other error (one the
    // process may not search, say) is reported as it is.
    let mut existing = Path::new(".");
    for a in dir.ancestors() {
        let a = if a.as_os_str().is_empty() {
            Path::new(".")
        } else {
            a
        };
        match std::fs::metadata(a) {
            Ok(_) => {
                existing = a;
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err((a.to_path_buf(), e)),
        }
    }
    let mut d = std::fs::canonicalize(existing).map_err(named(existing))?;
    let device = std::fs::metadata(&d).map_err(named(&d))?.dev();
    loop {
        std::fs::File::open(&d)
            .and_then(|f| if sync { f.sync_all() } else { Ok(()) })
            .map_err(named(&d))?;
        let Some(parent) = d.parent() else {
            return Ok(());
        };
        if std::fs::metadata(parent).map_err(named(parent))?.dev() != device {
            return Ok(());
        }
        d = parent.to_path_buf();
    }
}

/// Create a new file readable only by the owner (0600 on Unix), write it and
/// flush it to disk before the rename, so the rename never exposes a partially
/// written file. Fails if anything already exists at `path`.
fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    use std::io::Write;
    // data-inventory: helper-keys-write-atomic
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(data)?;
    f.sync_all()
}

#[cfg(test)]
mod tests;
