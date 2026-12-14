//! The paths `POST /v1/ssh/write-file` has put secrets in (#18, part b;
//! docs/design/ssh-v0.5.0.md, "As built (#18, part b)").
//!
//! A file `write-file` writes holds a secret, so nothing may read it back
//! afterwards: not a command of an agent, and not the run user of any target
//! on that host. Both layers of protection already exist for the operator's
//! `protected_paths` (the argument check of [`super::rules`] and the wrapper's
//! check on the host that the run user cannot open the file, #98); this store
//! is what makes a written path one of them.
//!
//! **The key is the host**, not the target: a read target and a write target
//! of one host share the host's files, and it is the read target that must
//! not read what the write target's run user was handed. A record also keeps
//! the target that wrote, the **names** of the credentials the template used
//! (never a value, and never the template), and when, so that scrubbing a
//! written value from a later run's output (part c) can find what to look for.
//!
//! * **It is written before the install request is sent** (write-ahead), after
//!   the approval and every recheck. A request that is refused by the host, or
//!   whose outcome is not known, leaves its path recorded: over-protection is
//!   the safe side.
//! * **Nothing here removes a path.** An operator who no longer wants one
//!   protected edits the file with Ferrowarden stopped. (Deleting a target does
//!   not touch it either: the host's files are still there.)
//! * **It is kept in `ssh_written.json`** beside `keys_file` (or at
//!   `ssh.written_file`), written atomically with mode 0600 under a `flock` on
//!   a sidecar file and read again for every use, as the targets file is; in
//!   memory only without a place for the file. It holds paths and credential
//!   names, never a value.
//! * **At most [`MAX_WRITTEN_PER_HOST`] paths per host.** A write to a new path
//!   past that is refused before anyone is asked; a path already there can
//!   always be written again. With the target's own protected paths
//!   ([`super::rules::paths::MAX_PATTERNS`]) the list a request sends stays
//!   within what the wire format allows ([`super::frame::MAX_PROTECTED`]).

use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::durability::{Durability, Store};

/// The most paths one host has recorded.
pub const MAX_WRITTEN_PER_HOST: usize = 512;
/// The most records the file holds, whatever the hosts: a bound on what a
/// read costs, not a limit anyone is expected to reach.
const MAX_RECORDS: usize = 64 * 1024;
/// The most credential names kept for one path.
pub const MAX_CREDENTIALS: usize = 64;
/// The default file name, beside the key file.
pub const DEFAULT_FILE_NAME: &str = "ssh_written.json";
/// The most store calls at once and the wait for a place (see
/// [`WrittenStore::blocking`]).
const MAX_CALLS: usize = 8;
const CALL_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// The store's file: the setting if there is one, else `ssh_written.json` in
/// the directory of the agent key store, else none.
pub fn store_path(written_file: Option<&Path>, keys_file: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = written_file {
        return Some(p.to_path_buf());
    }
    let keys = keys_file?;
    Some(
        keys.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .join(DEFAULT_FILE_NAME),
    )
}

/// What one write-file request leaves recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrittenRecord {
    /// The file's absolute path on the host.
    pub path: String,
    /// The name of the target the request was made for.
    pub target: String,
    /// The credentials the template used, as the request names them
    /// (`item` or `item:field`): names only.
    pub credentials: Vec<String>,
    pub at: DateTime<Utc>,
}

/// One entry of the file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Stored {
    /// The target's host, lower case.
    host: String,
    path: String,
    target: String,
    credentials: Vec<String>,
    at: DateTime<Utc>,
}

/// Why a store call did not do what was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WrittenError {
    /// The host has [`MAX_WRITTEN_PER_HOST`] paths recorded, and this one is
    /// not among them.
    Full,
    /// The store as a whole holds [`MAX_RECORDS`] paths, and this one is not
    /// among them.
    StoreFull,
    /// The path's record would name more than [`MAX_CREDENTIALS`]
    /// credentials (they are all kept: each is scrubbed from later output).
    TooManyCredentials,
    /// The store could not be read or written, or is too busy. The message is
    /// for the log, not for a client.
    Unavailable(String),
}

/// Whether a record was made for a path that was not there, or added to one
/// that was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recorded {
    New,
    Again,
}

/// The paths written, per host.
pub struct WrittenStore {
    path: Option<PathBuf>,
    /// Serialises this process's use of the file (the file lock serialises
    /// processes).
    local: Mutex<()>,
    /// Used when there is no file.
    memory: Mutex<Vec<Stored>>,
    gate: Arc<tokio::sync::Semaphore>,
}

impl std::fmt::Debug for WrittenStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WrittenStore")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

fn lock_of<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl WrittenStore {
    /// A store in `path` (in memory alone without one).
    pub fn new(path: Option<PathBuf>) -> Self {
        Self {
            path,
            local: Mutex::new(()),
            memory: Mutex::new(Vec::new()),
            gate: Arc::new(tokio::sync::Semaphore::new(MAX_CALLS)),
        }
    }

    /// Whether the store is kept in a file. In memory alone, a restart would
    /// forget every written path, so write-file is refused.
    pub fn is_durable(&self) -> bool {
        self.path.is_some()
    }

    /// Run `f` on a blocking thread (it reads and writes a file under a file
    /// lock, which must not stall an async worker). At most [`MAX_CALLS`] run
    /// or wait at once; one that cannot get a place within [`CALL_WAIT`] is
    /// refused as unavailable and never started.
    pub async fn blocking<T: Send + 'static>(
        self: &Arc<Self>,
        f: impl FnOnce(&WrittenStore) -> Result<T, WrittenError> + Send + 'static,
    ) -> Result<T, WrittenError> {
        let busy = || WrittenError::Unavailable("the written-paths store is busy".to_string());
        let permit = tokio::time::timeout(CALL_WAIT, self.gate.clone().acquire_owned())
            .await
            .map_err(|_| busy())?
            .map_err(|_| busy())?;
        let store = self.clone();
        tokio::task::spawn_blocking(move || {
            // The place is kept until the thread is done, not by the caller.
            let _permit = permit;
            f(&store)
        })
        .await
        .map_err(|_| WrittenError::Unavailable("the written-paths store was lost".to_string()))?
    }

    /// Is the store usable? The start stops when it is not: a list of
    /// protected paths that silently came up empty would hand secrets back.
    pub fn check(&self) -> Result<(), String> {
        let _local = lock_of(&self.local);
        let Some(path) = &self.path else {
            return Ok(());
        };
        let unavailable = |e: io::Error| e.to_string();
        crate::keys::refuse_aliases(path).map_err(unavailable)?;
        if matches!(
            std::fs::symlink_metadata(path),
            Err(e) if e.kind() == io::ErrorKind::NotFound
        ) {
            return Ok(());
        }
        // Read, and its directory synced, under the lock: a save the last run
        // reported as not confirmed is confirmed (or the start stops) before
        // anything is built on it.
        let lock = open_lock(path).map_err(unavailable)?;
        lock.lock().map_err(unavailable)?;
        load(path).map_err(unavailable)?;
        #[cfg(unix)]
        {
            let dir = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            match crate::keys::sync_dir_chain(dir) {
                Ok(()) => crate::durability::confirm_dir(dir),
                Err((failed, e)) => {
                    return Err(format!(
                        "the directory {} of the written-paths file cannot be synced: {e}",
                        failed.display()
                    ))
                }
            }
        }
        Ok(())
    }

    /// The paths recorded for `host`, sorted.
    pub fn paths_of(&self, host: &str) -> Result<Vec<String>, WrittenError> {
        self.read(|list| {
            let mut paths: Vec<String> = list
                .iter()
                .filter(|s| s.host == host)
                .map(|s| s.path.clone())
                .collect();
            paths.sort();
            paths
        })
    }

    /// The credential labels (`item` or `item:field`, as the request named
    /// them) of every file written on `host`, each once: whose values the
    /// output of every run on the host is scrubbed of (part c). Names only.
    pub fn labels_of(&self, host: &str) -> Result<Vec<String>, WrittenError> {
        self.read(|list| {
            let mut labels: Vec<String> = list
                .iter()
                .filter(|s| s.host == host)
                .flat_map(|s| s.credentials.iter().cloned())
                .collect();
            labels.sort();
            labels.dedup();
            labels
        })
    }

    /// The records of `host`, as they are kept (the tests read them).
    #[cfg(test)]
    pub fn records_of(&self, host: &str) -> Result<Vec<WrittenRecord>, WrittenError> {
        self.read(|list| {
            let mut records: Vec<WrittenRecord> = list
                .iter()
                .filter(|s| s.host == host)
                .map(|s| WrittenRecord {
                    path: s.path.clone(),
                    target: s.target.clone(),
                    credentials: s.credentials.clone(),
                    at: s.at,
                })
                .collect();
            records.sort_by(|a, b| a.path.cmp(&b.path));
            records
        })
    }

    /// Whether a write to `path` on `host` would be one more path than the host
    /// may have: `Err(Full)`. A path already recorded always has room.
    /// Also `Err(TooManyCredentials)` when the path's record, with `labels`
    /// added, would name more than [`MAX_CREDENTIALS`] credentials.
    pub fn check_room(
        &self,
        host: &str,
        path: &str,
        labels: &[String],
    ) -> Result<(), WrittenError> {
        self.read(|list| room(list, host, path, labels))?
    }

    /// Records that `record.path` on `host` has had, or may have had, a file
    /// written. A path that is recorded already keeps its record, with the
    /// newer target and time and the credential names of both.
    pub fn record(&self, host: &str, record: &WrittenRecord) -> Result<Recorded, WrittenError> {
        let (outcome, durability) = self.locked(|list| {
            if let Err(e) = room(list, host, &record.path, &record.credentials) {
                return (Err(e), false);
            }
            if let Some(at) = list
                .iter()
                .position(|s| s.host == host && s.path == record.path)
            {
                let kept = &mut list[at];
                let mut names = std::mem::take(&mut kept.credentials);
                names.extend(record.credentials.iter().cloned());
                names.sort();
                names.dedup();
                kept.credentials = names;
                kept.target.clone_from(&record.target);
                kept.at = record.at;
                return (Ok(Recorded::Again), true);
            }
            if list.len() >= MAX_RECORDS {
                return (Err(WrittenError::StoreFull), false);
            }
            let mut names = record.credentials.clone();
            names.sort();
            names.dedup();
            list.push(Stored {
                host: host.to_string(),
                path: record.path.clone(),
                target: record.target.clone(),
                credentials: names,
                at: record.at,
            });
            (Ok(Recorded::New), true)
        })?;
        // A save whose directory could not be synced is in effect (renamed
        // into place) and counted, but durability is uncertain: the path may
        // be lost by a power failure, so the write does not go on. The record
        // stays; a retry saves and syncs it again.
        if outcome.is_ok() && durability.is_uncertain() {
            return Err(WrittenError::Unavailable(
                "the written-paths file is not confirmed on disk".to_string(),
            ));
        }
        outcome
    }

    /// `f` on a copy of the list, without taking a lock or making a file.
    fn read<R>(&self, f: impl FnOnce(&[Stored]) -> R) -> Result<R, WrittenError> {
        let _local = lock_of(&self.local);
        let Some(path) = &self.path else {
            return Ok(f(&lock_of(&self.memory)));
        };
        let unavailable = |e: io::Error| WrittenError::Unavailable(e.to_string());
        crate::keys::refuse_aliases(path).map_err(unavailable)?;
        // The lock is taken for a file that is there: a writer makes the file
        // only under it.
        if matches!(
            std::fs::symlink_metadata(path),
            Err(e) if e.kind() == io::ErrorKind::NotFound
        ) {
            return Ok(f(&[]));
        }
        let lock = open_lock(path).map_err(unavailable)?;
        lock.lock().map_err(unavailable)?;
        let list = load(path).map_err(unavailable)?;
        Ok(f(&list))
    }

    /// `f` on the list under the file lock; the list is saved afterwards when
    /// `f` says it changed it.
    fn locked<R>(
        &self,
        f: impl FnOnce(&mut Vec<Stored>) -> (R, bool),
    ) -> Result<(R, Durability), WrittenError> {
        let _local = lock_of(&self.local);
        let Some(path) = &self.path else {
            let (r, _) = f(&mut lock_of(&self.memory));
            return Ok((r, Durability::Confirmed));
        };
        let unavailable = |e: io::Error| WrittenError::Unavailable(e.to_string());
        crate::keys::refuse_aliases(path).map_err(unavailable)?;
        if let Some(dir) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            // data-inventory: ssh-written-file
            std::fs::create_dir_all(dir).map_err(unavailable)?;
        }
        let lock = open_lock(path).map_err(unavailable)?;
        lock.lock().map_err(unavailable)?;
        let mut list = load(path).map_err(unavailable)?;
        let (r, changed) = f(&mut list);
        let durability = if changed {
            save(path, &list).map_err(unavailable)?
        } else {
            Durability::Confirmed
        };
        Ok((r, durability))
    }
}

/// Whether `host` has room for `path`.
fn room(list: &[Stored], host: &str, path: &str, labels: &[String]) -> Result<(), WrittenError> {
    // Every name is kept, never cut: a name dropped would be a written value
    // the output of later runs is not scrubbed of.
    let names = |kept: &[String]| {
        let mut all: Vec<&String> = kept.iter().chain(labels).collect();
        all.sort();
        all.dedup();
        all.len()
    };
    let mut count = 0;
    for s in list.iter().filter(|s| s.host == host) {
        if s.path == path {
            if names(&s.credentials) > MAX_CREDENTIALS {
                return Err(WrittenError::TooManyCredentials);
            }
            return Ok(());
        }
        count += 1;
    }
    if names(&[]) > MAX_CREDENTIALS {
        return Err(WrittenError::TooManyCredentials);
    }
    if count >= MAX_WRITTEN_PER_HOST {
        return Err(WrittenError::Full);
    }
    // The whole store has a limit too: checked here, before anybody is
    // asked, as well as in `record`.
    if list.len() >= MAX_RECORDS {
        return Err(WrittenError::StoreFull);
    }
    Ok(())
}

/// The sidecar lock file: the store is replaced by a rename, so it cannot be
/// what is locked.
fn open_lock(path: &Path) -> io::Result<std::fs::File> {
    let lock_path = crate::keys::lock_path(path)?;
    // data-inventory: ssh-written-lock
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(lock_path)
}

/// Read the file. A file that is not there is an empty list; any other
/// failure, or a file that is not valid, is an error: the store is never
/// treated as empty because it could not be read.
fn load(path: &Path) -> io::Result<Vec<Stored>> {
    let cannot = |e: io::Error| {
        let why = if e.kind() == io::ErrorKind::InvalidData {
            e.to_string()
        } else {
            e.kind().to_string()
        };
        io::Error::new(
            e.kind(),
            format!("written-paths file {}: cannot read: {why}", path.display()),
        )
    };
    let mut file = match crate::keys::open_regular(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(cannot(e)),
    };
    // Who may write it decides which paths are protected: a file other users
    // can write is refused.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = file.metadata()?.permissions().mode() & 0o777;
        if mode & 0o022 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "written-paths file {}: mode {mode:03o} lets other users change it, refusing to use it. Run: chmod 600 {}",
                    path.display(),
                    path.display()
                ),
            ));
        }
    }
    let mut raw = Vec::new();
    std::io::Read::read_to_end(&mut file, &mut raw).map_err(cannot)?;
    let list: Vec<Stored> = crate::api::strict_json::parse_strict(&raw).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("written-paths file: {e}"),
        )
    })?;
    if list.len() > MAX_RECORDS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "written-paths file: more records than the store allows",
        ));
    }
    for s in &list {
        // The paths become patterns of the wire format: a record that could
        // not be sent would silently leave a file unprotected.
        if !super::ticket::valid_path(&s.path) || s.host.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "written-paths file: a record holds a host or a path that is not valid",
            ));
        }
    }
    Ok(list)
}

/// Write the file atomically, mode 0600.
fn save(path: &Path, list: &[Stored]) -> io::Result<Durability> {
    let json = serde_json::to_string_pretty(list)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    // data-inventory: ssh-written-file
    crate::keys::write_atomic(Store::SshWritten, path, json.as_bytes())
}

#[cfg(test)]
mod tests;
