//! The run user's state: the directory install prepares, the lock that keeps
//! runs of one user from overlapping, and the `unsettled` marker.
//!
//! ```text
//! /run/ferrowarden-exec/          root, 0755 (not group or other writable)
//! /run/ferrowarden-exec/<uid>/    the run user, 0700
//! /run/ferrowarden-exec/<uid>/lock       flock target, made by the wrapper
//! /run/ferrowarden-exec/<uid>/unsettled  marker, made and removed by the wrapper
//! ```
//!
//! The wrapper runs as the run user, so it can only create files in a
//! directory that user owns: that is why the per-user directory exists, and
//! why the top directory being root's matters (the run user cannot swap its
//! own directory for another, or for a link). The wrapper checks both
//! before it uses them and refuses `host_not_prepared` otherwise.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use super::{sys, Config};

pub const LOCK_FILE: &str = "lock";
pub const MARKER_FILE: &str = "unsettled";

/// Why the state could not be used.
#[derive(Debug, PartialEq, Eq)]
pub enum StateError {
    /// The directory is missing or has the wrong owner or mode.
    NotPrepared,
    /// The lock was not free within the request's timeout.
    Busy,
    /// Ferrowarden hung up while this run was waiting for the lock.
    ChannelClosed,
}

/// The run user's directory, with its lock file open. The lock is held from
/// `lock` until this value is dropped (or the process ends).
pub struct UserState {
    dir: PathBuf,
    file: File,
}

/// Checks the directories and opens the lock file (without locking it).
pub fn open(cfg: &Config, uid: u32) -> Result<UserState, StateError> {
    let top = fs::symlink_metadata(&cfg.state_dir).map_err(|_| StateError::NotPrepared)?;
    if !top.is_dir() || top.uid() != cfg.state_owner || top.mode() & 0o022 != 0 {
        return Err(StateError::NotPrepared);
    }
    let dir = cfg.state_dir.join(uid.to_string());
    let own = fs::symlink_metadata(&dir).map_err(|_| StateError::NotPrepared)?;
    if !own.is_dir() || own.uid() != uid || own.mode() & 0o077 != 0 {
        return Err(StateError::NotPrepared);
    }
    // data-inventory: exec-state-lock
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        // Never follow a link, and never leak the descriptor into a run.
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dir.join(LOCK_FILE))
        .map_err(|_| StateError::NotPrepared)?;
    let meta = file.metadata().map_err(|_| StateError::NotPrepared)?;
    if !meta.is_file() || meta.uid() != uid {
        return Err(StateError::NotPrepared);
    }
    Ok(UserState { dir, file })
}

impl UserState {
    /// Takes the lock exclusively, waiting up to `wait`. While it waits it
    /// watches `out_fd`: a Ferrowarden that has hung up is not waited for.
    pub fn lock(&self, wait: Duration, out_fd: RawFd) -> Result<(), StateError> {
        let give_up = Instant::now() + wait;
        loop {
            // SAFETY: flock on a descriptor this value keeps open.
            let rc = unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc == 0 {
                return Ok(());
            }
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::WouldBlock && e.kind() != io::ErrorKind::Interrupted {
                return Err(StateError::NotPrepared);
            }
            let now = Instant::now();
            if now >= give_up {
                return Err(StateError::Busy);
            }
            let nap = (give_up - now).min(Duration::from_millis(25));
            if sys::peer_gone(out_fd, nap) {
                return Err(StateError::ChannelClosed);
            }
        }
    }

    pub fn marker_exists(&self) -> bool {
        fs::symlink_metadata(self.dir.join(MARKER_FILE)).is_ok()
    }

    /// Marks the user unsettled. A failure is ignored: the run's answer says
    /// `ended_cleanly = false` either way, and the next run's sweep looks.
    pub fn create_marker(&self) {
        // data-inventory: exec-state-unsettled
        let _ = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(self.dir.join(MARKER_FILE));
    }

    pub fn remove_marker(&self) {
        // data-inventory: exec-state-unsettled
        let _ = fs::remove_file(self.dir.join(MARKER_FILE));
    }
}
