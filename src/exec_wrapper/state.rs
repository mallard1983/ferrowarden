//! The run user's state: the lock that keeps runs of one user from
//! overlapping, and the `unsettled` marker.
//!
//! ```text
//! /run/ferrowarden-exec/          root, 0755 (not group or other writable)
//! /run/ferrowarden-exec/locks/    root, 0755
//! /run/ferrowarden-exec/locks/<uid>      the run user, 0600, a regular file install made
//! /run/ferrowarden-exec/<uid>/    the run user, 0700
//! /run/ferrowarden-exec/<uid>/unsettled  informational marker, made and removed by the wrapper
//! ```
//!
//! The lock is where the run user cannot replace it. A lock file in a
//! directory the run user owns could be unlinked while a run holds it, and
//! the next wrapper would then create and lock a new file, overlapping the
//! first run. So the lock is a file that install made, in a directory owned
//! by root (the run user has no write access to it, so it can neither unlink
//! nor replace the file): the wrapper only opens it (read-only; `flock` does
//! not need write access) and never creates it. The file belongs to the run
//! user and is 0600, so no other local user can `flock` it and keep the run
//! user out (a 0644 file could be locked by anyone who can read it). The run
//! user can change its own file's mode, which only hurts itself: the next
//! run is then refused `host_not_prepared`. The marker is the one thing the
//! wrapper must create as the run user, so it lives in the user's own
//! directory, whose parent is root's (the run user cannot swap its directory
//! for another, or for a link). The wrapper checks all of it before it uses
//! it and refuses `host_not_prepared` otherwise.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use super::{sys, Config};

pub const LOCKS_DIR: &str = "locks";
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
    let not_prepared = |_| StateError::NotPrepared;
    // Root's (or, in tests, the test's) directories, which the run user
    // cannot write to: a directory, no link, no group or other write.
    let root_dir = |path: &PathBuf| -> Result<(), StateError> {
        let m = fs::symlink_metadata(path).map_err(not_prepared)?;
        if !m.is_dir() || m.uid() != cfg.state_owner || m.mode() & 0o022 != 0 {
            return Err(StateError::NotPrepared);
        }
        Ok(())
    };
    root_dir(&cfg.state_dir)?;
    let locks = cfg.state_dir.join(LOCKS_DIR);
    root_dir(&locks)?;
    let dir = cfg.state_dir.join(uid.to_string());
    let own = fs::symlink_metadata(&dir).map_err(not_prepared)?;
    if !own.is_dir() || own.uid() != uid || own.mode() & 0o077 != 0 {
        return Err(StateError::NotPrepared);
    }
    // data-inventory: exec-state-lock
    let file = OpenOptions::new()
        .read(true)
        // Never created here, never followed if it is a link, never leaked
        // into a run, and never waited on: opening a FIFO that something
        // put there would block until a writer came. It is then not a
        // regular file, and refused below.
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(locks.join(uid.to_string()))
        .map_err(not_prepared)?;
    let meta = file.metadata().map_err(not_prepared)?;
    if !meta.is_file()
        || meta.uid() != uid
        || meta.mode() & 0o077 != 0
        // A second name for the file could be one the run user can reach.
        || meta.nlink() != 1
    {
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

    /// Leaves the `unsettled` marker: what a run that did not end cleanly (or
    /// that was refused because a leftover survived) says about the user. It
    /// is informational. Nothing reads it to decide anything: every run
    /// sweeps before it starts, so a failed write (or a user who deletes the
    /// marker) is not a gap. It lives in a directory the run user owns, so it
    /// must never be in the way of anything: the open does not wait (a FIFO
    /// put there would block a write-only open for a reader), does not follow
    /// a link, and every failure is ignored.
    pub fn create_marker(&self) {
        // data-inventory: exec-state-unsettled
        let Ok(file) = OpenOptions::new()
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(self.dir.join(MARKER_FILE))
        else {
            return;
        };
        // Something that is not a regular file (a FIFO with a reader, a
        // device) is not written to or kept open: the file is closed here.
        drop(file);
    }

    pub fn remove_marker(&self) {
        // data-inventory: exec-state-unsettled
        let _ = fs::remove_file(self.dir.join(MARKER_FILE));
    }
}
