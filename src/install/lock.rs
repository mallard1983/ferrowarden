//! The host's protected-file lock, `/run/ferrowarden-exec/protected.lock`
//! (docs/design/ssh-v0.5.0.md, "It holds the host's protected-file lock").
//! The installer holds it exclusively while it writes a protected file;
//! every helper call holds it shared from reading the protected list to the
//! end of the call. An existing lock file must be a regular file owned by the
//! trusted user, with one name and no group or other permission bits at all.
//!
//! Shared holders may overlap without end: one read can start while another
//! runs. So a writer does not only wait for the lock. It first takes the
//! turnstile beside it (`<lock>.wait`, the same kind of file), exclusively,
//! and holds it until it has the lock. A shared holder takes the turnstile,
//! shared, and lets it go at once before it takes the lock: while a writer
//! waits, no new shared holder gets in, and the writer has the lock as soon
//! as the ones that were in have finished.

use std::os::fd::{AsRawFd, OwnedFd};
use std::path::Path;
use std::time::{Duration, Instant};

use super::fsx::{errno, fstat, openat, Fs};
use super::{reason, Refusal};

/// How often a busy lock is tried again.
const RETRY: Duration = Duration::from_millis(25);

/// Takes the lock, exclusively or shared, waiting up to `limit`, through its
/// turnstile (see the module comment). The directory must be owned by the
/// trusted user and closed to everyone else (the walk checks it); each file
/// is created `0600` if it is not there and is never followed if it is a
/// symlink. The lock is released when the descriptor is dropped.
pub(crate) fn take(
    fs: &Fs,
    dir: &Path,
    file: &Path,
    owner: u32,
    exclusive: bool,
    limit: Duration,
) -> Result<OwnedFd, Refusal> {
    let not_ready = Refusal(reason::HOST_NOT_PREPARED);
    let name = file.file_name().ok_or(not_ready)?;
    let mut turnstile = name.to_owned();
    turnstile.push(".wait");
    let dirfd = fs.open_dir(dir).map_err(|_| not_ready)?;
    let deadline = Instant::now() + limit;
    // A writer holds the turnstile until it has the lock, and lets it go
    // with this function's end; a shared holder only passes through it.
    let gate = flock_until(&dirfd, &turnstile, owner, exclusive, deadline)?;
    if !exclusive {
        drop(gate);
        return flock_until(&dirfd, name, owner, false, deadline);
    }
    flock_until(&dirfd, name, owner, true, deadline)
}

/// Opens the lock file `name` in `dir`, checks it, and takes it by `deadline`.
fn flock_until(
    dirfd: &OwnedFd,
    name: &std::ffi::OsStr,
    owner: u32,
    exclusive: bool,
    deadline: Instant,
) -> Result<OwnedFd, Refusal> {
    let not_ready = Refusal(reason::HOST_NOT_PREPARED);
    let fd = openat(
        dirfd.as_raw_fd(),
        name,
        // data-inventory: install-protected-lock, helper-state-lock
        libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW,
        0o600,
    )
    .map_err(|_| not_ready)?;
    let st = fstat(fd.as_raw_fd()).map_err(|_| not_ready)?;
    // Root's alone: a lock another user can open is a lock another user can
    // hold forever (and a second name for it is a second way to reach it).
    if st.st_mode & libc::S_IFMT != libc::S_IFREG
        || st.st_uid != owner
        || st.st_mode & 0o077 != 0
        || st.st_nlink != 1
    {
        return Err(not_ready);
    }
    let how = if exclusive {
        libc::LOCK_EX
    } else {
        libc::LOCK_SH
    };
    loop {
        // The deadline is looked at before every try, the first included:
        // `flock` is never called after it.
        let left = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or(Refusal(reason::LOCK_BUSY))?;
        // SAFETY: a plain call on a descriptor we hold.
        if unsafe { libc::flock(fd.as_raw_fd(), how | libc::LOCK_NB) } == 0 {
            return Ok(fd);
        }
        match errno() {
            libc::EWOULDBLOCK | libc::EINTR => {}
            _ => return Err(not_ready),
        }
        // A sleep never runs past what is left.
        std::thread::sleep(RETRY.min(left));
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    use super::*;

    fn uid() -> u32 {
        // SAFETY: no arguments, cannot fail.
        unsafe { libc::geteuid() }
    }

    fn tree() -> (tempfile::TempDir, PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(d.path()).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::create_dir(root.join("run")).unwrap();
        std::fs::set_permissions(root.join("run"), std::fs::Permissions::from_mode(0o755)).unwrap();
        (d, root)
    }

    fn take_in(root: &Path, limit: Duration) -> Result<OwnedFd, Refusal> {
        let fs = Fs::new(root.to_path_buf(), uid());
        take(
            &fs,
            Path::new("/run"),
            Path::new("/run/l.lock"),
            uid(),
            true,
            limit,
        )
    }

    #[test]
    fn an_existing_lock_must_be_closed_and_single() {
        let (_d, root) = tree();
        let path = root.join("run/l.lock");
        std::fs::write(&path, b"").unwrap();
        for (mode, ok) in [
            (0o600, true),
            (0o640, false),
            (0o604, false),
            (0o660, false),
            (0o644, false),
            (0o666, false),
        ] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            let got = take_in(&root, Duration::from_secs(5));
            assert_eq!(got.is_ok(), ok, "mode {mode:o}");
            if !ok {
                assert_eq!(got.unwrap_err(), Refusal(reason::HOST_NOT_PREPARED));
            }
        }
        // A second name for it.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let other = root.join("run/other");
        std::fs::hard_link(&path, &other).unwrap();
        assert_eq!(
            take_in(&root, Duration::from_secs(5)).unwrap_err(),
            Refusal(reason::HOST_NOT_PREPARED)
        );
        std::fs::remove_file(&other).unwrap();
        assert!(take_in(&root, Duration::from_secs(5)).is_ok());
    }

    fn take_shared(root: &Path, limit: Duration) -> Result<OwnedFd, Refusal> {
        let fs = Fs::new(root.to_path_buf(), uid());
        take(
            &fs,
            Path::new("/run"),
            Path::new("/run/l.lock"),
            uid(),
            false,
            limit,
        )
    }

    /// Waits, for 10 seconds at most, until someone holds the lock file at
    /// `path` exclusively: a lock of its own, from another open file, is
    /// refused.
    fn wait_until_held(path: &Path) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            assert!(Instant::now() < deadline, "the lock was not taken in time");
            if let Ok(probe) = std::fs::File::open(path) {
                // SAFETY: a plain call on a descriptor we hold.
                let rc = unsafe { libc::flock(probe.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
                if rc != 0 && errno() == libc::EWOULDBLOCK {
                    return;
                }
                // Free, or not yet: the probe's own lock goes with it.
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Shared holders that overlap one another do not keep a writer out:
    /// while it waits, a new one does not get in.
    #[test]
    fn a_waiting_writer_comes_before_new_shared_holders() {
        let (_d, root) = tree();
        let first = take_shared(&root, Duration::from_secs(5)).unwrap();
        let writer = {
            let root = root.clone();
            std::thread::spawn(move || take_in(&root, Duration::from_secs(10)))
        };
        // The writer is waiting at the lock, and holds the turnstile.
        wait_until_held(&root.join("run/l.lock.wait"));
        assert_eq!(
            take_shared(&root, Duration::from_millis(300)).err(),
            Some(Refusal(reason::LOCK_BUSY))
        );
        drop(first);
        let held = writer.join().unwrap().unwrap();
        drop(held);
        // And once it is done, shared holders get in again.
        assert!(take_shared(&root, Duration::from_secs(5)).is_ok());
    }

    #[test]
    fn shared_holders_overlap() {
        let (_d, root) = tree();
        let first = take_shared(&root, Duration::from_secs(5)).unwrap();
        assert!(take_shared(&root, Duration::from_millis(300)).is_ok());
        drop(first);
    }

    #[test]
    fn a_free_lock_is_taken() {
        let (_d, root) = tree();
        assert!(take_in(&root, Duration::from_secs(5)).is_ok());
    }

    #[test]
    fn no_flock_after_the_deadline() {
        let (_d, root) = tree();
        // A free lock, and no time at all: the lock is not even tried.
        assert_eq!(
            take_in(&root, Duration::ZERO).unwrap_err(),
            Refusal(reason::LOCK_BUSY)
        );
        // Nothing holds it, so a try would have got it: this one does.
        assert!(take_in(&root, Duration::from_secs(5)).is_ok());
    }

    #[test]
    fn a_busy_lock_gives_up_at_the_deadline_not_a_sleep_later() {
        let (_d, root) = tree();
        let held = take_in(&root, Duration::from_secs(5)).unwrap();
        // A limit shorter than one retry: the sleep is cut to what is left.
        let began = Instant::now();
        assert_eq!(
            take_in(&root, Duration::from_millis(5)).unwrap_err(),
            Refusal(reason::LOCK_BUSY)
        );
        assert!(began.elapsed() < RETRY + Duration::from_secs(2));
        // A longer one is waited out, and the lock is got once it is free.
        let waiter = {
            let root = root.clone();
            std::thread::spawn(move || take_in(&root, Duration::from_secs(10)).is_ok())
        };
        std::thread::sleep(Duration::from_millis(100));
        drop(held);
        assert!(waiter.join().unwrap());
    }
}
