//! The clock floor: a time that never goes back, kept in the state directory
//! (`/var/lib/ferrowarden-install/clock`, root `0600`, the decimal seconds and
//! a newline).
//!
//! A spent-ticket entry is deleted an hour after its ticket expired
//! ([`super::spent`]), and "the ticket is expired" is what keeps a deleted
//! entry from letting the ticket be used again. That only holds if the clock
//! does not go back: with the system clock stepped back, a pruned ticket would
//! be inside its window again. So, under the protected lock, the call takes
//! `floor = max(stored, now)`, stores it if it grew, and uses the floor, not
//! the clock, for the second expiry check and for the pruning. The check before
//! the lock keeps the plain clock.
//!
//! A file that is there but not exactly `<digits>\n` (at most 20 digits; one
//! byte past that is read, so a longer file is refused, not cut), or not a regular
//! root-owned file with one name and no group or other permissions, is not
//! trusted: the host is not prepared. An absent file counts as 0 and is
//! created. The new value is written to a temporary file in the same
//! directory, synced, renamed onto the name, and the directory synced, so a
//! crash leaves the old value or the new one. If the directory sync fails, the
//! call fails: it never returns a floor that may not be on disk.

use std::ffi::{OsStr, OsString};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStringExt;

use super::fsx::{cstring, fill_random, fstat, hex, openat, unlinkat};
use super::{reason, Refusal};

/// The file's name in the state directory.
pub(super) const NAME: &str = "clock";

fn not_ready() -> Refusal {
    Refusal(reason::HOST_NOT_PREPARED)
}

/// The longest the file can be: the 20 digits of a `u64` and the newline.
const MAX_LEN: usize = 21;

/// The stored floor: 0 when there is no file.
fn read(state: &OwnedFd, owner: u32) -> Result<u64, Refusal> {
    let fd = match openat(
        state.as_raw_fd(),
        OsStr::new(NAME),
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        0,
    ) {
        Ok(fd) => fd,
        Err(libc::ENOENT) => return Ok(0),
        Err(_) => return Err(not_ready()),
    };
    let st = fstat(fd.as_raw_fd()).map_err(|_| not_ready())?;
    if st.st_mode & libc::S_IFMT != libc::S_IFREG
        || st.st_uid != owner
        || st.st_mode & 0o077 != 0
        || st.st_nlink != 1
    {
        return Err(not_ready());
    }
    let mut bytes = Vec::new();
    std::fs::File::from(fd)
        .take(MAX_LEN as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| not_ready())?;
    // One byte more than the format allows: a longer file is not ours.
    if bytes.len() > MAX_LEN {
        return Err(not_ready());
    }
    let digits = bytes.strip_suffix(b"\n").ok_or_else(not_ready)?;
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return Err(not_ready());
    }
    std::str::from_utf8(digits)
        .ok()
        .and_then(|d| d.parse().ok())
        .ok_or_else(not_ready)
}

/// Replaces the file with `value`.
fn write(state: &OwnedFd, sync_dir: &OwnedFd, value: u64) -> Result<(), Refusal> {
    let mut random = [0u8; 8];
    fill_random(&mut random).map_err(|_| not_ready())?;
    let mut temp = OsString::from_vec(format!(".{NAME}.tmp-").into_bytes());
    temp.push(hex(&random));
    let fd = openat(
        state.as_raw_fd(),
        &temp,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW,
        0o600,
    )
    .map_err(|_| not_ready())?;
    let mut file = std::fs::File::from(fd);
    let done = file
        .write_all(format!("{value}\n").as_bytes())
        .and_then(|()| file.sync_all());
    drop(file);
    let renamed = done.is_ok()
        && match (cstring(&temp), cstring(OsStr::new(NAME))) {
            (Ok(from), Ok(to)) => {
                let dir = state.as_raw_fd();
                // SAFETY: both names are NUL-terminated and outlive the call.
                unsafe { libc::renameat(dir, from.as_ptr(), dir, to.as_ptr()) == 0 }
            }
            _ => false,
        };
    if !renamed {
        unlinkat(state.as_raw_fd(), &temp);
        return Err(not_ready());
    }
    // SAFETY: a plain call on a descriptor the caller holds.
    if unsafe { libc::fsync(sync_dir.as_raw_fd()) } != 0 {
        return Err(not_ready());
    }
    Ok(())
}

/// The floor after this call: `max(stored, now)`, stored if it grew. `state`
/// is the walked state directory, `sync_dir` the same directory opened to be
/// synced, `owner` who must own the file. Call it under the protected lock.
pub(super) fn advance(
    state: &OwnedFd,
    sync_dir: &OwnedFd,
    owner: u32,
    now: u64,
) -> Result<u64, Refusal> {
    let stored = read(state, owner)?;
    if now > stored || !file_exists(state) {
        let floor = stored.max(now);
        write(state, sync_dir, floor)?;
        return Ok(floor);
    }
    // Unchanged: still not relied on before its directory entry is known
    // to be on disk, since an earlier call's sync may have failed after its
    // rename.
    // SAFETY: a plain call on a descriptor the caller holds.
    if unsafe { libc::fsync(sync_dir.as_raw_fd()) } != 0 {
        return Err(not_ready());
    }
    Ok(stored)
}

/// Whether the file is there (it is created when it is not, even if the clock
/// says 0).
fn file_exists(state: &OwnedFd) -> bool {
    openat(
        state.as_raw_fd(),
        OsStr::new(NAME),
        libc::O_PATH | libc::O_NOFOLLOW,
        0,
    )
    .is_ok()
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::path::Path;

    use super::super::fsx::Fs;
    use super::*;

    fn uid() -> u32 {
        // SAFETY: no arguments, cannot fail.
        unsafe { libc::geteuid() }
    }

    struct State {
        d: tempfile::TempDir,
        dir: OwnedFd,
        sync: OwnedFd,
    }

    fn state() -> State {
        let d = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(d.path()).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
        let fs = Fs::new(root, uid());
        let dir = fs.open_dir(Path::new("/")).unwrap();
        let sync = Fs::reopen_dir(&dir).unwrap();
        State { d, dir, sync }
    }

    impl State {
        fn advance(&self, now: u64) -> Result<u64, Refusal> {
            advance(&self.dir, &self.sync, uid(), now)
        }
        fn path(&self) -> std::path::PathBuf {
            self.d.path().join(NAME)
        }
        fn names(&self) -> usize {
            std::fs::read_dir(self.d.path()).unwrap().count()
        }
    }

    #[test]
    fn an_absent_file_is_zero_and_is_created() {
        let s = state();
        assert_eq!(s.advance(1000), Ok(1000));
        assert_eq!(std::fs::read_to_string(s.path()).unwrap(), "1000\n");
        assert_eq!(
            std::fs::metadata(s.path()).unwrap().permissions().mode() & 0o7777,
            0o600
        );
        assert_eq!(s.names(), 1);
        // Even a clock at 0 leaves a file.
        let s = state();
        assert_eq!(s.advance(0), Ok(0));
        assert_eq!(std::fs::read_to_string(s.path()).unwrap(), "0\n");
    }

    #[test]
    fn the_floor_never_goes_down() {
        let s = state();
        assert_eq!(s.advance(5000), Ok(5000));
        assert_eq!(s.advance(4000), Ok(5000));
        assert_eq!(s.advance(5000), Ok(5000));
        assert_eq!(std::fs::read_to_string(s.path()).unwrap(), "5000\n");
        assert_eq!(s.advance(6000), Ok(6000));
        assert_eq!(std::fs::read_to_string(s.path()).unwrap(), "6000\n");
        // No temporary file is left behind.
        assert_eq!(s.names(), 1);
    }

    #[test]
    fn a_file_that_is_not_trusted_is_not_prepared() {
        let bad = Refusal(reason::HOST_NOT_PREPARED);
        for text in [
            "",
            "\n",
            "12",
            "12\n\n",
            " 12\n",
            "12 \n",
            "-1\n",
            "x\n",
            "1e3\n",
            "99999999999999999999999\n",
            // A valid value with a byte after it, however it is spelled.
            "12\nx",
            "12\n\n",
            "123456789012345678901\n",
            "18446744073709551616\n",
        ] {
            let s = state();
            std::fs::write(s.path(), text).unwrap();
            std::fs::set_permissions(s.path(), std::fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(s.advance(1), Err(bad), "{text:?}");
            // Untouched.
            assert_eq!(std::fs::read_to_string(s.path()).unwrap(), text);
        }
        // Group or other bits, a second name, a link, a directory.
        let s = state();
        std::fs::write(s.path(), "5\n").unwrap();
        std::fs::set_permissions(s.path(), std::fs::Permissions::from_mode(0o640)).unwrap();
        assert_eq!(s.advance(1), Err(bad));
        std::fs::set_permissions(s.path(), std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::hard_link(s.path(), s.d.path().join("other")).unwrap();
        assert_eq!(s.advance(1), Err(bad));
        let s = state();
        std::fs::write(s.d.path().join("real"), "5\n").unwrap();
        symlink(s.d.path().join("real"), s.path()).unwrap();
        assert_eq!(s.advance(1), Err(bad));
        let s = state();
        std::fs::create_dir(s.path()).unwrap();
        assert_eq!(s.advance(1), Err(bad));
    }

    #[test]
    fn a_file_longer_than_the_format_is_refused_not_cut() {
        let s = state();
        // 20 digits and a newline is the longest valid file.
        std::fs::write(s.path(), "18446744073709551615\n").unwrap();
        std::fs::set_permissions(s.path(), std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(s.advance(1), Ok(u64::MAX));
        // A valid prefix and one trailing byte.
        std::fs::write(s.path(), "7\n0").unwrap();
        assert_eq!(s.advance(1), Err(Refusal(reason::HOST_NOT_PREPARED)));
        // A long file whose first 22 bytes are a valid number and a newline.
        let mut long = b"7\n".to_vec();
        long.extend_from_slice(&[b'0'; 4096]);
        std::fs::write(s.path(), &long).unwrap();
        assert_eq!(s.advance(1), Err(Refusal(reason::HOST_NOT_PREPARED)));
    }

    #[test]
    fn a_directory_sync_that_fails_fails_the_call() {
        let s = state();
        // fsync of a pipe fails (EINVAL): the new value may not be durable.
        let mut ends = [0i32; 2];
        // SAFETY: a two-element array for pipe to fill.
        assert_eq!(unsafe { libc::pipe(ends.as_mut_ptr()) }, 0);
        // SAFETY: both descriptors are fresh and owned here.
        let (r, w) = unsafe {
            (
                std::os::fd::FromRawFd::from_raw_fd(ends[0]),
                std::os::fd::FromRawFd::from_raw_fd(ends[1]),
            )
        };
        let (r, _w): (OwnedFd, OwnedFd) = (r, w);
        assert_eq!(
            advance(&s.dir, &r, uid(), 1000),
            Err(Refusal(reason::HOST_NOT_PREPARED))
        );
        // The floor the failed call renamed into place is not relied on by
        // a later call with the same time or an earlier one either, until
        // the directory can be synced.
        for now in [1000, 500] {
            assert_eq!(
                advance(&s.dir, &r, uid(), now),
                Err(Refusal(reason::HOST_NOT_PREPARED))
            );
        }
        assert_eq!(s.advance(500), Ok(1000));
    }

    #[test]
    fn another_owner_is_not_trusted() {
        let s = state();
        std::fs::write(s.path(), "5\n").unwrap();
        std::fs::set_permissions(s.path(), std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            advance(&s.dir, &s.sync, uid().wrapping_add(1), 9),
            Err(Refusal(reason::HOST_NOT_PREPARED))
        );
    }
}
