//! The spent-ticket store: one empty-looking file per ticket id that has been
//! used, `spent/<32 hex of the id>`, holding the ticket's expiry in decimal and a newline.
//! Making the file is the spending: `O_CREAT | O_EXCL` fails for an id that
//! was spent before, and the file and its directory are synced before the
//! install goes on, so a crash or a power loss cannot let a ticket be used
//! twice. An entry is deleted an hour after its ticket could last have
//! verified, so the store stays small; a ticket that old is expired anyway.
//! Only an entry that reads exactly as `<digits>\n` is ever deleted: one cut
//! short by a crash (no newline), empty or garbled is kept, and still refuses
//! its id.

use std::ffi::{CStr, OsStr, OsString};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};

use super::fsx::{errno, hex, openat, unlinkat};

/// How long past its expiry an entry is kept, in seconds.
pub(crate) const KEEP_AFTER_EXPIRY: u64 = 3600;
/// The longest an entry can be: the 20 digits of a `u64` and the newline.
const MAX_ENTRY_LEN: usize = 21;
/// The most names one listing takes: the most entries looked at in one
/// pruning, and the most a directory of records may have.
pub(crate) const LIST_MAX: usize = 200_000;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SpendError {
    /// This id was spent before.
    Spent,
    /// The entry could not be made or synced.
    Failed,
}

/// The names in a directory (not `.` or `..`), at most `max` of them, and
/// whether there were more ([`Listing::cut`]).
pub(crate) struct Listing {
    pub names: Vec<OsString>,
    /// There were more than `max` names, and the listing stopped there.
    pub cut: bool,
}

/// Every name in a directory, or an error when there are more than `max`: a
/// caller that judges a directory by what is in it never judges one it saw
/// only part of.
pub(crate) fn list_whole(dir: &OwnedFd, max: usize) -> io::Result<Vec<OsString>> {
    let listing = list(dir, max)?;
    if listing.cut {
        return Err(io::Error::from(io::ErrorKind::FileTooLarge));
    }
    Ok(listing.names)
}

/// The names in a directory (not `.` or `..`), at most `max` of them.
pub(crate) fn list(dir: &OwnedFd, max: usize) -> io::Result<Listing> {
    list_matching(dir, max, &|_| true)
}

/// The names in a directory for which `keep` says yes, at most `max` of
/// them. The whole directory is read: names `keep` turns down take none of
/// the `max`.
pub(crate) fn list_matching(
    dir: &OwnedFd,
    max: usize,
    keep: &dyn Fn(&OsStr) -> bool,
) -> io::Result<Listing> {
    // SAFETY: `dup` takes a descriptor and returns a new one or -1.
    let copy = unsafe { libc::dup(dir.as_raw_fd()) };
    if copy < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `copy` is a descriptor we own; `fdopendir` takes it over on success.
    let stream = unsafe { libc::fdopendir(copy) };
    if stream.is_null() {
        let e = io::Error::last_os_error();
        // SAFETY: `fdopendir` failed, so the descriptor is still ours.
        drop(unsafe { OwnedFd::from_raw_fd(copy) });
        return Err(e);
    }
    let mut out = Vec::new();
    loop {
        // SAFETY: `stream` is open; `errno` is cleared to tell the end from
        // an error.
        let entry = unsafe {
            *libc::__errno_location() = 0;
            libc::readdir(stream)
        };
        if entry.is_null() {
            let e = errno();
            // SAFETY: `stream` is open and not used again.
            unsafe { libc::closedir(stream) };
            return if e == 0 {
                Ok(Listing {
                    names: out,
                    cut: false,
                })
            } else {
                Err(io::Error::from_raw_os_error(e))
            };
        }
        // SAFETY: `d_name` is a NUL-terminated name in the entry.
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
        if name == b"." || name == b".." || !keep(OsStr::from_bytes(name)) {
            continue;
        }
        // One name more than `max`: the listing is cut.
        if out.len() >= max {
            // SAFETY: as above.
            unsafe { libc::closedir(stream) };
            return Ok(Listing {
                names: out,
                cut: true,
            });
        }
        out.push(OsString::from_vec(name.to_vec()));
    }
}

fn is_entry_name(name: &OsStr) -> bool {
    let b = name.as_bytes();
    b.len() == 32 && b.iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// The expiry in an entry's content, which must be exactly decimal digits and
/// one `\n`.
fn parse_entry(bytes: &[u8]) -> Option<u64> {
    let digits = bytes.strip_suffix(b"\n")?;
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(digits).ok()?.parse().ok()
}

/// Deletes the entries whose expiry is more than [`KEEP_AFTER_EXPIRY`]
/// seconds before `now`. Anything in the directory that is not an entry, or
/// does not read as one (its whole content decimal digits and one newline: a
/// partial write has no newline), is left alone. Failures are ignored: an
/// entry that stays is only clutter.
pub(crate) fn prune(dir: &OwnedFd, now: u64) {
    // A partial listing prunes part of the store, which is all it is for.
    let Ok(Listing { names, .. }) = list(dir, LIST_MAX) else {
        return;
    };
    for name in names.iter().filter(|n| is_entry_name(n)) {
        let Ok(fd) = openat(
            dir.as_raw_fd(),
            name,
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            0,
        ) else {
            continue;
        };
        let mut bytes = Vec::new();
        if std::fs::File::from(fd)
            .take(MAX_ENTRY_LEN as u64 + 1)
            .read_to_end(&mut bytes)
            .is_err()
        {
            continue;
        }
        // One byte past the limit was read: a record with trailing data is
        // malformed and stays.
        if bytes.len() > MAX_ENTRY_LEN {
            continue;
        }
        if let Some(expires) = parse_entry(&bytes) {
            if expires.saturating_add(KEEP_AFTER_EXPIRY) < now {
                // data-inventory: helper-state-spent
                unlinkat(dir.as_raw_fd(), name);
            }
        }
    }
}

/// Spends the ticket `id`, which is good until `expires`. The directory
/// descriptor must be one that can be synced (not `O_PATH`).
pub(crate) fn spend(dir: &OwnedFd, id: &[u8; 16], expires: u64) -> Result<(), SpendError> {
    let name = OsString::from(hex(id));
    let fd = match openat(
        dir.as_raw_fd(),
        &name,
        // data-inventory: helper-state-spent
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW,
        0o600,
    ) {
        Ok(fd) => fd,
        Err(libc::EEXIST) => return Err(SpendError::Spent),
        Err(_) => return Err(SpendError::Failed),
    };
    let mut file = std::fs::File::from(fd);
    let written = file
        .write_all(format!("{expires}\n").as_bytes())
        .and_then(|()| file.sync_all());
    // SAFETY: a plain call on a descriptor we hold.
    let synced = unsafe { libc::fsync(dir.as_raw_fd()) } == 0;
    if written.is_err() || !synced {
        // The entry exists, so the ticket cannot be used again; the call is
        // refused and Ferrowarden asks for a new ticket.
        return Err(SpendError::Failed);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn open(path: &std::path::Path) -> OwnedFd {
        let name = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: NUL-terminated name; the result is checked.
        let fd = unsafe { libc::open(name.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
        assert!(fd >= 0);
        // SAFETY: a new descriptor.
        unsafe { OwnedFd::from_raw_fd(fd) }
    }

    #[test]
    fn a_listing_says_when_it_is_cut() {
        let d = tempfile::tempdir().unwrap();
        for n in 0..4 {
            std::fs::write(d.path().join(n.to_string()), b"").unwrap();
        }
        // A listing moves the descriptor it is made from: each has its own.
        let dir = || open(d.path());
        let whole = list(&dir(), 4).unwrap();
        assert_eq!((whole.names.len(), whole.cut), (4, false));
        let part = list(&dir(), 3).unwrap();
        assert_eq!((part.names.len(), part.cut), (3, true));
        assert_eq!(list_whole(&dir(), 4).unwrap().len(), 4);
        assert!(list_whole(&dir(), 3).is_err());
    }

    #[test]
    fn spending_twice_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let dir = open(d.path());
        let id = [9u8; 16];
        assert_eq!(spend(&dir, &id, 1234), Ok(()));
        assert_eq!(spend(&dir, &id, 1234), Err(SpendError::Spent));
        assert_eq!(spend(&dir, &[8u8; 16], 1234), Ok(()));
        let path = d.path().join(hex(&id));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "1234\n");
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o7777,
            0o600
        );
    }

    #[test]
    fn a_symlink_in_the_way_is_not_followed() {
        let d = tempfile::tempdir().unwrap();
        let dir = open(d.path());
        let id = [3u8; 16];
        let victim = d.path().join("victim");
        std::fs::write(&victim, b"keep").unwrap();
        std::os::unix::fs::symlink(&victim, d.path().join(hex(&id))).unwrap();
        // The name is taken, by whatever it is.
        assert_eq!(spend(&dir, &id, 5), Err(SpendError::Spent));
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
    }

    #[test]
    fn prune_deletes_only_old_entries() {
        let d = tempfile::tempdir().unwrap();
        let dir = open(d.path());
        let now = 1_000_000u64;
        let old = [1u8; 16];
        let edge = [2u8; 16];
        let fresh = [3u8; 16];
        let current = [4u8; 16];
        spend(&dir, &old, now - KEEP_AFTER_EXPIRY - 1).unwrap();
        spend(&dir, &edge, now - KEEP_AFTER_EXPIRY).unwrap();
        spend(&dir, &fresh, now - 60).unwrap();
        spend(&dir, &current, now + 600).unwrap();
        // Things that are not entries stay, whatever they hold.
        std::fs::write(d.path().join("README"), b"1").unwrap();
        std::fs::write(d.path().join("A".repeat(32)), b"1").unwrap();
        let junk = hex(&[5u8; 16]);
        std::fs::write(d.path().join(&junk), b"not a number").unwrap();
        prune(&dir, now);
        assert!(!d.path().join(hex(&old)).exists());
        for kept in [edge, fresh, current] {
            assert!(d.path().join(hex(&kept)).exists());
        }
        assert!(d.path().join("README").exists());
        assert!(d.path().join("A".repeat(32)).exists());
        assert!(d.path().join(junk).exists());
        // A pruned id can be spent again, which is fine: its ticket is expired.
        assert_eq!(spend(&dir, &old, 1), Ok(()));
    }

    #[test]
    fn only_a_whole_entry_is_pruned() {
        let d = tempfile::tempdir().unwrap();
        let dir = open(d.path());
        let now = 1_000_000u64;
        let old = now - KEEP_AFTER_EXPIRY - 1;
        // A complete old entry goes.
        let whole = [1u8; 16];
        spend(&dir, &whole, old).unwrap();
        // Everything else that is old-looking but not exactly `<digits>\n`
        // stays: a write cut short (no newline), empty, garbled, extra bytes.
        let cases: [(u8, String); 9] = [
            (2, old.to_string()),
            (3, String::new()),
            (4, "\n".to_owned()),
            (5, format!("{old}\n\n")),
            (6, format!("{old} \n")),
            (7, format!("\n{old}\n")),
            (8, format!("+{old}\n")),
            // Trailing data after a whole record, short and long.
            (9, format!("{old}\n0")),
            (10, format!("{old}\n{}", "0".repeat(100))),
        ];
        for (n, text) in &cases {
            std::fs::write(d.path().join(hex(&[*n; 16])), text).unwrap();
        }
        prune(&dir, now);
        assert!(!d.path().join(hex(&whole)).exists());
        for (n, text) in &cases {
            assert!(d.path().join(hex(&[*n; 16])).exists(), "{text:?}");
            // And it still refuses its id.
            assert_eq!(spend(&dir, &[*n; 16], 5), Err(SpendError::Spent));
        }
    }
}
