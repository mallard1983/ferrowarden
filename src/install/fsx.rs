//! The file system side of `ferrowarden-install`: a walk from a root that
//! trusts nothing it did not check, reading of the host's own files, and the
//! write of the one file (docs/design/ssh-v0.5.0.md, "Protected paths").
//!
//! Every directory on the way to a path is opened with
//! `openat(O_PATH | O_DIRECTORY | O_NOFOLLOW)`, one component at a time from
//! the root, and checked on the descriptor (not by name): owned by the trusted
//! uid (root outside the tests), not writable by group or other, and with no
//! access ACL that grants anyone else write. A symlink anywhere is refused,
//! so nothing a run user can arrange changes where a name leads between the
//! check and the use. The installer creates no directory on the way to a
//! file it writes; the only one it makes is its own record's,
//! `/var/lib/ferrowarden-install/written`, under a directory root made.

use std::ffi::{CString, OsStr, OsString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use super::reason;

/// Why the walk to a path stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WalkError {
    /// A component is not there.
    Missing,
    /// A component is a symlink or not a directory, or something on the way
    /// is not owned by the trusted user or can be changed by someone else.
    Unsafe,
    /// The file is longer than its reader takes.
    TooLong,
    /// Anything else (including an ACL that could not be read).
    Io,
}

pub(crate) fn errno() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// The user the process runs as: the one that owns what it writes.
pub(crate) fn effective_uid() -> u32 {
    // SAFETY: no arguments, cannot fail.
    unsafe { libc::geteuid() }
}

pub(crate) fn cstring(name: &OsStr) -> Result<CString, i32> {
    CString::new(name.as_bytes()).map_err(|_| libc::EINVAL)
}

/// `openat`, retried on `EINTR`. The error is the errno.
pub(crate) fn openat(dir: RawFd, name: &OsStr, flags: i32, mode: u32) -> Result<OwnedFd, i32> {
    let c = cstring(name)?;
    loop {
        // SAFETY: `c` is a NUL-terminated string that outlives the call.
        let fd = unsafe {
            libc::openat(
                dir,
                c.as_ptr(),
                flags | libc::O_CLOEXEC,
                mode as libc::c_uint,
            )
        };
        if fd >= 0 {
            // SAFETY: the call succeeded, so `fd` is a new descriptor.
            return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
        }
        let e = errno();
        if e != libc::EINTR {
            return Err(e);
        }
    }
}

pub(crate) fn fstat(fd: RawFd) -> Result<libc::stat, i32> {
    // SAFETY: `st` is valid for writes and `fstat` fills it when it succeeds.
    unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        if libc::fstat(fd, &mut st) == 0 {
            Ok(st)
        } else {
            Err(errno())
        }
    }
}

fn fstatat_nofollow(dir: RawFd, name: &OsStr) -> Result<libc::stat, i32> {
    let c = cstring(name)?;
    // SAFETY: `c` is NUL-terminated; `st` is valid for writes.
    unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        if libc::fstatat(dir, c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) == 0 {
            Ok(st)
        } else {
            Err(errno())
        }
    }
}

pub(crate) fn unlinkat(dir: RawFd, name: &OsStr) {
    if let Ok(c) = cstring(name) {
        // data-inventory: helper-fsx-unlinkat
        // SAFETY: `c` is NUL-terminated and outlives the call.
        unsafe {
            libc::unlinkat(dir, c.as_ptr(), 0);
        }
    }
}

fn walk_errno(e: i32) -> WalkError {
    match e {
        libc::ENOENT => WalkError::Missing,
        libc::ENOTDIR | libc::ELOOP => WalkError::Unsafe,
        _ => WalkError::Io,
    }
}

/// The `f_type` of the file systems whose files the kernel makes up. Opening
/// or reading such a file can do something (`/proc/kmsg` and `trace_pipe` hand
/// each line out once), and none is a place anybody keeps a file.
const KERNEL_FILES: &[u32] = &[
    0x0000_9fa0, // proc
    0x6265_6572, // sysfs
    0x6462_6720, // debugfs
    0x7472_6163, // tracefs
    0x7363_6673, // securityfs
    0x6265_6570, // configfs
    0x0027_e0eb, // cgroup
    0x6367_7270, // cgroup2
    0xcafe_4a11, // bpf
    0x4249_4e4d, // binfmt_misc
    0x6165_676c, // pstore
    0xde5e_81e4, // efivarfs
    0xf97c_ff8c, // selinuxfs
    0x4341_5d53, // smackfs
];

fn is_kernel_file(fd: &OwnedFd) -> Result<bool, WalkError> {
    // SAFETY: `st` is valid for writes and `fstatfs` fills it when it succeeds.
    let kind = unsafe {
        let mut st: libc::statfs = std::mem::zeroed();
        if libc::fstatfs(fd.as_raw_fd(), &mut st) != 0 {
            return Err(WalkError::Io);
        }
        // The numbers have 32 bits, whatever the type of the field is.
        st.f_type as u32
    };
    Ok(KERNEL_FILES.contains(&kind))
}

/// Reads a regular file whole, up to `max` bytes (longer is `Unsafe`),
/// following links. Missing, or gone while it was read (a `/proc` file of a
/// process that ended), is `Ok(None)`.
///
/// What the name leads to is looked at before it is opened: opening is an act
/// of its own for some files (a watchdog's timer starts), and a FIFO has a
/// writer that sees it. Only a regular file is opened, by the descriptor that
/// was looked at, so another file under the name changes nothing. With
/// `stored`, one the kernel makes up is `Unsafe` too.
pub(crate) fn read_regular(
    path: &Path,
    max: usize,
    stored: bool,
) -> Result<Option<Vec<u8>>, WalkError> {
    let gone = |e: i32| matches!(e, libc::ENOENT | libc::ESRCH);
    let fd = match openat(libc::AT_FDCWD, path.as_os_str(), libc::O_PATH, 0) {
        Ok(fd) => fd,
        Err(e) if gone(e) => return Ok(None),
        Err(_) => return Err(WalkError::Io),
    };
    let st = fstat(fd.as_raw_fd()).map_err(|_| WalkError::Io)?;
    if st.st_mode & libc::S_IFMT != libc::S_IFREG || (stored && is_kernel_file(&fd)?) {
        return Err(WalkError::Unsafe);
    }
    let own = format!("/proc/self/fd/{}", fd.as_raw_fd());
    let flags = libc::O_RDONLY | libc::O_NONBLOCK;
    let file = match openat(libc::AT_FDCWD, OsStr::new(&own), flags, 0) {
        Ok(fd) => File::from(fd),
        Err(e) if gone(e) => return Ok(None),
        Err(_) => return Err(WalkError::Io),
    };
    let mut out = Vec::new();
    match file.take(max as u64 + 1).read_to_end(&mut out) {
        Ok(_) => {}
        Err(e) if e.raw_os_error() == Some(libc::ESRCH) => return Ok(None),
        Err(_) => return Err(WalkError::Io),
    }
    if out.len() > max {
        return Err(WalkError::Unsafe);
    }
    Ok(Some(out))
}

/// The longest name of a file, in bytes.
const MAX_NAME: usize = 255;

/// Whether looking for `path` failed because nothing is there, so nothing can
/// be another name of it.
pub(crate) fn is_nowhere(e: &std::io::Error, path: &Path) -> bool {
    match e.raw_os_error() {
        Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP) => true,
        // Nor can there be a file whose name is longer than names can be. One
        // such line must not stop every call on the host.
        Some(libc::ENAMETOOLONG) => path.iter().any(|name| name.len() > MAX_NAME),
        _ => false,
    }
}

/// Where the absolute `path` leads, with every link on the way followed. Of
/// one that is not there, the part that is there is followed: the rest can
/// still be made, and is then found at that place.
pub(crate) fn leads_to(path: &Path) -> Result<String, ()> {
    for at in path.ancestors() {
        match std::fs::canonicalize(at) {
            Ok(mut real) => {
                let rest = path.strip_prefix(at).map_err(|_| ())?;
                if !rest.as_os_str().is_empty() {
                    real.push(rest);
                }
                return real.into_os_string().into_string().map_err(|_| ());
            }
            Err(e) if is_nowhere(&e, at) => {}
            Err(_) => return Err(()),
        }
    }
    Err(())
}

/// The name as text if it is a number (a process or a task of `/proc`).
pub(crate) fn numbered(name: &OsStr) -> Option<&str> {
    name.to_str()
        .filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// The names in an absolute path, or `None` if it is not an absolute path
/// of plain components.
fn components(path: &Path) -> Option<Vec<&OsStr>> {
    let mut it = path.components();
    if it.next() != Some(Component::RootDir) {
        return None;
    }
    it.map(|c| match c {
        Component::Normal(n) => Some(n),
        _ => None,
    })
    .collect()
}

/// Whether the access ACL in `xattr` (the value of `system.posix_acl_access`)
/// gives anyone but `trusted_uid` write. Anything that does not parse counts
/// as giving it.
///
/// What counts is what is *effective*: the permissions of the named users,
/// the owning group and the named groups are limited by the mask entry when
/// there is one (so an entry that says `rwx` under an `r-x` mask grants no
/// write). The other entry is not masked, and the owner's (`user_obj`) is the
/// trusted user's own, which the caller has checked.
pub(crate) fn acl_grants_write(xattr: &[u8], trusted_uid: u32) -> bool {
    const USER: u16 = 2;
    const GROUP_OBJ: u16 = 4;
    const GROUP: u16 = 8;
    const MASK: u16 = 0x10;
    const OTHER: u16 = 0x20;
    if xattr.len() < 4 || !(xattr.len() - 4).is_multiple_of(8) || xattr[..4] != 2u32.to_le_bytes() {
        return true;
    }
    let (entries, _) = xattr[4..].as_chunks::<8>();
    let field = |e: &[u8; 8]| {
        (
            u16::from_le_bytes([e[0], e[1]]),
            u16::from_le_bytes([e[2], e[3]]),
            u32::from_le_bytes([e[4], e[5], e[6], e[7]]),
        )
    };
    // A mask limits every entry it applies to; more than one is anded in.
    let mask = entries
        .iter()
        .map(field)
        .filter(|(tag, _, _)| *tag == MASK)
        .fold(7u16, |acc, (_, perm, _)| acc & perm);
    entries.iter().map(field).any(|(tag, perm, id)| match tag {
        USER => perm & mask & 2 != 0 && id != trusted_uid,
        GROUP_OBJ | GROUP => perm & mask & 2 != 0,
        OTHER => perm & 2 != 0,
        _ => false,
    })
}

/// Why a private directory could not be opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DirError {
    /// Not there (and not made: the caller did not ask for that).
    Missing,
    /// There, but not closed to everyone but the trusted user, not that
    /// user's, or not a plain directory on a plain path.
    Unsafe,
    /// Anything else, including a failure to make it.
    Io,
}

/// The tree the installer works in: `/` outside the tests.
pub(crate) struct Fs {
    root: PathBuf,
    trusted_uid: u32,
}

impl Fs {
    pub(crate) fn new(root: PathBuf, trusted_uid: u32) -> Self {
        Self { root, trusted_uid }
    }

    /// Owned by the trusted user, a directory, and not writable by group or
    /// other, with no ACL that grants write to anyone else.
    fn check_dir(&self, fd: &OwnedFd) -> Result<(), WalkError> {
        let st = fstat(fd.as_raw_fd()).map_err(|_| WalkError::Io)?;
        if st.st_mode & libc::S_IFMT != libc::S_IFDIR || !self.only_trusted_writes(fd, &st)? {
            return Err(WalkError::Unsafe);
        }
        Ok(())
    }

    /// Whether the open file or directory is the trusted user's and nobody
    /// else can write to it, by its mode or by an ACL. `st` is its `fstat`.
    pub(crate) fn only_trusted_writes(
        &self,
        fd: &OwnedFd,
        st: &libc::stat,
    ) -> Result<bool, WalkError> {
        if st.st_uid != self.trusted_uid || st.st_mode & 0o022 != 0 {
            return Ok(false);
        }
        // `getxattr` takes a path: the descriptor's own, which names this
        // very inode whatever happens to the directories above it.
        let path =
            CString::new(format!("/proc/self/fd/{}", fd.as_raw_fd())).map_err(|_| WalkError::Io)?;
        let mut buf = [0u8; 4096];
        // SAFETY: both strings are NUL-terminated; `buf` is valid for its length.
        let n = unsafe {
            libc::getxattr(
                path.as_ptr(),
                c"system.posix_acl_access".as_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
            )
        };
        if n < 0 {
            return match errno() {
                // No ACL, or a file system that has none.
                libc::ENODATA | libc::ENOTSUP => Ok(true),
                // Longer than any ACL this host needs: not trusted.
                libc::ERANGE => Ok(false),
                _ => Err(WalkError::Io),
            };
        }
        Ok(!acl_grants_write(&buf[..n as usize], self.trusted_uid))
    }

    /// Opens the directory at the absolute `path` (under the root), checking
    /// the root and every directory down to it, itself included.
    pub(crate) fn open_dir(&self, path: &Path) -> Result<OwnedFd, WalkError> {
        let names = components(path).ok_or(WalkError::Unsafe)?;
        let root = cstring(self.root.as_os_str()).map_err(|_| WalkError::Io)?;
        // SAFETY: `root` is NUL-terminated and outlives the call.
        let raw = unsafe {
            libc::open(
                root.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            return Err(walk_errno(errno()));
        }
        // SAFETY: the call succeeded, so `raw` is a new descriptor.
        let mut cur = unsafe { OwnedFd::from_raw_fd(raw) };
        self.check_dir(&cur)?;
        for name in names {
            let next = openat(
                cur.as_raw_fd(),
                name,
                libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW,
                0,
            )
            .map_err(walk_errno)?;
            self.check_dir(&next)?;
            cur = next;
        }
        Ok(cur)
    }

    /// Opens the directory at `dir` (under the root) for reading and syncing,
    /// after checking the walk to it and that it is closed to everyone but the
    /// trusted user. With `create`, a missing directory is made (`0700`, in a
    /// parent that must itself pass the walk). Its parent is then synced even
    /// when it was there: an earlier call may have made it and failed to.
    pub(crate) fn open_private_dir(&self, dir: &Path, create: bool) -> Result<OwnedFd, DirError> {
        let walk = |e: WalkError| match e {
            WalkError::Missing => DirError::Missing,
            WalkError::Unsafe | WalkError::TooLong => DirError::Unsafe,
            WalkError::Io => DirError::Io,
        };
        let fd = match self.open_dir(dir) {
            Ok(fd) if !create => fd,
            Err(e) if !(create && matches!(e, WalkError::Missing)) => return Err(walk(e)),
            Ok(_) | Err(_) => {
                let name = dir.file_name().ok_or(DirError::Unsafe)?;
                let parent_path = dir.parent().ok_or(DirError::Unsafe)?;
                let parent = self.open_dir(parent_path).map_err(walk)?;
                let c = cstring(name).map_err(|_| DirError::Io)?;
                // data-inventory: helper-fsx-private-dir
                // SAFETY: `c` is NUL-terminated and outlives the call; the
                // parent is an open directory.
                let made = unsafe { libc::mkdirat(parent.as_raw_fd(), c.as_ptr(), 0o700) };
                // Someone else made it first: it is looked at like any other.
                if made != 0 && errno() != libc::EEXIST {
                    return Err(DirError::Io);
                }
                let sync = Fs::reopen_dir(&parent).map_err(|_| DirError::Io)?;
                // SAFETY: a plain call on a descriptor this function holds.
                if unsafe { libc::fsync(sync.as_raw_fd()) } != 0 {
                    return Err(DirError::Io);
                }
                self.open_dir(dir).map_err(walk)?
            }
        };
        // The walk checked who may write; a private directory is also closed to
        // reading.
        let st = fstat(fd.as_raw_fd()).map_err(|_| DirError::Io)?;
        if st.st_mode & 0o077 != 0 {
            return Err(DirError::Unsafe);
        }
        Fs::reopen_dir(&fd).map_err(|_| DirError::Io)
    }

    /// Reads a regular file of the host's own whole, up to `max` bytes: it
    /// must be owned by the trusted user and not writable by group or other,
    /// in a directory that passes the walk. Longer is `Unsafe`.
    pub(crate) fn read_file(&self, path: &Path, max: usize) -> Result<Vec<u8>, WalkError> {
        let name = path.file_name().ok_or(WalkError::Unsafe)?;
        let parent = self.open_dir(path.parent().ok_or(WalkError::Unsafe)?)?;
        // Without blocking, so a FIFO put in the file's place cannot hold
        // the installer (and the lock it will want) in `open`; only a
        // regular file, which the check below makes sure of, is read.
        let fd = openat(
            parent.as_raw_fd(),
            name,
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            0,
        )
        .map_err(walk_errno)?;
        let st = fstat(fd.as_raw_fd()).map_err(|_| WalkError::Io)?;
        if st.st_mode & libc::S_IFMT != libc::S_IFREG
            || st.st_uid != self.trusted_uid
            || st.st_mode & 0o022 != 0
        {
            return Err(WalkError::Unsafe);
        }
        let mut out = Vec::new();
        File::from(fd)
            .take(max as u64 + 1)
            .read_to_end(&mut out)
            .map_err(|_| WalkError::Io)?;
        if out.len() > max {
            return Err(WalkError::TooLong);
        }
        Ok(out)
    }

    /// Reads a file that needs no trust (`/etc/passwd` and the like are
    /// checked by what they say, not by who may write them: a run user who
    /// could write them has root already), as [`read_regular`] does: the
    /// host's own files may be links, and what is no regular file is `Unsafe`
    /// and is not opened.
    pub(crate) fn read_plain(&self, path: &Path, max: usize) -> Result<Option<Vec<u8>>, WalkError> {
        read_regular(&self.under_root(path)?, max, false)
    }

    /// [`Self::read_plain`] for a configuration file, which the kernel does
    /// not make up: the name of one can come from a setting or from a command
    /// line.
    pub(crate) fn read_config(
        &self,
        path: &Path,
        max: usize,
    ) -> Result<Option<Vec<u8>>, WalkError> {
        read_regular(&self.under_root(path)?, max, true)
    }

    fn under_root(&self, path: &Path) -> Result<PathBuf, WalkError> {
        let below = path.strip_prefix("/").map_err(|_| WalkError::Unsafe)?;
        Ok(self.root.join(below))
    }

    /// The user this tree trusts: root outside the tests.
    pub(crate) fn trusted_uid(&self) -> u32 {
        self.trusted_uid
    }

    /// The directory the tree is under (for tests that build one).
    #[cfg(test)]
    pub(crate) fn root(&self) -> &Path {
        &self.root
    }

    /// Whether a directory that needs no trust has any entry. A path that is
    /// not there (or not a directory) has none; one that cannot be read is
    /// `Io`.
    pub(crate) fn has_entry(&self, path: &Path) -> Result<bool, WalkError> {
        let full = self
            .root
            .join(path.strip_prefix("/").map_err(|_| WalkError::Unsafe)?);
        match std::fs::read_dir(&full) {
            Ok(mut entries) => match entries.next() {
                None => Ok(false),
                Some(Ok(_)) => Ok(true),
                Some(Err(_)) => Err(WalkError::Io),
            },
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                Ok(false)
            }
            Err(_) => Err(WalkError::Io),
        }
    }

    /// The names in a directory that needs no trust (the numbered entries of
    /// `/proc`, and the tasks of a process), at most `max` of them: more is
    /// `Unsafe`. Missing (or gone while it was listed) is `Missing`.
    pub(crate) fn list_plain(&self, path: &Path, max: usize) -> Result<Vec<OsString>, WalkError> {
        let full = self
            .root
            .join(path.strip_prefix("/").map_err(|_| WalkError::Unsafe)?);
        // A `/proc` directory of a process that ended says `ENOENT` or `ESRCH`.
        let gone = |e: &io::Error| {
            e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ESRCH)
        };
        let walk = |e: io::Error| {
            if gone(&e) {
                WalkError::Missing
            } else {
                WalkError::Io
            }
        };
        let mut names = Vec::new();
        for entry in std::fs::read_dir(&full).map_err(walk)? {
            let entry = entry.map_err(walk)?;
            if names.len() == max {
                return Err(WalkError::Unsafe);
            }
            names.push(entry.file_name());
        }
        Ok(names)
    }

    /// Where the symlink at `path` (a `/proc/<pid>/fd` entry) leads, as the
    /// kernel says it. Missing, or gone while it was read (`ESRCH`), is
    /// `Ok(None)`.
    pub(crate) fn read_link_plain(&self, path: &Path) -> Result<Option<PathBuf>, WalkError> {
        let full = self
            .root
            .join(path.strip_prefix("/").map_err(|_| WalkError::Unsafe)?);
        match std::fs::read_link(full) {
            Ok(target) => Ok(Some(target)),
            Err(e)
                if e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ESRCH) =>
            {
                Ok(None)
            }
            Err(_) => Err(WalkError::Io),
        }
    }

    /// Opens a directory again for reading (an `O_PATH` descriptor can be
    /// walked through but not read or synced).
    pub(crate) fn reopen_dir(dir: &OwnedFd) -> Result<OwnedFd, i32> {
        openat(
            dir.as_raw_fd(),
            OsStr::new("."),
            libc::O_RDONLY | libc::O_DIRECTORY,
            0,
        )
    }

    /// Puts `content` at the absolute `path`, owned by the trusted user and
    /// `gid`, with `mode`: written to a new file next to it, set to its final
    /// owner and mode before the first byte goes in, synced, and renamed onto
    /// the destination. `before_write` runs once the owner and mode are set
    /// (the tests look at the file there); an error from it fails the write.
    ///
    /// Refusals: `no_parent`, `parent_unsafe`, `destination_unsafe`,
    /// `write_failed` (nothing is in place), and `write_unsynced` (the file
    /// is in place, but the directory could not be synced: it is not known
    /// to be on disk).
    pub(crate) fn install(
        &self,
        path: &str,
        content: &[u8],
        gid: u32,
        mode: u32,
        before_write: &mut dyn FnMut(&File) -> io::Result<()>,
    ) -> Result<(), &'static str> {
        let path = Path::new(path);
        let name = path.file_name().ok_or(reason::PARENT_UNSAFE)?;
        // A destination named as an install names its temporary file would be
        // taken for a leftover and removed by a later install's sweep. Every
        // name with the prefix is refused, as Ferrowarden refuses it, not only
        // the exact form the sweep looks for.
        if name.as_bytes().starts_with(INSTALL_TEMP.as_bytes()) {
            return Err(reason::DESTINATION_UNSAFE);
        }
        let parent = self
            .open_dir(path.parent().ok_or(reason::PARENT_UNSAFE)?)
            .map_err(|e| match e {
                WalkError::Missing => reason::NO_PARENT,
                WalkError::Unsafe | WalkError::TooLong | WalkError::Io => reason::PARENT_UNSAFE,
            })?;
        let pfd = parent.as_raw_fd();

        match fstatat_nofollow(pfd, name) {
            Ok(st) => {
                if st.st_mode & libc::S_IFMT != libc::S_IFREG || st.st_nlink != 1 {
                    return Err(reason::DESTINATION_UNSAFE);
                }
            }
            Err(libc::ENOENT) => {}
            Err(_) => return Err(reason::DESTINATION_UNSAFE),
        }

        // Opened before anything is created, so a failure to open it is
        // not found after the rename.
        let sync_dir = Self::reopen_dir(&parent).map_err(|_| reason::WRITE_FAILED)?;
        // A name of fixed length that does not come from the destination's,
        // so a destination name at the limit still has room for its temp
        // name.
        let mut random = [0u8; 16];
        fill_random(&mut random).map_err(|_| reason::WRITE_FAILED)?;
        let temp = OsString::from(format!("{INSTALL_TEMP}{}", hex(&random)));

        let fd = openat(
            pfd,
            &temp,
            // data-inventory: helper-fsx-install
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW,
            0o600,
        )
        .map_err(|_| reason::WRITE_FAILED)?;
        let result = self.fill_and_rename(
            File::from(fd),
            pfd,
            &temp,
            name,
            content,
            gid,
            mode,
            before_write,
            &sync_dir,
        );
        // After the rename the temp name is gone, so only a failure before
        // it has something to clean up.
        // data-inventory: helper-fsx-install
        if result == Err(reason::WRITE_FAILED) {
            unlinkat(pfd, &temp);
        }
        result
    }

    /// Removes the temporary files an earlier install left in the directory
    /// of the absolute `path` (it was killed before its rename, or its own
    /// removal failed): they hold the credential values of that install's
    /// content. The caller holds the protected-file lock exclusively, and
    /// only an install makes such a name, so none found is another call's.
    ///
    /// A leftover is a name `.fwinst-` and 32 lowercase hex digits that is a
    /// regular file of the trusted user with one name, and for which
    /// `installed` (given the name's full path and the file's identity)
    /// says no: a file an install put there under such a name (no release
    /// refuses it before this one) has a record of what was written, and
    /// stays. Anything else is left alone, whatever its name. Best effort: a
    /// name that cannot be examined or removed stays, and the next install
    /// there tries again; so do the names past the first [`SWEEP_MAX_NAMES`]
    /// of this form. The removals are synced
    /// with the directory when the install's own file is in place. Returns
    /// how many were removed.
    pub(crate) fn sweep_install_temps(
        &self,
        path: &str,
        installed: &mut dyn FnMut(&str, FileId) -> bool,
    ) -> usize {
        let Some((parent, _)) = path.rsplit_once('/') else {
            return 0;
        };
        let parent = if parent.is_empty() { "/" } else { parent };
        let Ok(dir) = self.open_dir(Path::new(parent)) else {
            return 0;
        };
        let Ok(dir) = Self::reopen_dir(&dir) else {
            return 0;
        };
        self.sweep_temps(&dir, SWEEP_MAX_NAMES, &mut |name, id| {
            let full = format!(
                "{}/{}",
                parent.trim_end_matches('/'),
                name.to_string_lossy()
            );
            // A name that is not UTF-8 is no install's temp name anyway.
            installed(&full, id)
        })
    }

    /// The identity of the file at the absolute `path` (under the root),
    /// links followed, or `None` when there is nothing there. `Err` when that
    /// cannot be told.
    pub(crate) fn identity(&self, path: &str) -> Result<Option<FileId>, ()> {
        let full = self.under_root(Path::new(path)).map_err(|_| ())?;
        match std::fs::metadata(full) {
            Ok(m) => Ok(Some((m.dev(), m.ino()))),
            Err(e) if is_nowhere(&e, Path::new(path)) => Ok(None),
            Err(_) => Err(()),
        }
    }

    /// The sweep of `sweep_install_temps` in `dir`, a descriptor that can be
    /// read, through at most `max` names of the form.
    fn sweep_temps(
        &self,
        dir: &OwnedFd,
        max: usize,
        installed: &mut dyn FnMut(&OsStr, FileId) -> bool,
    ) -> usize {
        // Listed through a descriptor of its own: a listing moves the
        // position of the descriptor it reads.
        let Ok(own) = Self::reopen_dir(dir) else {
            return 0;
        };
        // Only names of the form count: other files, however many, hide no
        // leftover.
        let Ok(listing) = super::spent::list_matching(&own, max, &is_install_temp) else {
            return 0;
        };
        let mut removed = 0;
        for name in &listing.names {
            let Ok(st) = fstatat_nofollow(dir.as_raw_fd(), name) else {
                continue;
            };
            if st.st_mode & libc::S_IFMT == libc::S_IFREG
                && st.st_uid == self.trusted_uid
                && st.st_nlink == 1
                && !installed(name, (st.st_dev, st.st_ino))
            {
                // data-inventory: install-file
                unlinkat(dir.as_raw_fd(), name);
                if matches!(fstatat_nofollow(dir.as_raw_fd(), name), Err(libc::ENOENT)) {
                    removed += 1;
                }
            }
        }
        removed
    }

    #[allow(clippy::too_many_arguments)]
    fn fill_and_rename(
        &self,
        mut file: File,
        pfd: RawFd,
        temp: &OsStr,
        name: &OsStr,
        content: &[u8],
        gid: u32,
        mode: u32,
        before_write: &mut dyn FnMut(&File) -> io::Result<()>,
        sync_dir: &OwnedFd,
    ) -> Result<(), &'static str> {
        self.fill(&mut file, content, gid, mode, before_write)
            .map_err(|_| reason::WRITE_FAILED)?;
        drop(file);
        let from = cstring(temp).map_err(|_| reason::WRITE_FAILED)?;
        let to = cstring(name).map_err(|_| reason::WRITE_FAILED)?;
        // data-inventory: helper-fsx-install
        // SAFETY: both names are NUL-terminated and outlive the call.
        if unsafe { libc::renameat(pfd, from.as_ptr(), pfd, to.as_ptr()) } != 0 {
            return Err(reason::WRITE_FAILED);
        }
        // The file is in place from here on, so a failure is no longer "not
        // written": it is not known to be on disk.
        // SAFETY: a plain call on a descriptor this function holds.
        if unsafe { libc::fsync(sync_dir.as_raw_fd()) } != 0 {
            return Err(reason::WRITE_UNSYNCED);
        }
        Ok(())
    }

    /// Gives the new file its owner and mode, then its content, synced.
    fn fill(
        &self,
        file: &mut File,
        content: &[u8],
        gid: u32,
        mode: u32,
        before_write: &mut dyn FnMut(&File) -> io::Result<()>,
    ) -> io::Result<()> {
        let raw = file.as_raw_fd();
        // data-inventory: helper-fsx-install
        // SAFETY: plain calls on a descriptor this function owns.
        if unsafe { libc::fchown(raw, self.trusted_uid, gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // A default ACL on the parent gives a new file an access ACL of its
        // own, whose named entries the mode does not remove: with 0640 the
        // mask would let a named user read the file. So the file keeps no
        // ACL at all, only its owner, group and mode.
        // data-inventory: helper-fsx-install
        // SAFETY: a NUL-terminated name and a descriptor this function owns.
        if unsafe { libc::fremovexattr(raw, c"system.posix_acl_access".as_ptr()) } != 0 {
            match errno() {
                libc::ENODATA | libc::ENOTSUP => {}
                _ => return Err(io::Error::last_os_error()),
            }
        }
        // data-inventory: helper-fsx-install
        // SAFETY: as above.
        if unsafe { libc::fchmod(raw, mode as libc::mode_t) } != 0 {
            return Err(io::Error::last_os_error());
        }
        before_write(file)?;
        file.write_all(content)?;
        file.sync_all()
    }
}

/// The prefix of an install's temporary file; 32 lowercase hex digits follow.
const INSTALL_TEMP: &str = ".fwinst-";

/// The most leftover-shaped names of one directory an install looks at.
const SWEEP_MAX_NAMES: usize = 100_000;

/// A file's device and inode: the same file, by whatever path it is reached.
pub(crate) type FileId = (u64, u64);

/// Whether `name` is one an install gives its temporary file.
pub(crate) fn is_install_temp(name: &OsStr) -> bool {
    name.as_bytes()
        .strip_prefix(INSTALL_TEMP.as_bytes())
        .is_some_and(|h| h.len() == 32 && h.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

/// Replaces `name` in `dir` with `content`, so that a crash leaves the old
/// file or the new one and never half of one: written to a new file next to
/// it (`<temp_prefix><16 hex>`, root-only `0600`, owned by whoever the
/// process runs as), synced, renamed onto the name, and the directory synced.
/// `dir` must be a descriptor that can be synced (not `O_PATH`). `Err` means
/// the new content is not known to be on disk; the temporary file is removed
/// when it was made, and an old file that is there stays until the rename.
pub(crate) fn write_atomic(
    dir: &OwnedFd,
    name: &OsStr,
    temp_prefix: &str,
    content: &[u8],
) -> Result<(), ()> {
    let mut random = [0u8; 8];
    fill_random(&mut random).map_err(|_| ())?;
    let temp = OsString::from(format!("{temp_prefix}{}", hex(&random)));
    let fd = openat(
        dir.as_raw_fd(),
        &temp,
        // data-inventory: helper-fsx-write-atomic
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW,
        0o600,
    )
    .map_err(|_| ())?;
    let mut file = File::from(fd);
    // data-inventory: helper-fsx-write-atomic
    // `fchmod` so the mode is `0600` whatever the process's umask says.
    // SAFETY: a plain call on a descriptor this function owns.
    let fixed = unsafe { libc::fchmod(file.as_raw_fd(), 0o600) } == 0;
    let done = fixed && file.write_all(content).is_ok() && file.sync_all().is_ok();
    drop(file);
    let renamed = done
        && match (cstring(&temp), cstring(name)) {
            (Ok(from), Ok(to)) => {
                let d = dir.as_raw_fd();
                // data-inventory: helper-fsx-write-atomic
                // SAFETY: both names are NUL-terminated and outlive the call.
                unsafe { libc::renameat(d, from.as_ptr(), d, to.as_ptr()) == 0 }
            }
            _ => false,
        };
    // data-inventory: helper-fsx-write-atomic
    if !renamed {
        unlinkat(dir.as_raw_fd(), &temp);
        return Err(());
    }
    // SAFETY: a plain call on a descriptor the caller holds.
    if unsafe { libc::fsync(dir.as_raw_fd()) } != 0 {
        return Err(());
    }
    Ok(())
}

/// Reads the whole file `name` of `dir` (a descriptor that can be read, not
/// `O_PATH`), up to `max` bytes. `Ok(None)` is no such name. Anything else
/// that is not as the installer leaves its own records is `Err`: not a
/// regular file, not owned by `owner`, readable or writable by anyone else,
/// linked from elsewhere, a symlink, longer than `max`, or unreadable. It
/// never blocks on a FIFO put in a record's place.
pub(crate) fn read_record(
    dir: &OwnedFd,
    name: &OsStr,
    owner: u32,
    max: usize,
) -> Result<Option<Vec<u8>>, ()> {
    let fd = match openat(
        dir.as_raw_fd(),
        name,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        0,
    ) {
        Ok(fd) => fd,
        Err(libc::ENOENT) => return Ok(None),
        Err(_) => return Err(()),
    };
    let st = fstat(fd.as_raw_fd()).map_err(|_| ())?;
    if st.st_mode & libc::S_IFMT != libc::S_IFREG
        || st.st_uid != owner
        || st.st_mode & 0o077 != 0
        || st.st_nlink != 1
    {
        return Err(());
    }
    let mut bytes = Vec::new();
    File::from(fd)
        .take(max as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ())?;
    // One byte more than allowed was read: a longer file is not ours.
    if bytes.len() > max {
        return Err(());
    }
    Ok(Some(bytes))
}

/// Random bytes from the kernel.
pub(crate) fn fill_random(buf: &mut [u8]) -> io::Result<()> {
    let mut done = 0;
    while done < buf.len() {
        // SAFETY: the pointer and length are of the unfilled part of `buf`.
        let n = unsafe { libc::getrandom(buf[done..].as_mut_ptr().cast(), buf.len() - done, 0) };
        if n < 0 {
            if errno() == libc::EINTR {
                continue;
            }
            return Err(io::Error::last_os_error());
        }
        done += n as usize;
    }
    Ok(())
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};

    use super::*;

    fn uid() -> u32 {
        // SAFETY: no arguments, cannot fail.
        unsafe { libc::geteuid() }
    }

    fn gid() -> u32 {
        // SAFETY: no arguments, cannot fail.
        unsafe { libc::getegid() }
    }

    fn tree() -> (tempfile::TempDir, Fs) {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
        (dir, Fs::new(root, uid()))
    }

    fn mkdir(fs: &Fs, rel: &str, mode: u32) -> PathBuf {
        let p = fs.root.join(rel);
        std::fs::create_dir_all(&p).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        p
    }

    fn install(fs: &Fs, path: &str, content: &[u8]) -> Result<(), &'static str> {
        fs.install(path, content, gid(), 0o600, &mut |_| Ok(()))
    }

    #[test]
    fn walk_opens_a_safe_directory() {
        let (_d, fs) = tree();
        mkdir(&fs, "srv/app", 0o755);
        assert!(fs.open_dir(Path::new("/srv/app")).is_ok());
        assert!(fs.open_dir(Path::new("/")).is_ok());
    }

    #[test]
    fn walk_refuses_a_symlink_component() {
        let (_d, fs) = tree();
        mkdir(&fs, "real/app", 0o755);
        symlink(fs.root.join("real"), fs.root.join("link")).unwrap();
        assert_eq!(
            fs.open_dir(Path::new("/link/app")).unwrap_err(),
            WalkError::Unsafe
        );
        // A symlink as the last component too.
        symlink(fs.root.join("real/app"), fs.root.join("real/ln")).unwrap();
        assert_eq!(
            fs.open_dir(Path::new("/real/ln")).unwrap_err(),
            WalkError::Unsafe
        );
    }

    #[test]
    fn walk_refuses_group_or_other_writable_directories() {
        let (_d, fs) = tree();
        mkdir(&fs, "a", 0o775);
        mkdir(&fs, "a/b", 0o755);
        assert_eq!(
            fs.open_dir(Path::new("/a/b")).unwrap_err(),
            WalkError::Unsafe
        );
        mkdir(&fs, "c", 0o757);
        assert_eq!(fs.open_dir(Path::new("/c")).unwrap_err(), WalkError::Unsafe);
        // The final directory is checked too, and so is the root.
        mkdir(&fs, "d", 0o777);
        assert_eq!(fs.open_dir(Path::new("/d")).unwrap_err(), WalkError::Unsafe);
        std::fs::set_permissions(&fs.root, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert_eq!(fs.open_dir(Path::new("/")).unwrap_err(), WalkError::Unsafe);
    }

    #[test]
    fn walk_refuses_another_owner() {
        let (_d, root) = tree();
        mkdir(&root, "a", 0o755);
        let other = Fs::new(root.root.clone(), uid().wrapping_add(1));
        assert_eq!(
            other.open_dir(Path::new("/a")).unwrap_err(),
            WalkError::Unsafe
        );
    }

    #[test]
    fn walk_reports_a_missing_directory_and_a_file_in_the_way() {
        let (_d, fs) = tree();
        mkdir(&fs, "srv", 0o755);
        assert_eq!(
            fs.open_dir(Path::new("/srv/nope/x")).unwrap_err(),
            WalkError::Missing
        );
        std::fs::write(fs.root.join("srv/file"), b"x").unwrap();
        assert_eq!(
            fs.open_dir(Path::new("/srv/file")).unwrap_err(),
            WalkError::Unsafe
        );
    }

    #[test]
    fn walk_refuses_a_path_that_is_not_plain() {
        let (_d, fs) = tree();
        for p in ["relative", "/a/../b"] {
            assert_eq!(
                fs.open_dir(Path::new(p)).unwrap_err(),
                WalkError::Unsafe,
                "{p}"
            );
        }
    }

    #[test]
    fn acl_entries() {
        fn acl(entries: &[(u16, u16, u32)]) -> Vec<u8> {
            let mut v = 2u32.to_le_bytes().to_vec();
            for (tag, perm, id) in entries {
                v.extend_from_slice(&tag.to_le_bytes());
                v.extend_from_slice(&perm.to_le_bytes());
                v.extend_from_slice(&id.to_le_bytes());
            }
            v
        }
        let none = u32::MAX;
        // user_obj rwx, group_obj r-x, other r-x: nothing for anyone else.
        assert!(!acl_grants_write(
            &acl(&[(1, 7, none), (4, 5, none), (0x20, 5, none)]),
            0
        ));
        // A named user with write, and the trusted user's own entry.
        assert!(acl_grants_write(&acl(&[(1, 7, none), (2, 2, 1000)]), 0));
        assert!(!acl_grants_write(&acl(&[(1, 7, none), (2, 7, 0)]), 0));
        assert!(acl_grants_write(&acl(&[(8, 2, 5)]), 0));
        assert!(acl_grants_write(&acl(&[(0x20, 2, none)]), 0));
        // A read-only named group is fine, and the mask is not a grant.
        assert!(!acl_grants_write(&acl(&[(8, 4, 5), (0x10, 7, none)]), 0));
        // Not an ACL: refused.
        assert!(acl_grants_write(b"", 0));
        assert!(acl_grants_write(&[1, 0, 0, 0], 0));
        assert!(acl_grants_write(&[2, 0, 0, 0, 1], 0));
    }

    #[test]
    fn acl_entries_are_limited_by_the_mask() {
        fn acl(entries: &[(u16, u16, u32)]) -> Vec<u8> {
            let mut v = 2u32.to_le_bytes().to_vec();
            for (tag, perm, id) in entries {
                v.extend_from_slice(&tag.to_le_bytes());
                v.extend_from_slice(&perm.to_le_bytes());
                v.extend_from_slice(&id.to_le_bytes());
            }
            v
        }
        let none = u32::MAX;
        let (user_obj, user, group_obj, group, mask, other) = (1, 2, 4, 8, 0x10, 0x20);
        // rwx for a named user under an r-x mask: no write in effect.
        let masked = |tag: u16, id: u32, mask_perm: u16| {
            acl(&[
                (user_obj, 7, none),
                (tag, 7, id),
                (mask, mask_perm, none),
                (other, 5, none),
                (group_obj, 5, none),
            ])
        };
        assert!(!acl_grants_write(&masked(user, 1000, 5), 0));
        assert!(acl_grants_write(&masked(user, 1000, 7), 0));
        assert!(acl_grants_write(&masked(user, 1000, 2), 0));
        // The same for a named group, and for the owning group's own entry.
        assert!(!acl_grants_write(&masked(group, 50, 5), 0));
        assert!(acl_grants_write(&masked(group, 50, 7), 0));
        assert!(!acl_grants_write(
            &acl(&[
                (user_obj, 7, none),
                (group_obj, 7, none),
                (mask, 5, none),
                (other, 0, none)
            ]),
            0
        ));
        assert!(acl_grants_write(
            &acl(&[
                (user_obj, 7, none),
                (group_obj, 7, none),
                (mask, 7, none),
                (other, 0, none)
            ]),
            0
        ));
        // The mask does not reach `other`, so a write there counts under it.
        assert!(acl_grants_write(
            &acl(&[(user_obj, 7, none), (mask, 0, none), (other, 2, none)]),
            0
        ));
        // The trusted user's own named entry is fine under any mask; the
        // owner's entry is not masked and is the trusted user's.
        assert!(!acl_grants_write(&masked(user, 0, 7), 0));
        assert!(!acl_grants_write(
            &acl(&[(user_obj, 7, none), (mask, 0, none), (other, 0, none)]),
            0
        ));
        // Without a mask nothing is limited.
        assert!(acl_grants_write(
            &acl(&[(user_obj, 7, none), (user, 7, 1000)]),
            0
        ));
    }

    #[test]
    fn read_file_checks_owner_mode_and_kind() {
        let (_d, fs) = tree();
        mkdir(&fs, "etc", 0o755);
        let file = fs.root.join("etc/f");
        std::fs::write(&file, b"hello").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(fs.read_file(Path::new("/etc/f"), 10).unwrap(), b"hello");
        assert_eq!(
            fs.read_file(Path::new("/etc/f"), 4).unwrap_err(),
            WalkError::TooLong
        );
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o664)).unwrap();
        assert_eq!(
            fs.read_file(Path::new("/etc/f"), 10).unwrap_err(),
            WalkError::Unsafe
        );
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        symlink(&file, fs.root.join("etc/ln")).unwrap();
        assert!(fs.read_file(Path::new("/etc/ln"), 10).is_err());
        mkdir(&fs, "etc/dir", 0o755);
        assert!(fs.read_file(Path::new("/etc/dir"), 10).is_err());
        assert_eq!(
            fs.read_file(Path::new("/etc/missing"), 10).unwrap_err(),
            WalkError::Missing
        );
    }

    #[test]
    fn a_fifo_is_not_opened_for_reading_in_a_file_s_place() {
        let (_d, fs) = tree();
        mkdir(&fs, "etc", 0o755);
        let fifo = CString::new(fs.root.join("etc/f").as_os_str().as_bytes()).unwrap();
        // SAFETY: a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o644) }, 0);
        let began = std::time::Instant::now();
        assert!(fs.read_file(Path::new("/etc/f"), 10).is_err());
        assert_eq!(
            fs.read_plain(Path::new("/etc/f"), 10).unwrap_err(),
            WalkError::Unsafe
        );
        assert!(began.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn read_plain_reads_what_it_should_and_says_what_is_missing() {
        let (_d, fs) = tree();
        mkdir(&fs, "etc", 0o755);
        std::fs::write(fs.root.join("etc/f"), b"hello").unwrap();
        assert_eq!(
            fs.read_plain(Path::new("/etc/f"), 10).unwrap().unwrap(),
            b"hello"
        );
        assert_eq!(
            fs.read_plain(Path::new("/etc/f"), 4).unwrap_err(),
            WalkError::Unsafe
        );
        assert_eq!(fs.read_plain(Path::new("/etc/none"), 10).unwrap(), None);
        // A directory is not a file.
        assert!(fs.read_plain(Path::new("/etc"), 10).is_err());
        // A symlink to a file is followed (the host's own may be one).
        symlink(fs.root.join("etc/f"), fs.root.join("etc/ln")).unwrap();
        assert_eq!(
            fs.read_plain(Path::new("/etc/ln"), 10).unwrap().unwrap(),
            b"hello"
        );
    }

    /// What is not a regular file is not even opened: for a device that alone
    /// can do something. The kernel says who opened a FIFO.
    #[test]
    fn what_is_no_regular_file_is_never_opened() {
        let (_d, fs) = tree();
        mkdir(&fs, "etc", 0o755);
        let path = CString::new(fs.root.join("etc/f").as_os_str().as_bytes()).unwrap();
        // SAFETY: a NUL-terminated path; plain calls with constant flags.
        let watch = unsafe {
            assert_eq!(libc::mkfifo(path.as_ptr(), 0o644), 0);
            let raw = libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC);
            assert!(raw >= 0);
            assert!(libc::inotify_add_watch(raw, path.as_ptr(), libc::IN_OPEN) >= 0);
            OwnedFd::from_raw_fd(raw)
        };
        let mut watch = File::from(watch);
        let mut events = [0u8; 256];
        for read in [Fs::read_plain, Fs::read_config] {
            assert_eq!(
                read(&fs, Path::new("/etc/f"), 10).unwrap_err(),
                WalkError::Unsafe
            );
            let none = watch.read(&mut events).unwrap_err();
            assert_eq!(none.kind(), io::ErrorKind::WouldBlock);
        }
        // The watch does see an open.
        drop(openat(
            libc::AT_FDCWD,
            fs.root.join("etc/f").as_os_str(),
            libc::O_RDONLY | libc::O_NONBLOCK,
            0,
        ));
        assert!(watch.read(&mut events).unwrap() > 0);
    }

    #[test]
    fn a_configuration_file_is_none_of_the_kernels() {
        let (_d, fs) = tree();
        mkdir(&fs, "etc", 0o755);
        symlink("/proc/version", fs.root.join("etc/f")).unwrap();
        let path = Path::new("/etc/f");
        assert!(fs.read_plain(path, 4096).unwrap().is_some());
        assert_eq!(fs.read_config(path, 4096).unwrap_err(), WalkError::Unsafe);
        std::fs::remove_file(fs.root.join("etc/f")).unwrap();
        assert_eq!(fs.read_config(path, 4096).unwrap(), None);
        std::fs::write(fs.root.join("etc/f"), b"{}").unwrap();
        assert_eq!(fs.read_config(path, 4096).unwrap().unwrap(), b"{}");
    }

    #[test]
    fn where_a_path_leads() {
        let (_d, fs) = tree();
        mkdir(&fs, "a/b", 0o755);
        let at = |p: &str| std::fs::canonicalize(&fs.root).unwrap().join(p);
        symlink(at("a"), at("ln")).unwrap();
        symlink("loop", at("loop")).unwrap();
        let long = "x".repeat(MAX_NAME + 1);
        for (path, real) in [
            ("a/b", "a/b"),
            ("ln", "a"),
            ("ln/b", "a/b"),
            // Not there, or not yet: as far as there is something.
            ("ln/later/on", "a/later/on"),
            ("loop/x", "loop/x"),
            (&format!("ln/{long}"), &format!("a/{long}")),
        ] {
            assert_eq!(leads_to(&at(path)).unwrap(), at(real).to_str().unwrap());
        }
    }

    #[test]
    fn read_link_plain_reads_a_link_and_says_what_is_gone() {
        let (_d, fs) = tree();
        mkdir(&fs, "p", 0o755);
        symlink("socket:[12]", fs.root.join("p/3")).unwrap();
        assert_eq!(
            fs.read_link_plain(Path::new("/p/3")).unwrap(),
            Some(PathBuf::from("socket:[12]"))
        );
        assert_eq!(fs.read_link_plain(Path::new("/p/4")).unwrap(), None);
        // Not a link: an error, not "gone".
        std::fs::write(fs.root.join("p/file"), b"x").unwrap();
        assert_eq!(
            fs.read_link_plain(Path::new("/p/file")).unwrap_err(),
            WalkError::Io
        );
    }

    #[test]
    fn only_numbers_are_numbered() {
        for (name, want) in [
            ("12", Some("12")),
            ("0", Some("0")),
            ("", None),
            ("1a", None),
            ("-1", None),
            ("self", None),
        ] {
            assert_eq!(numbered(OsStr::new(name)), want, "{name}");
        }
    }

    #[test]
    fn list_plain_lists_and_is_bounded() {
        let (_d, fs) = tree();
        mkdir(&fs, "p", 0o755);
        for n in ["1", "2", "x"] {
            std::fs::write(fs.root.join("p").join(n), b"").unwrap();
        }
        let mut names = fs.list_plain(Path::new("/p"), 3).unwrap();
        names.sort();
        assert_eq!(names, ["1", "2", "x"].map(OsString::from));
        assert_eq!(
            fs.list_plain(Path::new("/p"), 2).unwrap_err(),
            WalkError::Unsafe
        );
        assert_eq!(
            fs.list_plain(Path::new("/nope"), 2).unwrap_err(),
            WalkError::Missing
        );
    }

    #[test]
    fn a_directory_that_cannot_be_synced_leaves_the_file_in_place_and_says_so() {
        let (_d, fs) = tree();
        let dir = mkdir(&fs, "srv", 0o755);
        let parent = fs.open_dir(Path::new("/srv")).unwrap();
        let temp = OsString::from(".f.fwinst-test");
        let name = OsString::from("f");
        let fd = openat(
            parent.as_raw_fd(),
            &temp,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
            0o600,
        )
        .unwrap();
        // A pipe cannot be synced: `fsync` says EINVAL, as a directory that
        // fails to reach the disk would say something.
        let (r, w) = {
            let mut fds = [0; 2];
            // SAFETY: room for two descriptors.
            assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
            // SAFETY: the call succeeded, so both are new descriptors.
            unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
        };
        let result = fs.fill_and_rename(
            File::from(fd),
            parent.as_raw_fd(),
            &temp,
            &name,
            b"content",
            gid(),
            0o600,
            &mut |_| Ok(()),
            &w,
        );
        drop(r);
        assert_eq!(result, Err(reason::WRITE_UNSYNCED));
        // The file is in place, whole, and no temp name is left.
        assert_eq!(std::fs::read(dir.join("f")).unwrap(), b"content");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
    }

    #[test]
    fn a_failure_before_the_rename_is_write_failed_and_leaves_nothing() {
        let (_d, fs) = tree();
        let dir = mkdir(&fs, "srv", 0o755);
        std::fs::write(dir.join("f"), b"old").unwrap();
        let r = fs.install("/srv/f", b"new", gid(), 0o600, &mut |_| {
            Err(io::Error::other("boom"))
        });
        assert_eq!(r, Err(reason::WRITE_FAILED));
        assert_eq!(std::fs::read(dir.join("f")).unwrap(), b"old");
    }

    #[test]
    fn install_writes_with_the_mode_and_replaces() {
        let (_d, fs) = tree();
        mkdir(&fs, "srv/app", 0o755);
        let dest = fs.root.join("srv/app/conf");
        install(&fs, "/srv/app/conf", b"one").unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"one");
        let meta = std::fs::metadata(&dest).unwrap();
        assert_eq!(meta.permissions().mode() & 0o7777, 0o600);
        assert_eq!(meta.uid(), uid());
        // A second call replaces it.
        fs.install("/srv/app/conf", b"two", gid(), 0o640, &mut |_| Ok(()))
            .unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"two");
        assert_eq!(
            std::fs::metadata(&dest).unwrap().permissions().mode() & 0o7777,
            0o640
        );
        // Nothing else is left in the directory.
        let names: Vec<_> = std::fs::read_dir(dest.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![OsString::from("conf")]);
    }

    #[test]
    fn a_destination_name_at_the_limit_installs() {
        let (_d, fs) = tree();
        mkdir(&fs, "srv/app", 0o755);
        let name = "n".repeat(250);
        install(&fs, &format!("/srv/app/{name}"), b"long").unwrap();
        assert_eq!(
            std::fs::read(fs.root.join("srv/app").join(&name)).unwrap(),
            b"long"
        );
        // Only the file is left: the temp name was not derived from it.
        assert_eq!(
            std::fs::read_dir(fs.root.join("srv/app")).unwrap().count(),
            1
        );
    }

    #[test]
    fn install_sets_owner_and_mode_before_the_first_byte() {
        let (_d, fs) = tree();
        mkdir(&fs, "srv", 0o755);
        let mut seen = None;
        fs.install("/srv/f", b"content", gid(), 0o640, &mut |f| {
            let st = fstat(f.as_raw_fd()).unwrap();
            seen = Some((st.st_mode & 0o7777, st.st_uid, st.st_gid, st.st_size));
            Ok(())
        })
        .unwrap();
        assert_eq!(seen, Some((0o640, uid(), gid(), 0)));
    }

    #[test]
    fn install_leaves_no_acl_a_default_acl_would_give() {
        let (_d, fs) = tree();
        let dir = mkdir(&fs, "srv", 0o755);
        // A default ACL: user_obj rw, a named user (uid 4242) r, group_obj
        // r, mask r, other none. A new file in `srv` inherits it as its
        // access ACL, and with 0640 the mask would let uid 4242 read.
        let mut acl = 2u32.to_le_bytes().to_vec();
        for (tag, perm, id) in [
            (1u16, 6u16, u32::MAX),
            (2, 4, 4242),
            (4, 4, u32::MAX),
            (0x10, 4, u32::MAX),
            (0x20, 0, u32::MAX),
        ] {
            acl.extend_from_slice(&tag.to_le_bytes());
            acl.extend_from_slice(&perm.to_le_bytes());
            acl.extend_from_slice(&id.to_le_bytes());
        }
        let cdir = CString::new(dir.as_os_str().as_bytes()).unwrap();
        // SAFETY: NUL-terminated strings; `acl` is valid for its length.
        let set = unsafe {
            libc::setxattr(
                cdir.as_ptr(),
                c"system.posix_acl_default".as_ptr(),
                acl.as_ptr().cast(),
                acl.len(),
                0,
            )
        };
        assert_eq!(set, 0, "this test needs a file system with ACLs");
        fs.install("/srv/f", b"content", gid(), 0o640, &mut |_| Ok(()))
            .unwrap();
        let cfile = CString::new(dir.join("f").as_os_str().as_bytes()).unwrap();
        let mut buf = [0u8; 256];
        // SAFETY: as above; `buf` is valid for its length.
        let n = unsafe {
            libc::getxattr(
                cfile.as_ptr(),
                c"system.posix_acl_access".as_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
            )
        };
        assert_eq!(n, -1, "the installed file has an access ACL");
        assert_eq!(errno(), libc::ENODATA);
        assert_eq!(
            std::fs::metadata(dir.join("f"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o640
        );
    }

    fn temp_name() -> String {
        let mut random = [0u8; 16];
        fill_random(&mut random).unwrap();
        format!(".fwinst-{}", hex(&random))
    }

    #[test]
    fn an_install_removes_what_a_killed_install_left_in_its_directory() {
        let (_d, fs) = tree();
        let dir = mkdir(&fs, "srv", 0o755);
        // Two leftovers, as a helper killed before its rename leaves them.
        let left = [temp_name(), temp_name()];
        for name in &left {
            // Random content: what a leftover holds is a credential's value.
            std::fs::write(dir.join(name), temp_name()).unwrap();
            std::fs::set_permissions(dir.join(name), std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
        assert_eq!(fs.sweep_install_temps("/srv/f", &mut |_, _| false), 2);
        assert_eq!(install(&fs, "/srv/f", b"new"), Ok(()));
        let mut names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        names.sort();
        assert_eq!(names, [OsString::from("f")]);
    }

    #[test]
    fn only_an_install_s_own_temporary_files_are_swept() {
        let (_d, fs) = tree();
        let dir = mkdir(&fs, "srv", 0o755);
        let hex32 = temp_name()[".fwinst-".len()..].to_owned();
        // Names that are not an install's temp name, whatever they hold.
        let lookalikes = [
            ".fwinst-".to_owned() + &hex32[..31],
            ".fwinst-".to_owned() + &hex32 + "0",
            ".fwinst-".to_owned()
                + &hex32
                    .to_uppercase()
                    .replace(|c: char| c.is_ascii_digit(), "A"),
            "fwinst-".to_owned() + &hex32,
            ".fwinst-".to_owned() + &hex32[..31] + "g",
        ];
        for name in &lookalikes {
            std::fs::write(dir.join(name), b"keep").unwrap();
        }
        // The right name, but not a plain file of one name.
        let as_dir = temp_name();
        std::fs::create_dir(dir.join(&as_dir)).unwrap();
        let as_link = temp_name();
        symlink(dir.join(&lookalikes[0]), dir.join(&as_link)).unwrap();
        let linked = temp_name();
        std::fs::write(dir.join(&linked), b"keep").unwrap();
        std::fs::hard_link(dir.join(&linked), dir.join("second-name")).unwrap();
        let ours = temp_name();
        std::fs::write(dir.join(&ours), b"x").unwrap();

        let rd = Fs::reopen_dir(&fs.open_dir(Path::new("/srv")).unwrap()).unwrap();
        // Another trusted user: none of these is its file.
        let other = Fs::new(fs.root.clone(), uid().wrapping_add(1));
        assert_eq!(
            other.sweep_temps(&rd, SWEEP_MAX_NAMES, &mut |_, _| false),
            0
        );
        assert!(dir.join(&ours).exists());
        // The trusted user's own: only the one plain file goes.
        assert_eq!(fs.sweep_temps(&rd, SWEEP_MAX_NAMES, &mut |_, _| false), 1);
        assert!(!dir.join(&ours).exists());
        for name in lookalikes.iter().chain([&as_dir, &as_link, &linked]) {
            assert!(
                std::fs::symlink_metadata(dir.join(name)).is_ok(),
                "a name that is not a leftover was removed"
            );
        }
    }

    #[test]
    fn a_file_an_install_put_under_a_temp_name_is_kept() {
        let (_d, fs) = tree();
        let dir = mkdir(&fs, "srv", 0o755);
        let installed = temp_name();
        let left = temp_name();
        for name in [&installed, &left] {
            std::fs::write(dir.join(name), b"x").unwrap();
        }
        let kept = format!("/srv/{installed}");
        let mut asked = Vec::new();
        let n = fs.sweep_install_temps("/srv/f", &mut |p, _| {
            asked.push(p.to_owned());
            p == kept
        });
        assert_eq!(n, 1);
        assert!(dir.join(&installed).exists());
        assert!(!dir.join(&left).exists());
        asked.sort();
        let mut want = [kept, format!("/srv/{left}")];
        want.sort();
        assert_eq!(asked, want);
    }

    #[test]
    fn a_leftover_is_found_past_any_number_of_other_names() {
        let (_d, fs) = tree();
        let dir = mkdir(&fs, "srv", 0o755);
        for i in 0..5 {
            std::fs::write(dir.join(format!("f{i}")), b"keep").unwrap();
        }
        let left = temp_name();
        std::fs::write(dir.join(&left), b"x").unwrap();
        let rd = Fs::reopen_dir(&fs.open_dir(Path::new("/srv")).unwrap()).unwrap();
        // Room for one name: the other files take none of it.
        assert_eq!(fs.sweep_temps(&rd, 1, &mut |_, _| false), 1);
        assert!(!dir.join(&left).exists());
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 5);
    }

    #[test]
    fn a_file_s_identity_is_the_same_by_any_path() {
        let (_d, fs) = tree();
        let dir = mkdir(&fs, "srv", 0o755);
        std::fs::write(dir.join("f"), b"x").unwrap();
        symlink(&dir, fs.root.join("alias")).unwrap();
        let id = fs.identity("/srv/f").unwrap();
        assert!(id.is_some());
        assert_eq!(fs.identity("/alias/f").unwrap(), id);
        assert_eq!(fs.identity("/srv/none").unwrap(), None);
        assert_eq!(fs.identity("/srv/f/below").unwrap(), None);
    }

    #[test]
    fn a_destination_named_as_a_temp_file_is_refused() {
        let (_d, fs) = tree();
        mkdir(&fs, "srv", 0o755);
        for name in [temp_name(), ".fwinst-x".to_owned(), ".fwinst-".to_owned()] {
            let path = format!("/srv/{name}");
            assert_eq!(install(&fs, &path, b"x"), Err(reason::DESTINATION_UNSAFE));
        }
        // The prefix elsewhere in the name, or in a directory, is fine.
        mkdir(&fs, "srv/.fwinst-dir", 0o755);
        assert_eq!(install(&fs, "/srv/.fwinst-dir/f", b"x"), Ok(()));
        assert_eq!(install(&fs, "/srv/a.fwinst-x", b"x"), Ok(()));
    }

    #[test]
    fn a_name_is_an_install_temp_only_as_an_install_makes_it() {
        assert!(is_install_temp(OsStr::new(&temp_name())));
        for name in [".fwinst-", ".fwinst-0", "f.fwinst-", ".f.fwinst-test", ""] {
            assert!(!is_install_temp(OsStr::new(name)), "{name:?}");
        }
    }

    #[test]
    fn install_removes_the_temp_file_when_it_fails() {
        let (_d, fs) = tree();
        mkdir(&fs, "srv", 0o755);
        let r = fs.install("/srv/f", b"x", gid(), 0o600, &mut |_| {
            Err(io::Error::other("boom"))
        });
        assert_eq!(r, Err(reason::WRITE_FAILED));
        assert_eq!(std::fs::read_dir(fs.root.join("srv")).unwrap().count(), 0);
    }

    #[test]
    fn install_refuses_a_missing_or_unsafe_parent() {
        let (_d, fs) = tree();
        mkdir(&fs, "srv", 0o755);
        assert_eq!(install(&fs, "/srv/nope/f", b"x"), Err(reason::NO_PARENT));
        assert!(!fs.root.join("srv/nope").exists());
        mkdir(&fs, "open", 0o775);
        assert_eq!(install(&fs, "/open/f", b"x"), Err(reason::PARENT_UNSAFE));
        mkdir(&fs, "real", 0o755);
        symlink(fs.root.join("real"), fs.root.join("link")).unwrap();
        assert_eq!(install(&fs, "/link/f", b"x"), Err(reason::PARENT_UNSAFE));
        assert!(!fs.root.join("real/f").exists());
    }

    #[test]
    fn install_refuses_an_unsafe_destination() {
        let (_d, fs) = tree();
        mkdir(&fs, "srv", 0o755);
        // A symlink: the target is left alone.
        let target = fs.root.join("elsewhere");
        std::fs::write(&target, b"keep").unwrap();
        symlink(&target, fs.root.join("srv/ln")).unwrap();
        assert_eq!(
            install(&fs, "/srv/ln", b"x"),
            Err(reason::DESTINATION_UNSAFE)
        );
        assert_eq!(std::fs::read(&target).unwrap(), b"keep");
        // A dangling one too.
        symlink(fs.root.join("nothing"), fs.root.join("srv/dangling")).unwrap();
        assert_eq!(
            install(&fs, "/srv/dangling", b"x"),
            Err(reason::DESTINATION_UNSAFE)
        );
        assert!(!fs.root.join("nothing").exists());
        // A directory.
        mkdir(&fs, "srv/dir", 0o755);
        assert_eq!(
            install(&fs, "/srv/dir", b"x"),
            Err(reason::DESTINATION_UNSAFE)
        );
        // A file with another name for it.
        std::fs::write(fs.root.join("srv/a"), b"keep").unwrap();
        std::fs::hard_link(fs.root.join("srv/a"), fs.root.join("srv/b")).unwrap();
        assert_eq!(
            install(&fs, "/srv/a", b"x"),
            Err(reason::DESTINATION_UNSAFE)
        );
        assert_eq!(std::fs::read(fs.root.join("srv/b")).unwrap(), b"keep");
        // None of that left a temp file.
        let temps = std::fs::read_dir(fs.root.join("srv"))
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .contains("fwinst")
            })
            .count();
        assert_eq!(temps, 0);
    }
}
