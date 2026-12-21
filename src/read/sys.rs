//! The system calls the view needs that `libc` has no function for, and the
//! change to the run user's ids. Every one fails closed: an error is the
//! caller's refusal.

use std::ffi::OsStr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use crate::install::accounts::RunIds;
use crate::install::fsx::{cstring, errno};

// These numbers are the same on every architecture Ferrowarden is built for.
const SYS_OPEN_TREE: libc::c_long = 428;
const SYS_MOVE_MOUNT: libc::c_long = 429;
const SYS_OPENAT2: libc::c_long = 437;
const SYS_FACCESSAT2: libc::c_long = 439;
const SYS_MOUNT_SETATTR: libc::c_long = 442;

const OPEN_TREE_CLONE: libc::c_int = 1;
const MOVE_MOUNT_F_EMPTY_PATH: libc::c_long = 4;
const CLOSE_RANGE_CLOEXEC: libc::c_long = 4;

pub(crate) const MOUNT_ATTR_RDONLY: u64 = 0x1;
pub(crate) const MOUNT_ATTR_NOSUID: u64 = 0x2;
pub(crate) const MOUNT_ATTR_NODEV: u64 = 0x4;
pub(crate) const MOUNT_ATTR_NOEXEC: u64 = 0x8;

/// Do not cross a mount, a bind mount included.
pub(crate) const RESOLVE_NO_XDEV: u64 = 0x1;
/// Follow no link at all (but with `O_PATH | O_NOFOLLOW` a link that is the
/// last name is opened as itself). It implies the same for magic links.
pub(crate) const RESOLVE_NO_SYMLINKS: u64 = 0x4;
/// Stay below the directory the walk starts in.
pub(crate) const RESOLVE_BENEATH: u64 = 0x8;

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

#[repr(C)]
struct MountAttr {
    attr_set: u64,
    attr_clr: u64,
    propagation: u64,
    userns_fd: u64,
}

fn check(rc: libc::c_long) -> Result<libc::c_long, i32> {
    if rc < 0 {
        Err(errno())
    } else {
        Ok(rc)
    }
}

fn owned(rc: libc::c_long) -> Result<OwnedFd, i32> {
    let raw = check(rc)? as RawFd;
    // SAFETY: the call succeeded, so `raw` is a new descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

/// `openat2(2)`, with `O_CLOEXEC`.
pub(crate) fn openat2(dir: RawFd, name: &OsStr, flags: i32, resolve: u64) -> Result<OwnedFd, i32> {
    let name = cstring(name)?;
    let how = OpenHow {
        flags: (flags | libc::O_CLOEXEC) as u64,
        mode: 0,
        resolve,
    };
    // SAFETY: `name` is NUL-terminated and `how` is valid for the size given.
    owned(unsafe {
        libc::syscall(
            SYS_OPENAT2,
            dir as libc::c_long,
            name.as_ptr(),
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>() as libc::c_long,
        )
    })
}

/// Whether the calling thread's effective ids may write to the file or
/// directory `fd` is open on (`faccessat2` with `AT_EACCESS` and
/// `AT_EMPTY_PATH`): the kernel's own answer, with access lists and
/// read-only mounts in it.
pub(crate) fn may_write(fd: &OwnedFd) -> Result<bool, i32> {
    // SAFETY: the path is an empty NUL-terminated string; the rest are
    // integers.
    let rc = unsafe {
        libc::syscall(
            SYS_FACCESSAT2,
            fd.as_raw_fd() as libc::c_long,
            c"".as_ptr(),
            libc::W_OK as libc::c_long,
            (libc::AT_EACCESS | libc::AT_EMPTY_PATH) as libc::c_long,
        )
    };
    if rc == 0 {
        return Ok(true);
    }
    match errno() {
        libc::EACCES | libc::EPERM | libc::EROFS => Ok(false),
        e => Err(e),
    }
}

/// Mounts the very file `file` is open on at `name` in `dir`, with `attrs`.
/// Nothing is looked up by the file's own name, so what was checked is what is
/// mounted. A link at `name` is not followed.
pub(crate) fn bind(file: &OwnedFd, dir: &OwnedFd, name: &OsStr, attrs: u64) -> Result<(), i32> {
    let name = cstring(name)?;
    let flags = OPEN_TREE_CLONE | libc::O_CLOEXEC | libc::AT_EMPTY_PATH;
    // SAFETY: the path is an empty NUL-terminated string.
    let tree = owned(unsafe {
        libc::syscall(
            SYS_OPEN_TREE,
            file.as_raw_fd() as libc::c_long,
            c"".as_ptr(),
            flags as libc::c_long,
        )
    })?;
    let attr = MountAttr {
        attr_set: attrs,
        attr_clr: 0,
        propagation: 0,
        userns_fd: 0,
    };
    // The options are set before the mount is put anywhere.
    // SAFETY: `attr` is valid for the size given; the path is empty.
    check(unsafe {
        libc::syscall(
            SYS_MOUNT_SETATTR,
            tree.as_raw_fd() as libc::c_long,
            c"".as_ptr(),
            libc::AT_EMPTY_PATH as libc::c_long,
            &attr as *const MountAttr,
            std::mem::size_of::<MountAttr>() as libc::c_long,
        )
    })?;
    // SAFETY: both paths are NUL-terminated.
    check(unsafe {
        libc::syscall(
            SYS_MOVE_MOUNT,
            tree.as_raw_fd() as libc::c_long,
            c"".as_ptr(),
            dir.as_raw_fd() as libc::c_long,
            name.as_ptr(),
            MOVE_MOUNT_F_EMPTY_PATH,
        )
    })?;
    Ok(())
}

/// Marks every descriptor from `first` on to be closed by `execve`.
pub(crate) fn close_on_exec_from(first: RawFd) -> Result<(), i32> {
    crate::install::start::close_range(first, CLOSE_RANGE_CLOEXEC)
}

pub(crate) fn set_not_dumpable() -> Result<(), i32> {
    // SAFETY: a plain call with constant arguments.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } == 0 {
        Ok(())
    } else {
        Err(errno())
    }
}

/// Leaves an id as it is.
const KEEP: libc::c_long = -1;

fn set_groups(groups: &[u32]) -> Result<(), i32> {
    // SAFETY: `groups` is valid for its length.
    check(unsafe {
        libc::syscall(
            libc::SYS_setgroups,
            groups.len() as libc::c_long,
            groups.as_ptr(),
        )
    })
    .map(drop)
}

/// Sets the effective uid or gid (`call`), and no other.
fn set_effective(call: libc::c_long, id: u32) -> Result<(), i32> {
    // SAFETY: a plain call with integers.
    check(unsafe { libc::syscall(call, KEEP, id as libc::c_long, KEEP) }).map(drop)
}

/// Runs `f` with the effective ids and groups of `user`. The kernel takes
/// every effective capability away for that time, so `f` can open what the
/// user can open and nothing else. The real and saved ids stay root's, so
/// the user can neither signal nor trace the process meanwhile. A process
/// that cannot come back ends.
///
/// The raw calls change the calling thread only: the process has one.
pub(crate) fn as_user<T>(user: &RunIds, f: impl FnOnce() -> T) -> Result<T, i32> {
    let gid = *user.gids.first().ok_or(libc::EINVAL)?;
    // With root's uid nothing would be taken away.
    if user.uid == 0 {
        return Err(libc::EINVAL);
    }
    // The group calls need root: first on the way out, last on the way back.
    let became = set_groups(&user.gids)
        .and_then(|()| set_effective(libc::SYS_setresgid, gid))
        .and_then(|()| set_effective(libc::SYS_setresuid, user.uid));
    let out = became.map(|()| f());
    // A change of the uid may make a process dumpable (`fs.suid_dumpable`).
    let back = set_effective(libc::SYS_setresuid, 0)
        .and_then(|()| set_effective(libc::SYS_setresgid, 0))
        .and_then(|()| set_groups(&[]))
        .and_then(|()| set_not_dumpable());
    if back.is_err() {
        std::process::abort();
    }
    out
}
