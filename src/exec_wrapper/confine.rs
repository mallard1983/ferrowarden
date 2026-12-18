//! Landlock confinement of every run (#98, part 2b; #145).
//!
//! Every run is in a Landlock domain of its own with the signal scope: no
//! process of the run can signal one outside it (its wrapper, the `sshd`
//! session that serves the login, the run's `ssh-agent`, a wrapper queued for
//! the lock), so none can stop or kill what enforces the run's deadline and
//! sweeps after it. That needs the scopes of ABI 6 (Linux 6.12), and a kernel
//! without them runs nothing.
//!
//! A read target's run is held to more: it may change nothing on the host but
//! its own private run directory, and may execute nothing that is in it. The
//! wrapper builds a ruleset before it forks and the child applies it just
//! before `execve`, so the program and everything it starts run inside it.
//!
//! Landlock is used through raw `libc::syscall` calls with the constants and
//! structs of the kernel's `include/uapi/linux/landlock.h` defined here:
//! `libc` has some of them but not all, and the numbers must not depend on
//! which `libc` release is in the lock file.
//!
//! A write run's ruleset handles no right of the file system or the network:
//! only the signal scope. A read run's ruleset handles every right that
//! changes the file system (and `EXECUTE`), and not the reading rights: a read run reads what its user can
//! read, as before. What it may do beyond that is a list of rules:
//!
//! * the private directory: everything but `EXECUTE`;
//! * `/dev/null`: writing (a shell's `2>/dev/null`);
//! * `EXECUTE` beneath every entry of the directories on the way from `/` to
//!   the private directory, except the entry that leads to it. Landlock only
//!   adds rights, so "execute everywhere but there" cannot be said in one
//!   rule: it is said by naming everything else.
//!
//! Everything here fails closed: a ruleset that cannot be built whole is
//! [`Unavailable`], and the caller refuses the run. Nothing from the host goes
//! into an error value.

use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;

/// `landlock_create_ruleset` flag: return the highest ABI version the kernel
/// supports instead of making a ruleset.
const CREATE_RULESET_VERSION: libc::c_ulong = 1 << 0;

const FS_EXECUTE: u64 = 1 << 0;
const FS_WRITE_FILE: u64 = 1 << 1;
// Bits 2 and 3 are `READ_FILE` and `READ_DIR`: not handled, so not named.
const FS_REMOVE_DIR: u64 = 1 << 4;
const FS_REMOVE_FILE: u64 = 1 << 5;
const FS_MAKE_CHAR: u64 = 1 << 6;
const FS_MAKE_DIR: u64 = 1 << 7;
const FS_MAKE_REG: u64 = 1 << 8;
const FS_MAKE_SOCK: u64 = 1 << 9;
const FS_MAKE_FIFO: u64 = 1 << 10;
const FS_MAKE_BLOCK: u64 = 1 << 11;
const FS_MAKE_SYM: u64 = 1 << 12;
/// ABI 2.
const FS_REFER: u64 = 1 << 13;
/// ABI 3.
const FS_TRUNCATE: u64 = 1 << 14;
/// ABI 5: `ioctl` on a character or block device opened after the ruleset.
const FS_IOCTL_DEV: u64 = 1 << 15;

/// ABI 4.
const NET_CONNECT_TCP: u64 = 1 << 1;

const RULE_PATH_BENEATH: libc::c_int = 1;

/// ABI 6.
const SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
const SCOPE_SIGNAL: u64 = 1 << 1;

/// Every right of the file system that a run could use to change the host,
/// plus `EXECUTE` and `IOCTL_DEV` (a device opened after the ruleset takes
/// no `ioctl`: regular files, directories, pipes and sockets are not
/// affected, nor are descriptors already open, nor the few commands the
/// kernel always allows, like `FIONREAD`). Reading is not in it, so it stays unrestricted.
const HANDLED_FS: u64 = FS_EXECUTE
    | FS_WRITE_FILE
    | FS_REMOVE_DIR
    | FS_REMOVE_FILE
    | FS_MAKE_CHAR
    | FS_MAKE_DIR
    | FS_MAKE_REG
    | FS_MAKE_SOCK
    | FS_MAKE_FIFO
    | FS_MAKE_BLOCK
    | FS_MAKE_SYM
    | FS_REFER
    | FS_TRUNCATE
    | FS_IOCTL_DEV;

/// What a run may do in its private directory: everything it handles, except
/// to execute.
const PRIVATE_FS: u64 = HANDLED_FS & !FS_EXECUTE;

/// What every run needs of the kernel: version 6, which added the scopes
/// (the signal scope is what keeps a run from stopping or killing its
/// wrapper). It also has everything a read run needs: `REFER` (2) and
/// `TRUNCATE` (3), so that a program can neither move a file into a place it
/// may write nor empty one it may not, and the network rights (4). From it
/// the attribute is 24 bytes (a newer kernel accepts that size too).
pub(super) const ABI_MIN: u32 = 6;

/// The size of [`RulesetAttr`] the kernel is given: all three fields.
const RULESET_ATTR_SIZE: usize = 24;

/// The most entries of one directory on the way to the private directory that
/// get an `EXECUTE` rule. `/`, `/run` and the like hold a few dozen; a
/// directory with more is unusual enough (and its rule list long enough to
/// slow every run) that the run is refused instead.
pub(super) const MAX_EXEC_ROOTS: usize = 4096;

/// The deepest path to the private directory that is walked. Far more than
/// any real state directory.
const MAX_PATH_DEPTH: usize = 64;

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

/// `__attribute__((packed))` in the kernel header.
#[repr(C, packed)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

/// Why no ruleset was built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Unavailable {
    /// The kernel does not give what a run needs (no Landlock, or a version
    /// before [`ABI_MIN`]).
    Kernel,
    /// The kernel can, but the ruleset could not be built whole: a syscall
    /// failed, or a directory held more entries than [`MAX_EXEC_ROOTS`].
    Incomplete,
}

/// A ruleset of the kernel, held as a file descriptor. It is close-on-exec,
/// and is never applied to the wrapper itself.
pub(super) struct Ruleset(OwnedFd);

impl Ruleset {
    /// Its descriptor, so a caller that closes inherited descriptors can keep
    /// this one until [`apply_in_child`](Self::apply_in_child) has run.
    pub(super) fn raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }

    /// Confines the calling process (and what it starts) by this ruleset. The
    /// caller must have set `PR_SET_NO_NEW_PRIVS`. True when it took effect.
    ///
    /// # Safety
    /// For the forked child, between `fork` and `execve`: it is one raw
    /// system call, so it is async-signal-safe (no allocation, no lock).
    pub(super) unsafe fn apply_in_child(&self) -> bool {
        libc::syscall(
            SYS_LANDLOCK_RESTRICT_SELF,
            self.0.as_raw_fd() as libc::c_long,
            0 as libc::c_long,
        ) == 0
    }
}

/// The Landlock ABI version of the kernel: 0 when Landlock is missing or
/// switched off (`ENOSYS`, `EOPNOTSUPP`), and also for any other answer, so
/// that a kernel that does not say is a kernel that cannot confine.
pub(super) fn abi() -> u32 {
    // SAFETY: with the VERSION flag, a null attribute and size 0, the call
    // only returns the version number; it makes nothing and touches no memory.
    let rc = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            std::ptr::null::<RulesetAttr>(),
            0 as libc::c_long,
            CREATE_RULESET_VERSION,
        )
    };
    u32::try_from(rc).unwrap_or(0)
}

/// A new ruleset with these handled rights and scopes, on a kernel of at
/// least [`ABI_MIN`].
fn create(attr: &RulesetAttr) -> Result<Ruleset, Unavailable> {
    if abi() < ABI_MIN {
        return Err(Unavailable::Kernel);
    }
    const _: () = assert!(std::mem::size_of::<RulesetAttr>() == RULESET_ATTR_SIZE);
    // SAFETY: `attr` is a valid `repr(C)` struct of exactly the size given;
    // the call reads it and returns a descriptor or -1.
    let fd = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            attr as *const RulesetAttr,
            RULESET_ATTR_SIZE as libc::c_long,
            0 as libc::c_ulong,
        )
    };
    let fd = i32::try_from(fd)
        .ok()
        .filter(|fd| *fd >= 0)
        .ok_or(Unavailable::Incomplete)?;
    // SAFETY: the call returned a new descriptor that nothing else owns.
    Ok(Ruleset(unsafe { OwnedFd::from_raw_fd(fd) }))
}

/// The ruleset of a write target's run: the signal scope and nothing else,
/// so the run may do on the host whatever its user may, but cannot signal a
/// process outside it. Abstract unix sockets are not scoped: a write run may
/// reach the services its user may, as without the ruleset.
pub(super) fn write_run() -> Result<Ruleset, Unavailable> {
    create(&RulesetAttr {
        handled_access_fs: 0,
        handled_access_net: 0,
        scoped: SCOPE_SIGNAL,
    })
}

/// The ruleset of a read target's run, built in the wrapper and never applied
/// to it. `private` is the run's private directory, which must exist.
/// `no_connect` also denies every outgoing TCP connection; the main command
/// of a run does not set it, a `prepare` command sets it unless the request
/// marks it as allowed to connect. The program cannot signal a process
/// outside the run (its wrapper, `sshd`) or reach an abstract unix socket
/// outside it either.
pub(super) fn read_run(private: &Path, no_connect: bool) -> Result<Ruleset, Unavailable> {
    let ruleset = create(&RulesetAttr {
        handled_access_fs: HANDLED_FS,
        handled_access_net: if no_connect { NET_CONNECT_TCP } else { 0 },
        scoped: SCOPE_SIGNAL | SCOPE_ABSTRACT_UNIX_SOCKET,
    })?;

    // Rules name places by what they are now. A link in the path to the
    // private directory would make the walk below miss the directory the
    // rules really protect, so the path is made absolute and link-free first.
    let private = std::fs::canonicalize(private).map_err(|_| Unavailable::Incomplete)?;
    let on_path = on_path(&private)?;

    // 1. The private directory.
    let dir = open_path(&private, true)?.ok_or(Unavailable::Incomplete)?;
    add_rule(&ruleset, &dir, PRIVATE_FS)?;

    // 2. /dev/null.
    let null = open_path(Path::new("/dev/null"), false)?.ok_or(Unavailable::Incomplete)?;
    add_rule(&ruleset, &null, FS_WRITE_FILE | FS_IOCTL_DEV)?;

    // 3. Execute everywhere but in the private directory: each entry of each
    // directory on the way there, except the one that leads there.
    for (parent, next) in &on_path {
        add_exec_roots(&ruleset, parent, next)?;
    }
    Ok(ruleset)
}

/// The directories from `/` to the parent of `private`, each with the name of
/// the entry that leads on towards `private`.
fn on_path(private: &Path) -> Result<Vec<(PathBuf, std::ffi::OsString)>, Unavailable> {
    let mut parts = Vec::new();
    for c in private.components() {
        match c {
            Component::RootDir => {}
            Component::Normal(n) => parts.push(n.to_os_string()),
            // A canonical path has no other component; anything else is not
            // understood.
            _ => return Err(Unavailable::Incomplete),
        }
    }
    if !private.is_absolute() || parts.is_empty() || parts.len() > MAX_PATH_DEPTH {
        return Err(Unavailable::Incomplete);
    }
    let mut out = Vec::with_capacity(parts.len());
    let mut dir = PathBuf::from("/");
    for part in parts {
        out.push((dir.clone(), part.clone()));
        dir.push(part);
    }
    Ok(out)
}

/// Gives `EXECUTE` beneath each entry of `parent` but `skip`, links left out
/// (a link's target is covered where it really is).
fn add_exec_roots(
    ruleset: &Ruleset,
    parent: &Path,
    skip: &std::ffi::OsStr,
) -> Result<(), Unavailable> {
    let entries = std::fs::read_dir(parent).map_err(|_| Unavailable::Incomplete)?;
    let mut seen = 0usize;
    for entry in entries {
        let entry = entry.map_err(|_| Unavailable::Incomplete)?;
        seen += 1;
        if seen > MAX_EXEC_ROOTS {
            return Err(Unavailable::Incomplete);
        }
        if entry.file_name() == skip {
            continue;
        }
        match entry.file_type() {
            Ok(t) if t.is_symlink() => continue,
            Ok(_) => {}
            // It went away since the listing: nothing to cover.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return Err(Unavailable::Incomplete),
        }
        // None: it went away too.
        let Some(fd) = open_path(&entry.path(), false)? else {
            continue;
        };
        add_rule(ruleset, &fd, FS_EXECUTE)?;
    }
    Ok(())
}

/// Opens `path` only to name it in a rule (`O_PATH`), without following a
/// link at the end. `None` when it is not there (`ENOENT`).
fn open_path(path: &Path, directory: bool) -> Result<Option<OwnedFd>, Unavailable> {
    let c =
        CString::new(path.as_os_str().as_bytes().to_vec()).map_err(|_| Unavailable::Incomplete)?;
    let mut flags = libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    if directory {
        flags |= libc::O_DIRECTORY;
    }
    // SAFETY: open on a valid C string with flags that make no file.
    let fd = unsafe { libc::open(c.as_ptr(), flags) };
    if fd < 0 {
        return match std::io::Error::last_os_error().raw_os_error() {
            Some(libc::ENOENT) => Ok(None),
            _ => Err(Unavailable::Incomplete),
        };
    }
    // SAFETY: open returned a new descriptor that nothing else owns.
    Ok(Some(unsafe { OwnedFd::from_raw_fd(fd) }))
}

fn add_rule(ruleset: &Ruleset, target: &OwnedFd, access: u64) -> Result<(), Unavailable> {
    let attr = PathBeneathAttr {
        allowed_access: access,
        parent_fd: target.as_raw_fd(),
    };
    // SAFETY: `attr` is a valid struct of the layout the kernel reads for a
    // path-beneath rule, and the ruleset and target descriptors are open.
    let rc = unsafe {
        libc::syscall(
            SYS_LANDLOCK_ADD_RULE,
            ruleset.0.as_raw_fd() as libc::c_long,
            RULE_PATH_BENEATH as libc::c_long,
            &attr as *const PathBeneathAttr,
            0 as libc::c_ulong,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(Unavailable::Incomplete)
    }
}

#[cfg(test)]
mod tests;
