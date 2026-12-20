//! The domain Compose renders a project in: it can read the files it is
//! given and the system's program directories, and nothing else.
//!
//! The helper is root, so a compose file that named any file of the host
//! (`env_file: /proc/1/environ`, an `include` of somewhere else) would be
//! served with it. Inside this domain such a file cannot be opened, the
//! render fails, and the call is refused. The domain also has no outgoing
//! TCP, no abstract sockets and no signals to processes outside it.
//!
//! Like the wrapper's `confine.rs` it uses the raw system calls, with the
//! constants of `include/uapi/linux/landlock.h`, and it fails closed.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use crate::install::fsx::{errno, openat};

const SYS_CREATE_RULESET: libc::c_long = 444;
const SYS_ADD_RULE: libc::c_long = 445;
const SYS_RESTRICT_SELF: libc::c_long = 446;
const CREATE_RULESET_VERSION: libc::c_long = 1;
const RULE_PATH_BENEATH: libc::c_long = 1;

const FS_EXECUTE: u64 = 1 << 0;
const FS_WRITE_FILE: u64 = 1 << 1;
const FS_READ_FILE: u64 = 1 << 2;
const FS_READ_DIR: u64 = 1 << 3;
/// Every file system right of ABI 5 (bits 0 to 15).
const FS_ALL: u64 = (1 << 16) - 1;
/// Bind and connect.
const NET_ALL: u64 = 3;
/// Abstract unix sockets and signals.
const SCOPE_ALL: u64 = 3;
/// The version that added the scopes, as for the wrapper's runs.
const ABI_MIN: libc::c_long = 6;

/// Where programs and their libraries are. No secret of the host is kept
/// there, and the loader needs them.
const PROGRAM_DIRS: &[&str] = &["/bin", "/lib", "/lib64", "/usr"];

#[repr(C)]
struct RulesetAttr {
    fs: u64,
    net: u64,
    scoped: u64,
}

#[repr(C, packed)]
struct PathBeneathAttr {
    allowed: u64,
    fd: i32,
}

/// The domain could not be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Unavailable;

pub(crate) struct Domain(OwnedFd);

fn add(ruleset: &OwnedFd, path: &Path, allowed: u64) -> Result<(), Unavailable> {
    let fd = openat(
        libc::AT_FDCWD,
        path.as_os_str(),
        libc::O_PATH | libc::O_CLOEXEC,
        0,
    )
    .map_err(|_| Unavailable)?;
    let attr = PathBeneathAttr {
        allowed,
        fd: fd.as_raw_fd(),
    };
    // SAFETY: `attr` is the struct the kernel expects for this rule type, and
    // both descriptors are open.
    let rc = unsafe {
        libc::syscall(
            SYS_ADD_RULE,
            ruleset.as_raw_fd() as libc::c_long,
            RULE_PATH_BENEATH,
            &attr as *const PathBeneathAttr,
            0 as libc::c_long,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(Unavailable)
    }
}

/// What a rule of [`Domain::of`] allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Access {
    /// Read and run what is at or under a directory, and list it.
    Programs,
    /// Read what is at or under a directory, and list it.
    // For `ferrowarden-read`, which shares this file.
    #[allow(dead_code)]
    Tree,
    /// Read and run one file.
    Program,
    /// Read one file.
    File,
    /// Read and write one file that is there.
    ReadWrite,
}

impl Access {
    fn rights(self) -> u64 {
        match self {
            Self::Programs => FS_EXECUTE | FS_READ_FILE | FS_READ_DIR,
            Self::Tree => FS_READ_FILE | FS_READ_DIR,
            Self::Program => FS_EXECUTE | FS_READ_FILE,
            Self::File => FS_READ_FILE,
            Self::ReadWrite => FS_READ_FILE | FS_WRITE_FILE,
        }
    }
}

impl Domain {
    /// A domain that can read `files` (each a file, by its place now) and run
    /// what is in the program directories or is `program`.
    // `ferrowarden-read`, which shares this file, makes its own list.
    #[allow(dead_code)]
    pub(crate) fn reading(files: &[&Path], program: &Path) -> Result<Self, Unavailable> {
        let mut rules = Vec::new();
        for dir in PROGRAM_DIRS {
            let dir = Path::new(dir);
            match openat(libc::AT_FDCWD, dir.as_os_str(), libc::O_PATH, 0) {
                Ok(_) => rules.push((dir, Access::Programs)),
                // Not every host has all of them.
                Err(libc::ENOENT) => {}
                Err(_) => return Err(Unavailable),
            }
        }
        rules.push((program, Access::Program));
        rules.push((Path::new("/dev/null"), Access::ReadWrite));
        let cache = Path::new("/etc/ld.so.cache");
        if cache.exists() {
            rules.push((cache, Access::File));
        }
        for file in files {
            debug_assert!(!file.as_os_str().as_bytes().is_empty());
            rules.push((file, Access::File));
        }
        Self::of(&rules)
    }

    /// A domain that can do what `rules` say and nothing else with files, and
    /// has no TCP, no abstract sockets and no signals outside it.
    pub(crate) fn of(rules: &[(&Path, Access)]) -> Result<Self, Unavailable> {
        // SAFETY: the version query takes a null attribute of size 0.
        let abi = unsafe {
            libc::syscall(
                SYS_CREATE_RULESET,
                std::ptr::null::<RulesetAttr>(),
                0 as libc::c_long,
                CREATE_RULESET_VERSION,
            )
        };
        if abi < ABI_MIN {
            return Err(Unavailable);
        }
        let attr = RulesetAttr {
            fs: FS_ALL,
            net: NET_ALL,
            scoped: SCOPE_ALL,
        };
        // SAFETY: `attr` is valid for the size given; the call returns a new
        // descriptor or -1.
        let raw = unsafe {
            libc::syscall(
                SYS_CREATE_RULESET,
                &attr as *const RulesetAttr,
                std::mem::size_of::<RulesetAttr>() as libc::c_long,
                0 as libc::c_long,
            )
        };
        let raw = i32::try_from(raw).map_err(|_| Unavailable)?;
        if raw < 0 {
            return Err(Unavailable);
        }
        // SAFETY: the call succeeded, so `raw` is a new descriptor we own.
        let ruleset = unsafe { OwnedFd::from_raw_fd(raw) };
        for (path, access) in rules {
            add(&ruleset, path, access.rights())?;
        }
        Ok(Self(ruleset))
    }

    /// Puts the calling process into the domain. For the child between `fork`
    /// and `execve`: two raw system calls, nothing that allocates or locks.
    ///
    /// # Errors
    /// The errno of the call that failed. The caller must then not go on.
    pub(crate) fn enter(&self) -> Result<(), i32> {
        // SAFETY: plain calls with integers.
        unsafe {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(errno());
            }
            if libc::syscall(
                SYS_RESTRICT_SELF,
                self.0.as_raw_fd() as libc::c_long,
                0 as libc::c_long,
            ) != 0
            {
                return Err(errno());
            }
        }
        Ok(())
    }
}
