//! The domain Compose renders a project in: it can read the files it is
//! given, and nothing else but the libraries its program needs to start.
//! Compose is a static program as Docker ships it, and then it can read no
//! other file at all: an `include` or `extends` of a file under `/usr` fails
//! as one of `/etc` does. A Compose that the loader starts can read the
//! system's library directories too, since the loader needs them; nothing of
//! the host's own is kept there.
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

/// Where the loader finds libraries. No secret of the host is kept there.
const LIBRARY_DIRS: &[&str] = &[
    "/lib",
    "/lib32",
    "/lib64",
    "/libx32",
    "/usr/lib",
    "/usr/lib32",
    "/usr/lib64",
    "/usr/libx32",
    "/usr/local/lib",
];

/// The most program headers read of a program.
const MAX_PROGRAM_HEADERS: usize = 256;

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

/// What a program needs to start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Start {
    /// Nothing: it is static.
    Alone,
    /// The loader it names, and the libraries.
    Loader,
}

/// The program is not one this host can be sure of: not an ELF file, or one
/// that cannot be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NotAProgram;

/// What the program at `path` needs to start: whether it names a loader
/// (`PT_INTERP`).
// `ferrowarden-read`, which shares this file, does not ask.
#[allow(dead_code)]
pub(crate) fn start_of(path: &Path) -> Result<Start, NotAProgram> {
    use std::io::Read as _;
    let file = std::fs::File::open(path).map_err(|_| NotAProgram)?;
    let mut head = Vec::new();
    file.take(64 * 1024)
        .read_to_end(&mut head)
        .map_err(|_| NotAProgram)?;
    start_in(&head)
}

/// [`start_of`] on the first bytes of the file.
fn start_in(head: &[u8]) -> Result<Start, NotAProgram> {
    if head.get(..4) != Some(b"\x7fELF") {
        return Err(NotAProgram);
    }
    let wide = match head.get(4) {
        Some(1) => false,
        Some(2) => true,
        _ => return Err(NotAProgram),
    };
    let little = match head.get(5) {
        Some(1) => true,
        Some(2) => false,
        _ => return Err(NotAProgram),
    };
    let int = |at: usize, len: usize| -> Result<u64, NotAProgram> {
        let bytes = head.get(at..at + len).ok_or(NotAProgram)?;
        let mut v = 0u64;
        for i in 0..len {
            let b = if little { bytes[len - 1 - i] } else { bytes[i] };
            v = (v << 8) | u64::from(b);
        }
        Ok(v)
    };
    let (phoff, phentsize, phnum) = if wide {
        (int(0x20, 8)?, int(0x36, 2)?, int(0x38, 2)?)
    } else {
        (int(0x1c, 4)?, int(0x2a, 2)?, int(0x2c, 2)?)
    };
    let phoff = usize::try_from(phoff).map_err(|_| NotAProgram)?;
    let (phentsize, phnum) = (phentsize as usize, phnum as usize);
    if phnum > MAX_PROGRAM_HEADERS || phentsize < 4 {
        return Err(NotAProgram);
    }
    const PT_INTERP: u64 = 3;
    for i in 0..phnum {
        let at = phoff
            .checked_add(i.checked_mul(phentsize).ok_or(NotAProgram)?)
            .ok_or(NotAProgram)?;
        if int(at, 4)? == PT_INTERP {
            return Ok(Start::Loader);
        }
    }
    Ok(Start::Alone)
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

/// The kernel's Landlock ABI version: -1 or 0 where it has none.
fn abi() -> libc::c_long {
    // SAFETY: the version query takes a null attribute of size 0, and makes
    // and touches nothing.
    unsafe {
        libc::syscall(
            SYS_CREATE_RULESET,
            std::ptr::null::<RulesetAttr>(),
            0 as libc::c_long,
            CREATE_RULESET_VERSION,
        )
    }
}

impl Domain {
    /// A domain that can read `files` (each a file, by its place now) and run
    /// `program`, which needs `start` to start ([`start_of`]).
    // `ferrowarden-read`, which shares this file, makes its own list.
    #[allow(dead_code)]
    pub(crate) fn reading(
        files: &[&Path],
        program: &Path,
        start: Start,
    ) -> Result<Self, Unavailable> {
        let mut rules = Vec::new();
        if start == Start::Loader {
            for dir in LIBRARY_DIRS {
                let dir = Path::new(dir);
                match openat(libc::AT_FDCWD, dir.as_os_str(), libc::O_PATH, 0) {
                    Ok(_) => rules.push((dir, Access::Programs)),
                    // Not every host has all of them.
                    Err(libc::ENOENT) => {}
                    Err(_) => return Err(Unavailable),
                }
            }
            let cache = Path::new("/etc/ld.so.cache");
            if cache.exists() {
                rules.push((cache, Access::File));
            }
        }
        rules.push((program, Access::Program));
        rules.push((Path::new("/dev/null"), Access::ReadWrite));
        for file in files {
            debug_assert!(!file.as_os_str().as_bytes().is_empty());
            rules.push((file, Access::File));
        }
        Self::of(&rules)
    }

    /// A domain that can do what `rules` say and nothing else with files, and
    /// has no TCP, no abstract sockets and no signals outside it.
    pub(crate) fn of(rules: &[(&Path, Access)]) -> Result<Self, Unavailable> {
        if abi() < ABI_MIN {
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

#[cfg(test)]
mod tests {
    use std::ffi::CString;

    use super::*;

    /// An ELF header of 64 bits, little-endian, with program headers of the
    /// types `types` right after it.
    fn elf(types: &[u32]) -> Vec<u8> {
        let mut h = vec![0u8; 64];
        h[..4].copy_from_slice(b"\x7fELF");
        h[4] = 2;
        h[5] = 1;
        h[0x20..0x28].copy_from_slice(&64u64.to_le_bytes());
        h[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        h[0x38..0x3a].copy_from_slice(&(types.len() as u16).to_le_bytes());
        for t in types {
            let mut ph = vec![0u8; 56];
            ph[..4].copy_from_slice(&t.to_le_bytes());
            h.extend(ph);
        }
        h
    }

    #[test]
    fn a_program_that_names_a_loader_needs_the_libraries() {
        // PT_LOAD, PT_DYNAMIC, PT_INTERP.
        assert_eq!(start_in(&elf(&[1, 2, 3])), Ok(Start::Loader));
        // Static, and static-pie (with PT_DYNAMIC and no loader).
        assert_eq!(start_in(&elf(&[1])), Ok(Start::Alone));
        assert_eq!(start_in(&elf(&[1, 2])), Ok(Start::Alone));
        // Cut short, or no ELF file at all.
        let whole = elf(&[1, 3]);
        assert_eq!(start_in(&whole[..100]), Err(NotAProgram));
        assert_eq!(start_in(b"#!/bin/sh\n"), Err(NotAProgram));
        let mut odd = elf(&[1]);
        odd[4] = 3;
        assert_eq!(start_in(&odd), Err(NotAProgram));
        // Read from a file, both kinds.
        let d = tempfile::tempdir().unwrap();
        for (types, want) in [(&[1, 2, 3][..], Start::Loader), (&[1, 2][..], Start::Alone)] {
            let path = d.path().join("program");
            std::fs::write(&path, elf(types)).unwrap();
            assert_eq!(start_of(&path), Ok(want));
        }
        assert_eq!(start_of(&d.path().join("none")), Err(NotAProgram));
        // This test program is a program: the loader's, or static (musl).
        let me = std::env::current_exe().unwrap();
        assert!(start_of(&me).is_ok(), "the test program is an ELF program");
    }

    /// Whether this kernel has the Landlock that a domain needs. Where it
    /// has not, a test of what a domain does has nothing to test.
    fn landlock_here() -> bool {
        let here = abi() >= ABI_MIN;
        if !here {
            eprintln!(
                "skipped: this kernel has no Landlock ABI {ABI_MIN} (Linux 6.12, Landlock on)"
            );
        }
        here
    }

    /// Whether a child in the domain of `start` can open `path`.
    fn opens(start: Start, path: &str) -> bool {
        let me = std::env::current_exe().unwrap();
        let domain = Domain::reading(&[], &me, start).expect("the domain is built");
        let path = CString::new(path).unwrap();
        // SAFETY: the child makes plain system calls and ends with `_exit`.
        unsafe {
            let pid = libc::fork();
            assert!(pid >= 0, "fork");
            if pid == 0 {
                let ok = domain.enter().is_ok()
                    && libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) >= 0;
                libc::_exit(i32::from(!ok));
            }
            let mut status = 0;
            assert_eq!(libc::waitpid(pid, &mut status, 0), pid);
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0
        }
    }

    /// A file under `/usr` that is not a library is out of reach, and a
    /// static Compose reaches no library either.
    #[test]
    fn a_static_program_reads_nothing_of_the_system() {
        if !landlock_here() {
            return;
        }
        let library = std::fs::read_dir("/usr/lib")
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.path())
            .find(|p| p.symlink_metadata().is_ok_and(|m| m.is_file()))
            .expect("a file in /usr/lib");
        let library = library.to_str().unwrap();
        let other = "/usr/share/zoneinfo/UTC";
        assert!(Path::new(other).exists(), "the test needs {other}");
        assert!(opens(Start::Loader, library));
        assert!(!opens(Start::Loader, other));
        assert!(!opens(Start::Alone, library));
        assert!(!opens(Start::Alone, other));
        assert!(!opens(Start::Loader, "/etc/hostname"));
    }
}
