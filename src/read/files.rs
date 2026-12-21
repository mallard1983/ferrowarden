//! Which files of the host the view shows.
//!
//! There are two kinds, with two rules:
//!
//! * **What the definition allows.** Opened as root, without following a
//!   link. Each file is judged by its descriptor: a plain file, with one
//!   name, that is not protected under any name the mount table gives it. A
//!   link, a device, a socket and whatever is mounted below an allowed
//!   directory are left out.
//!
//!   And a file that is not the run user's is refused when the run user can
//!   change a directory it is in, from `/` down (`file_movable`): one it
//!   (or one of its containers' ids) owns counts whatever its mode. The run
//!   user could have moved it there, from a protected name: the protected
//!   files that are looked for by their inode are only those that are at
//!   their protected place now. Root's logs in root's directories pass; so
//!   does a file the run user (or one of its containers' ids) owns, which it
//!   can read without the helper.
//!   What is refused is someone else's file where the run user can put one.
//! * **What programs need**: the shared libraries in the system's library
//!   directories, the loader's cache and the time zone. Opened with the run
//!   user's ids, so nothing is shown that this user could not read without
//!   the helper, and only when nobody but root can change it. Anything else
//!   is left out, and a command that needs it does not start.
//!
//! Every file is handed on as the descriptor that was checked. A name that is
//! made later is not in the view.

use std::collections::{BTreeSet, HashSet};
use std::ffi::{CString, OsStr};
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::{reason, refuse, sys, Layer, Layers, Refusal};
use crate::compose_list::ProtectedList;
use crate::install::accounts::RunIds;
use crate::install::fsx::{self, fstat};
use crate::mountinfo::{at_or_under, Mounts};

/// The most files one call shows under its `allow` lines.
pub(crate) const MAX_FILES: usize = 20_000;
/// The most entries of directories one call looks at.
const MAX_ENTRIES: usize = 2_000_000;
const MAX_DEPTH: usize = 64;
/// The most files of a library directory that are open at once.
const OPEN_AT_ONCE: usize = 128;
/// All files must have been looked at within this.
pub(crate) const WALK_TIME: Duration = Duration::from_secs(30);

/// Where no `allow` line may be, lead to or lie under: what is no file of the
/// host's own, the state of the container runtimes and of Ferrowarden's
/// helpers, and what holds the host's own logins and keys.
const NEVER: &[&str] = &[
    "/boot",
    "/dev",
    "/etc/ferrowarden-exec",
    "/etc/gshadow",
    "/etc/gshadow-",
    "/etc/shadow",
    "/etc/shadow-",
    "/etc/ssh",
    "/proc",
    "/root",
    "/run/ferrowarden-exec",
    "/sys",
    "/var/lib/containerd",
    "/var/lib/containers",
    "/var/lib/docker",
    "/var/lib/ferrowarden-compose",
    "/var/lib/ferrowarden-install",
    "/var/lib/ferrowarden-read",
    "/var/lib/kubelet",
    "/var/lib/rancher",
];
/// Directories too wide to allow whole. What is under them may be.
const TOO_WIDE: &[&str] = &[
    "/", "/bin", "/etc", "/home", "/lib", "/lib32", "/lib64", "/libx32", "/opt", "/run", "/sbin",
    "/usr", "/var", "/var/lib",
];
/// Under `/run` there is only the journal to read: the rest is sockets and
/// the state of daemons.
const RUN: (&str, &str) = ("/run", "/run/log");

/// Where shared libraries are looked for, with everything below.
pub(crate) const LIB_DIRS: &[&str] = &[
    "/lib",
    "/lib32",
    "/lib64",
    "/libx32",
    "/usr/lib",
    "/usr/lib32",
    "/usr/lib64",
    "/usr/libx32",
    "/usr/local/lib",
    "/usr/local/lib64",
];
const LOADER_CACHE: &str = "/etc/ld.so.cache";
const LOCAL_TIME: &str = "/etc/localtime";
pub(crate) const ZONES: &str = "/usr/share/zoneinfo";

/// Where a checked file goes.
pub(crate) trait Show {
    /// Shows the file `fd` is open on as `path`. `program` is one that may be
    /// run or loaded.
    fn file(&mut self, path: &str, fd: &OwnedFd, program: bool) -> Result<(), Refusal>;
    /// Makes the link again.
    fn link(&mut self, path: &str, target: &Path) -> Result<(), Refusal>;
    /// Makes the directory, so an empty one is there too.
    fn dir(&mut self, path: &str) -> Result<(), Refusal>;
}

/// Whether an `allow` line may name `path`, by its name alone.
pub(crate) fn may_allow(path: &str) -> bool {
    !TOO_WIDE.contains(&path)
        && !NEVER
            .iter()
            .any(|n| at_or_under(path, n) || at_or_under(n, path))
        && (!at_or_under(path, RUN.0) || at_or_under(path, RUN.1))
}

/// Whether a file of this name is a shared library: `libx.so`, `libx.so.1`.
fn is_library(name: &str) -> bool {
    name.ends_with(".so") || name.contains(".so.")
}

fn kind(st: &libc::stat) -> libc::mode_t {
    st.st_mode & libc::S_IFMT
}

fn unreadable<E>(_: E) -> Refusal {
    Refusal(reason::HOST_UNREADABLE)
}

fn join(dir: &str, name: &str) -> String {
    format!("{}/{name}", dir.trim_end_matches('/'))
}

/// The path each of `places` leads to ([`fsx::leads_to`]).
pub(crate) fn led_to(places: &[String]) -> Result<Vec<String>, Refusal> {
    places
        .iter()
        .map(|path| fsx::leads_to(Path::new(path)).map_err(unreadable))
        .collect()
}

/// What no read may show, under any name.
pub(crate) struct Guard<'a> {
    lists: &'a [ProtectedList],
    /// Every path the installer has written.
    written: BTreeSet<&'a str>,
    /// What this host keeps from every read, with all that is under it
    /// ([`super::vaults`]): each path, and where it leads if it is a link.
    places: BTreeSet<String>,
    /// Where every other protected path that names one file or directory, and
    /// each of [`NEVER`], leads: that is kept with all that is under it too.
    led: BTreeSet<String>,
    mounts: &'a Mounts,
    /// The protected files and directories that are there now.
    inodes: HashSet<(u64, u64)>,
    layers: &'a Layers,
}

impl<'a> Guard<'a> {
    pub(crate) fn new(
        lists: &'a [ProtectedList],
        written: &'a [String],
        places: &'a [String],
        mounts: &'a Mounts,
        layers: &'a Layers,
    ) -> Result<Self, Refusal> {
        use std::os::unix::fs::MetadataExt as _;

        // Each path is followed once, so what is kept by name and what is
        // kept by its inode are the same, whatever becomes of a link.
        let mut kept: BTreeSet<String> = places.iter().cloned().collect();
        let real = led_to(places)?;
        kept.extend(real.iter().cloned());

        let named: Vec<String> = lists
            .iter()
            .flat_map(ProtectedList::literal_paths)
            .chain(written.iter().cloned())
            .chain(NEVER.iter().map(|n| (*n).to_owned()))
            .collect();
        let led: BTreeSet<String> = led_to(&named)?.into_iter().collect();

        let mut inodes = HashSet::new();
        for path in real.iter().chain(&led) {
            match std::fs::metadata(path) {
                Ok(md) => {
                    inodes.insert((md.dev(), md.ino()));
                }
                Err(e) if fsx::is_nowhere(&e, Path::new(path)) => {}
                Err(e) => return Err(unreadable(e)),
            }
        }
        Ok(Self {
            lists,
            written: written.iter().map(String::as_str).collect(),
            places: kept,
            led,
            mounts,
            inodes,
            layers,
        })
    }

    /// Every name of `path`, or a refusal when they cannot be told.
    fn names(&self, path: &str) -> Result<Vec<String>, Refusal> {
        if !self.layers.on(Layer::Aliases) {
            return Ok(vec![path.to_owned()]);
        }
        self.mounts
            .aliases(path)
            .ok_or(Refusal(reason::HOST_UNREADABLE))
    }

    fn name_protected(&self, path: &str) -> bool {
        self.lists.iter().any(|l| l.covers(path))
            || self.written.contains(path)
            || self.places.iter().any(|p| at_or_under(path, p))
            || Path::new(path)
                .ancestors()
                .any(|a| a.to_str().is_some_and(|a| self.led.contains(a)))
            || NEVER.iter().any(|n| at_or_under(path, n))
    }

    /// Whether one of the host's `places` lies under the directory `path`, be
    /// it there now or not: what is mounted there would not be shown, but a
    /// read that names such a directory is a mistake to hear of.
    fn holds_place(&self, path: &str) -> Result<bool, Refusal> {
        let names = self.names(path)?;
        Ok(self
            .places
            .iter()
            .any(|p| names.iter().any(|n| at_or_under(p, n))))
    }

    /// Whether the file or directory `path`, whose `fstat` is `st`, is
    /// protected. Asked for every entry by itself: a directory in the middle
    /// of an allowed one, or a single file, can be mounted in another place
    /// and have a name there that its parent's names do not tell.
    fn protected(&self, path: &str, st: &libc::stat) -> Result<bool, Refusal> {
        let inode = (st.st_dev, st.st_ino);
        Ok(self.names(path)?.iter().any(|n| self.name_protected(n))
            || (self.layers.on(Layer::Inodes) && self.inodes.contains(&inode)))
    }
}

/// The walk over the files of one call.
pub(crate) struct Walk<'a, S: Show> {
    pub guard: &'a Guard<'a>,
    /// The walk to what must be root's.
    pub fs: &'a fsx::Fs,
    pub user: &'a RunIds,
    pub show: &'a mut S,
    pub deadline: Instant,
    pub files: usize,
    pub entries: usize,
}

impl<S: Show> Walk<'_, S> {
    fn on(&self, layer: Layer) -> bool {
        self.guard.layers.on(layer)
    }

    fn tick(&mut self) -> Result<(), Refusal> {
        self.entries += 1;
        if self.entries > MAX_ENTRIES {
            return refuse(reason::TREE_TOO_BIG);
        }
        self.in_time()
    }

    /// Whether the walk is still within its time. Also asked after its last
    /// step, so no command starts after a walk that took too long.
    pub(crate) fn in_time(&self) -> Result<(), Refusal> {
        if Instant::now() >= self.deadline {
            return refuse(reason::TREE_TOO_BIG);
        }
        Ok(())
    }

    /// The names in a directory that is open for reading. One that is not
    /// UTF-8 is left out: no list could name it.
    fn list(&mut self, dir: &OwnedFd) -> Result<Vec<String>, Refusal> {
        let mut out = Vec::new();
        let path = format!("/proc/self/fd/{}", dir.as_raw_fd());
        for entry in std::fs::read_dir(path).map_err(unreadable)? {
            self.tick()?;
            let name = entry.map_err(unreadable)?.file_name();
            out.extend(name.into_string().ok());
        }
        Ok(out)
    }

    // ---- the program ----

    /// Shows the program of the definition. Root named it, so it need not be
    /// one the run user can read; nobody but root may be able to change it.
    pub(crate) fn program(&mut self, path: &str) -> Result<(), Refusal> {
        let bad = Refusal(reason::PROGRAM_UNSAFE);
        let full = Path::new(path);
        let (parent, name) = full.parent().zip(full.file_name()).ok_or(bad)?;
        let dir = self.fs.open_dir(parent).map_err(|_| bad)?;
        let flags = libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        let fd = fsx::openat(dir.as_raw_fd(), name, flags, 0).map_err(|_| bad)?;
        let st = fstat(fd.as_raw_fd()).map_err(|_| bad)?;
        if kind(&st) != libc::S_IFREG || !self.fs.only_trusted_writes(&fd, &st).map_err(|_| bad)? {
            return Err(bad);
        }
        if self.guard.protected(path, &st)? {
            return refuse(reason::FILE_PROTECTED);
        }
        self.show.file(path, &fd, true)
    }

    // ---- what the definition allows ----

    pub(crate) fn allowed(&mut self, path: &str) -> Result<(), Refusal> {
        if !may_allow(path) {
            return refuse(reason::ALLOW_FORBIDDEN);
        }
        let fd = sys::openat2(
            libc::AT_FDCWD,
            OsStr::new(path),
            libc::O_PATH | libc::O_NOFOLLOW,
            sys::RESOLVE_NO_SYMLINKS,
        )
        .map_err(|_| Refusal(reason::ALLOW_UNUSABLE))?;
        let st = fstat(fd.as_raw_fd()).map_err(unreadable)?;
        if self.guard.protected(path, &st)? || self.guard.holds_place(path)? {
            return refuse(reason::FILE_PROTECTED);
        }
        let movable = self.movable_above(path)?;
        match kind(&st) {
            libc::S_IFDIR => self.allowed_dir(path, &fd, 0, movable),
            // Removed since it was opened: the command would miss it.
            libc::S_IFREG if st.st_nlink == 0 => refuse(reason::ALLOW_UNUSABLE),
            libc::S_IFREG => self.allowed_file(path, &fd, &st, movable),
            _ => refuse(reason::ALLOW_UNUSABLE),
        }
    }

    /// Whether the run user can change the directory `dir` is open on: put
    /// a file in it, or take one out. A directory the run user (or one of
    /// its containers' ids) owns counts whatever its mode: the owner can
    /// `chmod` it back. So does one whose group is one of the run user's (or
    /// its containers') with the group's write bit: the kernel's check below
    /// asks for the run user's own groups only.
    fn user_changes(&self, dir: &OwnedFd) -> Result<bool, Refusal> {
        if !self.on(Layer::Movable) {
            return Ok(false);
        }
        let st = fstat(dir.as_raw_fd()).map_err(unreadable)?;
        if self.user.owns(st.st_uid) || (self.user.in_group(st.st_gid) && st.st_mode & 0o020 != 0) {
            return Ok(true);
        }
        // Always as the run user: the layer of the program files is not this.
        sys::as_user(self.user, || sys::may_write(dir))
            .map_err(|_| Refusal(reason::VIEW_FAILED))?
            .map_err(unreadable)
    }

    /// Whether the run user can change a directory above `path`, from `/`
    /// down. Each was opened by its name, without a link, a moment ago.
    fn movable_above(&self, path: &str) -> Result<bool, Refusal> {
        for dir in Path::new(path).ancestors().skip(1) {
            let fd = sys::openat2(
                libc::AT_FDCWD,
                dir.as_os_str(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW,
                sys::RESOLVE_NO_SYMLINKS,
            )
            .map_err(unreadable)?;
            if self.user_changes(&fd)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// `movable`: the run user can change a directory the file is in.
    fn allowed_file(
        &mut self,
        path: &str,
        fd: &OwnedFd,
        st: &libc::stat,
        movable: bool,
    ) -> Result<(), Refusal> {
        if movable && !self.user.owns(st.st_uid) {
            return refuse(reason::FILE_MOVABLE);
        }
        if self.on(Layer::Links) {
            match st.st_nlink {
                // Removed since it was opened.
                0 => return Ok(()),
                1 => {}
                _ => return refuse(reason::FILE_LINKED),
            }
        }
        self.files += 1;
        if self.files > MAX_FILES {
            return refuse(reason::TREE_TOO_BIG);
        }
        self.show.file(path, fd, false)
    }

    /// `movable`: the run user can change a directory above this one.
    fn allowed_dir(
        &mut self,
        path: &str,
        dir: &OwnedFd,
        depth: usize,
        movable: bool,
    ) -> Result<(), Refusal> {
        if depth > MAX_DEPTH {
            return refuse(reason::TREE_TOO_BIG);
        }
        let movable = movable || self.user_changes(dir)?;
        self.show.dir(path)?;
        let dir = fsx::Fs::reopen_dir(dir).map_err(unreadable)?;
        let mut resolve = sys::RESOLVE_BENEATH | sys::RESOLVE_NO_SYMLINKS;
        if self.on(Layer::MountsBelow) {
            resolve |= sys::RESOLVE_NO_XDEV;
        }
        for name in self.list(&dir)? {
            let flags = libc::O_PATH | libc::O_NOFOLLOW;
            let fd = match sys::openat2(dir.as_raw_fd(), OsStr::new(&name), flags, resolve) {
                Ok(fd) => fd,
                // Gone since it was listed, or something is mounted there.
                Err(libc::ENOENT | libc::EXDEV) => continue,
                Err(e) => return Err(unreadable(e)),
            };
            let st = fstat(fd.as_raw_fd()).map_err(unreadable)?;
            let is_dir = match kind(&st) {
                libc::S_IFDIR => true,
                libc::S_IFREG => false,
                _ => continue,
            };
            let path = join(path, &name);
            if self.guard.protected(&path, &st)? {
                return refuse(reason::FILE_PROTECTED);
            }
            if is_dir {
                self.allowed_dir(&path, &fd, depth + 1, movable)?;
            } else {
                self.allowed_file(&path, &fd, &st, movable)?;
            }
        }
        Ok(())
    }

    // ---- what programs need ----

    /// Runs `f` as the run user.
    fn as_user<T>(&self, f: impl FnOnce() -> T) -> Result<T, Refusal> {
        if self.on(Layer::AsRunUser) {
            sys::as_user(self.user, f).map_err(|_| Refusal(reason::VIEW_FAILED))
        } else {
            Ok(f())
        }
    }

    /// Whether only root can change it. What cannot be told is a no.
    fn ours(&self, fd: &OwnedFd, st: &libc::stat) -> bool {
        !self.on(Layer::ProgramOwner) || self.fs.only_trusted_writes(fd, st).unwrap_or(false)
    }

    /// Whether the directory `path` is in can be changed by root only, all the
    /// way down.
    fn parent_ours(&self, path: &str) -> bool {
        let parent = Path::new(path).parent().unwrap_or(Path::new("/"));
        !self.on(Layer::ProgramOwner) || self.fs.open_dir(parent).is_ok()
    }

    /// Opens an absolute path as the run user, without following a link.
    fn open_as_user(&self, path: &str, flags: i32) -> Result<Option<OwnedFd>, Refusal> {
        self.as_user(|| {
            sys::openat2(
                libc::AT_FDCWD,
                OsStr::new(path),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | flags,
                sys::RESOLVE_NO_SYMLINKS,
            )
            .ok()
        })
    }

    /// Shows the shared libraries, the loader's cache and the time zone.
    pub(crate) fn libraries(&mut self) -> Result<(), Refusal> {
        for top in LIB_DIRS {
            let Ok(md) = std::fs::symlink_metadata(top) else {
                continue;
            };
            if !self.parent_ours(top) {
                continue;
            }
            if md.file_type().is_symlink() {
                let target = std::fs::read_link(top).map_err(unreadable)?;
                self.show.link(top, &target)?;
            } else if let Some(dir) = self.open_as_user(top, libc::O_DIRECTORY)? {
                self.library_dir(top, &dir, 0)?;
            }
        }
        self.data_file(LOADER_CACHE)?;
        self.local_time()
    }

    fn library_dir(&mut self, path: &str, dir: &OwnedFd, depth: usize) -> Result<(), Refusal> {
        let st = fstat(dir.as_raw_fd()).map_err(unreadable)?;
        if depth > MAX_DEPTH || !self.ours(dir, &st) || self.guard.protected(path, &st)? {
            return Ok(());
        }
        let wanted = self.list(dir)?;
        let mut below = Vec::new();
        // Many at once, as changing the ids takes a few calls, but never so
        // many that the descriptors run out.
        for some in wanted.chunks(OPEN_AT_ONCE) {
            self.in_time()?;
            let opened: Vec<(&String, Result<OwnedFd, i32>)> = self.as_user(|| {
                some.iter()
                    .filter_map(|name| Some((name, open_library(dir, name)?)))
                    .collect()
            })?;
            for (name, fd) in opened {
                let full = join(path, name);
                let fd = match fd {
                    Ok(fd) => fd,
                    Err(libc::ELOOP) => {
                        if let Some(target) = link_target(dir, name) {
                            self.show.link(&full, &target)?;
                        }
                        continue;
                    }
                    // That says nothing about the file: going on would leave
                    // out what a program needs.
                    Err(e @ (libc::EMFILE | libc::ENFILE | libc::ENOMEM)) => {
                        return Err(unreadable(e))
                    }
                    // What the run user cannot open is not in the view.
                    Err(_) => continue,
                };
                let st = fstat(fd.as_raw_fd()).map_err(unreadable)?;
                if kind(&st) == libc::S_IFDIR {
                    below.push(name);
                } else if self.may_show(&fd, &full, &st)? {
                    self.show.file(&full, &fd, true)?;
                }
            }
        }
        // Opened again one by one, so only the directories above stay open.
        for name in below {
            if let Some(Ok(fd)) = self.as_user(|| open_library(dir, name))? {
                self.library_dir(&join(path, name), &fd, depth + 1)?;
            }
        }
        Ok(())
    }

    /// Whether a file programs need may be shown.
    fn may_show(&self, fd: &OwnedFd, path: &str, st: &libc::stat) -> Result<bool, Refusal> {
        Ok(kind(st) == libc::S_IFREG && self.ours(fd, st) && !self.guard.protected(path, st)?)
    }

    /// Shows one file of the system that programs read, if it is there. Says
    /// whether it did.
    fn data_file(&mut self, path: &str) -> Result<bool, Refusal> {
        if !self.parent_ours(path) {
            return Ok(false);
        }
        let Some(fd) = self.open_as_user(path, 0)? else {
            return Ok(false);
        };
        let st = fstat(fd.as_raw_fd()).map_err(unreadable)?;
        let show = self.may_show(&fd, path, &st)?;
        if show {
            self.show.file(path, &fd, false)?;
        }
        Ok(show)
    }

    /// The time zone: `/etc/localtime`, and the zone's file it leads to, which
    /// may be through a zone's older name.
    fn local_time(&mut self) -> Result<(), Refusal> {
        let Some(zone) = self.as_user(|| std::fs::canonicalize(LOCAL_TIME).ok())? else {
            return Ok(());
        };
        let Some(path) = zone.to_str().filter(|z| crate::ticket::valid_path(z)) else {
            return Ok(());
        };
        if path == LOCAL_TIME {
            self.data_file(path)?;
        } else if at_or_under(path, ZONES) && self.data_file(path)? {
            self.show.link(LOCAL_TIME, &zone)?;
        }
        Ok(())
    }
}

/// Opens `name` in a library directory, when it is a library or a directory.
/// `ELOOP` is a link to one of them. `None` is anything else; hundreds of
/// thousands of files are.
fn open_library(dir: &OwnedFd, name: &str) -> Option<Result<OwnedFd, i32>> {
    let library = is_library(name);
    let kind_flag = if library {
        libc::O_NONBLOCK
    } else {
        libc::O_DIRECTORY
    };
    let fd = sys::openat2(
        dir.as_raw_fd(),
        OsStr::new(name),
        libc::O_RDONLY | libc::O_NOFOLLOW | kind_flag,
        sys::RESOLVE_BENEATH | sys::RESOLVE_NO_SYMLINKS | sys::RESOLVE_NO_XDEV,
    );
    match fd {
        _ if library => Some(fd),
        // A link, when a directory was asked for.
        Err(libc::ENOTDIR | libc::ELOOP) => links_to_dir(dir, name).then_some(Err(libc::ELOOP)),
        Ok(_) | Err(libc::EMFILE | libc::ENFILE | libc::ENOMEM) => Some(fd),
        Err(_) => None,
    }
}

/// Whether `name` in `dir` is a link that leads to a directory.
fn links_to_dir(dir: &OwnedFd, name: &str) -> bool {
    let Ok(name) = CString::new(name) else {
        return false;
    };
    let kind_of = |flags: libc::c_int| {
        // SAFETY: `stat` is plain data, for which zeroes are valid.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `name` is NUL-terminated and `st` is valid for the call.
        let rc = unsafe { libc::fstatat(dir.as_raw_fd(), name.as_ptr(), &mut st, flags) };
        (rc == 0).then(|| kind(&st))
    };
    kind_of(libc::AT_SYMLINK_NOFOLLOW) == Some(libc::S_IFLNK) && kind_of(0) == Some(libc::S_IFDIR)
}

fn link_target(dir: &OwnedFd, name: &str) -> Option<PathBuf> {
    std::fs::read_link(format!("/proc/self/fd/{}/{name}", dir.as_raw_fd())).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_may_be_allowed() {
        for ok in [
            "/var/log",
            "/var/log/nginx",
            "/var/log/nginx/error.log",
            "/etc/nginx",
            "/srv/app/logs",
            "/run/log/journal",
            "/home/app/logs",
            "/opt/app",
            "/etc/shadowy",
        ] {
            assert!(may_allow(ok), "{ok}");
        }
        for bad in [
            "/",
            "/var",
            "/var/lib",
            "/etc",
            "/usr",
            "/home",
            "/run",
            "/run/docker.sock",
            "/run/secrets/x",
            "/run/ferrowarden-exec",
            "/proc/1/environ",
            "/sys/kernel",
            "/dev/sda",
            "/root/x",
            "/boot/grub",
            "/etc/shadow",
            "/etc/shadow-",
            "/etc/ssh/ssh_host_ed25519_key",
            "/etc/ferrowarden-exec/reads",
            "/var/lib/docker/volumes/v",
            "/var/lib/ferrowarden-install/written",
        ] {
            assert!(!may_allow(bad), "{bad}");
        }
    }

    #[test]
    fn libraries_by_name() {
        for yes in [
            "libc.so.6",
            "libx.so",
            "ld-linux-x86-64.so.2",
            "ld-musl-aarch64.so.1",
        ] {
            assert!(is_library(yes), "{yes}");
        }
        for no in ["key", "so", "x.sox", "libx.a", "x.so~"] {
            assert!(!is_library(no), "{no}");
        }
    }
}
