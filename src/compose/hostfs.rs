//! What the host says about the files of a project: whether an input may be
//! trusted, and what a bind mount would give a container.
//!
//! Every path is walked from `/` one component at a time without following a
//! link, and who can change the directories on the way is looked at.
//!
//! * Above a **bind source** it may be root only. Docker opens the source by
//!   name, follows a link, and does so again at every later start, so whoever
//!   could put a link there would choose what the container sees. The walk is
//!   made again at every recheck, so before every start too.
//! * Above an **input** it may be root and the project's write user. An input
//!   is read through the descriptor that was checked, once, and what runs is
//!   made from that.
//!
//! What a run user can do is judged generously, so that a doubt refuses: the
//! owner of a file can do anything to it (it can change the mode), an id of a
//! user's `/etc/subuid` range is that user, and an ACL that gives write to
//! anyone gives it to a run user.

use std::ffi::{CString, OsStr};
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha384};
use zeroize::Zeroizing;

use super::conf::Registration;
use super::list::ProtectedList;
use super::mountinfo::{at_or_under, Mounts};
use super::policy::{BindFacts, Host};
use super::Refusal;
use crate::install::accounts::RunIds;
use crate::install::fsx::{
    acl_grants_write, cstring, errno, fstat, leads_to, openat, read_regular,
};
use crate::install::hostconf::FORBIDDEN_ROOTS;

/// The most bytes of one input file: what `write-file` can write.
pub(crate) const MAX_INPUT: usize = 1024 * 1024;
/// The most entries looked at in the trees of all bind sources together.
const MAX_ENTRIES: usize = 200_000;
/// The deepest a tree may go.
const MAX_DEPTH: usize = 64;
/// The most bytes read of one unit, cron or sudoers file.
const MAX_SYSTEM_FILE: usize = 1024 * 1024;
/// The most unit, cron and sudoers files looked at.
const MAX_SYSTEM_FILES: usize = 20_000;

/// Where programs that root or another user runs by itself are named.
pub(crate) const SYSTEM_TABLES: &[&str] = &[
    "/etc/anacrontab",
    "/etc/cron.d",
    "/etc/cron.daily",
    "/etc/cron.hourly",
    "/etc/cron.monthly",
    "/etc/cron.weekly",
    "/etc/crontab",
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/etc/systemd",
    "/lib/systemd/system",
    "/run/systemd/system",
    "/usr/lib/systemd/system",
    "/usr/local/lib/systemd",
    "/var/spool/cron",
];

pub(crate) mod reason {
    /// An input is missing, not a plain file, or too large.
    pub const INPUT_UNUSABLE: &str = "input_unusable";
    /// An input, or a directory above it, can be changed by someone other
    /// than root and the write user.
    pub const INPUT_UNSAFE: &str = "input_unsafe";
    pub const MOUNT_OUTSIDE_ROOTS: &str = "mount_outside_roots";
    pub const MOUNT_PROTECTED: &str = "mount_protected";
    pub const MOUNT_SYSTEM: &str = "mount_system";
    pub const MOUNT_SOURCE_MISSING: &str = "mount_source_missing";
    /// A bind source is a link, is reached through one, or is no plain path.
    pub const MOUNT_SOURCE_UNSAFE: &str = "mount_source_unsafe";
    /// Someone other than root, the write user included, owns or can change a
    /// directory above a bind source.
    pub const MOUNT_PARENT_NOT_ROOT: &str = "mount_parent_not_root";
    pub const MOUNT_CHANGEABLE: &str = "mount_changeable_by_run_user";
    pub const MOUNT_SPECIAL_FILE: &str = "mount_special_file";
    pub const MOUNT_TREE_TOO_BIG: &str = "mount_tree_too_big";
    pub const MOUNT_RUN_BY_SYSTEM: &str = "mount_run_by_system";
    /// A writable bind whose source, or a mount under it, is not `nosuid`:
    /// a container could leave a set-user-ID or file-capability program
    /// there for an account of the host.
    pub const BIND_NOT_NOSUID: &str = "bind_not_nosuid";
    pub const PROTECTED_FILE_LINKED: &str = "protected_file_linked";
    /// Something on the host could not be read or understood.
    pub const HOST_UNREADABLE: &str = "host_unreadable";
}

fn refuse<T>(code: &'static str) -> Result<T, Refusal> {
    Err(Refusal(code))
}

/// An input as it was when it was read.
pub(crate) struct Captured {
    pub content: Zeroizing<Vec<u8>>,
    pub sha384: [u8; 48],
    dev: u64,
    ino: u64,
    ctime: (i64, i64),
}

impl Captured {
    /// Whether this is still the very same file with the same content.
    pub(crate) fn same(&self, later: &Captured) -> bool {
        self.dev == later.dev
            && self.ino == later.ino
            && self.ctime == later.ctime
            && self.sha384 == later.sha384
    }
}

/// Everything the checks of one project need to know of the host.
pub(crate) struct HostFs<'a> {
    /// Where `/` is: a temporary tree in tests.
    pub fs_root: &'a Path,
    /// Root, outside the tests.
    pub trusted_uid: u32,
    pub reg: &'a Registration,
    /// The write user's uid, when the project has one.
    pub write_uid: Option<u32>,
    /// Every run user of the host.
    pub users: &'a [RunIds],
    /// The operator's protected paths, of every target the host knows.
    pub lists: &'a [ProtectedList],
    /// Every path the installer has written.
    pub written: &'a [String],
    /// The helper's and the installer's own directories.
    pub own_dirs: &'a [&'a str],
    pub mounts: &'a Mounts,
    /// When the checks must have ended.
    pub deadline: Instant,
    /// Entries looked at so far.
    pub entries: std::cell::Cell<usize>,
    /// A recheck of containers that run already: what a mount shows, and that
    /// the path to its source is still root's and has no link. Who can change
    /// the files in it was settled when it was started, and the containers have
    /// written there since.
    pub running: bool,
}

/// The extended ACL of an open file, if it has one.
fn acl(fd: RawFd) -> Result<Option<Vec<u8>>, Refusal> {
    let path = CString::new(format!("/proc/self/fd/{fd}")).or(refuse(reason::HOST_UNREADABLE))?;
    let mut buf = vec![0u8; 65536];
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
            libc::ENODATA | libc::ENOTSUP => Ok(None),
            _ => refuse(reason::HOST_UNREADABLE),
        };
    }
    buf.truncate(n as usize);
    Ok(Some(buf))
}

fn kind(st: &libc::stat) -> libc::mode_t {
    st.st_mode & libc::S_IFMT
}

/// Whether `user` may use the permission `bit` (4, 2 or 1) of a file.
fn allows(user: &RunIds, st: &libc::stat, bit: libc::mode_t) -> bool {
    user.owns(st.st_uid)
        || (st.st_mode & (bit << 3) != 0 && user.in_group(st.st_gid))
        || st.st_mode & bit != 0
}

/// What the walk to a path found on the way.
struct Walked<'a> {
    fd: OwnedFd,
    st: libc::stat,
    /// The run users that can search every directory above it.
    able: Vec<&'a RunIds>,
}

enum WalkFault {
    Missing,
    /// A link, or something else that is no directory, on the way.
    Unsafe,
    /// Someone who may not can change a directory on the way.
    Open,
    Failed,
}

/// Who may be able to change a file or directory.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Keepers {
    Root,
    RootAndWriteUser,
}

impl HostFs<'_> {
    /// Whether only the keepers can change the file or directory.
    fn closed(&self, fd: RawFd, st: &libc::stat, keepers: Keepers) -> Result<bool, WalkFault> {
        let owner = st.st_uid == self.trusted_uid
            || (keepers == Keepers::RootAndWriteUser && self.write_uid == Some(st.st_uid));
        if !owner || st.st_mode & 0o022 != 0 {
            return Ok(false);
        }
        match acl(fd) {
            Ok(None) => Ok(true),
            Ok(Some(a)) => Ok(!acl_grants_write(&a, self.trusted_uid)),
            Err(_) => Err(WalkFault::Failed),
        }
    }

    /// Opens `path` (`O_PATH`) without following a link, checking that only
    /// the keepers can change any directory above it.
    fn walk(&self, path: &str, keepers: Keepers) -> Result<Walked<'_>, WalkFault> {
        let names: Vec<&OsStr> = Path::new(path)
            .strip_prefix("/")
            .map_err(|_| WalkFault::Unsafe)?
            .iter()
            .collect();
        if names.is_empty() {
            return Err(WalkFault::Unsafe);
        }
        let root = cstring(self.fs_root.as_os_str()).map_err(|_| WalkFault::Failed)?;
        // SAFETY: `root` is NUL-terminated and outlives the call.
        let raw = unsafe {
            libc::open(
                root.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            return Err(WalkFault::Failed);
        }
        // SAFETY: the call succeeded, so `raw` is a new descriptor.
        let mut cur = unsafe { OwnedFd::from_raw_fd(raw) };
        let mut able: Vec<&RunIds> = self.users.iter().collect();
        for name in names {
            let st = fstat(cur.as_raw_fd()).map_err(|_| WalkFault::Failed)?;
            if kind(&st) != libc::S_IFDIR {
                return Err(WalkFault::Unsafe);
            }
            if !self.closed(cur.as_raw_fd(), &st, keepers)? {
                return Err(WalkFault::Open);
            }
            // An ACL may let someone search it: then everyone can.
            let has_acl = acl(cur.as_raw_fd())
                .map_err(|_| WalkFault::Failed)?
                .is_some();
            able.retain(|u| has_acl || allows(u, &st, 1));
            cur = openat(
                cur.as_raw_fd(),
                name,
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0,
            )
            .map_err(|e| match e {
                libc::ENOENT | libc::ENOTDIR => WalkFault::Missing,
                _ => WalkFault::Failed,
            })?;
        }
        let st = fstat(cur.as_raw_fd()).map_err(|_| WalkFault::Failed)?;
        Ok(Walked { fd: cur, st, able })
    }

    /// Reads a registered input whole. Only root and the write user may be
    /// able to change it, and it may have one name only: a second name could
    /// lie in a directory that was never checked.
    pub(crate) fn read_input(&self, path: &str) -> Result<Captured, Refusal> {
        let keepers = Keepers::RootAndWriteUser;
        let w = self.walk(path, keepers).map_err(|f| {
            Refusal(match f {
                WalkFault::Missing => reason::INPUT_UNUSABLE,
                WalkFault::Unsafe | WalkFault::Open => reason::INPUT_UNSAFE,
                WalkFault::Failed => reason::HOST_UNREADABLE,
            })
        })?;
        if kind(&w.st) != libc::S_IFREG {
            return refuse(reason::INPUT_UNUSABLE);
        }
        let closed = self
            .closed(w.fd.as_raw_fd(), &w.st, keepers)
            .or(refuse(reason::HOST_UNREADABLE))?;
        if !closed || w.st.st_nlink != 1 {
            return refuse(reason::INPUT_UNSAFE);
        }
        let file = reopen(&w.fd, libc::O_RDONLY | libc::O_NONBLOCK)?;
        let mut content = Zeroizing::new(Vec::with_capacity(MAX_INPUT + 1));
        (&file)
            .take(MAX_INPUT as u64 + 1)
            .read_to_end(&mut content)
            .or(refuse(reason::HOST_UNREADABLE))?;
        if content.len() > MAX_INPUT {
            return refuse(reason::INPUT_UNUSABLE);
        }
        // After the read: a change while it was read shows in the time.
        let st = fstat(file.as_raw_fd()).or(refuse(reason::HOST_UNREADABLE))?;
        let sha384 = Sha384::digest(&content[..]).into();
        Ok(Captured {
            content,
            sha384,
            dev: st.st_dev,
            ino: st.st_ino,
            ctime: (st.st_ctime, st.st_ctime_nsec),
        })
    }

    /// Whether the operator's lists cover `path`.
    pub(crate) fn listed(&self, path: &str) -> bool {
        self.lists.iter().any(|l| l.covers(path))
    }

    /// Whether `path` is a protected file: one the operator lists or one the
    /// installer wrote, under any name the mount table gives it, or where a
    /// link in a protected path leads (`/home` can be a link to `/srv/home`).
    /// An input is read without following a link, and it has one link, so
    /// these are all its names.
    pub(crate) fn protected(&self, path: &str) -> Result<bool, Refusal> {
        let unreadable = Refusal(reason::HOST_UNREADABLE);
        let names = self.mounts.aliases(path).ok_or(unreadable)?;
        if names.iter().any(|n| self.listed(n)) {
            return Ok(true);
        }
        for w in self.written {
            if self.mounts.holds(path, w).ok_or(unreadable)? {
                return Ok(true);
            }
        }
        self.shows_led(
            path,
            self.lists
                .iter()
                .flat_map(ProtectedList::literal_paths)
                .chain(self.written.iter().cloned()),
        )
    }

    /// Whether a bind of `source` shows where one of `paths` leads, when that
    /// is another place than its name: `/home` can be a link to `/srv/home`.
    fn shows_led(
        &self,
        source: &str,
        mut paths: impl Iterator<Item = String>,
    ) -> Result<bool, Refusal> {
        paths.try_fold(false, |shown, path| {
            let real = leads_to(&self.fs_root.join(path.trim_start_matches('/')))
                .or(refuse(reason::HOST_UNREADABLE))?;
            // Without the directory `/` is in, in tests.
            let real = match Path::new(&real).strip_prefix(self.fs_root) {
                Ok(rest) => format!("/{}", rest.display()),
                Err(_) => real,
            };
            Ok(shown || (real != path && self.mounts.shows(source, &real)))
        })
    }

    /// Refuses when a file the installer wrote has a second name: a check by
    /// name and place could then miss it. (The installer makes files with one
    /// link, and only root can add one.)
    pub(crate) fn written_have_one_name(&self) -> Result<(), Refusal> {
        for path in self.written {
            let full = self.fs_root.join(path.trim_start_matches('/'));
            match std::fs::symlink_metadata(&full) {
                Ok(md) => {
                    use std::os::unix::fs::MetadataExt;
                    if md.is_file() && md.nlink() != 1 {
                        return refuse(reason::PROTECTED_FILE_LINKED);
                    }
                }
                Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR)) => {}
                Err(_) => return refuse(reason::HOST_UNREADABLE),
            }
        }
        Ok(())
    }

    fn tick(&self) -> Result<(), Refusal> {
        let n = self.entries.get() + 1;
        self.entries.set(n);
        if n > MAX_ENTRIES || Instant::now() >= self.deadline {
            return refuse(reason::MOUNT_TREE_TOO_BIG);
        }
        Ok(())
    }

    /// Whether a run user other than the write user can change this one file
    /// or directory.
    fn changeable(&self, fd: RawFd, st: &libc::stat) -> Result<bool, Refusal> {
        let others = self
            .users
            .iter()
            .filter(|u| self.write_uid.is_none_or(|w| u.uid != w));
        for user in others {
            if allows(user, st, 2) {
                return Ok(true);
            }
        }
        // A mode that lets everybody write lets in whoever comes later too.
        if st.st_mode & 0o002 != 0 {
            return Ok(true);
        }
        Ok(acl(fd)?.is_some_and(|a| acl_grants_write(&a, self.trusted_uid)))
    }

    /// Checks everything under the directory `dir`.
    fn check_tree(&self, dir: &OwnedFd, depth: usize) -> Result<(), Refusal> {
        if depth > MAX_DEPTH {
            return refuse(reason::MOUNT_TREE_TOO_BIG);
        }
        let list = reopen(dir, libc::O_RDONLY | libc::O_DIRECTORY)?;
        let path = format!("/proc/self/fd/{}", list.as_raw_fd());
        for entry in std::fs::read_dir(path).or(refuse(reason::HOST_UNREADABLE))? {
            self.tick()?;
            let name = entry.or(refuse(reason::HOST_UNREADABLE))?.file_name();
            let fd = match openat(
                dir.as_raw_fd(),
                &name,
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0,
            ) {
                Ok(fd) => fd,
                // Removed since it was listed.
                Err(libc::ENOENT) => continue,
                Err(_) => return refuse(reason::HOST_UNREADABLE),
            };
            let st = fstat(fd.as_raw_fd()).or(refuse(reason::HOST_UNREADABLE))?;
            match kind(&st) {
                // Its mode means nothing, and who could replace it is judged
                // by the directory it is in.
                libc::S_IFLNK => {}
                libc::S_IFREG | libc::S_IFDIR => {
                    if self.changeable(fd.as_raw_fd(), &st)? {
                        return refuse(reason::MOUNT_CHANGEABLE);
                    }
                    if kind(&st) == libc::S_IFDIR {
                        self.check_tree(&fd, depth + 1)?;
                    }
                }
                _ => return refuse(reason::MOUNT_SPECIAL_FILE),
            }
        }
        Ok(())
    }

    /// Whether a unit, a cron entry or a sudoers entry names something at or
    /// under `source`. It is a search for the text, so a comment counts too.
    fn run_by_system(&self, source: &str) -> Result<bool, Refusal> {
        let mut left = MAX_SYSTEM_FILES;
        for table in SYSTEM_TABLES {
            let full = self.fs_root.join(table.trim_start_matches('/'));
            if self.names_in(&full, source.as_bytes(), 0, &mut left)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn names_in(
        &self,
        path: &Path,
        source: &[u8],
        depth: usize,
        left: &mut usize,
    ) -> Result<bool, Refusal> {
        let failed = || Refusal(reason::HOST_UNREADABLE);
        *left = left.checked_sub(1).ok_or_else(failed)?;
        if Instant::now() >= self.deadline {
            return Err(failed());
        }
        // Links are followed: an enabled unit is one.
        let md = match std::fs::metadata(path) {
            Ok(md) => md,
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP)
                ) =>
            {
                return Ok(false)
            }
            Err(_) => return Err(failed()),
        };
        if md.is_dir() {
            if depth > 4 {
                return Err(failed());
            }
            for entry in std::fs::read_dir(path).map_err(|_| failed())? {
                let entry = entry.map_err(|_| failed())?.path();
                if self.names_in(&entry, source, depth + 1, left)? {
                    return Ok(true);
                }
            }
            return Ok(false);
        }
        // `/dev/null` masks a unit.
        if !md.is_file() {
            return Ok(false);
        }
        // A unit can be a link into a directory of someone else's, who could
        // have put another link there: only a file that is kept is opened.
        Ok(read_regular(path, MAX_SYSTEM_FILE, true)
            .map_err(|_| failed())?
            .is_some_and(|data| mentions(&data, source)))
    }
}

/// Whether `data` has the path `source`, or one under it, in it.
fn mentions(data: &[u8], source: &[u8]) -> bool {
    data.windows(source.len())
        .enumerate()
        .filter(|(_, w)| *w == source)
        .any(|(i, _)| {
            // `/srv/app2` is not under `/srv/app`.
            data.get(i + source.len())
                .is_none_or(|c| !(c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.')))
        })
}

/// Opens the file an `O_PATH` descriptor holds, for reading.
fn reopen(fd: &OwnedFd, flags: i32) -> Result<std::fs::File, Refusal> {
    let path = format!("/proc/self/fd/{}", fd.as_raw_fd());
    openat(
        libc::AT_FDCWD,
        OsStr::from_bytes(path.as_bytes()),
        flags | libc::O_CLOEXEC,
        0,
    )
    .map(std::fs::File::from)
    .or(refuse(reason::HOST_UNREADABLE))
}

impl Host for HostFs<'_> {
    fn is_run_user(&self, uid: u32) -> bool {
        self.users.iter().any(|u| u.owns(uid))
    }

    fn bind(&self, source: &str, read_only: bool) -> Result<BindFacts, Refusal> {
        if !crate::ticket::valid_path(source) || source.chars().any(char::is_control) {
            return refuse(reason::MOUNT_SOURCE_UNSAFE);
        }
        if !self.reg.roots().iter().any(|r| at_or_under(source, r)) {
            return refuse(reason::MOUNT_OUTSIDE_ROOTS);
        }
        // By name and by place: what would the container see?
        let names = self
            .mounts
            .names(source)
            .ok_or(Refusal(reason::HOST_UNREADABLE))?;
        if self.written.iter().any(|w| self.mounts.shows(source, w))
            || self
                .lists
                .iter()
                .any(|l| names.iter().any(|n| l.covers(n) || l.reaches_under(n)))
            || self.shows_led(
                source,
                self.lists
                    .iter()
                    .flat_map(ProtectedList::literal_paths)
                    .chain(self.written.iter().cloned()),
            )?
        {
            return refuse(reason::MOUNT_PROTECTED);
        }
        let system = || FORBIDDEN_ROOTS.iter().chain(self.own_dirs);
        if system().any(|d| self.mounts.shows(source, d))
            || self.shows_led(source, system().map(|d| (*d).to_owned()))?
        {
            return refuse(reason::MOUNT_SYSTEM);
        }
        // What a container can write to on the host, it can make set-user-ID
        // root (or give a file capability): a program an account of the host
        // that is not held by `no_new_privs` (an operator's login, another
        // service) could run. Only a `nosuid` mount makes that harmless. A
        // recheck asks again: a remount without it counts as much.
        if !read_only
            && !self
                .mounts
                .nosuid(source)
                .ok_or(Refusal(reason::HOST_UNREADABLE))?
        {
            return refuse(reason::BIND_NOT_NOSUID);
        }
        let covers_input = self.reg.inputs().any(|(_, p)| self.mounts.shows(source, p));
        let shown = BindFacts {
            covers_input,
            readable_by_run_user: false,
        };
        let w = match self.walk(source, Keepers::Root) {
            Ok(w) => w,
            // The containers still have what was there, and only root could
            // put something else in its place: the walk got that far.
            Err(WalkFault::Missing) if self.running => return Ok(shown),
            Err(f) => {
                return refuse(match f {
                    WalkFault::Missing => reason::MOUNT_SOURCE_MISSING,
                    WalkFault::Unsafe => reason::MOUNT_SOURCE_UNSAFE,
                    WalkFault::Open => reason::MOUNT_PARENT_NOT_ROOT,
                    WalkFault::Failed => reason::HOST_UNREADABLE,
                })
            }
        };
        let is_dir = match kind(&w.st) {
            libc::S_IFDIR => true,
            libc::S_IFREG => false,
            libc::S_IFLNK => return refuse(reason::MOUNT_SOURCE_UNSAFE),
            _ => return refuse(reason::MOUNT_SPECIAL_FILE),
        };
        if self.running {
            return Ok(shown);
        }
        if self.changeable(w.fd.as_raw_fd(), &w.st)? {
            return refuse(reason::MOUNT_CHANGEABLE);
        }
        let is_data = self.reg.data.iter().any(|d| at_or_under(source, d));
        if is_dir && !is_data {
            self.check_tree(&w.fd, 0)?;
        }
        if !read_only && self.run_by_system(source)? {
            return refuse(reason::MOUNT_RUN_BY_SYSTEM);
        }
        let has_acl = acl(w.fd.as_raw_fd())?.is_some();
        let readable = w
            .able
            .iter()
            .any(|u| has_acl || allows(u, &w.st, 4) || (is_dir && allows(u, &w.st, 1)));
        Ok(BindFacts {
            readable_by_run_user: readable,
            ..shown
        })
    }
}

/// The time the checks of one call may take.
pub(crate) const CHECK_TIME: Duration = Duration::from_secs(30);

#[cfg(test)]
mod tests;
