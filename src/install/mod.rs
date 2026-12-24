//! The core of `ferrowarden-install`, the root helper that puts one file on
//! a host for `write-file` (#18; docs/design/ssh-v0.5.0.md, "Protected
//! paths"). Only the `ferrowarden-install` binary compiles this directory;
//! the Ferrowarden server does not.
//!
//! It is called as root through `sudo -n /usr/local/sbin/ferrowarden-install`
//! with no arguments. It will install a file only when stdin carries a
//! ticket Ferrowarden signed ([`crate::ticket`]) for exactly that content, at
//! that path, for this target, and the host's own configuration allows the
//! path. The run user can run it (that is the point) but cannot make a
//! ticket: the private key is Ferrowarden's alone.
//!
//! **Input**: `ticket_len: u32` (big-endian, 1 to 16 KiB), the ticket, then
//! the content to the end of the input (1 byte to 1 MiB, and exactly what the
//! ticket says). All of it must arrive within 30 seconds.
//!
//! **Time**: the program arms an alarm for [`INSTALL_MAX_SECS`] as its first
//! act (SIGALRM at its default action, which ends it), so no call outlives
//! that, whatever the caller does: the wrapper that started it through `sudo`
//! cannot kill it with SIGKILL (`sudo` does not relay that one), and a
//! survivor could hold the protected-file lock after the wrapper has released
//! the run user's.
//!
//! **Output**: one line, `ok` or `refused <reason>`, and nothing else, ever:
//! no content, no path. Exit status 0 for `ok`, 1 for a refusal.
//!
//! One call, in order, each failure being its reason: `usage`, `not_root`,
//! `host_not_prepared` (a fixed file or directory not root-owned and
//! closed to everyone else, the key, the configuration); `bad_input`,
//! `content_size`; the ticket (`bad_ticket`, `bad_signature`,
//! `ticket_expired`, `ticket_not_yet_valid`); `wrong_target`;
//! `content_mismatch`; `path_not_allowed`; `group_refused`; `lock_busy`;
//! `group_refused` again (the group is checked once more under the lock, and
//! a change is refused); `ticket_expired` again (the clock is read once more
//! under the lock, and held to a floor that never goes back: [`clockfloor`]);
//! `ticket_spent`; `path_in_container_mount`, `mounts_unknown`; the record of
//! the file ([`written`]: `host_not_prepared` for a directory that is there
//! but not closed to everyone else, `write_failed` when it cannot be made or
//! written, and then the file is not touched); and the write
//! (`no_parent`, `parent_unsafe`, `destination_unsafe`, `write_failed`, and
//! `write_unsynced`: the file is in place but the directory could not be
//! synced, so it is not known to be on disk; every other reason means
//! nothing was put at the destination, though the record of the file may
//! already be there, with a hash that is not the destination's). Everything up to the lock is done without changing
//! anything on the host; the ticket is spent (and stays spent) once the lock
//! is held.

use std::os::fd::RawFd;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha384};
use zeroize::Zeroizing;

use crate::ticket::{Ticket, MAX_CONTENT, MAX_TICKET, PUBLIC_KEY_LEN};

pub(crate) mod accounts;
pub(crate) mod clockfloor;
mod daemons;
pub(crate) mod fsx;
pub(crate) mod helper;
pub(crate) mod hostconf;
pub(crate) mod lock;
// The other helpers ask it more than the installer does.
#[allow(dead_code)]
pub(crate) mod mountinfo;
mod mounts;
pub(crate) mod spent;
pub(crate) mod start;
mod stores;
pub(crate) mod written;

// For `ferrowarden-read`, which asks whose a process is.
#[allow(unused_imports)]
pub(crate) use daemons::uids_of;

/// Why a call was refused: one of the codes in [`reason`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refusal(pub &'static str);

/// The reason codes of a refusal. Fixed text: nothing of the ticket, the
/// path or the host goes into one.
pub mod reason {
    pub const USAGE: &str = "usage";
    pub const NOT_ROOT: &str = "not_root";
    pub const HOST_NOT_PREPARED: &str = "host_not_prepared";
    pub const BAD_INPUT: &str = "bad_input";
    pub const CONTENT_SIZE: &str = "content_size";
    pub const WRONG_TARGET: &str = "wrong_target";
    pub const CONTENT_MISMATCH: &str = "content_mismatch";
    pub const PATH_NOT_ALLOWED: &str = "path_not_allowed";
    pub const GROUP_REFUSED: &str = "group_refused";
    pub const LOCK_BUSY: &str = "lock_busy";
    pub const TICKET_SPENT: &str = "ticket_spent";
    pub const PATH_IN_CONTAINER_MOUNT: &str = "path_in_container_mount";
    pub const MOUNTS_UNKNOWN: &str = "mounts_unknown";
    pub const NO_PARENT: &str = "no_parent";
    pub const PARENT_UNSAFE: &str = "parent_unsafe";
    pub const DESTINATION_UNSAFE: &str = "destination_unsafe";
    pub const TICKET_EXPIRED: &str = "ticket_expired";
    pub const WRITE_FAILED: &str = "write_failed";
    pub const WRITE_UNSYNCED: &str = "write_unsynced";
    pub const INTERNAL: &str = "internal";
}

/// The longest one call lives, in seconds: the alarm the program arms first
/// ([`arm_deadline`]). The wrapper that starts it waits this long (and a
/// margin) for it to end; `src/exec_wrapper/install.rs` has the same number,
/// and a test keeps them together.
///
/// It is above the worst case of the limits in [`Config::fixed`]: the input
/// ([`INPUT_SECS`], 30), the lock ([`LOCK_SECS`], 30) and the runtimes'
/// answers, all together ([`MOUNT_SECS`], 30), 90 seconds, and [`OTHER_SECS`]
/// (30) for everything else (reads of local files that never block, the
/// walk, the write and its syncs).
pub const INSTALL_MAX_SECS: u64 = 120;
/// All of stdin must arrive within this many seconds.
pub const INPUT_SECS: u64 = 30;
/// The protected-file lock must be taken within this many seconds.
pub const LOCK_SECS: u64 = 30;
/// The container mount check, every runtime together, must end within this
/// many seconds.
pub const MOUNT_SECS: u64 = 30;
/// What the rest of a call is allowed (see [`INSTALL_MAX_SECS`]).
pub const OTHER_SECS: u64 = 30;
const _: () = assert!(INPUT_SECS + LOCK_SECS + MOUNT_SECS + OTHER_SECS <= INSTALL_MAX_SECS);

/// The most entries of the process directory looked at.
const PROC_MAX_ENTRIES: usize = 1_000_000;

/// Gives the call its hard limit: SIGALRM, whatever disposition and mask the
/// caller left behind, ends the process after `secs` seconds. Also makes
/// SIGTERM (which the wrapper sends to `sudo`, and `sudo` relays) end it,
/// for the same reason: an inherited ignore would survive `execve`. `Err` if
/// any of it could not be set.
pub fn arm_deadline(secs: u64) -> Result<(), ()> {
    // SAFETY: plain calls with constant arguments; the set is a local.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        if libc::sigemptyset(&mut set) != 0
            || libc::sigaddset(&mut set, libc::SIGALRM) != 0
            || libc::sigaddset(&mut set, libc::SIGTERM) != 0
        {
            return Err(());
        }
        for sig in [libc::SIGALRM, libc::SIGTERM] {
            if libc::signal(sig, libc::SIG_DFL) == libc::SIG_ERR {
                return Err(());
            }
        }
        if libc::sigprocmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut()) != 0 {
            return Err(());
        }
        libc::alarm(secs as libc::c_uint);
    }
    Ok(())
}

/// The login shell that marks a run user.
pub const RUN_SHELL: &str = "/usr/local/bin/ferrowarden-exec";

/// Everything about the host that the installer reads from outside itself.
/// `main` builds [`Config::fixed`]; no environment variable and no argument
/// can change a path, because the run user can call the binary directly.
/// Tests build their own.
#[derive(Clone)]
pub struct Config {
    /// Where `/` is. Every path below (except the sockets) is looked for under
    /// it. `/` in the binary; a temporary tree in tests.
    pub fs_root: PathBuf,
    /// Who must own every fixed file and directory, who owns what is
    /// installed, and who must serve a runtime socket: root (0) outside the
    /// tests. The call must run as this user.
    pub trusted_uid: u32,
    /// The group of a file installed without a group: root's (0).
    pub trusted_gid: u32,
    pub public_key: PathBuf,
    pub conf: PathBuf,
    pub conf_dir: PathBuf,
    pub state_dir: PathBuf,
    pub spent_dir: PathBuf,
    /// The record of what the installer wrote ([`written`]), made when it is
    /// missing.
    pub written_dir: PathBuf,
    pub lock_dir: PathBuf,
    pub lock: PathBuf,
    pub passwd: PathBuf,
    pub group: PathBuf,
    pub subgid: PathBuf,
    /// `/etc/subuid`: the uids a run user's rootless containers act as.
    pub subuid: PathBuf,
    /// Where `/proc` is (under `fs_root`): the live processes that hold a
    /// group are looked for in it.
    pub proc_root: PathBuf,
    /// The table of listening unix sockets (`/proc/net/unix`, under
    /// `fs_root`): the runtime sockets outside the fixed list are found in it.
    pub net_unix: PathBuf,
    /// The mounts of this process (under `fs_root`): what a container has
    /// mounted may be the file's directory under another name.
    pub mountinfo: PathBuf,
    /// The default `daemon.json` of Docker (under `fs_root`): its `hosts` are
    /// runtime sockets too.
    pub daemon_json: PathBuf,
    /// Docker's data root when `daemon.json` sets none (under `fs_root`).
    pub docker_root: PathBuf,
    /// Podman's `storage.conf` files and the directories of its drop-ins
    /// (under `fs_root`): every `graphroot` they name is looked at.
    pub storage_confs: Vec<PathBuf>,
    pub storage_conf_dirs: Vec<PathBuf>,
    /// Podman's graph root when `storage.conf` sets none (under `fs_root`).
    pub podman_root: PathBuf,
    pub run_shell: String,
    pub sockets: Vec<mounts::Socket>,
    /// All of stdin must arrive within this ([`INPUT_SECS`]).
    pub input_limit: Duration,
    /// The protected-file lock must be taken within this ([`LOCK_SECS`]).
    pub lock_limit: Duration,
    /// The whole container mount check must end within this: every runtime
    /// together, each getting what is left ([`MOUNT_SECS`]).
    pub mount_limit: Duration,
    /// The clock, in unix seconds, when a test sets one. It is read twice in
    /// a call: before the ticket is verified, and again under the lock.
    pub now: Option<Clock>,
    /// Called right after the protected-file lock is taken (tests change the
    /// host there).
    #[cfg(test)]
    pub(crate) after_lock: Option<Arc<dyn Fn() + Send + Sync>>,
}

/// A clock a test gives: unix seconds, each time it is asked.
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

impl Config {
    pub fn fixed() -> Self {
        Self {
            fs_root: PathBuf::from("/"),
            trusted_uid: 0,
            trusted_gid: 0,
            public_key: "/etc/ferrowarden-exec/install.pub".into(),
            conf: "/etc/ferrowarden-exec/install.conf".into(),
            conf_dir: "/etc/ferrowarden-exec".into(),
            state_dir: "/var/lib/ferrowarden-install".into(),
            spent_dir: "/var/lib/ferrowarden-install/spent".into(),
            written_dir: "/var/lib/ferrowarden-install/written".into(),
            lock_dir: "/run/ferrowarden-exec".into(),
            lock: "/run/ferrowarden-exec/protected.lock".into(),
            passwd: "/etc/passwd".into(),
            group: "/etc/group".into(),
            subgid: "/etc/subgid".into(),
            subuid: "/etc/subuid".into(),
            proc_root: "/proc".into(),
            net_unix: "/proc/net/unix".into(),
            mountinfo: "/proc/self/mountinfo".into(),
            daemon_json: "/etc/docker/daemon.json".into(),
            docker_root: "/var/lib/docker".into(),
            storage_confs: vec![
                "/etc/containers/storage.conf".into(),
                "/usr/share/containers/storage.conf".into(),
            ],
            storage_conf_dirs: vec![
                "/etc/containers/storage.conf.d".into(),
                "/usr/share/containers/storage.conf.d".into(),
            ],
            podman_root: "/var/lib/containers/storage".into(),
            run_shell: RUN_SHELL.into(),
            sockets: mounts::fixed_sockets(),
            input_limit: Duration::from_secs(INPUT_SECS),
            lock_limit: Duration::from_secs(LOCK_SECS),
            mount_limit: Duration::from_secs(MOUNT_SECS),
            now: None,
            #[cfg(test)]
            after_lock: None,
        }
    }

    /// Where the host's container runtimes are looked for. `via_docker` are
    /// the sockets of the `runtime-via-docker` lines.
    fn places<'a>(&'a self, via_docker: &'a [PathBuf]) -> mounts::Places<'a> {
        mounts::Places {
            net_unix: &self.net_unix,
            mountinfo: &self.mountinfo,
            proc_root: &self.proc_root,
            daemon_json: &self.daemon_json,
            docker_root: &self.docker_root,
            storage_confs: &self.storage_confs,
            storage_conf_dirs: &self.storage_conf_dirs,
            podman_root: &self.podman_root,
            max_entries: PROC_MAX_ENTRIES,
            via_docker,
        }
    }

    /// The fixed layout inside `root`, trusting `uid` instead of root, with
    /// no runtime sockets. For tests.
    #[cfg(test)]
    pub(crate) fn in_root(root: PathBuf, uid: u32, gid: u32) -> Self {
        Self {
            fs_root: root,
            trusted_uid: uid,
            trusted_gid: gid,
            sockets: Vec::new(),
            input_limit: Duration::from_secs(5),
            // Long enough that a busy test machine never runs out on a free
            // lock; the test of a held lock sets its own short limit.
            lock_limit: Duration::from_secs(5),
            mount_limit: Duration::from_secs(5),
            ..Self::fixed()
        }
    }
}

/// Asks every container runtime of this host, a user's rootless one too, the
/// way a `write-file` with a group does ([`mounts`]), but not those of the
/// users `never`: the run users, whose containers reach nothing they cannot
/// reach themselves. An error is a runtime that cannot be asked, or a
/// refusal of `ask`. For `ferrowarden-read`, which shares this code.
#[allow(dead_code)]
pub(crate) fn ask_runtimes(
    fs: &fsx::Fs,
    via_docker: &[String],
    never: &dyn Fn(u32) -> bool,
    deadline: Instant,
    ask: &mut mounts::Ask<'_>,
) -> Result<(), &'static str> {
    let cfg = Config::fixed();
    let via_docker: Vec<PathBuf> = via_docker.iter().map(PathBuf::from).collect();
    mounts::ask_all(
        fs,
        &cfg.places(&via_docker),
        &cfg.sockets,
        ask,
        cfg.trusted_uid,
        mounts::Others { asked: true, never },
        deadline,
    )
}

fn refuse<T>(code: &'static str) -> Result<T, Refusal> {
    Err(Refusal(code))
}

fn now_unix(cfg: &Config) -> Result<u64, Refusal> {
    if let Some(clock) = &cfg.now {
        return Ok(clock());
    }
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .or(refuse(reason::HOST_NOT_PREPARED))
}

/// Reads up to `buf.len()` bytes (fewer only at the end of the input), with
/// every wait counted against `deadline`. `Err` is a timeout or a failed read.
fn read_some(fd: RawFd, buf: &mut [u8], deadline: Instant) -> Result<usize, ()> {
    loop {
        let left = deadline.checked_duration_since(Instant::now()).ok_or(())?;
        let mut p = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let ms = left.as_millis().min(i32::MAX as u128 - 1) as i32 + 1;
        // SAFETY: one valid `pollfd`, and a count of one.
        let n = unsafe { libc::poll(&mut p, 1, ms) };
        if n < 0 {
            if fsx::errno() == libc::EINTR {
                continue;
            }
            return Err(());
        }
        if n == 0 {
            continue; // the deadline check above ends it
        }
        // SAFETY: `buf` is valid for writes of its length.
        let got = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if got >= 0 {
            return Ok(got as usize);
        }
        match fsx::errno() {
            libc::EINTR | libc::EAGAIN => {}
            _ => return Err(()),
        }
    }
}

pub(crate) fn read_exact(fd: RawFd, buf: &mut [u8], deadline: Instant) -> Result<(), ()> {
    let mut done = 0;
    while done < buf.len() {
        match read_some(fd, &mut buf[done..], deadline)? {
            0 => return Err(()),
            n => done += n,
        }
    }
    Ok(())
}

/// What arrived on stdin.
struct Input {
    ticket: Vec<u8>,
    content: Zeroizing<Vec<u8>>,
}

/// Reads `ticket_len`, the ticket and the rest of the input, which may not
/// be longer than a file can be.
fn read_input(fd: RawFd, limit: Duration) -> Result<Input, Refusal> {
    let deadline = Instant::now() + limit;
    let bad = Refusal(reason::BAD_INPUT);
    let mut len = [0u8; 4];
    read_exact(fd, &mut len, deadline).map_err(|()| bad)?;
    let len = u32::from_be_bytes(len) as usize;
    if len == 0 || len > MAX_TICKET {
        return Err(bad);
    }
    let mut ticket = vec![0u8; len];
    read_exact(fd, &mut ticket, deadline).map_err(|()| bad)?;

    // One byte more than the most a file can be: that much means too long.
    let cap = MAX_CONTENT as usize + 1;
    let mut content = Zeroizing::new(vec![0u8; cap]);
    let mut have = 0;
    while have < cap {
        match read_some(fd, &mut content[have..], deadline).map_err(|()| bad)? {
            0 => break,
            n => have += n,
        }
    }
    if have == cap {
        return refuse(reason::CONTENT_SIZE);
    }
    content.truncate(have);
    Ok(Input { ticket, content })
}

/// A fixed file or directory of the host that is not as it must be.
fn not_prepared<T, E>(_: E) -> Result<T, Refusal> {
    refuse(reason::HOST_NOT_PREPARED)
}

/// The gid of `name` if a file may be made readable by it: the group exists,
/// is not root's, and no run user is in it by the account files or by a live
/// process. Read from the files and `/proc` as they are now.
fn check_group(cfg: &Config, fs: &fsx::Fs, name: &str) -> Result<u32, Refusal> {
    let read = |p: &PathBuf| -> Result<Option<String>, Refusal> {
        match fs.read_plain(p, accounts::MAX_FILE) {
            Ok(Some(b)) => String::from_utf8(b).map(Some).or_else(not_prepared),
            Ok(None) => Ok(None),
            Err(_) => refuse(reason::HOST_NOT_PREPARED),
        }
    };
    // The user and group files must be there; no subgid or subuid file is no
    // ranges.
    let passwd = read(&cfg.passwd)?.ok_or(Refusal(reason::HOST_NOT_PREPARED))?;
    let group = read(&cfg.group)?.ok_or(Refusal(reason::HOST_NOT_PREPARED))?;
    let subgid = read(&cfg.subgid)?.unwrap_or_default();
    let subuid = read(&cfg.subuid)?.unwrap_or_default();
    let accounts = accounts::Accounts::parse(&passwd, &group, &subgid, &subuid, &cfg.run_shell)
        .or_else(not_prepared)?;
    let gid = accounts
        .group_gid(name)
        .map_err(|()| Refusal(reason::GROUP_REFUSED))?;
    // A process that already holds the group keeps it whatever the files say
    // now: the files are not the whole answer.
    match accounts.process_holds(fs, &cfg.proc_root, gid, PROC_MAX_ENTRIES) {
        Ok(false) => Ok(gid),
        Ok(true) => refuse(reason::GROUP_REFUSED),
        Err(()) => refuse(reason::HOST_NOT_PREPARED),
    }
}

/// One call. `extra_args` is how many arguments the program was given (any is
/// `usage`), `input` the descriptor of stdin. The reason of a refusal is
/// what the binary prints; `Ok` is `ok`.
pub fn run(cfg: &Config, extra_args: usize, input: RawFd) -> Result<(), Refusal> {
    // 1. Who called, and whether the host is what the installer expects.
    if extra_args > 0 {
        return refuse(reason::USAGE);
    }
    // SAFETY: no arguments, cannot fail.
    if unsafe { libc::geteuid() } != cfg.trusted_uid {
        return refuse(reason::NOT_ROOT);
    }
    let fs = fsx::Fs::new(cfg.fs_root.clone(), cfg.trusted_uid);
    fs.open_dir(&cfg.conf_dir).or_else(not_prepared)?;
    let state = fs.open_dir(&cfg.state_dir).or_else(not_prepared)?;
    let state_sync = fsx::Fs::reopen_dir(&state).or_else(not_prepared)?;
    let spent_dir = fs
        .open_dir(&cfg.spent_dir)
        .and_then(|fd| fsx::Fs::reopen_dir(&fd).map_err(|_| fsx::WalkError::Io))
        .or_else(not_prepared)?;
    let key = fs
        .read_file(&cfg.public_key, PUBLIC_KEY_LEN + 1)
        .or_else(not_prepared)?;
    if key.len() != PUBLIC_KEY_LEN {
        return refuse(reason::HOST_NOT_PREPARED);
    }
    let conf_bytes = fs
        .read_file(&cfg.conf, hostconf::MAX_CONF)
        .or_else(not_prepared)?;
    let conf = std::str::from_utf8(&conf_bytes)
        .or_else(not_prepared)
        .and_then(|t| hostconf::parse(t).or_else(not_prepared))?;

    // 2. The input.
    let input = read_input(input, cfg.input_limit)?;

    // 3. The ticket, against the time it is now, not the time the call began
    // (the input may have taken its 30 seconds).
    let now = now_unix(cfg)?;
    let ticket = Ticket::verify(&input.ticket, &key, now).map_err(|e| Refusal(e.reason()))?;

    // 4. This host serves the ticket's target: its host and its port are
    // those of one `target` line.
    if !conf.serves(&ticket.target, ticket.port) {
        return refuse(reason::WRONG_TARGET);
    }

    // 5. The content is what was approved.
    if input.content.len() as u64 != ticket.size {
        return refuse(reason::CONTENT_SIZE);
    }
    if Sha384::digest(&input.content[..]).as_slice() != ticket.sha384 {
        return refuse(reason::CONTENT_MISMATCH);
    }

    // 6. The path is one the host allows, with the group the entry names.
    let entry = conf
        .entry_for(&ticket.path)
        .filter(|a| a.group == ticket.group)
        .ok_or(Refusal(reason::PATH_NOT_ALLOWED))?;

    // 7. The group, if any, is one no run user is in, in the account files
    // or in a live process.
    let (gid, mode) = match &entry.group {
        None => (cfg.trusted_gid, 0o600),
        Some(name) => (check_group(cfg, &fs, name)?, 0o640),
    };

    // 8. The protected-file lock, held to the end.
    let _lock = lock::take(
        &fs,
        &cfg.lock_dir,
        &cfg.lock,
        cfg.trusted_uid,
        true,
        cfg.lock_limit,
    )?;
    #[cfg(test)]
    if let Some(hook) = &cfg.after_lock {
        hook();
    }

    // The group was checked before the lock, which may have been waited for
    // for 30 seconds: a run user may have been put in the group (or a process
    // started holding it) meanwhile. The whole check is made again, under the
    // lock, and what it says now is what counts.
    if let Some(name) = &entry.group {
        if check_group(cfg, &fs, name)? != gid {
            return refuse(reason::GROUP_REFUSED);
        }
    }

    // The lock may have taken its 30 seconds, and a spent entry of this
    // ticket may have been pruned meanwhile (an hour after its ticket
    // expired): the ticket is still in its window only if the clock, read
    // again, says so. The clock is held to a floor that never goes back (a
    // clock stepped back would otherwise revive a ticket whose entry is
    // gone). Nothing is spent on a ticket that is not in its window.
    let now = clockfloor::advance(&state, &state_sync, cfg.trusted_uid, now_unix(cfg)?)?;
    if now >= ticket.expires {
        return refuse(reason::TICKET_EXPIRED);
    }

    // 9. Spend the ticket. It stays spent whatever happens next.
    spent::prune(&spent_dir, now);
    match spent::spend(&spent_dir, &ticket.ticket_id, ticket.expires) {
        Ok(()) => {}
        Err(spent::SpendError::Spent) => return refuse(reason::TICKET_SPENT),
        Err(spent::SpendError::Failed) => return refuse(reason::WRITE_FAILED),
    }

    // 10. No container mounts the path or a directory above it.
    let via_docker: Vec<PathBuf> = conf.via_docker.iter().map(PathBuf::from).collect();
    mounts::check(
        &fs,
        &cfg.places(&via_docker),
        &cfg.sockets,
        &ticket.path,
        cfg.trusted_uid,
        entry.group.is_some(),
        cfg.mount_limit,
    )
    .map_err(Refusal)?;

    // 11. The record of the file, durable before the file is. A crash or a
    // failed write after this leaves a record whose hash is not the file's,
    // which a reader takes as "not written by Ferrowarden"; a record that
    // could not be made leaves the file untouched. The directory is made
    // when it is missing (a host installed before the record existed); one
    // that is there but not root-only is not trusted.
    // data-inventory: install-written
    let written_dir = fs.open_private_dir(&cfg.written_dir, true).map_err(|e| {
        Refusal(match e {
            fsx::DirError::Unsafe => reason::HOST_NOT_PREPARED,
            fsx::DirError::Missing | fsx::DirError::Io => reason::WRITE_FAILED,
        })
    })?;
    written::record(
        &written_dir,
        &ticket.path,
        &ticket.target,
        ticket.port,
        &ticket.sha384,
    )
    .or_else(|()| refuse(reason::WRITE_FAILED))?;

    // 12. The write. First the temporary files an earlier install left in
    // the directory (a helper killed before its rename) go: they hold that
    // install's credential values. A file an install put there under such a
    // name has a record of what was written, and stays, whether the record
    // spells the path as the ticket does or reaches the same file another
    // way (a bind mount). When the records cannot all be read, or a recorded
    // file cannot be looked at, nothing is swept.
    if let Some(kept) = recorded_temp_names(&fs, &written_dir) {
        fs.sweep_install_temps(&ticket.path, &mut |p, id| {
            kept.paths.contains(p) || kept.ids.contains(&id)
        });
    }
    // data-inventory: install-file
    fs.install(&ticket.path, &input.content, gid, mode, &mut |_| Ok(()))
        .map_err(Refusal)
}

/// The files the records of what was written name: the paths of those with
/// a temporary file's name, and the identity of every one (a recorded file
/// may have been moved to such a name, with a link left at its path).
#[derive(Default)]
struct RecordedTemps {
    paths: std::collections::HashSet<String>,
    ids: std::collections::HashSet<fsx::FileId>,
}

/// [`RecordedTemps`] from every record in `dir`, or `None` when the records
/// cannot all be read or a recorded file cannot be looked at: then nothing
/// is known not to be an install's file.
fn recorded_temp_names(fs: &fsx::Fs, dir: &std::os::fd::OwnedFd) -> Option<RecordedTemps> {
    let mut kept = RecordedTemps::default();
    for record in written::all(dir).ok()? {
        if let Some(id) = fs.identity(&record.path).ok()? {
            kept.ids.insert(id);
        }
        let name = record.path.rsplit('/').next().unwrap_or_default();
        if fsx::is_install_temp(std::ffi::OsStr::new(name)) {
            kept.paths.insert(record.path);
        }
    }
    Some(kept)
}

/// The one line the binary prints for a result.
pub fn answer(result: &Result<(), Refusal>) -> String {
    match result {
        Ok(()) => "ok\n".to_owned(),
        Err(Refusal(code)) => format!("refused {code}\n"),
    }
}

#[cfg(test)]
mod tests;
