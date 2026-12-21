//! The sweep: kill every process of the run user that is not part of the
//! wrapper machinery. It runs with the run user's lock held, before a run
//! (so no run starts while a leftover can be alive, whether or not anything
//! was recorded) and after it.
//!
//! Runs of one user never overlap, and a run user belongs to one target and
//! logs in only through the wrapper, so any other process of that user is a
//! leftover of a run (one that daemonised included).
//!
//! Left alone, because they are not leftovers (all by session membership and
//! the wrapper's own name, which need no `exe`: the post-auth `sshd` session
//! process is not dumpable, so the run user cannot read its `/proc/PID/exe`,
//! and the wrapper makes itself non-dumpable for the same reason):
//! - this process and its ancestors up to and including **its** session root
//!   (the wrapper is the run user's login shell, so its parent is the session
//!   root, and it is itself its channel process; the rule is general: any
//!   chain of the run user's processes up to the session root is spared);
//! - in **another channel** than this process's own (another live SSH session
//!   of this user, or another channel on the same connection: OpenSSH forks
//!   one child of the session process per session channel, and several
//!   channels can share one session process: `MaxSessions`, `ControlMaster`),
//!   only the machinery of a run that is queued for the lock: the session
//!   root, the channel process (the child of the session root), the processes
//!   between the channel process and a **wrapper**, and the wrapper itself.
//!   Everything *below* a wrapper is swept: this process holds the lock, so no
//!   other wrapper has a running program, and a wrapper with children is one
//!   that is past its lock (a run that has ended and is still on its way out:
//!   its own end frame is out or on its way, and what its program left is a
//!   leftover). So is anything else in another channel that is neither a
//!   wrapper nor an ancestor of one. A queued wrapper is recognised by name,
//!   not by executable (the binary can be replaced while it waits, and its
//!   `exe` is unreadable): its `Name:` equals the first 15 bytes of this
//!   process's own (the kernel's limit for `comm`). A leftover can rename
//!   itself, but a process posing as a wrapper is exempt only when it sits
//!   directly in another channel, not below a wrapper; a forced command puts
//!   nothing of the run's there, so a program of a run cannot reach that
//!   place. A run whose wrapper **has not started yet** is exempt as well:
//!   between `sshd` forking a channel's process and that process executing the
//!   wrapper there is no wrapper to find. So the channel process, and each
//!   process below it as long as every process on the way down has exactly one
//!   live child (none, for the last) and none of them is a wrapper, is exempt:
//!   "sshd fork, shell, (before exec), wrapper" at every stage. A process that
//!   is a second child anywhere on that line, and everything below a wrapper,
//!   is swept. This process's own descendants reach this process first: they
//!   are never exempt, and neither is a process that reaches this run's
//!   channel process without passing through this process. A session root is
//!   exempt itself.
//!
//! Nothing else is spared, a systemd user manager and what it runs included: a
//! name can be set by the process, so the manager and its `(sd-pam)` helper
//! cannot be told from a program that took their names. A run user must have
//! no user manager at all, which [`user_manager_present`] checks before every
//! run.
//!
//! A session root is a process whose real uid is the run user's and whose
//! **parent has real uid 0 and a `comm` starting with `sshd`** (`sshd`,
//! `sshd-session`, `sshd-auth`; `comm` is the `Name:` line of `status`). A
//! process of the run user cannot make its parent a root `sshd`, and a
//! daemonised leftover's parent is pid 1 or a subreaper, never a root
//! `sshd*`. What the run user *can* do is open an SSH session of its own,
//! if it can put a key where `sshd` reads it: `authorized_keys` must be
//! root-owned (docs/ferrowarden-exec.md).
//!
//! The scan opens each `/proc/PID` once, as a directory, and reads `status`
//! and `stat` through it (`openat`), so the uid, parent, name and start time
//! of an entry are of one process: a pid that is reused meanwhile fails with
//! `ENOENT` or `ESRCH` through the old descriptor and is never read in the old
//! process's place.
//!
//! The entries are still read one after another, so a process's `PPid` can
//! name a parent that has ended since, and whose pid a later process has by
//! the time that entry is read: a leftover could then seem to be a session
//! root, or to sit in a queued run's channel. So a parent counts as one only
//! when it started no later than its child ([`parent_of`]; the start time of
//! every process is read): no process was started by one younger than
//! itself.
//!
//! A process is signalled through a `pidfd` opened for it, after its start
//! time (field 22 of `/proc/PID/stat`) and uid have been read again and found
//! as the scan saw them, so a pid that was reused since the scan is skipped,
//! not killed. On a kernel without `pidfd_open` (before Linux 5.3) the same
//! check is made right before `kill`, and the few microseconds between the
//! two remain as a race: the target would have to be of the same user and
//! the pid reused in that window.
//!
//! A scan that cannot be completed (`/proc` cannot be opened, or a process's
//! status cannot be read for a reason other than the process having ended)
//! is not "nothing found": the sweep then reports leftovers remaining.
//!
//! Zombies are not counted: they hold nothing, and only their parent can
//! remove them. A thread group whose leader is a zombie is not a zombie while
//! another of its threads lives: it is a leftover (a SIGKILL to the group's
//! pid ends every thread).

use std::collections::{HashMap, HashSet};
use std::ffi::CStr;
use std::fs;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::thread;
use std::time::Duration;

use super::{sys, Config};

/// Passes of scan and kill at most: a killed process cannot fork again, but a
/// survivor can have forked between the scan and the kill, and a process can
/// fork and exit between two reads. The sweep is clean only after a pass that
/// found nothing and saw nothing vanish (see [`sweep`]); a sweep that has not
/// had one after this many passes is not clean.
pub(super) const PASSES: usize = 7;
const NAP: Duration = Duration::from_millis(30);

/// A process the sweep will kill: its pid, and its start time (`starttime`,
/// field 22 of `stat`, in clock ticks after boot) as the scan saw it, which
/// tells the process from a later one that has the same pid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct Leftover {
    pub pid: u32,
    pub start: u64,
}

/// What one pass of the scan found.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Pass {
    /// The processes to kill.
    pub found: Vec<Leftover>,
    /// A process ended while it was being read, and it is not known to be
    /// another non-root user's (its directory's owner says whose it was; root
    /// or unknown cannot be attributed, so it counts), so the pass cannot
    /// vouch that nothing escaped it: a process can fork and exit between two
    /// reads. The pass is not quiet. A pid that ended before its directory
    /// could be opened counts too: nothing about it can be read, so it may
    /// have been the run user's. That is what makes a quiet pass a proof: a
    /// process of the run user that is not listed was forked during the
    /// listing by one that was, and that one was either found (not quiet) or
    /// ended while it was being read, before or after the open (not quiet).
    pub vanished: bool,
    /// The run user's dead processes (zombies, and groups whose every
    /// thread is), with their start times. A process listed alive that
    /// forks and then dies before it is read is read as one of these, and
    /// its child may lie where the listing had already passed: so [`sweep`]
    /// takes a pass as quiet only if each of these was dead in the pass
    /// before it too (a process dead then could not fork since).
    pub dead: Vec<Leftover>,
}

/// The scan of `/proc` could not be completed.
#[derive(Debug, PartialEq, Eq)]
pub struct Incomplete;

struct Proc {
    ppid: u32,
    uid: u32,
    /// `comm`: the `Name:` line of `status` (empty if there is none).
    comm: String,
    /// Dead already: a zombie, or one whose every thread is.
    zombie: bool,
    /// The start time (`stat`, field 22), read through the same directory
    /// descriptor as `status`, so it belongs to the process whose uid,
    /// parent and name were read.
    start: u64,
    /// Inside the tests' sweep's scope ([`Scope`]): true with no scope, else
    /// whether the process's environment, read through the same directory
    /// descriptor, holds the scope's entry.
    #[cfg(test)]
    in_scope: bool,
}

/// Where a process's chain of parents leads.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reach {
    /// To this process.
    Me,
    /// The process is itself a session root.
    Root,
    /// To a session root, through this process: the child of that root, which
    /// OpenSSH forks once per session channel.
    Channel(u32),
    /// Nowhere (the chain ends, or loops).
    Nowhere,
}

/// An error that means the process (or thread) has ended since it was listed.
fn gone(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ESRCH)
}

/// The fields of one `status` file the sweep needs. `Ok(None)`: the process
/// is gone. Anything else that goes wrong makes the scan incomplete.
fn read_status(path: &Path) -> Result<Option<Proc>, Incomplete> {
    match fs::read(path) {
        Ok(t) => parse_status(&t).map(Some),
        Err(e) if gone(&e) => Ok(None),
        Err(_) => Err(Incomplete),
    }
}

fn parse_status(text: &[u8]) -> Result<Proc, Incomplete> {
    let text = String::from_utf8_lossy(text);
    let (mut ppid, mut uid, mut zombie, mut comm) = (None, None, false, String::new());
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("Name:") {
            comm = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("PPid:") {
            ppid = v.trim().parse().ok();
        } else if let Some(v) = line.strip_prefix("Uid:") {
            // Real, effective, saved, filesystem: the real one is the user.
            uid = v.split_whitespace().next().and_then(|s| s.parse().ok());
        } else if let Some(v) = line.strip_prefix("State:") {
            zombie = matches!(v.trim_start().chars().next(), Some('Z' | 'X'));
        }
    }
    match (ppid, uid) {
        (Some(ppid), Some(uid)) => Ok(Proc {
            ppid,
            uid,
            comm,
            zombie,
            start: 0,
            #[cfg(test)]
            in_scope: true,
        }),
        _ => Err(Incomplete),
    }
}

/// The start time of a process, from `stat` (field 22; the fields are counted
/// from the last `)`, because `comm` can hold spaces and parentheses).
/// `Ok(None)`: the process is gone.
fn read_start(root: &Path, pid: u32) -> Result<Option<u64>, Incomplete> {
    match fs::read(root.join(pid.to_string()).join("stat")) {
        Ok(t) => parse_start(&t).map(Some),
        Err(e) if gone(&e) => Ok(None),
        Err(_) => Err(Incomplete),
    }
}

fn parse_start(text: &[u8]) -> Result<u64, Incomplete> {
    let text = String::from_utf8_lossy(text);
    let Some((_, rest)) = text.rsplit_once(')') else {
        return Err(Incomplete);
    };
    // `rest` starts at field 3 (`state`), so field 22 is the 20th.
    rest.split_whitespace()
        .nth(19)
        .and_then(|v| v.parse().ok())
        .ok_or(Incomplete)
}

/// `/proc/PID` opened as a directory. What is read through it afterwards is
/// of the process that was there when it was opened: once that process has
/// ended, its files cannot be opened (`ENOENT` or `ESRCH`), and a new process
/// that has the same pid is never read in its place. `Ok(None)`: gone.
pub(super) fn open_proc_dir(root: &Path, pid: u32) -> Result<Option<OwnedFd>, Incomplete> {
    match fs::File::open(root.join(pid.to_string())) {
        Ok(f) => Ok(Some(OwnedFd::from(f))),
        Err(e) if gone(&e) => Ok(None),
        Err(_) => Err(Incomplete),
    }
}

/// The owner of an opened `/proc/PID` directory: the process's effective user
/// if it is dumpable, root if it is not or once its task has been detached,
/// so root says nothing about whose process it was. `None` if it cannot be
/// read.
fn dir_owner(dir: &OwnedFd) -> Option<u32> {
    // SAFETY: fstat on a descriptor that `dir` keeps open, with a zeroed
    // `stat` (plain data) that it fills in.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: as above; `st` is valid for writes.
    (unsafe { libc::fstat(dir.as_raw_fd(), &mut st) } == 0).then_some(st.st_uid)
}

/// Whether a process that ended before its `status` was read counts against
/// the pass: unless its directory's owner is known to be ANOTHER non-root
/// user (`None`: the owner could not be read, or the directory could not even
/// be opened). Other users' processes come and go on a busy host, and a pass must
/// not fail for them. A directory owned by root says nothing about whose
/// process it was: it is root's own, or the process was not dumpable (the
/// wrapper, an `sshd` session process) or had been detached already. So root,
/// and an owner that could not be read, count. The window per process is
/// microseconds, so a root process ending inside it costs one extra pass at
/// most.
pub(super) fn vanish_counts(owner: Option<u32>, uid: u32) -> bool {
    owner.is_none_or(|o| o == 0 || o == uid)
}

/// The content of one file of an opened `/proc/PID` (`openat`). `Ok(None)`:
/// the process is gone.
pub(super) fn read_at(dir: &OwnedFd, name: &CStr) -> Result<Option<Vec<u8>>, Incomplete> {
    // SAFETY: openat on a descriptor that `dir` keeps open and a valid C
    // string, with flags only; it returns a new descriptor or -1.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let e = io::Error::last_os_error();
        return if gone(&e) { Ok(None) } else { Err(Incomplete) };
    }
    // SAFETY: the call succeeded, so `fd` is a new descriptor that we own.
    let mut file = fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    let mut text = Vec::new();
    match file.read_to_end(&mut text) {
        Ok(_) => Ok(Some(text)),
        Err(e) if gone(&e) => Ok(None),
        Err(_) => Err(Incomplete),
    }
}

/// Whether any task (thread) of the group is alive, or may be. A group that
/// cannot be listed because the process is gone has none. A task that ends
/// while the tasks are listed counts as alive: before it ended it may have
/// started a thread that the listing had already passed, so the group is
/// not known to be dead (it is then found, signalled, and the pass is not
/// quiet; a group that is really dead reads the same way twice).
fn some_task_alive(root: &Path, pid: u32) -> Result<bool, Incomplete> {
    let dir = match fs::read_dir(root.join(pid.to_string()).join("task")) {
        Ok(d) => d,
        Err(e) if gone(&e) => return Ok(false),
        Err(_) => return Err(Incomplete),
    };
    for entry in dir {
        let entry = match entry {
            Ok(e) => e,
            Err(e) if gone(&e) => return Ok(true),
            Err(_) => return Err(Incomplete),
        };
        if entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
            .is_none()
        {
            continue;
        }
        match read_status(&entry.path().join("status"))? {
            Some(t) if t.zombie => {}
            // Alive, or ended since it was listed.
            _ => return Ok(true),
        }
    }
    Ok(false)
}

/// Which processes a sweep answers for. The binary's answers for all of them;
/// only the tests have another ([`Scope`] there).
#[cfg(not(test))]
struct Scope;

#[cfg(not(test))]
impl Scope {
    fn of(_: &Config) -> Self {
        Scope
    }

    /// Whether every process is in it: then a process that ends before it
    /// can be read counts against the pass by the usual rule.
    fn is_all(&self) -> bool {
        true
    }

    /// Whether the process of an opened `/proc/PID` is in it.
    fn holds(&self, _dir: &OwnedFd) -> bool {
        true
    }
}

/// The tests' sweep (`Config::sweep_scope`): with an entry, each process's
/// environment is read, through the same directory as the rest, and only a
/// process whose environment holds the entry is killed, or counts when it
/// vanishes. The tests run in parallel as one user, and the processes of the
/// other tests start and end all the time: counting them would keep every
/// pass from being quiet. A process that ends before its environment can be
/// read cannot be told to be in the scope, so a scoped scan does not count
/// it; the made-up `/proc` tests, which have no scope, cover that rule, as
/// they cover the dead (see [`leftovers`]).
#[cfg(test)]
struct Scope(Option<Vec<u8>>);

#[cfg(test)]
impl Scope {
    fn of(cfg: &Config) -> Self {
        Scope(cfg.sweep_scope.clone())
    }

    fn is_all(&self) -> bool {
        self.0.is_none()
    }

    fn holds(&self, dir: &OwnedFd) -> bool {
        self.0.as_deref().is_none_or(|entry| in_scope(dir, entry))
    }
}

/// Every process, with its start time. Each
/// is read through one open `/proc/PID` directory, so the uid, parent, name
/// and start time of an entry are of one process. `bool`: some process ended
/// before it could be read through (see [`Pass::vanished`]), among those
/// `scope` answers for.
fn scan(root: &Path, uid: u32, scope: &Scope) -> Result<(HashMap<u32, Proc>, bool), Incomplete> {
    let mut all = HashMap::new();
    let mut vanished = false;
    for entry in fs::read_dir(root).map_err(|_| Incomplete)? {
        let entry = match entry {
            Ok(e) => e,
            Err(e) if gone(&e) => continue,
            Err(_) => return Err(Incomplete),
        };
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        // A process that ended before its directory could be opened cannot
        // be attributed to anyone, so it counts (see `Pass::vanished`),
        // except in a scoped scan (see [`Scope`]).
        let Some(dir) = open_proc_dir(root, pid)? else {
            vanished |= scope.is_all() && vanish_counts(None, uid);
            continue;
        };
        // Read while the process is still there: once it has ended, its
        // directory's owner can no longer be read.
        let owner = dir_owner(&dir);
        let in_scope = scope.holds(&dir);
        let Some(status) = read_at(&dir, c"status")? else {
            // Ended since the directory was opened: it spoils the pass unless
            // it is known to have been another user's (or, scoped, unless it
            // is not known to have been in the scope).
            vanished |= in_scope && (!scope.is_all() || vanish_counts(owner, uid));
            continue;
        };
        let mut p = parse_status(&status)?;
        #[cfg(test)]
        {
            p.in_scope = in_scope;
        }
        if p.zombie {
            // A dead leader with live threads is a live group.
            p.zombie = !some_task_alive(root, pid)?;
        }
        let Some(stat) = read_at(&dir, c"stat")? else {
            // Ended in between. Its uid is known: only the run user's counts.
            vanished |= p.uid == uid && in_scope;
            continue;
        };
        p.start = parse_start(&stat)?;
        all.insert(pid, p);
    }
    Ok((all, vanished))
}

/// Whether the environment of an opened `/proc/PID` holds exactly `entry`
/// (`NAME=value`): the tests' scoped sweep. One that cannot be read (the
/// process has ended, or is another user's or not dumpable) is "no".
#[cfg(test)]
fn in_scope(dir: &OwnedFd, entry: &[u8]) -> bool {
    matches!(read_at(dir, c"environ"), Ok(Some(env)) if env.split(|b| *b == 0).any(|e| e == entry))
}

/// The parent of `pid` in a scan: its `PPid`, when that process is in the
/// scan and started no later than `pid`. One that started later took the pid
/// of the real parent after that one ended (the child was read before, it
/// after): it is not an ancestor, and the chain ends there.
fn parent_of(all: &HashMap<u32, Proc>, pid: u32) -> Option<u32> {
    let p = all.get(&pid)?;
    let parent = all.get(&p.ppid)?;
    started_first(parent, p).then_some(p.ppid)
}

/// Whether `parent` can be the parent of `child`: it started no later.
fn started_first(parent: &Proc, child: &Proc) -> bool {
    parent.start <= child.start
}

/// The first 15 bytes of a `comm`: the kernel's limit, which is all a `Name:`
/// line can hold.
fn comm15(comm: &str) -> &[u8] {
    &comm.as_bytes()[..comm.len().min(15)]
}

/// A session root: a process of the run user whose parent is a root `sshd*`
/// (the post-auth session process of one SSH login). Given the process and
/// its parent.
fn is_session_root(p: &Proc, parent: &Proc, uid: u32) -> bool {
    p.uid == uid && parent.uid == 0 && parent.comm.starts_with("sshd")
}

/// The same, for a process in a scan.
fn session_root(all: &HashMap<u32, Proc>, uid: u32, pid: u32) -> bool {
    all.get(&pid).is_some_and(|p| {
        parent_of(all, pid)
            .and_then(|parent| all.get(&parent))
            .is_some_and(|parent| is_session_root(p, parent, uid))
    })
}

/// One process's `status` and start time, read through its opened
/// `/proc/PID`. `None`: it is gone or cannot be read.
fn read_proc(root: &Path, pid: u32) -> Option<Proc> {
    let dir = open_proc_dir(root, pid).ok()??;
    let text = read_at(&dir, c"status").ok()??;
    let mut p = parse_status(&text).ok()?;
    p.start = parse_start(&read_at(&dir, c"stat").ok()??).ok()?;
    Some(p)
}

/// Whether the parent of `me` is a session root of `uid`, by the sweep's own
/// definition (`wrapper -> session root`: `sshd` started `me` directly, no
/// shell in between). Only the three processes of that line are read (`me`,
/// its parent and its grandparent), so an unrelated entry that cannot be read
/// does not matter; if one of the three is missing or unreadable, it is "no".
pub(super) fn parent_is_session_root(cfg: &Config, uid: u32, me: u32) -> bool {
    let root = cfg.proc_root.as_path();
    let Some(own) = read_proc(root, me) else {
        return false;
    };
    let Some(parent) = read_proc(root, own.ppid) else {
        return false;
    };
    let Some(grandparent) = read_proc(root, parent.ppid) else {
        return false;
    };
    // A parent younger than its child has taken the pid of one that ended.
    started_first(&parent, &own)
        && started_first(&grandparent, &parent)
        && is_session_root(&parent, &grandparent, uid)
}

/// Processes of `uid` the sweep would kill, right now. `me` is this process's
/// pid (`std::process::id()`; a test with a made-up `/proc` passes the pid it
/// gave this process there).
pub(super) fn leftovers(cfg: &Config, uid: u32, me: u32) -> Result<Pass, Incomplete> {
    let root = cfg.proc_root.as_path();
    let scope = Scope::of(cfg);
    let (all, vanished) = scan(root, uid, &scope)?;

    let is_session_root = |pid: u32| session_root(&all, uid, pid);
    // A wrapper: a process of the run user that has this process's name.
    let own_comm: &[u8] = all.get(&me).map_or(&[], |p| comm15(&p.comm));
    let is_wrapper = |pid: u32| {
        !own_comm.is_empty()
            && all
                .get(&pid)
                .is_some_and(|p| p.uid == uid && comm15(&p.comm) == own_comm)
            && !is_session_root(pid)
    };
    // This process and its ancestors, up to and including its session root.
    // With no session root above it (started by hand, or by a daemon), only
    // itself. The process just below the root is this run's channel process.
    let mut own_chain = vec![me];
    let mut own_root = None;
    {
        let mut seen = HashSet::new();
        let mut at = me;
        while all.contains_key(&at) {
            if is_session_root(at) {
                own_root = Some(at);
                break;
            }
            if !seen.insert(at) {
                break;
            }
            let Some(parent) = parent_of(&all, at) else {
                break;
            };
            at = parent;
            own_chain.push(at);
        }
        if own_root.is_none() {
            own_chain.truncate(1);
        }
    }
    let own_set: HashSet<u32> = own_chain.iter().copied().collect();
    let own_channel = match (own_root, own_chain.len()) {
        (Some(_), n) if n >= 2 => Some(own_chain[n - 2]),
        _ => None,
    };

    // Where each process's ancestry leads, filled in along each walk, so the
    // whole classification is linear in the number of processes.
    let mut memo: HashMap<u32, Reach> = HashMap::new();
    let mut reach = |from: u32| -> Reach {
        let mut path = Vec::new();
        let mut seen = HashSet::new();
        let mut at = from;
        let mut found = loop {
            if let Some(r) = memo.get(&at) {
                break *r;
            }
            if at == me {
                break Reach::Me;
            }
            if is_session_root(at) {
                break Reach::Root;
            }
            if !all.contains_key(&at) || !seen.insert(at) {
                break Reach::Nowhere;
            }
            path.push(at);
            let Some(parent) = parent_of(&all, at) else {
                break Reach::Nowhere;
            };
            at = parent;
        };
        // Back down the path: the child of a session root is a channel process.
        for node in path.into_iter().rev() {
            if found == Reach::Root {
                found = Reach::Channel(node);
            }
            memo.insert(node, found);
        }
        found
    };

    // Whether a wrapper is among a process's ancestors (below its session
    // root), memoised along each walk like `reach`.
    let mut wmemo: HashMap<u32, bool> = HashMap::new();
    let mut below_wrapper = |from: u32| -> bool {
        let mut path = Vec::new();
        let mut seen = HashSet::new();
        let mut at = from;
        // `at` ends as a process whose answer is known (or false, for a
        // session root, a process this walk has met, or one that is not
        // there).
        let known = loop {
            if let Some(r) = wmemo.get(&at) {
                break *r;
            }
            if !all.contains_key(&at) || is_session_root(at) || at == me || !seen.insert(at) {
                break false;
            }
            path.push(at);
            let Some(parent) = parent_of(&all, at) else {
                // No parent to be a wrapper: pid 0 is never a process.
                at = 0;
                break false;
            };
            at = parent;
        };
        // Down the path: a process is below a wrapper if its parent is one,
        // or is below one.
        let (mut parent, mut below) = (at, known);
        for node in path.into_iter().rev() {
            below = below || is_wrapper(parent);
            wmemo.insert(node, below);
            parent = node;
        }
        below
    };

    let mut candidates: Vec<u32> = all
        .iter()
        .filter(|(_, p)| p.uid == uid && !p.zombie)
        .map(|(pid, _)| *pid)
        .collect();
    candidates.sort_unstable();

    // What is exempt in another channel: the wrappers that are not below
    // another one, and everything between each of them and its channel
    // process (inclusive). Each walk stops at what an earlier one marked.
    let mut machinery: HashSet<u32> = HashSet::new();
    for &pid in &candidates {
        let Reach::Channel(channel) = reach(pid) else {
            continue;
        };
        if Some(channel) == own_channel || !is_wrapper(pid) || below_wrapper(pid) {
            continue;
        }
        let mut at = pid;
        while machinery.insert(at) && at != channel {
            // `reach` came down this chain, so each parent is there.
            let Some(parent) = parent_of(&all, at) else {
                break;
            };
            at = parent;
        }
    }

    // What else is exempt in another channel: a queued run whose wrapper has
    // not started yet. Between `sshd` forking a channel's process and that
    // process executing `ferrowarden-exec` there is no wrapper to find, only
    // the channel process, and a shell it may run first. So the channel
    // process, and each process below it as long as every one on the way
    // down has exactly one live child, is exempt too. A wrapper ends the
    // path (what is below one is swept, as above), and so does a process
    // with two children: the second one is not part of any single line from
    // `sshd` to a wrapper.
    let mut kids: HashMap<u32, (u32, u32)> = HashMap::new();
    for (pid, _) in all.iter().filter(|(_, p)| !p.zombie) {
        let Some(parent) = parent_of(&all, *pid) else {
            continue;
        };
        let k = kids.entry(parent).or_insert((0, *pid));
        k.0 += 1;
        k.1 = *pid;
    }
    let mut line: HashSet<u32> = HashSet::new();
    for &pid in &candidates {
        if !matches!(reach(pid), Reach::Channel(c) if c == pid) || Some(pid) == own_channel {
            continue;
        }
        let mut at = pid;
        while line.insert(at) && !is_wrapper(at) {
            match kids.get(&at) {
                Some(&(1, child)) if all[&child].uid == uid => at = child,
                _ => break,
            }
        }
    }

    // A scoped sweep (the tests' real-/proc runs) cannot tell its own dead
    // from those of other tests running at the same time: a dead process
    // has no environment left to read the scope in. It leaves them out; the
    // made-up `/proc` tests, which have no scope, cover this.
    let dead = all
        .iter()
        .filter(|(_, p)| p.uid == uid && p.zombie && scope.is_all())
        .map(|(&pid, p)| Leftover {
            pid,
            start: p.start,
        })
        .collect();
    let mut out = Vec::new();
    for pid in candidates {
        let p = &all[&pid];
        if own_set.contains(&pid) {
            continue;
        }
        // Another live SSH session of the user, or another channel of ours (a
        // command queued on the same connection): the ancestors reach a
        // session root, other than through this process or this run's own
        // channel process, and the process is queue machinery (see the
        // module's docs). A session root is exempt itself.
        let exempt = match reach(pid) {
            Reach::Root => true,
            Reach::Channel(c) => {
                Some(c) != own_channel && (machinery.contains(&pid) || line.contains(&pid))
            }
            Reach::Me | Reach::Nowhere => false,
        };
        if exempt {
            continue;
        }
        #[cfg(test)]
        if !p.in_scope {
            continue;
        }
        out.push(Leftover {
            pid,
            start: p.start,
        });
    }
    Ok(Pass {
        found: out,
        vanished,
        dead,
    })
}

/// Whether a path of a `cgroup` file (`hierarchy:controllers:path`, one line
/// per hierarchy; `0::/path` on cgroup v2) lies inside the systemd user
/// manager's own cgroup of `uid`: `.../user@<uid>.service/...`.
fn in_user_manager_cgroup(cgroup: &[u8], uid: u32) -> bool {
    let unit = format!("/user@{uid}.service");
    String::from_utf8_lossy(cgroup).lines().any(|line| {
        line.splitn(3, ':').nth(2).is_some_and(|path| {
            // The unit's own cgroup, or one below it: the name must end at
            // the end of the path or at a `/` (not `user@1000.service-x`).
            path.match_indices(&unit).any(|(i, _)| {
                let rest = &path[i + unit.len()..];
                rest.is_empty() || rest.starts_with('/')
            })
        })
    })
}

/// Whether the run user has a systemd user manager: a live process of the
/// user in the cgroup `user@<uid>.service`, which systemd makes for it. The
/// cgroup cannot be faked: moving a process into it takes write access to the
/// `cgroup.procs` of the common ancestor, which belongs to root, so a process
/// is in it only if systemd put it there. A name or an executable can be set
/// by the process; this cannot. Each process's `cgroup` is read through the
/// same opened `/proc/PID` as its `status`, so the user and the cgroup are of
/// one process. A process that ends meanwhile is ignored; a scan that cannot
/// be completed is `Incomplete`, not "no manager".
pub(super) fn user_manager_present(cfg: &Config, uid: u32) -> Result<bool, Incomplete> {
    let root = cfg.manager_proc_root.as_path();
    for entry in fs::read_dir(root).map_err(|_| Incomplete)? {
        let entry = match entry {
            Ok(e) => e,
            Err(e) if gone(&e) => continue,
            Err(_) => return Err(Incomplete),
        };
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        let Some(dir) = open_proc_dir(root, pid)? else {
            continue;
        };
        let Some(status) = read_at(&dir, c"status")? else {
            continue;
        };
        let p = parse_status(&status)?;
        if p.uid != uid || (p.zombie && !some_task_alive(root, pid)?) {
            continue;
        }
        let Some(cgroup) = read_at(&dir, c"cgroup")? else {
            continue;
        };
        if in_user_manager_cgroup(&cgroup, uid) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether any process of the process group `pgid` is alive: one that is not
/// a zombie (a zombie whose threads are not all dead counts as alive, as in
/// the sweep). This is what tells the supervisor that a run's group is gone
/// while the leader, a zombie the supervisor keeps unreaped, still holds the
/// group id: `kill(-pgid, 0)` cannot, because a zombie leader is a member.
/// A scan that cannot be completed is `Incomplete`.
pub(super) fn group_alive(root: &Path, pgid: u32) -> Result<bool, Incomplete> {
    for entry in fs::read_dir(root).map_err(|_| Incomplete)? {
        let entry = match entry {
            Ok(e) => e,
            Err(e) if gone(&e) => continue,
            Err(_) => return Err(Incomplete),
        };
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        let text = match fs::read(entry.path().join("stat")) {
            Ok(t) => t,
            Err(e) if gone(&e) => continue,
            Err(_) => return Err(Incomplete),
        };
        // `pid (comm) state ppid pgrp ...`: comm can hold spaces and
        // parentheses, so the fields are counted from the last `)`.
        let text = String::from_utf8_lossy(&text);
        let Some((_, rest)) = text.rsplit_once(')') else {
            return Err(Incomplete);
        };
        let mut f = rest.split_whitespace();
        let (Some(state), Some(_ppid), Some(pgrp)) = (f.next(), f.next(), f.next()) else {
            return Err(Incomplete);
        };
        if pgrp.parse::<u32>().ok() != Some(pgid) {
            continue;
        }
        if !matches!(state, "Z" | "X") || some_task_alive(root, pid)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether `l.pid` is still the process the scan found: the same start time
/// and the same user. Anything that cannot be read is "no".
fn still_the_same(root: &Path, uid: u32, l: &Leftover) -> bool {
    matches!(read_start(root, l.pid), Ok(Some(start)) if start == l.start)
        && matches!(read_status(&root.join(l.pid.to_string()).join("status")),
            Ok(Some(p)) if p.uid == uid)
}

/// SIGKILL to a leftover, unless its pid has been reused since the scan: by
/// [`kill_pinned`], or by [`kill_checked`] where `pidfd_open` is not
/// available.
pub(super) fn kill_leftover(root: &Path, uid: u32, l: &Leftover) {
    if kill_pinned(root, uid, l) == Pinned::Unavailable {
        kill_checked(root, uid, l);
    }
}

/// What [`kill_pinned`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Pinned {
    /// The signal went to the process the scan found.
    Sent,
    /// Nothing was sent: the pid is another process's now, or none's.
    Skipped,
    /// The kernel (or a sandbox) has no `pidfd_open` or
    /// `pidfd_send_signal`, or there is no descriptor to spare.
    Unavailable,
}

/// SIGKILL through a `pidfd`: the process is pinned by `pidfd_open` first
/// and checked after, so whatever the pid means later, the signal goes to the
/// process that was pinned, and only if that is the one the scan found.
pub(super) fn kill_pinned(root: &Path, uid: u32, l: &Leftover) -> Pinned {
    match sys::pidfd_open(l.pid) {
        Ok(fd) => {
            if !still_the_same(root, uid, l) {
                return Pinned::Skipped;
            }
            match sys::pidfd_send_signal(&fd, libc::SIGKILL) {
                Ok(()) => Pinned::Sent,
                // It ended in between.
                Err(e) if e.raw_os_error() == Some(libc::ESRCH) => Pinned::Skipped,
                Err(_) => Pinned::Unavailable,
            }
        }
        Err(e) if e.raw_os_error() == Some(libc::ESRCH) => Pinned::Skipped,
        // ENOSYS (before Linux 5.3), or a sandbox that refuses the call, or
        // no descriptor to spare.
        Err(_) => Pinned::Unavailable,
    }
}

/// SIGKILL with the check right before a plain `kill`, for a kernel without
/// `pidfd_open`. Returns whether a signal was sent.
pub(super) fn kill_checked(root: &Path, uid: u32, l: &Leftover) -> bool {
    if !still_the_same(root, uid, l) {
        return false;
    }
    // SAFETY: SIGKILL to a process id from the scan, checked just now (start
    // time and user). This is the path for kernels without `pidfd_open`: the
    // pid could still be reused between the check and the call, a window of
    // microseconds in which the new process would also have to be of the same
    // user.
    unsafe {
        libc::kill(l.pid as libc::pid_t, libc::SIGKILL);
    }
    true
}

/// The hook of `AFTER_SCAN`: gets the number of the pass.
#[cfg(test)]
pub type AfterScan = Box<dyn FnMut(usize)>;

#[cfg(test)]
thread_local! {
    /// Called in this thread after each pass's scan, with the number of the
    /// pass (from 1), before the sweep decides what to do: lets a test change
    /// the made-up `/proc` between passes.
    pub static AFTER_SCAN: std::cell::RefCell<Option<AfterScan>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
thread_local! {
    /// Set by a test, in the thread that serves a run: a sweep entered there
    /// fails the test at once, before it can signal anything (the test's
    /// made-up `/proc` names pids that exist on the real host).
    pub static SWEEP_FORBIDDEN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Kills what is left of the run user's processes. `me` is this process's
/// pid. Each pass scans and kills what it found. A pass that found nothing is
/// not proof that nothing is left: a descendant can fork and exit between
/// two reads of the scan, and its child is then not in what the scan saw. So
/// the sweep is clean only after a **quiet pass**: one that found nothing to
/// kill and saw no process end while it was being read. Passes are bounded
/// (`PASSES`); a sweep with no quiet pass by then, and one whose scan could
/// not be completed, is not clean.
pub fn sweep(cfg: &Config, uid: u32, me: u32) -> bool {
    #[cfg(test)]
    assert!(
        !SWEEP_FORBIDDEN.with(|f| f.get()),
        "a sweep was entered where none may run"
    );
    // The run user's dead processes in the last complete pass.
    let mut dead_before: HashSet<Leftover> = HashSet::new();
    for _pass in 1..=PASSES {
        // A scan that cannot be completed knows nothing to kill: look again.
        if let Ok(scanned) = leftovers(cfg, uid, me) {
            #[cfg(test)]
            AFTER_SCAN.with(|h| {
                if let Some(hook) = h.borrow_mut().as_mut() {
                    hook(_pass);
                }
            });
            let no_new_dead = scanned.dead.iter().all(|d| dead_before.contains(d));
            if scanned.found.is_empty() && !scanned.vanished && no_new_dead {
                return true;
            }
            dead_before = scanned.dead.iter().copied().collect();
            for l in scanned.found {
                kill_leftover(&cfg.proc_root, uid, &l);
            }
        }
        thread::sleep(NAP);
    }
    false
}
