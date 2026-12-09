//! The sweep: kill every process of the run user that is not part of the
//! wrapper machinery. It runs with the run user's lock held, before a run
//! (so no run starts while a leftover can be alive, whether or not anything
//! was recorded) and after it.
//!
//! Runs of one user never overlap, and a run user belongs to one target and
//! logs in only through the wrapper, so any other process of that user is a
//! leftover of a run (one that daemonised included).
//!
//! Left alone, because they are not leftovers (all by session membership,
//! which needs no `exe`: the post-auth `sshd` session process is not
//! dumpable, so the run user cannot read its `/proc/PID/exe`):
//! - this process and its ancestors up to and including **its** session root
//!   (the forced command can run under the user's shell: wrapper, shell,
//!   session root);
//! - every process whose ancestors reach a session root through **another
//!   channel** than this process's own: any process of another live SSH
//!   session of this user, or of another channel on the same connection
//!   (OpenSSH forks one child of the session process per session channel,
//!   and several channels can share one session process: `MaxSessions`,
//!   `ControlMaster`). That covers a `ferrowarden-exec` queued for the lock,
//!   whatever its executable (the binary can be replaced while it waits). The
//!   channel is the child of a session root on the chain. This process's own
//!   descendants reach this process first: they are never exempt, and neither
//!   is a process that reaches this run's channel process without passing
//!   through this process. A session root is exempt itself;
//! - the user's systemd user manager, if there is one: a process whose
//!   parent is pid 1 and whose executable is the root-owned `systemd`, and
//!   its direct child `(sd-pam)`. Nothing else under the manager is exempt.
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
//! A scan that cannot be completed (`/proc` cannot be opened, or a process's
//! status cannot be read for a reason other than the process having ended)
//! is not "nothing found": the sweep then reports leftovers remaining.
//!
//! Zombies are not counted: they hold nothing, and only their parent can
//! remove them. A thread group whose leader is a zombie is not a zombie while
//! another of its threads lives: it is a leftover (a SIGKILL to the group's
//! pid ends every thread).

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::thread;
use std::time::Duration;

use super::Config;

/// Passes of scan and kill: a killed process cannot fork again, but a
/// survivor can have forked between the scan and the kill.
const PASSES: usize = 6;
const NAP: Duration = Duration::from_millis(30);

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
    let text = match fs::read(path) {
        Ok(t) => t,
        Err(e) if gone(&e) => return Ok(None),
        Err(_) => return Err(Incomplete),
    };
    let text = String::from_utf8_lossy(&text);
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
        (Some(ppid), Some(uid)) => Ok(Some(Proc {
            ppid,
            uid,
            comm,
            zombie,
        })),
        _ => Err(Incomplete),
    }
}

/// Whether any task (thread) of the group is alive. A group that cannot be
/// listed because the process is gone has none.
fn some_task_alive(root: &Path, pid: u32) -> Result<bool, Incomplete> {
    let dir = match fs::read_dir(root.join(pid.to_string()).join("task")) {
        Ok(d) => d,
        Err(e) if gone(&e) => return Ok(false),
        Err(_) => return Err(Incomplete),
    };
    for entry in dir {
        let entry = match entry {
            Ok(e) => e,
            Err(e) if gone(&e) => continue,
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
        if let Some(t) = read_status(&entry.path().join("status"))? {
            if !t.zombie {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn scan(root: &Path) -> Result<HashMap<u32, Proc>, Incomplete> {
    let mut all = HashMap::new();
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
        // A process that ended since the listing has no status: skipped.
        if let Some(mut p) = read_status(&entry.path().join("status"))? {
            if p.zombie {
                // A dead leader with live threads is a live group.
                p.zombie = !some_task_alive(root, pid)?;
            }
            all.insert(pid, p);
        }
    }
    Ok(all)
}

/// The device and inode of what `pid` is running.
fn exe_id(root: &Path, pid: u32) -> Option<(u64, u64)> {
    fs::metadata(root.join(pid.to_string()).join("exe"))
        .ok()
        .map(|m| (m.dev(), m.ino()))
}

/// The systemd binaries this host has: configured paths that exist, are
/// regular files and are owned by `Config::state_owner` (root, outside the
/// tests).
fn systemd_binaries(cfg: &Config) -> Vec<(u64, u64)> {
    cfg.systemd_binaries
        .iter()
        .filter_map(|p| fs::metadata(p).ok())
        .filter(|m| m.is_file() && m.uid() == cfg.state_owner)
        .map(|m| (m.dev(), m.ino()))
        .collect()
}

/// Whether the process's environment holds exactly `entry` (`NAME=value`).
/// Used only by the tests' scoped sweep.
fn has_env_entry(root: &Path, pid: u32, entry: &[u8]) -> bool {
    fs::read(root.join(pid.to_string()).join("environ"))
        .map(|env| env.split(|b| *b == 0).any(|e| e == entry))
        .unwrap_or(false)
}

/// Processes of `uid` the sweep would kill, right now.
pub(super) fn leftovers(cfg: &Config, uid: u32) -> Result<Vec<u32>, Incomplete> {
    let root = cfg.proc_root.as_path();
    let all = scan(root)?;
    let me = std::process::id();

    // A session root: a process of the run user whose parent is a root
    // `sshd*` (the post-auth session process of one SSH login).
    let is_session_root = |pid: u32| {
        all.get(&pid).is_some_and(|p| {
            p.uid == uid
                && all
                    .get(&p.ppid)
                    .is_some_and(|parent| parent.uid == 0 && parent.comm.starts_with("sshd"))
        })
    };
    // This process and its ancestors, up to and including its session root.
    // With no session root above it (started by hand, or by a daemon), only
    // itself. The process just below the root is this run's channel process.
    let mut own_chain = vec![me];
    let mut own_root = None;
    {
        let mut seen = HashSet::new();
        let mut at = me;
        while let Some(p) = all.get(&at) {
            if is_session_root(at) {
                own_root = Some(at);
                break;
            }
            if !seen.insert(at) {
                break;
            }
            at = p.ppid;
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

    // The user's systemd user manager and its `(sd-pam)`.
    let systemd = systemd_binaries(cfg);
    let init_is_root = all.get(&1).is_some_and(|p| p.uid == 0);
    let managers: HashSet<u32> = all
        .iter()
        .filter(|(pid, p)| {
            p.uid == uid
                && p.ppid == 1
                && init_is_root
                && exe_id(root, **pid).is_some_and(|id| systemd.contains(&id))
        })
        .map(|(pid, _)| *pid)
        .collect();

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
            let Some(p) = all.get(&at) else {
                break Reach::Nowhere;
            };
            if !seen.insert(at) {
                break Reach::Nowhere;
            }
            path.push(at);
            at = p.ppid;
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

    let mut candidates: Vec<u32> = all
        .iter()
        .filter(|(_, p)| p.uid == uid && !p.zombie)
        .map(|(pid, _)| *pid)
        .collect();
    candidates.sort_unstable();
    let mut out = Vec::new();
    for pid in candidates {
        let p = &all[&pid];
        if own_set.contains(&pid)
            || managers.contains(&pid)
            || (p.comm == "(sd-pam)" && managers.contains(&p.ppid))
        {
            continue;
        }
        // Another live SSH session of the user, or another channel of ours (a
        // command queued on the same connection): the ancestors reach a
        // session root, other than through this process or this run's own
        // channel process. A session root is exempt itself.
        let exempt = match reach(pid) {
            Reach::Root => true,
            Reach::Channel(c) => Some(c) != own_channel,
            Reach::Me | Reach::Nowhere => false,
        };
        if !exempt
            && cfg
                .sweep_scope
                .as_ref()
                .is_none_or(|entry| has_env_entry(root, pid, entry))
        {
            out.push(pid);
        }
    }
    Ok(out)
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

/// Kills what is left of the run user's processes. Returns true only when a
/// complete scan found none after the last pass; a scan that could not be
/// completed counts as leftovers remaining.
pub fn sweep(cfg: &Config, uid: u32) -> bool {
    for _ in 0..PASSES {
        match leftovers(cfg, uid) {
            Ok(found) if found.is_empty() => return true,
            Ok(found) => {
                for pid in found {
                    // SAFETY: SIGKILL to a process id from the scan. The pid
                    // can have been reused since the scan; the window is a
                    // few microseconds and the target would have to be of
                    // the same user as well.
                    unsafe {
                        libc::kill(pid as libc::pid_t, libc::SIGKILL);
                    }
                }
            }
            // Nothing is known to kill; look again.
            Err(Incomplete) => {}
        }
        thread::sleep(NAP);
    }
    matches!(leftovers(cfg, uid), Ok(v) if v.is_empty())
}
