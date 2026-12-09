//! The sweep: kill every process of the run user that is not part of the
//! wrapper machinery. It runs with the run user's lock held, before a run
//! (so no run starts while a leftover can be alive, whether or not anything
//! was recorded) and after it.
//!
//! Runs of one user never overlap, and a run user belongs to one target and
//! logs in only through the wrapper, so any other process of that user is a
//! leftover of a run (one that daemonised included).
//!
//! Left alone, because they are not leftovers:
//! - this process;
//! - another `ferrowarden-exec` process (the same executable as this one)
//!   **whose parent is SSH session machinery**: a run queued for the lock;
//! - SSH session machinery that is an ancestor of this process or of such a
//!   wrapper, walking up only while the process is SSH session machinery.
//!
//! SSH session machinery is a process whose executable is one of a fixed set
//! of `sshd` binaries on the host ([`Config::ssh_binaries`]: the ones that
//! exist, are regular files and are owned by root), compared by device and
//! inode. A wrapper that something else started (a leftover daemon, say) is
//! not exempt, and neither is its parent: both are swept.
//!
//! The limit of that exclusion: a leftover that runs one of those `sshd`
//! binaries itself (as the parent of a `ferrowarden-exec` process, or as the
//! session above one) survives the sweep. The wrapper has no way to tell it
//! from the real machinery.
//!
//! A scan that cannot be completed (`/proc` cannot be opened, or a process's
//! status cannot be read for a reason other than the process having ended)
//! is not "nothing found": the sweep then reports leftovers remaining.
//!
//! Zombies are not counted: they hold nothing, and only their parent can
//! remove them. A thread group whose leader is a zombie is not a zombie while
//! another of its threads lives: it is a leftover (a SIGKILL to the group's
//! pid ends every thread).

use std::collections::HashMap;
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
    /// Dead already: a zombie, or one whose every thread is.
    zombie: bool,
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
    let (mut ppid, mut uid, mut zombie) = (None, None, false);
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("PPid:") {
            ppid = v.trim().parse().ok();
        } else if let Some(v) = line.strip_prefix("Uid:") {
            // Real, effective, saved, filesystem: the real one is the user.
            uid = v.split_whitespace().next().and_then(|s| s.parse().ok());
        } else if let Some(v) = line.strip_prefix("State:") {
            zombie = matches!(v.trim_start().chars().next(), Some('Z' | 'X'));
        }
    }
    match (ppid, uid) {
        (Some(ppid), Some(uid)) => Ok(Some(Proc { ppid, uid, zombie })),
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

/// The sshd binaries this host has: configured paths that exist, are regular
/// files and are owned by `Config::state_owner` (root, outside the tests).
fn ssh_binaries(cfg: &Config) -> Vec<(u64, u64)> {
    cfg.ssh_binaries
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
    let own_exe = exe_id(root, me);
    let ssh = ssh_binaries(cfg);
    let is_ssh = |pid: u32| exe_id(root, pid).is_some_and(|id| ssh.contains(&id));

    // `from` and its parents, for as long as they are SSH session machinery.
    let keep_ssh_chain = |from: u32, keep: &mut Vec<u32>| {
        let mut at = from;
        while all.contains_key(&at) && !keep.contains(&at) && is_ssh(at) {
            keep.push(at);
            at = all[&at].ppid;
        }
    };

    let mut keep = vec![me];
    if let Some(p) = all.get(&me) {
        keep_ssh_chain(p.ppid, &mut keep);
    }
    if let Some(own) = own_exe {
        for (&pid, p) in &all {
            if p.uid == uid
                && pid != me
                && exe_id(root, pid) == Some(own)
                && all.contains_key(&p.ppid)
                && is_ssh(p.ppid)
            {
                keep.push(pid);
                keep_ssh_chain(p.ppid, &mut keep);
            }
        }
    }

    let mut out: Vec<u32> = all
        .iter()
        .filter(|(pid, p)| p.uid == uid && !p.zombie && !keep.contains(pid))
        .filter(|(pid, _)| {
            cfg.sweep_scope
                .as_ref()
                .is_none_or(|entry| has_env_entry(root, **pid, entry))
        })
        .map(|(pid, _)| *pid)
        .collect();
    out.sort_unstable();
    Ok(out)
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
