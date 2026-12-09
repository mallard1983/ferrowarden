//! The sweep: after a run, and while the run user's lock is still held, kill
//! every process of the run user that is not part of the wrapper machinery.
//!
//! Runs of one user never overlap, and a run user belongs to one target and
//! logs in only through the wrapper, so any other process of that user is a
//! leftover of a run (one that daemonised included).
//!
//! Left alone, because they are not leftovers:
//! - this process and its ancestors (the sshd session that started it);
//! - other `ferrowarden-exec` processes (same executable as this one) and
//!   their ancestors: those are queued runs waiting for the lock, and their
//!   sshd sessions.
//!
//! The limit of that exclusion: a leftover that executes `ferrowarden-exec`
//! itself survives the sweep. It then waits for a request on its stdin, which
//! nothing will send, and holds nothing; the wrapper has no way to tell it
//! from a queued run. Zombies are not counted: they hold nothing, and only
//! their parent can remove them.

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::thread;
use std::time::Duration;

use super::Config;

/// Passes of scan and kill: a killed process cannot fork again, but a
/// survivor can have forked between the scan and the kill.
const PASSES: usize = 6;
const NAP: Duration = Duration::from_millis(30);

struct Proc {
    ppid: u32,
    uid: u32,
    zombie: bool,
}

/// The fields of `/proc/PID/status` the sweep needs.
fn read_status(root: &Path, pid: u32) -> Option<Proc> {
    let text = fs::read(root.join(pid.to_string()).join("status")).ok()?;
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
    Some(Proc {
        ppid: ppid?,
        uid: uid?,
        zombie,
    })
}

fn scan(root: &Path) -> HashMap<u32, Proc> {
    let mut all = HashMap::new();
    let Ok(dir) = fs::read_dir(root) else {
        return all;
    };
    for entry in dir.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        // A process that ended since the listing has no status: skipped.
        if let Some(p) = read_status(root, pid) {
            all.insert(pid, p);
        }
    }
    all
}

/// `pid`, then its parent, and so on up, as far as the table knows them.
fn ancestors(all: &HashMap<u32, Proc>, pid: u32, into: &mut Vec<u32>) {
    let mut at = pid;
    // The length of the table bounds the walk, so a loop cannot run forever.
    for _ in 0..=all.len() {
        if at == 0 || into.contains(&at) {
            return;
        }
        into.push(at);
        match all.get(&at) {
            Some(p) => at = p.ppid,
            None => return,
        }
    }
}

/// Whether `pid` runs the same executable as this process.
fn same_exe(root: &Path, pid: u32, own: Option<(u64, u64)>) -> bool {
    let Some(own) = own else { return false };
    fs::metadata(root.join(pid.to_string()).join("exe"))
        .map(|m| (m.dev(), m.ino()) == own)
        .unwrap_or(false)
}

/// Whether the process's environment holds exactly `entry` (`NAME=value`).
/// Used only by the tests' scoped sweep.
fn has_env_entry(root: &Path, pid: u32, entry: &[u8]) -> bool {
    fs::read(root.join(pid.to_string()).join("environ"))
        .map(|env| env.split(|b| *b == 0).any(|e| e == entry))
        .unwrap_or(false)
}

/// Processes of `uid` the sweep would kill, right now.
fn leftovers(cfg: &Config, uid: u32) -> Vec<u32> {
    let root = cfg.proc_root.as_path();
    let all = scan(root);
    let me = std::process::id();
    let own_exe = fs::metadata(root.join(me.to_string()).join("exe"))
        .ok()
        .map(|m| (m.dev(), m.ino()));

    let mut keep = Vec::new();
    ancestors(&all, me, &mut keep);
    for (&pid, p) in &all {
        if p.uid == uid && pid != me && same_exe(root, pid, own_exe) {
            ancestors(&all, pid, &mut keep);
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
    out
}

/// Kills what is left of the run user's processes. Returns true when none
/// remained after the last pass.
pub fn sweep(cfg: &Config, uid: u32) -> bool {
    for _ in 0..PASSES {
        let found = leftovers(cfg, uid);
        if found.is_empty() {
            return true;
        }
        for pid in found {
            // SAFETY: SIGKILL to a process id from the scan. The pid can have
            // been reused since the scan; the window is a few microseconds
            // and the target would have to be of the same user as well.
            unsafe {
                libc::kill(pid as libc::pid_t, libc::SIGKILL);
            }
        }
        thread::sleep(NAP);
    }
    leftovers(cfg, uid).is_empty()
}
