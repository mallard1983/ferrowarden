//! An install request: the file a ticket covers is written by the host's
//! installer, not by the run user.
//!
//! The wrapper starts `sudo -n /usr/local/sbin/ferrowarden-install` and gives
//! it `ticket_len u32 BE || ticket || content` on stdin. The installer (root)
//! checks the ticket against the key the host holds and does everything else
//! (docs/design/ssh-v0.5.0.md, "Protected paths"); it answers with exactly one
//! line on stdout, `ok` or `refused <reason>`, and the wrapper relays that and
//! nothing more.
//!
//! No program of the run user runs here, so there is no private directory and
//! no confinement: the installer is not a child that has to be held in, and it
//! must be able to become root through `sudo`, which a `no_new_privs` process
//! cannot. The environment is only `PATH`; stderr is discarded; and the
//! installer is given the request's timeout to answer. If it does not, the
//! wrapper does not return (and so does not release the run user's lock)
//! until `sudo`, and with it the installer, is gone: see [`end`].

use std::io;
use std::os::fd::AsRawFd;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use super::sys;
use super::Config;
use crate::frame::Install;

/// The `PATH` the installer is started with: the only environment entry.
pub const INSTALL_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";
/// The most of the installer's stdout the wrapper reads. A real answer is a
/// line of under 80 bytes.
const MAX_ANSWER: usize = 256;
/// The longest reason the wrapper relays (the installer's reasons are short).
const MAX_REASON_LEN: usize = 64;
/// The longest the installer lives, whatever happens: it arms an alarm for
/// this many seconds as its first act. The same number as
/// `INSTALL_MAX_SECS` in `src/install/mod.rs` (the wrapper does not include
/// that file, so a test keeps the two together).
pub const INSTALL_MAX_SECS: u64 = 120;
/// How long the wrapper waits for `sudo` to exit after SIGTERM before it
/// kills it: the installer's whole life, and a margin.
pub const END_WAIT: Duration = Duration::from_secs(INSTALL_MAX_SECS + 5);
/// How long the loop sleeps in `poll` at most.
const TICK: Duration = Duration::from_millis(20);

/// How an install call ended.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The installer wrote the file: it said `ok` and exited 0.
    Installed,
    /// The installer refused, with this reason (`[a-z_]{1,64}`).
    Refused(String),
    /// No usable answer: not installed, sudo said no, it did not answer in
    /// time, or it said something else.
    Unavailable,
}

/// Runs the installer for one request, waiting at most `timeout`.
pub fn run(cfg: &Config, install: &Install, timeout: Duration) -> Outcome {
    let deadline = Instant::now() + timeout;
    // The stdin of the installer, in a buffer that is wiped on drop.
    let mut input = Zeroizing::new(Vec::with_capacity(
        4 + install.ticket.len() + install.content.len(),
    ));
    input.extend_from_slice(&(install.ticket.len() as u32).to_be_bytes());
    input.extend_from_slice(&install.ticket);
    input.extend_from_slice(&install.content);

    let Ok(mut child) = Command::new(&cfg.sudo)
        .arg("-n")
        .arg(&cfg.installer)
        .env_clear()
        .env("PATH", INSTALL_PATH)
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return Outcome::Unavailable;
    };
    let result = converse(&mut child, &input, deadline);
    match result {
        Some(answer) => classify(&answer.stdout, answer.exit),
        None => {
            end(&mut child, cfg.install_wait);
            Outcome::Unavailable
        }
    }
}

/// What the installer said and how it exited.
struct Answer {
    stdout: Vec<u8>,
    exit: Option<i32>,
}

/// Feeds the installer's stdin and reads its stdout until it exits. None
/// when it did not exit by the deadline, said too much, or the pipes could not
/// be used; the caller ends it.
fn converse(child: &mut Child, input: &[u8], deadline: Instant) -> Option<Answer> {
    let mut stdin = child.stdin.take();
    let stdout = child.stdout.take()?;
    let out_fd = stdout.as_raw_fd();
    sys::set_nonblocking(out_fd).ok()?;
    if let Some(s) = &stdin {
        sys::set_nonblocking(s.as_raw_fd()).ok()?;
    }
    let mut sent = 0usize;
    let mut answer: Vec<u8> = Vec::new();
    let mut out_open = true;
    let mut exit = None;
    loop {
        let left = deadline.checked_duration_since(Instant::now())?;
        // Nothing more to send: closing the pipe is how the installer sees
        // the end of its input.
        if sent == input.len() {
            stdin = None;
        }
        let mut fds = Vec::with_capacity(2);
        let mut slots = (None, None);
        if let Some(s) = &stdin {
            slots.0 = Some(fds.len());
            fds.push(sys::pollfd(s.as_raw_fd(), libc::POLLOUT));
        }
        if out_open {
            slots.1 = Some(fds.len());
            fds.push(sys::pollfd(out_fd, libc::POLLIN));
        }
        if fds.is_empty() {
            std::thread::sleep(TICK.min(left));
        } else {
            sys::poll(&mut fds, TICK.min(left)).ok()?;
        }
        if let Some(i) = slots.0 {
            let ev = fds[i].revents;
            if ev & (libc::POLLERR | libc::POLLHUP) != 0 {
                // The installer stopped reading: what it answers decides.
                stdin = None;
                sent = input.len();
            } else if ev & libc::POLLOUT != 0 {
                if let Some(s) = &stdin {
                    match sys::write(s.as_raw_fd(), &input[sent..]) {
                        Ok(n) => sent += n,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                        Err(_) => {
                            stdin = None;
                            sent = input.len();
                        }
                    }
                }
            }
        }
        if out_open && slots.1.is_some_and(|i| fds[i].revents != 0) {
            let mut buf = [0u8; MAX_ANSWER + 1];
            match sys::read(out_fd, &mut buf[..MAX_ANSWER + 1 - answer.len()]) {
                Ok(0) => out_open = false,
                Ok(n) => {
                    answer.extend_from_slice(&buf[..n]);
                    if answer.len() > MAX_ANSWER {
                        return None;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(_) => return None,
            }
        }
        if exit.is_none() {
            if let Ok(Some(status)) = child.try_wait() {
                // Whatever is left in the pipe is read before it is judged.
                exit = Some(status.code());
            }
        }
        if let Some(code) = exit {
            if out_open {
                // Drain what the installer wrote before it exited, without
                // waiting for a pipe some other process of the host may
                // still hold open.
                loop {
                    let mut buf = [0u8; MAX_ANSWER + 1];
                    match sys::read(out_fd, &mut buf[..MAX_ANSWER + 1 - answer.len()]) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            answer.extend_from_slice(&buf[..n]);
                            if answer.len() > MAX_ANSWER {
                                return None;
                            }
                        }
                    }
                }
            }
            return Some(Answer {
                stdout: answer,
                exit: code,
            });
        }
    }
}

/// Ends an installer that did not answer in time: SIGTERM to the `sudo` it
/// started (which relays it, and the installer's default action ends it),
/// then a wait for `sudo` to exit, up to `wait`, and only after that SIGKILL
/// and a wait to reap it.
///
/// `sudo` exits only when its command has, so waiting for it is waiting for
/// the installer: the wrapper returns, and releases the run user's lock,
/// after the installer is gone, and an installer cannot go on holding the
/// host's protected-file lock past a wrapper that has finished. SIGKILL is
/// the last resort and is not relayed by `sudo`, so it ends only `sudo`; the
/// installer's own alarm ([`INSTALL_MAX_SECS`]) ends what is left. The final
/// wait is bounded too: a process that cannot be killed is left.
fn end(child: &mut Child, wait: Duration) {
    // A child that was already reaped (the loop saw it exit and then judged
    // its answer too long) has a pid that may be someone else's now: no signal
    // goes to it. `try_wait` answers from the status it kept, without waiting
    // again.
    if matches!(child.try_wait(), Ok(Some(_))) {
        return;
    }
    // SAFETY: a signal to a child that has not been waited for (the check
    // above found it still running), so its pid is still ours.
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }
    let until = Instant::now() + wait;
    while Instant::now() < until {
        if matches!(child.try_wait(), Ok(Some(_))) {
            return;
        }
        std::thread::sleep(TICK);
    }
    let _ = child.kill();
    let until = Instant::now() + Duration::from_secs(5);
    while Instant::now() < until {
        if matches!(child.try_wait(), Ok(Some(_))) {
            return;
        }
        std::thread::sleep(TICK);
    }
}

/// What an installer's answer means: `ok\n` with exit 0, or `refused
/// <reason>\n` with exit 1. Anything else is no answer.
fn classify(stdout: &[u8], exit: Option<i32>) -> Outcome {
    if stdout == b"ok\n" && exit == Some(0) {
        return Outcome::Installed;
    }
    if exit == Some(1) {
        if let Some(reason) = stdout
            .strip_prefix(b"refused ")
            .and_then(|r| r.strip_suffix(b"\n"))
        {
            if (1..=MAX_REASON_LEN).contains(&reason.len())
                && reason.iter().all(|b| b.is_ascii_lowercase() || *b == b'_')
            {
                // Only ASCII lowercase and `_`: valid UTF-8.
                return Outcome::Refused(String::from_utf8_lossy(reason).into_owned());
            }
        }
    }
    Outcome::Unavailable
}

/// The paths of the fixed installation, for `Config::fixed`.
pub const SUDO: &str = "/usr/bin/sudo";
pub const INSTALLER: &str = "/usr/local/sbin/ferrowarden-install";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_child_that_was_reaped_is_not_signalled_or_waited_for() {
        let mut child = Command::new("true").spawn().expect("spawn true");
        // Reaped here, as the loop does when it sees the installer exit.
        while !matches!(child.try_wait(), Ok(Some(_))) {
            std::thread::sleep(TICK);
        }
        let started = Instant::now();
        // With the pid reaped, `end` has nothing to do: it returns at once
        // instead of signalling a pid that may be another process's now.
        end(&mut child, Duration::from_secs(30));
        assert!(started.elapsed() < Duration::from_secs(5));
    }
}
