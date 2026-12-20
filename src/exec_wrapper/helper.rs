//! What the wrapper's calls of the host's root helpers have in common: the
//! installer (`install.rs`), `ferrowarden-compose` (`compose.rs`) and
//! `ferrowarden-read` (`root_read.rs`, which relays its output itself).
//!
//! Each is started through `sudo -n`, gets its input on stdin and answers on
//! stdout; the wrapper reads the answer to the end, judges it itself, and
//! relays only what it has judged. No program of the run user runs, so there
//! is no private directory and no confinement: the helper is not a child that
//! has to be held in, and it must be able to become root through `sudo`,
//! which a `no_new_privs` process cannot. The environment is only `PATH`;
//! stderr is discarded, except a root read's.

use std::ffi::OsStr;
use std::io;
use std::os::fd::AsRawFd;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use super::sys;

/// The `PATH` a helper is started with: the only environment entry.
pub const HELPER_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";
/// How long the loop sleeps in `poll` at most.
const TICK: Duration = Duration::from_millis(20);
/// How much of the answer one read takes.
const READ_SIZE: usize = 16 * 1024;

/// Starts `sudo -n <program> <args>` with a pipe for stdin and one for
/// stdout, in `/`, with nothing in its environment but `PATH`. None when it
/// could not be started.
pub fn spawn(sudo: &Path, program: &Path, args: &[&OsStr], stderr: Stdio) -> Option<Child> {
    Command::new(sudo)
        .arg("-n")
        .arg(program)
        .args(args)
        .env_clear()
        .env("PATH", HELPER_PATH)
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(stderr)
        .spawn()
        .ok()
}

/// What a helper said and how it exited.
pub struct Answer {
    pub stdout: Vec<u8>,
    pub exit: Option<i32>,
}

/// What one look at the helper's stdout found.
enum Took {
    /// Some bytes, now in the answer.
    Some,
    /// Nothing to read yet.
    Nothing,
    /// The end of the output.
    End,
    /// More than the limit.
    TooLong,
    /// A read that failed.
    Failed,
}

/// Reads what is there, as long as the answer stays within `max`.
fn take(fd: i32, answer: &mut Vec<u8>, max: usize) -> Took {
    let mut buf = [0u8; READ_SIZE];
    // One byte more than the limit is read, so a longer answer is seen.
    let room = (max + 1 - answer.len()).min(READ_SIZE);
    match sys::read(fd, &mut buf[..room]) {
        Ok(0) => Took::End,
        Ok(n) => {
            answer.extend_from_slice(&buf[..n]);
            if answer.len() > max {
                Took::TooLong
            } else {
                Took::Some
            }
        }
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Took::Nothing,
        Err(_) => Took::Failed,
    }
}

/// Feeds the helper's stdin and reads its stdout until it exits. None when it
/// did not exit by the deadline, said more than `max` bytes, or the pipes
/// could not be used; the caller ends it.
///
/// Only the deadline stops this, not the caller: if the channel to Ferrowarden
/// closes meanwhile, the helper still goes on to its end, and the wrapper
/// still holds the run user's lock until it is gone. For the installer that is
/// seconds. For a compose call it can be many minutes, and it is wanted: a
/// half-done `up` is worse than a finished one.
pub fn converse(child: &mut Child, input: &[u8], deadline: Instant, max: usize) -> Option<Answer> {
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
        // Nothing more to send: closing the pipe is how the helper sees the
        // end of its input.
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
                // The helper stopped reading: what it answers decides.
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
            match take(out_fd, &mut answer, max) {
                Took::End => out_open = false,
                Took::TooLong | Took::Failed => return None,
                Took::Some | Took::Nothing => {}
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
                // Drain what the helper wrote before it exited, without
                // waiting for a pipe some other process of the host may
                // still hold open.
                loop {
                    match take(out_fd, &mut answer, max) {
                        Took::Some => {}
                        Took::Nothing | Took::End | Took::Failed => break,
                        Took::TooLong => return None,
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

/// Ends a helper that did not answer in time: SIGTERM to the `sudo` it
/// started (which relays it; the helper's default action for it ends it),
/// then a wait for `sudo` to exit, up to `wait`, and only after that SIGKILL
/// and a wait to reap it.
///
/// `sudo` exits only when its command has, so waiting for it is waiting for
/// the helper: the wrapper returns, and releases the run user's lock, after
/// the helper is gone, and a helper cannot go on holding the host's
/// protected-file lock past a wrapper that has finished. SIGKILL is the last
/// resort and is not relayed by `sudo`, so it ends only `sudo`; the helper's
/// own alarm ends what is left. The final wait is bounded too: a process that
/// cannot be killed is left.
pub fn end(child: &mut Child, wait: Duration) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_child_that_was_reaped_is_not_signalled_or_waited_for() {
        let mut child = Command::new("true").spawn().expect("spawn true");
        // Reaped here, as the loop does when it sees the helper exit.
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
