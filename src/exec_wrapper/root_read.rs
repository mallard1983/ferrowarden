//! A root read: one call of the host's `ferrowarden-read`, the root helper
//! that runs the reads root has named (docs/design/root-reads-v0.6.0.md).
//!
//! The wrapper starts `sudo -n /usr/local/sbin/ferrowarden-read` with no
//! argument and gives it `ticket_len u32 BE || ticket || list_len u32 BE ||
//! list` on stdin. The helper (root) checks the ticket, which names the read
//! and its choices, and does everything else.
//!
//! As for the other helpers, no program of the run user runs, so nothing is
//! confined here and the environment is only `PATH`. Unlike theirs, the answer
//! is not a text to judge whole: it is one line, then whatever the command
//! prints. So the wrapper judges that line and nothing is relayed before it:
//!
//! * `ok <sha384>`: the command runs. Its stdout and stderr are relayed as
//!   they come, up to the same ceiling as any run's, and its exit status is
//!   the helper's.
//!   When a signal ended the helper itself, the output was cut short (its own
//!   time limit, or it was killed), and the run counts as one whose time was
//!   up: what came of a secret at the cut must be withheld. The command cannot
//!   cause or hide that: how it ended is always in an exit status.
//! * `refused <reason>`, the end of the output and exit status 1: no command
//!   ran, and the reason is passed on.
//! * Anything else is no answer, and nothing of it is passed on.
//!
//! A read leaves nothing half done. So a call whose time is up, whose caller
//! has gone or whose output passes the ceiling is ended, where a compose call
//! would be left to finish.

use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::process::ExitStatusExt;
use std::process::{Child, Stdio};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use super::run::Session;
use super::{helper, sys, Config};
use crate::frame::{ExitStatus, RootRead, SHA384_LEN};

/// The path of the fixed installation, for `Config::fixed`.
pub const HELPER: &str = "/usr/local/sbin/ferrowarden-read";
/// The longest first line, its newline included: `ok ` and a SHA-384 in hex
/// is 100 bytes.
const MAX_LINE: usize = 128;
/// The longest reason, in bytes.
const MAX_REASON: usize = 64;
/// How long the loop sleeps in `poll` at most.
const TICK: Duration = Duration::from_millis(20);
/// How much of the output one read takes.
const READ_SIZE: usize = 64 * 1024;

/// How a root read ended.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The helper ran the command of the definition with this hash. Its output
    /// is out, as far as the session took it.
    Ran {
        definition: [u8; SHA384_LEN],
        exit: ExitStatus,
        timed_out: bool,
        /// The helper is gone.
        ended: bool,
    },
    /// The helper's own reason. No command ran.
    Refused(String),
    /// No usable answer: not installed, sudo said no, it did not answer in
    /// time, or it said something else.
    Unavailable,
    /// The caller went away before the command ran.
    ChannelClosed,
}

/// What the helper's first line says.
#[derive(Debug, PartialEq, Eq)]
enum Line {
    Ok([u8; SHA384_LEN]),
    Refused(String),
}

/// Reads the first line, without its newline. None when it is not one the
/// helper says.
fn judge(line: &[u8]) -> Option<Line> {
    if let Some(reason) = line.strip_prefix(b"refused ") {
        let plain = |b: &u8| b.is_ascii_lowercase() || *b == b'_';
        if reason.is_empty() || reason.len() > MAX_REASON || !reason.iter().all(plain) {
            return None;
        }
        return Some(Line::Refused(String::from_utf8(reason.to_vec()).ok()?));
    }
    let hex = line.strip_prefix(b"ok ")?;
    if hex.len() != 2 * SHA384_LEN {
        return None;
    }
    let digit = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    let mut hash = [0u8; SHA384_LEN];
    for (byte, [high, low]) in hash.iter_mut().zip(hex.as_chunks::<2>().0) {
        *byte = digit(*high)? << 4 | digit(*low)?;
    }
    Some(Line::Ok(hash))
}

/// What one look at a pipe found.
enum Took {
    Some(usize),
    Nothing,
    End,
}

fn take(fd: RawFd, buf: &mut [u8]) -> Took {
    match sys::read(fd, buf) {
        Ok(0) => Took::End,
        Ok(n) => Took::Some(n),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Took::Nothing,
        Err(_) => Took::End,
    }
}

/// The answer so far: the first line, then what follows it.
struct Answer {
    /// What came before the first newline.
    head: Vec<u8>,
    line: Option<Line>,
    /// It is not an answer the helper gives.
    bad: bool,
}

impl Answer {
    fn definition(&self) -> Option<[u8; SHA384_LEN]> {
        match &self.line {
            Some(Line::Ok(hash)) if !self.bad => Some(*hash),
            _ => None,
        }
    }

    /// Takes bytes of the helper's stdout, and relays those of the command.
    fn stdout(&mut self, mut data: &[u8], session: &mut Session) {
        if self.line.is_none() && !self.bad {
            let end = data.iter().position(|b| *b == b'\n');
            let part = &data[..end.unwrap_or(data.len())];
            if self.head.len() + part.len() >= MAX_LINE {
                self.bad = true;
                return;
            }
            self.head.extend_from_slice(part);
            let Some(end) = end else { return };
            data = &data[end + 1..];
            self.line = judge(&self.head);
            self.bad = self.line.is_none();
        }
        match self.line {
            Some(Line::Ok(_)) if !self.bad => session.forward(false, data),
            // Nothing follows a refusal.
            _ => self.bad |= !data.is_empty(),
        }
    }
}

/// The exit status of the helper, which is the command's.
fn exit_of(child: &mut Child) -> Option<ExitStatus> {
    let status = child.try_wait().ok()??;
    let byte = |n: i32| u8::try_from(n).ok();
    status
        .code()
        .and_then(byte)
        .map(ExitStatus::Code)
        .or_else(|| status.signal().and_then(byte).map(ExitStatus::Signal))
}

/// Runs the helper for one request, waiting at most `timeout`, and relays the
/// output of its command to `session`, whose channel is `out_fd`.
pub fn run(
    cfg: &Config,
    call: &RootRead,
    timeout: Duration,
    out_fd: RawFd,
    write_deadline: &sys::Deadline,
    session: &mut Session,
) -> Outcome {
    let deadline = Instant::now() + timeout;
    let mut input = Vec::with_capacity(8 + call.ticket.len() + call.list.len());
    for part in [&call.ticket, &call.list] {
        input.extend_from_slice(&(part.len() as u32).to_be_bytes());
        input.extend_from_slice(part);
    }
    let Some(mut child) = helper::spawn(&cfg.sudo, &cfg.read_helper, &[], Stdio::piped()) else {
        return Outcome::Unavailable;
    };
    // A channel that takes nothing more ends the call at its deadline.
    write_deadline.set(Some(deadline));
    let mut answer = Answer {
        head: Vec::new(),
        line: None,
        bad: false,
    };
    let exit = relay(&mut child, &input, deadline, out_fd, &mut answer, session);
    let timed_out = exit.is_none() && !session.ceiling_hit() && !session.closed();
    if exit.is_none() {
        helper::end(&mut child, cfg.install_wait);
    }
    match (answer.line, answer.bad) {
        (Some(Line::Ok(definition)), false) => {
            let ended = exit.or_else(|| exit_of(&mut child));
            Outcome::Ran {
                definition,
                exit: ended.unwrap_or(ExitStatus::Signal(libc::SIGKILL as u8)),
                timed_out: timed_out || matches!(exit, Some(ExitStatus::Signal(_))),
                ended: ended.is_some(),
            }
        }
        (Some(Line::Refused(reason)), false) if exit == Some(ExitStatus::Code(1)) => {
            Outcome::Refused(reason)
        }
        _ if session.closed() => Outcome::ChannelClosed,
        _ => Outcome::Unavailable,
    }
}

/// Feeds the helper's stdin and takes its output until it exits. None when it
/// has to be ended: its time is up, nobody wants more of its output, or it is
/// not answering as the helper does.
fn relay(
    child: &mut Child,
    input: &[u8],
    deadline: Instant,
    out_fd: RawFd,
    answer: &mut Answer,
    session: &mut Session,
) -> Option<ExitStatus> {
    let mut stdin = child.stdin.take();
    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();
    let pipes = [
        stdin.as_ref().map(AsRawFd::as_raw_fd),
        stdout.as_ref().map(AsRawFd::as_raw_fd),
        stderr.as_ref().map(AsRawFd::as_raw_fd),
    ];
    for fd in pipes {
        sys::set_nonblocking(fd?).ok()?;
    }
    let mut buf = Zeroizing::new(vec![0u8; READ_SIZE]);
    let mut sent = 0usize;
    loop {
        // Looked at before the pipes are read: what the helper wrote before
        // it exited is all there once it has.
        let exit = exit_of(child);
        if sent == input.len() {
            // Closing the pipe is how the helper sees the end of its input.
            stdin = None;
        }
        // stderr is read only once the helper has said `ok`. What is in it
        // before that is of `sudo` or the helper, and is never relayed when
        // no command runs.
        let started = answer.definition().is_some();
        let fd = |f: Option<RawFd>| f.unwrap_or(-1);
        let mut fds = [
            sys::pollfd(out_fd, 0),
            sys::pollfd(fd(stdin.as_ref().map(AsRawFd::as_raw_fd)), libc::POLLOUT),
            sys::pollfd(fd(stdout.as_ref().map(AsRawFd::as_raw_fd)), libc::POLLIN),
            sys::pollfd(
                fd(stderr.as_ref().filter(|_| started).map(AsRawFd::as_raw_fd)),
                libc::POLLIN,
            ),
        ];
        let wait = if exit.is_some() { Duration::ZERO } else { TICK };
        sys::poll(&mut fds, wait).ok()?;
        if fds[0].revents & sys::GONE != 0 {
            session.close();
        }
        if let Some(s) = stdin.as_ref().filter(|_| fds[1].revents != 0) {
            match sys::write(s.as_raw_fd(), &input[sent..]) {
                Ok(n) => sent += n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                // It stopped reading: what it answers decides.
                Err(_) => sent = input.len(),
            }
        }
        let mut more = false;
        if let Some(f) = stdout.as_ref().filter(|_| fds[2].revents != 0) {
            match take(f.as_raw_fd(), &mut buf) {
                Took::Some(n) => {
                    answer.stdout(&buf[..n], session);
                    more = true;
                }
                Took::Nothing => {}
                Took::End => stdout = None,
            }
        }
        if let Some(f) = stderr.as_ref().filter(|_| fds[3].revents != 0) {
            match take(f.as_raw_fd(), &mut buf) {
                Took::Some(n) => {
                    session.forward(true, &buf[..n]);
                    more = true;
                }
                Took::Nothing => {}
                Took::End => stderr = None,
            }
        }
        if answer.bad || session.ceiling_hit() || session.stalled_or_closed() {
            return None;
        }
        // The pipes are empty, or still held open by some other process of
        // the host, which is not waited for. The line may have come in this
        // very pass: then stderr has not been looked at yet.
        if exit.is_some() && !more && started == answer.definition().is_some() {
            return exit;
        }
        if Instant::now() >= deadline {
            return None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_two_lines_of_the_helper_are_read() {
        let hex = "0f".repeat(SHA384_LEN);
        assert_eq!(
            judge(format!("ok {hex}").as_bytes()),
            Some(Line::Ok([0x0f; SHA384_LEN]))
        );
        assert_eq!(
            judge(b"refused ticket_spent"),
            Some(Line::Refused("ticket_spent".into()))
        );
        let upper = format!("ok {}", hex.to_uppercase());
        let long = format!("ok {hex}0f");
        let wordy = format!("refused {}", "a".repeat(MAX_REASON + 1));
        for bad in [
            "",
            "ok",
            "ok ",
            "ok 0f",
            &upper,
            &long,
            "refused",
            "refused ",
            "refused Not_Plain",
            "refused two words",
            &wordy,
            "Sorry, try again.",
        ] {
            assert_eq!(judge(bad.as_bytes()), None, "{bad:?}");
        }
    }
}
