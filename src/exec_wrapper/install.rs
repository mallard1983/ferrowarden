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
//! until `sudo`, and with it the installer, is gone: see [`helper::end`]. The
//! parts every helper call has in common are in `helper.rs`.

use std::process::Stdio;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use super::helper;
use super::Config;
use crate::frame::Install;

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

    let Some(mut child) = helper::spawn(&cfg.sudo, &cfg.installer, &[], Stdio::null()) else {
        return Outcome::Unavailable;
    };
    match helper::converse(&mut child, &input, deadline, MAX_ANSWER) {
        Some(answer) => classify(&answer.stdout, answer.exit),
        None => {
            helper::end(&mut child, cfg.install_wait);
            Outcome::Unavailable
        }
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
