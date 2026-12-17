//! A compose request: one call of the host's `ferrowarden-compose`, the root
//! helper that runs registered Docker Compose projects (docs/ferrowarden-compose.md).
//!
//! The wrapper starts `sudo -n /usr/local/sbin/ferrowarden-compose <project>
//! <action>` (or `--recheck` for a recheck) and, for every action but
//! `status`, gives it `ticket_len u32 BE || ticket || list_len u32 BE || list`
//! on stdin. The helper (root) checks the ticket and does everything else.
//! `status` has nothing to send: its stdin is an empty pipe, closed at once.
//!
//! As for an install, no program of the run user runs, so nothing is
//! confined, the environment is only `PATH` and stderr is discarded.
//!
//! The helper's answer is text (the grammar is in `answer.rs`). The wrapper
//! reads all of it, judges every line, and only a valid answer is relayed, as
//! one stdout frame, with the exit code the helper had (0 for `ok`, 1 for
//! `refused`). Anything else is no answer at all: the helper is not
//! installed, `sudo` said no, it took too long, or it said something it
//! should not, and nothing of what it said is passed on.

use std::ffi::OsStr;
use std::time::{Duration, Instant};

use super::answer;
use super::helper;
use super::Config;
use crate::frame::{
    valid_compose_project, Compose, COMPOSE_ACTIONS, COMPOSE_RECHECK, COMPOSE_STATUS,
};

/// The most of the helper's stdout the wrapper reads: as much as a
/// protected list may be. A line is under 300 bytes and a project has at most
/// 200 services, but a recheck names what it removed of every project of the
/// host, and their number has no limit of its own.
pub const MAX_ANSWER: usize = 4 * 1024 * 1024;
/// How a compose call ended.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The helper gave a valid answer: its text, and whether it said `ok`
    /// (exit 0) or `refused` (exit 1).
    Answered { text: Vec<u8>, ok: bool },
    /// No usable answer: not installed, sudo said no, it did not answer in
    /// time, or it said something else.
    Unavailable,
}

/// Runs the helper for one request, waiting at most `timeout`.
///
/// If the timeout passes, `sudo` gets SIGTERM and so does the helper through
/// it: `ferrowarden-compose` leaves SIGTERM at its default action and
/// unblocked (`install::arm_deadline`, which it calls first), so it ends at
/// once, and Compose, its child, ends with it (`die_with_parent`). A helper
/// that does not end is ended by its own alarm after 1800 seconds
/// (`CALL_MAX_SECS` in `src/compose/run.rs`; the wrapper does not include that
/// file, so a test keeps the number in step).
/// What a caller that hangs up does not do is end it: see
/// [`helper::converse`].
pub fn run(cfg: &Config, compose: &Compose, timeout: Duration) -> Outcome {
    let deadline = Instant::now() + timeout;
    // The name becomes an argument of a command that root runs: the request
    // was checked when it was read, and it is checked again here.
    if !COMPOSE_ACTIONS.contains(&compose.action.as_str()) {
        return Outcome::Unavailable;
    }
    let words: Vec<&OsStr> = match (&compose.project, compose.action.as_str()) {
        (None, COMPOSE_RECHECK) => vec![OsStr::new("--recheck")],
        (Some(project), action) if action != COMPOSE_RECHECK && valid_compose_project(project) => {
            vec![OsStr::new(project), OsStr::new(action)]
        }
        _ => return Outcome::Unavailable,
    };
    let mut input = Vec::new();
    if compose.action != COMPOSE_STATUS {
        input.reserve(8 + compose.ticket.len() + compose.list.len());
        input.extend_from_slice(&(compose.ticket.len() as u32).to_be_bytes());
        input.extend_from_slice(&compose.ticket);
        input.extend_from_slice(&(compose.list.len() as u32).to_be_bytes());
        input.extend_from_slice(&compose.list);
    }

    let Some(mut child) = helper::spawn(&cfg.sudo, &cfg.compose_helper, &words) else {
        return Outcome::Unavailable;
    };
    match helper::converse(&mut child, &input, deadline, MAX_ANSWER) {
        Some(said) => match answer::validate(&said.stdout, said.exit) {
            Some(ok) => Outcome::Answered {
                text: said.stdout,
                ok,
            },
            None => Outcome::Unavailable,
        },
        None => {
            helper::end(&mut child, cfg.install_wait);
            Outcome::Unavailable
        }
    }
}

/// The path of the fixed installation, for `Config::fixed`.
pub const HELPER: &str = "/usr/local/sbin/ferrowarden-compose";
