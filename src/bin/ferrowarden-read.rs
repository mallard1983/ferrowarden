//! `ferrowarden-read`: the root helper that runs a read root defined on the
//! host (a log only root can read, say), in a view that holds nothing else of
//! the host (#106; docs/design/root-reads-v0.6.0.md). It is called through
//! `sudo -n /usr/local/sbin/ferrowarden-read`, has no options, and does
//! nothing without a ticket Ferrowarden signed. `src/read/run.rs` says what
//! it reads and writes.
//!
//! This binary does not link the Ferrowarden server. It includes the ticket
//! formats, the installer's modules (`src/install/`: the file walk, the lock,
//! the spent store, the clock floor, the accounts and the record of written
//! files), three modules of the Compose helper (the protected lists, the
//! mount table and Landlock), the wrapper's list of what is a secrets store's
//! (`src/exec_wrapper/store_names.rs`) and its own (`src/read/`), by path.
#![deny(clippy::print_stdout, clippy::dbg_macro)]

#[cfg(target_os = "linux")]
#[path = "../ssh/ticket.rs"]
mod ticket;

/// For its limit of a list, which `src/compose/list.rs` uses.
#[cfg(target_os = "linux")]
#[path = "../ssh/compose_ticket.rs"]
mod compose_ticket;

#[cfg(target_os = "linux")]
#[path = "../ssh/read_ticket.rs"]
mod read_ticket;

#[cfg(target_os = "linux")]
#[path = "../exec_wrapper/unix_http.rs"]
mod unix_http;

#[cfg(target_os = "linux")]
#[path = "../exec_wrapper/sockets.rs"]
mod sockets;

#[cfg(target_os = "linux")]
#[path = "../exec_wrapper/store_names.rs"]
mod store_names;

#[cfg(target_os = "linux")]
#[path = "../exec_wrapper/pattern.rs"]
mod pattern;

#[cfg(target_os = "linux")]
#[path = "../install/mod.rs"]
#[allow(dead_code)]
mod install;

#[cfg(target_os = "linux")]
#[path = "../compose/list.rs"]
#[allow(dead_code)]
mod compose_list;

#[cfg(target_os = "linux")]
#[path = "../compose/mountinfo.rs"]
#[allow(dead_code)]
mod mountinfo;

#[cfg(target_os = "linux")]
#[path = "../compose/landlock.rs"]
#[allow(dead_code)]
mod landlock;

#[cfg(target_os = "linux")]
#[path = "../read/mod.rs"]
mod read;

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    use std::io::Write as _;

    use read::{end_cut_short, reason, run, sys, Ended, Refusal};

    let refused = |refusal: Refusal| {
        let mut out = std::io::stdout().lock();
        let _ = out
            .write_all(format!("refused {}\n", refusal.0).as_bytes())
            .and_then(|()| out.flush());
        std::process::ExitCode::FAILURE
    };
    let internal = Refusal(reason::INTERNAL);
    // As for the other helpers: a hard limit on the call before anything
    // else, then no core dump and nobody else in its memory. And nothing the
    // caller left open stays open.
    if install::arm_deadline(run::CALL_MAX_SECS).is_err() {
        return refused(internal);
    }
    // SAFETY: plain calls with constant arguments; the rlimit is a local.
    let no_core = unsafe {
        let none = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        libc::umask(0o077);
        libc::setrlimit(libc::RLIMIT_CORE, &none) == 0
    };
    if !no_core || sys::set_not_dumpable().is_err() || sys::close_from(3).is_err() {
        return refused(internal);
    }
    // A panic says nothing of what it was doing.
    std::panic::set_hook(Box::new(|_| {
        let _ = std::io::stderr().write_all(b"ferrowarden-read: internal error\n");
    }));

    let caller = run::Caller {
        // `sudo` sets it, whatever the caller's own environment says.
        uid: std::env::var("SUDO_UID").ok().and_then(|v| v.parse().ok()),
        arguments: std::env::args_os().count().saturating_sub(1),
        input: 0,
        out: 1,
        err: 2,
    };
    let cfg = run::Config::fixed();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run::run(&cfg, &caller)));
    match result {
        Ok(Ok(Ended::Status(status))) => std::process::ExitCode::from(status as u8),
        Ok(Err(refusal)) => refused(refusal),
        // After a panic nobody knows how far the output got.
        Ok(Ok(Ended::CutShort)) | Err(_) => end_cut_short(),
    }
}

/// Anywhere else it cannot do its job.
#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("ferrowarden-read runs on Linux only");
    std::process::ExitCode::from(2)
}
