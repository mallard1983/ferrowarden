//! `ferrowarden-compose`: the root helper that runs a registered Docker
//! Compose project on a host that holds protected files (#98;
//! docs/design/ssh-v0.5.0.md, "Runtime access is root on its host").
//!
//! This binary does not link the Ferrowarden server. It includes the two
//! ticket formats, the installer's modules (`src/install/`: the file walk,
//! the lock, the spent store, the clock floor, the accounts and the record of
//! written files), the wrapper's HTTP-over-unix code and its own modules
//! (`src/compose/`), by path.
#![deny(clippy::print_stdout, clippy::dbg_macro)]

#[cfg(target_os = "linux")]
#[path = "../ssh/ticket.rs"]
mod ticket;

#[cfg(target_os = "linux")]
#[path = "../ssh/compose_ticket.rs"]
mod compose_ticket;

#[cfg(target_os = "linux")]
#[path = "../exec_wrapper/unix_http.rs"]
mod unix_http;

#[cfg(target_os = "linux")]
#[path = "../exec_wrapper/sockets.rs"]
mod sockets;

#[cfg(target_os = "linux")]
#[path = "../exec_wrapper/pattern.rs"]
mod pattern;

#[cfg(target_os = "linux")]
#[path = "../install/mod.rs"]
#[allow(dead_code)]
mod install;

#[cfg(target_os = "linux")]
#[path = "../compose/mod.rs"]
mod compose;

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    use std::io::Write as _;

    let finish = |outcome: &compose::run::Outcome| {
        let mut out = std::io::stdout().lock();
        let wrote = out
            .write_all(compose::run::answer(outcome).as_bytes())
            .and_then(|()| out.flush());
        if outcome.refused.is_none() && wrote.is_ok() {
            std::process::ExitCode::SUCCESS
        } else {
            std::process::ExitCode::FAILURE
        }
    };
    let refused = |code| compose::run::Outcome {
        lines: Vec::new(),
        refused: Some(compose::Refusal(code)),
    };
    let internal = refused(compose::reason::INTERNAL);
    // As for the installer: a hard limit on the call before anything else,
    // then no core dump and no other process of root's user in its memory,
    // which will hold a project's values. (Compose is ended with it:
    // `docker.rs`, `die_with_parent`.)
    if install::arm_deadline(compose::run::CALL_MAX_SECS).is_err() {
        return finish(&internal);
    }
    // SAFETY: plain calls with constant arguments; the rlimit is a local.
    let closed = unsafe {
        let none = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        libc::umask(0o077);
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) == 0
            && libc::setrlimit(libc::RLIMIT_CORE, &none) == 0
    };
    if !closed {
        return finish(&internal);
    }
    // A panic says nothing of what it was doing.
    std::panic::set_hook(Box::new(|_| {
        let _ = std::io::stderr().write_all(b"ferrowarden-compose: internal error\n");
    }));
    let Ok(args) = std::env::args_os()
        .skip(1)
        .map(std::ffi::OsString::into_string)
        .collect::<Result<Vec<String>, _>>()
    else {
        return finish(&refused(compose::reason::USAGE));
    };
    let cfg = compose::run::Config::fixed();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        compose::run::run(&cfg, &args, 0)
    }))
    .unwrap_or(internal);
    finish(&result)
}

/// Anywhere else it cannot do its job.
#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("ferrowarden-compose runs on Linux only");
    std::process::ExitCode::from(2)
}
