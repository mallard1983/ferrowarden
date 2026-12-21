//! `ferrowarden-install`: the root helper `write-file` calls through
//! `sudo -n /usr/local/sbin/ferrowarden-install` (#18,
//! docs/design/ssh-v0.5.0.md, "Protected paths"). It has no options. It reads
//! a ticket Ferrowarden signed and the file's content from stdin, installs
//! that content at the ticket's path when the host allows it, and prints one
//! line: `ok`, or `refused <reason>`. Nothing else is ever written to stdout,
//! and stderr carries one fixed message after a panic.
//!
//! This binary does not link the Ferrowarden server. It includes the ticket
//! format (`src/ssh/ticket.rs`, so both ends share one definition), the
//! wrapper's HTTP-over-unix code (`src/exec_wrapper/unix_http.rs`) and its
//! list of runtime socket names (`src/exec_wrapper/sockets.rs`), and its
//! own modules (`src/install/`), by path.
//!
//! Its first act is an alarm of `install::INSTALL_MAX_SECS` seconds, so no
//! call outlives that: the wrapper that started it cannot kill it through
//! `sudo` with SIGKILL, and a survivor could hold the protected-file lock.
#![deny(clippy::print_stdout, clippy::dbg_macro)]

#[cfg(target_os = "linux")]
#[path = "../ssh/ticket.rs"]
mod ticket;

#[cfg(target_os = "linux")]
#[path = "../exec_wrapper/unix_http.rs"]
mod unix_http;

#[cfg(target_os = "linux")]
#[path = "../exec_wrapper/sockets.rs"]
mod sockets;

#[cfg(target_os = "linux")]
#[path = "../install/mod.rs"]
mod install;

/// Writes the one line and says how it ended.
#[cfg(target_os = "linux")]
fn finish(result: &Result<(), install::Refusal>) -> std::process::ExitCode {
    use std::io::Write as _;

    let mut out = std::io::stdout().lock();
    let wrote = out
        .write_all(install::answer(result).as_bytes())
        .and_then(|()| out.flush());
    if result.is_ok() && wrote.is_ok() {
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::FAILURE
    }
}

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    // The hard limit comes before anything else, even before stdin is read.
    // What is in memory is a file's content and must not be dumped, and the
    // files this makes are no one's but the owner's until it says otherwise
    // (`src/install/start.rs`). If any of it cannot be done, refuse without
    // reading stdin.
    let internal: Result<(), install::Refusal> = Err(install::Refusal(install::reason::INTERNAL));
    if install::start::harden("ferrowarden-install", install::INSTALL_MAX_SECS).is_err() {
        return finish(&internal);
    }

    let extra_args = std::env::args_os().count().saturating_sub(1);
    let cfg = install::Config::fixed();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        install::run(&cfg, extra_args, 0)
    }))
    .unwrap_or(Err(install::Refusal(install::reason::INTERNAL)));
    finish(&result)
}

/// Anywhere else it cannot do its job (it needs `openat`, `flock` and
/// `/proc` as Linux has them).
#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("ferrowarden-install runs on Linux only");
    std::process::ExitCode::from(2)
}
