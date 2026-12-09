//! `ferrowarden-exec`: the forced command of every SSH target (#98,
//! docs/ferrowarden-exec.md). It reads one request from stdin, runs the
//! program with the environment it was given, and answers with frames on
//! stdout. It is not a general SSH wrapper: it has no options, reads no
//! configuration and ignores `SSH_ORIGINAL_COMMAND`.
//!
//! This binary does not link the Ferrowarden server. It includes the wire
//! format (`src/ssh/frame.rs`, so both ends share one definition) and the
//! wrapper's own modules (`src/exec_wrapper/`), by path.
//!
//! Stdout carries only the protocol.
#![deny(clippy::print_stdout, clippy::dbg_macro)]

#[path = "../ssh/frame.rs"]
mod frame;

#[path = "../exec_wrapper/mod.rs"]
mod exec_wrapper;

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    use std::os::fd::AsRawFd;

    // First of all: the request this process will hold is not to be read
    // through `ptrace` or `/proc/PID/mem` by another process of the run user.
    // The host's Yama setting covers the time before this call (see
    // docs/ferrowarden-exec.md); a failure is refused once the writer exists.
    let protected = exec_wrapper::protect_process();

    // A write to a closed channel must come back as an error the wrapper
    // handles, not kill it. (Rust already ignores SIGPIPE; this does not
    // depend on that.)
    // SAFETY: setting a signal disposition, before any other thread exists.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
    // Arguments and SSH_ORIGINAL_COMMAND are not read: nothing the caller
    // can pass changes a path or a limit.
    let cfg = exec_wrapper::Config::fixed();
    let stdout = std::io::stdout();
    // Stdin is read on a time limit: a client that sends half a request and
    // keeps the channel open cannot hold the wrapper.
    let mut input = exec_wrapper::stdin_reader(&cfg);
    if exec_wrapper::serve(&cfg, &mut input, stdout.as_raw_fd(), protected) {
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::FAILURE
    }
}

/// Anywhere else the wrapper cannot do its job (it needs `/proc`, `flock`
/// and process groups as Linux has them), and says so in the one way
/// Ferrowarden understands.
#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    use std::io::Write as _;

    use frame::{ReasonCode, ResponseFrame, ResponseWriter};

    let mut writer = ResponseWriter::new(std::io::stdout().lock());
    let _ = writer.send(&ResponseFrame::Refused {
        reason: ReasonCode::UnsupportedOs,
        message: "ferrowarden-exec runs on Linux only".to_string(),
    });
    let _ = std::io::stdout().flush();
    std::process::ExitCode::FAILURE
}
