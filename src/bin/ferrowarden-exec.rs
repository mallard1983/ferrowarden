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

    // First of all, before anything changes it: how this process was started.
    // The kernel makes it non-dumpable at `execve` when the file is
    // execute-only for its user; that is what covers the time before the call
    // below (see docs/ferrowarden-exec.md). Dumpable (1) is refused once the
    // writer exists.
    let launched_non_dumpable = exec_wrapper::launched_non_dumpable();
    // Then: the request this process will hold is not to be read through
    // `ptrace` or `/proc/PID/*` by another process of the run user. A failure
    // is refused once the writer exists.
    let protected = exec_wrapper::protect_process();

    // A write to a closed channel must come back as an error the wrapper
    // handles, not kill it. (Rust already ignores SIGPIPE; this does not
    // depend on that.)
    // SAFETY: setting a signal disposition, before any other thread exists.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
    // SSH_ORIGINAL_COMMAND is not read, and of the arguments only their
    // shape: nothing the caller can pass changes a path or a limit. As the
    // run user's login shell the wrapper is started by sshd with
    // `-c "<forced command>"`, and anything else means a shell started it.
    let cfg = exec_wrapper::Config::fixed();
    // Stdin is read on a time limit: a client that sends half a request and
    // keeps the channel open cannot hold the wrapper.
    let (mut input, request_read_by) = exec_wrapper::stdin_reader(&cfg);
    let launch = exec_wrapper::Launch {
        protected,
        launched_non_dumpable,
        started_by_sshd: exec_wrapper::login_shell_args(std::env::args_os())
            && exec_wrapper::started_by_sshd(&cfg),
        request_read_by: Some(request_read_by),
    };
    let stdout = std::io::stdout();
    if exec_wrapper::serve(&cfg, &mut input, stdout.as_raw_fd(), launch) {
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
