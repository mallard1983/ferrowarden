//! The core of `ferrowarden-exec`, the forced-command wrapper on every SSH
//! target (docs/ferrowarden-exec.md, docs/design/ssh-v0.5.0.md). Only the
//! `ferrowarden-exec` binary compiles this directory; the Ferrowarden server
//! does not.
//!
//! One run, in order: refuse uid 0, read the request, check what it sets,
//! take the run user's lock, sweep (a run never starts while a leftover of
//! the user can be alive), find the program, start it, relay its output, end
//! it if it must end, sweep what it left, and say how it ended. Every refusal before the program starts is ONE
//! `refused` frame with a fixed reason and a fixed message: nothing of the
//! request (argv, environment, paths) is ever repeated back or logged.
//!
//! [`serve`] runs one request against a [`Config`]. `main` builds the
//! one fixed `Config` ([`Config::fixed`]); no environment variable and no
//! argument can change any of its paths, because the run user's own
//! processes can call the binary directly. Tests build their own.

pub mod names;

#[cfg(target_os = "linux")]
mod run;
#[cfg(target_os = "linux")]
mod state;
#[cfg(target_os = "linux")]
mod sweep;
#[cfg(target_os = "linux")]
mod sys;
#[cfg(test)]
mod tests;

#[cfg(target_os = "linux")]
pub use linux::{protect_process, serve, stdin_reader, Config};

/// A refusal: the reason Ferrowarden acts on and a fixed sentence.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct Refusal {
    reason: crate::frame::ReasonCode,
    message: &'static str,
}

#[cfg(target_os = "linux")]
impl Refusal {
    fn new(reason: crate::frame::ReasonCode, message: &'static str) -> Self {
        Self { reason, message }
    }
}

// The fixed messages. None holds request text.
#[cfg(target_os = "linux")]
const MSG_UID0: &str = "ferrowarden-exec does not run as root";
#[cfg(target_os = "linux")]
const MSG_BAD_REQUEST: &str =
    "the request is malformed, incomplete or over a limit, or sets an environment name the wrapper owns or refuses";
#[cfg(target_os = "linux")]
const MSG_NOT_PREPARED: &str = "the host is not prepared for ferrowarden-exec: its state directory is missing, or has the wrong owner or mode, or the run user has no account";
#[cfg(target_os = "linux")]
const MSG_NOT_PROTECTED: &str = "the host does not let ferrowarden-exec protect the request it holds from other processes of the run user";
#[cfg(target_os = "linux")]
const MSG_NO_YAMA: &str = "the host does not restrict ptrace between processes of one user: kernel.yama.ptrace_scope must be 1 or higher";
#[cfg(target_os = "linux")]
const MSG_BUSY: &str = "another run of this user is in progress";
#[cfg(target_os = "linux")]
const MSG_UNSETTLED: &str = "processes of an earlier run are still alive";
#[cfg(target_os = "linux")]
const MSG_NOT_FOUND: &str = "the program was not found";
#[cfg(target_os = "linux")]
const MSG_EXEC_FAILED: &str = "the program could not be started";
#[cfg(target_os = "linux")]
const MSG_CWD: &str = "the working directory is not available to the run user";

#[cfg(target_os = "linux")]
mod linux {
    use std::cell::Cell;
    use std::io::Read;
    use std::os::fd::RawFd;
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::rc::Rc;
    use std::time::{Duration, Instant};

    use super::state::{self, StateError};
    use super::{names, run, sweep, sys, Refusal};
    use super::{
        MSG_BAD_REQUEST, MSG_BUSY, MSG_NOT_FOUND, MSG_NOT_PREPARED, MSG_NOT_PROTECTED, MSG_NO_YAMA,
        MSG_UID0, MSG_UNSETTLED,
    };
    use crate::frame::{
        ReasonCode, Request, RequestLimits, ResponseFrame, ResponseWriter, DEFAULT_OUTPUT_CEILING,
    };

    /// Where the per-user state lives. Fixed in the binary.
    pub const STATE_DIR: &str = "/run/ferrowarden-exec";
    /// The only places a bare program name is looked up, and the `PATH` the
    /// run gets.
    pub const FIXED_PATH: [&str; 6] = [
        "/usr/local/sbin",
        "/usr/local/bin",
        "/usr/sbin",
        "/usr/bin",
        "/sbin",
        "/bin",
    ];
    /// Where the `systemd` that runs a user manager lives, by distribution.
    /// Fixed in the binary.
    pub const SYSTEMD_BINARIES: [&str; 2] = ["/usr/lib/systemd/systemd", "/lib/systemd/systemd"];
    /// Where the kernel's Yama setting is. Fixed in the binary.
    pub const YAMA_PTRACE_SCOPE: &str = "/proc/sys/kernel/yama/ptrace_scope";
    /// The time allowed to read the request, in all. A client that sends part
    /// of it and keeps the channel open is refused `bad_request` at the limit.
    pub const REQUEST_READ_LIMIT: Duration = Duration::from_secs(30);
    /// Between SIGTERM and SIGKILL, and the time allowed to write the last
    /// frames of a run.
    pub const GRACE: Duration = Duration::from_secs(10);

    /// Everything about the host that the wrapper reads from outside itself.
    #[derive(Clone)]
    pub struct Config {
        /// The state directory (root-owned; see `state.rs`).
        pub state_dir: PathBuf,
        /// Who must own `state_dir`: root, outside the tests.
        pub state_owner: u32,
        /// The `PATH` of the run and the only places a program is looked up.
        pub path_dirs: Vec<PathBuf>,
        /// SIGTERM to SIGKILL, and the limit for the last writes.
        pub grace: Duration,
        /// Where `/proc` is. Tests point it at a made-up one.
        pub proc_root: PathBuf,
        /// Stdout plus stderr, in bytes, before the run is cut off.
        pub output_ceiling: u64,
        /// For tests only: when set, the sweep touches only processes whose
        /// environment holds exactly this `NAME=value` entry, so a test can
        /// never kill another process of the user running the tests. `main`
        /// leaves it unset.
        pub sweep_scope: Option<Vec<u8>>,
        /// The `systemd` binaries whose user manager the sweep leaves alone.
        /// Only those that exist, are regular files and belong to
        /// `state_owner` are used. Tests name their own.
        pub systemd_binaries: Vec<PathBuf>,
        /// The file that holds `kernel.yama.ptrace_scope`. The wrapper runs
        /// only where it reads 1 or higher (see `ptrace_restricted`). Tests
        /// name their own.
        pub yama_ptrace_scope: PathBuf,
        /// The time allowed to read the request from stdin (see
        /// [`stdin_reader`]). Tests set a short one.
        pub request_read_limit: Duration,
    }

    impl Config {
        /// The configuration of the installed binary: constants only.
        pub fn fixed() -> Self {
            Config {
                state_dir: PathBuf::from(STATE_DIR),
                state_owner: 0,
                path_dirs: FIXED_PATH.iter().map(PathBuf::from).collect(),
                grace: GRACE,
                proc_root: PathBuf::from("/proc"),
                output_ceiling: DEFAULT_OUTPUT_CEILING,
                sweep_scope: None,
                systemd_binaries: SYSTEMD_BINARIES.iter().map(PathBuf::from).collect(),
                yama_ptrace_scope: PathBuf::from(YAMA_PTRACE_SCOPE),
                request_read_limit: REQUEST_READ_LIMIT,
            }
        }
    }

    /// Stdin as the request's source: a read that waits no longer than
    /// `cfg.request_read_limit` in all, then fails (the request is refused
    /// `bad_request`, as an unreadable one is).
    pub fn stdin_reader(cfg: &Config) -> impl Read {
        sys::FdReader::new(libc::STDIN_FILENO, cfg.request_read_limit)
    }

    /// Makes this process non-dumpable (`PR_SET_DUMPABLE` 0): a process of the
    /// same user can then neither `ptrace` it nor open its `/proc/PID/mem`,
    /// `environ`, `fd` or `exe` afterwards. `main` calls it as its first
    /// statement and hands the result to [`serve`], which refuses the request
    /// once the writer exists. False: the host does not let the wrapper do it.
    pub fn protect_process() -> bool {
        sys::set_undumpable().is_ok()
    }

    /// Whether Yama restricts `ptrace` and `/proc/PID/mem` to descendants
    /// (`kernel.yama.ptrace_scope` 1 or higher). Between `execve` and the
    /// wrapper's `prctl` another process of the run user could open the
    /// wrapper's `/proc/PID/mem`; with Yama at 1 it may only do that to its
    /// own descendants, and the program that is running is never an ancestor
    /// of a queued wrapper. A file that is missing, cannot be read or holds
    /// anything but a number of 1 or more is "no".
    pub fn ptrace_restricted(path: &Path) -> bool {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|t| t.trim().parse::<u32>().ok())
            .is_some_and(|scope| scope >= 1)
    }

    /// Whether this identity may run anything. Root, as the real or the
    /// effective user, may not: a target never logs in as root.
    pub fn identity_refusal(uid: u32, euid: u32) -> Option<Refusal> {
        (uid == 0 || euid == 0).then(|| Refusal::new(ReasonCode::Uid0, MSG_UID0))
    }

    /// What a request may not do, beyond what the wire format already checks:
    /// set a name the wrapper owns or refuses, set a name twice, or name a
    /// working directory that is not absolute.
    pub fn check_request(request: &Request) -> Result<(), Refusal> {
        let bad = || Refusal::new(ReasonCode::BadRequest, MSG_BAD_REQUEST);
        let mut seen: Vec<&[u8]> = Vec::with_capacity(request.env.len());
        for var in &request.env {
            if names::is_refused_name(&var.name) || seen.contains(&var.name.as_slice()) {
                return Err(bad());
            }
            seen.push(&var.name);
        }
        if let Some(cwd) = &request.cwd {
            if cwd.first() != Some(&b'/') {
                return Err(bad());
            }
        }
        Ok(())
    }

    /// The program to execute: argv[0] as is when it holds a `/`, otherwise
    /// the first executable regular file of that name in the fixed path.
    pub fn resolve_program(cfg: &Config, argv0: &[u8]) -> Result<Vec<u8>, Refusal> {
        if argv0.contains(&b'/') {
            return Ok(argv0.to_vec());
        }
        for dir in &cfg.path_dirs {
            let candidate = dir.join(std::ffi::OsStr::from_bytes(argv0));
            if is_executable_file(&candidate) {
                return Ok(candidate.as_os_str().as_bytes().to_vec());
            }
        }
        Err(Refusal::new(ReasonCode::ProgramNotFound, MSG_NOT_FOUND))
    }

    fn is_executable_file(path: &Path) -> bool {
        let Ok(meta) = std::fs::metadata(path) else {
            return false;
        };
        if !meta.is_file() {
            return false;
        }
        let Ok(c) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
            return false;
        };
        // SAFETY: access on a valid C string.
        unsafe { libc::access(c.as_ptr(), libc::X_OK) == 0 }
    }

    /// Why a run produced no end frame.
    enum Stop {
        Refused(Refusal),
        /// Ferrowarden hung up while the run waited for the lock.
        ChannelClosed,
    }

    impl From<Refusal> for Stop {
        fn from(r: Refusal) -> Self {
            Stop::Refused(r)
        }
    }

    /// Serves one request: reads it from `input`, runs it, and writes the
    /// response to `out_fd`. Returns true when the run happened and its end
    /// frame was written (the wrapper then exits 0), false otherwise.
    /// `protected` is what [`protect_process`] returned, called before
    /// anything else; false is refused as soon as the writer exists.
    pub fn serve(cfg: &Config, input: &mut dyn Read, out_fd: RawFd, protected: bool) -> bool {
        // A non-blocking channel, so a reader that stops reading cannot hold
        // the wrapper past the run's limit (`sys::FdWriter`).
        let _ = sys::set_nonblocking(out_fd);
        let deadline: sys::Deadline = Rc::new(Cell::new(None));
        let broken: sys::Broken = Rc::new(Cell::new(false));
        let mut writer =
            ResponseWriter::new(sys::FdWriter::new(out_fd, deadline.clone(), broken.clone()));
        // The run user's lock, held from the moment it is taken until the
        // end frame is out (see `run_one`): it is dropped last, when this
        // function returns and the wrapper exits.
        let mut held: Option<state::UserState> = None;
        let result = run_one(
            cfg,
            input,
            out_fd,
            protected,
            &mut writer,
            &deadline,
            &mut held,
        );
        // The last frame has the grace to get out, whatever the run did.
        deadline.set(Some(Instant::now() + cfg.grace));
        let ok = match result {
            // A stream with half a frame in it gets nothing more, not even
            // the end frame (the writer would refuse it as well).
            Ok(_) if broken.get() => false,
            Ok(end) => writer.send(&end).is_ok(),
            Err(Stop::Refused(r)) => {
                let _ = writer.send(&ResponseFrame::Refused {
                    reason: r.reason,
                    message: r.message.to_string(),
                });
                false
            }
            Err(Stop::ChannelClosed) => false,
        };
        // Only now may the next run of this user start: the sweep it makes
        // first must not find this wrapper between marking the user and
        // saying so, with the program's leftovers still below it.
        drop(held);
        ok
    }

    fn run_one(
        cfg: &Config,
        mut input: &mut dyn Read,
        out_fd: RawFd,
        protected: bool,
        writer: &mut ResponseWriter<sys::FdWriter>,
        deadline: &sys::Deadline,
        held: &mut Option<state::UserState>,
    ) -> Result<ResponseFrame, Stop> {
        // Before a byte of the request is read: `main` made this process
        // non-dumpable as its first statement (the request this process holds
        // from here on, the environment values the program will get and its
        // stdin, must not be readable through `ptrace` or `/proc/PID/mem` by
        // another process of the run user, an earlier run's program, say).
        // The closest refusal for a host that does not let it is
        // `host_not_prepared`.
        if !protected {
            return Err(Refusal::new(ReasonCode::HostNotPrepared, MSG_NOT_PROTECTED).into());
        }
        // The time between `execve` and that call is covered by the host: with
        // Yama's `ptrace_scope` at 1 or more, a process may open another's
        // `/proc/PID/mem` only if the other is its descendant.
        if !ptrace_restricted(&cfg.yama_ptrace_scope) {
            return Err(Refusal::new(ReasonCode::HostNotPrepared, MSG_NO_YAMA).into());
        }
        let (uid, euid) = (sys::getuid(), sys::geteuid());
        if let Some(r) = identity_refusal(uid, euid) {
            return Err(r.into());
        }
        let request = crate::frame::read_request(&mut input, &RequestLimits::default())
            .map_err(|_| Refusal::new(ReasonCode::BadRequest, MSG_BAD_REQUEST))?;
        check_request(&request)?;
        let not_prepared = || Refusal::new(ReasonCode::HostNotPrepared, MSG_NOT_PREPARED);
        let account = sys::account(uid).ok_or_else(not_prepared)?;

        // Kept in `held`, not in a local: it is released by `serve`, after the
        // end frame, and the lock is held for all of that.
        let user = held.insert(state::open(cfg, uid).map_err(|_| not_prepared())?);
        match user.lock(Duration::from_millis(request.timeout_ms), out_fd) {
            Ok(()) => {}
            Err(StateError::Busy) => {
                return Err(Refusal::new(ReasonCode::TargetBusy, MSG_BUSY).into())
            }
            Err(StateError::ChannelClosed) => return Err(Stop::ChannelClosed),
            Err(StateError::NotPrepared) => return Err(not_prepared().into()),
        }
        // From here until `serve` drops it, after the end frame, no other run
        // of this user runs.

        // Sweep first, always: whether the last run recorded anything (a
        // marker, or even an end frame) is not to be trusted, so no run
        // starts while a leftover of the user can be alive. The marker only
        // reports what the sweep found.
        if !sweep::sweep(cfg, uid, std::process::id()) {
            user.create_marker();
            return Err(Refusal::new(ReasonCode::Unsettled, MSG_UNSETTLED).into());
        }
        user.remove_marker();

        let program = resolve_program(cfg, &request.argv[0])?;
        let home = account.home.clone();
        let cwd = request.cwd.as_deref().unwrap_or(&home);
        // The run's time counts from here, starting the program included.
        let run_deadline = Instant::now() + Duration::from_millis(request.timeout_ms);
        let mut session = run::Session::new(writer, cfg.output_ceiling);
        let outcome =
            match run::spawn(cfg, &request, &account, &program, cwd, out_fd, run_deadline)? {
                run::Spawned::Started(child) => run::supervise(
                    cfg,
                    child,
                    &request.stdin,
                    run_deadline,
                    out_fd,
                    deadline,
                    &mut session,
                ),
                run::Spawned::Aborted(outcome) => outcome,
            };
        let clean = sweep::sweep(cfg, uid, std::process::id()) && outcome.reaped;
        if !clean {
            // Best effort, and not a gap when it fails: the next run sweeps
            // before it starts, marker or not.
            user.create_marker();
        }
        Ok(ResponseFrame::End {
            exit: outcome.exit,
            timed_out: outcome.timed_out,
            ended_cleanly: clean,
            bind_file_sha384: None,
        })
    }
}
