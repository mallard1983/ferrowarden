//! The core of `ferrowarden-exec`, the forced-command wrapper on every SSH
//! target (docs/ferrowarden-exec.md, docs/design/ssh-v0.5.0.md). Only the
//! `ferrowarden-exec` binary compiles this directory; the Ferrowarden server
//! does not.
//!
//! One run, in order: refuse a wrapper that was started readable or not by
//! `sshd`, refuse uid 0, read the request, check what it sets,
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
mod agent;
#[cfg(target_os = "linux")]
mod answer;
#[cfg(target_os = "linux")]
mod bind;
#[cfg(target_os = "linux")]
mod compose;
#[cfg(target_os = "linux")]
mod confine;
#[cfg(target_os = "linux")]
mod helper;
#[cfg(target_os = "linux")]
mod install;
#[cfg(target_os = "linux")]
mod protected;
#[cfg(target_os = "linux")]
mod reads;
#[cfg(target_os = "linux")]
mod root_read;
#[cfg(target_os = "linux")]
mod run;
#[cfg(target_os = "linux")]
mod runtime;
#[cfg(target_os = "linux")]
mod seccomp;
#[cfg(target_os = "linux")]
mod sockets;
#[cfg(target_os = "linux")]
mod state;
#[cfg(target_os = "linux")]
mod store_names;
#[cfg(target_os = "linux")]
mod sweep;
#[cfg(target_os = "linux")]
mod sys;
#[cfg(test)]
mod tests;
#[cfg(target_os = "linux")]
mod unix_http;

#[cfg(target_os = "linux")]
pub use linux::{
    launched_non_dumpable, login_shell_args, protect_process, serve, started_by_sshd, stdin_reader,
    Config, Launch,
};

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
const MSG_STARTED_READABLE: &str = "the wrapper was started readable by its user: install it owned by root with mode 0711, and keep fs.suid_dumpable at 0 or 2";
#[cfg(target_os = "linux")]
const MSG_NOT_LOGIN_SHELL: &str =
    "the wrapper is not the user's login shell: sshd must start it directly";
#[cfg(target_os = "linux")]
const MSG_SYSTEM_RC: &str = "the host has /etc/ssh/sshrc: sshd runs it as the run user, with the session's channel open, before the wrapper; remove it";
#[cfg(target_os = "linux")]
const MSG_BUSY: &str = "another run of this user is in progress";
#[cfg(target_os = "linux")]
const MSG_UNSETTLED: &str = "processes of an earlier run are still alive";
#[cfg(target_os = "linux")]
const MSG_USER_MANAGER: &str = "the run user has a systemd user manager: exclude the account from pam_systemd and do not enable linger for it";
#[cfg(target_os = "linux")]
const MSG_INSTALL_UNAVAILABLE: &str = "the host's installer did not answer: it is not installed, sudo does not allow it for this user, it took too long, or it said something it should not";
#[cfg(target_os = "linux")]
const MSG_COMPOSE_UNAVAILABLE: &str = "the host's compose helper did not answer: it is not installed, sudo does not allow it for this user, it took too long, or it said something it should not";
#[cfg(target_os = "linux")]
const MSG_READ_UNAVAILABLE: &str = "the host's ferrowarden-read did not answer: it is not installed, sudo does not allow it for this user, it took too long, or it said something it should not";
#[cfg(target_os = "linux")]
const MSG_NOT_FOUND: &str = "the program was not found";
#[cfg(target_os = "linux")]
const MSG_EXEC_FAILED: &str = "the program could not be started";
#[cfg(target_os = "linux")]
const MSG_CWD: &str = "the working directory is not available to the run user";
#[cfg(target_os = "linux")]
const MSG_CHECK_INCOMPLETE: &str =
    "ferrowarden-exec could not complete its checks of the host's container runtimes and protected paths";
#[cfg(target_os = "linux")]
const MSG_DAEMON_HOSTS: &str = "a container runtime on this host serves its API on more than a local unix socket: remove its tcp hosts";
#[cfg(target_os = "linux")]
const MSG_RUNTIME_READ: &str =
    "the run user of a read target can reach a container runtime: it must reach none";
#[cfg(target_os = "linux")]
const MSG_RUNTIME_UNLISTABLE: &str = "the run user can reach a container runtime whose containers ferrowarden-exec cannot list (containerd, CRI-O or BuildKit)";
#[cfg(target_os = "linux")]
const MSG_RUNTIME_PROTECTED: &str = "the run user can reach a container runtime that runs or holds a protected container or volume (Ferrowarden, its vault, or their data)";
#[cfg(target_os = "linux")]
const MSG_RUNTIME_PROTECTED_HOST: &str = "the run user can reach a container runtime other than its own rootless one, on a target that has protected paths or a host that has the installer";
#[cfg(target_os = "linux")]
const MSG_PROTECTED_OPEN: &str = "the run user can open a protected path: make it owned by another user, mode 0600 (or 0640 with a group the run user is not in)";
#[cfg(target_os = "linux")]
const MSG_PROTECTED_OWNED: &str = "the run user owns a protected path, or a directory above one that it cannot search now: an owner can change the mode, so make it owned by another user";
#[cfg(target_os = "linux")]
const MSG_PROTECTED_ABOVE: &str = "the run user owns or can write to a directory above a protected path, and could rename the protected file out of its name: chown every directory above it to root, writable by root alone";
#[cfg(target_os = "linux")]
const MSG_CONFINE_KERNEL: &str = "the kernel does not give ferrowarden-exec the Landlock scopes every run needs (Linux 6.12 or later, with Landlock enabled)";
#[cfg(target_os = "linux")]
const MSG_CONFINE_INCOMPLETE: &str =
    "ferrowarden-exec could not build the confinement of a run on this host";
#[cfg(target_os = "linux")]
const MSG_READS_CHANGEABLE: &str = "the run user could change something this read rule reads or runs (it, or a directory above it, is owned by or writable by the run user, its groups or its subordinate IDs): make them root's and not writable by those, or run the command as a write";
#[cfg(target_os = "linux")]
const MSG_READS_INCOMPLETE: &str = "what this read rule reads or runs could not be checked (a path missing or unreadable, or too many entries), so it cannot be run as a read";
// Said when the child could not apply a ruleset the wrapper had built: a
// kernel that took the ruleset and then refused it. The run was not started.
#[cfg(target_os = "linux")]
const MSG_CONFINE_FAILED: &str = "the program could not be confined, so it was not started";
#[cfg(target_os = "linux")]
const MSG_RUN_DIR: &str =
    "the host is not prepared for ferrowarden-exec: the run's private directory could not be made";
#[cfg(target_os = "linux")]
const MSG_BIND_FILE_CHANGED: &str = "the bind file is not the approved one (changed, missing, not a regular file, or larger than 256 MiB): nothing ran";
#[cfg(target_os = "linux")]
const MSG_BIND_FILE_ARGV: &str = "the main command does not name the bind file's path as an argument (alone, or after the first `=` of one), or names it as the program";
#[cfg(target_os = "linux")]
const MSG_GIT_KEY: &str = "the git key could not be loaded into a private ssh-agent (ssh-agent or ssh-add missing or failing, or the key unreadable): nothing ran";
#[cfg(target_os = "linux")]
const MSG_GIT_KEY_TIME: &str = "the run's time ran out while the git key was being loaded into a private ssh-agent: nothing ran";
#[cfg(target_os = "linux")]
const MSG_PROTECTED_SUBIDS: &str = "a protected path can be read through the run user's rootless containers: it, or a directory above it, is owned by or grants access to one of the run user's subordinate IDs";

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
    use super::{
        agent, bind, compose, confine, install, names, protected, reads, root_read, run, runtime,
        sweep, sys, Refusal,
    };
    use super::{
        MSG_BAD_REQUEST, MSG_BIND_FILE_ARGV, MSG_BIND_FILE_CHANGED, MSG_BUSY, MSG_CHECK_INCOMPLETE,
        MSG_COMPOSE_UNAVAILABLE, MSG_CONFINE_INCOMPLETE, MSG_CONFINE_KERNEL, MSG_DAEMON_HOSTS,
        MSG_GIT_KEY, MSG_GIT_KEY_TIME, MSG_INSTALL_UNAVAILABLE, MSG_NOT_FOUND, MSG_NOT_LOGIN_SHELL,
        MSG_NOT_PREPARED, MSG_NOT_PROTECTED, MSG_PROTECTED_ABOVE, MSG_PROTECTED_OPEN,
        MSG_PROTECTED_OWNED, MSG_PROTECTED_SUBIDS, MSG_READS_CHANGEABLE, MSG_READS_INCOMPLETE,
        MSG_READ_UNAVAILABLE, MSG_RUNTIME_PROTECTED, MSG_RUNTIME_PROTECTED_HOST, MSG_RUNTIME_READ,
        MSG_RUNTIME_UNLISTABLE, MSG_RUN_DIR, MSG_STARTED_READABLE, MSG_SYSTEM_RC, MSG_UID0,
        MSG_UNSETTLED, MSG_USER_MANAGER,
    };
    use crate::frame::{
        Compose, ExitStatus, ReasonCode, Request, RequestLimits, ResponseFrame, ResponseWriter,
        RootRead, TargetKind, COMPOSE_RECHECK, DEFAULT_OUTPUT_CEILING,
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
    /// The time allowed to read the request, in all. A client that sends part
    /// of it and keeps the channel open is refused `bad_request` at the limit.
    pub const REQUEST_READ_LIMIT: Duration = Duration::from_secs(30);
    /// Between SIGTERM and SIGKILL, and the time allowed to write the last
    /// frames of a run.
    pub const GRACE: Duration = Duration::from_secs(10);
    /// The longest the runtime checks may take: finding the sockets, and
    /// listing a runtime's containers and volumes (each runtime has this
    /// much). A runtime that does not answer in it refuses the run.
    pub const RUNTIME_TIMEOUT: Duration = Duration::from_secs(10);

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
        /// Where the check for a systemd user manager reads `/proc`: the same
        /// `/proc` in the binary. Tests point it at an empty or made-up one,
        /// because the host that runs them (a CI runner, a desktop session)
        /// may well have a user manager for the user that runs them, and the
        /// sweep's `proc_root` must stay the real one for the run tests.
        pub manager_proc_root: PathBuf,
        /// The system `sshrc` of `sshd` (`/etc/ssh/sshrc`), which must not
        /// exist. Tests point it at a path of their own.
        pub system_rc: PathBuf,
        /// Stdout plus stderr, in bytes, before the run is cut off.
        pub output_ceiling: u64,
        /// For tests only: when set, the sweep touches only processes whose
        /// environment holds exactly this `NAME=value` entry, so a test can
        /// never kill another process of the user running the tests. The
        /// binary has no such field.
        #[cfg(test)]
        pub sweep_scope: Option<Vec<u8>>,
        /// The time allowed to read the request from stdin (see
        /// [`stdin_reader`]). Tests set a short one.
        pub request_read_limit: Duration,
        /// The sockets of container runtimes to try. `None`: the fixed list
        /// for the run user ([`runtime::candidates`]). Tests give their own,
        /// so a runtime on the machine running them does not refuse them.
        pub runtime_sockets: Option<Vec<PathBuf>>,
        /// The table of listening unix sockets (`/proc/net/unix`), searched
        /// for runtime sockets in places the fixed list does not name.
        pub net_unix: PathBuf,
        /// Where the daemon check looks for a running `dockerd` or `podman
        /// system service` (`/proc`).
        pub daemon_proc_root: PathBuf,
        /// Docker's daemon configuration (`/etc/docker/daemon.json`).
        pub daemon_json: PathBuf,
        /// How to ask systemd about the sockets it holds for the runtimes.
        pub systemd: runtime::Systemd,
        /// `/etc/subuid` and `/etc/subgid`: the IDs the run user's rootless
        /// containers act as.
        pub subuid: PathBuf,
        pub subgid: PathBuf,
        /// See [`RUNTIME_TIMEOUT`].
        pub runtime_timeout: Duration,
        /// The programs of a run with a git key: a private agent, and the
        /// tool that loads the key into it (`/usr/bin/ssh-agent`,
        /// `/usr/bin/ssh-add`). Fixed paths, like every other one.
        pub ssh_agent: PathBuf,
        pub ssh_add: PathBuf,
        /// What an install request runs: `sudo -n <installer>` with no other
        /// argument (`/usr/bin/sudo`, `/usr/local/sbin/ferrowarden-install`).
        pub sudo: PathBuf,
        pub installer: PathBuf,
        /// What a compose request runs: `sudo -n <compose_helper> ...`
        /// (`/usr/local/sbin/ferrowarden-compose`), through the same `sudo`.
        pub compose_helper: PathBuf,
        /// What a root read runs: `sudo -n <read_helper>` with no other
        /// argument (`/usr/local/sbin/ferrowarden-read`), through the same
        /// `sudo`.
        pub read_helper: PathBuf,
        /// How long a call of a root helper that timed out waits for
        /// `sudo` (and so the helper) to exit after SIGTERM, before SIGKILL
        /// ([`install::END_WAIT`]).
        pub install_wait: Duration,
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
                manager_proc_root: PathBuf::from("/proc"),
                system_rc: PathBuf::from("/etc/ssh/sshrc"),
                output_ceiling: DEFAULT_OUTPUT_CEILING,
                #[cfg(test)]
                sweep_scope: None,
                request_read_limit: REQUEST_READ_LIMIT,
                runtime_sockets: None,
                net_unix: PathBuf::from("/proc/net/unix"),
                daemon_proc_root: PathBuf::from("/proc"),
                daemon_json: PathBuf::from("/etc/docker/daemon.json"),
                systemd: runtime::Systemd::host(RUNTIME_TIMEOUT),
                subuid: PathBuf::from("/etc/subuid"),
                subgid: PathBuf::from("/etc/subgid"),
                runtime_timeout: RUNTIME_TIMEOUT,
                ssh_agent: PathBuf::from("/usr/bin/ssh-agent"),
                ssh_add: PathBuf::from("/usr/bin/ssh-add"),
                sudo: PathBuf::from(install::SUDO),
                installer: PathBuf::from(install::INSTALLER),
                compose_helper: PathBuf::from(compose::HELPER),
                read_helper: PathBuf::from(root_read::HELPER),
                install_wait: install::END_WAIT,
            }
        }
    }

    /// Whether a runtime other than the run user's own rootless one refuses
    /// the run: it reaches every file as root, so it is refused on a target
    /// with protected paths, and on a host with the installer, where a file
    /// written after the run's list was made would not be in it.
    pub(super) fn root_runtime_refused(
        has_protected: bool,
        takes_writes: bool,
        root_runtime: bool,
    ) -> bool {
        root_runtime && (has_protected || takes_writes)
    }

    /// Whether nothing is at `path`, a dangling link included (`sshd` would
    /// try to run it). An error other than "not there" counts as present.
    pub(super) fn system_rc_absent(path: &Path) -> bool {
        matches!(
            std::fs::symlink_metadata(path),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound
        )
    }

    /// Stdin as the request's source: a read that waits no longer than
    /// `cfg.request_read_limit` in all, then fails (the request is refused
    /// `bad_request`, as an unreadable one is), and the time the limit ends,
    /// for [`Launch::request_read_by`].
    pub fn stdin_reader(cfg: &Config) -> (impl Read, Instant) {
        let reader = sys::FdReader::new(libc::STDIN_FILENO, cfg.request_read_limit);
        let by = reader.limit_at();
        (reader, by)
    }

    /// What `main` found out before the request is read, and `serve` refuses
    /// the request for, once the writer exists, in this order.
    #[derive(Clone, Copy, Debug)]
    pub struct Launch {
        /// What [`protect_process`] returned.
        pub protected: bool,
        /// What [`launched_non_dumpable`] returned.
        pub launched_non_dumpable: bool,
        /// What [`started_by_sshd`] returned.
        pub started_by_sshd: bool,
        /// When the whole request must have been read: the limit [`stdin_reader`]
        /// gave the reader. The reader refuses to wait or read past it; this is
        /// checked once more when the request is complete, so a request whose
        /// last bytes came late is refused. `None`: no limit (an input that
        /// cannot stall, as the tests' in-memory requests).
        pub request_read_by: Option<Instant>,
    }

    /// Whether this process was non-dumpable when it started, before anything
    /// of its own changed it: `PR_GET_DUMPABLE` is not 1 (`SUID_DUMP_USER`).
    /// `execve` of a file the caller cannot read makes the process
    /// non-dumpable (`fs.suid_dumpable` 0, or 2: readable by root only), so
    /// that is what an installed wrapper (owned by root, mode 0711) is. A
    /// process that is dumpable from the start could be opened through
    /// `/proc/PID/fd`, `environ` or `exe` by any process of its user before
    /// its first statement ran (`fs.suid_dumpable` 1 gives that for any
    /// file). `main` calls this as its first statement, before
    /// [`protect_process`]. A call that fails is "no".
    pub fn launched_non_dumpable() -> bool {
        sys::dumpable().is_some_and(|d| d != 1)
    }

    /// Makes this process non-dumpable (`PR_SET_DUMPABLE` 0): a process of the
    /// same user can then neither `ptrace` it nor open its `/proc/PID/mem`,
    /// `environ`, `fd` or `exe` afterwards. `main` calls it right after
    /// [`launched_non_dumpable`] and hands the result to [`serve`], which
    /// refuses the request once the writer exists. It keeps the wrapper
    /// non-dumpable whatever the kernel decided at `execve`. False: the host
    /// does not let the wrapper do it.
    pub fn protect_process() -> bool {
        sys::set_undumpable().is_ok()
    }

    /// Whether this process's parent is a session root (see `sweep.rs`): a
    /// process of the run user whose parent is a root `sshd*`. The wrapper is
    /// the run user's login shell, so `sshd` starts it directly, and its
    /// parent is the session process. A shell between them makes the parent
    /// something else. This checks the installation. It is not a security
    /// boundary: a leftover could pass it only by being the wrapper's parent,
    /// and then it already holds the wrapper's stdin, where no Ferrowarden
    /// request goes. Anything that cannot be read is "no".
    pub fn started_by_sshd(cfg: &Config) -> bool {
        sweep::parent_is_session_root(cfg, sys::getuid(), std::process::id())
    }

    /// Whether the arguments are the ones `sshd` gives a login shell for a
    /// command: a name, `-c`, and the command, exactly. A shell that `exec`s
    /// the wrapper as its last command (`bash -c ferrowarden-exec` does) runs
    /// it as the same process, with the session process as its parent, so
    /// [`started_by_sshd`] cannot see it; it passes the forced command's own
    /// words instead, `ferrowarden-exec` alone, and that is refused here. Only
    /// the shape is looked at: the command string itself is not read.
    pub fn login_shell_args<I: IntoIterator<Item = std::ffi::OsString>>(args: I) -> bool {
        let args: Vec<_> = args.into_iter().collect();
        args.len() == 3 && args[1] == "-c"
    }

    /// Whether this identity may run anything. Root, as the real or the
    /// effective user, may not: a target never logs in as root.
    pub fn identity_refusal(uid: u32, euid: u32) -> Option<Refusal> {
        (uid == 0 || euid == 0).then(|| Refusal::new(ReasonCode::Uid0, MSG_UID0))
    }

    /// The names the run's private directory decides: the wrapper sets them
    /// (`HOME` only for a read run), so a request may carry none. Ferrowarden's
    /// profiles refuse them as well; this is the wrapper's own check.
    const RUN_DIR_NAMES: [&[u8]; 3] = [b"HOME", b"TMPDIR", b"TF_DATA_DIR"];

    /// What a request may not do, beyond what the wire format already checks:
    /// set a name the wrapper owns or refuses, set a name twice, name a
    /// working directory that is not absolute, or send a protected path
    /// pattern that the target could not have stored. Gives the patterns.
    pub fn check_request(request: &Request) -> Result<Vec<protected::Pattern>, Refusal> {
        let bad = || Refusal::new(ReasonCode::BadRequest, MSG_BAD_REQUEST);
        let mut seen: Vec<&[u8]> = Vec::with_capacity(request.env.len());
        for var in &request.env {
            if names::is_refused_name(&var.name)
                || RUN_DIR_NAMES
                    .iter()
                    .any(|n| var.name.eq_ignore_ascii_case(n))
                || seen.contains(&var.name.as_slice())
            {
                return Err(bad());
            }
            seen.push(&var.name);
        }
        if let Some(cwd) = &request.cwd {
            if cwd.first() != Some(&b'/') {
                return Err(bad());
            }
        }
        request
            .protected
            .iter()
            .map(|p| protected::parse(p))
            .collect::<Option<Vec<_>>>()
            .ok_or_else(bad)
    }

    /// The host checks of the hard gate (docs/design/ssh-v0.5.0.md, "The hard
    /// gate" and "Protected paths"), before every run, as the run user and
    /// holding its lock. Anything that cannot be completed refuses the run.
    ///
    /// 1. No container runtime on the host serves its API beyond a local unix
    ///    socket: a TCP endpoint is a runtime the socket checks cannot see.
    /// 2. The runtimes the run user can reach. A read target's user may reach
    ///    none: a container writes files outside the run's confinement. A
    ///    runtime that runs or holds a protected container or volume refuses
    ///    every run, and one whose containers cannot be listed too.
    /// 3. On a target with protected paths, a runtime run by root or another
    ///    user is root on the host, and could mount any of them: refused. The
    ///    run user's own rootless runtime is allowed if none of its
    ///    subordinate IDs can read them. And the run user itself must not be
    ///    able to open any path a pattern matches, now or after changing the
    ///    mode of one it owns.
    pub(super) fn host_checks(
        cfg: &Config,
        request: &Request,
        patterns: &[protected::Pattern],
        uid: u32,
        account: &sys::Account,
        gone: &dyn Fn() -> bool,
    ) -> Result<(), Refusal> {
        let refuse = |m| Refusal::new(ReasonCode::HostNotPrepared, m);
        let incomplete = || refuse(MSG_CHECK_INCOMPLETE);
        let daemons_local = || {
            if runtime::daemons_local_only(
                &cfg.daemon_proc_root,
                &cfg.daemon_json,
                &cfg.systemd,
                gone,
            )
            .map_err(|_| incomplete())?
            {
                Ok(())
            } else {
                Err(refuse(MSG_DAEMON_HOSTS))
            }
        };

        daemons_local()?;

        let candidates = match &cfg.runtime_sockets {
            Some(list) => list.clone(),
            None => runtime::candidates(uid),
        };
        let runtimes = runtime::reachable(uid, &candidates, &cfg.net_unix, cfg.runtime_timeout)
            .map_err(|_| incomplete())?;
        if request.kind == TargetKind::Read && !runtimes.is_empty() {
            return Err(refuse(MSG_RUNTIME_READ));
        }
        for rt in &runtimes {
            if matches!(rt.api, runtime::Api::Unlistable) {
                return Err(refuse(MSG_RUNTIME_UNLISTABLE));
            }
            if runtime::holds_protected(rt, cfg.runtime_timeout).map_err(|_| incomplete())? {
                return Err(Refusal::new(
                    ReasonCode::ProtectedContainer,
                    MSG_RUNTIME_PROTECTED,
                ));
            }
        }
        // Connecting to a runtime socket that systemd holds starts the
        // daemon behind it, whose command line was not there to judge
        // before. Each runtime has answered by now, so such a daemon runs:
        // judge the daemons again.
        if !runtimes.is_empty() {
            daemons_local()?;
        }

        // A host with the installer takes write-file: a file written there
        // after this run's protected list was made is not in the list, and a
        // root runtime would reach it whatever its mode. So on such a host a
        // root runtime is refused even with no protected path.
        let takes_writes = !system_rc_absent(&cfg.installer);
        let root_runtime = runtimes
            .iter()
            .any(|rt| matches!(rt.owner, runtime::Owner::Other));
        if root_runtime_refused(!patterns.is_empty(), takes_writes, root_runtime) {
            return Err(refuse(MSG_RUNTIME_PROTECTED_HOST));
        }
        if patterns.is_empty() {
            return Ok(());
        }
        let found = protected::expansion(patterns, Path::new("/")).map_err(|_| incomplete())?;
        let paths = found.paths;
        if protected::first_open(&paths)
            .map_err(|_| incomplete())?
            .is_some()
        {
            return Err(refuse(MSG_PROTECTED_OPEN));
        }
        let owns = |list: &[PathBuf]| protected::first_owned_by(list, uid).map(|i| i.is_some());
        if owns(&paths).map_err(|_| incomplete())?
            || owns(&found.blocked).map_err(|_| incomplete())?
        {
            return Err(refuse(MSG_PROTECTED_OWNED));
        }
        // Whether or not a runtime is reachable: a directory above a
        // protected path that the run user owns or can write lets it rename
        // the file out of its protected name, and a root read then shows it.
        let leading: Vec<PathBuf> = patterns
            .iter()
            .flat_map(|p| protected::leading_dirs(p, Path::new("/")))
            .collect();
        let mut found_all = paths.clone();
        found_all.extend(found.blocked.iter().cloned());
        if protected::movable_by(&found_all, &leading, uid).map_err(|_| incomplete())? {
            return Err(refuse(MSG_PROTECTED_ABOVE));
        }
        if !runtimes.is_empty() {
            // Only the run user's own rootless runtime is left: its
            // containers act as the run user's subordinate IDs.
            let groups =
                protected::groups_of(&account.name, account.gid).map_err(|_| incomplete())?;
            let ids = protected::ids(uid, &account.name, &groups, &cfg.subuid, &cfg.subgid)
                .map_err(|_| incomplete())?;
            // The directories the walk could not enter as the run user may
            // hold more matches: if the subordinate IDs can reach such a
            // directory, they may reach what is in it, which cannot be seen.
            if protected::first_reachable_by(&paths, &ids)
                .map_err(|_| incomplete())?
                .is_some()
                || protected::first_reachable_by(&found.blocked, &ids)
                    .map_err(|_| incomplete())?
                    .is_some()
            {
                return Err(refuse(MSG_PROTECTED_SUBIDS));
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
        /// The installer's own reason for refusing a file: the one refusal
        /// whose message is not fixed (it is a reason code of at most 64
        /// lowercase letters and underscores, checked by `install::run`).
        InstallRefused(String),
        /// The same for a root read: the helper's own reason, checked by
        /// `root_read::run`.
        ReadRefused(String),
    }

    impl From<Refusal> for Stop {
        fn from(r: Refusal) -> Self {
            Stop::Refused(r)
        }
    }

    /// Serves one request: reads it from `input`, runs it, and writes the
    /// response to `out_fd`. Returns true when the run happened and its end
    /// frame was written (the wrapper then exits 0), false otherwise.
    /// `launch` is what `main` found out before anything else; a check that
    /// failed is refused as soon as the writer exists.
    pub fn serve(cfg: &Config, input: &mut dyn Read, out_fd: RawFd, launch: Launch) -> bool {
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
            launch,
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
            Err(Stop::InstallRefused(reason)) => {
                let _ = writer.send(&ResponseFrame::Refused {
                    reason: ReasonCode::InstallRefused,
                    message: reason,
                });
                false
            }
            Err(Stop::ReadRefused(reason)) => {
                let _ = writer.send(&ResponseFrame::Refused {
                    reason: ReasonCode::ReadRefused,
                    message: reason,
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

    /// One call of the compose helper, under the run user's lock. It may
    /// last many minutes. The caller hanging up does not end it (see
    /// `helper::converse`), and the lock stays until the helper is gone.
    fn answer_compose(
        cfg: &Config,
        request: &Request,
        call: &Compose,
        out_fd: RawFd,
        writer: &mut ResponseWriter<sys::FdWriter>,
        deadline: &sys::Deadline,
    ) -> Result<ResponseFrame, Stop> {
        // The last look at the channel, as for a run.
        if sys::peer_gone(out_fd, Duration::ZERO) {
            return Err(Stop::ChannelClosed);
        }
        match compose::run(cfg, call, Duration::from_millis(request.timeout_ms)) {
            compose::Outcome::Answered { text, ok } => {
                // The answer is out within the grace, like a last frame: a
                // reader that does not read cannot hold the lock (the
                // deadline `serve` set for the end frame comes later).
                deadline.set(Some(Instant::now() + cfg.grace));
                if writer.send_output(false, &text).is_err() {
                    return Err(Stop::ChannelClosed);
                }
                Ok(ResponseFrame::End {
                    exit: ExitStatus::Code(if ok { 0 } else { 1 }),
                    timed_out: false,
                    ended_cleanly: true,
                    bind_file_sha384: None,
                    definition_sha384: None,
                    failed_prepare: None,
                })
            }
            compose::Outcome::Unavailable => {
                Err(Refusal::new(ReasonCode::ComposeUnavailable, MSG_COMPOSE_UNAVAILABLE).into())
            }
        }
    }

    /// One root read, under the run user's lock: the helper's answer, and
    /// the output of its command as it comes.
    fn answer_root_read(
        cfg: &Config,
        request: &Request,
        call: &RootRead,
        out_fd: RawFd,
        writer: &mut ResponseWriter<sys::FdWriter>,
        deadline: &sys::Deadline,
    ) -> Result<ResponseFrame, Stop> {
        // The last look at the channel, as for a run.
        if sys::peer_gone(out_fd, Duration::ZERO) {
            return Err(Stop::ChannelClosed);
        }
        let mut session = run::Session::new(writer, cfg.output_ceiling);
        let timeout = Duration::from_millis(request.timeout_ms);
        match root_read::run(cfg, call, timeout, out_fd, deadline, &mut session) {
            root_read::Outcome::Ran {
                definition,
                exit,
                timed_out,
                ended,
            } => Ok(ResponseFrame::End {
                exit,
                timed_out,
                ended_cleanly: ended,
                bind_file_sha384: None,
                definition_sha384: Some(definition),
                failed_prepare: None,
            }),
            root_read::Outcome::Refused(reason) => Err(Stop::ReadRefused(reason)),
            root_read::Outcome::Unavailable => {
                Err(Refusal::new(ReasonCode::ReadUnavailable, MSG_READ_UNAVAILABLE).into())
            }
            root_read::Outcome::ChannelClosed => Err(Stop::ChannelClosed),
        }
    }

    fn run_one(
        cfg: &Config,
        mut input: &mut dyn Read,
        out_fd: RawFd,
        launch: Launch,
        writer: &mut ResponseWriter<sys::FdWriter>,
        deadline: &sys::Deadline,
        held: &mut Option<state::UserState>,
    ) -> Result<ResponseFrame, Stop> {
        // Before a byte of the request is read: what `main` found out about
        // how this process was started. The request this process holds from
        // here on (the environment values the program will get, its stdin)
        // must not be readable by another process of the run user, an earlier
        // run's program, say: not through `ptrace` or `/proc/PID/*`, and not
        // through a handle opened before `main` ran. The closest refusal for a
        // host that cannot give that is `host_not_prepared`, each with a
        // message of its own.
        if !launch.launched_non_dumpable {
            return Err(Refusal::new(ReasonCode::HostNotPrepared, MSG_STARTED_READABLE).into());
        }
        if !launch.started_by_sshd {
            return Err(Refusal::new(ReasonCode::HostNotPrepared, MSG_NOT_LOGIN_SHELL).into());
        }
        if !launch.protected {
            return Err(Refusal::new(ReasonCode::HostNotPrepared, MSG_NOT_PROTECTED).into());
        }
        // `sshd` runs a system `sshrc` with `/bin/sh` as the run user, before
        // the login shell, and gives it the session's stdin and stdout. That
        // shell is dumpable, so while it runs, another process of the run
        // user (the program of a run in progress) can open its `fd/0` and
        // `fd/1` and keep them: the channel this process reads the request
        // from and writes its frames to. Being non-dumpable here cannot take
        // back a descriptor opened before. So there must be none, silent or
        // not; an answer other than "not there" is not taken as one.
        if !system_rc_absent(&cfg.system_rc) {
            return Err(Refusal::new(ReasonCode::HostNotPrepared, MSG_SYSTEM_RC).into());
        }
        let (uid, euid) = (sys::getuid(), sys::geteuid());
        if let Some(r) = identity_refusal(uid, euid) {
            return Err(r.into());
        }
        let request = crate::frame::read_request(&mut input, &RequestLimits::default())
            .map_err(|_| Refusal::new(ReasonCode::BadRequest, MSG_BAD_REQUEST))?;
        // The reader hands on every byte it read (a read that returns an
        // error has read nothing), so a read that ended past the limit can
        // complete a request: the limit is judged here, on the whole request.
        if launch
            .request_read_by
            .is_some_and(|by| Instant::now() >= by)
        {
            return Err(Refusal::new(ReasonCode::BadRequest, MSG_BAD_REQUEST).into());
        }
        let patterns = check_request(&request)?;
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

        // A recheck runs no program of the run user and can only take
        // containers away: none of the checks below, which are about what a
        // run could reach, may keep it from the helper. A path that has just
        // become protected and is still open to the run user, say, is
        // exactly what it is for.
        if let Some(call) = request
            .compose
            .as_ref()
            .filter(|c| c.action == COMPOSE_RECHECK)
        {
            return answer_compose(cfg, &request, call, out_fd, writer, deadline);
        }

        // A host where the run user has a systemd user manager is not
        // prepared: what the manager starts lives outside the run, and the
        // sweep could not tell it from a program posing as the manager. Under
        // the lock, and before anything is swept. A scan that cannot be
        // completed is treated like the sweep's own.
        match sweep::user_manager_present(cfg, uid) {
            Ok(false) => {}
            Ok(true) => {
                return Err(Refusal::new(ReasonCode::HostNotPrepared, MSG_USER_MANAGER).into())
            }
            Err(sweep::Incomplete) => {
                user.create_marker();
                return Err(Refusal::new(ReasonCode::Unsettled, MSG_UNSETTLED).into());
            }
        }

        // Sweep first, always: whether the last run recorded anything (a
        // marker, or even an end frame) is not to be trusted, so no run
        // starts while a leftover of the user can be alive. The marker only
        // reports what the sweep found.
        if !sweep::sweep(cfg, uid, std::process::id()) {
            user.create_marker();
            return Err(Refusal::new(ReasonCode::Unsettled, MSG_UNSETTLED).into());
        }
        user.remove_marker();

        // The hard gate's checks on the host, now that no leftover of the
        // user is alive to change what they look at.
        // The checks can take a while (systemd, the runtimes): a caller that
        // hangs up meanwhile stops the systemd scan, and is not answered.
        let gone = || sys::peer_gone(out_fd, Duration::ZERO);
        if let Err(refusal) = host_checks(cfg, &request, &patterns, uid, &account, &gone) {
            if gone() {
                return Err(Stop::ChannelClosed);
            }
            return Err(refusal.into());
        }

        // A file to install is written by the host's installer, under the
        // same lock and after the same checks: no program of the run user
        // runs, so there is nothing to confine, find or sweep after.
        if let Some(install) = &request.install {
            // The last look at the channel, as for a run.
            if sys::peer_gone(out_fd, Duration::ZERO) {
                return Err(Stop::ChannelClosed);
            }
            return match install::run(cfg, install, Duration::from_millis(request.timeout_ms)) {
                install::Outcome::Installed => Ok(ResponseFrame::End {
                    exit: ExitStatus::Code(0),
                    timed_out: false,
                    ended_cleanly: true,
                    bind_file_sha384: None,
                    definition_sha384: None,
                    failed_prepare: None,
                }),
                install::Outcome::Refused(reason) => Err(Stop::InstallRefused(reason)),
                install::Outcome::Unavailable => Err(Refusal::new(
                    ReasonCode::InstallUnavailable,
                    MSG_INSTALL_UNAVAILABLE,
                )
                .into()),
            };
        }

        // A call of the compose helper is the same: under the lock, after the
        // same checks, with nothing to confine or sweep.
        if let Some(call) = &request.compose {
            return answer_compose(cfg, &request, call, out_fd, writer, deadline);
        }

        // And so is a root read: what its command may reach is the helper's to
        // confine.
        if let Some(call) = &request.root_read {
            return answer_root_read(cfg, &request, call, out_fd, writer, deadline);
        }

        let read = request.kind == TargetKind::Read;
        // Every run is confined by Landlock (a read run's writes, and every
        // run's signals), and a host whose kernel cannot do that is refused
        // before anything is looked up or started.
        if confine::abi() < confine::ABI_MIN {
            return Err(
                Refusal::new(ReasonCode::ConfinementUnavailable, MSG_CONFINE_KERNEL).into(),
            );
        }
        // Every program is found before anything runs, so a command that is
        // not there refuses the run whole, not half way.
        let program = resolve_program(cfg, &request.argv[0])?;
        let prepare_programs = request
            .prepare
            .iter()
            .map(|p| resolve_program(cfg, &p.argv[0]))
            .collect::<Result<Vec<_>, _>>()?;
        // A read run must not run or read anything its own user could have
        // changed: the paths it reads, and every program it starts. Before
        // the private directory is made, so a refusal leaves nothing behind.
        if read {
            let cwd = request.cwd.as_deref().unwrap_or(&account.home);
            reads_check(
                cfg,
                &request,
                cwd,
                &program,
                &prepare_programs,
                uid,
                &account,
            )?;
        }
        //
        // The last look at the channel before anything runs: a caller that
        // went away while this run waited for the lock (the wait looks only
        // while the lock is busy, so a hangup just before the lock came free
        // is seen here) gets nothing started. A hangup after this point ends
        // the run the usual way; it cannot undo what the program has done.
        if sys::peer_gone(out_fd, Duration::ZERO) {
            return Err(Stop::ChannelClosed);
        }
        let run_dir = user
            .make_run_dir()
            .map_err(|_| Refusal::new(ReasonCode::HostNotPrepared, MSG_RUN_DIR))?;
        // The bind file's check, and the main command's arguments with its
        // path in place: still before anything runs, so a refusal says that
        // nothing did. The private directory made for it is removed again
        // (a leftover would be removed by the next run, but need not wait).
        let bound = match bind_files(&request, &run_dir) {
            Ok(bound) => bound,
            Err(refusal) => {
                let _ = user.remove_run_dir();
                return Err(refusal.into());
            }
        };
        let home = account.home.clone();
        let cwd = request.cwd.as_deref().unwrap_or(&home);
        // The run's time counts from here, starting the first program
        // included, and is one time for the `prepare` commands and the main
        // command together.
        let run_deadline = Instant::now() + Duration::from_millis(request.timeout_ms);
        let mut session = run::Session::new(writer, cfg.output_ceiling);
        let plan = Plan {
            request: &request,
            account: &account,
            uid,
            out_fd,
            run_dir: &run_dir,
            cwd,
            program: &program,
            prepare_programs: &prepare_programs,
            bound: &bound,
            read,
            run_deadline,
        };
        let executed = execute(cfg, &plan, deadline, &mut session);
        // The file the main command made, once the run is over and swept:
        // only a command that exited with 0 in time, after a run that ended
        // cleanly, has made one to vouch for. The wrapper writes the
        // destination, not the program: a read run is confined to its private
        // directory, and no process of the run user is alive now to change the
        // file between the hash and the rename. A failure gives no hash and
        // leaves the run as it ended.
        //
        // It is staged next to its destination first, and put in place only
        // once the private directory is gone and the run is known to have
        // ended cleanly: a run that did not replaces nothing.
        let staged = match (&executed, &bound.made) {
            (Ok(e), Some((produced, destination)))
                if e.outcome.exit == ExitStatus::Code(0)
                    && !e.outcome.timed_out
                    && e.clean
                    && e.failed_prepare.is_none() =>
            {
                bind::stage(produced, destination).ok()
            }
            _ => None,
        };
        // After the sweep that followed the last command: nothing of the run
        // is alive to use the directory. A directory that cannot be removed
        // is a run that did not end cleanly.
        let removed = user.remove_run_dir().is_ok();
        let executed = executed?;
        let clean = executed.clean && removed;
        // Dropped (and so removed) when the run did not end cleanly.
        let bind_file_sha384 = staged.filter(|_| clean).and_then(|s| s.commit().ok());
        if !clean {
            // Best effort, and not a gap when it fails: the next run sweeps
            // before it starts, marker or not.
            user.create_marker();
        }
        Ok(ResponseFrame::End {
            exit: executed.outcome.exit,
            timed_out: executed.outcome.timed_out,
            ended_cleanly: clean,
            bind_file_sha384,
            definition_sha384: None,
            failed_prepare: executed.failed_prepare,
        })
    }

    /// What the request's bind file fields come to, before anything runs.
    struct Bound {
        /// The main command's arguments: the request's, with the path of its
        /// bind file (or of the file it makes) replaced.
        argv: Vec<Vec<u8>>,
        /// For a `makes_bind_file`: the file the command writes, in the
        /// private directory, and the destination it is delivered to.
        made: Option<(PathBuf, Vec<u8>)>,
        /// For a `bind_file`: the copy and the hash it was approved with, to
        /// check again after the `prepare` commands.
        copy: Option<(PathBuf, [u8; crate::frame::SHA384_LEN])>,
    }

    /// Checks and copies the `bind_file`, or makes ready the directory of a
    /// `makes_bind_file`, and gives the main command's arguments. A file that
    /// is not the approved one is refused `bind_file_changed`; a command that
    /// does not name the path is a `bad_request`. Nothing of the request is
    /// repeated in either message.
    fn bind_files(request: &Request, run_dir: &Path) -> Result<Bound, Refusal> {
        let changed = || Refusal::new(ReasonCode::BindFileChanged, MSG_BIND_FILE_CHANGED);
        let no_arg = || Refusal::new(ReasonCode::BadRequest, MSG_BIND_FILE_ARGV);
        if let Some(file) = &request.bind_file {
            let copy =
                bind::copy_approved(run_dir, &file.path, &file.sha384).map_err(|_| changed())?;
            let argv = bind::substitute(&request.argv, &file.path, copy.as_os_str().as_bytes())
                .ok_or_else(no_arg)?;
            return Ok(Bound {
                argv,
                made: None,
                copy: Some((copy, file.sha384)),
            });
        }
        if let Some(destination) = &request.makes_bind_file {
            let produced = bind::make_out(run_dir, destination)
                .map_err(|_| Refusal::new(ReasonCode::HostNotPrepared, MSG_RUN_DIR))?;
            let argv =
                bind::substitute(&request.argv, destination, produced.as_os_str().as_bytes())
                    .ok_or_else(no_arg)?;
            return Ok(Bound {
                argv,
                made: Some((produced, destination.clone())),
                copy: None,
            });
        }
        Ok(Bound {
            argv: request.argv.clone(),
            made: None,
            copy: None,
        })
    }

    /// The `reads` check of a read run: nothing under `request.reads`, no
    /// program it starts, and no directory above either may be changeable
    /// by the run user's IDs (its uid, groups, and subordinate ranges, which
    /// its rootless containers act as). A check that cannot be completed is
    /// refused the same way: what it covers cannot be vouched for.
    fn reads_check(
        cfg: &Config,
        request: &Request,
        cwd: &[u8],
        program: &[u8],
        prepare_programs: &[Vec<u8>],
        uid: u32,
        account: &sys::Account,
    ) -> Result<(), Refusal> {
        // A program named with a relative path (`./bin/check`) is started
        // from the run's working directory, so that is where it is checked.
        let path = |b: &[u8]| {
            let p = PathBuf::from(std::ffi::OsStr::from_bytes(b));
            if p.is_absolute() {
                p
            } else {
                Path::new(std::ffi::OsStr::from_bytes(cwd)).join(p)
            }
        };
        let incomplete = || Refusal::new(ReasonCode::ReadsChangeable, MSG_READS_INCOMPLETE);
        let groups = protected::groups_of(&account.name, account.gid).map_err(|_| incomplete())?;
        let ids = protected::ids(uid, &account.name, &groups, &cfg.subuid, &cfg.subgid)
            .map_err(|_| incomplete())?;
        let roots: Vec<PathBuf> = request.reads.iter().map(|r| path(r)).collect();
        // The agent and `ssh-add` of a git key are programs of the run too:
        // they are not confined, so they must not be ones the run user could
        // have changed either.
        let agent_programs = request
            .git_key
            .is_some()
            .then(|| [&cfg.ssh_agent, &cfg.ssh_add].map(|p| p.as_os_str().as_bytes()));
        let programs: Vec<PathBuf> = std::iter::once(program)
            .chain(prepare_programs.iter().map(Vec::as_slice))
            .chain(agent_programs.into_iter().flatten())
            .map(path)
            .collect();
        match reads::first_changeable(&roots, &programs, &ids) {
            Ok(None) => Ok(()),
            Ok(Some(_)) => Err(Refusal::new(
                ReasonCode::ReadsChangeable,
                MSG_READS_CHANGEABLE,
            )),
            Err(reads::Incomplete) => Err(incomplete()),
        }
    }

    /// What `execute` needs to run the commands of one request.
    struct Plan<'a> {
        request: &'a Request,
        account: &'a sys::Account,
        uid: u32,
        out_fd: RawFd,
        run_dir: &'a Path,
        cwd: &'a [u8],
        program: &'a [u8],
        prepare_programs: &'a [Vec<u8>],
        /// The main command's arguments (with a bind file's path replaced;
        /// the request's own when there is none) and the bind file fields,
        /// as they came to before anything ran.
        bound: &'a Bound,
        /// The target is a read target: the run is confined and has its home
        /// in the private directory.
        read: bool,
        /// The one end of the run: the `prepare` commands and the main
        /// command share it.
        run_deadline: Instant,
    }

    /// How the commands of a run ended.
    struct Executed {
        /// The command the run ended with: the one that failed, or the main one.
        outcome: run::RunOutcome,
        /// Its sweep found nothing alive, and it was reaped.
        clean: bool,
        /// The index of the `prepare` command that ended the run.
        failed_prepare: Option<u8>,
    }

    /// The ruleset of the next command: a read run's, or a write run's (which
    /// ignores `no_connect`: a write run's commands may connect).
    fn ruleset_for(plan: &Plan, no_connect: bool) -> Result<confine::Ruleset, Refusal> {
        let built = if plan.read {
            confine::read_run(plan.run_dir, no_connect)
        } else {
            confine::write_run()
        };
        built.map_err(|e| match e {
            confine::Unavailable::Kernel => {
                Refusal::new(ReasonCode::ConfinementUnavailable, MSG_CONFINE_KERNEL)
            }
            confine::Unavailable::Incomplete => {
                Refusal::new(ReasonCode::ConfinementUnavailable, MSG_CONFINE_INCOMPLETE)
            }
        })
    }

    /// One command of a run: what to start and what is special to it.
    struct Step<'a> {
        argv: &'a [Vec<u8>],
        /// The resolved program.
        program: &'a [u8],
        /// The private agent's socket: the main command of a run with a git
        /// key only.
        ssh_auth_sock: Option<&'a Path>,
    }

    /// Starts one command and supervises it to its end.
    fn run_command(
        cfg: &Config,
        plan: &Plan,
        step: &Step,
        stdin: &[u8],
        confine: &confine::Ruleset,
        write_deadline: &sys::Deadline,
        session: &mut run::Session,
    ) -> Result<run::RunOutcome, Refusal> {
        let cmd = run::Command {
            env: &plan.request.env,
            argv: step.argv,
            program: step.program,
            cwd: plan.cwd,
            run_dir: plan.run_dir,
            private_home: plan.read,
            confine,
            ssh_auth_sock: step.ssh_auth_sock,
        };
        Ok(
            match run::spawn(cfg, plan.account, &cmd, plan.out_fd, plan.run_deadline)? {
                run::Spawned::Started(child) => run::supervise(
                    cfg,
                    child,
                    stdin,
                    plan.run_deadline,
                    plan.out_fd,
                    write_deadline,
                    session,
                ),
                run::Spawned::Aborted(outcome) => outcome,
            },
        )
    }

    /// Runs the `prepare` commands in order and then the main command, each
    /// followed by a sweep. A `prepare` command that does not exit with 0, or
    /// that timed out, or whose sweep was not clean, ends the run there (the
    /// main command is never started), and so does a channel that closed or
    /// stalled while it ran. A refusal (a command that could not be started)
    /// is the run's refusal.
    fn execute(
        cfg: &Config,
        plan: &Plan,
        write_deadline: &sys::Deadline,
        session: &mut run::Session,
    ) -> Result<Executed, Refusal> {
        let swept = |outcome: &run::RunOutcome| {
            sweep::sweep(cfg, plan.uid, std::process::id()) && outcome.reaped
        };
        // Every ruleset is built before anything runs: a refusal says that
        // nothing ran, so none may come after the first command has. One
        // ruleset serves every command it fits (a child applies it, the
        // wrapper keeps it).
        let needs_closed = plan.read && plan.request.prepare.iter().any(|p| !p.may_connect);
        let closed = if needs_closed {
            Some(ruleset_for(plan, true)?)
        } else {
            None
        };
        let open = ruleset_for(plan, false)?;
        // A command that cannot be started once an earlier one has run ends
        // the run with the code a shell gives a command it cannot run (127),
        // rather than a refusal: something did run.
        let not_started = || run::RunOutcome {
            exit: ExitStatus::Code(127),
            timed_out: false,
            reaped: true,
        };
        let mut started_any = false;
        for (i, prepare) in plan.request.prepare.iter().enumerate() {
            let index = Some(u8::try_from(i).unwrap_or(u8::MAX));
            // A prepare command has no stdin, and may connect only if the
            // request says so.
            let confine = match &closed {
                Some(closed) if !prepare.may_connect => closed,
                _ => &open,
            };
            let outcome = match run_command(
                cfg,
                plan,
                &Step {
                    argv: &prepare.argv,
                    program: &plan.prepare_programs[i],
                    ssh_auth_sock: None,
                },
                &[],
                confine,
                write_deadline,
                session,
            ) {
                Ok(o) => o,
                Err(refusal) if !started_any => return Err(refusal),
                Err(_) => {
                    let clean = sweep::sweep(cfg, plan.uid, std::process::id());
                    return Ok(Executed {
                        outcome: not_started(),
                        clean,
                        failed_prepare: index,
                    });
                }
            };
            started_any = true;
            let clean = swept(&outcome);
            let succeeded = outcome.exit == ExitStatus::Code(0)
                && !outcome.timed_out
                && clean
                && !session.stalled_or_closed();
            if !succeeded {
                return Ok(Executed {
                    outcome,
                    clean,
                    failed_prepare: index,
                });
            }
            // The sweep takes time of its own, and a channel can close while
            // it runs: the next command is started only with time left and
            // someone to answer. (A child execs as soon as it is forked, so
            // the start would be too late to look.)
            let expired = Instant::now() >= plan.run_deadline;
            if expired || sys::peer_gone(plan.out_fd, Duration::ZERO) {
                return Ok(Executed {
                    outcome: run::RunOutcome {
                        timed_out: expired,
                        ..outcome
                    },
                    clean,
                    failed_prepare: index,
                });
            }
        }
        // The `prepare` commands ran as the run user in the same private
        // directory: what the main command is given there is made sure of
        // again. The approved copy must still hash to what was approved, and
        // the directory the main command writes its file in starts empty, so
        // that no `prepare` command can have left the file it delivers.
        if started_any {
            let copy_ok = plan
                .bound
                .copy
                .as_ref()
                .is_none_or(|(copy, sha)| bind::verify_copy(copy, sha).is_ok());
            let out_ok = plan.bound.made.as_ref().is_none_or(|(produced, _)| {
                produced
                    .parent()
                    .is_some_and(|dir| state::fresh_private_dir(dir).is_ok())
            });
            if !(copy_ok && out_ok) {
                let clean = sweep::sweep(cfg, plan.uid, std::process::id());
                return Ok(Executed {
                    outcome: not_started(),
                    clean,
                    failed_prepare: None,
                });
            }
        }
        // The git key's agent: started once everything that came before has
        // run, so that no `prepare` command (and nothing earlier) can reach it,
        // and ended again before the final sweep (below). A failure ends
        // whatever was started (`Agent::start`); the run is then a refusal if
        // nothing has run, and a 127 if something has.
        let agent = match &plan.request.git_key {
            None => None,
            Some(key) => match agent::Agent::start(cfg, plan.run_dir, key, plan.run_deadline) {
                Ok(agent) => Some(agent),
                // The run's time can run out while the key is loaded: that is
                // a timeout, not a key that cannot be used.
                Err(agent::Failed) if !started_any => {
                    let message = if Instant::now() >= plan.run_deadline {
                        MSG_GIT_KEY_TIME
                    } else {
                        MSG_GIT_KEY
                    };
                    return Err(Refusal::new(ReasonCode::GitKeyUnusable, message));
                }
                Err(agent::Failed) => {
                    let timed_out = Instant::now() >= plan.run_deadline;
                    let clean = sweep::sweep(cfg, plan.uid, std::process::id());
                    return Ok(Executed {
                        outcome: run::RunOutcome {
                            timed_out,
                            ..not_started()
                        },
                        clean,
                        failed_prepare: None,
                    });
                }
            },
        };
        let result = run_command(
            cfg,
            plan,
            &Step {
                argv: &plan.bound.argv,
                program: plan.program,
                ssh_auth_sock: agent.as_ref().map(agent::Agent::socket),
            },
            &plan.request.stdin,
            &open,
            write_deadline,
            session,
        );
        // Before any sweep, so that the sweep does not find it as a leftover
        // of the run. An agent that could not be reaped makes the run not
        // clean, as a program that could not be reaped does.
        let had_agent = agent.is_some();
        let agent_gone = agent.is_none_or(|a| a.stop(cfg));
        let outcome = match result {
            Ok(o) => o,
            Err(refusal) if !started_any && !had_agent => return Err(refusal),
            // Nothing of the request ran, but the agent did: swept as after
            // any run. The refusal stands when that leaves nothing behind;
            // otherwise the run did not end cleanly, and is marked so.
            Err(refusal) if !started_any => {
                let clean = sweep::sweep(cfg, plan.uid, std::process::id());
                if clean && agent_gone {
                    return Err(refusal);
                }
                return Ok(Executed {
                    outcome: not_started(),
                    clean: false,
                    failed_prepare: None,
                });
            }
            Err(_) => {
                let clean = sweep::sweep(cfg, plan.uid, std::process::id());
                return Ok(Executed {
                    outcome: not_started(),
                    clean: clean && agent_gone,
                    failed_prepare: None,
                });
            }
        };
        let clean = swept(&outcome) && agent_gone;
        Ok(Executed {
            outcome,
            clean,
            failed_prepare: None,
        })
    }
}
