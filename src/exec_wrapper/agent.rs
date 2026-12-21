//! The private `ssh-agent` of a run with a git key (#98, part 2d).
//!
//! After the `prepare` commands and just before the main command, the wrapper
//! starts `ssh-agent -D -P '!*' -a <private dir>/agent.sock`, loads the key into it
//! with `ssh-add -q -` (the key goes down a pipe the wrapper writes: never
//! into a file, an argument, or the child's memory before `exec`), and gives
//! the main command `SSH_AUTH_SOCK`. When the main command has ended, the
//! agent's process group is ended and reaped before the final sweep, so the
//! sweep finds nothing of it.
//!
//! Neither program is confined by Landlock: they are not the run's program,
//! and the agent writes only its socket. Both have the filter of the run's
//! processes ([`super::seccomp`]): the agent does what the main command asks of
//! it. It is never asked to load a provider library: `-P` with a pattern that
//! matches no path ([`NO_PROVIDER`]) refuses every PKCS#11 and FIDO library a
//! process of the run names, which `ssh-pkcs11-helper` would otherwise load
//! outside the run's Landlock domain. Both are started the way the run's
//! programs are: a cleared environment (`PATH` and `HOME` only), a session of
//! their own (no controlling terminal to ask a passphrase on), no new
//! privileges, no descriptor but 0 to 2, and stdout and stderr to
//! `/dev/null`, so nothing they say, about the key least of all, is relayed or
//! logged.

use std::ffi::OsStr;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use super::run::{fixed_path, open_fds_above_2};
use super::seccomp;
use super::state::{fresh_private_dir, RUN_HOME};
use super::{sys, Config};

/// The directory of the agent's socket, in the private directory. It is made
/// afresh for the agent, after the `prepare` commands, so nothing one of them
/// left there (a link to another socket, a file in the way) is used.
const SOCKET_DIR: &str = "agent";
/// The agent's socket, in [`SOCKET_DIR`].
const SOCKET_FILE: &str = "agent.sock";
/// How long the agent has to start listening.
const SOCKET_WAIT: Duration = Duration::from_secs(5);
/// How long `ssh-add` has to load the key, writing it included.
const ADD_WAIT: Duration = Duration::from_secs(10);
/// How often the waits look.
const TICK: Duration = Duration::from_millis(10);
/// The agent's `-P`, the pattern-list of the provider libraries it may load:
/// `!*` refuses every path (OpenSSH 8.2 and later take `-P`).
const NO_PROVIDER: &str = "!*";

/// The agent's arguments: in the foreground, no provider library, listening
/// on `socket`.
pub(super) fn agent_args(socket: &Path) -> [&OsStr; 5] {
    [
        OsStr::new("-D"),
        OsStr::new("-P"),
        OsStr::new(NO_PROVIDER),
        OsStr::new("-a"),
        socket.as_os_str(),
    ]
}

/// The agent could not be started or the key could not be loaded. Says
/// nothing more: the caller's message is fixed.
#[derive(Debug)]
pub struct Failed;

/// A child that is ended when it is dropped, so that no path out of the run
/// (an early return, a panic) leaves it alive. It was started in a session of
/// its own, so its process group is its pid.
struct Proc {
    child: Child,
    /// It has been reaped: its pid may belong to something else now, so it is
    /// never signalled again.
    reaped: bool,
}

impl Proc {
    fn start(cmd: &mut Command) -> Result<Proc, Failed> {
        let child = cmd.spawn().map_err(|_| Failed)?;
        Ok(Proc {
            child,
            reaped: false,
        })
    }

    /// Whether it has exited (and then reaped it), without waiting.
    fn exited(&mut self) -> Option<ExitStatus> {
        match self.child.try_wait() {
            Ok(Some(status)) => {
                self.reaped = true;
                Some(status)
            }
            Ok(None) => None,
            // Not ours to wait on any more: taken as ended.
            Err(_) => {
                self.reaped = true;
                None
            }
        }
    }

    fn signal_group(&self, sig: libc::c_int) {
        let pid = self.child.id() as libc::pid_t;
        // SAFETY: a signal to our own child and its group. The child has not
        // been reaped (`reaped` is checked by the callers), so neither id can
        // belong to anything else. An ESRCH, for a group that does not exist
        // yet (the child has not called `setsid`), is fine: the second call
        // reaches the child itself.
        unsafe {
            libc::kill(-pid, sig);
            libc::kill(pid, sig);
        }
    }

    /// Waits up to `within` for it to be reaped. Whether it was.
    fn wait(&mut self, within: Duration) -> bool {
        let until = Instant::now() + within;
        loop {
            self.exited();
            if self.reaped {
                return true;
            }
            if Instant::now() >= until {
                return false;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Ends it and its group: SIGTERM, up to `term_wait` for it to go, then
    /// SIGKILL and up to `hard_wait` to reap it. False if it could not be
    /// reaped (a process the kernel will not let go).
    fn end(&mut self, term_wait: Duration, hard_wait: Duration) -> bool {
        if self.reaped {
            return true;
        }
        self.signal_group(libc::SIGTERM);
        if self.wait(term_wait) {
            return true;
        }
        self.signal_group(libc::SIGKILL);
        self.wait(hard_wait)
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        // Nothing is waited for: whatever is still alive is killed now.
        self.end(Duration::ZERO, Duration::from_secs(5));
    }
}

/// A command for `program` with the run's fixed environment, and the setup
/// the module comment lists.
fn command(cfg: &Config, program: &Path, run_dir: &Path, args: &[&OsStr]) -> Command {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .env_clear()
        .env("PATH", fixed_path(cfg))
        .env("HOME", run_dir.join(RUN_HOME))
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // Read and made before the fork: the child may not allocate.
    let inherited = open_fds_above_2();
    let filter = seccomp::filter();
    // SAFETY: the closure runs in the forked child before `exec`, and makes
    // only async-signal-safe calls (`setsid`, `prctl`, `fcntl`) on values
    // prepared above: no allocation, no locks.
    unsafe {
        cmd.pre_exec(move || {
            libc::setsid();
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1 as libc::c_ulong, 0, 0, 0) != 0
                || !seccomp::apply_in_child(&filter)
            {
                return Err(std::io::Error::last_os_error());
            }
            // What the wrapper inherited (sshd's descriptors, say) must not
            // reach the program. They are marked close-on-exec rather than
            // closed: a number in the list that has since been reused by
            // `std`'s own pipe for this child is then still right.
            for &fd in &inherited {
                libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
            }
            Ok(())
        });
    }
    cmd
}

/// A running private `ssh-agent` with the git key loaded.
pub struct Agent {
    proc: Proc,
    socket: PathBuf,
}

impl Agent {
    /// Starts the agent in `run_dir` and loads `key` into it, giving up at
    /// `deadline` (the run's) if that comes before its own waits run out: the
    /// agent's time is the run's time. On a failure everything that was
    /// started has been ended already.
    pub fn start(
        cfg: &Config,
        run_dir: &Path,
        key: &[u8],
        deadline: Instant,
    ) -> Result<Agent, Failed> {
        let dir = run_dir.join(SOCKET_DIR);
        fresh_private_dir(&dir).map_err(|_| Failed)?;
        let socket = dir.join(SOCKET_FILE);
        let mut cmd = command(cfg, &cfg.ssh_agent, run_dir, &agent_args(&socket));
        cmd.stdin(Stdio::null());
        let mut agent = Agent {
            proc: Proc::start(&mut cmd)?,
            socket,
        };
        agent.wait_listening(deadline)?;
        agent.load(cfg, run_dir, key, deadline)?;
        Ok(agent)
    }

    /// The socket the main command is given in `SSH_AUTH_SOCK`.
    pub fn socket(&self) -> &Path {
        &self.socket
    }

    /// Ends the agent and reaps it. False if it could not be reaped.
    pub fn stop(mut self, cfg: &Config) -> bool {
        self.proc.end(cfg.grace, cfg.grace)
    }

    /// Waits until the socket accepts a connection, the agent exits (it
    /// failed), or the time is up.
    fn wait_listening(&mut self, deadline: Instant) -> Result<(), Failed> {
        let until = (Instant::now() + SOCKET_WAIT).min(deadline);
        loop {
            if UnixStream::connect(&self.socket).is_ok() {
                return Ok(());
            }
            if self.proc.exited().is_some() || self.proc.reaped || Instant::now() >= until {
                return Err(Failed);
            }
            std::thread::sleep(TICK);
        }
    }

    /// `ssh-add -q -` with the key on its stdin. It must exit 0 in time.
    fn load(
        &self,
        cfg: &Config,
        run_dir: &Path,
        key: &[u8],
        deadline: Instant,
    ) -> Result<(), Failed> {
        let until = (Instant::now() + ADD_WAIT).min(deadline);
        let mut cmd = command(
            cfg,
            &cfg.ssh_add,
            run_dir,
            &[OsStr::new("-q"), OsStr::new("-")],
        );
        cmd.env("SSH_AUTH_SOCK", &self.socket).stdin(Stdio::piped());
        let mut add = Proc::start(&mut cmd)?;
        let stdin = add.child.stdin.take().ok_or(Failed)?;
        // Closed when `feed` returns: ssh-add reads to the end of the key.
        feed(OwnedFd::from(stdin), key, until)?;
        loop {
            // The time is looked at first: a load that ends after it is not
            // taken, so the main command never starts later than it may.
            let late = Instant::now() >= until;
            if let Some(status) = add.exited() {
                return if status.success() && !late {
                    Ok(())
                } else {
                    Err(Failed)
                };
            }
            if add.reaped || late {
                return Err(Failed);
            }
            std::thread::sleep(TICK);
        }
    }
}

/// Writes `data` to a pipe without ever waiting past `until`, and closes it.
/// A reader that has gone is an error.
fn feed(pipe: OwnedFd, data: &[u8], until: Instant) -> Result<(), Failed> {
    let fd: RawFd = pipe.as_raw_fd();
    sys::set_nonblocking(fd).map_err(|_| Failed)?;
    let mut sent = 0;
    while sent < data.len() {
        let now = Instant::now();
        if now >= until {
            return Err(Failed);
        }
        let mut p = [sys::pollfd(fd, libc::POLLOUT)];
        sys::poll(&mut p, (until - now).min(Duration::from_millis(100))).map_err(|_| Failed)?;
        if p[0].revents & sys::GONE != 0 {
            return Err(Failed);
        }
        if p[0].revents & libc::POLLOUT != 0 {
            match sys::write(fd, &data[sent..]) {
                Ok(n) => sent += n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => return Err(Failed),
            }
        }
    }
    Ok(())
}
