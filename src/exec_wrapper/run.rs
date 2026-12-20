//! Starting the program and relaying its output.
//!
//! The program is started with `fork` and `execve`: no shell, a cleared
//! environment, a new session (so the whole run is one process group), pipes
//! for stdin, stdout and stderr, and no other descriptor. Everything the child
//! needs is built before the fork, because a child of a process that may have
//! other threads (the tests) may only call async-signal-safe functions until
//! it execs.

use std::ffi::CString;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use super::confine::Ruleset;
use super::seccomp;
use super::state::{RUN_HOME, RUN_TERRAFORM, RUN_TMP};
use super::sweep;
use super::sys::{self, Account, Deadline};
use super::{Config, Refusal};
use crate::frame::{EnvVar, ExitStatus, FrameError, ReasonCode, ResponseWriter};

/// The largest read from a pipe, so also the largest output frame.
const READ_CHUNK: usize = 64 * 1024;
/// How long the loop sleeps in `poll` at most, which bounds how late an exit,
/// a timeout or a hangup is noticed.
const TICK: Duration = Duration::from_millis(20);
/// After SIGKILL, how long to wait for the child to be reaped before giving
/// up on it (a process stuck in the kernel cannot be killed).
const HARD_WAIT: Duration = Duration::from_secs(5);

const STAGE_SETUP: u8 = 0;
const STAGE_CHDIR: u8 = 1;
const STAGE_EXEC: u8 = 2;
/// Applying the Landlock ruleset or the seccomp filter failed.
const STAGE_CONFINE: u8 = 3;

/// A started program: its process id (also its process group) and the parent
/// ends of its pipes.
pub struct Child {
    pid: libc::pid_t,
    stdin: Option<OwnedFd>,
    stdout: Option<OwnedFd>,
    stderr: Option<OwnedFd>,
    /// The child's report came in after the run's deadline: the program's
    /// time was up when it started, so the run is timed out whatever else
    /// happens (the leader may exit before the supervisor's first look).
    startup_expired: bool,
}

#[cfg(test)]
thread_local! {
    /// Passes of the supervisor's loop in this thread, for the test that
    /// checks it sleeps while it waits.
    pub static LOOPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
thread_local! {
    /// Makes the next children of this thread stop before they report, as one
    /// stuck in `chdir` on a dead mount would.
    pub static STALL_START: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The hook of `BEFORE_REPORT`: the report pipe's read end and the deadline.
#[cfg(test)]
pub type BeforeReport = Box<dyn FnOnce(RawFd, Instant)>;

#[cfg(test)]
thread_local! {
    /// Called once, in this thread, after the fork and before `spawn` first
    /// looks at the child's report: lets a test hold the wrapper until the
    /// child has exec'd and done what the test needs of it (and, if it
    /// likes, until the run's time is up), so the report and a closed
    /// channel can be ready in the same poll. It gets the read end of the
    /// report pipe (to look at, not to read) and the run's deadline.
    pub static BEFORE_REPORT: std::cell::RefCell<Option<BeforeReport>> =
        const { std::cell::RefCell::new(None) };
}

/// The hook of `AFTER_SAMPLE`: the run's deadline.
#[cfg(test)]
pub type AfterSample = Box<dyn FnOnce(Instant)>;

#[cfg(test)]
thread_local! {
    /// Called once, in this thread, just after `spawn` has looked at the
    /// clock in its wait for the report and found time left: lets a test hold
    /// the wrapper across the deadline at that point.
    pub static AFTER_SAMPLE: std::cell::RefCell<Option<AfterSample>> =
        const { std::cell::RefCell::new(None) };
}

/// What starting the program came to.
pub enum Spawned {
    Started(Child),
    /// The child did not report within the run's time, or the channel closed
    /// while it was starting: it has been killed (and reaped if the kernel
    /// let it go), and the run is over.
    Aborted(RunOutcome),
}

/// How a run ended, as far as the wrapper saw it.
pub struct RunOutcome {
    pub exit: ExitStatus,
    pub timed_out: bool,
    /// The child was reaped. False only if it could not be killed.
    pub reaped: bool,
}

/// The relay's state: how much output went out, and what has stopped it.
pub struct Session<'a> {
    writer: &'a mut ResponseWriter<sys::FdWriter>,
    total: u64,
    ceiling: u64,
    channel_closed: bool,
    ceiling_hit: bool,
    write_stalled: bool,
}

impl<'a> Session<'a> {
    pub fn new(writer: &'a mut ResponseWriter<sys::FdWriter>, ceiling: u64) -> Self {
        Self {
            writer,
            total: 0,
            ceiling,
            channel_closed: false,
            ceiling_hit: false,
            write_stalled: false,
        }
    }

    /// Sends output as frames. The first byte past the ceiling is sent (so the
    /// reader sees the ceiling passed and withholds the output whole) and
    /// nothing after it.
    pub(super) fn forward(&mut self, stderr: bool, data: &[u8]) {
        if self.channel_closed || self.ceiling_hit || self.write_stalled || data.is_empty() {
            return;
        }
        let room = self.ceiling.saturating_add(1) - self.total;
        let take = data.len().min(usize::try_from(room).unwrap_or(usize::MAX));
        match self.writer.send_output(stderr, &data[..take]) {
            Ok(()) => {
                self.total += take as u64;
                if self.total > self.ceiling {
                    self.ceiling_hit = true;
                }
            }
            Err(FrameError::Io(e)) if e.kind() == std::io::ErrorKind::TimedOut => {
                self.write_stalled = true;
            }
            Err(_) => self.channel_closed = true,
        }
    }

    pub fn stalled_or_closed(&self) -> bool {
        self.channel_closed || self.write_stalled
    }

    pub(super) fn ceiling_hit(&self) -> bool {
        self.ceiling_hit
    }

    pub(super) fn closed(&self) -> bool {
        self.channel_closed
    }

    /// The caller is gone: nothing more is sent.
    pub(super) fn close(&mut self) {
        self.channel_closed = true;
    }
}

/// The environment of the run, as one block of `NAME=value\0` entries that is
/// wiped when dropped, and the offset of each entry.
struct EnvBlock {
    bytes: Zeroizing<Vec<u8>>,
    starts: Vec<usize>,
}

impl EnvBlock {
    fn new(cfg: &Config, account: &Account, cmd: &Command) -> Self {
        let mut block = EnvBlock {
            bytes: Zeroizing::new(Vec::new()),
            starts: Vec::new(),
        };
        block.push(b"PATH", fixed_path(cfg).as_bytes());
        // A read run's home is inside its private directory: the account's
        // own is not a place it may write, and a program that wants one
        // (a cache, a config file) must find a place that works.
        if cmd.private_home {
            block.push(b"HOME", cmd.run_dir.join(RUN_HOME).as_os_str().as_bytes());
        } else {
            block.push(b"HOME", &account.home);
        }
        // Every run's temporary files and Terraform's data directory are
        // inside the private directory too, which is removed after the run.
        block.push(b"TMPDIR", cmd.run_dir.join(RUN_TMP).as_os_str().as_bytes());
        // The private ssh-agent of a run with a git key, for the main
        // command only (the request may not set this name).
        if let Some(sock) = cmd.ssh_auth_sock {
            block.push(b"SSH_AUTH_SOCK", sock.as_os_str().as_bytes());
        }
        block.push(
            b"TF_DATA_DIR",
            cmd.run_dir.join(RUN_TERRAFORM).as_os_str().as_bytes(),
        );
        block.push(b"USER", &account.name);
        block.push(b"LOGNAME", &account.name);
        if !cmd.env.iter().any(|v| v.name == b"LANG") {
            block.push(b"LANG", b"C.UTF-8");
        }
        for var in cmd.env {
            block.push(&var.name, &var.value);
        }
        block
    }

    fn push(&mut self, name: &[u8], value: &[u8]) {
        self.starts.push(self.bytes.len());
        self.bytes.extend_from_slice(name);
        self.bytes.push(b'=');
        self.bytes.extend_from_slice(value);
        self.bytes.push(0);
    }

    /// The `envp` array. It points into `self.bytes`, which must not change
    /// while the pointers are used.
    fn pointers(&self) -> Vec<*const libc::c_char> {
        let base = self.bytes.as_ptr();
        let mut v: Vec<*const libc::c_char> = self
            .starts
            // SAFETY: each start is an offset of an entry inside `bytes`.
            .iter()
            .map(|&s| unsafe { base.add(s) }.cast())
            .collect();
        v.push(std::ptr::null());
        v
    }
}

/// The `PATH` of every run and of the programs the wrapper starts itself.
pub(super) fn fixed_path(cfg: &Config) -> String {
    cfg.path_dirs
        .iter()
        .map(|d| d.to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join(":")
}

/// The descriptors above 2 that this process has open now, for the child to
/// close. Everything the wrapper opens is close-on-exec already; this covers
/// what it inherited (sshd's own, say). It is read before the fork because the
/// child may not allocate.
pub(super) fn open_fds_above_2() -> Vec<RawFd> {
    let mut v = Vec::new();
    if let Ok(dir) = std::fs::read_dir("/proc/self/fd") {
        for entry in dir.flatten() {
            if let Some(fd) = entry
                .file_name()
                .to_str()
                .and_then(|n| n.parse::<RawFd>().ok())
            {
                if fd > 2 {
                    v.push(fd);
                }
            }
        }
    }
    v
}

fn cstring(bytes: &[u8]) -> Result<CString, Refusal> {
    CString::new(bytes).map_err(|_| Refusal::new(ReasonCode::BadRequest, super::MSG_BAD_REQUEST))
}

fn not_started() -> Refusal {
    Refusal::new(ReasonCode::ExecFailed, super::MSG_EXEC_FAILED)
}

/// One command to start: the main command of a run, or a `prepare` command.
pub struct Command<'a> {
    /// The request's environment, added to the wrapper's own.
    pub env: &'a [EnvVar],
    pub argv: &'a [Vec<u8>],
    /// The resolved program.
    pub program: &'a [u8],
    pub cwd: &'a [u8],
    /// The run's private directory.
    pub run_dir: &'a Path,
    /// `HOME` is in the private directory (a read run), not the account's.
    pub private_home: bool,
    /// The ruleset the child applies to itself before it starts the program.
    /// Every command has one: at least the signal scope (#145).
    pub confine: &'a Ruleset,
    /// The socket of the run's private `ssh-agent`, for the main command of a
    /// run with a git key.
    pub ssh_auth_sock: Option<&'a Path>,
}

/// Starts the program. A failure to change directory or to execute comes
/// back as a refusal: nothing ran. The wait for the child's report is part of
/// the run: it ends at the run's `deadline` or when the channel `out_fd`
/// closes, and the child is then killed.
pub fn spawn(
    cfg: &Config,
    account: &Account,
    cmd: &Command,
    out_fd: RawFd,
    deadline: Instant,
) -> Result<Spawned, Refusal> {
    let program = cstring(cmd.program)?;
    let cwd = cstring(cmd.cwd)?;
    let argv: Vec<CString> = cmd
        .argv
        .iter()
        .map(|a| cstring(a))
        .collect::<Result<_, _>>()?;
    let mut argv_ptrs: Vec<*const libc::c_char> = argv.iter().map(|a| a.as_ptr()).collect();
    argv_ptrs.push(std::ptr::null());
    let env = EnvBlock::new(cfg, account, cmd);
    let env_ptrs = env.pointers();

    let (in_r, in_w) = sys::pipe().map_err(|_| not_started())?;
    let (out_r, out_w) = sys::pipe().map_err(|_| not_started())?;
    let (err_r, err_w) = sys::pipe().map_err(|_| not_started())?;
    let (report_r, report_w) = sys::pipe().map_err(|_| not_started())?;
    // The parent's ends are non-blocking before there is a child: an abort
    // during the start reads and discards what the child writes while it
    // ends (`kill_and_reap`), and the supervisor reads and writes them
    // without waiting. A blocking end could hold the abort in a read, before
    // the grace and the SIGKILL, so a host that refuses the change gets
    // nothing started. (Each end of a pipe is its own open file: the child's
    // ends stay blocking.)
    for fd in [in_w.as_raw_fd(), out_r.as_raw_fd(), err_r.as_raw_fd()] {
        sys::set_nonblocking(fd).map_err(|_| not_started())?;
    }
    // The ruleset's descriptor stays open for the child to apply it (it is
    // close-on-exec, so the program never has it).
    let keep = cmd.confine.raw_fd();
    let filter = seccomp::filter();
    let close_list: Vec<RawFd> = open_fds_above_2()
        .into_iter()
        .filter(|fd| *fd != keep)
        .collect();
    let report_fd = report_w.as_raw_fd();
    #[cfg(test)]
    let stall = STALL_START.with(|s| s.get());
    #[cfg(not(test))]
    let stall = false;

    // SAFETY: fork. In the child only async-signal-safe calls are made, on
    // memory prepared above, until execve or _exit (see `child_exec`).
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(not_started());
    }
    if pid == 0 {
        // SAFETY: we are the child; every pointer is valid and stays so, as
        // nothing in this process runs but this call.
        unsafe {
            child_exec(
                &ChildFds {
                    stdio: [in_r.as_raw_fd(), out_w.as_raw_fd(), err_w.as_raw_fd()],
                    report_fd,
                    stall,
                },
                &close_list,
                &Confinement {
                    ruleset: cmd.confine,
                    filter: &filter,
                },
                cwd.as_ptr(),
                program.as_ptr(),
                argv_ptrs.as_ptr(),
                env_ptrs.as_ptr(),
            )
        }
    }
    // The parent keeps only its own ends.
    drop((in_r, out_w, err_w, report_w));

    #[cfg(test)]
    if let Some(hook) = BEFORE_REPORT.with(|h| h.borrow_mut().take()) {
        hook(report_r.as_raw_fd(), deadline);
    }

    // The child's report: nothing (the pipe closes on a successful exec), or
    // five bytes naming the step that failed and the errno. A child that is
    // stuck before it execs (a `chdir` on a hung mount, say) must not hold
    // the wrapper: the wait has the run's deadline and watches the channel.
    //
    // At the deadline the report is looked at once more, without waiting: a
    // child that has exec'd (EOF) is a started program, which the supervisor
    // ends at once (its time is up) with SIGTERM and the grace; one that has
    // failed gets the refusal its report names; a child with nothing to
    // report is sent SIGTERM and given the grace, with its group, as the
    // supervisor does (`kill_and_reap`), so one that exec'd since the last
    // look, and whatever it started, still has the grace.
    let mut report = [0u8; 5];
    let mut got = 0;
    while got < report.len() {
        let now = Instant::now();
        let expired = now >= deadline;
        #[cfg(test)]
        if !expired {
            if let Some(hook) = AFTER_SAMPLE.with(|h| h.borrow_mut().take()) {
                hook(deadline);
            }
        }
        let abort = |timed_out: bool| {
            let status = kill_and_reap(cfg, pid, &[&out_r, &err_r]);
            Ok(Spawned::Aborted(RunOutcome {
                // What the child ended with; SIGKILL for one that could not
                // be reaped.
                exit: status.map_or(ExitStatus::Signal(libc::SIGKILL as u8), exit_of),
                timed_out,
                reaped: status.is_some(),
            }))
        };
        let wait = if expired {
            Duration::ZERO
        } else {
            (deadline - now).min(TICK)
        };
        let mut p = [
            sys::pollfd(report_r.as_raw_fd(), libc::POLLIN),
            sys::pollfd(out_fd, 0),
        ];
        if sys::poll(&mut p, wait).is_err() {
            return abort(false);
        }
        // The report comes before the channel: when both are ready, a
        // program that was exec'd is a started program (the supervisor ends
        // it with SIGTERM and the grace, as it would on a channel that closes
        // later), and only a child still before its exec is ended here.
        if p[0].revents != 0 {
            match sys::read(report_r.as_raw_fd(), &mut report[got..]) {
                Ok(0) => break,
                Ok(n) => got += n,
                Err(_) => break,
            }
            continue;
        }
        if expired {
            return abort(true);
        }
        if p[1].revents & sys::GONE != 0 {
            return abort(false);
        }
    }
    if got > 0 {
        // The child failed before it ran anything and exits at once.
        kill_and_reap(cfg, pid, &[&out_r, &err_r]);
        let errno = i32::from_be_bytes([report[1], report[2], report[3], report[4]]);
        return Err(match (report[0], errno) {
            (STAGE_CHDIR, _) => Refusal::new(ReasonCode::CwdUnavailable, super::MSG_CWD),
            // Not started, because it could not be confined: `exec_failed`,
            // as for any program that could not be started, with its own
            // text. (`confinement_unavailable` is for a host that cannot
            // build the ruleset at all, which is known before anything
            // forks.)
            (STAGE_CONFINE, _) => Refusal::new(ReasonCode::ExecFailed, super::MSG_CONFINE_FAILED),
            (STAGE_EXEC, libc::ENOENT | libc::ENOTDIR) => {
                Refusal::new(ReasonCode::ProgramNotFound, super::MSG_NOT_FOUND)
            }
            _ => not_started(),
        });
    }
    Ok(Spawned::Started(Child {
        pid,
        stdin: Some(in_w),
        stdout: Some(out_r),
        stderr: Some(err_r),
        // Looked at now, when the program is handed on, not when the wait
        // last looked at the clock: whatever held the wrapper in between
        // counts against the run's time.
        startup_expired: Instant::now() >= deadline,
    }))
}

/// Ends a child that has not reported, the way the supervisor ends a run:
/// SIGTERM to its group, in case it already called `setsid`, and to the
/// process itself. The leader is watched without being reaped (`waitid` with
/// `WNOWAIT`), so that its group id stays its own; the wait ends when the
/// leader has exited and no member of the group is alive, or when the grace,
/// counted from the SIGTERM, is over. Then SIGKILL, the same way, if
/// anything is left, and a wait of at most the grace for the leader to be
/// reaped. A child still before its `execve` has the default action and dies
/// at once; one that exec'd just before the signal is a started program, and
/// so is what it started: both have the grace, and the post-run sweep does
/// not find a worker killed before it was over. A process in uninterruptible
/// sleep may not die, and the wrapper must not hang on it. The child's
/// output pipes, `drain` (non-blocking read ends), are read and discarded on
/// every pass of the waits: a program that exec'd just before the signal may
/// write while it cleans up, and a full pipe would hold it until SIGKILL.
/// Returns the wait status of the leader, or `None` if it could not be
/// reaped. What is left of it is for the sweep and the marker.
pub(super) fn kill_and_reap(
    cfg: &Config,
    pid: libc::pid_t,
    drain: &[&OwnedFd],
) -> Option<libc::c_int> {
    // SAFETY: a signal to our own child's group and to the child, which is
    // not yet reaped here, so neither id can belong to anything else (an
    // ESRCH, for a group that does not exist yet, is fine).
    let send = |sig| unsafe {
        libc::kill(-pid, sig);
        libc::kill(pid, sig);
    };
    send(libc::SIGTERM);
    let term_end = Instant::now() + cfg.grace;
    loop {
        discard_output(drain);
        if leader_exited(pid) && !group_alive(cfg, pid) {
            break;
        }
        if Instant::now() >= term_end {
            send(libc::SIGKILL);
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let give_up = Instant::now() + cfg.grace;
    loop {
        discard_output(drain);
        if let Some(status) = try_wait(pid) {
            return Some(status);
        }
        if Instant::now() >= give_up {
            return None;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Reads and drops what is waiting in the non-blocking `fds`: at most a few
/// buffers from each (a program that never stops writing must not hold the
/// wait), stopping at end of file or any error, `WouldBlock` included.
fn discard_output(fds: &[&OwnedFd]) {
    let mut buf = [0u8; 16 * 1024];
    for fd in fds {
        for _ in 0..16 {
            if !matches!(sys::read(fd.as_raw_fd(), &mut buf), Ok(n) if n > 0) {
                break;
            }
        }
    }
}

/// The descriptors the child sets up, and the tests' hook.
struct ChildFds {
    /// The pipe ends that become its stdin, stdout and stderr.
    stdio: [RawFd; 3],
    /// Where it reports a failed step.
    report_fd: RawFd,
    /// Tests only (false in the binary): stop before reporting anything.
    stall: bool,
}

/// What the child confines itself with before it starts the program.
struct Confinement<'a> {
    ruleset: &'a Ruleset,
    filter: &'a [libc::sock_filter],
}

/// What the child does between `fork` and `execve`. Only async-signal-safe
/// libc calls: no allocation, no locks, no panics.
///
/// # Safety
/// Call in the forked child only. The pointers must be valid C strings and
/// NULL-terminated arrays that outlive the call.
unsafe fn child_exec(
    fds: &ChildFds,
    close_list: &[RawFd],
    confine: &Confinement<'_>,
    cwd: *const libc::c_char,
    program: *const libc::c_char,
    argv: *const *const libc::c_char,
    envp: *const *const libc::c_char,
) -> ! {
    libc::setsid();
    // Rust ignores SIGPIPE in the wrapper, and an ignored signal stays
    // ignored across exec: restore the defaults for every signal, and unblock
    // all of them.
    for sig in 1..32 {
        if sig != libc::SIGKILL && sig != libc::SIGSTOP {
            libc::signal(sig, libc::SIG_DFL);
        }
    }
    let mut set: libc::sigset_t = std::mem::zeroed();
    libc::sigemptyset(&mut set);
    libc::sigprocmask(libc::SIG_SETMASK, &set, std::ptr::null_mut());

    for (target, from) in fds.stdio.iter().enumerate() {
        if libc::dup2(*from, target as RawFd) < 0 {
            fail(fds.report_fd, STAGE_SETUP);
        }
    }
    for &fd in close_list {
        if fd != fds.report_fd {
            libc::close(fd);
        }
    }
    // Tests only (`stall` is false in the binary): wait here for a signal
    // that never comes, until the parent kills this process.
    while std::ptr::read_volatile(&fds.stall) {
        libc::pause();
    }
    // No set-user-ID, set-group-ID or file capability takes effect from
    // here down: nothing the run starts can change its ids, so every process
    // of the run keeps the run user's real uid (what the sweep looks for) and
    // effective uid (what the owner of its `/proc` entry says).
    if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1 as libc::c_ulong, 0, 0, 0) != 0 {
        fail(fds.report_fd, STAGE_SETUP);
    }
    // The confinement comes after no_new_privs, which Landlock and the filter
    // need, and before the program is looked for or started, so that
    // everything from here on is inside it.
    if !confine.ruleset.apply_in_child() || !seccomp::apply_in_child(confine.filter) {
        fail(fds.report_fd, STAGE_CONFINE);
    }
    if libc::chdir(cwd) != 0 {
        fail(fds.report_fd, STAGE_CHDIR);
    }
    libc::execve(program, argv, envp);
    fail(fds.report_fd, STAGE_EXEC)
}

/// Tells the parent which step failed and with what errno, and exits.
///
/// # Safety
/// Child only; async-signal-safe calls only.
unsafe fn fail(report_fd: RawFd, stage: u8) -> ! {
    let errno = (*libc::__errno_location()).to_be_bytes();
    let msg = [stage, errno[0], errno[1], errno[2], errno[3]];
    libc::write(report_fd, msg.as_ptr().cast(), msg.len());
    libc::_exit(127)
}

#[derive(Clone, Copy)]
enum Kill {
    /// Nothing sent yet.
    None,
    /// SIGTERM sent at this time; SIGKILL follows after the grace.
    Term(Instant),
    /// SIGKILL sent at this time.
    Killed(Instant),
}

fn signal_group(pid: libc::pid_t, sig: libc::c_int) {
    // SAFETY: a signal to the process group of our own child, which is still
    // unreaped, so the group id cannot belong to anything else.
    unsafe {
        libc::kill(-pid, sig);
    }
}

fn try_wait(pid: libc::pid_t) -> Option<libc::c_int> {
    let mut status = 0;
    // SAFETY: non-blocking wait on our own child.
    let rc = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
    // An error (the child is gone some other way) is taken as the end too.
    (rc != 0).then_some(status)
}

pub(super) fn exit_of(status: libc::c_int) -> ExitStatus {
    if libc::WIFSIGNALED(status) {
        ExitStatus::Signal(u8::try_from(libc::WTERMSIG(status)).unwrap_or(255).max(1))
    } else {
        ExitStatus::Code(u8::try_from(libc::WEXITSTATUS(status)).unwrap_or(255))
    }
}

/// One read from a pipe into the session. Returns false when the pipe is
/// finished (EOF or a real error) and should be closed.
fn pump(fd: &OwnedFd, stderr: bool, buf: &mut [u8], session: &mut Session) -> bool {
    match sys::read(fd.as_raw_fd(), buf) {
        Ok(0) => false,
        Ok(n) => {
            session.forward(stderr, &buf[..n]);
            true
        }
        Err(e) => e.kind() == std::io::ErrorKind::WouldBlock,
    }
}

/// Whether the leader has exited, without reaping it: `waitid` with
/// `WNOWAIT` leaves it a zombie, which keeps the process group id from being
/// reused while the supervisor still signals the group. An interrupted call
/// is "not yet"; any other error (the child is gone some other way) is taken
/// as the end.
fn leader_exited(pid: libc::pid_t) -> bool {
    // SAFETY: siginfo_t is plain data that waitid fills in; zeroed is a valid
    // starting value (and `si_pid == 0` is what "nothing to report" looks like).
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    // SAFETY: non-blocking, non-reaping wait on our own child, with a valid
    // siginfo_t to write to.
    let rc = unsafe {
        libc::waitid(
            libc::P_PID,
            pid as libc::id_t,
            &mut info,
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        )
    };
    if rc != 0 {
        return std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR);
    }
    // SAFETY: after a successful waitid for a child that changed state the
    // `si_pid` field is valid; it is 0 when there was nothing to report.
    unsafe { info.si_pid() != 0 }
}

/// Reaps the leader, which has exited (so this does not wait). The status as
/// `waitpid` gives it; 0 if the child is gone some other way.
fn reap(pid: libc::pid_t) -> libc::c_int {
    let mut status = 0;
    loop {
        // SAFETY: wait on our own child.
        let rc = unsafe { libc::waitpid(pid, &mut status, 0) };
        if rc >= 0 {
            return status;
        }
        if std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            return 0;
        }
    }
}

/// What is in the pipes now, passed on. The pipes stay open (the program
/// must not get SIGPIPE in what comes after: the supervisor may be about to
/// end it with SIGTERM, and what it writes then is discarded, not refused);
/// they close when the child is dropped. A writer that still holds the other
/// end (a daemon) must not keep this waiting, so it takes only what is in
/// the pipe at this moment.
fn drain(child: &Child, buf: &mut [u8], session: &mut Session) {
    for (pipe, is_stderr) in [(&child.stdout, false), (&child.stderr, true)] {
        let Some(fd) = pipe else { continue };
        while !session.ceiling_hit && !session.stalled_or_closed() {
            let mut p = [sys::pollfd(fd.as_raw_fd(), libc::POLLIN)];
            if sys::poll(&mut p, Duration::ZERO).is_err() || p[0].revents == 0 {
                break;
            }
            if !pump(fd, is_stderr, buf, session) {
                break;
            }
        }
    }
}

#[cfg(test)]
thread_local! {
    /// Called once, in this thread, when the supervisor first sees the
    /// leader has exited and before it drains the pipes: lets a test order
    /// what the rest of the group does against the fast path.
    pub static AT_LEADER_EXIT: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
thread_local! {
    /// Called by `supervise` just before it returns, in this thread: lets a
    /// test look at the machine at the supervisor's boundary, before the
    /// sweep after the run.
    pub static AT_SUPERVISE_END: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Relays the program's output until it ends, and ends it if the run's time
/// is up, the channel closes or the output passes the ceiling.
///
/// Ending it takes the whole process group: `SIGTERM`, the grace, then
/// `SIGKILL`. Once that has started it goes on until the **whole group** is
/// gone, not until the leader is: a worker that was given `SIGTERM` has its
/// grace, and nothing is left for the sweep to kill that the run could have
/// ended itself. The leader stays unreaped until the last signal is sent
/// (it is observed with `waitid` and `WNOWAIT`), so the group id cannot be
/// reused meanwhile. A channel that breaks after the leader has exited
/// starts the same ending if members of the group remain. A run that ends on
/// its own, with nothing wrong with the channel, takes the fast path:
/// leader exits, leader is reaped, and the sweep after the run deals with
/// whatever it left.
///
/// Stdin is fed from `stdin` as the program takes it, in the same loop, so a
/// large input cannot deadlock against a program that writes before it reads.
pub fn supervise(
    cfg: &Config,
    child: Child,
    stdin: &[u8],
    deadline: Instant,
    out_fd: RawFd,
    write_deadline: &Deadline,
    session: &mut Session,
) -> RunOutcome {
    let outcome = supervise_run(cfg, child, stdin, deadline, out_fd, write_deadline, session);
    #[cfg(test)]
    if let Some(hook) = AT_SUPERVISE_END.with(|h| h.borrow_mut().take()) {
        hook();
    }
    outcome
}

fn supervise_run(
    cfg: &Config,
    mut child: Child,
    stdin: &[u8],
    deadline: Instant,
    out_fd: RawFd,
    write_deadline: &Deadline,
    session: &mut Session,
) -> RunOutcome {
    write_deadline.set(Some(deadline));
    let mut buf = Zeroizing::new(vec![0u8; READ_CHUNK]);
    let mut fed = 0usize;
    if stdin.is_empty() {
        child.stdin = None;
    }
    let mut kill = Kill::None;
    // A program that started after its time was up has timed out, whatever
    // the supervisor sees next (the leader may already have exited).
    let startup_expired = child.startup_expired;
    let mut timed_out = startup_expired;
    // The leader has exited (and is still unreaped).
    let mut exited = false;

    loop {
        #[cfg(test)]
        LOOPS.with(|n| n.set(n.get() + 1));
        let mut fds = [
            // Once the hangup is recorded the descriptor is not watched any
            // more: `poll` would report it at once, every time, and the loop
            // would spin instead of sleeping.
            sys::pollfd(if session.channel_closed { -1 } else { out_fd }, 0),
            sys::pollfd(
                child.stdout.as_ref().map_or(-1, |f| f.as_raw_fd()),
                libc::POLLIN,
            ),
            sys::pollfd(
                child.stderr.as_ref().map_or(-1, |f| f.as_raw_fd()),
                libc::POLLIN,
            ),
            sys::pollfd(
                child.stdin.as_ref().map_or(-1, |f| f.as_raw_fd()),
                libc::POLLOUT,
            ),
        ];
        if sys::poll(&mut fds, TICK).is_err() {
            // poll itself failing is not something to retry in a loop.
            session.channel_closed = true;
        }
        if fds[0].revents & sys::GONE != 0 {
            session.channel_closed = true;
        }
        if fds[1].revents != 0 {
            if let Some(f) = &child.stdout {
                if !pump(f, false, &mut buf, session) {
                    child.stdout = None;
                }
            }
        }
        if fds[2].revents != 0 {
            if let Some(f) = &child.stderr {
                if !pump(f, true, &mut buf, session) {
                    child.stderr = None;
                }
            }
        }
        if fds[3].revents != 0 {
            let done = match &child.stdin {
                Some(f) if fds[3].revents & libc::POLLOUT != 0 => {
                    let end = stdin.len().min(fed + READ_CHUNK);
                    match sys::write(f.as_raw_fd(), &stdin[fed..end]) {
                        Ok(n) => {
                            fed += n;
                            fed >= stdin.len()
                        }
                        Err(e) => e.kind() != std::io::ErrorKind::WouldBlock,
                    }
                }
                // POLLERR or POLLHUP: the program closed its stdin.
                _ => true,
            };
            if done {
                child.stdin = None;
            }
        }

        if !exited {
            exited = leader_exited(child.pid);
            #[cfg(test)]
            if exited {
                if let Some(hook) = AT_LEADER_EXIT.with(|h| h.borrow_mut().take()) {
                    hook();
                }
            }
        }

        let now = Instant::now();
        match kill {
            Kill::None => {
                if exited {
                    // The program has ended. What it wrote is still in the
                    // pipes: take it, whatever holds the other ends open.
                    // That can be what breaks the channel.
                    drain(&child, &mut buf, session);
                    // A program that started late is timed out: if members of
                    // its group are left, they are ended like any timeout's.
                    if !startup_expired && !session.ceiling_hit && !session.stalled_or_closed() {
                        break;
                    }
                }
                let stop = if session.ceiling_hit || session.channel_closed {
                    // Nobody wants more output. The pipes stay open and are
                    // still read, and what comes out is discarded
                    // (`Session::forward`), so the program does not die of
                    // SIGPIPE in the cleanup SIGTERM starts: the pipes close
                    // when the group is gone.
                    true
                } else if startup_expired || session.write_stalled || (!exited && now >= deadline) {
                    timed_out = true;
                    true
                } else {
                    false
                };
                if stop {
                    if exited && !group_alive(cfg, child.pid) {
                        // Nothing is left to signal.
                        timed_out = startup_expired;
                        break;
                    }
                    // The grace starts when the signal goes out, not when
                    // this pass began (a long drain before it must not eat
                    // it).
                    let sent = Instant::now();
                    signal_group(child.pid, libc::SIGTERM);
                    // What it still writes while it ends gets the grace to go
                    // out, and no longer.
                    write_deadline.set(Some(sent + cfg.grace));
                    kill = Kill::Term(sent);
                }
            }
            Kill::Term(at) => {
                if exited && !group_alive(cfg, child.pid) {
                    break;
                }
                if now >= at + cfg.grace {
                    signal_group(child.pid, libc::SIGKILL);
                    kill = Kill::Killed(now);
                }
            }
            Kill::Killed(at) => {
                if exited && !group_alive(cfg, child.pid) {
                    break;
                }
                if now >= at + HARD_WAIT {
                    if exited {
                        // The leader is gone and a member the kernel will
                        // not let go is not this supervisor's to wait for:
                        // the sweep and the marker deal with what that means.
                        break;
                    }
                    // A process the kernel will not let go. The sweep and the
                    // marker deal with what that means.
                    return RunOutcome {
                        exit: ExitStatus::Signal(libc::SIGKILL as u8),
                        timed_out,
                        reaped: false,
                    };
                }
            }
        }
    }

    // The leader has exited, and the last signal has been sent: reap it.
    let status = reap(child.pid);
    // Whatever is left in the pipes (the loop does not break before it).
    if !matches!(kill, Kill::None) {
        write_deadline.set(Some(Instant::now() + cfg.grace));
    }
    drain(&child, &mut buf, session);
    RunOutcome {
        exit: exit_of(status),
        timed_out,
        reaped: true,
    }
}

/// Whether the run's group still has a live member. A scan that cannot be
/// completed is taken as "yes": it is the grace and the `SIGKILL` that end
/// the wait then, as they would for a group that is there.
fn group_alive(cfg: &Config, pgid: libc::pid_t) -> bool {
    sweep::group_alive(&cfg.proc_root, pgid as u32).unwrap_or(true)
}
