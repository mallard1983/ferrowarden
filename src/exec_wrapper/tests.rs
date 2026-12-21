#![cfg(target_os = "linux")]
//! The wrapper's tests: whole runs through `serve`, in this process, as the
//! user running the tests, with a state directory of their own. A test that
//! runs as root is refused by the wrapper (uid 0), which fails it loudly.
//!
//! The sweep of a test is scoped (`Config::sweep_scope`): it kills only
//! processes that carry the test's own environment entry, so running these
//! tests never touches another process of the same user.

use std::fs::{self, File};
use std::io::Read;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use super::linux::{
    check_request, identity_refusal, launched_non_dumpable, login_shell_args, protect_process,
    resolve_program, serve, Config, Launch, FIXED_PATH,
};
use super::sys;
use crate::frame::{
    EnvVar, ExitStatus, ReasonCode, Request, ResponseFrame, ResponseReader, TargetKind,
    DEFAULT_OUTPUT_CEILING,
};

const SH: &str = "/bin/sh";

/// A state directory and a configuration that use it.
struct Host {
    _tmp: tempfile::TempDir,
    cfg: Config,
    scope: String,
}

fn uid() -> u32 {
    sys::getuid()
}

fn host() -> Host {
    static N: AtomicU64 = AtomicU64::new(0);
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o755)).unwrap();
    let own = state.join(uid().to_string());
    fs::create_dir(&own).unwrap();
    fs::set_permissions(&own, fs::Permissions::from_mode(0o700)).unwrap();
    // What install makes: root's `locks` directory and the user's lock file
    // (the run user's, 0600).
    let locks = state.join("locks");
    fs::create_dir(&locks).unwrap();
    fs::set_permissions(&locks, fs::Permissions::from_mode(0o755)).unwrap();
    let lock = locks.join(uid().to_string());
    fs::write(&lock, "").unwrap();
    fs::set_permissions(&lock, fs::Permissions::from_mode(0o600)).unwrap();
    // An empty /proc for the user-manager check (see `manager_proc_root`).
    let no_manager = tmp.path().join("no-user-manager");
    fs::create_dir(&no_manager).unwrap();
    // A /proc for the daemon check with only pid 1 in it: the real one may
    // show a dockerd serving TCP on the machine running the tests.
    let daemon_proc = tmp.path().join("daemon-proc");
    fs::create_dir_all(daemon_proc.join("1")).unwrap();
    fs::write(daemon_proc.join("1/comm"), "init\n").unwrap();
    fs::write(daemon_proc.join("1/cmdline"), "/sbin/init\0").unwrap();
    // No listening sockets beyond the ones a test names.
    let net_unix = tmp.path().join("net-unix");
    fs::write(
        &net_unix,
        "Num       RefCount Protocol Flags    Type St Inode Path\n",
    )
    .unwrap();
    let scope = format!(
        "FW_TEST_SCOPE={}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    );
    let cfg = Config {
        state_dir: state,
        state_owner: uid(),
        path_dirs: FIXED_PATH.iter().map(Into::into).collect(),
        grace: Duration::from_millis(300),
        proc_root: "/proc".into(),
        // Not the real /proc: the machine running the tests may have a user
        // manager for this user, which a real run would be refused for.
        manager_proc_root: no_manager,
        // The test host's own /etc/ssh/sshrc is not the tests' business.
        system_rc: tmp.path().join("no-sshrc"),
        output_ceiling: DEFAULT_OUTPUT_CEILING,
        sweep_scope: Some(scope.clone().into_bytes()),
        request_read_limit: Duration::from_secs(30),
        // No runtime unless a test gives one: the machine running the tests
        // may let this user reach Docker.
        runtime_sockets: Some(Vec::new()),
        net_unix,
        daemon_proc_root: daemon_proc,
        daemon_json: tmp.path().join("no-daemon.json"),
        systemd: super::runtime::Systemd {
            booted: tmp.path().join("not-booted"),
            systemctl: Vec::new(),
            busctl: Vec::new(),
            timeout: Duration::from_secs(5),
        },
        subuid: tmp.path().join("no-subuid"),
        subgid: tmp.path().join("no-subgid"),
        runtime_timeout: Duration::from_secs(5),
        ssh_agent: "/usr/bin/ssh-agent".into(),
        ssh_add: "/usr/bin/ssh-add".into(),
        // The real ones are not for a test: each install test writes its own.
        sudo: tmp.path().join("no-sudo"),
        installer: tmp.path().join("no-installer"),
        compose_helper: tmp.path().join("no-compose-helper"),
        read_helper: tmp.path().join("no-read-helper"),
        install_wait: Duration::from_secs(20),
    };
    Host {
        _tmp: tmp,
        cfg,
        scope,
    }
}

impl Host {
    fn request(&self, argv: &[&str]) -> Request {
        let (name, value) = self.scope.split_once('=').unwrap();
        Request {
            argv: argv.iter().map(|a| a.as_bytes().to_vec()).collect(),
            cwd: None,
            env: vec![EnvVar::new(name, value)],
            stdin: Zeroizing::new(Vec::new()),
            timeout_ms: 20_000,
            kind: TargetKind::Write,
            protected: Vec::new(),
            reads: Vec::new(),
            prepare: Vec::new(),
            bind_file: None,
            makes_bind_file: None,
            git_key: None,
            install: None,
            compose: None,
            root_read: None,
        }
    }

    fn sh(&self, script: &str) -> Request {
        self.request(&[SH, "-c", script])
    }

    /// Live, non-zombie processes that carry this host's scope entry.
    fn live_processes(&self) -> usize {
        let entry = self.scope.as_bytes();
        let mut n = 0;
        for e in fs::read_dir("/proc").unwrap().flatten() {
            let p = e.path();
            let Ok(env) = fs::read(p.join("environ")) else {
                continue;
            };
            if !env.split(|b| *b == 0).any(|x| x == entry) {
                continue;
            }
            let status = fs::read_to_string(p.join("status")).unwrap_or_default();
            let zombie = status
                .lines()
                .find_map(|l| l.strip_prefix("State:"))
                .is_some_and(|s| s.trim_start().starts_with('Z'));
            if !zombie {
                n += 1;
            }
        }
        n
    }
}

/// What came back for one request.
struct Reply {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    last: ResponseFrame,
    /// What `serve` returned: the wrapper's exit status is success.
    ok: bool,
}

impl Reply {
    fn end(&self) -> (ExitStatus, bool, bool) {
        match &self.last {
            ResponseFrame::End {
                exit,
                timed_out,
                ended_cleanly,
                ..
            } => (*exit, *timed_out, *ended_cleanly),
            other => panic!("not an end frame: {other:?}"),
        }
    }

    fn failed_prepare(&self) -> Option<u8> {
        match &self.last {
            ResponseFrame::End { failed_prepare, .. } => *failed_prepare,
            other => panic!("not an end frame: {other:?}"),
        }
    }

    fn refusal(&self) -> ReasonCode {
        match &self.last {
            ResponseFrame::Refused { reason, .. } => reason.clone(),
            other => panic!("not a refusal: {other:?}"),
        }
    }

    fn stdout_text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }
}

/// The tests' hooks, all installed in the thread that serves the request
/// (they are thread-local, and `serve` runs on a thread of its own here).
#[derive(Default)]
struct Hooks {
    /// The program's process stops before it reports.
    stall_start: bool,
    /// Before `spawn` first looks at the child's report: gets the read end
    /// of the report pipe and the run's deadline.
    before_report: Option<Box<dyn FnOnce(RawFd, Instant) + Send>>,
    /// Just after `spawn` has looked at the clock and found time left: gets
    /// the run's deadline.
    after_sample: Option<Box<dyn FnOnce(Instant) + Send>>,
    /// When the supervisor first sees the leader has exited, before it
    /// drains the pipes.
    at_leader_exit: Option<Box<dyn FnOnce() + Send>>,
    /// When the supervisor is about to return, before the sweep after the
    /// run.
    at_supervise_end: Option<Box<dyn FnOnce() + Send>>,
    /// A sweep entered in the serving thread fails the test before it
    /// signals anything.
    forbid_sweep: bool,
}

impl Hooks {
    /// Installs them in the calling thread.
    fn install(self) {
        super::run::STALL_START.with(|s| s.set(self.stall_start));
        super::sweep::SWEEP_FORBIDDEN.with(|f| f.set(self.forbid_sweep));
        if let Some(hook) = self.before_report {
            super::run::BEFORE_REPORT.with(|h| *h.borrow_mut() = Some(hook));
        }
        if let Some(hook) = self.after_sample {
            super::run::AFTER_SAMPLE.with(|h| *h.borrow_mut() = Some(hook));
        }
        if let Some(hook) = self.at_leader_exit {
            super::run::AT_LEADER_EXIT.with(|h| *h.borrow_mut() = Some(hook));
        }
        if let Some(hook) = self.at_supervise_end {
            super::run::AT_SUPERVISE_END.with(|h| *h.borrow_mut() = Some(hook));
        }
    }
}

fn exchange(cfg: &Config, bytes: Vec<u8>) -> Reply {
    exchange_full(cfg, bytes, Hooks::default())
}

/// `stall_start`: the program's process stops before it reports (a hook that
/// only the tests' build has).
fn exchange_with(cfg: &Config, bytes: Vec<u8>, stall_start: bool) -> Reply {
    let hooks = Hooks {
        stall_start,
        ..Hooks::default()
    };
    exchange_full(cfg, bytes, hooks)
}

fn exchange_full(cfg: &Config, bytes: Vec<u8>, hooks: Hooks) -> Reply {
    exchange_as(cfg, bytes, hooks, launch_ok())
}

/// What `main` hands `serve` on a host that is prepared: the wrapper started
/// non-dumpable and by `sshd`, and `protect_process` worked. (This process is
/// none of these; the checks are tested one by one below.)
fn launch_ok() -> Launch {
    Launch {
        protected: true,
        launched_non_dumpable: true,
        started_by_sshd: true,
        request_read_by: None,
    }
}

fn exchange_as(cfg: &Config, bytes: Vec<u8>, hooks: Hooks, launch: Launch) -> Reply {
    let (r, w) = sys::pipe().unwrap();
    let cfg = cfg.clone();
    let server = std::thread::spawn(move || {
        hooks.install();
        let mut input = &bytes[..];
        let ok = serve(&cfg, &mut input, w.as_raw_fd(), launch);
        drop(w);
        ok
    });
    let mut reader = ResponseReader::new(File::from(r), u64::MAX);
    let (mut stdout, mut stderr, mut last) = (Vec::new(), Vec::new(), None);
    while let Some(f) = reader.next_frame().unwrap() {
        match f {
            ResponseFrame::Stdout(b) => stdout.extend_from_slice(&b),
            ResponseFrame::Stderr(b) => stderr.extend_from_slice(&b),
            f => last = Some(f),
        }
    }
    let ok = server.join().unwrap();
    Reply {
        stdout,
        stderr,
        last: last.expect("a final frame"),
        ok,
    }
}

fn run(h: &Host, request: &Request) -> Reply {
    exchange(&h.cfg, request.encode().unwrap().to_vec())
}

fn ended_ok(reply: &Reply) {
    let (exit, timed_out, clean) = reply.end();
    assert_eq!(exit, ExitStatus::Code(0));
    assert!(!timed_out && clean && reply.ok);
}

// ---- the decisions that do not need a run ----

#[test]
fn root_is_refused_as_the_real_or_the_effective_user() {
    assert!(identity_refusal(0, 1000).is_some());
    assert!(identity_refusal(1000, 0).is_some());
    assert!(identity_refusal(0, 0).is_some());
    assert!(identity_refusal(1000, 1000).is_none());
    let r = identity_refusal(0, 0).unwrap();
    assert_eq!(r.reason, ReasonCode::Uid0);
}

#[test]
fn a_request_may_not_set_what_the_wrapper_owns_or_refuses() {
    let h = host();
    for name in [
        "PATH",
        "path",
        "HOME",
        "USER",
        "LOGNAME",
        "LD_PRELOAD",
        "BASH_ENV",
    ] {
        let mut r = h.request(&["/bin/true"]);
        r.env.push(EnvVar::new(name, "x"));
        let refusal = check_request(&r).expect_err(name);
        assert_eq!(refusal.reason, ReasonCode::BadRequest, "{name}");
    }
    // Twice the same name, and a relative cwd.
    let mut r = h.request(&["/bin/true"]);
    r.env.push(EnvVar::new("TWICE", "1"));
    r.env.push(EnvVar::new("TWICE", "2"));
    assert!(check_request(&r).is_err());
    let mut r = h.request(&["/bin/true"]);
    r.cwd = Some(b"relative/dir".to_vec());
    assert!(check_request(&r).is_err());
    // An ordinary request passes.
    let mut r = h.request(&["/bin/true"]);
    r.env.push(EnvVar::new("API_KEY", "v"));
    r.cwd = Some(b"/tmp".to_vec());
    assert!(check_request(&r).is_ok());
}

#[test]
fn a_bare_program_name_is_found_only_on_the_fixed_path() {
    let h = host();
    let found = resolve_program(&h.cfg, b"sh").unwrap();
    assert!(found.starts_with(b"/") && found.ends_with(b"/sh"));
    // With a slash it is used as it is, found or not.
    assert_eq!(
        resolve_program(&h.cfg, b"./nowhere").unwrap(),
        b"./nowhere".to_vec()
    );
    for missing in [&b"no-such-program-here"[..], b".", b".."] {
        assert_eq!(
            resolve_program(&h.cfg, missing).err().unwrap().reason,
            ReasonCode::ProgramNotFound
        );
    }
}

// ---- the start of a run ----

#[test]
fn a_locale_the_request_sets_replaces_the_default_once() {
    let h = host();
    let mut r = h.request(&["/usr/bin/env"]);
    r.env.push(EnvVar::new("LANG", "de_DE.UTF-8"));
    let reply = run(&h, &r);
    ended_ok(&reply);
    let text = reply.stdout_text();
    let langs: Vec<&str> = text.lines().filter(|l| l.starts_with("LANG=")).collect();
    assert_eq!(langs, ["LANG=de_DE.UTF-8"]);
}

#[test]
fn what_the_request_sets_reaches_the_program_and_nothing_else_does() {
    let h = host();
    let mut r = h.request(&["/usr/bin/env"]);
    r.env.push(EnvVar::new("MY_SECRET", "s3cret-value"));
    let reply = run(&h, &r);
    ended_ok(&reply);
    let text = reply.stdout_text();
    let mut names: Vec<&str> = text.lines().map(|l| l.split_once('=').unwrap().0).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "FW_TEST_SCOPE",
            "HOME",
            "LANG",
            "LOGNAME",
            "MY_SECRET",
            "PATH",
            "TF_DATA_DIR",
            "TMPDIR",
            "USER"
        ]
    );
    let get = |n: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(&format!("{n}=")))
            .unwrap()
            .to_string()
    };
    assert_eq!(get("PATH"), FIXED_PATH.join(":"));
    assert_eq!(get("LANG"), "C.UTF-8");
    assert_eq!(get("MY_SECRET"), "s3cret-value");
    let account = sys::account(uid()).unwrap();
    assert_eq!(get("HOME").as_bytes(), account.home.as_slice());
    assert_eq!(get("USER").as_bytes(), account.name.as_slice());
    assert_eq!(get("LOGNAME"), get("USER"));
}

#[test]
fn the_secret_is_in_the_environment_but_not_in_argv_or_cmdline() {
    let h = host();
    let mut r = h.sh(r#"printf '%s\n' "$MY_SECRET"; tr '\0' ' ' < /proc/$$/cmdline"#);
    r.env.push(EnvVar::new("MY_SECRET", "s3cret-value"));
    let reply = run(&h, &r);
    ended_ok(&reply);
    let text = reply.stdout_text();
    let (first, cmdline) = text.split_once('\n').unwrap();
    assert_eq!(first, "s3cret-value");
    assert!(cmdline.contains("printf"), "{cmdline}");
    assert!(!cmdline.contains("s3cret"), "{cmdline}");
}

#[test]
fn there_is_no_shell_between_the_wrapper_and_the_program() {
    let h = host();
    let reply = run(&h, &h.request(&["echo", "$HOME;id", "`x`", "a b"]));
    ended_ok(&reply);
    assert_eq!(reply.stdout_text(), "$HOME;id `x` a b\n");
}

#[test]
fn the_program_runs_in_a_session_of_its_own_with_default_signals() {
    let h = host();
    let reply = run(&h, &h.request(&["cat", "/proc/self/stat"]));
    ended_ok(&reply);
    // pid (comm) state ppid pgrp session ...
    let text = reply.stdout_text();
    let after = text.rsplit_once(')').unwrap().1;
    let f: Vec<&str> = after.split_whitespace().collect();
    let pid = text.split_whitespace().next().unwrap();
    assert_eq!((f[2], f[3]), (pid, pid), "{text}");

    // SIGPIPE is not left ignored: `yes` ends quietly when `head` is done.
    let reply = run(&h, &h.sh("yes | head -n 1"));
    ended_ok(&reply);
    assert_eq!(reply.stdout_text(), "y\n");
    assert!(reply.stderr.is_empty(), "{:?}", reply.stderr);
}

#[test]
fn only_stdin_stdout_and_stderr_are_open_in_the_program() {
    let h = host();
    // An inheritable descriptor of the test's own, as sshd might have left one.
    let leaked = File::open("/dev/null").unwrap();
    // SAFETY: clearing close-on-exec on a descriptor we own.
    unsafe {
        let flags = libc::fcntl(leaked.as_raw_fd(), libc::F_GETFD);
        libc::fcntl(leaked.as_raw_fd(), libc::F_SETFD, flags & !libc::FD_CLOEXEC);
    }
    let reply = run(&h, &h.request(&["ls", "/proc/self/fd"]));
    ended_ok(&reply);
    let mut fds: Vec<u32> = reply
        .stdout_text()
        .lines()
        .map(|l| l.parse().unwrap())
        .collect();
    fds.sort_unstable();
    // 0, 1, 2 and the descriptor `ls` opens for the directory itself.
    assert!(fds.len() <= 4 && fds.iter().all(|f| *f <= 3), "{fds:?}");
    drop(leaked);
}

#[test]
fn the_working_directory_is_the_one_asked_or_the_home() {
    let h = host();
    let mut r = h.request(&["pwd"]);
    r.cwd = Some(b"/usr".to_vec());
    let reply = run(&h, &r);
    ended_ok(&reply);
    assert_eq!(reply.stdout_text(), "/usr\n");

    let home = sys::account(uid()).unwrap().home;
    if Path::new(std::str::from_utf8(&home).unwrap()).is_dir() {
        let reply = run(&h, &h.request(&["pwd", "-P"]));
        ended_ok(&reply);
        let want = fs::canonicalize(std::str::from_utf8(&home).unwrap()).unwrap();
        assert_eq!(reply.stdout_text().trim_end(), want.to_str().unwrap());
    }

    let mut r = h.request(&["pwd"]);
    r.cwd = Some(b"/no/such/directory".to_vec());
    let reply = run(&h, &r);
    assert_eq!(reply.refusal(), ReasonCode::CwdUnavailable);
    assert!(!reply.ok);
    assert_eq!(h.live_processes(), 0);
}

#[test]
fn the_wrapper_is_not_dumpable_but_the_program_is() {
    // The wrapper holds the decoded request, possibly for a long wait for
    // the lock, so a process of the same user must not read its memory,
    // environment or descriptors (through `ptrace` or `/proc/PID/mem`): it
    // makes itself non-dumpable before it reads the request. The program is
    // another matter: `execve` makes it dumpable again, and it can read
    // itself. Here the wrapper is this test process, the program's parent.
    let h = host();
    // What `main` does first of all.
    assert!(protect_process());
    let reply = run(
        &h,
        &h.sh("cat /proc/self/environ >/dev/null && echo self-ok;                if true < /proc/$PPID/environ 2>/dev/null; then echo parent-readable;                else echo parent-denied; fi;                if true < /proc/$PPID/mem 2>/dev/null; then echo mem-readable;                else echo mem-denied; fi"),
    );
    ended_ok(&reply);
    assert_eq!(reply.stdout_text(), "self-ok\nparent-denied\nmem-denied\n");
    // SAFETY: PR_GET_DUMPABLE takes no pointers.
    assert_eq!(unsafe { libc::prctl(libc::PR_GET_DUMPABLE) }, 0);
}

/// Reads nothing and says so: a request that was never to be read.
struct NoRead(Arc<AtomicBool>);

impl Read for NoRead {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        self.0.store(true, Ordering::SeqCst);
        Ok(0)
    }
}

/// The refusal `serve` gives for a launch, and whether it read the request.
fn refused_launch(h: &Host, launch: Launch) -> (ReasonCode, String, bool) {
    let (r, w) = sys::pipe().unwrap();
    let read = Arc::new(AtomicBool::new(false));
    let ok = serve(&h.cfg, &mut NoRead(read.clone()), w.as_raw_fd(), launch);
    drop(w);
    assert!(!ok);
    let mut reader = ResponseReader::new(File::from(r), u64::MAX);
    let Some(ResponseFrame::Refused { reason, message }) = reader.next_frame().unwrap() else {
        panic!("not a refusal")
    };
    assert!(reader.next_frame().unwrap().is_none());
    (reason, message, read.load(Ordering::SeqCst))
}

#[test]
fn a_host_that_would_not_make_the_wrapper_non_dumpable_is_refused() {
    // `main` calls `protect_process` and hands the result to `serve`, which
    // refuses the request once the writer exists, before it reads a byte.
    let h = host();
    let (reason, message, read) = refused_launch(
        &h,
        Launch {
            protected: false,
            ..launch_ok()
        },
    );
    assert_eq!(reason, ReasonCode::HostNotPrepared);
    assert!(message.contains("protect the request"), "{message}");
    assert!(!read);
    assert_eq!(h.live_processes(), 0);
}

#[test]
fn a_wrapper_that_was_started_readable_is_refused_before_the_request_is_read() {
    let h = host();
    let (reason, message, read) = refused_launch(
        &h,
        Launch {
            launched_non_dumpable: false,
            ..launch_ok()
        },
    );
    assert_eq!(reason, ReasonCode::HostNotPrepared);
    assert!(
        message.contains("started readable") && message.contains("0711"),
        "{message}"
    );
    assert!(!read);
    // Through a whole exchange as well: one refusal frame, nothing run.
    let reply = exchange_as(
        &h.cfg,
        h.request(&["/bin/true"]).encode().unwrap().to_vec(),
        Hooks::default(),
        Launch {
            launched_non_dumpable: false,
            ..launch_ok()
        },
    );
    assert_eq!(reply.refusal(), ReasonCode::HostNotPrepared);
    assert!(!reply.ok);
    assert_eq!(h.live_processes(), 0);
}

#[test]
fn a_wrapper_that_sshd_did_not_start_directly_is_refused_before_the_request_is_read() {
    let h = host();
    let (reason, message, read) = refused_launch(
        &h,
        Launch {
            started_by_sshd: false,
            ..launch_ok()
        },
    );
    assert_eq!(reason, ReasonCode::HostNotPrepared);
    assert!(message.contains("login shell"), "{message}");
    assert!(!read);
    // The two messages are different, so the operator knows which to fix.
    let (_, other, _) = refused_launch(
        &h,
        Launch {
            launched_non_dumpable: false,
            ..launch_ok()
        },
    );
    assert_ne!(message, other);
    assert_eq!(h.live_processes(), 0);
}

/// Run as the child of `a_file_the_user_cannot_read_starts_non_dumpable`: it
/// says on stderr what `launched_non_dumpable` found, as the first thing this
/// process did. Anywhere else (no `FW_LAUNCH_PROBE`) it does nothing.
#[test]
fn probe_launch_flags() {
    if std::env::var_os("FW_LAUNCH_PROBE").is_some() {
        eprintln!("launched_non_dumpable={}", launched_non_dumpable());
    }
}

#[test]
fn a_file_the_user_cannot_read_starts_non_dumpable() {
    // The kernel makes a process non-dumpable at `execve` of a file its
    // caller cannot read (with `fs.suid_dumpable` 0 or 2), and that is what an
    // installed wrapper relies on (owned by root, mode 0711: not readable by
    // the run user). Here: a copy of this test executable, run as its own
    // owner, with mode 0755 (readable: dumpable) and with mode 0111 (not
    // readable by its owner either).
    // The copies are made next to the test executable, on a filesystem that
    // can execute (the temporary directory may be mounted `noexec`).
    let exe = std::env::current_exe().unwrap();
    let tmp = tempfile::Builder::new()
        .prefix("fw-probe-")
        .tempdir_in(exe.parent().unwrap())
        .unwrap();
    let probe = |mode: u32| -> String {
        let copy = tmp.path().join(format!("probe-{mode:o}"));
        fs::copy(&exe, &copy).unwrap();
        fs::set_permissions(&copy, fs::Permissions::from_mode(mode)).unwrap();
        // Another test's `fork` can hold the copy's write descriptor open for
        // a moment, and `execve` then fails with `ETXTBSY`: try again.
        for _ in 0..100 {
            match std::process::Command::new(&copy)
                .args(["probe_launch_flags", "--nocapture", "--test-threads=1"])
                .env("FW_LAUNCH_PROBE", "1")
                .output()
            {
                Ok(out) => return String::from_utf8_lossy(&out.stderr).into_owned(),
                Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(e) => panic!("{e}"),
            }
        }
        panic!("the copy stayed busy")
    };
    let readable = probe(0o755);
    assert!(
        readable.contains("launched_non_dumpable=false"),
        "{readable}"
    );
    // A host with `fs.suid_dumpable` 1 gives no protection to any file, and
    // the wrapper refuses it for that: nothing to check there.
    let suid_dumpable = fs::read_to_string("/proc/sys/fs/suid_dumpable").unwrap_or_default();
    if suid_dumpable.trim() != "1" && uid() != 0 {
        let unreadable = probe(0o111);
        assert!(
            unreadable.contains("launched_non_dumpable=true"),
            "{unreadable}"
        );
    }
}

#[test]
fn a_program_that_is_not_there_or_cannot_run_is_refused() {
    let h = host();
    let reply = run(&h, &h.request(&["no-such-program-here"]));
    assert_eq!(reply.refusal(), ReasonCode::ProgramNotFound);
    let reply = run(&h, &h.request(&["/no/such/program"]));
    assert_eq!(reply.refusal(), ReasonCode::ProgramNotFound);
    // A directory is not something to execute.
    let reply = run(&h, &h.request(&["/usr"]));
    assert_eq!(reply.refusal(), ReasonCode::ExecFailed);
    // A file that is there but not executable.
    let f = h._tmp.path().join("plain");
    fs::write(&f, "echo hi\n").unwrap();
    let reply = run(&h, &h.request(&[f.to_str().unwrap()]));
    assert_eq!(reply.refusal(), ReasonCode::ExecFailed);
}

#[test]
fn a_refusal_says_nothing_of_the_request() {
    let h = host();
    let mut r = h.request(&["no-such-program-xyz-secret"]);
    r.env.push(EnvVar::new("TOKEN", "tok-tok-tok"));
    r.cwd = Some(b"/secret/dir".to_vec());
    let reply = run(&h, &r);
    let ResponseFrame::Refused { reason, message } = &reply.last else {
        panic!()
    };
    for text in [reason.as_str(), message.as_str()] {
        assert!(!text.contains("xyz") && !text.contains("tok-") && !text.contains("secret"));
    }
}

#[test]
fn a_request_that_cannot_be_read_is_refused_as_a_bad_request() {
    let h = host();
    for bytes in [
        Vec::new(),
        b"not a request at all".to_vec(),
        // Valid except that it has no timeout.
        {
            let mut v = crate::frame::Request::encode(&h.request(&["/bin/true"]))
                .unwrap()
                .to_vec();
            // Drop the 13-byte timeout field at the end and fix the length.
            v.truncate(v.len() - 13);
            let body = (v.len() - 10) as u32;
            v[6..10].copy_from_slice(&body.to_be_bytes());
            v
        },
    ] {
        let reply = exchange(&h.cfg, bytes);
        assert_eq!(reply.refusal(), ReasonCode::BadRequest);
        assert!(!reply.ok);
    }
    // And over the wire: a name the wrapper owns.
    let mut r = h.request(&["/bin/true"]);
    r.env.push(EnvVar::new("PATH", "/evil"));
    assert_eq!(run(&h, &r).refusal(), ReasonCode::BadRequest);
}

// ---- the run ----

#[test]
fn stdin_reaches_the_program_including_a_large_one() {
    let h = host();
    let mut r = h.request(&["cat"]);
    r.stdin = Zeroizing::new(b"hello\nworld\0\xff".to_vec());
    let reply = run(&h, &r);
    ended_ok(&reply);
    assert_eq!(reply.stdout, b"hello\nworld\0\xff");

    // Over 1 MiB in, the same back: neither pipe may stall the other.
    let big: Vec<u8> = (0..3 * 1024 * 1024 + 17).map(|i| (i % 251) as u8).collect();
    let mut r = h.request(&["cat"]);
    r.stdin = Zeroizing::new(big.clone());
    let reply = run(&h, &r);
    ended_ok(&reply);
    assert_eq!(reply.stdout.len(), big.len());
    assert!(reply.stdout == big);
    // A program that never reads its stdin does not hold the wrapper up.
    let mut r = h.request(&["true"]);
    r.stdin = Zeroizing::new(vec![7u8; 2 * 1024 * 1024]);
    ended_ok(&run(&h, &r));
}

#[test]
fn stdout_and_stderr_arrive_apart_and_in_order() {
    let h = host();
    let script = "for i in 1 2 3; do echo out$i; echo err$i >&2; done";
    let reply = run(&h, &h.sh(script));
    ended_ok(&reply);
    assert_eq!(reply.stdout_text(), "out1\nout2\nout3\n");
    assert_eq!(reply.stderr, b"err1\nerr2\nerr3\n");
}

#[test]
fn the_exit_code_and_the_signal_are_reported() {
    let h = host();
    let (exit, timed_out, clean) = run(&h, &h.sh("exit 7")).end();
    assert_eq!((exit, timed_out, clean), (ExitStatus::Code(7), false, true));
    let (exit, timed_out, clean) = run(&h, &h.sh("kill -9 $$")).end();
    assert_eq!(
        (exit, timed_out, clean),
        (ExitStatus::Signal(9), false, true)
    );
    let (exit, ..) = run(&h, &h.request(&["/bin/false"])).end();
    assert_eq!(exit, ExitStatus::Code(1));
}

/// Whether `pid` is a live process: not gone, and not a zombie (one that
/// only its parent can remove).
fn pid_alive(pid: u32) -> bool {
    match fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => !matches!(
            stat.rsplit_once(')')
                .and_then(|(_, r)| r.split_whitespace().next()),
            Some("Z" | "X")
        ),
        Err(_) => false,
    }
}

/// Runs `request` and says whether the process whose pid the program wrote
/// to `pidfile` was alive when the supervisor returned: that is, before the
/// sweep after the run, which would kill it anyway.
fn run_checking_worker(h: &Host, request: &Request, pidfile: &Path) -> (Reply, bool) {
    let alive = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let (flag, file) = (alive.clone(), pidfile.to_path_buf());
    let hook = Box::new(move || {
        let pid: u32 = fs::read_to_string(&file)
            .expect("the worker wrote its pid")
            .trim()
            .parse()
            .unwrap();
        flag.store(pid_alive(pid), Ordering::SeqCst);
    });
    let hooks = Hooks {
        at_supervise_end: Some(hook),
        ..Hooks::default()
    };
    let reply = exchange_full(&h.cfg, request.encode().unwrap().to_vec(), hooks);
    (reply, alive.load(Ordering::SeqCst))
}

#[test]
fn a_timeout_ends_the_whole_process_group() {
    let h = host();
    // The shell and both sleeps are one group; none may outlive the run, and
    // the worker is gone when the supervisor returns, not only after the
    // sweep.
    let pidfile = h._tmp.path().join("worker.pid");
    let mut r = h.sh(&format!(
        "sleep 100 & echo $! > {}; sleep 100",
        pidfile.display()
    ));
    r.timeout_ms = 500;
    let started = Instant::now();
    let (reply, worker_alive) = run_checking_worker(&h, &r, &pidfile);
    let (exit, timed_out, clean) = reply.end();
    assert!(timed_out && clean && reply.ok);
    assert_eq!(exit, ExitStatus::Signal(15));
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(!worker_alive, "the worker outlived the supervisor");
    assert_eq!(h.live_processes(), 0);
}

#[test]
fn a_program_that_ignores_sigterm_is_killed_after_the_grace() {
    let h = host();
    let pidfile = h._tmp.path().join("worker.pid");
    let mut r = h.sh(&format!(
        "trap '' TERM; sleep 100 & echo $! > {}; wait",
        pidfile.display()
    ));
    r.timeout_ms = 400;
    let started = Instant::now();
    let (reply, worker_alive) = run_checking_worker(&h, &r, &pidfile);
    let (exit, timed_out, clean) = reply.end();
    assert!(timed_out && clean);
    assert_eq!(exit, ExitStatus::Signal(9));
    // The limit, then the grace (300 ms here), and not much more.
    assert!(started.elapsed() >= Duration::from_millis(700));
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(!worker_alive, "the worker outlived the supervisor");
    assert_eq!(h.live_processes(), 0);
}

#[test]
fn a_worker_that_outlives_the_leader_gets_its_grace() {
    let mut h = host();
    h.cfg.grace = Duration::from_secs(3);
    let done = h._tmp.path().join("worker.done");
    let pidfile = h._tmp.path().join("worker.pid");
    // The leader has no handler: SIGTERM ends it at once. The worker takes
    // 300 ms to finish what it was doing after SIGTERM, and says so.
    let mut r = h.sh(&format!(
        "( trap 'sleep 0.3; touch {done}; exit 0' TERM; while :; do sleep 0.05; done ) & \
         echo $! > {pid}; wait",
        done = done.display(),
        pid = pidfile.display()
    ));
    r.timeout_ms = 500;
    let started = Instant::now();
    let (reply, worker_alive) = run_checking_worker(&h, &r, &pidfile);
    let (exit, timed_out, clean) = reply.end();
    assert_eq!(exit, ExitStatus::Signal(15));
    assert!(timed_out && clean && reply.ok);
    assert!(done.exists(), "the worker was killed in its grace");
    assert!(!worker_alive);
    // The supervisor waited for the worker, not for the whole grace.
    assert!(started.elapsed() < Duration::from_millis(2500));
    assert_eq!(h.live_processes(), 0);
}

#[test]
fn output_past_the_ceiling_with_the_leader_gone_still_signals_the_group() {
    // The leader exits at once and is not reaped before the supervisor's
    // last signal, so it stays a zombie. A worker it left holds the pipes: it
    // waits until the leader is a zombie (or gone), and only then writes past
    // the ceiling, so the ceiling is always crossed with the leader already
    // gone. The worker must be sent SIGTERM (it says so by touching `done`),
    // not just swept. When the supervisor first sees the leader gone it is
    // held (a hook, installed on the serving thread) until the worker has
    // written, so its fast path cannot come first. The payload (3000 bytes)
    // is under a page, so it is one write and arrives whole.
    let mut h = host();
    h.cfg.output_ceiling = 2000;
    let done = h._tmp.path().join("worker.done");
    let ready = h._tmp.path().join("worker.ready");
    let wrote = h._tmp.path().join("worker.wrote");
    let script = format!(
        "leader=$$; big=$(yes x | head -c 3000);          ( trap 'touch {done}; exit 0' TERM; touch {ready};            while read -r _ _ state _ < /proc/$leader/stat 2>/dev/null && [ \"$state\" != Z ]; do :; done;            printf %s \"$big\"; touch {wrote}; while :; do sleep 0.05; done ) &          while [ ! -e {ready} ]; do sleep 0.01; done; exit 0",
        done = done.display(),
        ready = ready.display(),
        wrote = wrote.display()
    );
    let wait_for = wrote.clone();
    let ran = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = ran.clone();
    let hooks = Hooks {
        at_leader_exit: Some(Box::new(move || {
            flag.store(true, Ordering::SeqCst);
            let until = Instant::now() + Duration::from_secs(5);
            while !wait_for.exists() && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(5));
            }
        })),
        ..Hooks::default()
    };
    let started = Instant::now();
    let reply = exchange_full(&h.cfg, h.sh(&script).encode().unwrap().to_vec(), hooks);
    assert!(ran.load(Ordering::SeqCst), "the leader-exit hook never ran");
    assert!(
        wrote.exists(),
        "the worker had not written when it was held"
    );
    let (exit, timed_out, clean) = reply.end();
    assert_eq!(exit, ExitStatus::Code(0));
    assert!(!timed_out && clean);
    assert!(done.exists(), "the worker was not given SIGTERM");
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(h.live_processes(), 0);
}

#[test]
fn a_program_ended_for_the_ceiling_finishes_its_cleanup_without_a_sigpipe() {
    // The relay stops forwarding at the ceiling and ends the run with
    // SIGTERM. It keeps reading the program's pipes (and throws what it
    // reads away) until the group is gone, so what the program writes while
    // it cleans up does not kill it with SIGPIPE: the cleanup reaches its
    // last step, which touches `done`.
    let mut h = host();
    h.cfg.output_ceiling = 2000;
    h.cfg.grace = Duration::from_secs(5);
    let done = h._tmp.path().join("cleanup.done");
    let script = format!(
        "trap 'sleep 0.2; echo bye; echo bye >&2; head -c 3000 /dev/zero; touch {done}; exit 0' TERM;          head -c 3000 /dev/zero; while :; do sleep 0.05; done",
        done = done.display()
    );
    let reply = run(&h, &h.sh(&script));
    let (exit, timed_out, clean) = reply.end();
    assert!(!timed_out && clean && reply.ok);
    assert_eq!(exit, ExitStatus::Code(0), "the cleanup was cut short");
    assert!(done.exists(), "the cleanup did not finish");
    // Only the bytes up to the ceiling and one more went out.
    assert_eq!(reply.stdout.len() + reply.stderr.len(), 2001);
    assert_eq!(h.live_processes(), 0);
}

#[test]
fn what_a_timed_out_run_printed_still_arrives() {
    let h = host();
    let mut r = h.sh("echo before; sleep 100");
    r.timeout_ms = 500;
    let reply = run(&h, &r);
    assert!(reply.end().1);
    assert_eq!(reply.stdout_text(), "before\n");
}

#[test]
fn a_daemonised_leftover_is_swept_and_reported_clean() {
    let h = host();
    let reply = run(
        &h,
        &h.sh("setsid sleep 100 </dev/null >/dev/null 2>&1 & echo started"),
    );
    ended_ok(&reply);
    assert_eq!(reply.stdout_text(), "started\n");
    assert_eq!(h.live_processes(), 0, "the leftover is still alive");
    // The user is settled: no marker, and the next run goes ahead.
    let own = h.cfg.state_dir.join(uid().to_string());
    assert!(!own.join("unsettled").exists());
    ended_ok(&run(&h, &h.request(&["true"])));
}

/// A made-up `/proc`, empty to begin with, that a run can fill with one
/// process of this user that no signal removes (pid 1, which a user other
/// than root cannot signal), so that a sweep cannot succeed. Returns the
/// shell command that adds the process, or `None` when this process could
/// signal pid 1 after all.
fn proc_that_cannot_be_killed(h: &mut Host) -> Option<String> {
    // SAFETY: signal 0 only checks whether a signal could be sent.
    if unsafe { libc::kill(1, 0) } == 0 {
        eprintln!("skipped: this user can signal pid 1");
        return None;
    }
    let root = h._tmp.path().join("proc");
    fs::create_dir_all(&root).unwrap();
    h.cfg.proc_root = root.clone();
    h.cfg.sweep_scope = None;
    let (r, u) = (root.display(), uid());
    Some(format!(
        r"mkdir -p {r}/1 && printf 'State:\tS\nPPid:\t0\nUid:\t{u}\t{u}\t{u}\t{u}\n' > {r}/1/status && printf '1 (x) S 0 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 1000\n' > {r}/1/stat"
    ))
}

#[test]
fn a_leftover_that_cannot_be_killed_is_reported_and_marks_the_user_unsettled() {
    let mut h = host();
    let Some(make) = proc_that_cannot_be_killed(&mut h) else {
        return;
    };
    // The leftover appears during the run, so the sweep before it is clean.
    let reply = run(&h, &h.sh(&make));
    let (exit, timed_out, clean) = reply.end();
    assert_eq!(
        (exit, timed_out, clean),
        (ExitStatus::Code(0), false, false)
    );
    let marker = h.cfg.state_dir.join(uid().to_string()).join("unsettled");
    assert!(marker.exists());

    // While the leftover stays, every new run is refused as unsettled and the
    // marker stays.
    let reply = run(&h, &h.request(&["true"]));
    assert_eq!(reply.refusal(), ReasonCode::Unsettled);
    assert!(marker.exists());

    // The marker is only a report: with it gone (deleted, or never written),
    // the sweep before the run still finds the leftover, refuses, and writes
    // the marker again.
    fs::remove_file(&marker).unwrap();
    let reply = run(&h, &h.request(&["true"]));
    assert_eq!(reply.refusal(), ReasonCode::Unsettled);
    assert!(marker.exists());
}

#[test]
fn a_leftover_is_swept_before_a_run_even_when_no_marker_exists() {
    let h = host();
    let marker = h.cfg.state_dir.join(uid().to_string()).join("unsettled");
    assert!(!marker.exists());
    let (name, value) = h.scope.split_once('=').unwrap();
    let mut stray = std::process::Command::new("sleep")
        .arg("100")
        .env_clear()
        .env(name, value)
        .spawn()
        .unwrap();
    assert_eq!(h.live_processes(), 1);
    // The program itself looks: by the time it runs, the stray is dead (a
    // zombie, until this test reaps it). The sweep after the run would kill
    // it too, so only the program can tell the two sweeps apart.
    let script = format!(
        "if grep -q '^State:.Z' /proc/{}/status; then echo gone; else echo alive; fi",
        stray.id()
    );
    let reply = run(&h, &h.sh(&script));
    ended_ok(&reply);
    assert_eq!(reply.stdout_text(), "gone\n");
    stray.wait().unwrap();
}

#[test]
fn an_unsettled_marker_is_cleared_by_a_sweep_that_finds_nothing() {
    let h = host();
    let marker = h.cfg.state_dir.join(uid().to_string()).join("unsettled");
    fs::write(&marker, "").unwrap();
    // A leftover that the sweep can kill (it carries the scope entry).
    let mut stray = std::process::Command::new("sleep")
        .arg("100")
        .env_clear()
        .env(
            h.scope.split_once('=').unwrap().0,
            h.scope.split_once('=').unwrap().1,
        )
        .spawn()
        .unwrap();
    assert_eq!(h.live_processes(), 1);
    ended_ok(&run(&h, &h.request(&["true"])));
    assert!(!marker.exists());
    assert_eq!(stray.wait().unwrap().code(), None, "it was killed");
    assert_eq!(h.live_processes(), 0);
}

#[test]
fn output_past_the_ceiling_is_cut_one_byte_over_and_the_run_ended() {
    let mut h = host();
    h.cfg.output_ceiling = 5000;
    let started = Instant::now();
    let reply = run(&h, &h.request(&["yes"]));
    // One byte more than the ceiling is sent, so the reader can see it passed.
    assert_eq!(reply.stdout.len() + reply.stderr.len(), 5001);
    let (exit, timed_out, clean) = reply.end();
    assert!(!timed_out && clean);
    assert!(matches!(exit, ExitStatus::Signal(15 | 13)), "{exit:?}");
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(h.live_processes(), 0);

    // A reader with the same ceiling refuses the whole output.
    let mut cfg = h.cfg.clone();
    cfg.output_ceiling = 5000;
    let (r, w) = sys::pipe().unwrap();
    let bytes = run_bytes(&h, &["yes"]);
    let server = std::thread::spawn(move || {
        let mut input = &bytes[..];
        serve(&cfg, &mut input, w.as_raw_fd(), launch_ok());
    });
    let mut reader = ResponseReader::new(File::from(r), 5000);
    let outcome = loop {
        match reader.next_frame() {
            Ok(Some(_)) => continue,
            other => break other,
        }
    };
    server.join().unwrap();
    assert!(outcome.err().unwrap().is_over_ceiling());
}

fn run_bytes(h: &Host, argv: &[&str]) -> Vec<u8> {
    h.request(argv).encode().unwrap().to_vec()
}

/// Waits until the run's program is going (a live process carries the
/// host's scope, which only the program's `execve` gives it). A fixed sleep
/// is not enough: on a loaded machine the sweep before the run, and the
/// start, can take longer than any fixed time, and a test that acts before
/// the run is going tests something else.
fn wait_until_running(h: &Host) {
    let give_up = Instant::now() + Duration::from_secs(20);
    while h.live_processes() == 0 {
        assert!(Instant::now() < give_up, "the run never started");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn a_closed_channel_ends_the_run() {
    let h = host();
    let (r, w) = sys::pipe().unwrap();
    let cfg = h.cfg.clone();
    let bytes = run_bytes(&h, &["sleep", "100"]);
    let server = std::thread::spawn(move || {
        let mut input = &bytes[..];
        let ok = serve(&cfg, &mut input, w.as_raw_fd(), launch_ok());
        (ok, Instant::now())
    });
    // Ferrowarden goes away without reading anything, once the run is going.
    wait_until_running(&h);
    assert_eq!(h.live_processes(), 1, "the run should be going");
    let closed = Instant::now();
    drop(r);
    let (ok, ended) = server.join().unwrap();
    assert!(!ok, "there was nobody to tell");
    let took = ended.duration_since(closed);
    assert!(took < Duration::from_secs(5), "{took:?}");
    assert_eq!(h.live_processes(), 0);
}

#[test]
fn a_closed_channel_while_output_is_flowing_ends_the_run() {
    let h = host();
    let (r, w) = sys::pipe().unwrap();
    let cfg = h.cfg.clone();
    let bytes = run_bytes(&h, &["yes"]);
    let server = std::thread::spawn(move || {
        let mut input = &bytes[..];
        serve(&cfg, &mut input, w.as_raw_fd(), launch_ok())
    });
    // Read a little, then go away.
    let mut file = File::from(r);
    let mut buf = [0u8; 4096];
    file.read_exact(&mut buf).unwrap();
    drop(file);
    assert!(!server.join().unwrap());
    assert_eq!(h.live_processes(), 0);
}

#[test]
fn a_second_run_waits_for_the_lock_then_is_busy() {
    let h = host();
    let lock_path = h.cfg.state_dir.join("locks").join(uid().to_string());
    let held = File::open(&lock_path).unwrap();
    // SAFETY: flock on a descriptor we hold open.
    assert_eq!(unsafe { libc::flock(held.as_raw_fd(), libc::LOCK_EX) }, 0);

    let mut r = h.request(&["true"]);
    r.timeout_ms = 400;
    let started = Instant::now();
    let reply = run(&h, &r);
    assert_eq!(reply.refusal(), ReasonCode::TargetBusy);
    assert!(started.elapsed() >= Duration::from_millis(400));
    assert!(started.elapsed() < Duration::from_secs(5));

    // Released while it waits: the wait ends and the run goes ahead.
    let mut r = h.request(&["echo", "got-it"]);
    r.timeout_ms = 10_000;
    let bytes = r.encode().unwrap().to_vec();
    let cfg = h.cfg.clone();
    let waiter = std::thread::spawn(move || exchange(&cfg, bytes));
    std::thread::sleep(Duration::from_millis(300));
    drop(held);
    let reply = waiter.join().unwrap();
    ended_ok(&reply);
    assert_eq!(reply.stdout_text(), "got-it\n");
}

#[test]
fn runs_one_after_another_each_take_and_free_the_lock() {
    let h = host();
    for i in 0..3 {
        let reply = run(&h, &h.request(&["echo", &i.to_string()]));
        ended_ok(&reply);
        assert_eq!(reply.stdout_text(), format!("{i}\n"));
    }
}

// ---- the state directory ----

#[test]
fn a_state_directory_that_is_not_as_install_leaves_it_is_not_used() {
    let ok = |h: &Host| run(h, &h.request(&["true"]));

    // Missing.
    let mut h = host();
    h.cfg.state_dir = h._tmp.path().join("absent");
    assert_eq!(ok(&h).refusal(), ReasonCode::HostNotPrepared);

    // Not owned by the expected owner (root, in the installed binary).
    let mut h = host();
    h.cfg.state_owner = uid() + 1;
    assert_eq!(ok(&h).refusal(), ReasonCode::HostNotPrepared);

    // Group or other writable.
    for mode in [0o775, 0o757, 0o777] {
        let h = host();
        fs::set_permissions(&h.cfg.state_dir, fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(ok(&h).refusal(), ReasonCode::HostNotPrepared, "{mode:o}");
    }

    // The user's own directory missing, open to others, or a link.
    let h = host();
    let own = h.cfg.state_dir.join(uid().to_string());
    fs::set_permissions(&own, fs::Permissions::from_mode(0o750)).unwrap();
    assert_eq!(ok(&h).refusal(), ReasonCode::HostNotPrepared);
    fs::set_permissions(&own, fs::Permissions::from_mode(0o700)).unwrap();
    ended_ok(&ok(&h));
    fs::remove_dir_all(&own).unwrap();
    assert_eq!(ok(&h).refusal(), ReasonCode::HostNotPrepared);
    let elsewhere = h._tmp.path().join("elsewhere");
    fs::create_dir(&elsewhere).unwrap();
    fs::set_permissions(&elsewhere, fs::Permissions::from_mode(0o700)).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &own).unwrap();
    assert_eq!(ok(&h).refusal(), ReasonCode::HostNotPrepared);

    // The lock, which install makes and the wrapper never creates: missing,
    // a link, open to group or other in any way (a run user's lock that any
    // local user could `flock` would keep it out), a second name for it, or a
    // directory.
    let lock_of = |h: &Host| h.cfg.state_dir.join("locks").join(uid().to_string());
    let h = host();
    fs::remove_file(lock_of(&h)).unwrap();
    assert_eq!(ok(&h).refusal(), ReasonCode::HostNotPrepared);
    assert!(!lock_of(&h).exists(), "the wrapper must not create it");
    std::os::unix::fs::symlink("/etc/hostname", lock_of(&h)).unwrap();
    assert_eq!(ok(&h).refusal(), ReasonCode::HostNotPrepared);

    for mode in [0o644, 0o640, 0o604, 0o664, 0o646, 0o666, 0o060, 0o006] {
        let h = host();
        fs::set_permissions(lock_of(&h), fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(ok(&h).refusal(), ReasonCode::HostNotPrepared, "{mode:o}");
    }

    let h = host();
    fs::hard_link(
        lock_of(&h),
        h.cfg.state_dir.join(uid().to_string()).join("l2"),
    )
    .unwrap();
    assert_eq!(ok(&h).refusal(), ReasonCode::HostNotPrepared);

    let h = host();
    fs::remove_file(lock_of(&h)).unwrap();
    fs::create_dir(lock_of(&h)).unwrap();
    assert_eq!(ok(&h).refusal(), ReasonCode::HostNotPrepared);

    // The `locks` directory: missing, a link, or writable by group or other.
    let h = host();
    fs::remove_dir_all(h.cfg.state_dir.join("locks")).unwrap();
    assert_eq!(ok(&h).refusal(), ReasonCode::HostNotPrepared);
    let elsewhere = h._tmp.path().join("elsewhere-locks");
    fs::create_dir(&elsewhere).unwrap();
    fs::set_permissions(&elsewhere, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(elsewhere.join(uid().to_string()), "").unwrap();
    std::os::unix::fs::symlink(&elsewhere, h.cfg.state_dir.join("locks")).unwrap();
    assert_eq!(ok(&h).refusal(), ReasonCode::HostNotPrepared);
    for mode in [0o775, 0o757] {
        let h = host();
        fs::set_permissions(
            h.cfg.state_dir.join("locks"),
            fs::Permissions::from_mode(mode),
        )
        .unwrap();
        assert_eq!(ok(&h).refusal(), ReasonCode::HostNotPrepared, "{mode:o}");
    }
}

#[test]
fn a_run_user_that_unlinks_its_lock_cannot_overlap_runs() {
    // The lock is where the run user cannot unlink it, so the file a second
    // run locks is the file the first holds. The run user owns the file (0600,
    // as install makes it) but not `locks/`: on a host that is root's and
    // 0755, here the test user owns it, so it is made unwritable (0555) to
    // stand for "no write access for the run user", which the wrapper accepts.
    let h = host();
    let locks = h.cfg.state_dir.join("locks");
    let lock = locks.join(uid().to_string());
    {
        use std::os::unix::fs::MetadataExt;
        let m = fs::metadata(&lock).unwrap();
        assert_eq!((m.uid(), m.mode() & 0o777), (uid(), 0o600));
    }
    fs::set_permissions(&locks, fs::Permissions::from_mode(0o555)).unwrap();
    let unlinked = fs::remove_file(&lock);
    assert_eq!(
        unlinked.map_err(|e| e.kind()),
        Err(std::io::ErrorKind::PermissionDenied)
    );
    assert!(lock.is_file());
    // Nor can another file be put in its place.
    assert!(File::create(locks.join("other")).is_err());
    let user_dir = h.cfg.state_dir.join(uid().to_string());
    let held = File::open(&lock).unwrap();
    // SAFETY: flock on a descriptor we hold open.
    assert_eq!(unsafe { libc::flock(held.as_raw_fd(), libc::LOCK_EX) }, 0);
    let mut r = h.request(&["true"]);
    r.timeout_ms = 300;
    assert_eq!(run(&h, &r).refusal(), ReasonCode::TargetBusy);
    // And nothing is made in the user's own directory but the marker.
    let names: Vec<_> = fs::read_dir(&user_dir).unwrap().flatten().collect();
    assert!(names.is_empty(), "{names:?}");
    // Let the temporary directory be removed.
    fs::set_permissions(&locks, fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn a_fifo_at_the_lock_path_is_refused_and_does_not_block() {
    let h = host();
    let lock = h.cfg.state_dir.join("locks").join(uid().to_string());
    fs::remove_file(&lock).unwrap();
    let c = std::ffi::CString::new(lock.to_str().unwrap()).unwrap();
    // SAFETY: mkfifo on a valid C string.
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o644) }, 0);
    // A blocking open of a FIFO waits for a writer: run it where a hang can
    // be seen as one.
    let bytes = run_bytes(&h, &["true"]);
    let cfg = h.cfg.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(exchange(&cfg, bytes).refusal());
    });
    let refusal = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("the wrapper blocked on the FIFO");
    assert_eq!(refusal, ReasonCode::HostNotPrepared);
}

#[test]
fn the_lock_and_marker_are_not_inherited_by_the_program() {
    let h = host();
    // The lock must be free again once the wrapper is done, whatever the
    // program did, and no run's descriptor for it stays open in the program.
    let reply = run(&h, &h.request(&["ls", "-l", "/proc/self/fd"]));
    ended_ok(&reply);
    assert!(
        !reply.stdout_text().contains("lock"),
        "{}",
        reply.stdout_text()
    );
}

#[test]
fn a_fifo_in_place_of_the_marker_never_holds_the_lock_or_the_refusal() {
    let mut h = host();
    let Some(make) = proc_that_cannot_be_killed(&mut h) else {
        return;
    };
    // A leftover that appears during the run: it ends unclean (the marker is
    // written), and every run after it is refused `unsettled` (the marker is
    // written again).
    let reply = run(&h, &h.sh(&make));
    assert_eq!(reply.end(), (ExitStatus::Code(0), false, false));
    let marker = h.cfg.state_dir.join(uid().to_string()).join("unsettled");
    // The run user can put anything at that path. A FIFO makes a write-only
    // open wait for a reader.
    fs::remove_file(&marker).unwrap();
    let c = std::ffi::CString::new(marker.to_str().unwrap()).unwrap();
    // SAFETY: mkfifo on a valid C string.
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    let try_runs = |h: &Host| {
        for _ in 0..2 {
            let bytes = run_bytes(h, &["true"]);
            let cfg = h.cfg.clone();
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = tx.send(exchange(&cfg, bytes).refusal());
            });
            // Promptly: the lock is free again for the next run, too.
            let refusal = rx
                .recv_timeout(Duration::from_secs(5))
                .expect("the wrapper blocked on the marker");
            assert_eq!(refusal, ReasonCode::Unsettled);
        }
    };
    try_runs(&h);
    // With a reader on the FIFO the open succeeds, and still nothing waits.
    let reader = File::options()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&marker)
        .unwrap();
    try_runs(&h);
    drop(reader);
}

/// A hook for `Hooks::before_report`: waits (bounded) until the program has
/// installed its TERM trap and said so by touching `ready`, so that a SIGTERM
/// sent at once finds the trap in place. Then waits `extra` more.
fn wait_for_ready(
    ready: std::path::PathBuf,
    extra: Duration,
) -> Box<dyn FnOnce(RawFd, Instant) + Send> {
    Box::new(move |_, _| {
        let until = Instant::now() + Duration::from_secs(10);
        while !ready.exists() {
            assert!(Instant::now() < until, "the program never became ready");
            std::thread::sleep(Duration::from_millis(5));
        }
        std::thread::sleep(extra);
    })
}

#[test]
fn a_closed_channel_with_an_exec_report_ready_gets_sigterm_and_the_grace() {
    // The channel closes once the program has been started (a channel
    // already closed before the start gets nothing started at all), and the
    // program has exec'd and set up its TERM trap by the time the wrapper
    // first looks at the report (the hook holds it back for that, then
    // closes the channel), so the channel's hangup and the report pipe's EOF
    // are ready in the same poll. The report wins: the
    // program was started, so it is ended as a started program, with SIGTERM
    // (it says so by touching `done`) and not killed outright as a child
    // still before its exec.
    let h = host();
    let done = h._tmp.path().join("term.done");
    let ready = h._tmp.path().join("term.ready");
    let script = format!(
        "trap 'touch {}; exit 0' TERM; touch {}; while :; do sleep 0.05; done",
        done.display(),
        ready.display()
    );
    let bytes = h.sh(&script).encode().unwrap().to_vec();
    let (r, w) = sys::pipe().unwrap();
    let cfg = h.cfg.clone();
    let wait = wait_for_ready(ready, Duration::ZERO);
    let hooks = Hooks {
        before_report: Some(Box::new(move |fd, deadline| {
            wait(fd, deadline);
            drop(r);
        })),
        ..Hooks::default()
    };
    let server = std::thread::spawn(move || {
        hooks.install();
        let mut input = &bytes[..];
        serve(&cfg, &mut input, w.as_raw_fd(), launch_ok())
    });
    assert!(!server.join().unwrap(), "there was nobody to tell");
    assert!(done.exists(), "the program was killed, not sent SIGTERM");
    assert_eq!(h.live_processes(), 0);
}

#[test]
fn a_deadline_that_passes_with_an_exec_report_ready_ends_the_program_with_sigterm() {
    // The run's time is up before the supervisor first looks at the report,
    // and the program has exec'd (the hook holds the wrapper until it has,
    // then past the deadline). The report is looked at once more: the
    // program started, so it is handed to the supervisor, which times it out
    // at once with SIGTERM and the grace (the program says so by touching
    // `done`), not killed outright.
    let h = host();
    let done = h._tmp.path().join("term.done");
    let ready = h._tmp.path().join("term.ready");
    let script = format!(
        "trap 'touch {}; exit 0' TERM; touch {}; while :; do sleep 0.05; done",
        done.display(),
        ready.display()
    );
    let mut r = h.sh(&script);
    r.timeout_ms = 100;
    let hooks = Hooks {
        // Past the 100 ms of the request, whatever the program's start took.
        before_report: Some(wait_for_ready(ready, Duration::from_millis(200))),
        ..Hooks::default()
    };
    let reply = exchange_full(&h.cfg, r.encode().unwrap().to_vec(), hooks);
    let (exit, timed_out, clean) = reply.end();
    assert!(timed_out && clean && reply.ok);
    assert_eq!(exit, ExitStatus::Code(0), "killed, not sent SIGTERM");
    assert!(done.exists(), "the program was not sent SIGTERM");
    assert_eq!(h.live_processes(), 0);
}

#[test]
fn a_program_that_starts_after_its_time_is_up_and_exits_at_once_has_timed_out() {
    // The deadline has passed when the child's report (the pipe's EOF, the
    // program exec'd) is looked at, and the program has already exited, so
    // the supervisor never sees it run. The run is still timed out, with the
    // program's own exit status.
    let h = host();
    let ready = h._tmp.path().join("quick.ready");
    let mut r = h.sh(&format!("touch {}; exit 3", ready.display()));
    r.timeout_ms = 100;
    let hooks = Hooks {
        // Past the 100 ms of the request, whatever the program's start took.
        before_report: Some(wait_for_ready(ready, Duration::from_millis(200))),
        ..Hooks::default()
    };
    let reply = exchange_full(&h.cfg, r.encode().unwrap().to_vec(), hooks);
    let (exit, timed_out, clean) = reply.end();
    assert!(timed_out && clean && reply.ok);
    assert_eq!(exit, ExitStatus::Code(3));
    assert_eq!(h.live_processes(), 0);
    // An ordinary run, with the same short time, is not timed out.
    let mut r = h.sh("exit 3");
    r.timeout_ms = 5_000;
    let (exit, timed_out, clean) = run(&h, &r).end();
    assert!(!timed_out && clean);
    assert_eq!(exit, ExitStatus::Code(3));
}

#[test]
fn a_deadline_that_passes_after_the_clock_was_read_still_times_the_run_out() {
    // The wait for the report reads the clock with time left, and is then
    // held past the deadline before it reads the report's EOF (the program
    // exec'd, and has exited). The run is still timed out.
    let h = host();
    let ready = h._tmp.path().join("quick.ready");
    let mut r = h.sh(&format!("touch {}; exit 3", ready.display()));
    r.timeout_ms = 2_000;
    let wait_ready = ready.clone();
    let ran = Arc::new(AtomicBool::new(false));
    let ran_in_hook = ran.clone();
    let hooks = Hooks {
        after_sample: Some(Box::new(move |deadline| {
            ran_in_hook.store(true, Ordering::SeqCst);
            let until = Instant::now() + Duration::from_secs(10);
            while !wait_ready.exists() {
                assert!(Instant::now() < until, "the program never started");
                std::thread::sleep(Duration::from_millis(5));
            }
            while Instant::now() < deadline + Duration::from_millis(50) {
                std::thread::sleep(Duration::from_millis(10));
            }
        })),
        ..Hooks::default()
    };
    let reply = exchange_full(&h.cfg, r.encode().unwrap().to_vec(), hooks);
    assert!(ran.load(Ordering::SeqCst), "the hook never ran");
    let (exit, timed_out, clean) = reply.end();
    assert!(timed_out && clean && reply.ok);
    assert_eq!(exit, ExitStatus::Code(3));
    assert_eq!(h.live_processes(), 0);
}

#[test]
fn a_read_past_its_limit_is_timed_out_even_with_data_ready() {
    use std::io::Read as _;
    let (r, w) = sys::pipe().unwrap();
    assert_eq!(sys::write(w.as_raw_fd(), b"abc").unwrap(), 3);
    // Data within the limit is taken at once, without waiting for end of
    // file (the write end is still open).
    let mut buf = [0u8; 8];
    let mut within = sys::FdReader::new(r.as_raw_fd(), Duration::from_secs(10));
    assert_eq!(within.read(&mut buf).unwrap(), 3);
    // Data is ready again, but the limit has passed: not read.
    assert_eq!(sys::write(w.as_raw_fd(), b"def").unwrap(), 3);
    let mut past = sys::FdReader::new(r.as_raw_fd(), Duration::ZERO);
    std::thread::sleep(Duration::from_millis(5));
    let err = past.read(&mut buf).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
}

/// Holds the caller until `limit_at` has passed.
fn sleep_past(limit_at: Instant) -> Box<dyn FnOnce()> {
    Box::new(move || {
        while Instant::now() <= limit_at {
            std::thread::sleep(Duration::from_millis(10));
        }
    })
}

#[test]
fn a_read_whose_wait_ends_past_the_limit_is_timed_out() {
    use std::io::Read as _;
    let (r, w) = sys::pipe().unwrap();
    assert_eq!(sys::write(w.as_raw_fd(), b"abc").unwrap(), 3);
    let mut buf = [0u8; 8];
    // Control: no hook, the bytes come back.
    let mut timely = sys::FdReader::new(r.as_raw_fd(), Duration::from_millis(200));
    assert_eq!(timely.read(&mut buf).unwrap(), 3);
    // The poll reports data in time, but the wait runs past the limit.
    assert_eq!(sys::write(w.as_raw_fd(), b"def").unwrap(), 3);
    let mut late = sys::FdReader::new(r.as_raw_fd(), Duration::from_millis(200));
    let limit_at = Instant::now() + Duration::from_millis(200);
    sys::AFTER_POLL.with(|h| *h.borrow_mut() = Some(sleep_past(limit_at)));
    let err = late.read(&mut buf).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    // It was the check after `poll` that refused: the hook ran, and the
    // bytes were never read (the check after the read would have taken them
    // first).
    assert!(
        sys::AFTER_POLL.with(|h| h.borrow().is_none()),
        "the hook did not run"
    );
    sys::set_nonblocking(r.as_raw_fd()).unwrap();
    assert_eq!(sys::read(r.as_raw_fd(), &mut buf).unwrap(), 3);
    assert_eq!(&buf[..3], b"def");
}

/// A request source that hands on all but the last byte at once, and the
/// last byte only once `last_after` has passed; it records when it was
/// first read.
struct LateTail {
    bytes: Vec<u8>,
    pos: usize,
    last_after: Instant,
    first_read: Option<Instant>,
}

impl Read for LateTail {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.first_read.get_or_insert_with(Instant::now);
        let end = self.bytes.len();
        if self.pos == end || buf.is_empty() {
            return Ok(0);
        }
        let n = if self.pos + 1 == end {
            while Instant::now() <= self.last_after {
                std::thread::sleep(Duration::from_millis(10));
            }
            1
        } else {
            buf.len().min(end - 1 - self.pos)
        };
        buf[..n].copy_from_slice(&self.bytes[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// Serves a request from `LateTail` with the read limit `by`: whether the
/// request was refused `bad_request`, and when the source was first read.
fn serve_late_tail(h: &Host, bytes: Vec<u8>, by: Instant, last_after: Instant) -> (bool, Instant) {
    let mut input = LateTail {
        bytes,
        pos: 0,
        last_after,
        first_read: None,
    };
    let (r, w) = sys::pipe().unwrap();
    let reader = std::thread::spawn(move || {
        let mut reader = ResponseReader::new(File::from(r), u64::MAX);
        let mut refused = false;
        while let Ok(Some(frame)) = reader.next_frame() {
            if let ResponseFrame::Refused { reason, .. } = frame {
                refused = reason == ReasonCode::BadRequest;
            }
        }
        refused
    });
    serve(
        &h.cfg,
        &mut input,
        w.as_raw_fd(),
        Launch {
            request_read_by: Some(by),
            ..launch_ok()
        },
    );
    drop(w);
    (reader.join().unwrap(), input.first_read.unwrap())
}

#[test]
fn a_request_completed_after_the_read_limit_is_refused() {
    // The reader hands on what it has read, so a read that ends past the
    // limit can complete a request; the limit is judged on the whole request.
    // The source starts in time and gives its last byte only after the limit.
    let h = host();
    let marker = h._tmp.path().join("ran");
    let bytes = || {
        h.request(&["/usr/bin/touch", marker.to_str().unwrap()])
            .encode()
            .unwrap()
            .to_vec()
    };
    let by = Instant::now() + Duration::from_millis(300);
    let (refused, first_read) = serve_late_tail(&h, bytes(), by, by);
    assert!(first_read < by, "the read did not start before the limit");
    assert!(
        refused,
        "a request completed late was not refused bad_request"
    );
    assert!(!marker.exists(), "the late request ran");
    assert_eq!(h.live_processes(), 0);
    // Control: the same source, with the limit after its last byte, runs.
    let last_after = Instant::now() + Duration::from_millis(300);
    let (refused, _) = serve_late_tail(
        &h,
        bytes(),
        last_after + Duration::from_secs(60),
        last_after,
    );
    assert!(!refused);
    assert!(marker.exists(), "the request in time did not run");
}

#[test]
fn a_caller_gone_before_the_program_starts_gets_nothing_started() {
    // The channel is gone before the run gets as far as starting its program
    // (a caller that hung up just as the lock came free looks the same): the
    // look right before the start sees it, and nothing runs.
    let h = host();
    let marker = h._tmp.path().join("ran");
    let bytes = h
        .request(&["/usr/bin/touch", marker.to_str().unwrap()])
        .encode()
        .unwrap()
        .to_vec();
    let (r, w) = sys::pipe().unwrap();
    drop(r);
    let ok = serve(&h.cfg, &mut bytes.as_slice(), w.as_raw_fd(), launch_ok());
    assert!(!ok);
    assert!(
        !marker.exists(),
        "the program ran for a caller that was gone"
    );
    assert_eq!(h.live_processes(), 0);
}

#[test]
fn a_request_that_stops_part_way_is_refused_at_the_read_limit() {
    // The write end stays open with half a request in the pipe: the reader
    // would wait for ever. With a limit of 300 ms the refusal comes at once.
    let mut h = host();
    h.cfg.request_read_limit = Duration::from_millis(300);
    let bytes = run_bytes(&h, &["true"]);
    let (req_r, req_w) = sys::pipe().unwrap();
    let half = &bytes[..bytes.len() / 2];
    assert_eq!(sys::write(req_w.as_raw_fd(), half).unwrap(), half.len());
    let (r, w) = sys::pipe().unwrap();
    let cfg = h.cfg.clone();
    let started = Instant::now();
    let server = std::thread::spawn(move || {
        let mut input = sys::FdReader::new(req_r.as_raw_fd(), cfg.request_read_limit);
        let ok = serve(&cfg, &mut input, w.as_raw_fd(), launch_ok());
        drop(w);
        ok
    });
    // The reply is waited for on a helper thread and with a deadline of the
    // test's own: if the limit does not work, the server thread stays in its
    // read, so the request pipe is closed (which ends it) before the test
    // fails, and nothing hangs.
    let (tx, rx) = std::sync::mpsc::channel();
    let helper = std::thread::spawn(move || {
        let mut reader = ResponseReader::new(File::from(r), u64::MAX);
        let _ = tx.send(reader.next_frame().unwrap().unwrap());
    });
    let frame = match rx.recv_timeout(Duration::from_secs(10)) {
        Ok(frame) => frame,
        Err(_) => {
            drop(req_w);
            let _ = server.join();
            let _ = helper.join();
            panic!("no reply within 10 s: the request read has no limit");
        }
    };
    let took = started.elapsed();
    assert!(!server.join().unwrap());
    helper.join().unwrap();
    match frame {
        ResponseFrame::Refused { reason, .. } => assert_eq!(reason, ReasonCode::BadRequest),
        other => panic!("not a refusal: {other:?}"),
    }
    assert!(took >= Duration::from_millis(250), "{took:?}");
    assert!(took < Duration::from_secs(5), "{took:?}");
    // `req_w` was open all along.
    drop(req_w);
}

#[test]
fn a_child_stuck_before_its_exec_is_ended_and_reaped_in_bounded_time() {
    // The child stops before it reports and ignores nothing: the deadline's
    // SIGTERM ends it at once, well inside the grace.
    let mut h = host();
    h.cfg.grace = Duration::from_secs(5);
    let mut r = h.request(&["true"]);
    r.timeout_ms = 300;
    let started = Instant::now();
    let reply = exchange_with(&h.cfg, r.encode().unwrap().to_vec(), true);
    let (exit, timed_out, _) = reply.end();
    // What the child ended with: the SIGTERM, not a SIGKILL that was not sent.
    assert_eq!(exit, ExitStatus::Signal(15));
    assert!(timed_out);
    assert!(started.elapsed() < Duration::from_secs(3));
    assert_eq!(h.live_processes(), 0);
}

/// A process in a new session and group (as the wrapper's child is), started
/// by this process and not waited for.
fn spawn_in_group(script: &str) -> libc::pid_t {
    use std::os::unix::process::CommandExt;
    let mut cmd = std::process::Command::new(SH);
    cmd.args(["-c", script]);
    // SAFETY: only `setsid`, which is async-signal-safe, runs before the exec.
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    cmd.spawn().unwrap().id() as libc::pid_t
}

/// Waits until `pid` has observably exited (a zombie, not yet reaped), and
/// fails the test at `until`.
fn wait_until_zombie(pid: libc::pid_t, until: Instant) {
    loop {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
        if stat
            .rsplit_once(')')
            .is_some_and(|(_, r)| r.trim_start().starts_with('Z'))
        {
            return;
        }
        assert!(Instant::now() < until, "the leader never exited");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn an_aborted_start_waits_for_the_group_and_reports_its_exit() {
    // The leader exits at once and leaves a worker that traps TERM, takes
    // 200 ms to clean up, and says so by touching a file. The abort must not
    // return (and so must not let the sweep SIGKILL the worker) before the
    // worker has had its grace. The leader's status is the one that comes
    // back.
    let mut h = host();
    h.cfg.grace = Duration::from_secs(5);
    let ready = h._tmp.path().join("abort.ready");
    let done = h._tmp.path().join("abort.done");
    let pid = spawn_in_group(&format!(
        "( trap 'sleep 0.2; touch {done}; exit 0' TERM; touch {ready}; while :; do sleep 0.05; done ) & exit 4",
        done = done.display(),
        ready = ready.display(),
    ));
    let until = Instant::now() + Duration::from_secs(10);
    while !ready.exists() {
        assert!(Instant::now() < until, "the worker never became ready");
        std::thread::sleep(Duration::from_millis(5));
    }
    wait_until_zombie(pid, until);
    let started = Instant::now();
    let status = super::run::kill_and_reap(&h.cfg, pid, &[]).expect("the leader is reaped");
    assert!(done.exists(), "the worker was killed before its grace");
    assert_eq!(super::run::exit_of(status), ExitStatus::Code(4));
    assert!(started.elapsed() < Duration::from_secs(4));
}

#[test]
fn an_aborted_start_reports_the_signal_that_ended_the_child() {
    let mut h = host();
    h.cfg.grace = Duration::from_secs(5);
    let pid = spawn_in_group("while :; do sleep 0.05; done");
    let status = super::run::kill_and_reap(&h.cfg, pid, &[]).expect("reaped");
    assert_eq!(super::run::exit_of(status), ExitStatus::Signal(15));
}

#[test]
fn an_aborted_start_reads_the_output_of_a_child_that_cleans_up() {
    // The leader exits at once; a worker traps TERM and, on it, writes more
    // than the pipe holds (`F_GETPIPE_SZ`) to its stdout before it touches a marker. Nothing
    // reads the pipe but `kill_and_reap`: without that the worker blocks in
    // its write and the grace runs out.
    let mut h = host();
    h.cfg.grace = Duration::from_secs(5);
    let ready = h._tmp.path().join("drain.ready");
    let done = h._tmp.path().join("drain.done");
    let (out_r, out_w) = sys::pipe().unwrap();
    sys::set_nonblocking(out_r.as_raw_fd()).unwrap();
    let (err_r, err_w) = sys::pipe().unwrap();
    sys::set_nonblocking(err_r.as_raw_fd()).unwrap();
    // More than this pipe holds, whatever the page size: without a reader
    // the write cannot finish.
    // SAFETY: fcntl F_GETPIPE_SZ on a pipe end this test owns.
    let capacity = unsafe { libc::fcntl(out_r.as_raw_fd(), libc::F_GETPIPE_SZ) };
    assert!(capacity > 0, "F_GETPIPE_SZ failed");
    let size = 2 * capacity as usize + 1;
    use std::os::unix::process::CommandExt;
    let mut cmd = std::process::Command::new(SH);
    cmd.args([
        "-c",
        &format!(
            "( trap 'head -c {size} /dev/zero && touch {done}; exit 0' TERM; touch {ready}; while :; do sleep 0.05; done ) & exit 4",
            done = done.display(),
            ready = ready.display(),
        ),
    ]);
    cmd.stdout(std::process::Stdio::from(out_w));
    cmd.stderr(std::process::Stdio::from(err_w));
    // SAFETY: only `setsid`, which is async-signal-safe, runs before the exec.
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    let pid = cmd.spawn().unwrap().id() as libc::pid_t;
    // The command holds the write ends until it is dropped: only the group
    // has them from here on.
    drop(cmd);
    let until = Instant::now() + Duration::from_secs(10);
    while !ready.exists() {
        assert!(Instant::now() < until, "the worker never became ready");
        std::thread::sleep(Duration::from_millis(5));
    }
    wait_until_zombie(pid, until);
    let started = Instant::now();
    let status = super::run::kill_and_reap(&h.cfg, pid, &[&out_r, &err_r]).expect("reaped");
    assert!(
        done.exists(),
        "the worker's cleanup did not finish in the grace"
    );
    assert_eq!(super::run::exit_of(status), ExitStatus::Code(4));
    assert!(started.elapsed() < Duration::from_secs(4));
}

#[test]
fn a_late_start_with_the_leader_gone_still_ends_the_workers_with_sigterm() {
    // The program starts after its time is up and its leader exits at once,
    // leaving a worker in the group. The run is timed out and the worker is
    // ended like any timeout's: SIGTERM first (it says so by touching a
    // file), not only the sweep's SIGKILL.
    let mut h = host();
    h.cfg.grace = Duration::from_secs(3);
    let ready = h._tmp.path().join("late.ready");
    let done = h._tmp.path().join("late.done");
    let leader = h._tmp.path().join("late.leader");
    let mut r = h.sh(&format!(
        "echo $$ > {leader}.tmp; mv {leader}.tmp {leader}; ( trap 'touch {done}; exit 0' TERM; touch {ready}; while :; do sleep 0.05; done ) &          while [ ! -e {ready} ]; do sleep 0.01; done; exit 3",
        leader = leader.display(),
        done = done.display(),
        ready = ready.display(),
    ));
    r.timeout_ms = 2_000;
    let ran = Arc::new(AtomicBool::new(false));
    let ran_in_hook = ran.clone();
    let wait_ready = ready.clone();
    let hooks = Hooks {
        after_sample: Some(Box::new(move |deadline| {
            ran_in_hook.store(true, Ordering::SeqCst);
            let until = Instant::now() + Duration::from_secs(10);
            while !wait_ready.exists() {
                assert!(Instant::now() < until, "the program never started");
                std::thread::sleep(Duration::from_millis(5));
            }
            // The leader has observably exited: a zombie (nothing reaps it
            // until the supervisor has looked).
            let pid: u32 = fs::read_to_string(&leader).unwrap().trim().parse().unwrap();
            loop {
                let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
                if stat
                    .rsplit_once(')')
                    .is_some_and(|(_, r)| r.trim_start().starts_with('Z'))
                {
                    break;
                }
                assert!(Instant::now() < until, "the leader never exited");
                std::thread::sleep(Duration::from_millis(5));
            }
            while Instant::now() < deadline + Duration::from_millis(50) {
                std::thread::sleep(Duration::from_millis(10));
            }
        })),
        ..Hooks::default()
    };
    let reply = exchange_full(&h.cfg, r.encode().unwrap().to_vec(), hooks);
    assert!(ran.load(Ordering::SeqCst), "the hook never ran");
    let (exit, timed_out, clean) = reply.end();
    assert!(timed_out && clean && reply.ok);
    assert_eq!(exit, ExitStatus::Code(3));
    assert!(done.exists(), "the worker got no SIGTERM");
    assert_eq!(h.live_processes(), 0);
}

#[test]
fn a_deadline_that_passes_with_a_failure_report_ready_gives_that_refusal() {
    // The same, for a child that failed before it ran anything: its report
    // is the refusal, not a timeout.
    let h = host();
    let mut r = h.request(&["/no/such/program"]);
    r.timeout_ms = 100;
    let hooks = Hooks {
        // Until the child's failure report is in the pipe (looked at, not
        // read), then until the run's time is up.
        before_report: Some(Box::new(|report_fd, deadline| {
            let until = Instant::now() + Duration::from_secs(10);
            loop {
                let mut p = [sys::pollfd(report_fd, libc::POLLIN)];
                sys::poll(&mut p, Duration::from_millis(5)).unwrap();
                if p[0].revents != 0 {
                    break;
                }
                assert!(Instant::now() < until, "the child never reported");
            }
            while Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
        })),
        ..Hooks::default()
    };
    let reply = exchange_full(&h.cfg, r.encode().unwrap().to_vec(), hooks);
    assert_eq!(reply.refusal(), ReasonCode::ProgramNotFound);
}

// ---- a scan that is complete, and what it exempts ----

mod scan {
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;

    use super::super::sweep::{self, Incomplete};
    use super::*;

    /// A made-up `/proc`, with a made-up executable to point `exe` at. Pid 1
    /// is root's; 99 is a root `sshd`.
    struct Fake {
        h: Host,
        root: PathBuf,
        other: PathBuf,
    }

    const S: &str = "S (sleeping)";

    /// The pid of the process that runs the sweep, in a test's tree. A
    /// made-up tree is written with pids of the test's own choosing, so the
    /// sweep is told which one is "this process" (`leftovers`' `me`) and the
    /// real pid of the test process, which could be any of them (init's, in a
    /// container), does not matter.
    const ME: u32 = u32::MAX;

    fn fake() -> Fake {
        let mut h = host();
        let root = h._tmp.path().join("fakeproc");
        fs::create_dir(&root).unwrap();
        let other = h._tmp.path().join("other");
        fs::write(&other, "other").unwrap();
        h.cfg.proc_root = root.clone();
        h.cfg.manager_proc_root = root.clone();
        h.cfg.sweep_scope = None;
        let f = Fake { h, root, other };
        f.add(1, 0, 0, S, "init");
        f.add(99, 1, 0, S, "sshd");
        f
    }

    impl Fake {
        fn add(&self, pid: u32, ppid: u32, uid: u32, state: &str, comm: &str) {
            self.add_started(pid, ppid, uid, state, comm, 1000);
        }

        /// A process with the start time `start` (`stat`, field 22).
        fn add_started(&self, pid: u32, ppid: u32, uid: u32, state: &str, comm: &str, start: u64) {
            let dir = self.root.join(pid.to_string());
            fs::create_dir_all(&dir).unwrap();
            fs::write(
                dir.join("status"),
                format!(
                    "Name:\t{comm}\nState:\t{state}\nPPid:\t{ppid}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"
                ),
            )
            .unwrap();
            // `pid (comm) state ppid pgrp`, sixteen more fields, then the
            // start time (field 22).
            let st = state.chars().next().unwrap();
            fs::write(
                dir.join("stat"),
                format!(
                    "{pid} ({comm}) {st} {ppid} {pid} 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 {start}\n"
                ),
            )
            .unwrap();
            // A login session's scope, as a process of one has it (cgroup v2).
            self.cgroup(
                pid,
                &format!("0::/user.slice/user-{uid}.slice/session-1.scope\n"),
            );
        }

        /// The content of the process's `cgroup` file.
        fn cgroup(&self, pid: u32, text: &str) {
            fs::write(self.root.join(pid.to_string()).join("cgroup"), text).unwrap();
        }

        /// A process of the run user that is not a zombie.
        fn user(&self, pid: u32, ppid: u32, comm: &str) {
            self.add(pid, ppid, uid(), S, comm);
        }

        fn exe(&self, pid: u32, exe: &Path) {
            symlink(exe, self.root.join(pid.to_string()).join("exe")).unwrap();
        }

        /// This process, in its own SSH session: root `sshd` (99) > session
        /// process (100) > `via` (a shell, if any) > this process.
        fn own_session(&self, with_shell: bool) {
            self.user(100, 99, "sshd-session");
            if with_shell {
                self.user(101, 100, "bash");
                self.user(ME, 101, "ferrowarden-exec");
            } else {
                self.user(ME, 100, "ferrowarden-exec");
            }
        }

        fn task(&self, pid: u32, tid: u32, state: &str) {
            let dir = self
                .root
                .join(pid.to_string())
                .join("task")
                .join(tid.to_string());
            fs::create_dir_all(&dir).unwrap();
            let u = uid();
            fs::write(
                dir.join("status"),
                format!("State:\t{state}\nPPid:\t1\nUid:\t{u}\t{u}\t{u}\t{u}\n"),
            )
            .unwrap();
        }

        /// One pass of the scan, as this process (`ME`).
        fn pass(&self) -> sweep::Pass {
            sweep::leftovers(&self.h.cfg, uid(), ME).expect("a complete scan")
        }

        /// The pids of what the sweep would kill, sorted (the scan lists
        /// them in no order a test should rely on).
        fn found(&self) -> Vec<u32> {
            let mut v: Vec<u32> = self.pass().found.into_iter().map(|l| l.pid).collect();
            v.sort_unstable();
            v
        }
    }

    #[test]
    fn our_own_chain_to_the_session_root_is_exempt_and_our_descendants_are_not() {
        for with_shell in [false, true] {
            let f = fake();
            f.own_session(with_shell);
            // Descendants of this run, one of them after `setsid` (which
            // changes the session, not the parent), and one deeper.
            f.user(300, ME, "sleep");
            f.user(301, ME, "setsid-child");
            f.user(302, 301, "grandchild");
            // Another user's process.
            f.add(400, 1, uid() + 1, S, "other-user");
            assert_eq!(f.found(), [300, 301, 302], "shell: {with_shell}");
        }
    }

    #[test]
    fn the_wrapper_must_be_a_child_of_a_session_root() {
        let parent_ok = |f: &Fake| sweep::parent_is_session_root(&f.h.cfg, uid(), ME);
        // The login shell: `sshd` starts the wrapper directly, so its parent
        // is the session process.
        let f = fake();
        f.own_session(false);
        assert!(parent_ok(&f));
        // An unrelated process whose entry cannot be read (its `status` is
        // not a file here) is not on the line, and does not matter.
        fs::create_dir_all(f.root.join("700").join("status")).unwrap();
        assert!(parent_ok(&f));
        // One of the three that cannot be read: not a session root.
        let f = fake();
        f.own_session(false);
        fs::remove_file(f.root.join("100").join("status")).unwrap();
        fs::create_dir(f.root.join("100").join("status")).unwrap();
        assert!(!parent_ok(&f));
        // Behind a shell: the parent is the shell, a child of the session
        // root (a session root itself no more than the wrapper is).
        let f = fake();
        f.own_session(true);
        assert!(!parent_ok(&f));
        // Started by init, or by a daemon of the user.
        let f = fake();
        f.user(ME, 1, "ferrowarden-exec");
        assert!(!parent_ok(&f));
        let f = fake();
        f.user(510, 1, "daemon");
        f.user(ME, 510, "ferrowarden-exec");
        assert!(!parent_ok(&f));
        // A parent that is root's own and called `sshd` is not a session root
        // (the parent's parent must be a root `sshd*`).
        let f = fake();
        f.add(98, 1, 0, S, "sshd");
        f.add(97, 98, 0, S, "sshd-session");
        f.user(ME, 97, "ferrowarden-exec");
        assert!(!parent_ok(&f));
        // A tree that cannot be read at all, or without this process.
        let f = fake();
        assert!(!parent_ok(&f));
        fs::remove_dir_all(&f.root).unwrap();
        assert!(!parent_ok(&f));
    }

    #[test]
    fn a_stray_child_of_our_own_channel_process_is_swept() {
        let f = fake();
        f.own_session(true);
        // Under the shell that runs the forced command (our channel process),
        // but not under this process: a leftover of our own channel, which
        // cannot happen with a forced command, and is stricter than it needs
        // to be.
        f.user(111, 101, "leftover");
        f.user(112, 111, "leftover-child");
        assert_eq!(f.found(), [111, 112]);
        // With no shell, this process is the channel process itself, and
        // nothing can be a stray under it that is not under this process.
        let f = fake();
        f.own_session(false);
        f.user(110, ME, "descendant");
        assert_eq!(f.found(), [110]);
    }

    #[test]
    fn another_channel_of_our_own_connection_is_exempt() {
        for with_shell in [false, true] {
            let f = fake();
            f.own_session(with_shell);
            // OpenSSH forks one child of the session process per session
            // channel: a second channel on the same session process (a
            // multiplexed command, queued behind this run) with its shell and
            // wrapper, and one wrapper with no shell. Queued wrappers have no
            // program yet.
            f.user(120, 100, "bash");
            f.user(121, 120, "ferrowarden-exec");
            f.user(122, 100, "ferrowarden-exec");
            // And this run's own descendants are still swept.
            f.user(300, ME, "sleep");
            assert_eq!(f.found(), [300], "shell: {with_shell}");
        }
    }

    #[test]
    fn what_runs_below_a_wrapper_of_another_channel_is_swept() {
        for with_shell in [false, true] {
            let f = fake();
            f.own_session(with_shell);
            // Another channel of our connection: shell (the channel process)
            // > wrapper A, which has a program with a child (the program of
            // a run that has ended and left its lock). A and the shell it
            // runs under are exempt, what is below A is swept.
            f.user(120, 100, "bash");
            f.user(121, 120, "ferrowarden-exec");
            f.user(123, 121, "stuck-child");
            f.user(124, 123, "its-child");
            // The same with no shell: the wrapper is the channel process.
            f.user(130, 100, "ferrowarden-exec");
            f.user(131, 130, "stuck-child");
            // A process that calls itself a wrapper, below a wrapper.
            f.user(125, 121, "ferrowarden-exec");
            f.user(126, 125, "its-child");
            assert_eq!(f.found(), [123, 124, 125, 126, 131], "shell: {with_shell}");
        }
    }

    #[test]
    fn what_is_neither_a_wrapper_nor_above_one_in_another_channel_is_swept() {
        let f = fake();
        f.own_session(false);
        // Directly in another channel and not a wrapper: the channel process
        // itself is exempt (the stage of a queued run before its wrapper
        // starts), but its two children are not on a single line from it, so
        // they are swept. The same for a shell with two plain programs.
        f.user(140, 100, "sleep");
        f.user(141, 140, "sleep-child");
        f.user(142, 140, "sleep-child");
        f.user(150, 100, "bash");
        f.user(151, 150, "sleep");
        f.user(152, 150, "sleep");
        // A queued wrapper under its shell, which is exempt, next to a
        // sibling that is not a wrapper (swept).
        f.user(160, 100, "bash");
        f.user(161, 160, "ferrowarden-exec");
        f.user(162, 160, "sleep");
        // A wrapper two shells down, with both shells exempt.
        f.user(170, 100, "bash");
        f.user(171, 170, "bash");
        f.user(172, 171, "ferrowarden-exec");
        assert_eq!(f.found(), [141, 142, 151, 152, 162]);
    }

    #[test]
    fn a_channel_whose_wrapper_has_not_started_yet_is_exempt_down_a_single_line() {
        let f = fake();
        f.own_session(false);
        // `sshd` has forked the channel's process and it has not executed the
        // wrapper: it still has `sshd`'s name, and no child.
        f.user(120, 100, "sshd-session");
        // The shell that runs the forced command, before it starts anything.
        f.user(130, 100, "bash");
        // A shell below a shell, about to start the wrapper.
        f.user(140, 100, "bash");
        f.user(141, 140, "bash");
        f.user(142, 141, "sh");
        // A dead child does not count as a second one.
        f.user(150, 100, "bash");
        f.add(151, 150, uid(), "Z (zombie)", "gone");
        f.user(152, 150, "sh");
        // Two children: both swept (and so is what is below them), the
        // channel process stays.
        f.user(160, 100, "bash");
        f.user(161, 160, "sleep");
        f.user(162, 160, "sleep");
        f.user(163, 161, "sleep-child");
        // A wrapper ends the line: its child is swept, and so is what is
        // below that.
        f.user(170, 100, "bash");
        f.user(171, 170, "ferrowarden-exec");
        f.user(172, 171, "its-child");
        f.user(173, 172, "its-grandchild");
        // A wrapper that is a leaf is exempt, as before.
        f.user(180, 100, "bash");
        f.user(181, 180, "ferrowarden-exec");
        assert_eq!(f.found(), [161, 162, 163, 172, 173]);
    }

    #[test]
    fn the_single_line_rule_does_not_reach_our_own_channel_or_what_is_not_in_one() {
        let f = fake();
        f.own_session(true);
        // Our own channel process (the shell, 101) is a channel of this run
        // with a single child (this process): a stray of its is swept, not
        // exempted by the single-line rule.
        f.user(111, 101, "leftover");
        // Not in any channel: a lone process of init's.
        f.user(500, 1, "bash");
        // A line that starts under a process that is not a channel process
        // (a daemon's child) is not one.
        f.user(510, 1, "daemon");
        f.user(511, 510, "sh");
        assert_eq!(f.found(), [111, 500, 510, 511]);
    }

    #[test]
    fn a_wrapper_is_known_by_the_first_fifteen_bytes_of_our_own_name() {
        let f = fake();
        f.own_session(false);
        // The kernel's `Name:` holds 15 bytes at most; ours is longer in the
        // made-up tree, and a real status is already cut.
        // A wrapper ends the single line below its channel: its child is
        // swept. What is not a wrapper does not: its only child is exempt.
        f.user(120, 100, "ferrowarden-exe");
        f.user(121, 120, "child");
        // Another name that starts the same way is not one.
        f.user(130, 100, "ferrowarden-ex");
        f.user(131, 130, "child");
        f.user(140, 100, "xferrowarden-exe");
        f.user(141, 140, "child");
        // Another user's `ferrowarden-exe` is not of the run user's.
        f.add(150, 100, uid() + 1, S, "ferrowarden-exe");
        f.user(151, 150, "child");
        assert_eq!(f.found(), [121, 151]);
    }

    #[test]
    fn a_process_of_a_session_root_that_is_named_like_a_wrapper_is_not_swept() {
        let f = fake();
        f.own_session(false);
        // A login whose session process carries any name.
        f.add(199, 1, 0, S, "sshd");
        f.user(200, 199, "ferrowarden-exe");
        assert_eq!(f.found(), Vec::<u32>::new());
    }

    #[test]
    fn a_long_chain_is_classified_in_linear_time() {
        let f = fake();
        f.own_session(false);
        const N: u32 = 5_000;
        // One chain that ends at init (swept, all of it). One that runs from
        // another channel of our connection down to a queued wrapper (exempt,
        // all of it: every process above a wrapper). One of a wrapper with a
        // chain below it (the wrapper exempt, the chain swept).
        for i in 0..N {
            f.user(10_000 + i, if i == 0 { 1 } else { 10_000 + i - 1 }, "chain");
            f.user(
                20_000 + i,
                if i == 0 { 100 } else { 20_000 + i - 1 },
                "chain",
            );
            f.user(
                40_000 + i,
                if i == 0 { 30_000 } else { 40_000 + i - 1 },
                "chain",
            );
        }
        f.user(20_000 + N, 20_000 + N - 1, "ferrowarden-exec");
        f.user(30_000, 100, "ferrowarden-exec");
        let started = Instant::now();
        let found = f.found();
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
        let mut expected: Vec<u32> = (10_000..10_000 + N).chain(40_000..40_000 + N).collect();
        expected.sort_unstable();
        assert_eq!(found, expected);
    }

    #[test]
    fn a_queued_wrapper_of_another_session_is_exempt_whatever_its_executable() {
        let f = fake();
        f.own_session(false);
        // Another login of the user: root sshd > session > shell > wrapper,
        // and a second wrapper straight under the session process. Their
        // executables are not ours, and unreadable besides.
        f.add(199, 1, 0, S, "sshd");
        f.user(200, 199, "sshd-session");
        f.user(201, 200, "ferrowarden-exec");
        f.user(202, 200, "bash");
        f.user(203, 202, "ferrowarden-exec");
        f.exe(201, &f.other);
        // A third login on the newer layout: `sshd-session` under `sshd`.
        f.add(299, 1, 0, S, "sshd-session");
        f.user(300, 299, "sshd-auth");
        f.user(301, 300, "ferrowarden-exec");
        assert_eq!(f.found(), Vec::<u32>::new());
    }

    #[test]
    fn a_wrapper_started_by_a_daemon_is_swept_with_its_parent() {
        let f = fake();
        f.own_session(false);
        // A daemon of the run user (its parent is init) that executes the
        // wrapper itself.
        f.user(400, 1, "daemon");
        f.user(401, 400, "ferrowarden-exec");
        f.exe(401, &f.other);
        // And one that a subreaper adopted.
        f.user(450, 449, "subreaper");
        f.user(451, 450, "ferrowarden-exec");
        f.user(449, 1, "subreaper");
        assert_eq!(f.found(), [400, 401, 449, 450, 451]);
    }

    #[test]
    fn a_session_root_needs_a_root_parent_named_sshd() {
        let f = fake();
        f.own_session(false);
        // Root's, but not an sshd: cron (a job of the user) and its child.
        f.add(500, 1, 0, S, "cron");
        f.user(501, 500, "sh");
        f.user(502, 501, "ferrowarden-exec");
        // Named sshd but not root's: the run user cannot fake the parent.
        f.user(600, 1, "sshd");
        f.user(601, 600, "sshd-session");
        f.user(602, 601, "ferrowarden-exec");
        // A real login whose root sshd is not pid 1's child, for contrast.
        f.add(700, 99, 0, S, "sshd");
        f.user(701, 700, "sshd-session");
        f.user(702, 701, "ferrowarden-exec");
        assert_eq!(f.found(), [501, 502, 600, 601, 602]);
    }

    /// A parent that started after its child has taken the pid of the
    /// child's real parent, which ended between the two reads: it is not an
    /// ancestor, so it makes no session root and no queued run of a leftover.
    #[test]
    fn a_parent_younger_than_its_child_is_not_its_parent() {
        let f = fake();
        f.own_session(false);
        // A leftover (started at 1500) whose parent's pid a new root `sshd`
        // (started at 2000) has now: it looks like a session root.
        f.add_started(98, 1, 0, S, "sshd", 2000);
        f.add_started(500, 98, uid(), S, "leftover", 1500);
        // In another login: a leftover under a pid that a younger channel
        // process has now would be the one child on that channel's line to
        // a wrapper that has not started yet.
        f.add(700, 99, 0, S, "sshd");
        f.user(701, 700, "sshd-session");
        f.add_started(702, 701, uid(), S, "sshd-session", 3000);
        f.add_started(703, 702, uid(), S, "leftover", 2500);
        // A process of the same age as its parent is its child (one clock
        // tick holds both), and a real login's chain stays exempt.
        f.add_started(800, 99, 0, S, "sshd", 1000);
        f.user(801, 800, "sshd-session");
        assert_eq!(f.found(), [500, 703]);
        // The wrapper's own parent check reads the start times too.
        let f = fake();
        f.add_started(100, 99, uid(), S, "sshd-session", 1000);
        f.add_started(ME, 100, uid(), S, "ferrowarden-exec", 900);
        assert!(!sweep::parent_is_session_root(&f.h.cfg, uid(), ME));
        let f = fake();
        f.add_started(99, 1, 0, S, "sshd", 1100);
        f.own_session(false);
        assert!(!sweep::parent_is_session_root(&f.h.cfg, uid(), ME));
    }

    #[test]
    fn with_no_session_above_it_only_this_process_is_exempt() {
        let f = fake();
        // Started by hand (or by a daemon): no session root above.
        f.user(500, 1, "bash");
        f.user(ME, 500, "ferrowarden-exec");
        // Another login is still another login.
        f.user(100, 99, "sshd-session");
        f.user(101, 100, "ferrowarden-exec");
        assert_eq!(f.found(), [500]);
    }

    #[test]
    fn nothing_is_exempt_for_looking_like_the_user_manager() {
        let f = fake();
        f.own_session(false);
        // The user manager, its helper and its services: all swept. A name
        // or an executable is the process's to set, so none is spared.
        f.user(700, 1, "systemd");
        f.user(701, 700, "(sd-pam)");
        f.user(702, 700, "dbus-daemon");
        f.user(703, 702, "(sd-pam)");
        // The same name under something else.
        f.user(710, 1, "daemon");
        f.user(711, 710, "(sd-pam)");
        f.user(720, 710, "systemd");
        f.user(730, 1, "systemd");
        f.exe(730, &f.other);
        assert_eq!(f.found(), [700, 701, 702, 703, 710, 711, 720, 730]);
    }

    /// The cgroup of a process the user manager started (cgroup v2).
    fn manager_cgroup(uid: u32) -> String {
        format!("0::/user.slice/user-{uid}.slice/user@{uid}.service/init.scope\n")
    }

    fn manager_present(f: &Fake) -> Result<bool, Incomplete> {
        sweep::user_manager_present(&f.h.cfg, uid())
    }

    #[test]
    fn a_user_manager_is_a_process_of_the_user_in_its_cgroup() {
        let f = fake();
        f.own_session(false);
        assert_eq!(manager_present(&f), Ok(false));
        // A session scope, and the user's other cgroups, are not it.
        f.user(500, 1, "app");
        f.cgroup(500, "0::/user.slice/user-1.slice/session-4.scope\n");
        f.user(501, 1, "app");
        f.cgroup(501, "0::/system.slice/ssh.service\n");
        f.user(502, 1, "app");
        f.cgroup(502, "");
        assert_eq!(manager_present(&f), Ok(false));
        // Another user's manager is not this user's.
        f.add(600, 1, uid() + 1, S, "systemd");
        f.cgroup(600, &manager_cgroup(uid() + 1));
        f.add(601, 1, uid() + 1, S, "systemd");
        f.cgroup(601, &manager_cgroup(uid()));
        assert_eq!(manager_present(&f), Ok(false));
        // A user whose id starts with ours is not ours either.
        f.user(602, 1, "systemd");
        f.cgroup(602, &format!("0::/user.slice/user@{}1.service/x\n", uid()));
        assert_eq!(manager_present(&f), Ok(false));
        // A zombie of the manager is dead.
        f.add(603, 1, uid(), "Z (zombie)", "systemd");
        f.cgroup(603, &manager_cgroup(uid()));
        assert_eq!(manager_present(&f), Ok(false));
        // A unit name that only starts like the manager's is not it.
        f.user(604, 1, "app");
        f.cgroup(
            604,
            &format!(
                "0::/user.slice/user-{0}.slice/user@{0}.service-x/y
",
                uid()
            ),
        );
        assert_eq!(manager_present(&f), Ok(false));
        // A process of the user in the manager's cgroup (v2).
        f.user(700, 1, "dbus-daemon");
        f.cgroup(700, &manager_cgroup(uid()));
        assert_eq!(manager_present(&f), Ok(true));
        // And one in the manager's own cgroup, not below it.
        let g = fake();
        g.own_session(false);
        g.user(701, 1, "systemd");
        g.cgroup(
            701,
            &format!(
                "0::/user.slice/user-{0}.slice/user@{0}.service
",
                uid()
            ),
        );
        assert_eq!(manager_present(&g), Ok(true));
    }

    #[test]
    fn a_user_manager_is_found_by_any_cgroup_line_and_not_by_a_name() {
        // Version 1: one line per hierarchy, the manager's in any of them.
        let f = fake();
        f.own_session(false);
        f.user(700, 1, "app");
        let u = uid();
        f.cgroup(
            700,
            &format!(
                "12:cpu:/user.slice\n1:name=systemd:/user.slice/user-{u}.slice/user@{u}.service/app.slice/x.service\n0::/\n"
            ),
        );
        assert_eq!(manager_present(&f), Ok(true));
        // A leftover that is named `systemd`, is init's child and has the
        // executable of a real one, but sits in a session scope: it cannot
        // put itself in the manager's cgroup, so it is not one.
        let f = fake();
        f.own_session(false);
        f.user(710, 1, "systemd");
        f.user(711, 710, "(sd-pam)");
        f.exe(710, &f.other);
        assert_eq!(manager_present(&f), Ok(false));
        // The text the cgroup path is matched in is the path, not the
        // controllers field.
        f.user(712, 1, "app");
        f.cgroup(712, &format!("1:name=/user@{u}.service/:/\n"));
        assert_eq!(manager_present(&f), Ok(false));
    }

    #[test]
    fn a_user_manager_scan_that_cannot_be_completed_is_not_no_manager() {
        use std::os::unix::fs::PermissionsExt;
        let f = fake();
        f.own_session(false);
        f.user(500, 1, "app");
        // A `cgroup` that cannot be read (as it would not be on a host where
        // the read fails for a reason other than the process ending).
        let path = f.root.join("500").join("cgroup");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
        assert_eq!(manager_present(&f), Err(Incomplete));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        // One whose `cgroup` is gone has ended meanwhile: ignored.
        fs::remove_file(&path).unwrap();
        assert_eq!(manager_present(&f), Ok(false));
        // A `/proc` that cannot be listed.
        let mut g = fake();
        g.h.cfg.manager_proc_root = g.h._tmp.path().join("absent");
        assert_eq!(manager_present(&g), Err(Incomplete));
    }

    /// A run on a host where the run user has a user manager (a made-up
    /// `/proc` for the check; the program writes a file, to show it did not
    /// run). No sweep may be entered: one would fail the test before it
    /// signalled a pid of the made-up `/proc`, which may exist on the host.
    fn run_with_manager(f: &Fake) -> (Reply, bool) {
        let out = f.h._tmp.path().join("ran");
        let req = f.h.sh(&format!("touch {}", out.display()));
        let hooks = Hooks {
            forbid_sweep: true,
            ..Hooks::default()
        };
        let reply = exchange_full(&f.h.cfg, req.encode().unwrap().to_vec(), hooks);
        (reply, out.exists())
    }

    #[test]
    fn a_run_user_with_a_user_manager_is_refused_before_anything_runs() {
        let f = fake();
        f.own_session(false);
        // Something the sweep would kill: it is not swept on a host that is
        // not prepared.
        f.user(800, 1, "leftover");
        f.user(700, 1, "systemd");
        f.cgroup(700, &manager_cgroup(uid()));
        let (reply, ran) = run_with_manager(&f);
        let ResponseFrame::Refused { reason, message } = &reply.last else {
            panic!("not a refusal: {:?}", reply.last);
        };
        assert_eq!(*reason, ReasonCode::HostNotPrepared);
        assert_eq!(
            message,
            "the run user has a systemd user manager: exclude the account from pam_systemd and do not enable linger for it"
        );
        assert!(!reply.ok && !ran);
    }

    #[test]
    fn a_user_manager_scan_that_cannot_be_completed_refuses_the_run_unsettled() {
        use std::os::unix::fs::PermissionsExt;
        let f = fake();
        f.own_session(false);
        f.user(500, 1, "app");
        fs::set_permissions(
            f.root.join("500").join("cgroup"),
            fs::Permissions::from_mode(0o000),
        )
        .unwrap();
        let (reply, ran) = run_with_manager(&f);
        assert_eq!(reply.refusal(), ReasonCode::Unsettled);
        assert!(!ran);
    }

    #[test]
    fn the_walk_up_survives_a_loop_in_the_tree() {
        let f = fake();
        f.own_session(false);
        // Two processes that name each other as parent (a torn read).
        f.user(800, 801, "a");
        f.user(801, 800, "b");
        assert_eq!(f.found(), [800, 801]);
    }

    #[test]
    fn a_zombie_leader_is_dead_only_when_all_its_threads_are() {
        let f = fake();
        let u = uid();
        f.add(ME, 1, u, "R (running)", "ferrowarden-exec");
        // Leader a zombie, another thread alive: a leftover.
        f.add(600, 1, u, "Z (zombie)", "mt");
        f.task(600, 600, "Z (zombie)");
        f.task(600, 601, "S (sleeping)");
        // Every thread a zombie, or a dead leader that cannot be listed any
        // more: nothing to kill.
        f.add(700, 1, u, "Z (zombie)", "mt");
        f.task(700, 700, "Z (zombie)");
        f.task(700, 701, "X (dead)");
        f.add(800, 1, u, "Z (zombie)", "mt");
        // A thread that ended while the tasks were listed (its directory has
        // no files left) may have started one the listing had passed: the
        // group is not known to be dead, and is a leftover.
        f.add(900, 1, u, "Z (zombie)", "mt");
        f.task(900, 900, "Z (zombie)");
        fs::create_dir_all(f.root.join("900/task/901")).unwrap();
        assert_eq!(f.found(), [600, 900]);
    }

    #[test]
    fn the_scan_records_each_start_time_and_skips_what_has_ended() {
        let f = fake();
        f.own_session(false);
        f.add_started(300, ME, uid(), S, "a", 4242);
        // Its `stat` is gone (it ended between the two reads): not a
        // leftover.
        f.user(301, ME, "b");
        fs::remove_file(f.root.join("301/stat")).unwrap();
        let pass = f.pass();
        assert_eq!(
            pass.found,
            [sweep::Leftover {
                pid: 300,
                start: 4242
            }]
        );
        // What ended between the two reads is not a leftover, and the pass
        // says so: it is not a quiet one.
        assert!(pass.vanished);
        // A `comm` with spaces and parentheses does not shift the fields.
        f.add_started(302, ME, uid(), S, "a) S 1 (b c", 777);
        let found: std::collections::HashSet<_> = f.pass().found.into_iter().collect();
        assert_eq!(
            found,
            std::collections::HashSet::from([
                sweep::Leftover {
                    pid: 300,
                    start: 4242
                },
                sweep::Leftover {
                    pid: 302,
                    start: 777
                },
            ])
        );
        // A `stat` that cannot be read or parsed is an incomplete scan.
        fs::write(f.root.join("302/stat"), "302 (x) S 1\n").unwrap();
        assert_eq!(sweep::leftovers(&f.h.cfg, uid(), ME), Err(Incomplete));
    }

    #[test]
    fn a_pid_reused_since_the_scan_is_not_signalled() {
        // With a pidfd, and with the plain `kill` that kernels without
        // `pidfd_open` fall back to.
        for pidfd in [true, false] {
            let f = fake();
            let mut child = std::process::Command::new("sleep")
                .arg("100")
                .spawn()
                .unwrap();
            let pid = child.id();
            f.add_started(pid, 1, uid(), S, "sleep", 5);
            let scanned = sweep::Leftover { pid, start: 5 };
            let root = f.root.as_path();
            // Whether a signal was sent, one way or the other; a kernel
            // without `pidfd_open` takes the plain way, as the sweep does.
            let kill = |l: &sweep::Leftover| {
                if !pidfd {
                    return sweep::kill_checked(root, uid(), l);
                }
                match sweep::kill_pinned(root, uid(), l) {
                    sweep::Pinned::Sent => true,
                    sweep::Pinned::Skipped => false,
                    sweep::Pinned::Unavailable => sweep::kill_checked(root, uid(), l),
                }
            };
            // Another start time: a new process with the old pid.
            let other = sweep::Leftover { pid, start: 6 };
            assert!(!kill(&other));
            assert!(child.try_wait().unwrap().is_none(), "pidfd: {pidfd}");
            // The same start time but another user.
            f.add_started(pid, 1, uid() + 1, S, "sleep", 5);
            assert!(!kill(&scanned));
            assert!(child.try_wait().unwrap().is_none(), "pidfd: {pidfd}");
            // No longer in the tree.
            fs::remove_dir_all(root.join(pid.to_string())).unwrap();
            assert!(!kill(&scanned));
            assert!(child.try_wait().unwrap().is_none(), "pidfd: {pidfd}");
            // The process the scan found.
            f.add_started(pid, 1, uid(), S, "sleep", 5);
            assert!(kill(&scanned));
            let status = child.wait().unwrap();
            assert_eq!(
                std::os::unix::process::ExitStatusExt::signal(&status),
                Some(libc::SIGKILL),
                "pidfd: {pidfd}"
            );
        }
    }

    #[test]
    fn a_scan_that_cannot_be_completed_is_not_a_clean_sweep() {
        let f = fake();
        let u = uid();
        // A process that ended since the listing is no problem.
        fs::create_dir(f.root.join("900")).unwrap();
        assert_eq!(f.found(), Vec::<u32>::new());
        // A status that cannot be read for another reason is.
        fs::create_dir(f.root.join("901")).unwrap();
        fs::create_dir(f.root.join("901/status")).unwrap();
        assert_eq!(sweep::leftovers(&f.h.cfg, u, ME), Err(Incomplete));
        assert!(!sweep::sweep(&f.h.cfg, u, ME));
        // So is a /proc that cannot be opened.
        let mut h = host();
        h.cfg.proc_root = h._tmp.path().join("no-proc-here");
        assert_eq!(sweep::leftovers(&h.cfg, u, ME), Err(Incomplete));
        assert!(!sweep::sweep(&h.cfg, u, ME));
        // And a status without the fields we need.
        let f = fake();
        fs::create_dir(f.root.join("902")).unwrap();
        fs::write(f.root.join("902/status"), "Name:\tx\n").unwrap();
        assert_eq!(sweep::leftovers(&f.h.cfg, u, ME), Err(Incomplete));
    }

    #[test]
    fn a_sweep_is_clean_only_after_a_pass_that_saw_nothing_vanish() {
        use std::cell::Cell;
        use std::rc::Rc;
        let u = uid();
        // Nothing there, nothing vanishing: the first pass is quiet.
        let f = fake();
        let passes = Rc::new(Cell::new(0usize));
        let counter = passes.clone();
        sweep::AFTER_SCAN.with(|h| *h.borrow_mut() = Some(Box::new(move |n| counter.set(n))));
        assert!(sweep::sweep(&f.h.cfg, u, ME));
        assert_eq!(passes.get(), 1);
        // A process that ended since the listing (a directory with no files)
        // makes a pass not quiet, even though it found nothing to kill: it
        // could have forked just before. The next pass is the quiet one.
        let gone = f.root.join("900");
        fs::create_dir(&gone).unwrap();
        let (counter, dir) = (passes.clone(), gone.clone());
        sweep::AFTER_SCAN.with(|h| {
            *h.borrow_mut() = Some(Box::new(move |n| {
                counter.set(n);
                if n == 1 {
                    fs::remove_dir(&dir).unwrap();
                }
            }));
        });
        assert!(sweep::sweep(&f.h.cfg, u, ME));
        assert_eq!(passes.get(), 2);
        // If something vanishes on every pass, the passes are bounded, and
        // the sweep is not clean.
        fs::create_dir(&gone).unwrap();
        let counter = passes.clone();
        sweep::AFTER_SCAN.with(|h| *h.borrow_mut() = Some(Box::new(move |n| counter.set(n))));
        assert!(!sweep::sweep(&f.h.cfg, u, ME));
        assert_eq!(passes.get(), sweep::PASSES);
        sweep::AFTER_SCAN.with(|h| *h.borrow_mut() = None);
    }

    #[test]
    fn a_pass_is_quiet_only_if_its_dead_were_dead_in_the_pass_before() {
        use std::cell::Cell;
        use std::rc::Rc;
        let u = uid();
        let count_passes = |passes: &Rc<Cell<usize>>| {
            let counter = passes.clone();
            sweep::AFTER_SCAN.with(|h| *h.borrow_mut() = Some(Box::new(move |n| counter.set(n))));
        };
        let passes = Rc::new(Cell::new(0usize));
        // A dead process of the run user is not killed, but it is reported:
        // it may have forked, just before it died, a child that the listing
        // had passed already.
        let f = fake();
        f.add(600, 1, u, "Z (zombie)", "gone");
        let pass = f.pass();
        assert!(pass.found.is_empty() && !pass.vanished);
        assert_eq!(
            pass.dead,
            [sweep::Leftover {
                pid: 600,
                start: 1000
            }]
        );
        // So the first pass that sees it is not quiet; the next, which sees
        // the same dead process again, is (dead then, it could not fork).
        count_passes(&passes);
        assert!(sweep::sweep(&f.h.cfg, u, ME));
        assert_eq!(passes.get(), 2);
        // Another user's dead process does not matter.
        let g = fake();
        g.add(600, 1, u + 1, "Z (zombie)", "gone");
        assert!(g.pass().dead.is_empty());
        assert!(sweep::sweep(&g.h.cfg, u, ME));
        assert_eq!(passes.get(), 1);
        // A pid that died again with another start time is a new death.
        let (counter, fk) = (passes.clone(), f.root.clone());
        sweep::AFTER_SCAN.with(|h| {
            *h.borrow_mut() = Some(Box::new(move |n| {
                counter.set(n);
                if n == 1 {
                    let stat = fk.join("600/stat");
                    let old = fs::read_to_string(&stat).unwrap();
                    fs::write(
                        &stat,
                        old.replace(
                            " 1000
", " 2000
",
                        ),
                    )
                    .unwrap();
                }
            }));
        });
        assert!(sweep::sweep(&f.h.cfg, u, ME));
        assert_eq!(passes.get(), 3);
        // A new death in every pass: bounded, and not clean.
        let (counter, fk) = (passes.clone(), f.root.clone());
        sweep::AFTER_SCAN.with(|h| {
            *h.borrow_mut() = Some(Box::new(move |n| {
                counter.set(n);
                let dir = fk.join((700 + n).to_string());
                fs::create_dir(&dir).unwrap();
                fs::write(
                    dir.join("status"),
                    format!(
                        "Name:	gone
State:	Z (zombie)
PPid:	1
Uid:	{u}	{u}	{u}	{u}
"
                    ),
                )
                .unwrap();
                fs::write(
                    dir.join("stat"),
                    format!(
                        "{} (gone) Z 1 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 1000
",
                        700 + n
                    ),
                )
                .unwrap();
            }));
        });
        assert!(!sweep::sweep(&f.h.cfg, u, ME));
        assert_eq!(passes.get(), sweep::PASSES);
        sweep::AFTER_SCAN.with(|h| *h.borrow_mut() = None);
    }

    #[test]
    fn only_a_vanishing_known_to_be_another_users_is_ignored() {
        let u = uid();
        assert!(sweep::vanish_counts(Some(u), u));
        // A root-owned directory (root's process, a non-dumpable one, one
        // already detached) and an owner that could not be read cannot be
        // attributed.
        assert!(sweep::vanish_counts(Some(0), u));
        assert!(sweep::vanish_counts(None, u));
        // Another non-root user's is ignored.
        assert!(!sweep::vanish_counts(Some(u + 1), u));
        // An entry that cannot be opened at all (gone between the listing
        // and the open, here a dangling link) cannot be attributed: it
        // counts, since it may have forked a child the listing had passed.
        let f = fake();
        assert!(!f.pass().vanished);
        std::os::unix::fs::symlink("/no/such/dir", f.root.join("901")).unwrap();
        assert!(f.pass().vanished);
        // So does a directory that has lost its files.
        let f = fake();
        fs::create_dir(f.root.join("902")).unwrap();
        assert!(f.pass().vanished);
    }

    #[test]
    fn a_process_of_another_user_that_ended_mid_read_does_not_spoil_a_pass() {
        let f = fake();
        f.own_session(false);
        // Another user's process. Its `stat` is gone, `status` is there: a scanner that read `stat`
        // of other users would fail.
        f.add(400, 1, uid() + 1, S, "other");
        fs::remove_file(f.root.join("400/stat")).unwrap();
        assert!(!f.pass().vanished);
        assert!(sweep::sweep(&f.h.cfg, uid(), ME));
    }

    #[test]
    fn a_reused_pid_is_not_read_through_the_directory_of_the_old_process() {
        let f = fake();
        f.add_started(300, 1, uid(), S, "old", 10);
        let dir = sweep::open_proc_dir(&f.root, 300).unwrap().unwrap();
        // The process ends and its pid goes to another one.
        fs::remove_dir_all(f.root.join("300")).unwrap();
        f.add_started(300, 1, uid(), S, "new", 20);
        assert_eq!(sweep::read_at(&dir, c"status"), Ok(None));
        assert_eq!(sweep::read_at(&dir, c"stat"), Ok(None));
        // A fresh open reads the new one.
        let fresh = sweep::open_proc_dir(&f.root, 300).unwrap().unwrap();
        assert!(sweep::read_at(&fresh, c"stat").unwrap().is_some());
    }

    #[test]
    fn an_unreadable_proc_refuses_the_run_and_keeps_the_marker() {
        let mut h = host();
        h.cfg.proc_root = h._tmp.path().join("no-proc-here");
        let marker = h.cfg.state_dir.join(uid().to_string()).join("unsettled");
        fs::write(&marker, "").unwrap();
        let reply = run(&h, &h.request(&["true"]));
        assert_eq!(reply.refusal(), ReasonCode::Unsettled);
        assert!(marker.exists());
        assert!(!reply.ok);
    }
}

// ---- a run that cannot start, and one whose reader stops ----

#[test]
fn a_child_stuck_before_it_reports_is_killed_at_the_deadline() {
    let h = host();
    let mut r = h.request(&["true"]);
    r.timeout_ms = 500;
    let bytes = r.encode().unwrap().to_vec();
    let cfg = h.cfg.clone();
    let started = Instant::now();
    let reply = exchange_with(&cfg, bytes, true);
    // Ended by the SIGTERM and reaped, so the run is over, timed out, and
    // clean.
    let (exit, timed_out, clean) = reply.end();
    assert_eq!(
        (exit, timed_out, clean),
        (ExitStatus::Signal(15), true, true)
    );
    assert!(started.elapsed() >= Duration::from_millis(500));
    assert!(started.elapsed() < Duration::from_secs(5));
    // The user is not left held, and the next run goes ahead.
    ended_ok(&run(&h, &h.request(&["true"])));
}

#[test]
fn a_child_stuck_before_it_reports_does_not_outlast_a_closed_channel() {
    let h = host();
    let (r, w) = sys::pipe().unwrap();
    let cfg = h.cfg.clone();
    let bytes = run_bytes(&h, &["true"]);
    let server = std::thread::spawn(move || {
        super::run::STALL_START.with(|s| s.set(true));
        let mut input = &bytes[..];
        let started = Instant::now();
        let ok = serve(&cfg, &mut input, w.as_raw_fd(), launch_ok());
        (ok, started.elapsed())
    });
    std::thread::sleep(Duration::from_millis(300));
    drop(r);
    let (ok, took) = server.join().unwrap();
    assert!(!ok);
    // The default request timeout is 20 s: it was the channel that ended it.
    assert!(took < Duration::from_secs(5), "{took:?}");
}

#[test]
fn a_reader_that_stops_mid_frame_gets_nothing_after_the_partial_frame() {
    let h = host();
    let (r, w) = sys::pipe().unwrap();
    // The stall must come inside a frame. A pipe takes data in pages, and a
    // write that cannot start in the last one is refused whole, so with the
    // default pipe of 16 pages the stall can fall between two frames, and
    // there is then no partial frame to test. So the pipe holds one page, and
    // the first frame is longer than that: `dd` writes 64 KiB at a time, and
    // a write to an empty pipe is not read before it is in (or the pipe is
    // full, a page or more), so the wrapper's first read, and its first
    // frame, hold at least a page of output. That frame cannot fit, and it
    // stops part-way.
    // SAFETY: sysconf takes an integer and returns one.
    let page = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap();
    // SAFETY: F_SETPIPE_SZ on a pipe descriptor that `w` keeps open.
    let size = unsafe { libc::fcntl(w.as_raw_fd(), libc::F_SETPIPE_SZ, page as libc::c_int) };
    assert_eq!(usize::try_from(size).ok(), Some(page));
    // The program answers SIGTERM, which comes when its write has stalled to
    // the run's deadline, by touching `done`.
    let done = h._tmp.path().join("released");
    let script = format!(
        "trap 'touch {}; exit 0' TERM; dd if=/dev/zero bs=65536 2>/dev/null",
        done.display()
    );
    let mut req = h.sh(&script);
    req.timeout_ms = 1000;
    let bytes = req.encode().unwrap().to_vec();
    let cfg = h.cfg.clone();
    let server = std::thread::spawn(move || {
        let mut input = &bytes[..];
        let started = Instant::now();
        let ok = serve(&cfg, &mut input, w.as_raw_fd(), launch_ok());
        drop(w);
        (ok, started.elapsed())
    });
    // The pipe fills while the reader waits, so a frame stops half-written.
    // The reader starts as soon as the stalled write has expired (the run's
    // deadline passed and the program was sent SIGTERM), which is inside the
    // grace in which a final frame (if one were sent) could still get out.
    // It is tied to that moment, not to a time of its own.
    let reader = std::thread::spawn(move || {
        let give_up = Instant::now() + Duration::from_secs(20);
        while !done.exists() {
            assert!(Instant::now() < give_up, "the run was never ended");
            std::thread::sleep(Duration::from_millis(2));
        }
        let mut all = Vec::new();
        File::from(r).read_to_end(&mut all).unwrap();
        all
    });
    let (ok, took) = server.join().unwrap();
    assert!(!ok, "no end frame was sent");
    assert!(took < Duration::from_secs(4), "{took:?}");
    let all = reader.join().unwrap();
    let mut frames = ResponseReader::new(&all[..], u64::MAX);
    let mut finished = false;
    let err = loop {
        match frames.next_frame() {
            Ok(Some(ResponseFrame::End { .. } | ResponseFrame::Refused { .. })) => {
                finished = true;
            }
            Ok(Some(_)) => {}
            Ok(None) => panic!("the stream ended on a frame boundary"),
            Err(e) => break e,
        }
    };
    assert!(!finished, "a final frame was sent");
    assert!(
        matches!(err, crate::frame::FrameError::Truncated { .. }),
        "{err:?}"
    );
    // And the run was killed.
    assert_eq!(h.live_processes(), 0);
}

#[test]
fn a_hung_up_channel_does_not_make_the_supervisor_spin() {
    let mut h = host();
    h.cfg.grace = Duration::from_millis(600);
    let (r, w) = sys::pipe().unwrap();
    let cfg = h.cfg.clone();
    // Ignores SIGTERM (and so do its children), so the whole grace is waited.
    // It says when the trap is set: a SIGTERM before that ends it at once.
    let ready = h._tmp.path().join("ready");
    let bytes = h
        .sh(&format!(
            "trap '' TERM; touch '{}'; while :; do sleep 1; done",
            ready.display()
        ))
        .encode()
        .unwrap()
        .to_vec();
    let server = std::thread::spawn(move || {
        super::run::LOOPS.with(|n| n.set(0));
        let mut input = &bytes[..];
        serve(&cfg, &mut input, w.as_raw_fd(), launch_ok());
        (super::run::LOOPS.with(|n| n.get()), Instant::now())
    });
    // The hangup comes once the program ignores SIGTERM: before that (not
    // started yet, or started and not yet past its `trap`), there would be
    // no grace to wait. A fixed sleep is not enough on a loaded machine.
    let give_up = Instant::now() + Duration::from_secs(20);
    while !ready.exists() {
        assert!(Instant::now() < give_up, "the program never got going");
        std::thread::sleep(Duration::from_millis(5));
    }
    let hung_up = Instant::now();
    drop(r);
    let (loops, ended) = server.join().unwrap();
    let took = ended.duration_since(hung_up);
    // 600 ms of grace at a 20 ms tick is about 30 passes; a loop that
    // `poll` keeps waking with the hangup would run tens of thousands.
    assert!(took >= Duration::from_millis(600), "{took:?}");
    assert!(loops < 300, "{loops} passes in {took:?}");
    assert_eq!(h.live_processes(), 0);
}

#[test]
fn a_stalled_write_ends_the_run_with_sigterm_and_the_grace() {
    let h = host();
    let done = h._tmp.path().join("released");
    let script = format!(
        "trap 'touch {}; exit 0' TERM; while :; do head -c 100000 /dev/zero; done",
        done.display()
    );
    let mut req = h.sh(&script);
    req.timeout_ms = 1000;
    let bytes = req.encode().unwrap().to_vec();
    let (r, w) = sys::pipe().unwrap();
    let cfg = h.cfg.clone();
    let server = std::thread::spawn(move || {
        let mut input = &bytes[..];
        let ok = serve(&cfg, &mut input, w.as_raw_fd(), launch_ok());
        drop(w);
        ok
    });
    // The reader never reads: the write stalls, and the run must still get
    // its SIGTERM (and time to release what it holds) before any SIGKILL.
    assert!(!server.join().unwrap());
    drop(r);
    assert!(done.exists(), "the program was not given SIGTERM first");
    assert_eq!(h.live_processes(), 0);
}

// ---- through a real sshd ----

/// Runs the wrapper as the forced command of a real `sshd`, as its run user,
/// and speaks the protocol over `ssh -T`. These tests need that host, so they
/// are `#[ignore]`d: `scripts/wrapper-ssh-test.sh` builds it in a container
/// and runs them (`cargo test -- --ignored --test-threads=1 ssh_session`).
///
/// They are the proof for what a made-up `/proc` cannot show: that the sweep
/// leaves the SSH session that carries the response (the session process is
/// not dumpable, so its `exe` cannot be read by the run user) and the
/// sessions of runs queued for the lock.
///
/// The environment names the target: `FW_EXEC_SSH_TEST_USER` (the run user),
/// `FW_EXEC_SSH_TEST_PORT` and `FW_EXEC_SSH_TEST_KEY` (the client's private
/// key). The test runs as root, on the host of the `sshd`.
mod ssh_session {
    use std::process::{Command, Stdio};
    use std::sync::Mutex;

    use super::*;

    /// One test at a time: they share one run user.
    static SERIAL: Mutex<()> = Mutex::new(());

    struct Target {
        user: String,
        port: String,
        key: String,
    }

    fn target() -> Target {
        let get = |n: &str| std::env::var(n).unwrap_or_else(|_| panic!("{n} is not set"));
        Target {
            user: get("FW_EXEC_SSH_TEST_USER"),
            port: get("FW_EXEC_SSH_TEST_PORT"),
            key: get("FW_EXEC_SSH_TEST_KEY"),
        }
    }

    fn request(argv: &[&str], timeout_ms: u64) -> Request {
        Request {
            argv: argv.iter().map(|a| a.as_bytes().to_vec()).collect(),
            cwd: None,
            env: Vec::new(),
            stdin: Zeroizing::new(Vec::new()),
            timeout_ms,
            kind: TargetKind::Write,
            protected: Vec::new(),
            reads: Vec::new(),
            prepare: Vec::new(),
            bind_file: None,
            makes_bind_file: None,
            git_key: None,
            install: None,
            compose: None,
            root_read: None,
        }
    }

    fn sh(script: &str, timeout_ms: u64) -> Request {
        request(&[SH, "-c", script], timeout_ms)
    }

    /// One request over its own SSH session. A stream that ends without a
    /// final frame (a session killed, a dropped channel) panics.
    fn ssh_run(t: &Target, req: &Request) -> Reply {
        ssh_run_with(t, req, &[])
    }

    /// `ssh_run` with more `ssh` arguments (a multiplexed connection, say).
    fn ssh_run_with(t: &Target, req: &Request, extra: &[String]) -> Reply {
        let mut child = Command::new("ssh")
            .args(extra)
            .args(["-T", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes"])
            .args(["-o", "StrictHostKeyChecking=no"])
            .args(["-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR"])
            .args(["-i", &t.key, "-p", &t.port])
            .arg(format!("{}@127.0.0.1", t.user))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        {
            use std::io::Write;
            let mut stdin = child.stdin.take().unwrap();
            stdin.write_all(&req.encode().unwrap()).unwrap();
            // Closing it is the end of the request.
        }
        let mut reader = ResponseReader::new(child.stdout.take().unwrap(), u64::MAX);
        let (mut stdout, mut stderr, mut last) = (Vec::new(), Vec::new(), None);
        loop {
            match reader.next_frame() {
                Ok(Some(ResponseFrame::Stdout(b))) => stdout.extend_from_slice(&b),
                Ok(Some(ResponseFrame::Stderr(b))) => stderr.extend_from_slice(&b),
                Ok(Some(f)) => last = Some(f),
                Ok(None) => break,
                Err(e) => panic!("the response stream broke (a dropped channel): {e:?}"),
            }
        }
        let status = child.wait().unwrap();
        Reply {
            stdout,
            stderr,
            last: last.expect("a final frame"),
            ok: status.success(),
        }
    }

    /// Live processes of the run user whose command line holds `needle`.
    fn user_processes(t: &Target, needle: &str) -> bool {
        Command::new("pgrep")
            .args(["-u", &t.user, "-f", needle])
            .stdout(Stdio::null())
            .status()
            .unwrap()
            .success()
    }

    #[test]
    #[ignore = "needs sshd: scripts/wrapper-ssh-test.sh"]
    fn a_protected_file_is_out_of_reach_and_refuses_runs_once_readable_over_ssh() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let t = target();
        let dir = std::env::var("FW_EXEC_SSH_TEST_PROTECTED").expect("FW_EXEC_SSH_TEST_PROTECTED");
        // The design's test: a permitted recursive search over a directory
        // that holds a protected file returns no part of it.
        let mut req = request(&["grep", "-r", ".", &format!("{dir}/app")], 20_000);
        req.protected = vec![format!("{dir}/app/.env").into_bytes()];
        let reply = ssh_run(&t, &req);
        assert!(
            matches!(reply.last, ResponseFrame::End { .. }),
            "{:?}",
            reply.last
        );
        // The search ran and its output came back: the readable file's line,
        // and nothing of the protected one.
        let out = reply.stdout_text();
        assert!(out.contains("fw-test-readable-line"), "{out:?}");
        assert!(!out.contains("stand-in"), "{out:?}");
        // Once one the pattern matches is readable, no run happens.
        let mut req = request(&["true"], 20_000);
        req.protected = vec![format!("{dir}/*/.env").into_bytes()];
        let reply = ssh_run(&t, &req);
        let ResponseFrame::Refused { reason, message } = &reply.last else {
            panic!("not a refusal: {:?}", reply.last);
        };
        assert_eq!(*reason, ReasonCode::HostNotPrepared);
        assert!(message.contains("can open a protected path"), "{message}");
    }

    #[test]
    #[ignore = "needs sshd: scripts/wrapper-ssh-test.sh"]
    fn a_normal_run_over_ssh_returns_its_output() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let t = target();
        let reply = ssh_run(&t, &request(&["echo", "hello"], 20_000));
        ended_ok(&reply);
        assert_eq!(reply.stdout_text(), "hello\n");
        // Twice in a row: the pre-run sweep must not take the session that
        // carries the response.
        let reply = ssh_run(&t, &request(&["id", "-un"], 20_000));
        ended_ok(&reply);
        assert_eq!(reply.stdout_text(), format!("{}\n", t.user));
    }

    #[test]
    #[ignore = "needs sshd: scripts/wrapper-ssh-test.sh"]
    fn the_wrapper_is_not_dumpable_but_its_program_is_over_ssh() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let t = target();
        // The program's parent is the wrapper: its environment cannot be
        // opened by the program (same user), the program's own can.
        let reply = ssh_run(
            &t,
            &sh(
                "cat /proc/self/environ >/dev/null && echo self-ok; \
                 if true < /proc/$PPID/environ 2>/dev/null; then echo parent-readable; \
                 else echo parent-denied; fi; \
                 if true < /proc/$PPID/mem 2>/dev/null; then echo mem-readable; \
                 else echo mem-denied; fi",
                20_000,
            ),
        );
        ended_ok(&reply);
        assert_eq!(reply.stdout_text(), "self-ok\nparent-denied\nmem-denied\n");
    }

    #[test]
    #[ignore = "needs sshd: scripts/wrapper-ssh-test.sh"]
    fn a_run_cannot_change_its_wrapper_or_sshd_over_ssh() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let t = target();
        // The same script as the test stack's host has.
        let script = include_str!("../../docker/ssh-target/fw-limits");
        let reply = ssh_run(&t, &sh(script, 20_000));
        ended_ok(&reply);
        assert_eq!(
            reply.stdout_text(),
            "wrapper=refused\nsshd=refused\nown=changed\n"
        );
    }

    #[test]
    #[ignore = "needs sshd: scripts/wrapper-ssh-test.sh"]
    fn a_leftover_is_swept_before_and_after_a_run_over_ssh() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let t = target();
        // After: a daemonised leftover of the run is killed, and reported
        // clean.
        let reply = ssh_run(
            &t,
            &sh(
                "setsid sleep 300 </dev/null >/dev/null 2>&1 & echo started",
                20_000,
            ),
        );
        ended_ok(&reply);
        assert_eq!(reply.stdout_text(), "started\n");
        assert!(!user_processes(&t, "sleep 300"), "the leftover is alive");

        // Before: a stray of the run user that no run made (started here,
        // outside any SSH session) is dead by the time the program runs.
        let mut stray = Command::new("setpriv")
            .args([
                &format!("--reuid={}", t.user),
                &format!("--regid={}", t.user),
            ])
            .args(["--init-groups", "sleep", "301"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_millis(300));
        assert!(user_processes(&t, "sleep 301"), "the stray did not start");
        let script = format!(
            "if [ ! -e /proc/{pid} ] || grep -q '^State:.Z' /proc/{pid}/status; \
             then echo gone; else echo alive; fi",
            pid = stray.id()
        );
        let reply = ssh_run(&t, &sh(&script, 20_000));
        ended_ok(&reply);
        assert_eq!(reply.stdout_text(), "gone\n");
        stray.wait().unwrap();
    }

    /// The uid of the run user.
    fn run_uid(t: &Target) -> u32 {
        let out = Command::new("id").args(["-u", &t.user]).output().unwrap();
        String::from_utf8(out.stdout)
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    }

    /// The `Uid:` (real) and `PPid:` and `Name:` of a process, if it is there.
    fn status_of(pid: &str) -> Option<(u32, u32, String)> {
        let text = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        let field = |n: &str| text.lines().find_map(|l| l.strip_prefix(n)).map(str::trim);
        let uid = field("Uid:")?.split_whitespace().next()?.parse().ok()?;
        Some((
            uid,
            field("PPid:")?.parse().ok()?,
            field("Name:")?.to_string(),
        ))
    }

    /// How many live SSH sessions (root `sshd*` > process of the user) the
    /// user has.
    fn session_roots(uid: u32) -> usize {
        fs::read_dir("/proc")
            .unwrap()
            .flatten()
            .filter_map(|e| status_of(e.file_name().to_str()?))
            .filter(|(u, ppid, _)| {
                *u == uid
                    && status_of(&ppid.to_string())
                        .is_some_and(|(pu, _, name)| pu == 0 && name.starts_with("sshd"))
            })
            .count()
    }

    /// The `ferrowarden-exec` processes of the user (`comm` holds at most 15
    /// characters), with the number of times each has gone to sleep so far
    /// (`voluntary_ctxt_switches` of its status).
    fn wrappers(uid: u32) -> Vec<(u32, u64)> {
        let mut v = Vec::new();
        for e in fs::read_dir("/proc").unwrap().flatten() {
            let Some(pid) = e.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Some((u, _, name)) = status_of(&pid) else {
                continue;
            };
            if u != uid || name != "ferrowarden-exe" {
                continue;
            }
            let text = fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
            let sleeps = text
                .lines()
                .find_map(|l| l.strip_prefix("voluntary_ctxt_switches:"))
                .and_then(|n| n.trim().parse().ok())
                .unwrap_or(0);
            if let Ok(pid) = pid.parse() {
                v.push((pid, sleeps));
            }
        }
        v
    }

    fn has_children(pid: u32) -> bool {
        fs::read_dir("/proc")
            .unwrap()
            .flatten()
            .filter_map(|e| status_of(e.file_name().to_str()?))
            .any(|(_, ppid, _)| ppid == pid)
    }

    /// How many wrappers of the user are in the wait for the lock. That is
    /// not visible from outside (the lock is polled, not blocked on, and the
    /// descriptors of another user's process are not readable without
    /// `CAP_SYS_PTRACE`), so it is inferred: a wrapper with no program of its
    /// own (A's has the shell it runs) that goes to sleep over and over in
    /// 150 ms is the lock loop's 25 ms naps; one still reading its request
    /// from the channel is asleep and does not wake.
    fn wrappers_waiting_for_the_lock(uid: u32) -> usize {
        let before = wrappers(uid);
        std::thread::sleep(Duration::from_millis(150));
        wrappers(uid)
            .into_iter()
            .filter(|(pid, sleeps)| {
                !has_children(*pid)
                    && before
                        .iter()
                        .any(|(p, earlier)| p == pid && sleeps >= &(earlier + 3))
            })
            .count()
    }

    fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
        let give_up = Instant::now() + Duration::from_secs(15);
        while !cond() {
            assert!(Instant::now() < give_up, "timed out waiting for {what}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// A runs and holds the lock until released; B1 asks for it and gives up
    /// (a proper refusal); B2 waits behind A. When B2's wrapper is at the
    /// lock, A is released and finishes; its sweep, after its run, then
    /// happens while B2's wrapper is queued, and B2 must still run and answer.
    /// The order is fixed by barriers, not by sleeps: A's program waits for a
    /// release file; B1 is released from the lock by its own timeout; A is
    /// released only after B1 has been refused `target_busy` and B2's wrapper
    /// is observed in the lock loop (`wrappers_waiting_for_the_lock`: it has read
    /// its request and is polling the `flock` that A holds), over two
    /// stretches of 150 ms.
    ///
    /// `extra`: more `ssh` arguments for every client; with a connection
    /// multiplexed over one `sshd` session process, `shared` is true, and the
    /// test checks that the three requests do share one session root.
    fn queued_behind_a_held_lock(t: &Target, extra: &[String], shared: bool) {
        let t = std::sync::Arc::new(Target {
            user: t.user.clone(),
            port: t.port.clone(),
            key: t.key.clone(),
        });
        let uid = run_uid(&t);
        let extra: std::sync::Arc<Vec<String>> = std::sync::Arc::new(extra.to_vec());
        // A directory the run user can read, for the release file.
        let dir = std::env::temp_dir().join(format!("fw-release-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        let release = dir.join("release");

        let a = {
            let (t, extra) = (t.clone(), extra.clone());
            // After the release, A's program tries to open the environment,
            // the stdin and stdout and the executable of every wrapper of its
            // user (its own, and B2's, which holds B2's request while it
            // waits; both are processes of the same user): each open must fail
            // with EACCES, and not with some other error (`fd/0` of a socket
            // would fail with ENXIO even if it were allowed).
            let script = format!(
                "while [ ! -e {} ]; do sleep 0.05; done; \
                 for p in $(pgrep -x ferrowarden-exe); do \
                 for f in environ fd/0 fd/1 exe; do \
                 e=$( {{ true < /proc/$p/$f; }} 2>&1 ); \
                 case \"$e\" in *'Permission denied'*) ;; *) echo \"$f: $e\";; esac; \
                 done; done; echo A",
                release.display()
            );
            std::thread::spawn(move || ssh_run_with(&t, &sh(&script, 30_000), &extra))
        };
        // A holds the lock once its wrapper has the lock file open and its
        // program is running (A is the only wrapper so far).
        wait_until("A's program", || user_processes(&t, "fw-release-"));
        assert_eq!(wrappers(uid).len(), 1, "A's wrapper, and no other");
        let b1 = {
            let (t, extra) = (t.clone(), extra.clone());
            std::thread::spawn(move || ssh_run_with(&t, &request(&["echo", "B1"], 800), &extra))
        };
        let b2 = {
            let (t, extra) = (t.clone(), extra.clone());
            std::thread::spawn(move || ssh_run_with(&t, &request(&["echo", "B2"], 25_000), &extra))
        };
        // B1 is refused as busy (and its wrapper is gone: the stream ended).
        let b1 = b1.join().unwrap();
        assert_eq!(b1.refusal(), ReasonCode::TargetBusy);
        // B2's wrapper is queued behind A's.
        wait_until("B2's wrapper in the wait for the lock", || {
            wrappers_waiting_for_the_lock(uid) == 1
        });
        // And a further stretch inside it (this call takes 150 ms itself).
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(wrappers_waiting_for_the_lock(uid), 1);
        assert_eq!(wrappers(uid).len(), 2, "A's wrapper and B2's");
        if shared {
            assert_eq!(
                session_roots(uid),
                1,
                "the requests did not share a connection"
            );
        }
        // Now A may finish: its sweep after the run runs with B2 queued.
        fs::write(&release, "").unwrap();
        let a = a.join().unwrap();
        ended_ok(&a);
        assert_eq!(a.stdout_text(), "A\n");
        let b2 = b2.join().unwrap();
        ended_ok(&b2);
        assert_eq!(b2.stdout_text(), "B2\n");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[ignore = "needs sshd: scripts/wrapper-ssh-test.sh"]
    fn sessions_queued_for_the_lock_survive_the_sweep_of_the_run_ahead_of_them() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        queued_behind_a_held_lock(&target(), &[], false);
    }

    #[test]
    #[ignore = "needs sshd: scripts/wrapper-ssh-test.sh"]
    fn a_session_queued_on_the_same_connection_survives_the_sweep_of_the_run_ahead() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let t = target();
        // OpenSSH connection sharing: every request is a session channel of
        // one `sshd` session process, each with a shell of its own (the child
        // of the session process) that runs the forced command. A's sweep must
        // leave B2's channel alone, though it reaches the same session root
        // that A's own chain does.
        let dir = std::env::temp_dir().join(format!("fw-mux-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        let sock = dir.join("cm");
        let extra: Vec<String> = [
            "-o".to_string(),
            "ControlMaster=auto".into(),
            "-o".into(),
            format!("ControlPath={}", sock.display()),
            "-o".into(),
            "ControlPersist=120".into(),
        ]
        .to_vec();
        // The first client sets the connection up; the others use it.
        let reply = ssh_run_with(&t, &request(&["echo", "master"], 20_000), &extra);
        ended_ok(&reply);
        assert!(
            sock.exists(),
            "no control socket: the connection is not shared"
        );
        queued_behind_a_held_lock(&t, &extra, true);
        // The shared connection is the one thing left: close it.
        let _ = Command::new("ssh")
            .args(["-O", "exit", "-o"])
            .arg(format!("ControlPath={}", sock.display()))
            .args(["-p", &t.port])
            .arg(format!("{}@127.0.0.1", t.user))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = fs::remove_dir_all(&dir);
    }
}

/// `sshd` starts a login shell with a name, `-c` and the command; a shell
/// that `exec`s the one-word forced command passes no arguments at all.
#[test]
fn only_the_arguments_sshd_gives_a_login_shell_are_accepted() {
    let args = |a: &[&str]| login_shell_args(a.iter().map(std::ffi::OsString::from));
    assert!(args(&["ferrowarden-exec", "-c", "ferrowarden-exec"]));
    assert!(args(&["ferrowarden-exec", "-c", "anything"]));
    // `bash -c ferrowarden-exec`, which execs it as the same process.
    assert!(!args(&["ferrowarden-exec"]));
    // An interactive login.
    assert!(!args(&["-ferrowarden-exec"]));
    assert!(!args(&["ferrowarden-exec", "-c"]));
    assert!(!args(&["ferrowarden-exec", "-x", "ferrowarden-exec"]));
    assert!(!args(&["ferrowarden-exec", "-c", "a", "b"]));
    assert!(!args(&[]));
}

#[test]
fn a_system_sshrc_refuses_the_run_before_the_request_is_read() {
    use std::os::unix::fs::symlink;
    let expect_refused = |h: &Host| {
        let out = h._tmp.path().join("ran");
        let reply = run(h, &h.sh(&format!("touch {}", out.display())));
        let ResponseFrame::Refused { reason, message } = &reply.last else {
            panic!("not a refusal: {:?}", reply.last);
        };
        assert_eq!(*reason, ReasonCode::HostNotPrepared);
        assert_eq!(
            message,
            "the host has /etc/ssh/sshrc: sshd runs it as the run user, with the session's channel open, before the wrapper; remove it"
        );
        assert!(!reply.ok && !out.exists());
    };
    // One that prints nothing is refused too: what it exposes is the
    // channel, not only the framing.
    let mut h = host();
    h.cfg.system_rc = h._tmp.path().join("sshrc");
    fs::write(&h.cfg.system_rc, "").unwrap();
    expect_refused(&h);
    // A dangling link: sshd would still try it.
    let mut h = host();
    h.cfg.system_rc = h._tmp.path().join("sshrc");
    symlink(h._tmp.path().join("nowhere"), &h.cfg.system_rc).unwrap();
    expect_refused(&h);
    // An answer other than "not there" (here: a parent that is a file).
    let mut h = host();
    let file = h._tmp.path().join("file");
    fs::write(&file, "").unwrap();
    h.cfg.system_rc = file.join("sshrc");
    expect_refused(&h);
    // None at all: the run goes ahead.
    let h = host();
    ended_ok(&run(&h, &h.request(&["true"])));
}

#[test]
fn nothing_in_a_run_can_gain_privileges() {
    // no_new_privs, inherited by everything the program starts: a set-id
    // binary or a file capability cannot change the ids of a process of the
    // run, so each keeps the run user's real and effective uid.
    let h = host();
    let reply = run(&h, &h.sh("grep NoNewPrivs /proc/self/status"));
    ended_ok(&reply);
    assert_eq!(
        String::from_utf8_lossy(&reply.stdout),
        "NoNewPrivs:	1
"
    );
}

// ── The host checks (#98, part 2a) ───────────────────────────────────────────

use super::{
    MSG_CHECK_INCOMPLETE, MSG_DAEMON_HOSTS, MSG_PROTECTED_ABOVE, MSG_PROTECTED_OPEN,
    MSG_PROTECTED_OWNED, MSG_PROTECTED_SUBIDS, MSG_RUNTIME_PROTECTED, MSG_RUNTIME_READ,
    MSG_RUNTIME_UNLISTABLE,
};
use std::os::unix::ffi::OsStrExt as _;
use std::path::PathBuf;

/// A run of a program that only prints `ran` on `h` with `kind` and
/// `protected`: the reply, and whether the program ran. (A read run may write
/// nowhere but its private directory, so the marker is its output.)
fn run_checked(h: &Host, kind: TargetKind, protected: &[&Path]) -> (Reply, bool) {
    let mut req = h.request(&["echo", "ran"]);
    req.kind = kind;
    // A read target's request must list what it reads, and the run user
    // must not be able to change it (the test directory is the run user's).
    if kind == TargetKind::Read {
        req.reads = vec![ROOT_READS.as_bytes().to_vec()];
    }
    req.protected = protected
        .iter()
        .map(|p| p.as_os_str().as_bytes().to_vec())
        .collect();
    let reply = run(h, &req);
    let ran = reply.stdout == b"ran\n";
    (reply, ran)
}

/// The refusal of a run that must not happen: its reason and message.
fn refused_checked(h: &Host, kind: TargetKind, protected: &[&Path]) -> (ReasonCode, String) {
    let (reply, ran) = run_checked(h, kind, protected);
    assert!(!ran && !reply.ok, "the program ran: {:?}", reply.last);
    let ResponseFrame::Refused { reason, message } = reply.last else {
        panic!("not a refusal: {:?}", reply.last);
    };
    (reason, message)
}

/// A made-up Docker API on `dir/docker.sock` that lists `containers` and
/// `volumes` (JSON text), one request per connection, for as long as the
/// test runs.
fn fake_docker(dir: &Path, containers: &'static str, volumes: &'static str) -> PathBuf {
    fake_docker_with(dir, containers, volumes, || {})
}

/// [`fake_docker`] that calls `on_connect` as each connection comes in, as
/// systemd starts a socket-activated daemon on the first one.
fn fake_docker_with(
    dir: &Path,
    containers: &'static str,
    volumes: &'static str,
    on_connect: impl Fn() + Send + 'static,
) -> PathBuf {
    use std::io::{Read as _, Write as _};
    use std::os::unix::net::UnixListener;
    let path = dir.join("docker.sock");
    let listener = UnixListener::bind(&path).unwrap();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { return };
            on_connect();
            let mut req = Vec::new();
            let mut buf = [0u8; 1024];
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                match conn.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => req.extend_from_slice(&buf[..n]),
                }
            }
            let text = String::from_utf8_lossy(&req);
            let body = if text.starts_with("GET /containers/json") {
                containers
            } else if text.starts_with("GET /volumes") {
                volumes
            } else {
                ""
            };
            let status = if body.is_empty() {
                "404 Not Found"
            } else {
                "200 OK"
            };
            let _ = write!(
                conn,
                "HTTP/1.0 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
        }
    });
    path
}

const NO_CONTAINERS: &str = "[]";
const NO_VOLUMES: &str = r#"{"Volumes":[]}"#;
const VAULT_RUNNING: &str =
    r#"[{"Id":"a1","Image":"vaultwarden/server:1.36.0","ImageID":"sha256:00","Labels":{}}]"#;

#[test]
fn a_host_with_nothing_to_find_runs_the_program() {
    let h = host();
    for kind in [TargetKind::Read, TargetKind::Write] {
        let (reply, ran) = run_checked(&h, kind, &[]);
        ended_ok(&reply);
        assert!(ran);
    }
}

#[test]
fn a_protected_path_the_run_user_can_open_refuses_the_run() {
    let h = host();
    let secret = h._tmp.path().join("stack/.env");
    fs::create_dir_all(secret.parent().unwrap()).unwrap();
    fs::write(&secret, "PASSWORD=x").unwrap();
    fs::set_permissions(&secret, fs::Permissions::from_mode(0o600)).unwrap();
    // The run user owns it here, so it can open it: refused, for the exact
    // path and for a pattern that matches it.
    let pattern = h._tmp.path().join("*/.env");
    for p in [secret.as_path(), pattern.as_path()] {
        let (reason, message) = refused_checked(&h, TargetKind::Write, &[p]);
        assert_eq!(reason, ReasonCode::HostNotPrepared);
        assert_eq!(message, MSG_PROTECTED_OPEN);
    }
    // A directory pattern covers what is under it: a searchable one is
    // refused.
    let (_, message) = refused_checked(&h, TargetKind::Read, &[secret.parent().unwrap()]);
    assert_eq!(message, MSG_PROTECTED_OPEN);
    // A file of another user that this one can't read lets the run go ahead;
    // so does a pattern that matches nothing.
    if !roots_is_foreign() {
        return;
    }
    // (Under directories of root's: one of the run user's above it would
    // refuse the run, as the test below shows.)
    let nothing = Path::new("/etc/ferrowarden-test-nothing/**/.env");
    let (reply, ran) = run_checked(&h, TargetKind::Write, &[Path::new(ROOTS), nothing]);
    ended_ok(&reply);
    assert!(ran);
}

/// A file of root's that no other user can read, on every Linux.
const ROOTS: &str = "/etc/shadow";

/// Whether [`ROOTS`] is root's and this user can't open it, as the tests
/// that use it need (a member of Debian's `shadow` group can read it).
fn roots_is_foreign() -> bool {
    use std::os::unix::fs::MetadataExt;
    let foreign = std::fs::metadata(ROOTS).is_ok_and(|m| m.uid() == 0)
        && std::fs::File::open(ROOTS)
            .is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied);
    if !foreign {
        eprintln!("{ROOTS} is not root's or this user can open it: that part is skipped");
    }
    foreign
}

/// A directory above a protected path that the run user owns lets it rename
/// the file out of its protected name, and a root read would then show it:
/// refused, with no runtime in sight, also when the pattern matches nothing
/// now because the file was moved away already.
#[test]
fn a_directory_above_a_protected_path_that_the_run_user_owns_refuses_the_run() {
    let h = host();
    let moved = h._tmp.path().join("stack/.env");
    let moved_pattern = h._tmp.path().join("stack/**/.env");
    for kind in [TargetKind::Read, TargetKind::Write] {
        for p in [moved.as_path(), moved_pattern.as_path()] {
            let (reason, message) = refused_checked(&h, kind, &[p]);
            assert_eq!(reason, ReasonCode::HostNotPrepared);
            assert_eq!(message, MSG_PROTECTED_ABOVE);
        }
    }
    // A file of root's that the run user can't open, under a link in a
    // directory of the run user's: the link can be pointed elsewhere.
    if !roots_is_foreign() {
        return;
    }
    let link = h._tmp.path().join("etc");
    std::os::unix::fs::symlink("/etc", &link).unwrap();
    let through = link.join("shadow");
    let (_, message) = refused_checked(&h, TargetKind::Write, &[&through]);
    assert_eq!(message, MSG_PROTECTED_ABOVE);
    // The same file by its own name, root's all the way up, is fine.
    let (reply, ran) = run_checked(&h, TargetKind::Write, &[Path::new(ROOTS)]);
    ended_ok(&reply);
    assert!(ran);
}

#[test]
fn a_protected_path_the_run_user_owns_refuses_the_run_whatever_its_mode() {
    let h = host();
    let stack = h._tmp.path().join("stack");
    let secret = stack.join(".env");
    fs::create_dir_all(&stack).unwrap();
    fs::write(&secret, "PASSWORD=x").unwrap();
    let shut = |path: &Path, mode| {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    };
    for kind in [TargetKind::Read, TargetKind::Write] {
        // Nobody can open the file, and the run could `chmod` it.
        shut(&secret, 0o000);
        let (reason, message) = refused_checked(&h, kind, &[&secret]);
        assert_eq!(reason, ReasonCode::HostNotPrepared);
        assert_eq!(message, MSG_PROTECTED_OWNED);
        // The same for a directory on the way to it.
        shut(&stack, 0o000);
        let (reason, message) = refused_checked(&h, kind, &[&secret]);
        shut(&stack, 0o700);
        assert_eq!(reason, ReasonCode::HostNotPrepared);
        assert_eq!(message, MSG_PROTECTED_OWNED);
    }
}

#[test]
fn a_pattern_the_target_could_not_have_stored_is_a_bad_request() {
    let h = host();
    for bad in ["/a/../b", "/x*y", "/", "/**"] {
        let (reason, _) = refused_checked(&h, TargetKind::Write, &[Path::new(bad)]);
        assert_eq!(reason, ReasonCode::BadRequest, "{bad}");
    }
}

#[test]
fn a_read_target_may_reach_no_runtime_at_all() {
    let mut h = host();
    let sock = fake_docker(h._tmp.path(), NO_CONTAINERS, NO_VOLUMES);
    h.cfg.runtime_sockets = Some(vec![sock]);
    let (reason, message) = refused_checked(&h, TargetKind::Read, &[]);
    assert_eq!(reason, ReasonCode::HostNotPrepared);
    assert_eq!(message, MSG_RUNTIME_READ);
    // A write target with nothing protected may.
    let (reply, ran) = run_checked(&h, TargetKind::Write, &[]);
    ended_ok(&reply);
    assert!(ran);
}

#[test]
fn a_daemon_the_runtime_check_starts_is_judged_too() {
    // A socket-activated dockerd starts on the first connection: one that
    // serves TCP is not in /proc when the daemons are first judged.
    let mut h = host();
    let pid = h.cfg.daemon_proc_root.join("40");
    let sock = fake_docker_with(h._tmp.path(), NO_CONTAINERS, NO_VOLUMES, move || {
        if fs::create_dir(&pid).is_ok() {
            fs::write(pid.join("comm"), "dockerd\n").unwrap();
            fs::write(pid.join("cmdline"), "dockerd\0-H\0tcp://0.0.0.0:2375\0").unwrap();
        }
    });
    h.cfg.runtime_sockets = Some(vec![sock]);
    let (reason, message) = refused_checked(&h, TargetKind::Write, &[]);
    assert_eq!(reason, ReasonCode::HostNotPrepared);
    assert_eq!(message, MSG_DAEMON_HOSTS);
}

#[test]
fn a_runtime_that_runs_a_protected_container_refuses_every_run() {
    let mut h = host();
    let sock = fake_docker(h._tmp.path(), VAULT_RUNNING, NO_VOLUMES);
    h.cfg.runtime_sockets = Some(vec![sock]);
    let (reason, message) = refused_checked(&h, TargetKind::Write, &[]);
    assert_eq!(reason, ReasonCode::ProtectedContainer);
    assert_eq!(message, MSG_RUNTIME_PROTECTED);

    // A volume of the vault left after its container is gone counts too.
    let mut h = host();
    let sock = fake_docker(
        h._tmp.path(),
        NO_CONTAINERS,
        r#"{"Volumes":[{"Name":"vaultwarden_data","Labels":{}}]}"#,
    );
    h.cfg.runtime_sockets = Some(vec![sock]);
    let (reason, _) = refused_checked(&h, TargetKind::Write, &[]);
    assert_eq!(reason, ReasonCode::ProtectedContainer);
}

#[test]
fn a_runtime_that_cannot_be_listed_or_does_not_answer_refuses_the_run() {
    use std::os::unix::net::UnixListener;
    // containerd speaks no Docker API.
    let mut h = host();
    let sock = h._tmp.path().join("containerd.sock");
    let _listener = UnixListener::bind(&sock).unwrap();
    h.cfg.runtime_sockets = Some(vec![sock]);
    let (_, message) = refused_checked(&h, TargetKind::Write, &[]);
    assert_eq!(message, MSG_RUNTIME_UNLISTABLE);
    // A docker.sock that accepts and never answers.
    let mut h = host();
    let sock = h._tmp.path().join("docker.sock");
    let _listener = UnixListener::bind(&sock).unwrap();
    h.cfg.runtime_sockets = Some(vec![sock]);
    h.cfg.runtime_timeout = Duration::from_millis(300);
    let (reason, message) = refused_checked(&h, TargetKind::Write, &[]);
    assert_eq!(reason, ReasonCode::HostNotPrepared);
    assert_eq!(message, MSG_CHECK_INCOMPLETE);
}

#[test]
fn on_a_target_with_protected_paths_the_own_runtime_is_held_to_the_subordinate_ids() {
    // The fake runtime is served by this process, so it is the run user's
    // own (rootless). A protected file that one of its subordinate IDs owns
    // is reachable by its rootless containers, though the run user alone
    // can't open it.
    if !roots_is_foreign() {
        return;
    }
    let mut h = host();
    let sock = fake_docker(h._tmp.path(), NO_CONTAINERS, NO_VOLUMES);
    h.cfg.runtime_sockets = Some(vec![sock]);
    h.cfg.subuid = h._tmp.path().join("subuid");
    fs::write(&h.cfg.subuid, format!("{}:0:1\n", uid())).unwrap();
    let (reason, message) = refused_checked(&h, TargetKind::Write, &[Path::new(ROOTS)]);
    assert_eq!(reason, ReasonCode::HostNotPrepared);
    assert_eq!(message, MSG_PROTECTED_SUBIDS);
    // A pattern that matches nothing leaves nothing to reach.
    let nothing = Path::new("/etc/ferrowarden-test-none.json");
    let (reply, ran) = run_checked(&h, TargetKind::Write, &[nothing]);
    ended_ok(&reply);
    assert!(ran);
}

#[test]
fn a_runtime_serving_tcp_refuses_every_run() {
    let h = host();
    let pid = h.cfg.daemon_proc_root.join("4321");
    fs::create_dir(&pid).unwrap();
    fs::write(pid.join("comm"), "dockerd\n").unwrap();
    fs::write(
        pid.join("cmdline"),
        "/usr/bin/dockerd\0-H\0tcp://0.0.0.0:2375\0",
    )
    .unwrap();
    let (reason, message) = refused_checked(&h, TargetKind::Write, &[]);
    assert_eq!(reason, ReasonCode::HostNotPrepared);
    assert_eq!(message, MSG_DAEMON_HOSTS);
    // In the daemon's configuration file too.
    let h = host();
    fs::write(&h.cfg.daemon_json, r#"{"hosts":["tcp://127.0.0.1:2375"]}"#).unwrap();
    let (_, message) = refused_checked(&h, TargetKind::Read, &[]);
    assert_eq!(message, MSG_DAEMON_HOSTS);
}

#[test]
fn a_host_check_that_cannot_be_completed_refuses_the_run() {
    // A /proc that hides other users' processes.
    let h = host();
    fs::remove_dir_all(h.cfg.daemon_proc_root.join("1")).unwrap();
    let (_, message) = refused_checked(&h, TargetKind::Write, &[]);
    assert_eq!(message, MSG_CHECK_INCOMPLETE);
    // A socket table that cannot be read.
    let mut h2 = host();
    h2.cfg.net_unix = h2._tmp.path().join("missing");
    let (_, message) = refused_checked(&h2, TargetKind::Write, &[]);
    assert_eq!(message, MSG_CHECK_INCOMPLETE);
}

// ---- the private run directory, Landlock and `prepare` (#98, part 2b) ----

/// The run's private directory on `h`.
fn run_dir(h: &Host) -> std::path::PathBuf {
    h.cfg.state_dir.join(uid().to_string()).join("run")
}

/// What a read request in these tests reads: root's, so the `reads` check
/// passes for the run user that runs the tests.
const ROOT_READS: &str = "/etc/os-release";

/// A read request of `script`, which reads [`ROOT_READS`].
fn read_sh(h: &Host, script: &str) -> Request {
    let mut req = h.sh(script);
    req.kind = TargetKind::Read;
    req.reads = vec![ROOT_READS.as_bytes().to_vec()];
    req
}

#[test]
fn a_read_run_whose_reads_the_run_user_can_change_is_refused() {
    let h = host();
    // The test directory is the run user's own: it could change it between
    // runs. A path that is not there cannot be vouched for either.
    for reads in [h._tmp.path().to_path_buf(), h._tmp.path().join("missing")] {
        let mut req = read_sh(&h, "echo ran");
        req.reads = vec![reads.as_os_str().as_bytes().to_vec()];
        let reply = run(&h, &req);
        assert_eq!(reply.refusal(), ReasonCode::ReadsChangeable, "{reads:?}");
        assert!(reply.stdout_text().is_empty());
        // Nothing was made for the run.
        assert!(!run_dir(&h).exists());
    }
    // A program the run user can change is refused the same way.
    let tool = h._tmp.path().join("tool");
    fs::write(&tool, "#!/bin/sh\necho ran\n").unwrap();
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();
    let mut req = read_sh(&h, "");
    req.argv = vec![tool.as_os_str().as_bytes().to_vec()];
    assert_eq!(run(&h, &req).refusal(), ReasonCode::ReadsChangeable);
    // A relative program is checked where it is started from: the working
    // directory.
    let mut req = read_sh(&h, "");
    req.argv = vec![b"./tool".to_vec()];
    req.cwd = Some(h._tmp.path().as_os_str().as_bytes().to_vec());
    assert_eq!(run(&h, &req).refusal(), ReasonCode::ReadsChangeable);
    let mut req = read_sh(&h, "");
    req.argv = vec![b"./echo".to_vec(), b"root's".to_vec()];
    req.cwd = Some(b"/bin".to_vec());
    let reply = run(&h, &req);
    assert_eq!(reply.stdout_text(), "root's\n");
    // A write run is not checked.
    let mut req = h.request(&[tool.to_str().unwrap()]);
    req.kind = TargetKind::Write;
    let reply = run(&h, &req);
    assert_eq!(reply.stdout_text(), "ran\n");
}

/// Turns a request from `read_sh` into one of `kind` (a write target lists no
/// reads).
fn set_kind(req: &mut Request, kind: TargetKind) {
    req.kind = kind;
    if kind == TargetKind::Write {
        req.reads.clear();
    }
}

fn prepare(argv: &[&str], may_connect: bool) -> crate::frame::Prepare {
    crate::frame::Prepare {
        argv: argv.iter().map(|a| a.as_bytes().to_vec()).collect(),
        may_connect,
    }
}

#[test]
fn no_run_can_signal_its_wrapper_or_a_process_outside_it() {
    // #145: the program cannot stop or kill what enforces its deadline and
    // sweeps after it. Here the wrapper is this test's process (the
    // program's parent), and a `sleep` the test started stands in for the
    // `sshd` session and the `ssh-agent`. Signal 0 only checks permission,
    // so a failure of the scope cannot stop the test's own process. The run
    // can still end its own background job.
    let h = host();
    let mut outside = std::process::Command::new("sleep")
        .arg("60")
        .spawn()
        .unwrap();
    let script = format!(
        "kill -0 $PPID 2>/dev/null && echo parent-reached || echo parent-refused; \
         kill -TERM {} 2>/dev/null && echo outside-reached || echo outside-refused; \
         sleep 30 & kill $! && wait $!; echo own=$?",
        outside.id()
    );
    for kind in [TargetKind::Read, TargetKind::Write] {
        let mut req = read_sh(&h, &script);
        set_kind(&mut req, kind);
        let reply = run(&h, &req);
        ended_ok(&reply);
        assert_eq!(
            reply.stdout_text(),
            "parent-refused\noutside-refused\nown=143\n",
            "{kind:?}"
        );
        assert!(outside.try_wait().unwrap().is_none(), "{kind:?}");
    }
    let _ = outside.kill();
    let _ = outside.wait();
}

#[test]
fn no_run_can_read_a_process_of_its_user_outside_it() {
    // A container whose program has the run user's uid, say: its environment
    // and, through `root`, its files are in `/proc` for that user, but not for
    // a run (docs/ferrowarden-compose.md relies on this).
    let h = host();
    let marker = format!("marker-{}", std::process::id());
    let mut outside = std::process::Command::new("sleep")
        .arg("60")
        .env("MARKER", &marker)
        .spawn()
        .unwrap();
    let pid = outside.id();
    // The test itself, outside any domain, can.
    let environ = std::path::PathBuf::from(format!("/proc/{pid}/environ"));
    let seen = || {
        fs::read(&environ).is_ok_and(|e| e.windows(marker.len()).any(|w| w == marker.as_bytes()))
    };
    let until = Instant::now() + Duration::from_secs(5);
    while !seen() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(seen(), "the test cannot read it either");
    // Each on its own, and first by a shell outside any domain, which can.
    let script = format!(
        "if cat /proc/{pid}/environ >/dev/null 2>&1; \
         then echo environ-read; else echo environ-refused; fi; \
         for d in root cwd; do if ls /proc/{pid}/$d/ >/dev/null 2>&1; \
         then echo $d-listed; else echo $d-refused; fi; done"
    );
    let control = std::process::Command::new("sh")
        .args(["-c", &script])
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8(control.stdout).unwrap(),
        "environ-read\nroot-listed\ncwd-listed\n"
    );
    for kind in [TargetKind::Read, TargetKind::Write] {
        let mut req = read_sh(&h, &script);
        set_kind(&mut req, kind);
        let reply = run(&h, &req);
        ended_ok(&reply);
        assert_eq!(
            reply.stdout_text(),
            "environ-refused\nroot-refused\ncwd-refused\n",
            "{kind:?}"
        );
    }
    let _ = outside.kill();
    let _ = outside.wait();
}

#[test]
fn a_read_run_may_write_only_in_its_private_directory() {
    let h = host();
    let outside = h._tmp.path().join("outside");
    let script = format!(
        "if echo x > '{}' 2>/dev/null; then echo wrote-outside; else echo denied; fi; \
         echo inside > \"$TMPDIR/f\" && cat \"$TMPDIR/f\"; echo dropped > /dev/null",
        outside.display()
    );
    let reply = run(&h, &read_sh(&h, &script));
    ended_ok(&reply);
    assert_eq!(reply.stdout_text(), "denied\ninside\n");
    assert!(!outside.exists());
}

#[test]
fn a_read_run_cannot_execute_what_it_wrote() {
    let h = host();
    let reply = run(
        &h,
        &read_sh(
            &h,
            "cp /bin/true \"$TMPDIR/t\" && \"$TMPDIR/t\"; echo rc=$?; /bin/true; echo rc=$?",
        ),
    );
    ended_ok(&reply);
    assert_eq!(reply.stdout_text(), "rc=126\nrc=0\n");
}

#[test]
fn the_run_gets_its_home_tmp_and_terraform_directory() {
    let h = host();
    let script =
        "for d in \"$HOME\" \"$TMPDIR\" \"$TF_DATA_DIR\"; do test -d \"$d\" && echo \"$d\"; done";
    let reply = run(&h, &read_sh(&h, script));
    ended_ok(&reply);
    let rdir = run_dir(&h);
    let want = format!("{0}/home\n{0}/tmp\n{0}/terraform\n", rdir.display());
    assert_eq!(reply.stdout_text(), want);
    // The directory is gone after the run.
    assert!(!rdir.exists());
}

#[test]
fn a_write_run_is_not_confined_and_keeps_its_home() {
    let h = host();
    let outside = h._tmp.path().join("outside");
    let script = format!(
        "echo x > '{}' && echo wrote; echo \"$TMPDIR\"; echo \"$TF_DATA_DIR\"; echo \"$HOME\"",
        outside.display()
    );
    let reply = run(&h, &h.sh(&script));
    ended_ok(&reply);
    let rdir = run_dir(&h);
    let home = super::sys::account(uid()).unwrap().home;
    let want = format!(
        "wrote\n{0}/tmp\n{0}/terraform\n{1}\n",
        rdir.display(),
        String::from_utf8_lossy(&home)
    );
    assert_eq!(reply.stdout_text(), want);
    assert!(outside.exists());
    assert!(!rdir.exists());
}

#[test]
fn a_request_that_carries_what_the_run_directory_decides_is_a_bad_request() {
    let h = host();
    for name in ["HOME", "TMPDIR", "TF_DATA_DIR", "tmpdir"] {
        for kind in [TargetKind::Read, TargetKind::Write] {
            let mut req = h.sh("echo ran");
            if kind == TargetKind::Read {
                req = read_sh(&h, "echo ran");
            }
            req.env.push(EnvVar::new(name, "/x"));
            let reply = run(&h, &req);
            assert_eq!(reply.refusal(), ReasonCode::BadRequest, "{name}");
            assert!(reply.stdout.is_empty());
        }
    }
}

#[test]
fn a_run_that_locks_its_own_directories_still_has_them_removed() {
    let h = host();
    // What `chmod` and a Go module cache leave: directories nothing can be
    // unlinked in, or not even listed.
    let script = "mkdir -p \"$TMPDIR/d/e/f\" \"$TF_DATA_DIR/g\" && touch \"$TMPDIR/d/e/f/x\" \
                  && chmod 500 \"$TMPDIR/d/e\" && chmod 000 \"$TMPDIR/d\" \"$TF_DATA_DIR/g\" \
                  && echo locked";
    let reply = run(&h, &h.sh(script));
    ended_ok(&reply);
    assert_eq!(reply.stdout_text(), "locked\n");
    assert!(!run_dir(&h).exists());
    // And the next run starts as usual.
    let reply = run(&h, &h.sh("echo ran"));
    ended_ok(&reply);
    assert_eq!(reply.stdout_text(), "ran\n");
}

#[test]
fn a_leftover_run_directory_is_replaced_and_a_link_in_its_place_is_not_followed() {
    let h = host();
    let rdir = run_dir(&h);
    fs::create_dir_all(rdir.join("sub")).unwrap();
    fs::write(rdir.join("sub/old"), "x").unwrap();
    fs::write(rdir.join("old"), "x").unwrap();
    let reply = run(&h, &h.sh("ls \"$TMPDIR/..\""));
    ended_ok(&reply);
    assert_eq!(reply.stdout_text(), "home\nterraform\ntmp\n");
    assert!(!rdir.exists());

    // A link where the directory goes: the link is removed, not what it
    // points at.
    let target = h._tmp.path().join("target");
    fs::create_dir(&target).unwrap();
    fs::write(target.join("keep"), "x").unwrap();
    std::os::unix::fs::symlink(&target, &rdir).unwrap();
    let reply = run(&h, &h.sh("ls \"$TMPDIR/..\""));
    ended_ok(&reply);
    assert_eq!(reply.stdout_text(), "home\nterraform\ntmp\n");
    assert!(target.join("keep").exists());
    assert!(!rdir.exists());
}

#[test]
fn prepare_commands_run_first_in_order_and_their_output_is_relayed() {
    let h = host();
    for kind in [TargetKind::Write, TargetKind::Read] {
        let mut req = read_sh(&h, "echo main; cat \"$TMPDIR/prep\"");
        set_kind(&mut req, kind);
        req.prepare = vec![
            prepare(
                &[SH, "-c", "echo first >> \"$TMPDIR/prep\"; echo one"],
                false,
            ),
            prepare(
                &[SH, "-c", "echo second >> \"$TMPDIR/prep\"; echo two >&2"],
                false,
            ),
        ];
        let reply = run(&h, &req);
        ended_ok(&reply);
        assert_eq!(reply.failed_prepare(), None);
        assert_eq!(reply.stdout_text(), "one\nmain\nfirst\nsecond\n");
        assert_eq!(String::from_utf8_lossy(&reply.stderr), "two\n");
    }
}

#[test]
fn a_prepare_that_fails_ends_the_run_and_the_main_command_does_not_start() {
    let h = host();
    let marker = h._tmp.path().join("main-ran");
    for kind in [TargetKind::Write, TargetKind::Read] {
        let mut req = read_sh(&h, &format!("touch '{}'", marker.display()));
        set_kind(&mut req, kind);
        req.prepare = vec![
            prepare(&[SH, "-c", "echo ok"], false),
            prepare(&[SH, "-c", "echo failing; exit 3"], false),
            prepare(&[SH, "-c", "echo not-reached"], false),
        ];
        let reply = run(&h, &req);
        let (exit, timed_out, clean) = reply.end();
        assert_eq!(exit, ExitStatus::Code(3));
        assert!(!timed_out && clean && reply.ok);
        assert_eq!(reply.failed_prepare(), Some(1));
        assert_eq!(reply.stdout_text(), "ok\nfailing\n");
        assert!(!marker.exists());
        assert!(!run_dir(&h).exists());
    }
}

#[test]
fn a_prepare_that_runs_out_of_time_ends_the_run() {
    let h = host();
    let mut req = h.sh("echo main");
    req.timeout_ms = 1_500;
    req.prepare = vec![prepare(&[SH, "-c", "sleep 30"], true)];
    let reply = run(&h, &req);
    let (_, timed_out, clean) = reply.end();
    assert!(timed_out && clean);
    assert_eq!(reply.failed_prepare(), Some(0));
    assert!(reply.stdout.is_empty());
}

#[test]
fn a_prepare_that_may_not_connect_cannot_and_one_that_may_can() {
    if !Path::new("/bin/bash").exists() {
        return;
    }
    let h = host();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let connect = format!("exec 3<>/dev/tcp/127.0.0.1/{port}");
    for (may_connect, want) in [(false, Some(0)), (true, None)] {
        let mut req = read_sh(&h, "echo main");
        req.prepare = vec![prepare(&["/bin/bash", "-c", &connect], may_connect)];
        let reply = run(&h, &req);
        assert_eq!(reply.failed_prepare(), want, "may_connect {may_connect}");
        // The main command of a read run may connect (it is not a prepare).
        if want.is_none() {
            assert_eq!(reply.stdout_text(), "main\n");
        }
    }
    // The main command of a read run is not held to a prepare's limit.
    let mut req = read_sh(&h, "echo main");
    req.argv = vec![b"/bin/bash".to_vec(), b"-c".to_vec(), connect.into_bytes()];
    let reply = run(&h, &req);
    ended_ok(&reply);
}

#[test]
fn a_command_that_is_not_there_refuses_the_run_before_anything_runs() {
    let h = host();
    let marker = h._tmp.path().join("ran");
    let mut req = h.sh(&format!("touch '{}'", marker.display()));
    req.prepare = vec![
        prepare(&[SH, "-c", &format!("touch '{}'", marker.display())], false),
        prepare(&["no-such-program-anywhere"], false),
    ];
    let reply = run(&h, &req);
    assert_eq!(reply.refusal(), ReasonCode::ProgramNotFound);
    assert!(!marker.exists());
    assert!(!run_dir(&h).exists());
}

// ---- bind files and the git key's agent (#98, part 2d) ----

mod bind_and_git {
    use std::path::PathBuf;

    use sha2::{Digest, Sha384};

    use super::super::bind;
    use super::*;

    fn sha384(bytes: &[u8]) -> [u8; 48] {
        Sha384::digest(bytes).into()
    }

    fn bytes(p: &Path) -> Vec<u8> {
        p.as_os_str().as_bytes().to_vec()
    }

    /// The hash an End frame carries.
    fn bind_hash(reply: &Reply) -> Option<[u8; 48]> {
        match &reply.last {
            ResponseFrame::End {
                bind_file_sha384, ..
            } => *bind_file_sha384,
            other => panic!("not an end frame: {other:?}"),
        }
    }

    /// `req` as a run of `kind` (a read run reads [`ROOT_READS`]).
    fn as_kind(mut req: Request, kind: TargetKind) -> Request {
        req.kind = kind;
        if kind == TargetKind::Read {
            req.reads = vec![ROOT_READS.as_bytes().to_vec()];
        }
        req
    }

    /// Both kinds of run.
    fn kinds() -> Vec<TargetKind> {
        vec![TargetKind::Write, TargetKind::Read]
    }

    /// A request of `sh -c script sh args...`.
    fn sh_args(h: &Host, script: &str, args: &[&[u8]]) -> Request {
        let mut req = h.request(&[SH, "-c", script, "sh"]);
        req.argv.extend(args.iter().map(|a| a.to_vec()));
        req
    }

    /// A file of the run user's to bind, and its hash.
    fn plan_file(h: &Host, content: &[u8]) -> (PathBuf, [u8; 48]) {
        let dir = h._tmp.path().join("in");
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("plan.bin");
        fs::write(&p, content).unwrap();
        (p, sha384(content))
    }

    fn bind_request(h: &Host, path: &Path, hash: [u8; 48], script: &str) -> Request {
        let mut req = sh_args(h, script, &[path.as_os_str().as_bytes()]);
        req.bind_file = Some(crate::frame::BindFile {
            path: bytes(path),
            sha384: hash,
        });
        req
    }

    // -- the argument rule --

    #[test]
    fn the_path_is_replaced_whole_or_after_the_first_equals_sign() {
        let argv = |a: &[&str]| a.iter().map(|s| s.as_bytes().to_vec()).collect::<Vec<_>>();
        let path = b"/p/plan";
        let got = bind::substitute(
            &argv(&[
                "tool",
                "/p/plan",
                "-out=/p/plan",
                "--x=a=/p/plan",
                "/p/plan/x",
                "p=/p/plan2",
            ]),
            path,
            b"/r/c",
        )
        .unwrap();
        assert_eq!(
            got,
            argv(&[
                "tool",
                "/r/c",
                "-out=/r/c",
                "--x=a=/p/plan",
                "/p/plan/x",
                "p=/p/plan2"
            ])
        );
        // No argument names it, or the program does: not honoured.
        assert!(bind::substitute(&argv(&["tool", "other"]), path, b"/r/c").is_none());
        assert!(bind::substitute(&argv(&["/p/plan", "/p/plan"]), path, b"/r/c").is_none());
        assert!(bind::substitute(&argv(&["out=/p/plan", "/p/plan"]), path, b"/r/c").is_none());
        assert!(bind::substitute(&[], path, b"/r/c").is_none());
    }

    // -- bind_file --

    #[test]
    fn the_program_gets_a_copy_of_the_approved_file() {
        for kind in kinds() {
            let h = host();
            let (path, hash) = plan_file(&h, b"the plan\n");
            let req = bind_request(&h, &path, hash, "cat \"$1\"; echo \"$1\"");
            let reply = run(&h, &as_kind(req, kind));
            ended_ok(&reply);
            let copy = run_dir(&h).join("bind/plan.bin");
            assert_eq!(
                reply.stdout_text(),
                format!("the plan\n{}\n", copy.display()),
                "{kind:?}"
            );
            // The original is as it was, and the copy went with the run.
            assert_eq!(fs::read(&path).unwrap(), b"the plan\n");
            assert!(!run_dir(&h).exists());
        }
    }

    #[test]
    fn the_copy_and_its_directory_are_private() {
        let h = host();
        let (path, hash) = plan_file(&h, b"x");
        let req = bind_request(&h, &path, hash, "stat -c '%a' \"$1\" \"$(dirname \"$1\")\"");
        let reply = run(&h, &req);
        ended_ok(&reply);
        assert_eq!(reply.stdout_text(), "600\n700\n");
    }

    #[test]
    fn a_file_that_is_not_the_approved_one_refuses_the_run() {
        let h = host();
        let (path, hash) = plan_file(&h, b"approved");
        let marker = h._tmp.path().join("ran");
        let script = format!("touch '{}'; cat \"$1\"", marker.display());
        // The file changed after the approval.
        fs::write(&path, b"changed!").unwrap();
        let reply = run(&h, &bind_request(&h, &path, hash, &script));
        assert_eq!(reply.refusal(), ReasonCode::BindFileChanged);
        assert!(reply.stdout.is_empty() && !marker.exists());
        assert!(!run_dir(&h).exists());
        // A file one byte longer, and one shorter.
        for content in [&b"approved+"[..], b"approve"] {
            fs::write(&path, content).unwrap();
            let reply = run(&h, &bind_request(&h, &path, hash, &script));
            assert_eq!(reply.refusal(), ReasonCode::BindFileChanged);
        }
        // And the real one runs.
        fs::write(&path, b"approved").unwrap();
        let reply = run(&h, &bind_request(&h, &path, hash, "cat \"$1\""));
        ended_ok(&reply);
        assert_eq!(reply.stdout_text(), "approved");
    }

    #[test]
    fn what_is_not_a_regular_file_refuses_the_run_and_nothing_waits() {
        let h = host();
        let dir = h._tmp.path().join("odd");
        fs::create_dir(&dir).unwrap();
        let marker = h._tmp.path().join("ran");
        let script = format!("touch '{}'", marker.display());
        let hash = sha384(b"x");

        let missing = dir.join("missing");
        let link = dir.join("link");
        fs::write(dir.join("real"), b"x").unwrap();
        std::os::unix::fs::symlink(dir.join("real"), &link).unwrap();
        let fifo = dir.join("fifo");
        let c = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: mkfifo on a valid C string.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o644) }, 0);
        let sub = dir.join("sub");
        fs::create_dir(&sub).unwrap();
        // Over the limit: a sparse file, so nothing is written to make it.
        let big = dir.join("big");
        File::create(&big)
            .unwrap()
            .set_len(bind::MAX_BIND_FILE + 1)
            .unwrap();
        // The link's target has the approved hash: following it would pass.
        for path in [&missing, &link, &fifo, &sub, &big] {
            let reply = run(&h, &bind_request(&h, path, hash, &script));
            assert_eq!(reply.refusal(), ReasonCode::BindFileChanged, "{path:?}");
            assert!(!marker.exists() && !run_dir(&h).exists(), "{path:?}");
        }
    }

    #[test]
    fn the_message_names_neither_the_path_nor_the_hash() {
        let h = host();
        let (path, hash) = plan_file(&h, b"x");
        fs::write(&path, b"y").unwrap();
        let reply = run(&h, &bind_request(&h, &path, hash, "true"));
        match &reply.last {
            ResponseFrame::Refused { message, .. } => {
                assert_eq!(message, super::super::MSG_BIND_FILE_CHANGED);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn an_argument_that_ends_in_the_path_after_an_equals_sign_is_replaced() {
        let h = host();
        let (path, hash) = plan_file(&h, b"data");
        let arg = format!("-out={}", path.display());
        let mut req = sh_args(&h, "echo \"$1\"; cat \"${1#*=}\"", &[arg.as_bytes()]);
        req.bind_file = Some(crate::frame::BindFile {
            path: bytes(&path),
            sha384: hash,
        });
        let reply = run(&h, &req);
        ended_ok(&reply);
        let copy = run_dir(&h).join("bind/plan.bin");
        assert_eq!(
            reply.stdout_text(),
            format!("-out={}\ndata", copy.display())
        );
    }

    #[test]
    fn a_command_that_does_not_name_the_file_is_a_bad_request() {
        let h = host();
        let (path, hash) = plan_file(&h, b"data");
        let marker = h._tmp.path().join("ran");
        let mut req = h.sh(&format!("touch '{}'", marker.display()));
        req.bind_file = Some(crate::frame::BindFile {
            path: bytes(&path),
            sha384: hash,
        });
        let reply = run(&h, &req);
        assert_eq!(reply.refusal(), ReasonCode::BadRequest);
        assert!(!marker.exists() && !run_dir(&h).exists());
        // Nor may the program be the file.
        let mut req = h.request(&[path.to_str().unwrap()]);
        req.argv.push(bytes(&path));
        req.bind_file = Some(crate::frame::BindFile {
            path: bytes(&path),
            sha384: hash,
        });
        assert_eq!(run(&h, &req).refusal(), ReasonCode::BadRequest);
    }

    #[test]
    fn prepare_commands_keep_the_original_path() {
        let h = host();
        let (path, hash) = plan_file(&h, b"data");
        let mut req = bind_request(&h, &path, hash, "echo \"$1\"");
        req.prepare = vec![prepare(
            &[SH, "-c", "echo \"$1\"", "sh", path.to_str().unwrap()],
            false,
        )];
        let reply = run(&h, &req);
        ended_ok(&reply);
        let copy = run_dir(&h).join("bind/plan.bin");
        assert_eq!(
            reply.stdout_text(),
            format!("{}\n{}\n", path.display(), copy.display())
        );
    }

    // -- makes_bind_file --

    /// A destination in a directory of its own, set-group-ID as install
    /// makes the plans directory.
    fn destination(h: &Host) -> PathBuf {
        let dir = h._tmp.path().join("plans");
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o2750)).unwrap();
        dir.join("plan.out")
    }

    #[test]
    fn a_destination_directory_that_is_not_set_group_id_gives_no_hash() {
        let h = host();
        let dest = destination(&h);
        fs::set_permissions(dest.parent().unwrap(), fs::Permissions::from_mode(0o750)).unwrap();
        fs::write(&dest, b"old").unwrap();
        let reply = run(&h, &makes_request(&h, &dest, "printf new > \"$1\""));
        ended_ok(&reply);
        assert_eq!(bind_hash(&reply), None);
        assert_eq!(fs::read(&dest).unwrap(), b"old");
        // Nothing staged is left either.
        assert_eq!(fs::read_dir(dest.parent().unwrap()).unwrap().count(), 1);
    }

    #[test]
    fn a_file_a_prepare_command_leaves_is_not_delivered() {
        let h = host();
        let dest = destination(&h);
        // The prepare command writes where the main command's file goes;
        // the main command exits 0 without writing it.
        let mut req = makes_request(&h, &dest, "exit 0");
        let out = run_dir(&h).join("out/plan.out");
        req.prepare = vec![prepare(
            &[SH, "-c", &format!("printf planted > '{}'", out.display())],
            false,
        )];
        let reply = run(&h, &req);
        ended_ok(&reply);
        assert_eq!(bind_hash(&reply), None);
        assert!(!dest.exists());
    }

    #[test]
    fn a_prepare_command_that_changes_the_approved_copy_stops_the_run() {
        let h = host();
        let (path, hash) = plan_file(&h, b"approved");
        let mut req = bind_request(&h, &path, hash, "echo main-ran");
        let copy = run_dir(&h).join("bind/plan.bin");
        req.prepare = vec![prepare(
            &[SH, "-c", &format!("printf other > '{}'", copy.display())],
            false,
        )];
        let reply = run(&h, &req);
        assert_eq!(reply.end().0, ExitStatus::Code(127));
        assert!(!reply.stdout_text().contains("main-ran"));
    }

    fn makes_request(h: &Host, dest: &Path, script: &str) -> Request {
        let mut req = sh_args(h, script, &[dest.as_os_str().as_bytes()]);
        req.makes_bind_file = Some(bytes(dest));
        req
    }

    #[test]
    fn the_file_a_run_makes_is_delivered_with_its_hash() {
        for kind in kinds() {
            let h = host();
            let dest = destination(&h);
            let req = makes_request(&h, &dest, "printf 'plan-bytes' > \"$1\"; echo \"$1\"");
            let reply = run(&h, &as_kind(req, kind));
            ended_ok(&reply);
            assert_eq!(fs::read(&dest).unwrap(), b"plan-bytes", "{kind:?}");
            assert_eq!(bind_hash(&reply), Some(sha384(b"plan-bytes")));
            let mode = fs::metadata(&dest).unwrap().permissions().mode() & 0o7777;
            assert_eq!(mode, 0o640);
            // The program wrote in the private directory and never saw the
            // destination's path.
            let wrote = run_dir(&h).join("out/plan.out");
            assert_eq!(reply.stdout_text(), format!("{}\n", wrote.display()));
            assert!(!reply.stdout_text().contains(dest.to_str().unwrap()));
            // No temporary file is left, and the run's directory is gone.
            let names: Vec<_> = fs::read_dir(dest.parent().unwrap())
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            assert_eq!(names, vec![std::ffi::OsString::from("plan.out")]);
            assert!(!run_dir(&h).exists());
        }
    }

    #[test]
    fn a_command_that_fails_gives_no_hash_and_leaves_the_destination() {
        let h = host();
        let dest = destination(&h);
        fs::write(&dest, b"old").unwrap();
        let reply = run(&h, &makes_request(&h, &dest, "printf new > \"$1\"; exit 1"));
        assert_eq!(reply.end().0, ExitStatus::Code(1));
        assert_eq!(bind_hash(&reply), None);
        assert_eq!(fs::read(&dest).unwrap(), b"old");
        // A command that makes nothing: the run is as it was, with no hash.
        let reply = run(&h, &makes_request(&h, &dest, "true"));
        ended_ok(&reply);
        assert_eq!(bind_hash(&reply), None);
        assert_eq!(fs::read(&dest).unwrap(), b"old");
        // One that makes a link instead of a file: not followed, not copied.
        let reply = run(
            &h,
            &makes_request(&h, &dest, "ln -s /etc/os-release \"$1\""),
        );
        ended_ok(&reply);
        assert_eq!(bind_hash(&reply), None);
        assert_eq!(fs::read(&dest).unwrap(), b"old");
    }

    #[test]
    fn a_timed_out_command_is_not_delivered() {
        let h = host();
        let dest = destination(&h);
        let mut req = makes_request(&h, &dest, "printf late > \"$1\"; sleep 30");
        req.timeout_ms = 1_500;
        let reply = run(&h, &req);
        assert!(reply.end().1);
        assert_eq!(bind_hash(&reply), None);
        assert!(!dest.exists());
    }

    #[test]
    fn a_link_at_the_destination_is_replaced_not_followed() {
        let h = host();
        let dest = destination(&h);
        let target = h._tmp.path().join("target");
        fs::write(&target, b"keep").unwrap();
        std::os::unix::fs::symlink(&target, &dest).unwrap();
        // And a link where the temporary file goes.
        let victim = h._tmp.path().join("victim");
        fs::write(&victim, b"keep").unwrap();
        // The first name the wrapper tries is taken by a link: it is left
        // alone, and the next name is used.
        let first = format!(".plan.out.{}.0.ferrowarden-new", std::process::id());
        std::os::unix::fs::symlink(&victim, dest.with_file_name(&first)).unwrap();
        // A file of the old fixed name is not the wrapper's to remove.
        fs::write(dest.with_file_name(".plan.out.ferrowarden-new"), b"other").unwrap();
        let reply = run(&h, &makes_request(&h, &dest, "printf made > \"$1\""));
        ended_ok(&reply);
        assert_eq!(bind_hash(&reply), Some(sha384(b"made")));
        assert!(!fs::symlink_metadata(&dest)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(fs::read(&dest).unwrap(), b"made");
        assert_eq!(fs::read(&target).unwrap(), b"keep");
        assert_eq!(fs::read(&victim).unwrap(), b"keep");
        assert!(fs::symlink_metadata(dest.with_file_name(&first))
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(
            fs::read(dest.with_file_name(".plan.out.ferrowarden-new")).unwrap(),
            b"other"
        );
    }

    #[test]
    fn a_destination_that_cannot_be_written_gives_no_hash() {
        let h = host();
        let dest = h._tmp.path().join("no-such-dir/plan.out");
        let reply = run(&h, &makes_request(&h, &dest, "printf made > \"$1\""));
        ended_ok(&reply);
        assert_eq!(bind_hash(&reply), None);
    }

    #[test]
    fn a_request_with_both_kinds_of_bind_file_is_not_sent_or_read() {
        let h = host();
        let (path, hash) = plan_file(&h, b"x");
        let mut req = bind_request(&h, &path, hash, "true");
        req.makes_bind_file = Some(bytes(&path));
        assert!(req.encode().is_err());
    }

    // -- the git key --

    fn have_tools() -> bool {
        let ok = [
            "/usr/bin/ssh-agent",
            "/usr/bin/ssh-add",
            "/usr/bin/ssh-keygen",
        ]
        .iter()
        .all(|p| Path::new(p).exists());
        if !ok {
            eprintln!("skipped: needs ssh-agent, ssh-add and ssh-keygen in /usr/bin");
        }
        ok
    }

    /// A new key, made here: its private text and the fingerprint
    /// `ssh-add -l` shows.
    fn new_key(h: &Host) -> (Zeroizing<Vec<u8>>, String) {
        let path = h._tmp.path().join("k");
        let made = std::process::Command::new("/usr/bin/ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&path)
            .status()
            .unwrap();
        assert!(made.success());
        let shown = std::process::Command::new("/usr/bin/ssh-keygen")
            .arg("-lf")
            .arg(path.with_extension("pub"))
            .output()
            .unwrap();
        let line = String::from_utf8(shown.stdout).unwrap();
        let fingerprint = line.split_whitespace().nth(1).unwrap().to_string();
        assert!(fingerprint.starts_with("SHA256:"));
        (Zeroizing::new(fs::read(&path).unwrap()), fingerprint)
    }

    /// Live agents whose socket is in this host's state directory.
    fn agents_alive(h: &Host) -> usize {
        let needle = h.cfg.state_dir.as_os_str().as_bytes().to_vec();
        let mut n = 0;
        for e in fs::read_dir("/proc").unwrap().flatten() {
            let Ok(cmd) = fs::read(e.path().join("cmdline")) else {
                continue;
            };
            let words: Vec<&[u8]> = cmd.split(|b| *b == 0).collect();
            let ours = words.iter().any(|w| w.ends_with(b"ssh-agent"))
                && words
                    .iter()
                    .any(|w| w.windows(needle.len()).any(|x| x == &needle[..]));
            let status = fs::read_to_string(e.path().join("status")).unwrap_or_default();
            let zombie = status.lines().any(|l| l.starts_with("State:\tZ"));
            if ours && !zombie {
                n += 1;
            }
        }
        n
    }

    /// The agent loads no PKCS#11 or FIDO library: `ssh-pkcs11-helper` would
    /// run it outside the run's Landlock domain.
    #[test]
    fn the_agent_is_started_with_no_provider_library_allowed() {
        assert_eq!(
            super::super::agent::agent_args(Path::new("/s")),
            ["-D", "-P", "!*", "-a", "/s"].map(std::ffi::OsStr::new)
        );
        if !have_tools() {
            return;
        }
        let h = host();
        let (key, _) = new_key(&h);
        let mut req = h.sh(
            "for p in /proc/[0-9]*; do c=$(tr '\\0' ' ' < \"$p/cmdline\" 2>/dev/null); \
             case \"$c\" in /usr/bin/ssh-agent*\"$SSH_AUTH_SOCK \") echo \"$c\";; esac; done",
        );
        req.git_key = Some(key);
        let reply = run(&h, &req);
        ended_ok(&reply);
        let sock = run_dir(&h).join("agent").join("agent.sock");
        assert_eq!(
            reply.stdout_text(),
            format!("/usr/bin/ssh-agent -D -P !* -a {} \n", sock.display())
        );
    }

    #[test]
    fn the_main_command_has_the_key_in_a_private_agent_that_is_gone_after() {
        if !have_tools() {
            return;
        }
        for kind in kinds() {
            let h = host();
            let (key, fingerprint) = new_key(&h);
            let mut req = h.sh("ssh-add -l; echo \"sock=$SSH_AUTH_SOCK\"");
            req.git_key = Some(key);
            let reply = run(&h, &as_kind(req, kind));
            ended_ok(&reply);
            let out = reply.stdout_text();
            assert!(out.contains(&fingerprint), "{kind:?}: {out}");
            let sock = run_dir(&h).join("agent").join("agent.sock");
            assert!(out.contains(&format!("sock={}\n", sock.display())), "{out}");
            assert_eq!(agents_alive(&h), 0);
            assert!(!run_dir(&h).exists());
            // Nothing of the key is in what came back.
            assert!(reply.stderr.is_empty());
        }
    }

    /// The filters on the process `pid`, as its `status` counts them.
    fn filters(pid: &str) -> u32 {
        let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
        status
            .lines()
            .find_map(|l| l.strip_prefix("Seccomp_filters:"))
            .and_then(|n| n.trim().parse().ok())
            .expect("the number of filters")
    }

    #[test]
    fn every_process_of_a_run_has_the_filter() {
        // The machine running the tests may be a container with one already.
        let one_more = format!("{}\n", filters("self") + 1);
        let count = "/proc/self/status | while read -r name n; do \
            [ \"$name\" != Seccomp_filters: ] || echo \"$n\"; done";
        for kind in kinds() {
            let h = host();
            let mut req = h.sh(&format!("cat {count}"));
            req.prepare = vec![prepare(&[SH, "-c", &format!("cat {count}")], false)];
            let reply = run(&h, &as_kind(req, kind));
            ended_ok(&reply);
            assert_eq!(reply.stdout_text(), one_more.repeat(2), "{kind:?}");
        }
        if !have_tools() {
            return;
        }
        // The agent is looked at from here: it is not a process of the run.
        // It lives as long as the command, which waits until it was seen.
        let h = host();
        let (key, _) = new_key(&h);
        let seen_it = h._tmp.path().join("seen");
        let mut req = h.sh(&format!(
            "i=0; while [ ! -e '{}' ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i+1)); done",
            seen_it.display()
        ));
        req.git_key = Some(key);
        let state = h.cfg.state_dir.as_os_str().as_bytes().to_vec();
        let (seen, reply) = std::thread::scope(|scope| {
            let running = scope.spawn(|| run(&h, &req));
            let mut seen = None;
            while seen.is_none() && !running.is_finished() {
                for e in fs::read_dir("/proc").unwrap().flatten() {
                    let cmd = fs::read(e.path().join("cmdline")).unwrap_or_default();
                    // Both words: a child before its `exec` has the command
                    // line of the tests.
                    if cmd.starts_with(b"/usr/bin/ssh-agent\0")
                        && cmd.windows(state.len()).any(|w| w == state)
                    {
                        seen = Some(filters(&e.file_name().to_string_lossy()));
                    }
                }
            }
            fs::write(&seen_it, "").unwrap();
            (seen, running.join().unwrap())
        });
        ended_ok(&reply);
        assert_eq!(seen.map(|n| format!("{n}\n")), Some(one_more));
    }

    /// What a run may do to another process of its user, with the programs an
    /// administrator has for it (util-linux).
    #[test]
    fn a_run_cannot_change_the_limits_or_the_scheduling_of_a_process_outside_it() {
        for kind in kinds() {
            let h = host();
            let mut outside = std::process::Command::new("sleep")
                .arg("60")
                .spawn()
                .unwrap();
            let pid = outside.id();
            let script = format!(
                "t() {{ if \"$@\" >/dev/null 2>&1; then echo \"$1=changed\"; else echo \"$1=refused\"; fi; }}
                 t prlimit --pid {pid} --core=0:0
                 t chrt --batch --pid 0 {pid}
                 t taskset -p -c 0 {pid}
                 t ionice -c 3 -p {pid}
                 t renice -n 5 -p {pid}
                 prlimit --pid {pid} --nofile >/dev/null && echo read
                 ulimit -S -c 0 && nice -n 5 true && prlimit --core=0:0 true && echo own"
            );
            let reply = run(&h, &as_kind(h.request(&["/bin/bash", "-c", &script]), kind));
            outside.kill().unwrap();
            outside.wait().unwrap();
            ended_ok(&reply);
            assert_eq!(
                reply.stdout_text(),
                "prlimit=refused\nchrt=refused\ntaskset=refused\nionice=refused\nrenice=refused\nread\nown\n",
                "{kind:?}"
            );
        }
    }

    /// System V IPC, a POSIX message queue and a key would outlive the run,
    /// and nothing removes them: every process of a run, a `prepare` command
    /// too, is told the calls are not there.
    #[test]
    fn a_run_can_make_no_ipc_object_no_message_queue_and_no_key() {
        const PYTHON: &str = "/usr/bin/python3";
        if !Path::new(PYTHON).exists() {
            return;
        }
        let script = format!(
            "import ctypes\n\
             l = ctypes.CDLL(None, use_errno=True)\n\
             def e(*a):\n    r = l.syscall(*[ctypes.c_long(x) if isinstance(x, int) else x for x in a])\n    return 'made' if r >= 0 else str(ctypes.get_errno())\n\
             print(e({shm}, 0, 4096, 0o1600), e({sem}, 0, 1, 0o1600), e({msg}, 0, 0o1600),\n      \
             e({mq}, b'ferrowarden-test', 0o102, 0o600, None),\n      \
             e({key}, b'user', b'ferrowarden-test', b'v', 1, -3), e({ctl}, 0, -3, 1))\n",
            shm = libc::SYS_shmget,
            sem = libc::SYS_semget,
            msg = libc::SYS_msgget,
            mq = libc::SYS_mq_open,
            key = libc::SYS_add_key,
            ctl = libc::SYS_keyctl,
        );
        let not_there = format!("{0} {0} {0} {0} {0} {0}\n", libc::ENOSYS);
        for kind in kinds() {
            let h = host();
            let mut req = h.request(&[PYTHON, "-c", &script]);
            req.prepare = vec![prepare(&[PYTHON, "-c", &script], false)];
            let reply = run(&h, &as_kind(req, kind));
            ended_ok(&reply);
            assert_eq!(reply.stdout_text(), not_there.repeat(2), "{kind:?}");
        }
    }

    #[test]
    fn a_prepare_command_has_no_agent() {
        if !have_tools() {
            return;
        }
        let h = host();
        let (key, _) = new_key(&h);
        let mut req = h.sh("echo \"main=${SSH_AUTH_SOCK:+set}\"");
        req.git_key = Some(key);
        req.prepare = vec![prepare(
            &[
                SH,
                "-c",
                "echo \"prep=${SSH_AUTH_SOCK-unset}\"; ls \"$TMPDIR/..\"",
            ],
            false,
        )];
        let reply = run(&h, &req);
        ended_ok(&reply);
        // The agent was not there yet: no socket in the directory either.
        assert_eq!(
            reply.stdout_text(),
            "prep=unset\nhome\nterraform\ntmp\nmain=set\n"
        );
    }

    #[test]
    fn a_key_that_cannot_be_loaded_refuses_a_run_that_has_run_nothing() {
        if !have_tools() {
            return;
        }
        let h = host();
        let marker = h._tmp.path().join("ran");
        let garbage = "not-a-key-garbage-marker-0123";
        let mut req = h.sh(&format!("touch '{}'", marker.display()));
        req.git_key = Some(Zeroizing::new(garbage.as_bytes().to_vec()));
        let reply = run(&h, &req);
        assert_eq!(reply.refusal(), ReasonCode::GitKeyUnusable);
        match &reply.last {
            ResponseFrame::Refused { message, .. } => {
                assert_eq!(message, super::super::MSG_GIT_KEY);
            }
            other => panic!("{other:?}"),
        }
        assert!(reply.stdout.is_empty() && reply.stderr.is_empty());
        assert!(!marker.exists() && !run_dir(&h).exists());
        assert_eq!(agents_alive(&h), 0);
    }

    #[test]
    fn a_key_that_cannot_be_loaded_after_a_prepare_ends_the_run_with_127() {
        if !have_tools() {
            return;
        }
        let h = host();
        let marker = h._tmp.path().join("ran");
        let mut req = h.sh(&format!("touch '{}'", marker.display()));
        req.git_key = Some(Zeroizing::new(b"not-a-key".to_vec()));
        req.prepare = vec![prepare(&[SH, "-c", "echo prepared"], false)];
        let reply = run(&h, &req);
        let (exit, timed_out, clean) = reply.end();
        assert_eq!(exit, ExitStatus::Code(127));
        assert!(!timed_out && clean);
        assert_eq!(reply.failed_prepare(), None);
        assert_eq!(reply.stdout_text(), "prepared\n");
        assert!(!marker.exists() && !run_dir(&h).exists());
        assert_eq!(agents_alive(&h), 0);
    }

    #[test]
    fn an_agent_or_ssh_add_that_is_not_there_refuses_the_run() {
        if !have_tools() {
            return;
        }
        let mut h = host();
        let (key, _) = new_key(&h);
        h.cfg.ssh_agent = "/nonexistent/ssh-agent".into();
        let mut req = h.sh("true");
        req.git_key = Some(key.clone());
        assert_eq!(run(&h, &req).refusal(), ReasonCode::GitKeyUnusable);
        let mut h = host();
        h.cfg.ssh_add = "/nonexistent/ssh-add".into();
        let mut req = h.sh("true");
        req.git_key = Some(key);
        assert_eq!(run(&h, &req).refusal(), ReasonCode::GitKeyUnusable);
        assert_eq!(agents_alive(&h), 0);
    }

    /// The main command is refused after the agent ran: the run is swept as
    /// any other, and one that leaves something behind is not a plain
    /// refusal but a run that did not end cleanly, which marks the user.
    #[test]
    fn a_main_command_refused_after_the_agent_is_swept_and_marked() {
        const PYTHON: &str = "/usr/bin/python3";
        if !Path::new(PYTHON).exists() {
            return;
        }
        let mut h = host();
        let Some(make) = proc_that_cannot_be_killed(&mut h) else {
            return;
        };
        // An agent that listens where it is told, and leaves a process the
        // sweep cannot kill; an `ssh-add` that reads the key and exits 0.
        let agent = h._tmp.path().join("fake-agent");
        fs::write(
            &agent,
            format!(
                "#!{PYTHON}\nimport os, socket, sys\n\
                 os.system({make:?})\n\
                 s = socket.socket(socket.AF_UNIX)\n\
                 s.bind(sys.argv[sys.argv.index('-a') + 1])\n\
                 s.listen(8)\n\
                 while True:\n    s.accept()[0].close()\n"
            ),
        )
        .unwrap();
        fs::set_permissions(&agent, fs::Permissions::from_mode(0o755)).unwrap();
        h.cfg.ssh_agent = agent;
        let add = h._tmp.path().join("fake-add");
        fs::write(&add, "#!/bin/sh\ncat >/dev/null\n").unwrap();
        fs::set_permissions(&add, fs::Permissions::from_mode(0o755)).unwrap();
        h.cfg.ssh_add = add;
        let mut req = h.request(&["/nonexistent/program"]);
        req.git_key = Some(Zeroizing::new(b"not a key".to_vec()));
        let reply = run(&h, &req);
        let (_, _, clean) = reply.end();
        assert!(!clean);
        // The marker: the next run is refused while the leftover remains.
        assert_eq!(run(&h, &h.sh("true")).refusal(), ReasonCode::Unsettled);
    }

    #[test]
    fn a_read_run_with_a_git_key_checks_the_agent_programs_too() {
        if !have_tools() {
            return;
        }
        let mut h = host();
        let (key, _) = new_key(&h);
        // A copy of the agent that the run user owns: it could change it.
        let mine = h._tmp.path().join("my-ssh-agent");
        fs::copy("/usr/bin/ssh-agent", &mine).unwrap();
        h.cfg.ssh_agent = mine;
        let mut req = read_sh(&h, "true");
        req.git_key = Some(key);
        assert_eq!(run(&h, &req).refusal(), ReasonCode::ReadsChangeable);
    }
}

// ---- install requests ----

mod install {
    use super::*;
    use crate::frame::{Install, MAX_INSTALL_CONTENT};

    /// A stand-in for `sudo`, and a separate process from the installer, as
    /// the real one is: it drops `-n`, runs the installer named next as its
    /// child with the same stdin and stdout (its own copies are closed, so
    /// the end of the input reaches the child), relays SIGTERM to it, and exits
    /// only when the installer has (its status). It does not relay SIGKILL,
    /// which nothing can: killing it leaves the installer running.
    pub(super) const FAKE_SUDO: &str = "#!/bin/sh
[ \"$1\" = -n ] || exit 3
shift
exec 3<&0
\"$@\" <&3 3<&- &
child=$!
exec 3<&- 0<&-
trap 'kill -TERM $child 2>/dev/null' TERM
wait $child
st=$?
while kill -0 $child 2>/dev/null; do
  wait $child
  st=$?
done
exit $st
";

    pub(super) fn script(dir: &Path, name: &str, body: &str) -> std::path::PathBuf {
        let path = dir.join(name);
        fs::write(&path, body).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    /// A host whose `sudo` is the stand-in and whose installer is `body`.
    /// The body finds the host's directory, where it may leave files for the
    /// test, in `"$d"`: it is read from the script's own path, not written
    /// into the script, so no path is ever quoted into shell text.
    fn host_with_installer(body: &str) -> Host {
        let mut h = host();
        let dir = h._tmp.path().to_path_buf();
        h.cfg.sudo = script(&dir, "sudo", FAKE_SUDO);
        h.cfg.installer = script(
            &dir,
            "installer",
            &format!("#!/bin/sh\nd=${{0%/*}}\n{body}\n"),
        );
        h
    }

    /// Whether the process `pid` exists (a zombie counts).
    pub(super) fn process_exists(pid: i32) -> bool {
        // SAFETY: signal 0 only checks that the process exists.
        unsafe { libc::kill(pid, 0) == 0 }
    }

    pub(super) fn pid_in(path: &Path) -> i32 {
        fs::read_to_string(path).unwrap().trim().parse().unwrap()
    }

    fn install_request(h: &Host, ticket: &[u8], content: &[u8]) -> Request {
        let mut req = h.request(&[]);
        req.argv = Vec::new();
        req.env = Vec::new();
        req.install = Some(Install {
            ticket: ticket.to_vec(),
            content: Zeroizing::new(content.to_vec()),
        });
        req
    }

    pub(super) fn refused_message(reply: &Reply) -> String {
        match &reply.last {
            ResponseFrame::Refused { message, .. } => message.clone(),
            other => panic!("not a refusal: {other:?}"),
        }
    }

    #[test]
    fn an_ok_answer_is_a_clean_end_with_no_output() {
        let h = host_with_installer("cat >/dev/null; echo ok");
        let reply = run(&h, &install_request(&h, b"the-ticket", b"file content"));
        ended_ok(&reply);
        assert!(reply.stdout.is_empty() && reply.stderr.is_empty());
    }

    #[test]
    fn the_installer_gets_the_ticket_and_the_content_as_framed() {
        let h = host_with_installer(r#"cat > "$d/received"; echo ok"#);
        let content = vec![b'c'; 300_000];
        let reply = run(&h, &install_request(&h, b"0123456789", &content));
        ended_ok(&reply);
        let got = fs::read(h._tmp.path().join("received")).unwrap();
        let mut want = 10u32.to_be_bytes().to_vec();
        want.extend_from_slice(b"0123456789");
        want.extend_from_slice(&content);
        assert_eq!(got, want);
    }

    #[test]
    fn a_largest_content_is_fed_without_a_deadlock() {
        let h = host_with_installer("sleep 0.2; cat >/dev/null; echo ok");
        let reply = run(
            &h,
            &install_request(&h, b"t", &vec![b'x'; MAX_INSTALL_CONTENT]),
        );
        ended_ok(&reply);
    }

    #[test]
    fn the_installer_runs_in_slash_with_only_path_in_its_environment() {
        let h = host_with_installer(
            r#"cat >/dev/null; pwd > "$d/seen"; env | sort >> "$d/seen"; echo ok"#,
        );
        let reply = run(&h, &install_request(&h, b"t", b"c"));
        ended_ok(&reply);
        let text = fs::read_to_string(h._tmp.path().join("seen")).unwrap();
        let mut lines = text.lines();
        assert_eq!(lines.next(), Some("/"));
        let env: Vec<&str> = lines.collect();
        assert!(
            env.iter().all(|l| l.starts_with("PATH=")
                || l.starts_with("PWD=")
                || l.starts_with("SHLVL=")
                || l.starts_with("_=")),
            "{env:?}"
        );
        assert!(
            env.contains(&"PATH=/usr/sbin:/usr/bin:/sbin:/bin"),
            "{env:?}"
        );
    }

    #[test]
    fn a_refusal_is_relayed_with_its_reason_only() {
        let h = host_with_installer("cat >/dev/null; echo 'refused path_not_allowed'; exit 1");
        let reply = run(&h, &install_request(&h, b"t", b"c"));
        assert!(!reply.ok);
        assert_eq!(reply.refusal(), ReasonCode::InstallRefused);
        assert_eq!(refused_message(&reply), "path_not_allowed");
    }

    #[test]
    fn answers_that_are_not_ok_or_a_clean_refusal_are_unavailable() {
        let cases = [
            // Nothing said, and the wrong exit codes.
            "cat >/dev/null; exit 1",
            "cat >/dev/null; exit 0",
            "cat >/dev/null; echo ok; exit 1",
            "cat >/dev/null; echo ok; exit 2",
            "cat >/dev/null; echo 'refused bad_ticket'; exit 0",
            "cat >/dev/null; echo 'refused bad_ticket'; exit 2",
            // Garbage, or more than the line.
            "cat >/dev/null; echo 'sudo: a password is required'; exit 1",
            "cat >/dev/null; echo 'ok please'; exit 0",
            "cat >/dev/null; printf 'ok'; exit 0",
            "cat >/dev/null; printf 'ok\\nok\\n'; exit 0",
            "cat >/dev/null; echo 'refused Bad'; exit 1",
            "cat >/dev/null; echo 'refused '; exit 1",
            "cat >/dev/null; echo 'refused a b'; exit 1",
            "cat >/dev/null; echo 'refused /etc/shadow'; exit 1",
            "cat >/dev/null; echo \"refused $(printf 'a%.0s' $(seq 65))\"; exit 1",
            // Killed by a signal.
            "cat >/dev/null; echo ok; kill -9 $$",
        ];
        for body in cases {
            let h = host_with_installer(body);
            let reply = run(&h, &install_request(&h, b"t", b"c"));
            assert!(!reply.ok, "{body}");
            assert_eq!(reply.refusal(), ReasonCode::InstallUnavailable, "{body}");
            assert_eq!(
                refused_message(&reply),
                super::super::MSG_INSTALL_UNAVAILABLE,
                "{body}"
            );
        }
    }

    #[test]
    fn a_reason_of_the_longest_length_is_relayed() {
        let reason = "a".repeat(64);
        let h = host_with_installer(&format!("cat >/dev/null; echo 'refused {reason}'; exit 1"));
        let reply = run(&h, &install_request(&h, b"t", b"c"));
        assert_eq!(reply.refusal(), ReasonCode::InstallRefused);
        assert_eq!(refused_message(&reply), reason);
    }

    #[test]
    fn too_much_output_is_unavailable_and_ends_the_installer() {
        let h = host_with_installer(
            "cat >/dev/null; yes 'refused aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' | head -c 100000; exit 1",
        );
        let reply = run(&h, &install_request(&h, b"t", b"c"));
        assert_eq!(reply.refusal(), ReasonCode::InstallUnavailable);
    }

    #[test]
    fn no_sudo_is_unavailable() {
        let h = host();
        let reply = run(&h, &install_request(&h, b"t", b"c"));
        assert!(!reply.ok);
        assert_eq!(reply.refusal(), ReasonCode::InstallUnavailable);
    }

    #[test]
    fn sudo_that_refuses_the_user_is_unavailable() {
        let mut h = host_with_installer("echo ok");
        let dir = h._tmp.path().to_path_buf();
        h.cfg.sudo = script(
            &dir,
            "sudo-no",
            "#!/bin/sh\necho 'sudo: a password is required' >&2\nexit 1\n",
        );
        let reply = run(&h, &install_request(&h, b"t", b"c"));
        assert_eq!(reply.refusal(), ReasonCode::InstallUnavailable);
    }

    #[test]
    fn an_installer_that_does_not_answer_in_time_is_gone_when_the_wrapper_returns() {
        let h = host_with_installer(r#"echo $$ > "$d/started"; exec sleep 60"#);
        let mut req = install_request(&h, b"t", b"c");
        req.timeout_ms = 500;
        let begun = Instant::now();
        let reply = run(&h, &req);
        assert!(begun.elapsed() < Duration::from_secs(10));
        assert!(!reply.ok);
        assert_eq!(reply.refusal(), ReasonCode::InstallUnavailable);
        // The installer (here the process the shell exec'd into, a child of
        // the fake sudo and not the fake sudo itself) is gone by now: not
        // soon, now.
        let pid = pid_in(&h._tmp.path().join("started"));
        assert!(!process_exists(pid), "the installer is still there");
    }

    #[test]
    fn the_wrapper_waits_for_an_installer_that_is_slow_to_end() {
        // It takes a second to wind up after SIGTERM. The run user's lock
        // must not be let go before it has.
        let h = host_with_installer(
            r#"trap 'sleep 1; touch "$d/wound-up"; exit 0' TERM
echo $$ > "$d/started"
while :; do sleep 0.1; done"#,
        );
        let mut req = install_request(&h, b"t", b"c");
        req.timeout_ms = 500;
        let reply = run(&h, &req);
        assert_eq!(reply.refusal(), ReasonCode::InstallUnavailable);
        assert!(h._tmp.path().join("wound-up").exists());
        assert!(!process_exists(pid_in(&h._tmp.path().join("started"))));
    }

    #[test]
    fn an_installer_that_will_not_end_costs_sudo_a_kill_after_the_wait() {
        let mut h = host_with_installer(
            r#"trap '' TERM
echo $$ > "$d/started"
while :; do sleep 0.1; done"#,
        );
        h.cfg.install_wait = Duration::from_secs(1);
        let mut req = install_request(&h, b"t", b"c");
        req.timeout_ms = 500;
        let begun = Instant::now();
        let reply = run(&h, &req);
        let took = begun.elapsed();
        // The installer ignored SIGTERM: nothing but the wait ended it.
        let pid = pid_in(&h._tmp.path().join("started"));
        // SAFETY: ends the installer this test started, so it does not
        // outlive the test (SIGKILL is not relayed by the fake sudo).
        unsafe { libc::kill(pid, libc::SIGKILL) };
        assert_eq!(reply.refusal(), ReasonCode::InstallUnavailable);
        assert!(took >= Duration::from_millis(1400), "{took:?}");
        assert!(took < Duration::from_secs(15), "{took:?}");
    }

    #[test]
    fn the_wrapper_waits_as_long_as_the_installer_lives() {
        let wrapper_side = super::super::install::INSTALL_MAX_SECS;
        let installer = include_str!("../install/mod.rs");
        assert!(
            installer.contains(&format!(
                "pub const INSTALL_MAX_SECS: u64 = {wrapper_side};"
            )),
            "the installer's alarm and the wrapper's wait have drifted apart"
        );
        assert_eq!(
            super::super::install::END_WAIT,
            Duration::from_secs(wrapper_side + 5)
        );
        assert_eq!(
            Config::fixed().install_wait,
            super::super::install::END_WAIT
        );
    }

    #[test]
    fn an_installer_that_never_reads_cannot_hold_the_wrapper_past_the_timeout() {
        let h = host_with_installer("exec sleep 60");
        let mut req = install_request(&h, b"t", &vec![b'x'; MAX_INSTALL_CONTENT]);
        req.timeout_ms = 500;
        let begun = Instant::now();
        let reply = run(&h, &req);
        assert!(begun.elapsed() < Duration::from_secs(10));
        assert_eq!(reply.refusal(), ReasonCode::InstallUnavailable);
    }

    #[test]
    fn an_install_request_gets_the_same_host_checks_as_a_run() {
        // A runtime socket that cannot be queried refuses a write run; it
        // refuses an install the very same way, and the installer is not
        // started.
        let mut h = host_with_installer(r#"touch "$d/started"; echo ok"#);
        let bogus = h._tmp.path().join("docker.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&bogus).unwrap();
        h.cfg.runtime_sockets = Some(vec![bogus]);
        h.cfg.runtime_timeout = Duration::from_millis(300);
        let write = run(&h, &h.sh("true"));
        assert!(!write.ok);
        let reason = write.refusal();
        assert!(
            !matches!(
                reason,
                ReasonCode::InstallRefused | ReasonCode::InstallUnavailable
            ),
            "{reason:?}"
        );
        let message = refused_message(&write);
        let install = run(&h, &install_request(&h, b"t", b"c"));
        assert!(!install.ok);
        assert_eq!(install.refusal(), reason);
        assert_eq!(refused_message(&install), message);
        assert!(!h._tmp.path().join("started").exists());
    }

    #[test]
    fn an_install_request_for_a_read_target_is_refused_at_parse() {
        let h = host_with_installer("cat >/dev/null; echo ok");
        let mut req = install_request(&h, b"t", b"c");
        req.kind = TargetKind::Read;
        assert!(req.encode().is_err());
        // The same bytes, hand-made, are refused by the wrapper as malformed.
        let mut body = Vec::new();
        let field = |tag: u8, v: &[u8]| {
            let mut f = vec![tag];
            f.extend_from_slice(&(v.len() as u32).to_be_bytes());
            f.extend_from_slice(v);
            f
        };
        body.extend(field(0x04, b""));
        body.extend(field(0x05, &1000u64.to_be_bytes()));
        body.extend(field(0x06, &[0]));
        body.extend(field(0x08, b"/srv"));
        let mut value = 1u32.to_be_bytes().to_vec();
        value.extend_from_slice(b"tc");
        body.extend(field(0x0d, &value));
        let mut bytes = crate::frame::REQUEST_MAGIC.to_vec();
        bytes.extend_from_slice(&1u16.to_be_bytes());
        bytes.extend_from_slice(&(body.len() as u32).to_be_bytes());
        bytes.extend(body);
        let reply = exchange(&h.cfg, bytes);
        assert!(!reply.ok);
        assert_eq!(reply.refusal(), ReasonCode::BadRequest);
    }

    #[test]
    fn the_run_users_lock_is_held_during_an_install() {
        // While the installer runs, a second request of the same user finds
        // the lock busy. The installer ends when the test says so, by a file
        // it creates once the second request has been answered (and after a
        // bound, so a failed test does not leave it for ever).
        let h = host_with_installer(
            r#"cat >/dev/null; touch "$d/started"
i=0
while [ ! -e "$d/release" ] && [ $i -lt 600 ]; do sleep 0.05; i=$((i+1)); done
echo ok"#,
        );
        let started = h._tmp.path().join("started");
        let cfg = h.cfg.clone();
        let first = install_request(&h, b"t", b"c");
        let t = std::thread::spawn(move || exchange(&cfg, first.encode().unwrap().to_vec()));
        for _ in 0..100 {
            if started.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(started.exists());
        let mut second = h.sh("true");
        second.timeout_ms = 100;
        let reply = run(&h, &second);
        fs::write(h._tmp.path().join("release"), "").unwrap();
        assert_eq!(reply.refusal(), ReasonCode::TargetBusy);
        ended_ok(&t.join().unwrap());
    }
}

mod compose {
    use super::install::{pid_in, process_exists, refused_message, script, FAKE_SUDO};
    use super::*;
    use crate::frame::{Compose, COMPOSE_RECHECK, COMPOSE_STATUS};

    /// The longest the helper lives, as `src/compose/run.rs` has it.
    const HELPER_MAX_SECS: u64 = 1800;

    /// A host whose `sudo` is the stand-in and whose compose helper is
    /// `body`. The body finds the host's directory in `"$d"`, as an
    /// installer's does.
    fn host_with_helper(body: &str) -> Host {
        let mut h = host();
        let dir = h._tmp.path().to_path_buf();
        h.cfg.sudo = script(&dir, "sudo", FAKE_SUDO);
        h.cfg.compose_helper = script(
            &dir,
            "compose-helper",
            &format!("#!/bin/sh\nd=${{0%/*}}\n{body}\n"),
        );
        h
    }

    fn call(h: &Host, action: &str, project: Option<&str>, ticket: &[u8], list: &[u8]) -> Request {
        let mut req = h.request(&[]);
        req.argv = Vec::new();
        req.env = Vec::new();
        req.compose = Some(Compose {
            action: action.to_owned(),
            project: project.map(str::to_owned),
            ticket: ticket.to_vec(),
            list: list.to_vec(),
        });
        req
    }

    fn up(h: &Host) -> Request {
        call(h, "up", Some("app"), b"the-ticket", br#"{"protected":[]}"#)
    }

    fn status(h: &Host) -> Request {
        let mut req = call(
            h,
            COMPOSE_STATUS,
            Some("app"),
            b"st",
            br#"{"protected":[]}"#,
        );
        req.kind = TargetKind::Read;
        req
    }

    fn unavailable(reply: &Reply, what: &str) {
        assert!(!reply.ok, "{what}");
        assert_eq!(reply.refusal(), ReasonCode::ComposeUnavailable, "{what}");
        assert_eq!(
            refused_message(reply),
            super::super::MSG_COMPOSE_UNAVAILABLE,
            "{what}"
        );
        assert!(reply.stdout.is_empty() && reply.stderr.is_empty(), "{what}");
    }

    const OK_WITH_SERVICES: &str =
        "ok\nservice db running healthy -\nservice web exited none 1\nremoved app old\n";
    const SAY_OK_WITH_SERVICES: &str = "printf 'ok\\nservice db running healthy -\\nservice web exited none 1\\nremoved app old\\n'";

    #[test]
    fn an_ok_answer_is_relayed_whole_with_exit_0() {
        let h = host_with_helper(&format!("cat >/dev/null; {SAY_OK_WITH_SERVICES}"));
        let reply = run(&h, &up(&h));
        ended_ok(&reply);
        assert_eq!(reply.stdout_text(), OK_WITH_SERVICES);
        assert!(reply.stderr.is_empty());
    }

    #[test]
    fn a_refusal_is_relayed_with_its_removed_lines_and_exit_1() {
        let h = host_with_helper(
            "cat >/dev/null; printf 'refused input_not_written_here\\nremoved app web\\nremoved app db\\n'; exit 1",
        );
        let reply = run(&h, &up(&h));
        assert!(reply.ok, "the call was answered");
        let (exit, timed_out, clean) = reply.end();
        assert_eq!(exit, ExitStatus::Code(1));
        assert!(!timed_out && clean);
        assert_eq!(
            reply.stdout_text(),
            "refused input_not_written_here\nremoved app web\nremoved app db\n"
        );
    }

    #[test]
    fn up_gets_the_project_and_the_action_and_the_ticket_and_list_as_framed() {
        let h = host_with_helper(r#"printf '%s\n' "$@" > "$d/argv"; cat > "$d/stdin"; echo ok"#);
        let ticket = vec![7u8; 5000];
        let list = vec![b'l'; 300_000];
        let reply = run(&h, &call(&h, "up", Some("my-app"), &ticket, &list));
        ended_ok(&reply);
        assert_eq!(
            fs::read_to_string(h._tmp.path().join("argv")).unwrap(),
            "my-app\nup\n"
        );
        let mut want = (ticket.len() as u32).to_be_bytes().to_vec();
        want.extend_from_slice(&ticket);
        want.extend_from_slice(&(list.len() as u32).to_be_bytes());
        want.extend_from_slice(&list);
        assert_eq!(fs::read(h._tmp.path().join("stdin")).unwrap(), want);
    }

    #[test]
    fn every_action_with_a_project_is_passed_as_the_second_argument() {
        for action in ["up", "down", "pull", "start", "stop", "restart"] {
            let h = host_with_helper(r#"printf '%s\n' "$@" > "$d/argv"; cat >/dev/null; echo ok"#);
            let reply = run(
                &h,
                &call(&h, action, Some("app"), b"t", br#"{"protected":[]}"#),
            );
            ended_ok(&reply);
            assert_eq!(
                fs::read_to_string(h._tmp.path().join("argv")).unwrap(),
                format!("app\n{action}\n")
            );
        }
    }

    #[test]
    fn a_recheck_is_the_flag_alone_with_the_ticket_and_list() {
        let h = host_with_helper(r#"printf '%s\n' "$@" > "$d/argv"; cat > "$d/stdin"; echo ok"#);
        let reply = run(
            &h,
            &call(&h, COMPOSE_RECHECK, None, b"tk", br#"{"protected":["/a"]}"#),
        );
        ended_ok(&reply);
        assert_eq!(
            fs::read_to_string(h._tmp.path().join("argv")).unwrap(),
            "--recheck\n"
        );
        let mut want = 2u32.to_be_bytes().to_vec();
        want.extend_from_slice(b"tk");
        let list = br#"{"protected":["/a"]}"#;
        want.extend_from_slice(&(list.len() as u32).to_be_bytes());
        want.extend_from_slice(list);
        assert_eq!(fs::read(h._tmp.path().join("stdin")).unwrap(), want);
    }

    #[test]
    fn a_status_sends_its_ticket_and_works_for_a_read_target() {
        let h = host_with_helper(
            r#"printf '%s\n' "$@" > "$d/argv"; cat > "$d/stdin"; printf 'ok\nservice web running none -\n'"#,
        );
        let reply = run(&h, &status(&h));
        ended_ok(&reply);
        assert_eq!(reply.stdout_text(), "ok\nservice web running none -\n");
        assert_eq!(
            fs::read_to_string(h._tmp.path().join("argv")).unwrap(),
            "app\nstatus\n"
        );
        let mut want = 2u32.to_be_bytes().to_vec();
        want.extend_from_slice(b"st");
        let list = br#"{"protected":[]}"#;
        want.extend_from_slice(&(list.len() as u32).to_be_bytes());
        want.extend_from_slice(list);
        assert_eq!(fs::read(h._tmp.path().join("stdin")).unwrap(), want);
    }

    #[test]
    fn the_helper_runs_in_slash_with_only_path_in_its_environment() {
        let h = host_with_helper(
            r#"cat >/dev/null; pwd > "$d/seen"; env | sort >> "$d/seen"; echo ok"#,
        );
        let reply = run(&h, &up(&h));
        ended_ok(&reply);
        let text = fs::read_to_string(h._tmp.path().join("seen")).unwrap();
        let mut lines = text.lines();
        assert_eq!(lines.next(), Some("/"));
        let env: Vec<&str> = lines.collect();
        assert!(
            env.iter().all(|l| l.starts_with("PATH=")
                || l.starts_with("PWD=")
                || l.starts_with("SHLVL=")
                || l.starts_with("_=")),
            "{env:?}"
        );
        assert!(
            env.contains(&"PATH=/usr/sbin:/usr/bin:/sbin:/bin"),
            "{env:?}"
        );
    }

    #[test]
    fn answers_that_do_not_follow_the_grammar_are_unavailable_and_relay_nothing() {
        let w128 = "a".repeat(128);
        let w129 = "a".repeat(129);
        let r64 = "a".repeat(64);
        let r65 = "a".repeat(65);
        let cases: Vec<String> = [
            // Nothing, or the wrong exit code for the first line.
            "exit 0".to_owned(),
            "exit 1".to_owned(),
            "echo ok; exit 1".to_owned(),
            "echo ok; exit 2".to_owned(),
            "echo 'refused bad_ticket'; exit 0".to_owned(),
            "echo 'refused bad_ticket'; exit 2".to_owned(),
            // The first line.
            "printf 'ok'".to_owned(),
            "echo 'ok please'".to_owned(),
            "echo 'refused'; exit 1".to_owned(),
            "echo 'refused '; exit 1".to_owned(),
            "echo 'refused Bad'; exit 1".to_owned(),
            "echo 'refused a b'; exit 1".to_owned(),
            "echo 'refused bad1'; exit 1".to_owned(),
            "echo 'refused /etc/shadow'; exit 1".to_owned(),
            format!("echo 'refused {r65}'; exit 1"),
            "echo 'sudo: a password is required'; exit 1".to_owned(),
            "echo ' ok'".to_owned(),
            "printf 'ok\\r\\n'".to_owned(),
            "printf 'ok\\n\\n'".to_owned(),
            "printf '\\nok\\n'".to_owned(),
            "printf 'ok\\0\\n'".to_owned(),
            "printf 'ok\\n\\377\\n'".to_owned(),
            // Lines after it.
            "printf 'ok\\nok\\n'".to_owned(),
            "printf 'ok\\nrefused x\\n'".to_owned(),
            "printf 'ok\\nsurprise\\n'".to_owned(),
            "printf 'ok\\nservice web running healthy'".to_owned(),
            "printf 'ok\\nservice web running healthy -'".to_owned(),
            "printf 'ok\\nservice web running healthy\\n'".to_owned(),
            "printf 'ok\\nservice web running healthy - extra\\n'".to_owned(),
            "printf 'ok\\nservice  web running healthy -\\n'".to_owned(),
            "printf 'ok\\nservice web running healthy x\\n'".to_owned(),
            "printf 'ok\\nservice web running healthy +1\\n'".to_owned(),
            "printf 'ok\\nservice web running healthy 1.5\\n'".to_owned(),
            "printf 'ok\\nservice web running healthy --\\n'".to_owned(),
            "printf 'ok\\nservice web running healthy 99999999999999999999\\n'".to_owned(),
            "printf 'ok\\nservice web/x running healthy -\\n'".to_owned(),
            "printf 'ok\\nservice web run?ning healthy -\\n'".to_owned(),
            "printf 'ok\\nservice ?? running healthy -\\n'".to_owned(),
            format!("printf 'ok\\nservice {w129} running healthy -\\n'"),
            "printf 'ok\\nremoved app\\n'".to_owned(),
            "printf 'ok\\nremoved app web db\\n'".to_owned(),
            "printf 'ok\\nremoved a/b web\\n'".to_owned(),
            format!("printf 'ok\\nremoved app {w129}\\n'"),
            "printf 'ok\\nremoved  app web\\n'".to_owned(),
            "printf 'ok\\nremoved app web \\n'".to_owned(),
            "printf 'ok\\n\\nremoved app web\\n'".to_owned(),
            "printf 'ok\\nremoved app web\\r\\n'".to_owned(),
            // A service after a refusal.
            "printf 'refused x\\nservice web running healthy -\\n'; exit 1".to_owned(),
            // Killed by a signal, after a good answer.
            "echo ok; kill -9 $$".to_owned(),
        ]
        .into_iter()
        .collect();
        for body in cases {
            let h = host_with_helper(&format!("cat >/dev/null; {body}"));
            let reply = run(&h, &up(&h));
            unavailable(&reply, &body);
        }
        // The same grammar, at its limits, is fine.
        for (body, text) in [
            (
                format!("printf 'ok\\nservice {w128} {w128} {w128} -\\nremoved {w128} {w128}\\n'"),
                format!("ok\nservice {w128} {w128} {w128} -\nremoved {w128} {w128}\n"),
            ),
            (
                format!("echo 'refused {r64}'; exit 1"),
                format!("refused {r64}\n"),
            ),
            (
                "printf 'ok\\nservice ? ? ? -1\\nservice a.b_c-D e f 0\\nservice a b c 137\\n'"
                    .to_owned(),
                "ok\nservice ? ? ? -1\nservice a.b_c-D e f 0\nservice a b c 137\n".to_owned(),
            ),
        ] {
            let h = host_with_helper(&format!("cat >/dev/null; {body}"));
            let reply = run(&h, &up(&h));
            assert_eq!(reply.stdout_text(), text, "{body}");
            assert!(reply.ok, "{body}");
        }
    }

    #[test]
    fn an_answer_of_the_largest_size_is_relayed_and_one_byte_more_is_not() {
        let max = super::super::compose::MAX_ANSWER;
        // `ok\n`, lines of 16 bytes, and one that makes up the rest.
        let lines = (max - 3) / 16 - 1;
        let rest = max - 3 - lines * 16;
        assert_eq!(rest, 16 + (max - 3) % 16);
        let tail = |extra: usize| {
            format!(
                "removed a {}",
                "b".repeat(rest - 1 - "removed a ".len() + extra)
            )
        };
        let body = |extra: usize| {
            format!(
                "cat >/dev/null; {{ echo ok; yes 'removed app web' | head -n {lines}; echo '{}'; }}",
                tail(extra)
            )
        };
        let h = host_with_helper(&body(0));
        let reply = run(&h, &up(&h));
        ended_ok(&reply);
        assert_eq!(reply.stdout.len(), max);
        let h = host_with_helper(&body(1));
        unavailable(&run(&h, &up(&h)), "one byte over");
    }

    #[test]
    fn a_helper_that_never_stops_talking_is_unavailable_and_ended() {
        let h = host_with_helper("cat >/dev/null; { echo ok; yes 'removed app web'; }");
        let reply = run(&h, &up(&h));
        unavailable(&reply, "endless");
    }

    #[test]
    fn a_helper_that_is_not_there_is_unavailable() {
        // No sudo at all.
        let h = host();
        unavailable(&run(&h, &up(&h)), "no sudo");
        // Sudo, and no helper: the stand-in cannot run it.
        let mut h = host();
        let dir = h._tmp.path().to_path_buf();
        h.cfg.sudo = script(&dir, "sudo", FAKE_SUDO);
        unavailable(&run(&h, &up(&h)), "no helper");
    }

    #[test]
    fn sudo_that_refuses_the_user_is_unavailable() {
        let mut h = host_with_helper("echo ok");
        let dir = h._tmp.path().to_path_buf();
        h.cfg.sudo = script(
            &dir,
            "sudo-no",
            "#!/bin/sh\necho 'ok' \necho 'sudo: a password is required' >&2\nexit 1\n",
        );
        unavailable(&run(&h, &up(&h)), "sudo refuses");
    }

    #[test]
    fn a_helper_that_does_not_answer_in_time_is_gone_when_the_wrapper_returns() {
        // It said something valid first: none of it is relayed.
        let h = host_with_helper(r#"echo $$ > "$d/started"; echo ok; exec sleep 60"#);
        let mut req = up(&h);
        req.timeout_ms = 500;
        let begun = Instant::now();
        let reply = run(&h, &req);
        assert!(begun.elapsed() < Duration::from_secs(10));
        unavailable(&reply, "timeout");
        assert!(!process_exists(pid_in(&h._tmp.path().join("started"))));
    }

    #[test]
    fn the_wrapper_waits_for_a_helper_that_is_slow_to_end() {
        let h = host_with_helper(
            r#"trap 'sleep 1; touch "$d/wound-up"; exit 0' TERM
echo $$ > "$d/started"
while :; do sleep 0.1; done"#,
        );
        let mut req = up(&h);
        req.timeout_ms = 500;
        let reply = run(&h, &req);
        unavailable(&reply, "slow end");
        assert!(h._tmp.path().join("wound-up").exists());
        assert!(!process_exists(pid_in(&h._tmp.path().join("started"))));
    }

    #[test]
    fn a_helper_that_never_reads_cannot_hold_the_wrapper_past_the_timeout() {
        let h = host_with_helper("exec sleep 60");
        let mut req = call(
            &h,
            "up",
            Some("app"),
            b"t",
            &vec![b'x'; crate::frame::MAX_COMPOSE_LIST],
        );
        req.timeout_ms = 500;
        let begun = Instant::now();
        let reply = run(&h, &req);
        assert!(begun.elapsed() < Duration::from_secs(10));
        unavailable(&reply, "never reads");
    }

    #[test]
    fn a_largest_list_is_fed_without_a_deadlock() {
        let h = host_with_helper("sleep 0.2; cat >/dev/null; echo ok");
        let req = call(
            &h,
            "up",
            Some("app"),
            &vec![b't'; crate::frame::MAX_COMPOSE_TICKET],
            &vec![b'x'; crate::frame::MAX_COMPOSE_LIST],
        );
        ended_ok(&run(&h, &req));
    }

    #[test]
    fn the_caller_going_away_does_not_end_the_helper_and_the_lock_is_kept_to_its_end() {
        let h = host_with_helper(
            r#"cat >/dev/null; echo $$ > "$d/started"
i=0
while [ ! -e "$d/release" ] && [ $i -lt 600 ]; do sleep 0.05; i=$((i+1)); done
touch "$d/finished"; echo ok"#,
        );
        let dir = h._tmp.path().to_path_buf();
        let (r, w) = sys::pipe().unwrap();
        let cfg = h.cfg.clone();
        let bytes = up(&h).encode().unwrap().to_vec();
        let server = std::thread::spawn(move || {
            let mut input = &bytes[..];
            let ok = serve(&cfg, &mut input, w.as_raw_fd(), launch_ok());
            (ok, Instant::now())
        });
        for _ in 0..200 {
            if dir.join("started").exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(dir.join("started").exists());
        // Ferrowarden goes away.
        drop(r);
        std::thread::sleep(Duration::from_millis(600));
        assert!(
            !server.is_finished(),
            "the wrapper must wait for the helper"
        );
        assert!(process_exists(pid_in(&dir.join("started"))));
        // Another run of the user finds the lock held.
        let mut second = h.sh("true");
        second.timeout_ms = 100;
        assert_eq!(run(&h, &second).refusal(), ReasonCode::TargetBusy);
        let released = Instant::now();
        fs::write(dir.join("release"), "").unwrap();
        let (ok, ended) = server.join().unwrap();
        assert!(dir.join("finished").exists());
        assert!(!ok, "there was nobody to tell");
        assert!(ended.duration_since(released) < Duration::from_secs(10));
    }

    #[test]
    fn a_reader_that_does_not_read_cannot_hold_the_wrapper_after_the_answer() {
        // An answer of well over what a pipe holds, and nobody reading it.
        let h =
            host_with_helper("cat >/dev/null; { echo ok; yes 'removed app web' | head -n 12000; }");
        let (r, w) = sys::pipe().unwrap();
        let cfg = h.cfg.clone();
        let bytes = up(&h).encode().unwrap().to_vec();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut input = &bytes[..];
            let _ = tx.send(serve(&cfg, &mut input, w.as_raw_fd(), launch_ok()));
        });
        // Bounded: a wrapper that waited for the reader would never end, and
        // the pipe is not read here.
        let ok = rx.recv_timeout(Duration::from_secs(10));
        drop(r);
        assert_eq!(ok, Ok(false), "the wrapper was held by its reader");
    }

    #[test]
    fn a_compose_request_gets_the_same_host_checks_as_a_run() {
        let mut h = host_with_helper(r#"touch "$d/started"; echo ok"#);
        let bogus = h._tmp.path().join("docker.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&bogus).unwrap();
        h.cfg.runtime_sockets = Some(vec![bogus]);
        h.cfg.runtime_timeout = Duration::from_millis(300);
        let write = run(&h, &h.sh("true"));
        assert!(!write.ok);
        let reason = write.refusal();
        assert_ne!(reason, ReasonCode::ComposeUnavailable);
        let message = refused_message(&write);
        let reply = run(&h, &up(&h));
        assert!(!reply.ok);
        assert_eq!(reply.refusal(), reason);
        assert_eq!(refused_message(&reply), message);
        // A status for a read target is judged as a read run is, which has
        // a stricter rule about runtimes: refused, and not started.
        let reply = run(&h, &status(&h));
        assert!(!reply.ok);
        assert_ne!(reply.refusal(), ReasonCode::ComposeUnavailable);
        let read = run(&h, &{
            let mut r = h.sh("true");
            r.kind = TargetKind::Read;
            r.reads = vec![b"/usr/bin/true".to_vec()];
            r
        });
        assert_eq!(reply.refusal(), read.refusal());
        assert_eq!(refused_message(&reply), refused_message(&read));
        assert!(!h._tmp.path().join("started").exists());
        // A recheck runs nothing of the run user and only takes containers
        // away: the same host does not keep it from the helper.
        let recheck = call(
            &h,
            COMPOSE_RECHECK,
            None,
            b"the-ticket",
            br#"{"protected":[]}"#,
        );
        let reply = run(&h, &recheck);
        ended_ok(&reply);
        assert!(h._tmp.path().join("started").exists());
    }

    #[test]
    fn a_change_for_a_read_target_is_refused_at_parse() {
        let h = host_with_helper("echo ok");
        let mut req = up(&h);
        req.kind = TargetKind::Read;
        assert!(req.encode().is_err());
    }

    #[test]
    fn a_name_or_action_that_is_not_one_never_reaches_the_helper() {
        let h = host_with_helper(r#"touch "$d/started"; cat >/dev/null; echo ok"#);
        for (action, project) in [
            ("up", Some("-p")),
            ("up", Some("a b")),
            ("up", Some("../x")),
            ("up", Some("")),
            ("up", None),
            ("logs", Some("app")),
            (COMPOSE_RECHECK, Some("app")),
        ] {
            // These cannot be sent, so they are handed to the wrapper as
            // the type holds them: it refuses them itself.
            let req = call(&h, action, project, b"t", b"{}");
            let c = req.compose.as_ref().unwrap();
            let out = super::super::compose::run(&h.cfg, c, Duration::from_secs(5));
            assert_eq!(out, super::super::compose::Outcome::Unavailable);
        }
        assert!(!h._tmp.path().join("started").exists());
    }

    #[test]
    fn the_wrapper_waits_as_long_as_the_helper_lives() {
        let helper = include_str!("../compose/run.rs");
        assert!(
            helper.contains(&format!(
                "pub(crate) const CALL_MAX_SECS: u64 = {HELPER_MAX_SECS};"
            )),
            "the helper's alarm and the wrapper's reasoning have drifted apart"
        );
        assert_eq!(
            Config::fixed().compose_helper,
            Path::new("/usr/local/sbin/ferrowarden-compose")
        );
        // The wait after SIGTERM is the installer's: SIGTERM ends the helper
        // at once, so it is only a bound.
        assert_eq!(
            Config::fixed().install_wait,
            super::super::install::END_WAIT
        );
    }

    #[test]
    fn the_helper_leaves_sigterm_at_its_default_and_unblocked() {
        let main = include_str!("../bin/ferrowarden-compose.rs");
        assert!(main.contains(
            "install::start::harden(\"ferrowarden-compose\", compose::run::CALL_MAX_SECS)"
        ));
        let start = include_str!("../install/start.rs");
        assert!(start.contains("super::arm_deadline(max_secs)?;"));
        let install = include_str!("../install/mod.rs");
        assert!(install.contains("for sig in [libc::SIGALRM, libc::SIGTERM]"));
        assert!(install.contains("libc::SIG_DFL"));
        assert!(install.contains("libc::SIG_UNBLOCK"));
    }

    #[test]
    fn the_reasons_the_helper_has_are_ones_the_wrapper_relays() {
        // Each reason of the helper's source, found as its constants are
        // written, is a word of `a-z` and `_` of at most 64: the wrapper's
        // grammar takes nothing else. (The helper's own test runs its real
        // answers through the wrapper's grammar.)
        let sources = [
            include_str!("../compose/mod.rs"),
            include_str!("../compose/docker.rs"),
            include_str!("../compose/hostfs.rs"),
            include_str!("../compose/policy.rs"),
        ];
        let mut found = 0;
        for text in sources {
            let mut in_reasons = false;
            for line in text.lines() {
                if line.contains("mod reason {") {
                    in_reasons = true;
                } else if in_reasons && line.starts_with('}') {
                    in_reasons = false;
                }
                let Some(at) = line.find(" = \"") else {
                    continue;
                };
                if !in_reasons {
                    continue;
                }
                let value = line[at + 4..].trim_end_matches(';').trim_end_matches('"');
                let answer = format!("refused {value}\n");
                assert_eq!(
                    super::super::answer::validate(answer.as_bytes(), Some(1)),
                    Some(false),
                    "{value}"
                );
                found += 1;
            }
        }
        assert!(found > 40, "{found}");
    }
}

/// A root runtime is refused with protected paths, and on a host with the
/// installer even without them; the run user's own rootless one never is by
/// this rule.
#[test]
fn a_root_runtime_is_refused_with_protected_paths_or_on_a_host_that_takes_writes() {
    use super::linux::root_runtime_refused;
    let cases = [
        (false, false, true, false),
        (true, false, true, true),
        (false, true, true, true),
        (true, true, true, true),
        (true, true, false, false),
        (false, true, false, false),
    ];
    for (i, (protected, writes, root, want)) in cases.into_iter().enumerate() {
        assert_eq!(
            root_runtime_refused(protected, writes, root),
            want,
            "case {i}"
        );
    }
}

mod root_read {
    use super::install::{pid_in, process_exists, refused_message, script, FAKE_SUDO};
    use super::*;
    use crate::frame::RootRead;

    const HASH: [u8; 48] = [0x0f; 48];

    /// A host whose `sudo` is the stand-in and whose read helper is `body`.
    /// The body finds the host's directory in `"$d"`, and `$ok` is the line
    /// that says the command runs.
    fn host_with_helper(body: &str) -> Host {
        let mut h = host();
        let dir = h._tmp.path().to_path_buf();
        h.cfg.sudo = script(&dir, "sudo", FAKE_SUDO);
        h.cfg.read_helper = script(
            &dir,
            "read-helper",
            &format!(
                "#!/bin/sh\nd=${{0%/*}}\nok='ok {}'\n{body}\n",
                "0f".repeat(48)
            ),
        );
        h
    }

    fn call(h: &Host, ticket: &[u8], list: &[u8]) -> Request {
        let mut req = h.request(&[]);
        req.argv = Vec::new();
        req.env = Vec::new();
        req.kind = TargetKind::Read;
        req.root_read = Some(RootRead {
            ticket: ticket.to_vec(),
            list: list.to_vec(),
        });
        req
    }

    fn read(h: &Host) -> Request {
        call(h, b"the-ticket", b"the-list")
    }

    fn hash_of(reply: &Reply) -> Option<[u8; 48]> {
        match &reply.last {
            ResponseFrame::End {
                definition_sha384, ..
            } => *definition_sha384,
            other => panic!("not an end frame: {other:?}"),
        }
    }

    fn unavailable(reply: &Reply, what: &str) {
        assert!(!reply.ok, "{what}");
        assert_eq!(reply.refusal(), ReasonCode::ReadUnavailable, "{what}");
        assert_eq!(
            refused_message(reply),
            super::super::MSG_READ_UNAVAILABLE,
            "{what}"
        );
        assert!(reply.stdout.is_empty() && reply.stderr.is_empty(), "{what}");
    }

    /// Serves `req` on a thread, with nobody reading the answer. Gives the
    /// reader's end and where the result will be.
    fn serve_unread(
        h: &Host,
        req: &Request,
    ) -> (std::os::fd::OwnedFd, std::sync::mpsc::Receiver<bool>) {
        let (r, w) = sys::pipe().unwrap();
        let cfg = h.cfg.clone();
        let bytes = req.encode().unwrap().to_vec();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut input = &bytes[..];
            let _ = tx.send(serve(&cfg, &mut input, w.as_raw_fd(), launch_ok()));
        });
        (r, rx)
    }

    #[test]
    fn the_output_and_the_status_are_the_commands() {
        let h = host_with_helper(
            r#"cat >/dev/null; echo "$ok"; printf 'one\ntwo'; echo oops >&2; exit 3"#,
        );
        let reply = run(&h, &read(&h));
        assert!(reply.ok);
        assert_eq!(reply.end(), (ExitStatus::Code(3), false, true));
        assert_eq!(reply.stdout_text(), "one\ntwo", "the line is not output");
        assert_eq!(reply.stderr, b"oops\n");
        assert_eq!(hash_of(&reply), Some(HASH));
        // No output at all is an answer too.
        let h = host_with_helper(r#"cat >/dev/null; echo "$ok""#);
        let reply = run(&h, &read(&h));
        assert_eq!(reply.end(), (ExitStatus::Code(0), false, true));
        assert!(reply.stdout.is_empty());
        assert_eq!(hash_of(&reply), Some(HASH));
    }

    #[test]
    fn the_helper_gets_the_ticket_and_the_list_and_no_argument() {
        let h = host_with_helper(
            r#"echo $# > "$d/args"; env > "$d/env"; cat > "$d/stdin"; echo "$ok""#,
        );
        let (ticket, list) = (vec![7u8; 5000], vec![b'l'; 300_000]);
        let reply = run(&h, &call(&h, &ticket, &list));
        ended_ok(&reply);
        let at = |name: &str| fs::read(h._tmp.path().join(name)).unwrap();
        assert_eq!(at("args"), b"0\n");
        let env = String::from_utf8(at("env")).unwrap();
        let known = ["PATH=", "PWD=", "SHLVL=", "_="];
        assert!(
            env.lines().all(|l| known.iter().any(|k| l.starts_with(k))),
            "{env}"
        );
        let mut want = (ticket.len() as u32).to_be_bytes().to_vec();
        want.extend_from_slice(&ticket);
        want.extend_from_slice(&(list.len() as u32).to_be_bytes());
        want.extend_from_slice(&list);
        assert_eq!(at("stdin"), want);
    }

    #[test]
    fn output_of_many_pipes_full_comes_whole_and_in_order() {
        let h = host_with_helper(
            r#"cat >/dev/null; echo "$ok"; seq 1 200000; seq 1 50000 >&2; echo last"#,
        );
        let reply = run(&h, &read(&h));
        ended_ok(&reply);
        let lines = |n: u32| (1..=n).map(|i| format!("{i}\n")).collect::<String>();
        assert!(reply.stdout_text() == lines(200_000) + "last\n");
        assert!(reply.stderr == lines(50_000).into_bytes());
    }

    #[test]
    fn a_refusal_gives_the_reason_and_nothing_else() {
        let h = host_with_helper(
            "cat >/dev/null; echo 'refused file_protected'; echo noise >&2; exit 1",
        );
        let reply = run(&h, &read(&h));
        assert!(!reply.ok);
        assert_eq!(reply.refusal(), ReasonCode::ReadRefused);
        assert_eq!(refused_message(&reply), "file_protected");
        assert!(reply.stdout.is_empty() && reply.stderr.is_empty());
    }

    #[test]
    fn nothing_is_relayed_of_what_is_not_the_helpers_answer() {
        for body in [
            "exit 1",
            "echo 'sudo: a password is required' >&2; exit 1",
            "echo 'Sorry, try again.'; exit 1",
            "echo ok; echo hidden",
            "echo 'ok 0f'; echo hidden",
            r#"echo "${ok}0"; echo hidden"#,
            r#"printf '%s' "$ok""#,
            r#"echo " $ok"; echo hidden"#,
            // A refusal exits with 1 and is all there is.
            "echo 'refused not_defined'",
            "echo 'refused not_defined'; exit 2",
            "echo 'refused not_defined'; echo hidden; exit 1",
            "echo 'refused Hidden'; exit 1",
            "echo 'refused a b'; exit 1",
            "printf 'refused not_defined'; exit 1",
            "head -c 100000 /dev/zero",
            "kill -9 $$",
        ] {
            let h = host_with_helper(&format!("cat >/dev/null; {body}"));
            unavailable(&run(&h, &read(&h)), body);
        }
    }

    #[test]
    fn a_helper_that_is_not_there_is_unavailable() {
        let h = host();
        unavailable(&run(&h, &read(&h)), "no sudo");
        let mut h = host();
        let dir = h._tmp.path().to_path_buf();
        h.cfg.sudo = script(&dir, "sudo", FAKE_SUDO);
        unavailable(&run(&h, &read(&h)), "no helper");
    }

    #[test]
    fn time_up_before_the_line_is_unavailable_and_after_it_a_timeout() {
        for (body, started) in [
            (r#"echo $$ > "$d/pid"; exec sleep 60"#, false),
            (
                r#"echo $$ > "$d/pid"; echo "$ok"; echo part; exec sleep 60"#,
                true,
            ),
        ] {
            let h = host_with_helper(body);
            let mut req = read(&h);
            req.timeout_ms = 700;
            let begun = Instant::now();
            let reply = run(&h, &req);
            assert!(begun.elapsed() < Duration::from_secs(10));
            if started {
                let (_, timed_out, clean) = reply.end();
                assert!(timed_out && clean);
                assert_eq!(reply.stdout_text(), "part\n");
            } else {
                unavailable(&reply, body);
            }
            assert!(!process_exists(pid_in(&h._tmp.path().join("pid"))));
        }
    }

    /// The helper has a time limit of its own, shorter than most calls'. It
    /// ends by a signal then, and `sudo` by the same one.
    #[test]
    fn output_the_helper_cut_short_is_that_of_a_run_out_of_time() {
        for (last, cut) in [("kill -ALRM $$", true), ("exit 142", false)] {
            let mut h =
                host_with_helper(&format!(r#"cat >/dev/null; echo "$ok"; echo part; {last}"#));
            let dir = h._tmp.path().to_path_buf();
            h.cfg.sudo = script(&dir, "sudo", "#!/bin/sh\nshift\nexec \"$@\"\n");
            let reply = run(&h, &read(&h));
            assert_eq!(reply.stdout_text(), "part\n");
            let (exit, timed_out, clean) = reply.end();
            assert_eq!((timed_out, clean), (cut, true), "{last}");
            if !cut {
                assert_eq!(exit, ExitStatus::Code(142));
            }
        }
    }

    #[test]
    fn output_past_the_ceiling_ends_the_helper() {
        let mut h = host_with_helper(r#"cat >/dev/null; echo $$ > "$d/pid"; echo "$ok"; exec yes"#);
        h.cfg.output_ceiling = 100_000;
        let begun = Instant::now();
        let reply = run(&h, &read(&h));
        assert!(begun.elapsed() < Duration::from_secs(10));
        assert_eq!(reply.stdout.len(), 100_001, "one byte more, as for a run");
        assert!(!reply.end().1, "its time was not up");
        assert!(!process_exists(pid_in(&h._tmp.path().join("pid"))));
    }

    #[test]
    fn a_caller_that_goes_away_ends_the_helper() {
        for line in ["", r#"echo "$ok"; "#] {
            let h = host_with_helper(&format!(
                r#"cat >/dev/null; {line}echo $$ > "$d/pid.new"; mv "$d/pid.new" "$d/pid"; exec sleep 60"#
            ));
            let pid_file = h._tmp.path().join("pid");
            let req = read(&h);
            let (reader, done) = serve_unread(&h, &req);
            let until = Instant::now() + Duration::from_secs(10);
            while !pid_file.exists() && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(20));
            }
            let pid = pid_in(&pid_file);
            drop(reader);
            let ok = done.recv_timeout(Duration::from_secs(10));
            assert_eq!(ok, Ok(false), "{line}");
            assert!(!process_exists(pid), "{line}");
        }
    }

    #[test]
    fn a_reader_that_does_not_read_cannot_hold_the_wrapper() {
        let h = host_with_helper(r#"cat >/dev/null; echo "$ok"; exec yes"#);
        let mut req = read(&h);
        req.timeout_ms = 500;
        let (reader, done) = serve_unread(&h, &req);
        let ok = done.recv_timeout(Duration::from_secs(10));
        drop(reader);
        assert_eq!(ok, Ok(false), "the wrapper was held by its reader");
    }

    #[test]
    fn a_helper_that_never_reads_cannot_hold_the_wrapper() {
        let h = host_with_helper("exec sleep 60");
        let mut req = call(&h, b"t", &vec![b'x'; crate::frame::MAX_READ_LIST]);
        req.timeout_ms = 500;
        let begun = Instant::now();
        unavailable(&run(&h, &req), "never reads");
        assert!(begun.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn a_root_read_gets_the_same_host_checks_as_a_read() {
        let mut h = host_with_helper(r#"touch "$d/started"; echo "$ok""#);
        let bogus = h._tmp.path().join("docker.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&bogus).unwrap();
        h.cfg.runtime_sockets = Some(vec![bogus]);
        h.cfg.runtime_timeout = Duration::from_millis(300);
        let mut plain = h.sh("true");
        plain.kind = TargetKind::Read;
        plain.reads = vec![b"/usr/bin/true".to_vec()];
        let (want, got) = (run(&h, &plain), run(&h, &read(&h)));
        assert!(!want.ok && !got.ok);
        assert_eq!(got.refusal(), want.refusal());
        assert_eq!(refused_message(&got), refused_message(&want));
        assert!(!h._tmp.path().join("started").exists());
    }

    /// A line without an end is given up at its length, not at the time limit:
    /// the wrapper does not keep what it is sent.
    #[test]
    fn a_line_that_never_ends_is_given_up_at_once() {
        let h = host_with_helper(r#"cat >/dev/null; echo $$ > "$d/pid"; exec cat /dev/zero"#);
        let mut req = read(&h);
        req.timeout_ms = 20_000;
        let begun = Instant::now();
        unavailable(&run(&h, &req), "no end of the line");
        assert!(begun.elapsed() < Duration::from_secs(10));
        assert!(!process_exists(pid_in(&h._tmp.path().join("pid"))));
    }

    #[test]
    fn the_helper_is_the_installed_one_and_ends_on_sigterm() {
        assert_eq!(
            Config::fixed().read_helper,
            Path::new("/usr/local/sbin/ferrowarden-read")
        );
        // As for the Compose helper: `harden` calls `arm_deadline`, which
        // sets SIGTERM to its default and unblocks it.
        let main = include_str!("../bin/ferrowarden-read.rs");
        assert!(main.contains("install::start::harden(\"ferrowarden-read\", run::CALL_MAX_SECS)"));
    }
}
