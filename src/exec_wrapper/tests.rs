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
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use super::linux::{check_request, identity_refusal, resolve_program, serve, Config, FIXED_PATH};
use super::sys;
use crate::frame::{
    EnvVar, ExitStatus, ReasonCode, Request, ResponseFrame, ResponseReader, DEFAULT_OUTPUT_CEILING,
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
        output_ceiling: DEFAULT_OUTPUT_CEILING,
        sweep_scope: Some(scope.clone().into_bytes()),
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

fn exchange(cfg: &Config, bytes: Vec<u8>) -> Reply {
    let (r, w) = sys::pipe().unwrap();
    let cfg = cfg.clone();
    let server = std::thread::spawn(move || {
        let mut input = &bytes[..];
        let ok = serve(&cfg, &mut input, w.as_raw_fd());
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

#[test]
fn a_timeout_ends_the_whole_process_group() {
    let h = host();
    // The shell and both sleeps are one group; none may outlive the run.
    let mut r = h.sh("sleep 100 & sleep 100");
    r.timeout_ms = 500;
    let started = Instant::now();
    let reply = run(&h, &r);
    let (exit, timed_out, clean) = reply.end();
    assert!(timed_out && clean && reply.ok);
    assert_eq!(exit, ExitStatus::Signal(15));
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(h.live_processes(), 0);
}

#[test]
fn a_program_that_ignores_sigterm_is_killed_after_the_grace() {
    let h = host();
    let mut r = h.sh("trap '' TERM; sleep 100 & wait");
    r.timeout_ms = 400;
    let started = Instant::now();
    let reply = run(&h, &r);
    let (exit, timed_out, clean) = reply.end();
    assert!(timed_out && clean);
    assert_eq!(exit, ExitStatus::Signal(9));
    // The limit, then the grace (300 ms here), and not much more.
    assert!(started.elapsed() >= Duration::from_millis(700));
    assert!(started.elapsed() < Duration::from_secs(5));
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

/// A `/proc` of one made-up process of this user that no signal removes (pid
/// 1, which a user other than root cannot signal), so that a sweep cannot
/// succeed. `None` when this process could signal pid 1 after all.
fn proc_that_cannot_be_killed(h: &mut Host) -> Option<()> {
    // SAFETY: signal 0 only checks whether a signal could be sent.
    if unsafe { libc::kill(1, 0) } == 0 {
        eprintln!("skipped: this user can signal pid 1");
        return None;
    }
    let root = h._tmp.path().join("proc");
    fs::create_dir_all(root.join("1")).unwrap();
    let u = uid();
    fs::write(
        root.join("1/status"),
        format!("Name:\tstuck\nState:\tS (sleeping)\nPPid:\t0\nUid:\t{u}\t{u}\t{u}\t{u}\n"),
    )
    .unwrap();
    h.cfg.proc_root = root;
    h.cfg.sweep_scope = None;
    Some(())
}

#[test]
fn a_leftover_that_cannot_be_killed_is_reported_and_marks_the_user_unsettled() {
    let mut h = host();
    if proc_that_cannot_be_killed(&mut h).is_none() {
        return;
    }
    let reply = run(&h, &h.request(&["true"]));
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
        serve(&cfg, &mut input, w.as_raw_fd());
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

#[test]
fn a_closed_channel_ends_the_run() {
    let h = host();
    let (r, w) = sys::pipe().unwrap();
    let cfg = h.cfg.clone();
    let bytes = run_bytes(&h, &["sleep", "100"]);
    let server = std::thread::spawn(move || {
        let mut input = &bytes[..];
        let started = Instant::now();
        let ok = serve(&cfg, &mut input, w.as_raw_fd());
        (ok, started.elapsed())
    });
    // Ferrowarden goes away without reading anything.
    std::thread::sleep(Duration::from_millis(400));
    assert_eq!(h.live_processes(), 1, "the run should be going");
    drop(r);
    let (ok, took) = server.join().unwrap();
    assert!(!ok, "there was nobody to tell");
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
        serve(&cfg, &mut input, w.as_raw_fd())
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
    let lock_path = h.cfg.state_dir.join(uid().to_string()).join("lock");
    let held = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&lock_path)
        .unwrap();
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

    // A lock file that is a link is not followed.
    let h = host();
    let own = h.cfg.state_dir.join(uid().to_string());
    std::os::unix::fs::symlink("/etc/hostname", own.join("lock")).unwrap();
    assert_eq!(ok(&h).refusal(), ReasonCode::HostNotPrepared);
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
