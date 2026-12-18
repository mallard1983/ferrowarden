//! Real Landlock: a forked child applies the ruleset and tries things, and
//! says what happened through its exit status (0, or the errno of the call
//! that failed). Everything the child runs is a raw libc call on memory made
//! before the fork, because the tests' process has other threads.
//!
//! The tests need what the wrapper needs: Landlock ABI 6 (Linux 6.12). On an
//! older kernel `the_kernel_gives_what_every_run_needs` says so, and the
//! tests that build a ruleset fail with it.

use std::ffi::CString;
use std::fs;
use std::net::TcpListener;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use super::*;

fn c(path: &Path) -> CString {
    CString::new(path.as_os_str().as_bytes()).unwrap()
}

fn cs(s: &str) -> CString {
    CString::new(s).unwrap()
}

/// A private directory (`<tmp>/run`) in a directory of its own, made in
/// `/tmp` and not where `$TMPDIR` points, so the directories above it are
/// few and a ruleset can be built for it on any host.
fn private() -> (tempfile::TempDir, std::path::PathBuf) {
    let tmp = tempfile::tempdir_in("/tmp").unwrap();
    let run = tmp.path().join("run");
    fs::create_dir(&run).unwrap();
    (tmp, run)
}

/// Forks, applies `ruleset` in the child, runs `body` there and exits with
/// what it returns. The parent gives the child's exit status. `body` makes
/// only libc calls.
fn confined(ruleset: &Ruleset, body: impl FnOnce() -> i32) -> i32 {
    // SAFETY: fork. The child makes only libc calls on memory made before
    // (see the module comment) and ends with _exit.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        // SAFETY: the child, with one system call.
        unsafe {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1 as libc::c_ulong, 0, 0, 0) != 0
                || !ruleset.apply_in_child()
            {
                libc::_exit(200);
            }
            libc::_exit(body());
        }
    }
    let mut status = 0;
    // SAFETY: waits for our own child.
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    assert!(libc::WIFEXITED(status), "the child was killed");
    libc::WEXITSTATUS(status)
}

fn errno() -> i32 {
    // SAFETY: reads this thread's errno.
    unsafe { *libc::__errno_location() }
}

/// 0 when the file was opened for writing (created if need be), else the errno.
fn write_open(path: &CString) -> i32 {
    // SAFETY: open on a valid C string.
    let fd = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC,
            0o600,
        )
    };
    if fd < 0 {
        return errno();
    }
    // SAFETY: closes the descriptor just opened.
    unsafe { libc::close(fd) };
    0
}

/// 0 when the program ran and exited with 0, else the errno of the `execve`.
fn exec(path: &CString) -> i32 {
    let argv = [path.as_ptr(), std::ptr::null()];
    let envp = [std::ptr::null()];
    // SAFETY: execve with a C string and NULL-terminated arrays.
    unsafe { libc::execve(path.as_ptr(), argv.as_ptr(), envp.as_ptr()) };
    errno()
}

/// 0 when connected, else the errno.
fn connect_to(port: u16) -> i32 {
    // SAFETY: a socket, made and closed here.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return errno();
    }
    // SAFETY: a zeroed sockaddr_in is a valid starting value.
    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    addr.sin_family = libc::AF_INET as libc::sa_family_t;
    addr.sin_port = port.to_be();
    addr.sin_addr.s_addr = u32::from_ne_bytes([127, 0, 0, 1]);
    // SAFETY: connect with a valid address and its size.
    let rc = unsafe {
        libc::connect(
            fd,
            (&addr as *const libc::sockaddr_in).cast(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    let e = if rc == 0 { 0 } else { errno() };
    // SAFETY: closes the socket just made.
    unsafe { libc::close(fd) };
    e
}

/// 0 when `sig` was sent to `pid`, else the errno.
fn signal(pid: libc::pid_t, sig: libc::c_int) -> i32 {
    // SAFETY: one kill(2).
    if unsafe { libc::kill(pid, sig) } == 0 {
        0
    } else {
        errno()
    }
}

/// In a confined child: forks a grandchild that waits, kills it, and gives
/// 0 when the kill worked and the grandchild died of it, else the errno or
/// 255. Only libc calls.
fn kill_own_child() -> i32 {
    // SAFETY: fork; the grandchild only pauses until it is killed.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return errno();
    }
    if pid == 0 {
        loop {
            // SAFETY: waits for a signal.
            unsafe { libc::pause() };
        }
    }
    let sent = signal(pid, libc::SIGKILL);
    let mut status = 0;
    // SAFETY: waits for our own child.
    unsafe { libc::waitpid(pid, &mut status, 0) };
    if sent != 0 {
        return sent;
    }
    if libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGKILL {
        0
    } else {
        255
    }
}

/// A process outside every run (the tests' own child), standing in for the
/// wrapper, `sshd` and the `ssh-agent`, and the leader of a process group of
/// its own. Killed when dropped.
struct Outsider(std::process::Child);

impl Outsider {
    fn start() -> Self {
        use std::os::unix::process::CommandExt;
        Self(
            std::process::Command::new("sleep")
                .arg("60")
                .process_group(0)
                .spawn()
                .unwrap(),
        )
    }

    fn pid(&self) -> libc::pid_t {
        self.0.id() as libc::pid_t
    }

    fn alive(&mut self) -> bool {
        self.0.try_wait().unwrap().is_none()
    }
}

impl Drop for Outsider {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn the_abi_is_a_small_number_or_nothing() {
    // 0 where Landlock is off; the versions so far run to 7.
    assert!(abi() < 64);
}

#[test]
fn the_kernel_gives_what_every_run_needs() {
    // Not a property of the code: of the machine running the tests. The
    // wrapper runs nothing below ABI 6, and neither can most of its tests.
    let a = abi();
    assert!(
        a >= ABI_MIN,
        "this kernel has Landlock ABI {a}; ferrowarden-exec and its tests need {ABI_MIN} (Linux 6.12, Landlock enabled)"
    );
}

#[test]
fn a_kernel_below_the_needed_abi_is_unavailable_and_the_rest_is_not() {
    let (_tmp, run) = private();
    let a = abi();
    // Below ABI 6 nothing is built, for either kind of run.
    let built = [
        read_run(&run, false).err(),
        read_run(&run, true).err(),
        write_run().err(),
    ];
    for err in built {
        if a < ABI_MIN {
            assert_eq!(err, Some(Unavailable::Kernel));
        } else {
            // The private directory is in a small directory of `/tmp`, so
            // building the ruleset is not what fails here.
            assert_eq!(err, None, "ABI {a}");
        }
    }
}

#[test]
fn no_run_can_signal_a_process_outside_it_and_each_can_signal_its_own() {
    // The heart of #145: the program cannot stop or kill its wrapper or the
    // `sshd` session, whichever kind of run it is.
    let (_tmp, run) = private();
    for (kind, rs) in [
        ("read", read_run(&run, false).unwrap()),
        ("write", write_run().unwrap()),
    ] {
        let mut outside = Outsider::start();
        let pid = outside.pid();
        for sig in [libc::SIGSTOP, libc::SIGKILL, libc::SIGTERM, 0] {
            assert_eq!(
                confined(&rs, || signal(pid, sig)),
                libc::EPERM,
                "a {kind} run sent signal {sig} outside"
            );
        }
        // A whole process group is no way round it either (the outsider
        // leads a group that has only processes outside the run): the kernel
        // sends to none of them.
        assert_eq!(
            confined(&rs, || signal(-pid, libc::SIGKILL)),
            libc::EPERM,
            "a {kind} run signalled a group outside"
        );
        assert!(outside.alive(), "a {kind} run ended a process outside");
        assert_eq!(
            confined(&rs, kill_own_child),
            0,
            "a {kind} run could not end its own child"
        );
    }
}

#[test]
fn a_write_run_restricts_no_file_and_no_connection() {
    let (tmp, _run) = private();
    let outside = tmp.path().join("outside");
    let path = c(&outside);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let rs = write_run().unwrap();
    assert_eq!(confined(&rs, || write_open(&path)), 0);
    assert!(outside.exists());
    assert_eq!(confined(&rs, || connect_to(port)), 0);
}

#[test]
fn writing_outside_the_private_directory_is_denied_and_inside_it_works() {
    let (tmp, run) = private();
    let outside = c(&tmp.path().join("outside"));
    let inside = c(&run.join("inside"));
    let rs = read_run(&run, false).unwrap();
    assert_eq!(confined(&rs, || write_open(&outside)), libc::EACCES);
    assert!(!tmp.path().join("outside").exists());
    assert_eq!(confined(&rs, || write_open(&inside)), 0);
    assert!(run.join("inside").exists());
}

#[test]
fn the_other_ways_to_change_a_file_outside_are_denied_too() {
    let (tmp, run) = private();
    let existing = tmp.path().join("existing");
    fs::write(&existing, "x").unwrap();
    let (e, newdir, link, moved) = (
        c(&existing),
        c(&tmp.path().join("newdir")),
        c(&tmp.path().join("link")),
        c(&tmp.path().join("moved")),
    );
    let rs = read_run(&run, false).unwrap();
    // SAFETY (all four): single libc calls on valid C strings.
    let denied = |f: &dyn Fn() -> libc::c_int| {
        if f() == 0 {
            0
        } else {
            errno()
        }
    };
    assert_eq!(
        confined(&rs, || denied(&|| unsafe { libc::unlink(e.as_ptr()) })),
        libc::EACCES
    );
    assert_eq!(
        confined(&rs, || denied(&|| unsafe {
            libc::mkdir(newdir.as_ptr(), 0o700)
        })),
        libc::EACCES
    );
    assert_eq!(
        confined(&rs, || denied(&|| unsafe {
            libc::symlink(e.as_ptr(), link.as_ptr())
        })),
        libc::EACCES
    );
    assert_eq!(
        confined(&rs, || denied(&|| unsafe {
            libc::rename(e.as_ptr(), moved.as_ptr())
        })),
        libc::EACCES
    );
    assert_eq!(
        confined(&rs, || denied(&|| unsafe { libc::truncate(e.as_ptr(), 0) })),
        libc::EACCES
    );
    assert_eq!(fs::read(&existing).unwrap(), b"x");
}

#[test]
fn reading_stays_unrestricted() {
    let (tmp, run) = private();
    let file = tmp.path().join("readable");
    fs::write(&file, "x").unwrap();
    let path = c(&file);
    let rs = read_run(&run, false).unwrap();
    let code = confined(&rs, || {
        // SAFETY: open and close on a valid C string.
        let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY) };
        if fd < 0 {
            return errno();
        }
        unsafe { libc::close(fd) };
        0
    });
    assert_eq!(code, 0);
}

#[test]
fn a_program_in_the_private_directory_cannot_be_executed_and_a_system_one_can() {
    let (_tmp, run) = private();
    let copy = run.join("true");
    fs::copy("/bin/true", &copy).unwrap();
    fs::set_permissions(&copy, fs::Permissions::from_mode(0o755)).unwrap();
    let (copy, system) = (c(&copy), cs("/bin/true"));
    // Without the confinement the copy runs, so the denial is the ruleset's.
    // A host that will not run it (a `noexec` mount) cannot show that.
    // SAFETY: fork and wait for a child that only execs.
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        unsafe { libc::_exit(exec(&copy)) };
    }
    let mut status = 0;
    // SAFETY: waits for our own child.
    unsafe { libc::waitpid(pid, &mut status, 0) };
    let control = libc::WEXITSTATUS(status);
    if control != 0 {
        eprintln!(
            "skipped: the copy does not run unconfined here (errno {control}), e.g. a noexec mount"
        );
        return;
    }

    let rs = read_run(&run, false).unwrap();
    assert_eq!(confined(&rs, || exec(&copy)), libc::EACCES);
    assert_eq!(confined(&rs, || exec(&system)), 0);
}

#[test]
fn dev_null_can_be_written() {
    let (_tmp, run) = private();
    let null = cs("/dev/null");
    let rs = read_run(&run, false).unwrap();
    assert_eq!(confined(&rs, || write_open(&null)), 0);
}

/// The errno of a terminal `ioctl` on a device opened now (`ENOTTY` when the
/// kernel lets the call through to a device that is no terminal), or the errno
/// of the open.
fn device_ioctl(path: &CString) -> i32 {
    // SAFETY: open on a valid C string.
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return errno();
    }
    // SAFETY: TCGETS with a buffer large enough for a `termios`.
    let mut t = std::mem::MaybeUninit::<libc::termios>::zeroed();
    let rc = unsafe { libc::ioctl(fd, libc::TCGETS, t.as_mut_ptr()) };
    let e = if rc == 0 { 0 } else { errno() };
    // SAFETY: closes the descriptor just opened.
    unsafe { libc::close(fd) };
    e
}

#[test]
fn a_device_opened_by_a_read_run_takes_no_ioctl_but_dev_null_does() {
    let (_tmp, run) = private();
    let zero = cs("/dev/zero");
    let null = cs("/dev/null");
    // Without the ruleset the call reaches the device, which is no terminal.
    assert_eq!(device_ioctl(&zero), libc::ENOTTY);
    let rs = read_run(&run, false).unwrap();
    assert_eq!(confined(&rs, || device_ioctl(&zero)), libc::EACCES);
    assert_eq!(confined(&rs, || device_ioctl(&null)), libc::ENOTTY);
}

#[test]
fn no_connect_denies_a_tcp_connection_and_without_it_the_connection_works() {
    let (_tmp, run) = private();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let denying = read_run(&run, true).unwrap();
    let allowing = read_run(&run, false).unwrap();
    assert_eq!(confined(&denying, || connect_to(port)), libc::EACCES);
    assert_eq!(confined(&allowing, || connect_to(port)), 0);
}

#[test]
fn a_directory_with_too_many_entries_on_the_way_is_incomplete() {
    let tmp = tempfile::tempdir().unwrap();
    for i in 0..=MAX_EXEC_ROOTS {
        fs::write(tmp.path().join(format!("f{i}")), "").unwrap();
    }
    let run = tmp.path().join("run");
    fs::create_dir(&run).unwrap();
    assert_eq!(read_run(&run, false).err(), Some(Unavailable::Incomplete));
}

#[test]
fn a_private_directory_that_is_not_there_is_incomplete() {
    let tmp = tempfile::tempdir().unwrap();
    assert_eq!(
        read_run(&tmp.path().join("nothing"), false).err(),
        Some(Unavailable::Incomplete)
    );
}
