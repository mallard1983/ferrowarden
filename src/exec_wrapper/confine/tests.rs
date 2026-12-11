//! Real Landlock: a forked child applies the ruleset and tries things, and
//! says what happened through its exit status (0, or the errno of the call
//! that failed). Everything the child runs is a raw libc call on memory made
//! before the fork, because the tests' process has other threads.
//!
//! A kernel without the rights a test needs skips that test (it says so).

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

fn skip(what: &str) -> bool {
    let a = abi();
    if a < 4 {
        eprintln!("skipped: {what} needs Landlock ABI 4, this kernel has {a}");
        return true;
    }
    false
}

#[test]
fn the_abi_is_a_small_number_or_nothing() {
    // 0 where Landlock is off; the versions so far run to 7.
    assert!(abi() < 64);
}

#[test]
fn a_kernel_below_the_needed_abi_is_unavailable_and_the_rest_is_not() {
    let (_tmp, run) = private();
    let a = abi();
    // The kernel decision first: below ABI 3 nothing is built, and a
    // no-connect run needs ABI 4.
    let plain = read_run(&run, false);
    let no_connect = read_run(&run, true);
    if a < 3 {
        assert_eq!(plain.err(), Some(Unavailable::Kernel));
    } else {
        // The private directory is in a small directory of `/tmp`, so
        // building the ruleset is not what fails here.
        assert!(plain.is_ok(), "ABI {a}: {:?}", plain.err());
    }
    if a < 4 {
        assert_eq!(no_connect.err(), Some(Unavailable::Kernel));
    } else {
        assert!(no_connect.is_ok(), "ABI {a}: {:?}", no_connect.err());
    }
}

#[test]
fn writing_outside_the_private_directory_is_denied_and_inside_it_works() {
    if skip("a read run") {
        return;
    }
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
    if skip("a read run") {
        return;
    }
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
    if skip("a read run") {
        return;
    }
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
    if skip("a read run") {
        return;
    }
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
    if skip("a read run") {
        return;
    }
    let (_tmp, run) = private();
    let null = cs("/dev/null");
    let rs = read_run(&run, false).unwrap();
    assert_eq!(confined(&rs, || write_open(&null)), 0);
}

#[test]
fn no_connect_denies_a_tcp_connection_and_without_it_the_connection_works() {
    if skip("no_connect") {
        return;
    }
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
    if skip("a read run") {
        return;
    }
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
    if skip("a read run") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    assert_eq!(
        read_run(&tmp.path().join("nothing"), false).err(),
        Some(Unavailable::Incomplete)
    );
}
