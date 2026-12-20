//! The view a command runs in, and the command in it.
//!
//! [`enter_namespaces`] gives the helper a copy of the host's mounts, so the
//! checks and the view work on mounts that nothing changes meanwhile. [`View`]
//! is a file system in memory, on which every file that passed its check is
//! mounted by itself. [`run`] starts the command as the first process of a new
//! process namespace, with that file system as its root and every other layer
//! around it, and hands its output on.
//!
//! Each layer is on before the command starts. If one cannot be made, the
//! command does not start.

use std::collections::BTreeMap;
use std::ffi::{CStr, CString, OsStr};
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::files::{Show, LIB_DIRS};
use super::{reason, refuse, seccomp, sys, Layer, Layers, Refusal};
use crate::install::fsx::{self, errno, fstat};
use crate::landlock::{Access, Domain};
use crate::mountinfo::at_or_under;

/// The longest a command runs. `write-file` waits for it: the helper holds
/// the protected-file lock until the command has ended.
pub(crate) const COMMAND_TIME: Duration = Duration::from_secs(60);

/// The environment of every command.
const ENVIRONMENT: &[&CStr] = &[c"LANG=C.UTF-8", c"PATH=/usr/bin:/bin"];

/// `CAP_DAC_OVERRIDE`: to read what is another user's.
const CAP_DAC_OVERRIDE: u32 = 1;

fn failed<E>(_: E) -> Refusal {
    Refusal(reason::VIEW_FAILED)
}

fn rc(rc: libc::c_int) -> Result<(), i32> {
    if rc == 0 {
        Ok(())
    } else {
        Err(errno())
    }
}

/// `mount(2)`; a `None` is a null pointer.
fn mount(
    source: Option<&CStr>,
    target: &CStr,
    kind: Option<&CStr>,
    flags: libc::c_ulong,
    data: Option<&CStr>,
) -> Result<(), i32> {
    let ptr = |s: Option<&CStr>| s.map_or(std::ptr::null(), CStr::as_ptr);
    // SAFETY: every pointer is null or a NUL-terminated string that outlives
    // the call.
    rc(unsafe {
        libc::mount(
            ptr(source),
            target.as_ptr(),
            ptr(kind),
            flags,
            ptr(data).cast(),
        )
    })
}

/// Gives the process mounts of its own, which no change on the host reaches
/// and which reach no one, and its children the other namespaces.
pub(crate) fn enter_namespaces(layers: &Layers) -> Result<(), Refusal> {
    let mut flags = libc::CLONE_NEWNS | libc::CLONE_NEWUTS;
    for (layer, flag) in [
        (Layer::Pid, libc::CLONE_NEWPID),
        (Layer::Net, libc::CLONE_NEWNET),
        (Layer::Ipc, libc::CLONE_NEWIPC),
    ] {
        if layers.on(layer) {
            flags |= flag;
        }
    }
    // SAFETY: a plain call with integers.
    rc(unsafe { libc::unshare(flags) }).map_err(failed)?;
    mount(None, c"/", None, libc::MS_REC | libc::MS_PRIVATE, None).map_err(failed)
}

/// The root of the view, being filled.
pub(crate) struct View<'a> {
    base: PathBuf,
    /// The same, open.
    root: OwnedFd,
    /// What is in it, for Landlock: the second boundary has its own list.
    shown: BTreeMap<String, Access>,
    layers: &'a Layers,
}

impl<'a> View<'a> {
    /// An empty one, mounted at `base`, a directory of root's alone.
    pub(crate) fn new(base: &Path, layers: &'a Layers) -> Result<Self, Refusal> {
        let at = CString::new(base.as_os_str().as_bytes()).map_err(failed)?;
        mount(
            Some(c"ferrowarden-read"),
            &at,
            Some(c"tmpfs"),
            libc::MS_NOSUID | libc::MS_NODEV,
            Some(c"mode=0755,size=16m,nr_inodes=1000000"),
        )
        .map_err(failed)?;
        let flags = libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW;
        let root = fsx::openat(libc::AT_FDCWD, base.as_os_str(), flags, 0).map_err(failed)?;
        let mut view = Self {
            base: base.to_owned(),
            root,
            shown: BTreeMap::new(),
            layers,
        };
        view.dir("/proc")?;
        view.null()?;
        Ok(view)
    }

    /// The directory `path` of the view, made with those above it if it is not
    /// there. It is looked up from the view's root without leaving it and
    /// without following a link: one that was made in the view, and leads to
    /// a place of the host, takes nothing there.
    fn make_dir(&self, path: &Path) -> Result<OwnedFd, i32> {
        let flags = libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW;
        let resolve = sys::RESOLVE_BENEATH | sys::RESOLVE_NO_SYMLINKS;
        let open =
            |dir: &OwnedFd, name: &OsStr| sys::openat2(dir.as_raw_fd(), name, flags, resolve);
        let path = path.strip_prefix("/").map_err(|_| libc::EINVAL)?;
        let mut at = open(&self.root, OsStr::new("."))?;
        if path.as_os_str().is_empty() {
            return Ok(at);
        }
        match open(&self.root, path.as_os_str()) {
            Err(libc::ENOENT) => {}
            found => return found,
        }
        for name in path {
            let c = CString::new(name.as_bytes()).map_err(|_| libc::EINVAL)?;
            // SAFETY: `c` is a NUL-terminated string that outlives the call.
            match rc(unsafe { libc::mkdirat(at.as_raw_fd(), c.as_ptr(), 0o755) }) {
                Ok(()) | Err(libc::EEXIST) => {}
                Err(e) => return Err(e),
            }
            at = open(&at, name)?;
        }
        Ok(at)
    }

    /// The directory `path` goes in, and its name there.
    fn place<'p>(&self, path: &'p str) -> Result<(OwnedFd, &'p OsStr), Refusal> {
        let path = Path::new(path);
        let (parent, name) = path
            .parent()
            .zip(path.file_name())
            .ok_or(Refusal(reason::VIEW_FAILED))?;
        Ok((self.make_dir(parent).map_err(failed)?, name))
    }

    /// An empty file to mount `fd` on. `false` when the path is there already.
    fn bind(&self, path: &str, fd: &OwnedFd, attrs: u64) -> Result<bool, Refusal> {
        let (dir, name) = self.place(path)?;
        // data-inventory: read-helper-view
        match make_mount_point(&dir, name) {
            Ok(()) => {}
            Err(libc::EEXIST) => return Ok(false),
            Err(e) => return Err(failed(e)),
        }
        sys::bind(fd, &dir, name, attrs).map_err(failed)?;
        Ok(true)
    }

    /// The one device of the view.
    fn null(&mut self) -> Result<(), Refusal> {
        let path = OsStr::new("/dev/null");
        let flags = libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        let fd = fsx::openat(libc::AT_FDCWD, path, flags, 0).map_err(failed)?;
        let st = fstat(fd.as_raw_fd()).map_err(failed)?;
        if st.st_mode & libc::S_IFMT != libc::S_IFCHR || st.st_rdev != libc::makedev(1, 3) {
            return refuse(reason::VIEW_FAILED);
        }
        let attrs = sys::MOUNT_ATTR_NOSUID | sys::MOUNT_ATTR_NOEXEC;
        self.bind("/dev/null", &fd, attrs)?;
        self.shown.insert("/dev/null".into(), Access::ReadWrite);
        Ok(())
    }

    /// Allows `path` in the Landlock domain, or the top directory it is in.
    fn note(&mut self, path: &str, program: bool) {
        // The libraries are many and all alike: one rule for each directory
        // at the top that holds some. What an `allow` line shows is under the
        // line's own path.
        let access = if program {
            Access::Program
        } else {
            Access::File
        };
        let library = LIB_DIRS.iter().find(|d| at_or_under(path, d));
        if let (true, Some(dir)) = (program, library) {
            self.shown.insert((*dir).to_owned(), Access::Programs);
        } else if !self
            .shown
            .iter()
            .any(|(d, a)| *a == Access::Tree && at_or_under(path, d))
        {
            self.shown.insert(path.to_owned(), access);
        }
    }
}

impl Show for View<'_> {
    fn file(&mut self, path: &str, fd: &OwnedFd, program: bool) -> Result<(), Refusal> {
        let mut attrs = sys::MOUNT_ATTR_NOSUID | sys::MOUNT_ATTR_NODEV;
        if self.layers.on(Layer::ReadOnly) {
            attrs |= sys::MOUNT_ATTR_RDONLY;
        }
        if !program {
            attrs |= sys::MOUNT_ATTR_NOEXEC;
        }
        if self.bind(path, fd, attrs)? {
            self.note(path, program);
        }
        Ok(())
    }

    fn link(&mut self, path: &str, target: &Path) -> Result<(), Refusal> {
        let (dir, name) = self.place(path)?;
        let name = CString::new(name.as_bytes()).map_err(failed)?;
        let target = CString::new(target.as_os_str().as_bytes()).map_err(failed)?;
        // SAFETY: both strings are NUL-terminated and outlive the call.
        match rc(unsafe { libc::symlinkat(target.as_ptr(), dir.as_raw_fd(), name.as_ptr()) }) {
            Ok(()) | Err(libc::EEXIST) => Ok(()),
            Err(e) => Err(failed(e)),
        }
    }

    fn dir(&mut self, path: &str) -> Result<(), Refusal> {
        self.make_dir(Path::new(path)).map_err(failed)?;
        if !self.shown.keys().any(|d| at_or_under(path, d)) {
            self.shown.insert(path.to_owned(), Access::Tree);
        }
        Ok(())
    }
}

/// Makes the empty file `name` in `dir`. `EEXIST` when there is anything.
fn make_mount_point(dir: &OwnedFd, name: &OsStr) -> Result<(), i32> {
    let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW;
    fsx::openat(dir.as_raw_fd(), name, flags, 0o600).map(drop)
}

fn pipe() -> Result<(OwnedFd, OwnedFd), Refusal> {
    let mut fds = [0; 2];
    // SAFETY: `fds` has room for the two descriptors.
    rc(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }).map_err(failed)?;
    // SAFETY: the call succeeded, so both are new descriptors.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

/// The status a shell gives to a command a signal ended.
fn exit_code(status: libc::c_int) -> i32 {
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else {
        128 + libc::WTERMSIG(status)
    }
}

/// What the child says before it becomes the command.
const NO_VIEW: u8 = 1;
const NO_COMMAND: u8 = 2;

/// Runs `argv` in the view, for at most `limit`. `started` is written to
/// `out` once the command runs, before any of its output. `Ok` is the
/// command's exit status; an `Err` means that it did not start.
pub(crate) fn run(
    view: View<'_>,
    argv: &[String],
    limit: Duration,
    started: &[u8],
    out: RawFd,
    err: RawFd,
) -> Result<i32, Refusal> {
    let argv: Vec<CString> = argv
        .iter()
        .map(|a| CString::new(a.as_str()))
        .collect::<Result<_, _>>()
        .map_err(failed)?;
    let filter = seccomp::filter();
    let (out_read, out_write) = pipe()?;
    let (err_read, err_write) = pipe()?;
    // Closed by the `execve` that succeeds; a byte on it is a failure.
    let (fault_read, fault_write) = pipe()?;
    // Never written to: it ends when the helper does.
    let (helper_read, helper_write) = pipe()?;

    // SAFETY: the process has one thread, so the child can do anything.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return refuse(reason::VIEW_FAILED);
    }
    if pid == 0 {
        drop(helper_write);
        let fds = ChildFds {
            out: out_write,
            err: err_write,
            helper: helper_read,
        };
        let fault = match become_command(&view, &filter, &fds, &argv) {
            Ok(never) => match never {},
            Err(Stop::View) => NO_VIEW,
            Err(Stop::Command) => NO_COMMAND,
        };
        let _ = File::from(fault_write).write_all(&[fault]);
        // SAFETY: ends the child at once, with nothing of the helper's run.
        unsafe { libc::_exit(127) };
    }
    drop((out_write, err_write, fault_write, helper_read));

    let until = Instant::now() + limit;
    let mut fault = Vec::new();
    let read = File::from(fault_read).read_to_end(&mut fault);
    let result = match (read, fault.as_slice()) {
        (Ok(_), []) => Ok(hand_on(started, [(out_read, out), (err_read, err)], until)),
        (Ok(_), [NO_COMMAND]) => refuse(reason::COMMAND_NOT_STARTED),
        _ => refuse(reason::VIEW_FAILED),
    };
    // Both outputs are closed, or it is time, or nobody takes them any more:
    // then there is nothing to wait for. The command is the first process of
    // its namespace, so every other one ends with it.
    let until = match result {
        Ok(Output::Whole) => until,
        _ => Instant::now(),
    };
    let status = end(pid, until)?;
    drop(helper_write);
    // Output that did not arrive is never a success, whatever the command
    // made of it.
    Ok(match result? {
        Output::Whole => exit_code(status),
        Output::Late => 128 + libc::SIGKILL,
        Output::Lost => 128 + libc::SIGPIPE,
    })
}

/// What became of the command's output.
enum Output {
    Whole,
    /// It was time before all of it was handed on.
    Late,
    /// It could not be written.
    Lost,
}

/// Waits for the command until `until`, then ends it.
fn end(pid: libc::pid_t, until: Instant) -> Result<libc::c_int, Refusal> {
    let mut status = 0;
    loop {
        // SAFETY: `status` is valid for the call.
        match unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) } {
            0 if Instant::now() < until => std::thread::sleep(Duration::from_millis(5)),
            0 => {
                // SAFETY: a plain call; the child has not been waited for, so
                // the number is still its own.
                unsafe { libc::kill(pid, libc::SIGKILL) };
                // SAFETY: as above.
                if unsafe { libc::waitpid(pid, &mut status, 0) } == pid {
                    return Ok(status);
                }
                return refuse(reason::INTERNAL);
            }
            n if n == pid => return Ok(status),
            _ if errno() == libc::EINTR => {}
            _ => return refuse(reason::INTERNAL),
        }
    }
}

/// The milliseconds until `until`, for `poll`, rounded up. `None` when it is
/// past.
fn wait_ms(until: Instant) -> Option<libc::c_int> {
    let left = until.checked_duration_since(Instant::now())?;
    Some(left.as_millis().min(60_000) as libc::c_int + 1)
}

/// Writes all of `data`, or stops at `until`: a reader that has stopped
/// reading does not hold the helper, and the locks it has, any longer.
fn write_all(fd: RawFd, mut data: &[u8], until: Instant) -> Result<(), Output> {
    while !data.is_empty() {
        let mut polled = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        // SAFETY: `polled` is one valid entry.
        let n = unsafe { libc::poll(&mut polled, 1, wait_ms(until).ok_or(Output::Late)?) };
        if n < 0 && errno() != libc::EINTR {
            return Err(Output::Lost);
        }
        if n <= 0 {
            continue;
        }
        // A pipe that can be written to takes this much without blocking.
        let part = &data[..data.len().min(libc::PIPE_BUF)];
        // SAFETY: `part` is valid for its length.
        let n = unsafe { libc::write(fd, part.as_ptr().cast(), part.len()) };
        match n {
            0.. => data = &data[n as usize..],
            _ if errno() == libc::EINTR => {}
            _ => return Err(Output::Lost),
        }
    }
    Ok(())
}

/// Copies the two outputs until both are closed, `until`, or a write fails.
fn hand_on(started: &[u8], pairs: [(OwnedFd, RawFd); 2], until: Instant) -> Output {
    let mut open: Vec<(OwnedFd, RawFd)> = pairs.into_iter().collect();
    if let Err(why) = write_all(open[0].1, started, until) {
        return why;
    }
    let mut buf = vec![0u8; 64 * 1024];
    while !open.is_empty() {
        let Some(ms) = wait_ms(until) else {
            return Output::Late;
        };
        let mut polled: Vec<libc::pollfd> = open
            .iter()
            .map(|(from, _)| libc::pollfd {
                fd: from.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            })
            .collect();
        // SAFETY: `polled` is valid for its length.
        let n = unsafe { libc::poll(polled.as_mut_ptr(), polled.len() as libc::nfds_t, ms) };
        if n < 0 && errno() != libc::EINTR {
            return Output::Lost;
        }
        if n <= 0 {
            continue;
        }
        for i in (0..open.len()).rev() {
            if polled[i].revents == 0 {
                continue;
            }
            let (from, to) = &open[i];
            // SAFETY: `buf` is valid for writes of its length.
            let n = unsafe { libc::read(from.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            match n {
                1.. => {
                    if let Err(why) = write_all(*to, &buf[..n as usize], until) {
                        return why;
                    }
                }
                0 => drop(open.remove(i)),
                _ if errno() == libc::EINTR => {}
                _ => return Output::Lost,
            }
        }
    }
    Output::Whole
}

struct ChildFds {
    out: OwnedFd,
    err: OwnedFd,
    helper: OwnedFd,
}

enum Stop {
    View,
    Command,
}

impl From<i32> for Stop {
    fn from(_: i32) -> Self {
        Self::View
    }
}

/// The child: puts every layer on, in an order in which none needs what an
/// earlier one took away, and becomes the command.
fn become_command(
    view: &View<'_>,
    filter: &[libc::sock_filter],
    fds: &ChildFds,
    argv: &[CString],
) -> Result<std::convert::Infallible, Stop> {
    let layers = view.layers;
    // SAFETY: a plain call. A session of its own: no terminal.
    if unsafe { libc::setsid() } < 0 {
        return Err(Stop::View);
    }
    new_root(view)?;
    descriptors(fds, layers)?;
    let name = b"read";
    // SAFETY: `name` is valid for its length.
    rc(unsafe { libc::sethostname(name.as_ptr().cast(), name.len()) })?;
    if layers.on(Layer::Landlock) {
        let rules: Vec<(&Path, Access)> = view
            .shown
            .iter()
            .map(|(p, a)| (Path::new(p.as_str()), *a))
            .collect();
        let domain = Domain::of(&rules).map_err(|_| Stop::View)?;
        domain.enter()?;
    }
    limits(layers)?;
    capabilities(layers)?;
    // After the capabilities: a change of credentials may clear it.
    die_with_helper(&fds.helper)?;
    if layers.on(Layer::Seccomp) {
        seccomp::enter(filter)?;
    }

    let pointers = |list: &mut dyn Iterator<Item = &CStr>| -> Vec<*const libc::c_char> {
        list.map(CStr::as_ptr).chain([std::ptr::null()]).collect()
    };
    let args = pointers(&mut argv.iter().map(CString::as_c_str));
    let environment = pointers(&mut ENVIRONMENT.iter().copied());
    let program = argv.first().ok_or(Stop::Command)?;
    // SAFETY: the strings are NUL-terminated and both lists end in a null
    // pointer; all of them outlive the call.
    unsafe { libc::execve(program.as_ptr(), args.as_ptr(), environment.as_ptr()) };
    Err(Stop::Command)
}

/// Makes the view the root, and lets go of the host's.
fn new_root(view: &View<'_>) -> Result<(), i32> {
    let base = CString::new(view.base.as_os_str().as_bytes()).map_err(|_| libc::EINVAL)?;
    let quiet = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
    if view.layers.on(Layer::Root) {
        // `pivot_root` moves the root of every process that shares these
        // mounts, and the helper is one: the command gets its own copy.
        // SAFETY: a plain call with integers.
        rc(unsafe { libc::unshare(libc::CLONE_NEWNS) })?;
        let proc_at = CString::new(view.base.join("proc").as_os_str().as_bytes())
            .map_err(|_| libc::EINVAL)?;
        // Only the processes: nothing of the kernel's that `/proc` also shows.
        mount(
            Some(c"proc"),
            &proc_at,
            Some(c"proc"),
            quiet,
            Some(c"subset=pid"),
        )?;
        // SAFETY: plain calls with NUL-terminated strings. With both names
        // the same the old root ends up mounted on the new one, and the
        // unmount takes it, and everything on it, away.
        unsafe {
            rc(libc::chdir(base.as_ptr()))?;
            rc(libc::syscall(libc::SYS_pivot_root, c".".as_ptr(), c".".as_ptr()) as libc::c_int)?;
            rc(libc::umount2(c".".as_ptr(), libc::MNT_DETACH))?;
        }
        let remount = libc::MS_REMOUNT | libc::MS_BIND | libc::MS_RDONLY;
        mount(
            None,
            c"/",
            None,
            remount | libc::MS_NOSUID | libc::MS_NODEV,
            None,
        )?;
    }
    // SAFETY: a plain call with a NUL-terminated string.
    rc(unsafe { libc::chdir(c"/".as_ptr()) })
}

/// Stdin is empty, the outputs are the helper's pipes, and nothing else stays
/// open.
fn descriptors(fds: &ChildFds, layers: &Layers) -> Result<(), i32> {
    let null = fsx::openat(
        libc::AT_FDCWD,
        OsStr::new("/dev/null"),
        libc::O_RDONLY | libc::O_CLOEXEC,
        0,
    )?;
    for (from, to) in [(&null, 0), (&fds.out, 1), (&fds.err, 2)] {
        // SAFETY: a plain call with integers.
        if unsafe { libc::dup2(from.as_raw_fd(), to) } < 0 {
            return Err(errno());
        }
    }
    if layers.on(Layer::Descriptors) {
        sys::close_on_exec_from(3)?;
    }
    Ok(())
}

/// No core file, the usual number of files and processes, and no signal
/// ignored or blocked because the helper's caller had it so.
fn limits(layers: &Layers) -> Result<(), i32> {
    for (what, most) in [
        (libc::RLIMIT_CORE, 0),
        (libc::RLIMIT_NOFILE, 1024),
        (libc::RLIMIT_MEMLOCK, 64 * 1024),
        (libc::RLIMIT_FSIZE, 0),
    ] {
        // No file can grow: one more reason that nothing can be written.
        if what == libc::RLIMIT_FSIZE && !layers.on(Layer::ReadOnly) {
            continue;
        }
        let limit = libc::rlimit {
            rlim_cur: most,
            rlim_max: most,
        };
        // SAFETY: `limit` is valid for the call.
        rc(unsafe { libc::setrlimit(what, &limit) })?;
    }
    // SAFETY: plain calls; the set is a local. A signal that cannot be set
    // (SIGKILL, SIGSTOP, those the C library keeps) is refused, which is fine.
    unsafe {
        for signal in 1..=64 {
            libc::signal(signal, libc::SIG_DFL);
        }
        let mut none: libc::sigset_t = std::mem::zeroed();
        rc(libc::sigemptyset(&mut none))?;
        rc(libc::sigprocmask(
            libc::SIG_SETMASK,
            &none,
            std::ptr::null_mut(),
        ))
    }
}

#[repr(C)]
struct CapHeader {
    version: u32,
    pid: libc::c_int,
}

#[repr(C)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

/// Root without its powers: every capability but `CAP_DAC_OVERRIDE` is gone,
/// and from the bounding set too, so no program can bring one back.
fn capabilities(layers: &Layers) -> Result<(), i32> {
    // SAFETY: plain calls with integers, and two structs of the layout the
    // kernel documents for version 3 of `capset`.
    unsafe {
        rc(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))?;
        rc(libc::syscall(
            libc::SYS_setgroups,
            0 as libc::c_long,
            std::ptr::null::<u32>(),
        ) as libc::c_int)?;
        if !layers.on(Layer::Capabilities) {
            return Ok(());
        }
        rc(libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL,
            0,
            0,
            0,
        ))?;
        for cap in 0..64 {
            if cap == CAP_DAC_OVERRIDE {
                continue;
            }
            match rc(libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0)) {
                Ok(()) => {}
                // The first number this kernel has no capability for.
                Err(libc::EINVAL) if cap > 30 => break,
                Err(e) => return Err(e),
            }
        }
        let header = CapHeader {
            version: 0x2008_0522,
            pid: 0,
        };
        let only = 1u32 << CAP_DAC_OVERRIDE;
        let data = [
            CapData {
                effective: only,
                permitted: only,
                inheritable: 0,
            },
            CapData {
                effective: 0,
                permitted: 0,
                inheritable: 0,
            },
        ];
        rc(libc::syscall(libc::SYS_capset, &header, data.as_ptr()) as libc::c_int)
    }
}

/// Ends the command when the helper ends, whatever ends it. When a signal
/// ends the helper the lock may be free for a moment before the command is
/// gone. That shows it nothing: the installer puts a new file in the old one's
/// place, and the view has only the files that were checked.
fn die_with_helper(helper: &OwnedFd) -> Result<(), i32> {
    // SAFETY: a plain call with integers.
    rc(unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) })?;
    // A helper that ended before that sends no signal, but its end of the
    // pipe is closed.
    let mut p = libc::pollfd {
        fd: helper.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one valid `pollfd`, and a count of one.
    match unsafe { libc::poll(&mut p, 1, 0) } {
        0 => Ok(()),
        _ => Err(libc::ESRCH),
    }
}
