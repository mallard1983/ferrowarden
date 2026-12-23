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

use super::defn::Power;
use super::files::{Show, LIB_DIRS};
use super::firewall::{self, Rules};
use super::{reason, refuse, seccomp, sys, Ended, Layer, Layers, Refusal};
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
const CAP_NET_ADMIN: u32 = 12;
const CAP_SYSLOG: u32 = 34;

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
/// and which reach no one, and its children the other namespaces. The network
/// stays the host's for the power `sockets`, which is about that one, and for
/// `firewall` the command makes its own ([`own_network`]).
pub(crate) fn enter_namespaces(layers: &Layers, power: Option<Power>) -> Result<(), Refusal> {
    let hosts_network = matches!(power, Some(Power::Sockets | Power::Firewall));
    let mut flags = libc::CLONE_NEWNS | libc::CLONE_NEWUTS;
    for (layer, flag) in [
        (Layer::Pid, libc::CLONE_NEWPID),
        (Layer::Net, libc::CLONE_NEWNET),
        (Layer::Ipc, libc::CLONE_NEWIPC),
    ] {
        if layers.on(layer) && !(layer == Layer::Net && hosts_network) {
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
    power: Option<Power>,
}

impl<'a> View<'a> {
    /// An empty one, mounted at `base`, a directory of root's alone.
    pub(crate) fn new(
        base: &Path,
        layers: &'a Layers,
        power: Option<Power>,
    ) -> Result<Self, Refusal> {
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
            power,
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
            // data-inventory: read-helper-view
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
        // data-inventory: read-helper-view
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
    // data-inventory: read-helper-view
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

/// Runs `argv` in the view, for at most `limit`. `outputs` are the caller's
/// stdout and stderr, each with what is written to it once the command runs,
/// before any of its output. An `Err`
/// means that it did not start. `rules` are the host's, for the power
/// `firewall`.
pub(crate) fn run(
    view: View<'_>,
    argv: &[String],
    rules: Option<&Rules>,
    limit: Duration,
    outputs: [(&[u8], RawFd); 2],
) -> Result<Ended, Refusal> {
    let argv: Vec<CString> = argv
        .iter()
        .map(|a| CString::new(a.as_str()))
        .collect::<Result<_, _>>()
        .map_err(failed)?;
    let filter = seccomp::filter(view.power);
    let (out_read, out_write) = pipe()?;
    let (err_read, err_write) = pipe()?;
    // Closed by the `execve` that succeeds; a byte on it is a failure.
    let (fault_read, fault_write) = pipe()?;
    // Never written to: it ends when the helper does.
    let (helper_read, helper_write) = pipe()?;
    // For a command with a network of its own: it says that it has one, and
    // waits for the word that the rules are in it.
    let (made_read, made_write) = pipe()?;
    let (go_read, go_write) = pipe()?;
    let own_network = view.power == Some(Power::Firewall)
        && (view.layers.on(Layer::Net) || view.layers.on(Layer::User));

    // SAFETY: the process has one thread, so the child can do anything.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return refuse(reason::VIEW_FAILED);
    }
    if pid == 0 {
        drop((helper_write, go_write));
        let fds = ChildFds {
            out: out_write,
            err: err_write,
            helper: helper_read,
            network: own_network.then_some((made_write, go_read)),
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
    drop((made_write, go_read));
    if own_network {
        let rules = rules.ok_or(Refusal(reason::VIEW_FAILED));
        let filled = rules.and_then(|rules| fill_network(pid, &made_read, rules, &view));
        if let Err(refusal) = filled {
            end(pid, Instant::now());
            return Err(refusal);
        }
        // It may have ended already, which `fault` tells.
        let _ = File::from(go_write).write_all(&[1]);
    }

    let until = Instant::now() + limit;
    let mut fault = Vec::new();
    let read = File::from(fault_read).read_to_end(&mut fault);
    let result = match (read, fault.as_slice()) {
        (Ok(_), []) => Ok(hand_on(outputs, [out_read, err_read], until)),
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
    let status = end(pid, until);
    drop(helper_write);
    Ok(match (result?, status) {
        (Output::Whole, Some(status)) => Ended::Status(exit_code(status)),
        _ => Ended::CutShort,
    })
}

/// The child's part of a network of its own: makes it, and waits until
/// [`fill_network`] has put the rules there.
///
/// It is made in a user namespace of its own as well. Some of what netfilter
/// keeps is not of one network but of the whole kernel, such as the known
/// fingerprints of operating systems, and the kernel lets whoever has
/// `CAP_NET_ADMIN` change it from any network. In the new namespace the
/// command has that capability over its own network, and over nothing else.
fn own_network(made: &OwnedFd, go: &OwnedFd, layers: &Layers) -> Result<(), i32> {
    let mut flags = 0;
    for (layer, flag) in [
        (Layer::User, libc::CLONE_NEWUSER),
        (Layer::Net, libc::CLONE_NEWNET),
    ] {
        if layers.on(layer) {
            flags |= flag;
        }
    }
    let mut word = [1u8];
    // SAFETY: plain calls; `word` is valid for its one byte. The read ends
    // without one when the helper has ended.
    unsafe {
        rc(libc::unshare(flags))?;
        if libc::write(made.as_raw_fd(), word.as_ptr().cast(), 1) != 1 {
            return Err(errno());
        }
        match libc::read(go.as_raw_fd(), word.as_mut_ptr().cast(), 1) {
            1 => Ok(()),
            _ => Err(libc::ESRCH),
        }
    }
}

/// Every ID of the host as itself: the first inside, the first outside, and
/// how many.
const ALL_IDS: &[u8] = b"0 0 4294967295";

/// The helper's part: gives the child's user namespace the IDs of the host,
/// so that it can read what it could before, and has a process of its own make
/// the rules in the child's network.
///
/// That process enters the child's user namespace too, from which there is no
/// way back. The helper stays what it is.
fn fill_network(
    pid: libc::pid_t,
    made: &OwnedFd,
    rules: &Rules,
    view: &View<'_>,
) -> Result<(), Refusal> {
    let mut word = [0u8];
    // SAFETY: `word` is valid for its one byte. Nothing comes when the child
    // has ended.
    if unsafe { libc::read(made.as_raw_fd(), word.as_mut_ptr().cast(), 1) } != 1 {
        return refuse(reason::VIEW_FAILED);
    }
    // The child has not been waited for, so the number is still its own.
    let child = PathBuf::from(format!("/proc/{pid}"));
    if view.layers.on(Layer::User) {
        for map in ["uid_map", "gid_map"] {
            // In one write: the kernel takes no second one.
            // data-inventory: read-helper-ids
            let wrote = std::fs::OpenOptions::new()
                .write(true)
                .open(child.join(map))
                .and_then(|mut file| file.write(ALL_IDS))
                .map_err(failed)?;
            if wrote != ALL_IDS.len() {
                return refuse(reason::VIEW_FAILED);
            }
        }
    }
    if !view.layers.on(Layer::Net) {
        return Ok(());
    }
    let network = File::open(child.join("ns/net")).map_err(failed)?;
    let user = match view.layers.on(Layer::User) {
        true => Some(File::open(child.join("ns/user")).map_err(failed)?),
        false => None,
    };
    let enter = |namespace: &File, kind| {
        // SAFETY: a plain call with a descriptor that is open.
        rc(unsafe { libc::setns(namespace.as_raw_fd(), kind) }).map_err(failed)
    };
    let until = Instant::now() + firewall::COPY_TIME;
    // SAFETY: the process has one thread, so the child can do anything.
    let maker = unsafe { libc::fork() };
    if maker < 0 {
        return refuse(reason::VIEW_FAILED);
    }
    if maker == 0 {
        let made = enter(&network, libc::CLONE_NEWNET).and_then(|()| {
            rules.put_into_this_network(until, || match &user {
                Some(user) => enter(user, libc::CLONE_NEWUSER),
                None => Ok(()),
            })
        });
        let status = match made {
            Ok(()) => 0,
            Err(why) => NOT_FILLED.iter().position(|r| *r == why.0).unwrap_or(0) + 1,
        };
        // SAFETY: ends the child at once, with nothing of the helper's run.
        unsafe { libc::_exit(status as libc::c_int) };
    }
    filled(end(maker, until).map(exit_code))
}

/// What the exit code of the process that makes the rules says. Whatever is
/// not its word that they are all there is a refusal.
fn filled(status: Option<i32>) -> Result<(), Refusal> {
    if status == Some(0) {
        return Ok(());
    }
    let at = status.and_then(|s| usize::try_from(s).ok()?.checked_sub(1));
    let why = at.and_then(|at| NOT_FILLED.get(at));
    refuse(why.copied().unwrap_or(reason::FIREWALL_NOT_COPIED))
}

/// Why the rules may not be in the child's network. The process that makes
/// them says it with its exit code, 1 for the first.
const NOT_FILLED: [&str; 3] = [
    reason::FIREWALL_NOT_COPIED,
    reason::FIREWALL_CHANGING,
    reason::VIEW_FAILED,
];

/// What became of the command's output.
enum Output {
    Whole,
    /// It was time before all of it was handed on.
    Late,
    /// It could not be written.
    Lost,
}

/// Waits for the command until `until`, and ends it then. `None`: it did not
/// end by itself.
fn end(pid: libc::pid_t, until: Instant) -> Option<libc::c_int> {
    let mut status = 0;
    loop {
        // SAFETY: `status` is valid for the call.
        match unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) } {
            0 if Instant::now() < until => std::thread::sleep(Duration::from_millis(5)),
            0 => {
                // SAFETY: plain calls; the child has not been waited for, so
                // the number is still its own, and `status` is valid.
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                    libc::waitpid(pid, &mut status, 0);
                }
                return None;
            }
            n if n == pid => return Some(status),
            _ if errno() == libc::EINTR => {}
            _ => return None,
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
fn hand_on(outputs: [(&[u8], RawFd); 2], from: [OwnedFd; 2], until: Instant) -> Output {
    let mut open: Vec<(OwnedFd, RawFd)> = Vec::new();
    for (from, (first, to)) in from.into_iter().zip(outputs) {
        if let Err(why) = write_all(to, first, until) {
            return why;
        }
        open.push((from, to));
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
    network: Option<(OwnedFd, OwnedFd)>,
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
    if let Some((made, go)) = &fds.network {
        own_network(made, go, layers)?;
    }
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
    capabilities(layers, view.power)?;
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
        // Each of them shows its network, which is the host's for `sockets`,
        // and some of those files can be written.
        let read_only = if view.layers.on(Layer::ReadOnly) {
            libc::MS_RDONLY
        } else {
            0
        };
        mount(
            Some(c"proc"),
            &proc_at,
            Some(c"proc"),
            quiet | read_only,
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

/// Root without its powers: every capability but `CAP_DAC_OVERRIDE` and the
/// one of the read's power is gone, and from the bounding set too, so no
/// program can bring one back.
fn capabilities(layers: &Layers, power: Option<Power>) -> Result<(), i32> {
    let own: u64 = match power {
        Some(Power::KernelLog) => 1 << CAP_SYSLOG,
        Some(Power::Firewall) => 1 << CAP_NET_ADMIN,
        Some(Power::Sockets) | None => 0,
    };
    let kept = own | 1 << CAP_DAC_OVERRIDE;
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
            if kept & (1 << cap) != 0 {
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
        // The low half of the set, and the high one.
        let data = [kept as u32, (kept >> 32) as u32].map(|half| CapData {
            effective: half,
            permitted: half,
            inheritable: 0,
        });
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_are_there_only_if_their_maker_says_so() {
        assert!(filled(Some(0)).is_ok());
        let why = |status| filled(status).unwrap_err().0;
        assert_eq!(why(Some(1)), reason::FIREWALL_NOT_COPIED);
        assert_eq!(why(Some(2)), reason::FIREWALL_CHANGING);
        assert_eq!(why(Some(3)), reason::VIEW_FAILED);
        // Ended by a signal, or too late.
        assert_eq!(why(Some(128 + 9)), reason::FIREWALL_NOT_COPIED);
        assert_eq!(why(None), reason::FIREWALL_NOT_COPIED);
    }
}
