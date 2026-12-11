//! The thin layer over libc that the rest of the wrapper uses: pipes, `poll`,
//! a writer for the response channel that cannot block past a deadline, and
//! the account lookup. Every `unsafe` block is one libc call with its
//! reason.

use std::cell::Cell;
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::rc::Rc;
use std::time::{Duration, Instant};

/// The run user, as `getpwuid_r` knows them.
pub struct Account {
    pub name: Vec<u8>,
    pub home: Vec<u8>,
    /// The primary group.
    pub gid: u32,
}

pub fn getuid() -> u32 {
    // SAFETY: getuid has no preconditions and cannot fail.
    unsafe { libc::getuid() }
}

pub fn geteuid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

/// Looks the user up in the account database. `None` when there is no entry.
pub fn account(uid: u32) -> Option<Account> {
    let mut buf = vec![0u8; 1024];
    loop {
        // SAFETY: passwd is plain data that getpwuid_r fills in; zeroed is a
        // valid starting value for it.
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        // SAFETY: `pwd` and `result` are valid for writes, and `buf` is a
        // buffer of the length passed with it. The strings `pwd` points at
        // live in `buf`, which outlives their copy below.
        let rc = unsafe {
            libc::getpwuid_r(
                uid,
                &mut pwd,
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE && buf.len() < 1 << 20 {
            let doubled = buf.len() * 2;
            buf.resize(doubled, 0);
            continue;
        }
        if rc != 0 || result.is_null() {
            return None;
        }
        // SAFETY: on success pw_name and pw_dir point at NUL-terminated
        // strings inside `buf`.
        let (name, home) = unsafe {
            (
                std::ffi::CStr::from_ptr(pwd.pw_name).to_bytes().to_vec(),
                std::ffi::CStr::from_ptr(pwd.pw_dir).to_bytes().to_vec(),
            )
        };
        return Some(Account {
            name,
            home,
            gid: pwd.pw_gid,
        });
    }
}

/// Makes this process non-dumpable (`PR_SET_DUMPABLE` 0): a process of the
/// same user can then neither `ptrace` it nor read its `/proc/PID/mem`,
/// `environ`, `fd` or `exe`. The wrapper holds a request it has decoded (its
/// environment values, its stdin) in memory from the moment it reads it,
/// possibly for a long wait for the lock, while the previous run's program
/// (of the same uid) may be running. `main` calls this second, after
/// reading how it was started: the time from `execve` to the call is covered
/// by the wrapper being execute-only (docs/ferrowarden-exec.md). The program
/// the wrapper starts is not affected: `execve` of an ordinary (not set-id)
/// readable file makes a process dumpable again.
pub fn set_undumpable() -> io::Result<()> {
    // SAFETY: prctl with PR_SET_DUMPABLE takes two integer arguments and
    // touches no memory of ours.
    let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0 as libc::c_ulong, 0, 0, 0) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// The dumpable flag of this process (`PR_GET_DUMPABLE`): 0 (not), 1
/// (dumpable) or 2 (readable by root only). `None` if the call fails.
pub fn dumpable() -> Option<i32> {
    // SAFETY: prctl with PR_GET_DUMPABLE takes no pointers.
    let rc = unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0 as libc::c_ulong, 0, 0, 0) };
    (rc >= 0).then_some(rc)
}

/// Opens `path` to read it, without blocking (`O_RDONLY | O_NONBLOCK |
/// O_CLOEXEC`): a FIFO with no writer, put where a file is expected, opens
/// at once instead of holding the caller in `open`. The caller checks what
/// it opened before reading.
pub fn open_read_nonblocking(path: &std::path::Path) -> io::Result<std::fs::File> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: open on a valid C string; only read flags.
    let fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call succeeded, so `fd` is a new descriptor that we own.
    Ok(std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) }))
}

/// A handle on one process (`pidfd_open`, Linux 5.3): signals sent through
/// it go to that process, never to a later one that reuses its pid.
pub fn pidfd_open(pid: u32) -> io::Result<OwnedFd> {
    // SAFETY: pidfd_open takes a pid and flags and returns a descriptor.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::c_long, 0 as libc::c_long) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call succeeded, so `fd` is a new descriptor that we own.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

/// `pidfd_send_signal` with no `siginfo` and no flags.
pub fn pidfd_send_signal(fd: &OwnedFd, sig: libc::c_int) -> io::Result<()> {
    // SAFETY: a signal number, a null siginfo pointer (allowed) and flags 0,
    // to a descriptor that `fd` keeps open.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            fd.as_raw_fd() as libc::c_long,
            sig as libc::c_long,
            std::ptr::null::<libc::siginfo_t>(),
            0 as libc::c_long,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// A pipe with both ends close-on-exec and above fd 2, so that duplicating
/// them onto 0, 1 and 2 can never collide with them.
pub fn pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: `fds` has room for the two descriptors pipe2 writes.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: pipe2 succeeded, so both are open descriptors we own.
    let (r, w) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    Ok((high(r)?, high(w)?))
}

/// `fd` itself, or a duplicate above fd 2 when it is 0, 1 or 2.
fn high(fd: OwnedFd) -> io::Result<OwnedFd> {
    if fd.as_raw_fd() > 2 {
        return Ok(fd);
    }
    // SAFETY: F_DUPFD_CLOEXEC on an open descriptor.
    let dup = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
    if dup < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fcntl returned a new descriptor that we own.
    Ok(unsafe { OwnedFd::from_raw_fd(dup) })
}

pub fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    // SAFETY: F_GETFL on a descriptor the caller holds open.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: F_SETFL with flags just read.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// `poll` for at most `timeout`. An interrupted call returns with no events.
pub fn poll(fds: &mut [libc::pollfd], timeout: Duration) -> io::Result<()> {
    let ms = timeout.as_millis().min(i32::MAX as u128) as libc::c_int;
    // SAFETY: `fds` is a valid slice of pollfd, and its length is passed.
    let rc = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, ms) };
    if rc < 0 {
        let e = io::Error::last_os_error();
        for f in fds.iter_mut() {
            f.revents = 0;
        }
        return if e.kind() == io::ErrorKind::Interrupted {
            Ok(())
        } else {
            Err(e)
        };
    }
    Ok(())
}

pub fn pollfd(fd: RawFd, events: libc::c_short) -> libc::pollfd {
    libc::pollfd {
        fd,
        events,
        revents: 0,
    }
}

/// Events that say the other end of a channel is gone.
pub const GONE: libc::c_short = libc::POLLERR | libc::POLLHUP | libc::POLLNVAL;

/// True when the peer of `fd` has closed it (a read end of the channel that
/// we write to). Checked without waiting.
pub fn peer_gone(fd: RawFd, wait: Duration) -> bool {
    let mut p = [pollfd(fd, 0)];
    poll(&mut p, wait).is_ok() && p[0].revents & GONE != 0
}

#[cfg(test)]
thread_local! {
    /// Called once, in this thread, after `FdReader::read`'s poll has
    /// reported the descriptor ready and before the limit is looked at
    /// again: lets a test hold the reader across its limit at that point.
    pub static AFTER_POLL: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// A reader of a blocking descriptor with a time limit on the whole read:
/// before each `read` it waits for data, with the time that is left, and
/// past the limit it fails with `TimedOut`, also when the limit passed while
/// it waited (it then reads nothing). A read that has taken bytes returns
/// them, as `Read` requires (an error means nothing was read), so a read that
/// ends past the limit can still complete a request: `run_one` judges the
/// limit again on the whole request (`Launch::request_read_by`). A request
/// that is sent in part, by a client that keeps the channel open, cannot hold
/// the wrapper.
pub struct FdReader {
    fd: RawFd,
    limit_at: std::time::Instant,
}

impl FdReader {
    /// A reader of `fd` whose limit runs from now.
    pub fn new(fd: RawFd, limit: Duration) -> Self {
        FdReader {
            fd,
            limit_at: std::time::Instant::now() + limit,
        }
    }

    /// When the limit ends.
    pub fn limit_at(&self) -> std::time::Instant {
        self.limit_at
    }
}

impl io::Read for FdReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let left = self
                .limit_at
                .saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let mut p = [pollfd(self.fd, libc::POLLIN)];
            poll(&mut p, left)?;
            // Hangup and error are read too: the read reports end of file or
            // the error itself.
            if p[0].revents != 0 {
                #[cfg(test)]
                if let Some(hook) = AFTER_POLL.with(|h| h.borrow_mut().take()) {
                    hook();
                }
                // The clock is looked at again: a wait that ended past the
                // limit does not start a read. Bytes that came within the
                // limit are taken without waiting for end of file.
                if std::time::Instant::now() >= self.limit_at {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                return read(self.fd, buf);
            }
        }
    }
}

/// One `read` into `buf`, without a loop: the number of bytes, or the error
/// (`WouldBlock` on an empty non-blocking descriptor).
pub fn read(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        // SAFETY: `buf` is valid for writes of its own length.
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n >= 0 {
            return Ok(n as usize);
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

/// One `write` of at most `buf.len()` bytes, retried only when interrupted.
pub fn write(fd: RawFd, buf: &[u8]) -> io::Result<usize> {
    loop {
        // SAFETY: `buf` is valid for reads of its own length.
        let n = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
        if n >= 0 {
            return Ok(n as usize);
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

/// The time by which a write to the channel must be done, shared between the
/// writer and whoever sets it.
pub type Deadline = Rc<Cell<Option<Instant>>>;

/// Set when a write to the response channel has failed: part of a frame may
/// be out, so the stream cannot be continued.
pub type Broken = Rc<Cell<bool>>;

/// Writes to the response channel (stdout of the wrapper). The descriptor is
/// non-blocking, so a reader that stops reading cannot hold the wrapper past
/// the run's own limit: a write that cannot finish by the deadline fails with
/// `TimedOut`. A closed channel fails with `BrokenPipe`.
///
/// The first failed write breaks the stream for good: it may have left half
/// a frame behind, and nothing may be written after that (a later frame, or
/// the stream header again, would read as a valid continuation). Every write
/// after it fails at once, without writing.
pub struct FdWriter {
    fd: RawFd,
    deadline: Deadline,
    broken: Broken,
}

impl FdWriter {
    pub fn new(fd: RawFd, deadline: Deadline, broken: Broken) -> Self {
        Self {
            fd,
            deadline,
            broken,
        }
    }

    fn wait_writable(&self) -> io::Result<()> {
        loop {
            let wait = match self.deadline.get() {
                Some(d) => {
                    let now = Instant::now();
                    if now >= d {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                    (d - now).min(Duration::from_millis(100))
                }
                None => Duration::from_millis(100),
            };
            let mut p = [pollfd(self.fd, libc::POLLOUT)];
            poll(&mut p, wait)?;
            if p[0].revents & GONE != 0 {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            if p[0].revents & libc::POLLOUT != 0 {
                return Ok(());
            }
        }
    }
}

impl Write for FdWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.broken.get() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        loop {
            let step = match write(self.fd, &buf[..buf.len().min(1 << 20)]) {
                Ok(n) => return Ok(n),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => self.wait_writable(),
                Err(e) => Err(e),
            };
            if let Err(e) = step {
                self.broken.set(true);
                return Err(e);
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
