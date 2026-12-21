//! The first steps of every root helper (`ferrowarden-install`,
//! `ferrowarden-compose`, `ferrowarden-read`), before it reads anything: a
//! hard limit on the call, files that are no one else's, no core dump, no
//! other process of root's in its memory, nothing the caller left open, and
//! a panic that says nothing of what it was doing. Each helper includes the
//! installer's modules, so this is the one copy.

use std::io::Write as _;

use super::fsx::errno;

/// `close_range(2)`; the number is the same on every architecture
/// Ferrowarden is built for.
const SYS_CLOSE_RANGE: libc::c_long = 436;

/// Does the first steps for the helper `name`, whose calls live at most
/// `max_secs` seconds. `Err` when any of them could not be done: the helper
/// must then refuse without reading its input. (Not tested beyond compiling:
/// the calls cannot be made to fail from a test, and they have no other
/// effect to look at there.)
pub(crate) fn harden(name: &'static str, max_secs: u64) -> Result<(), ()> {
    // The hard limit before anything else.
    super::arm_deadline(max_secs)?;
    // SAFETY: plain calls with constant arguments; the rlimit is a local.
    let closed = unsafe {
        let none = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        libc::umask(0o077);
        libc::setrlimit(libc::RLIMIT_CORE, &none) == 0
            && libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) == 0
    };
    if !closed {
        return Err(());
    }
    // Nothing the caller left open stays open: the helper has opened nothing
    // yet, and it uses stdin, stdout and stderr only.
    close_from(3).map_err(|_| ())?;
    let message = format!("{name}: internal error\n").into_bytes();
    std::panic::set_hook(Box::new(move |_| {
        let _ = std::io::stderr().write_all(&message);
    }));
    Ok(())
}

/// `close_range(first, ~0, flags)`.
pub(crate) fn close_range(first: i32, flags: libc::c_long) -> Result<(), i32> {
    // SAFETY: a plain call with integers. What it closes is the caller's
    // promise.
    let rc = unsafe {
        libc::syscall(
            SYS_CLOSE_RANGE,
            first as libc::c_long,
            libc::c_uint::MAX as libc::c_long,
            flags,
        )
    };
    if rc < 0 {
        Err(errno())
    } else {
        Ok(())
    }
}

/// Closes every descriptor from `first` on. Only for the start of the
/// program, before it has opened anything.
fn close_from(first: i32) -> Result<(), i32> {
    close_range(first, 0)
}
