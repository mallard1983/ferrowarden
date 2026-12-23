//! What `ferrowarden-compose` and `ferrowarden-read` do the same way: read
//! their input, a ticket and a list, and, before they act, take their locks,
//! hold the clock to its floor and spend the ticket. Both include the
//! installer's modules, so this is the one copy; the installer itself does
//! not use it.
#![allow(dead_code)]

use std::os::fd::{OwnedFd, RawFd};
use std::path::Path;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use super::{clockfloor, fsx, lock, read_exact, spent};

/// One part of the input, `len u32 || bytes` (big-endian), of 1 to `max`
/// bytes, all of it by `deadline`. `Err` is `bad_input`.
pub(crate) fn read_part(fd: RawFd, max: usize, deadline: Instant) -> Result<Vec<u8>, ()> {
    let mut len = [0u8; 4];
    read_exact(fd, &mut len, deadline)?;
    let len = u32::from_be_bytes(len) as usize;
    if len == 0 || len > max {
        return Err(());
    }
    let mut out = vec![0u8; len];
    read_exact(fd, &mut out, deadline)?;
    Ok(out)
}

/// The clock, in unix seconds. `Err` is a clock before 1970: the host is not
/// prepared.
pub(crate) fn now_unix() -> Result<u64, ()> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| ())
}

/// Where a helper keeps its state and finds the host's lock.
pub(crate) struct Places<'a> {
    /// The helper's state directory: its own lock is `lock` in it, the clock
    /// floor is in it, and the spent tickets are in `spent`.
    pub state_dir: &'a Path,
    /// The state directory, open.
    pub state: &'a OwnedFd,
    pub lock_dir: &'a Path,
    pub protected_lock: &'a Path,
    /// Who must own the helper's files: root, outside the tests.
    pub owner: u32,
}

/// What a helper holds once its ticket is spent.
pub(crate) struct Spent {
    /// The helper's own lock, exclusive: one call at a time changes its state.
    pub own: OwnedFd,
    /// The host's protected-file lock, shared: no protected file is written
    /// while it is held.
    pub shared: OwnedFd,
    /// The clock, held to its floor.
    pub now: u64,
}

/// Why [`lock_and_spend`] stopped. Each helper has its own word for each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stop {
    /// A lock: the installer's reason (`lock_busy`, `host_not_prepared`).
    Lock(&'static str),
    /// The state directory, the clock or its floor.
    NotPrepared,
    Expired,
    Spent,
    /// The spent ticket could not be recorded.
    StateFailed,
}

/// Takes the helper's own lock and then the host's protected-file lock
/// (shared), both by `until`; holds the clock to its floor; and spends the
/// ticket `ticket_id`, good until `expires`. The helper's own lock comes
/// first: a call that waits for its turn does not keep `write-file` out
/// meanwhile.
pub(crate) fn lock_and_spend(
    fs: &fsx::Fs,
    at: &Places<'_>,
    until: Instant,
    ticket_id: &[u8; 16],
    expires: u64,
) -> Result<Spent, Stop> {
    let take = |dir: &Path, file: &Path, exclusive: bool| {
        let left = until.saturating_duration_since(Instant::now());
        lock::take(fs, dir, file, at.owner, exclusive, left).map_err(|r| Stop::Lock(r.0))
    };
    let own = take(at.state_dir, &at.state_dir.join("lock"), true)?;
    let shared = take(at.lock_dir, at.protected_lock, false)?;

    let not_prepared = Stop::NotPrepared;
    let sync = fsx::Fs::reopen_dir(at.state).map_err(|_| not_prepared)?;
    let now = now_unix().map_err(|()| not_prepared)?;
    let now = clockfloor::advance(at.state, &sync, at.owner, now).map_err(|_| not_prepared)?;
    if now >= expires {
        return Err(Stop::Expired);
    }
    let spent_dir = fs
        // data-inventory: helper-state-spent
        .open_private_dir(&at.state_dir.join("spent"), true)
        .map_err(|_| not_prepared)?;
    spent::prune(&spent_dir, now);
    match spent::spend(&spent_dir, ticket_id, expires) {
        Ok(()) => Ok(Spent { own, shared, now }),
        Err(spent::SpendError::Spent) => Err(Stop::Spent),
        Err(spent::SpendError::Failed) => Err(Stop::StateFailed),
    }
}
