//! Whether a save of a store is confirmed on disk.
//!
//! [`crate::keys::write_atomic`] renames the new file over the store and then
//! syncs the directory, so the rename survives a power failure. When only that
//! last sync fails, the change is in effect (in memory and in the file) but the
//! previous version may come back after a power loss: a revoked agent key
//! returns. Reporting an error would be untrue, and a retry would act on a
//! state that already changed, so the save stays successful and says so:
//! [`Durability::Uncertain`].
//!
//! A save reports its [`Durability`] to its caller, which puts it in the admin
//! answer and in the change's event. Two things are also kept here for the
//! whole process, so they do not depend on a caller passing the value on:
//!
//! - `ferrowarden_store_sync_failures_total{store}` counts every uncertain
//!   save ([`failure_counts`]);
//! - `GET /v1/admin/status` and the admin UI's status page list the stores
//!   whose **last** save was uncertain ([`unconfirmed`]); the next confirmed
//!   save of a store takes it off that list.
//!
//! The stores are a fixed list ([`Store`]), so no label ever comes from a
//! path or a request.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

/// What a save knows about its rename reaching the disk.
#[must_use = "an uncertain save has to be reported to whoever made the change"]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Durability {
    /// The rename is synced (or the platform journals it, as on Windows).
    Confirmed,
    /// The rename was done and the directory sync failed: the change is in
    /// effect, but after a power failure the previous version may come back.
    Uncertain,
}

impl Durability {
    /// Whether the save is not confirmed on disk.
    pub fn is_uncertain(self) -> bool {
        self == Self::Uncertain
    }

    /// `Some("uncertain")` when it is, for an answer or an event that carries
    /// the field only in that case.
    pub fn uncertain_label(self) -> Option<&'static str> {
        self.is_uncertain().then_some("uncertain")
    }

    /// Put `"durability": "uncertain"` in a JSON object answer, only when it
    /// is uncertain. Anything but an object is left as it is.
    pub fn tag(self, body: &mut serde_json::Value) {
        if let (Some(label), Some(object)) = (self.uncertain_label(), body.as_object_mut()) {
            object.insert("durability".to_string(), label.into());
        }
    }

    /// The `durability` detail on a change's event, only when it is uncertain.
    pub fn on_event(self, event: crate::events::SecurityEvent) -> crate::events::SecurityEvent {
        match self.uncertain_label() {
            Some(label) => event.detail_str("durability", label),
            None => event,
        }
    }
}

/// The stores that are written to disk with [`crate::keys::write_atomic`]: a
/// fixed list, the values of the `store` label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Store {
    /// The agent key file (`keys_file`).
    AgentKeys,
    /// The approver store (`approvers_file`).
    Approvers,
    /// The admin UI's local accounts.
    UiAccounts,
    /// The SSH targets file.
    SshTargets,
    /// The rotation reminders' state file.
    Reminders,
    /// The key that keeps KV secret ids the same across restarts.
    KvKeys,
    /// The paths `write-file` has put secrets in (`ssh_written.json`).
    SshWritten,
}

impl Store {
    /// Every store, in the order of the label values in the documentation.
    pub const ALL: [Store; 7] = [
        Store::AgentKeys,
        Store::Approvers,
        Store::UiAccounts,
        Store::SshTargets,
        Store::Reminders,
        Store::KvKeys,
        Store::SshWritten,
    ];

    /// The label value, also the name in `stores_unconfirmed`.
    pub fn name(self) -> &'static str {
        match self {
            Store::AgentKeys => "agent_keys",
            Store::Approvers => "approvers",
            Store::UiAccounts => "ui_accounts",
            Store::SshTargets => "ssh_targets",
            Store::Reminders => "reminders",
            Store::KvKeys => "kv_keys",
            Store::SshWritten => "ssh_written",
        }
    }

    fn index(self) -> usize {
        self as usize
    }
}

const N: usize = Store::ALL.len();

/// Uncertain saves since start, per store.
static FAILURES: [AtomicU64; N] = [const { AtomicU64::new(0) }; N];
/// The files whose last save was uncertain, with their store. A store has one
/// file in a running server, so this is "the stores whose last save was
/// uncertain"; the path is kept so that the saves of one file never clear
/// another's entry (tests make many stores of one kind).
static UNCONFIRMED: Mutex<Vec<(Store, PathBuf)>> = Mutex::new(Vec::new());

/// Note the outcome of a save of `store`, to the file at `path`. Called by
/// [`crate::keys::write_atomic`] itself, so every save is counted whatever its
/// caller does with the value.
pub fn record(store: Store, path: &Path, durability: Durability) {
    let mut unconfirmed = UNCONFIRMED.lock().unwrap_or_else(PoisonError::into_inner);
    unconfirmed.retain(|(s, p)| !(*s == store && p == path));
    if durability.is_uncertain() {
        FAILURES[store.index()].fetch_add(1, Ordering::Relaxed);
        unconfirmed.push((store, path.to_path_buf()));
    }
}

/// A save into `dir` is confirmed after all: the start synced `dir` and the
/// directories above it ([`crate::config::Config::sync_store_dirs`]), which
/// puts on disk whatever the uncertain saves there left. Their entries leave
/// the list; the counts stay, as history.
#[cfg(any(unix, test))]
pub fn confirm_dir(dir: &Path) {
    let canonical = |d: &Path| std::fs::canonicalize(d).unwrap_or_else(|_| d.to_path_buf());
    let want = canonical(dir);
    let mut unconfirmed = UNCONFIRMED.lock().unwrap_or_else(PoisonError::into_inner);
    unconfirmed.retain(|(_, p)| {
        let parent = p
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        canonical(parent) != want
    });
}

/// The stores whose last save was uncertain, as [`Store::name`]s.
pub fn unconfirmed() -> Vec<&'static str> {
    let files = UNCONFIRMED.lock().unwrap_or_else(PoisonError::into_inner);
    Store::ALL
        .iter()
        .filter(|store| files.iter().any(|(s, _)| s == *store))
        .map(|store| store.name())
        .collect()
}

/// Uncertain saves since start, of every store (at 0 until one happens), for
/// the metric.
pub fn failure_counts() -> Vec<(&'static str, u64)> {
    Store::ALL
        .iter()
        .map(|s| (s.name(), FAILURES[s.index()].load(Ordering::Relaxed)))
        .collect()
}

/// Tests that make a save uncertain share this process-wide state: they hold
/// this lock, and look at their own store only. For a test that is not async.
#[cfg(test)]
pub fn test_lock() -> tokio::sync::MutexGuard<'static, ()> {
    TEST_LOCK.blocking_lock()
}

/// [`test_lock`] for an async test.
#[cfg(test)]
pub async fn test_lock_async() -> tokio::sync::MutexGuard<'static, ()> {
    TEST_LOCK.lock().await
}

#[cfg(test)]
static TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(test)]
mod tests;
