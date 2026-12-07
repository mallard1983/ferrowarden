//! Rotation reminders: the daily check of the items that say when they have to
//! be rotated (docs/managed-credentials.md, "Rotation reminders").
//!
//! An item carries `ferrowarden_rotate_days` or `ferrowarden_rotate_date`
//! ([`crate::vault::rotation`]); the sync turns them into a due date on its
//! [`CredentialEntry`](crate::vault::model::CredentialEntry). Once a day, at
//! `reminders.check_at` (UTC), [`Runner::run`] syncs the vault and reports,
//! per item:
//!
//! - `rotation_due` when a stage in 7, 3, 1 and 0 days before the due date was
//!   reached since the last completed check (so a missed day loses no stage);
//! - `rotation_overdue` once per check while the due date is past;
//! - `rotation_pending` once per check for a rotation that was started and
//!   never committed or aborted, more than 24 hours after it started.
//!
//! and one `rotation_check` summary event, which the notifier turns into one
//! digest. There is no per-item state: an item that was rotated has a new last
//! change date and simply drops out. The only thing remembered is the date of
//! the last completed check ([`Store`], a small file next to the agent keys),
//! so that a restart neither repeats nor skips a day.
//!
//! Every date is a UTC calendar day. The clock is a parameter everywhere, so
//! the tests do not wait for anything.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, NaiveDate, NaiveTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::durability::Durability;
use crate::error::FerroError;
use crate::events::{Action, SecurityEvent};
use crate::state::AppState;
use crate::vault::model::{CredentialEntry, CredentialMap};
use crate::vault::rotation::RotationRule;

/// The days before the due date that get a reminder; the due date itself is 0.
pub const STAGES: [i64; 4] = [7, 3, 1, 0];
/// A check that finds the last one more than this many days ago still counts
/// as covering this many days (so a long outage floods nothing).
pub const MAX_GAP_DAYS: i64 = 7;
/// "Due" in the gauges and the listing: this many days left or fewer.
pub const SOON_DAYS: i64 = 7;
/// A pending rotation is reported once it is older than this.
pub const PENDING_AFTER_HOURS: i64 = 24;
/// Most items per section in a summary event (and so in a digest).
pub const LIST_LIMIT: usize = 10;
/// The name of the state file, in the directory of the agent key store.
pub const STATE_FILE_NAME: &str = "reminders_state.json";

// ── The rules ─────────────────────────────────────────────────────────────────

/// Was a stage reached since the last completed check? `gap` is how many days
/// that check covers: stage `s` is reached when `days_left <= s < days_left +
/// gap`. A normal day (gap 1) reports only on 7, 3, 1 and 0 days left; a
/// missed day (gap 2) still reports a stage that fell inside it; the same day
/// again (gap 0) reports nothing.
pub fn stage_reached(days_left: i64, gap: i64) -> bool {
    STAGES
        .iter()
        .any(|&s| days_left <= s && s < days_left + gap)
}

/// How many days the check on `today` covers: 1 when there is no record of an
/// earlier one, otherwise the days since it, never more than
/// [`MAX_GAP_DAYS`], and 0 when it ran today already (or "later", the clock
/// having gone back).
pub fn gap_days(last_check: Option<NaiveDate>, today: NaiveDate) -> i64 {
    match last_check {
        None => 1,
        Some(last) => (today - last).num_days().clamp(0, MAX_GAP_DAYS),
    }
}

/// One item that is due or overdue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DueItem {
    pub name: String,
    pub id: String,
    pub due_date: NaiveDate,
    /// Negative once overdue.
    pub days_left: i64,
    pub rule: RotationRule,
}

/// One rotation that was started and never finished.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingItem {
    pub name: String,
    pub id: String,
    /// The item's `revisionDate`: its last edit, which the pending field's
    /// write set, so it stands in for when the rotation started.
    pub revision_date: DateTime<Utc>,
}

/// What a check reports, each list ordered by urgency, then name.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Report {
    /// A stage was reached (`rotation_due`); not yet overdue.
    pub due: Vec<DueItem>,
    /// Past the due date (`rotation_overdue`).
    pub overdue: Vec<DueItem>,
    /// A rotation left pending for more than a day (`rotation_pending`).
    pub pending: Vec<PendingItem>,
    /// Items that have a due date at all.
    pub tracked: usize,
}

/// The due item of `entry`, if it has a due date.
fn due_item(name: &str, entry: &CredentialEntry, today: NaiveDate) -> Option<DueItem> {
    let due = entry.due?;
    Some(DueItem {
        name: name.to_string(),
        id: entry.id.clone(),
        due_date: due.date,
        days_left: due.days_left(today),
        rule: due.rule,
    })
}

/// Is a rotation pending on `entry` for more than a day at `now`?
fn pending_item(name: &str, entry: &CredentialEntry, now: DateTime<Utc>) -> Option<PendingItem> {
    if !entry.has_next {
        return None;
    }
    let revision = entry.revision_date?;
    (now - revision > chrono::Duration::hours(PENDING_AFTER_HOURS)).then(|| PendingItem {
        name: name.to_string(),
        id: entry.id.clone(),
        revision_date: revision,
    })
}

/// What the check on `now` reports for the items in `credentials`, given that
/// the last completed check covers `gap` days ([`gap_days`]).
///
/// An item that has just become overdue during a gap is reported as overdue
/// only: that says more than the stage it passed.
pub fn evaluate(credentials: &CredentialMap, now: DateTime<Utc>, gap: i64) -> Report {
    let today = now.date_naive();
    let mut report = Report::default();
    for (name, entries) in credentials {
        for entry in entries {
            if let Some(item) = due_item(name, entry, today) {
                report.tracked += 1;
                if item.days_left < 0 {
                    report.overdue.push(item);
                } else if stage_reached(item.days_left, gap) {
                    report.due.push(item);
                }
            }
            if let Some(item) = pending_item(name, entry, now) {
                report.pending.push(item);
            }
        }
    }
    report
        .due
        .sort_by(|a, b| (a.days_left, &a.name, &a.id).cmp(&(b.days_left, &b.name, &b.id)));
    report
        .overdue
        .sort_by(|a, b| (a.days_left, &a.name, &a.id).cmp(&(b.days_left, &b.name, &b.id)));
    report
        .pending
        .sort_by(|a, b| (a.revision_date, &a.name, &a.id).cmp(&(b.revision_date, &b.name, &b.id)));
    report
}

/// The gauges' numbers: items by state at `now`, whatever the last check said.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Counts {
    /// Seven days left or fewer, not yet overdue.
    pub due: usize,
    pub overdue: usize,
    pub pending: usize,
}

/// Count the items by state at `now`.
pub fn counts(credentials: &CredentialMap, now: DateTime<Utc>) -> Counts {
    let today = now.date_naive();
    let mut counts = Counts::default();
    for (name, entries) in credentials {
        for entry in entries {
            if let Some(item) = due_item(name, entry, today) {
                if item.days_left < 0 {
                    counts.overdue += 1;
                } else if item.days_left <= SOON_DAYS {
                    counts.due += 1;
                }
            }
            if pending_item(name, entry, now).is_some() {
                counts.pending += 1;
            }
        }
    }
    counts
}

// ── The schedule ──────────────────────────────────────────────────────────────

/// The next time of day `at` strictly after `now` (UTC): today's if it is
/// still to come, otherwise tomorrow's.
pub fn next_run(now: DateTime<Utc>, at: NaiveTime) -> DateTime<Utc> {
    let today = now.date_naive().and_time(at).and_utc();
    if today > now {
        today
    } else {
        today + chrono::Duration::days(1)
    }
}

/// Should a check run now because today's was missed? True when today's check
/// time has passed and the last completed check was before today (or there is
/// no record of one).
pub fn catch_up_due(now: DateTime<Utc>, at: NaiveTime, last_check: Option<NaiveDate>) -> bool {
    now.time() >= at && last_check.is_none_or(|last| last < now.date_naive())
}

// ── The state file ────────────────────────────────────────────────────────────

/// The content of the state file: the date of the last completed check.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct StateFile {
    last_check: NaiveDate,
}

/// Where the date of the last completed check is kept: `reminders_state.json`
/// in the directory of the agent key store (`keys_file`), written atomically
/// like it. Without a key store there is nothing to keep it in, and every
/// restart behaves like a first start.
pub struct Store {
    path: Option<PathBuf>,
    /// The first unreadable or missing file is logged, not every check.
    warned: AtomicBool,
}

impl Store {
    pub fn new(keys_file: Option<&Path>) -> Self {
        let path = keys_file.map(|keys| {
            keys.parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."))
                .join(STATE_FILE_NAME)
        });
        Self {
            path,
            warned: AtomicBool::new(false),
        }
    }

    /// The date of the last completed check, or `None` when there is no
    /// usable record: no file, an unreadable one or one that is not what this
    /// version writes. That is logged once.
    pub fn load(&self) -> Option<NaiveDate> {
        let path = self.path.as_ref()?;
        let raw = match std::fs::read(path) {
            Ok(raw) => raw,
            Err(e) => {
                if e.kind() == std::io::ErrorKind::NotFound {
                    self.warn_once(false, "has no record of an earlier rotation check yet");
                } else {
                    self.warn_once(true, "could not be read; treating it as no record");
                }
                return None;
            }
        };
        match crate::api::strict_json::parse_request::<StateFile>(&raw) {
            Ok(state) => Some(state.last_check),
            Err(_) => {
                self.warn_once(true, "is not valid; treating it as no record");
                None
            }
        }
    }

    fn warn_once(&self, warn: bool, what: &str) {
        if self.warned.swap(true, Ordering::Relaxed) {
            return;
        }
        if warn {
            tracing::warn!("The rotation reminders' state file {what}");
        } else {
            tracing::info!("The rotation reminders' state file {what}");
        }
    }

    /// Record that the check of `date` completed. A store without a path
    /// keeps nothing. The [`Durability`] says whether the file is confirmed on
    /// disk.
    pub fn save(&self, date: NaiveDate) -> std::io::Result<Durability> {
        let Some(path) = &self.path else {
            return Ok(Durability::Confirmed);
        };
        let json = serde_json::to_vec(&StateFile { last_check: date })
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        // data-inventory: reminders-state-file
        crate::keys::write_atomic(crate::durability::Store::Reminders, path, &json)
    }
}

// ── Running a check ───────────────────────────────────────────────────────────

/// What started a check (the `trigger` of its summary event).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trigger {
    /// The daily time came.
    Schedule,
    /// Ferrowarden started after today's time and today's check was not
    /// recorded.
    Startup,
    /// `POST /v1/admin/reminders/run`.
    Api,
}

impl Trigger {
    pub fn as_str(self) -> &'static str {
        match self {
            Trigger::Schedule => "schedule",
            Trigger::Startup => "startup",
            Trigger::Api => "api",
        }
    }
}

/// Why a check did not run to the end. Nothing was emitted or recorded, and
/// the next check tries again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Skipped {
    /// The vault is locked.
    Locked,
    /// The vault could not be synced, so what Ferrowarden knows may be stale.
    SyncFailed,
}

/// What a completed check found: the numbers behind its events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Summary {
    /// The UTC day the check ran for.
    pub date: NaiveDate,
    /// Days since the last completed check that this one covers.
    pub gap_days: i64,
    /// Items with a due date.
    pub tracked: usize,
    /// `rotation_due` events emitted.
    pub due: usize,
    /// `rotation_overdue` events emitted.
    pub overdue: usize,
    /// `rotation_pending` events emitted.
    pub pending: usize,
}

/// Runs the check and remembers when it last completed. One lives in the
/// application state; runs are serialized, so the scheduled check and a manual
/// one never overlap.
pub struct Runner {
    store: Store,
    /// Held for a whole run, so runs never overlap. It also keeps the day of
    /// the last completed check in memory, so that two runs on one day do not
    /// repeat a stage even when the state file cannot be kept (no key store,
    /// or a write that failed).
    lock: tokio::sync::Mutex<Option<NaiveDate>>,
}

impl Runner {
    pub fn new(keys_file: Option<&Path>) -> Self {
        Self {
            store: Store::new(keys_file),
            lock: tokio::sync::Mutex::new(None),
        }
    }

    #[cfg(test)]
    pub fn store(&self) -> &Store {
        &self.store
    }

    /// The day of the last completed check: the later of the one this
    /// process remembers and the one in the state file.
    pub async fn last_check(&self) -> Option<NaiveDate> {
        let remembered = *self.lock.lock().await;
        remembered.max(self.store.load())
    }

    /// Run the check at `now`: sync the vault, report what is due, overdue or
    /// pending (events, and one summary event for the notifier), and record
    /// the day as done. `replay` covers one day whatever the record says (a
    /// manual run that should report today's stages again).
    ///
    /// With the vault locked, or a sync that fails, nothing is emitted or
    /// recorded: that is logged, and the next check tries again.
    pub async fn run(
        &self,
        state: &AppState,
        now: DateTime<Utc>,
        trigger: Trigger,
        replay: bool,
    ) -> Result<Summary, Skipped> {
        let mut remembered = self.lock.lock().await;

        if state.is_locked().await && !crate::vault::refresh::reunlock_if_possible(state).await {
            tracing::warn!("The rotation check was skipped: the vault is locked");
            return Err(Skipped::Locked);
        }
        match crate::vault::refresh::refresh_synced(state).await {
            Ok(true) => {}
            Ok(false) => {
                tracing::warn!("The rotation check was skipped: the vault could not be synced");
                return Err(Skipped::SyncFailed);
            }
            Err(FerroError::VaultLocked) => {
                tracing::warn!("The rotation check was skipped: the vault is locked");
                return Err(Skipped::Locked);
            }
            Err(_) => {
                tracing::warn!("The rotation check was skipped: the vault could not be read");
                return Err(Skipped::SyncFailed);
            }
        }

        let today = now.date_naive();
        let gap = if replay {
            1
        } else {
            gap_days((*remembered).max(self.store.load()), today)
        };
        let report = evaluate(&*state.credentials.read().await, now, gap);
        emit(state, &report, today, gap, trigger);
        // Recorded after the events: a crash in between repeats a day's
        // reminders, where the other order would lose them. Remembered in
        // memory too, whether or not the file can be written.
        *remembered = Some((*remembered).map_or(today, |d| d.max(today)));
        // An unconfirmed save is counted and listed by `crate::durability`:
        // the check has no answer to a person to say it in, and the worst a
        // lost date does is repeat a day's reminders.
        match self.store.save(today) {
            Ok(durability) => {
                if durability.is_uncertain() {
                    tracing::warn!(
                        "The rotation check ran, and its date is recorded, but the file is not confirmed on disk; after a power failure the next start may repeat the check"
                    );
                }
            }
            Err(e) => tracing::warn!(
                error = %e,
                "The rotation check ran, but its date could not be recorded; the next start may repeat it"
            ),
        }
        Ok(Summary {
            date: today,
            gap_days: gap,
            tracked: report.tracked,
            due: report.due.len(),
            overdue: report.overdue.len(),
            pending: report.pending.len(),
        })
    }
}

/// The events of one check: one per item, then the summary.
fn emit(state: &AppState, report: &Report, today: NaiveDate, gap: i64, trigger: Trigger) {
    for item in &report.due {
        state.events.emit(due_event(Action::RotationDue, item));
    }
    for item in &report.overdue {
        state.events.emit(due_event(Action::RotationOverdue, item));
    }
    for item in &report.pending {
        state.events.emit(
            SecurityEvent::new(Action::RotationPending)
                .credentials([&item.name])
                .detail("item_id", item.id.as_str())
                .detail("revision_date", rfc3339(item.revision_date)),
        );
    }
    state
        .events
        .emit(summary_event(report, today, gap, trigger));
}

fn due_event(action: Action, item: &DueItem) -> SecurityEvent {
    SecurityEvent::new(action)
        .credentials([&item.name])
        .detail("item_id", item.id.as_str())
        .detail("due_date", item.due_date.to_string())
        .detail("days_left", item.days_left)
        .detail("rule", item.rule.as_str())
}

fn rfc3339(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

/// The `rotation_check` event: the counts, and the first [`LIST_LIMIT`] items
/// of each section for the digest. Names and dates, never a value.
pub fn summary_event(
    report: &Report,
    today: NaiveDate,
    gap: i64,
    trigger: Trigger,
) -> SecurityEvent {
    let due = |items: &[DueItem]| {
        items
            .iter()
            .take(LIST_LIMIT)
            .map(|i| {
                json!({
                    "credential": i.name,
                    "due_date": i.due_date.to_string(),
                    "days_left": i.days_left,
                })
            })
            .collect::<Vec<_>>()
    };
    let pending: Vec<_> = report
        .pending
        .iter()
        .take(LIST_LIMIT)
        .map(|i| {
            json!({
                "credential": i.name,
                "revision_date": rfc3339(i.revision_date),
            })
        })
        .collect();
    SecurityEvent::new(Action::RotationCheck)
        .detail("trigger", trigger.as_str())
        .detail("date", today.to_string())
        .detail("gap_days", gap)
        .detail("tracked", report.tracked)
        .detail("due_count", report.due.len())
        .detail("overdue_count", report.overdue.len())
        .detail("pending_count", report.pending.len())
        .detail("due", due(&report.due))
        .detail("overdue", due(&report.overdue))
        .detail("pending", pending)
}

// ── The task ──────────────────────────────────────────────────────────────────

/// The longest the task sleeps before looking at the clock again, so that a
/// clock that was set or a machine that slept does not delay a check by a day.
const MAX_SLEEP: Duration = Duration::from_secs(60);

/// Start the daily task. Returns `None` when `reminders.enabled` is off. The
/// task runs a check now if today's time has passed and today's check is not
/// recorded, then one every day at `reminders.check_at`, until `stop` says
/// true.
pub fn spawn(
    state: Arc<AppState>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> Option<tokio::task::JoinHandle<()>> {
    if !state.config.reminders.enabled {
        tracing::info!("Rotation reminders are off (reminders.enabled = false)");
        return None;
    }
    // Validated at startup; a value that does not parse cannot get here.
    let at = state.config.reminders.check_time()?;
    tracing::info!(
        check_at = %at.format("%H:%M"),
        "Rotation reminders: a check runs every day at this time (UTC)"
    );
    Some(tokio::spawn(async move {
        let now = Utc::now();
        // The first deadline comes from the same `now` as the startup
        // decision: if today's time had not come yet, today's check stays
        // ahead even if the time passes while the state file is read.
        let mut next = next_run(now, at);
        if catch_up_due(now, at, state.reminders.last_check().await) {
            let _ = state
                .reminders
                .run(&state, now, Trigger::Startup, false)
                .await;
        }
        loop {
            loop {
                let wait = (next - Utc::now())
                    .to_std()
                    .unwrap_or(Duration::ZERO)
                    .min(MAX_SLEEP);
                if wait.is_zero() {
                    break;
                }
                tokio::select! {
                    _ = stop.wait_for(|stopped| *stopped) => {
                        tracing::info!("Rotation reminders stopped");
                        return;
                    }
                    () = tokio::time::sleep(wait) => {}
                }
            }
            if *stop.borrow() {
                return;
            }
            let _ = state
                .reminders
                .run(&state, Utc::now(), Trigger::Schedule, false)
                .await;
            next = next_run(Utc::now(), at);
        }
    }))
}

#[cfg(test)]
mod tests;
