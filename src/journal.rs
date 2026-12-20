//! The audit journal: a local, append-only, hash-chained record of the
//! audit-critical changes, written to disk **before** the change is answered
//! (#35, part a).
//!
//! The event stream (`events`) is best-effort: a queue that can fill, sinks
//! that can fail, a process that can be killed between a change and its
//! event. The journal is the record that does not depend on any of that.
//!
//! **Write-ahead.** A change that the journal covers is made in three steps:
//!
//! 1. an **intent** record, the change's event as it is known before the
//!    change, is appended and synced to disk ([`Journal::intent`]);
//! 2. the change is made;
//! 3. an **outcome** record, the change's final event, is appended and synced
//!    ([`Journal::outcome`]), and only then is the change answered.
//!
//! The outcome is an attempt: when it cannot be written the change has been
//! made, so it is answered as made and the failure is alarmed; the intent then
//! stays open and the next start reports it as unknown.
//!
//! A process killed between 1 and 3 leaves an intent with no outcome. The
//! next start finds it, appends an **unknown** record for it, and reports it
//! (`journal_outcome_unknown`): the change may or may not have been made, and
//! the record says so. No change the journal covers can happen with no record
//! of it.
//!
//! An intent whose write failed outright is not in the journal, and what came
//! of its change (a refusal, or a change that only takes access away) is then
//! written as an `event` record with the note `intent: not_written`, with no
//! operation id. An `outcome` record always closes an intent that is there.
//!
//! **Fail closed, for what widens access.** When the intent cannot be written
//! (disk full, an I/O error), a change that grants or widens access
//! ([`Effect::Widens`]) is refused, and nothing changes. A change that only
//! takes access away ([`Effect::Reduces`]: revoking a key or a grant, denying,
//! locking the vault, removing an approver, deleting a target) still happens:
//! a full disk must never stop anyone from cutting off a compromised agent,
//! and such a change waits at most [`REDUCE_WAIT`] for a disk that hangs.
//! Every failure is counted, logged, reported as `journal_failed` and shown in
//! the status until a write works again.
//!
//! **Notes.** What is not a change somebody asks for, or must never be held up
//! (a forward that sent a credential, an expiry, a sign-in), gets one record
//! with no intent ([`Journal::note`], [`Journal::note_forward`]). A note
//! refuses nothing: one that cannot be written is counted and alarmed. Notes
//! may take at most [`NOTE_QUEUE`] places of the queue, so they never crowd
//! out a change, and they are in the queue's order: a change whose outcome is
//! on the disk has every note queued before it on the disk too, or its failure
//! was alarmed.
//!
//! **Batches.** The writer takes the records that wait together (at most
//! [`BATCH_MAX`]), writes them and syncs once. Each caller is answered after
//! the sync; a batch that fails fails for every record in it.
//!
//! **The chain.** Each record is one JSON line holding the SHA-384 of the line
//! before it (`prev`), across segment files, from the first record ever
//! written (whose `prev` is 48 zero bytes). A line that was changed, removed
//! or inserted breaks the chain at that point. The start checks the newest
//! segment and reports a break or a torn last line (a write the process did
//! not finish). A write that failed part way is cut back before the chain
//! goes on in a new segment, so no record that was not synced stays behind
//! it. Segments are never deleted here: the archive (`crate::archive`)
//! deletes one once the store holds it, and without an archive they stay.
//!
//! **Segments.** `segment-<first seq>.jsonl` in the journal directory. Every
//! start opens a new one; a segment is also closed when it passes
//! [`SEGMENT_MAX_BYTES`]. Its first record (`open`) names the segment before it
//! and how that one ended, and lists the intents still open, so the newest
//! segment alone says which intents have no outcome. A clean stop ends a
//! segment with a `seal` record. The start reads back to the newest segment
//! whose `open` record can be read, so a torn `open` loses no intent.
//!
//! **One process.** The directory has a lock file (`journal.lock`) whose
//! exclusive lock the process holds while it runs: a second process on the
//! same directory is refused at its start.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use chrono::{SecondsFormat, Utc};
use serde_json::{json, Value};
use tokio::sync::oneshot;

use crate::digest::{hex, sha384, Digest};
use crate::error::{FerroError, FerroResult};
use crate::events::{Action, EventLog, Outcome, SecurityEvent};

/// The record format.
const VERSION: u64 = 1;

/// A segment is closed, and a new one opened, once it is past this size.
pub const SEGMENT_MAX_BYTES: u64 = 64 * 1024 * 1024;

/// A `journal_failed` event and its log line at most this often.
const ALARM_INTERVAL: Duration = Duration::from_secs(60);

/// How long a change that only takes access away waits for its records,
/// its intent and its outcome together.
pub const REDUCE_WAIT: Duration = Duration::from_secs(5);

/// How long anything else waits for its record: a change that widens access
/// is refused past it.
pub const WRITE_WAIT: Duration = Duration::from_secs(10);

/// How many records may wait for the writer thread; past that the journal
/// counts as failing.
const QUEUE_LEN: usize = 1024;

/// How many of the [`QUEUE_LEN`] places notes may take: the rest is kept for
/// the changes, which are refused when their intent finds no place.
const NOTE_QUEUE: usize = QUEUE_LEN / 2;

/// How long a forward waits for its note before it is answered anyway.
const NOTE_WAIT: Duration = Duration::from_secs(2);

/// The most records written with one sync.
const BATCH_MAX: usize = 256;

/// A batch takes no more records once their events are this many bytes
/// together. A segment is only ended between batches, so this bounds how far
/// one passes [`SEGMENT_MAX_BYTES`]: the review tool refuses one much larger.
const BATCH_MAX_BYTES: usize = 4 * 1024 * 1024;

/// The lock file in the journal directory.
pub const LOCK_FILE: &str = "journal.lock";

/// The note of an outcome whose intent is not in the journal.
const INTENT_NOT_WRITTEN: &str = "not_written";

/// The `prev` of the very first record.
const GENESIS: Digest = [0u8; crate::digest::LEN];

/// What a change does to access, which decides what a failed intent means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    /// Grants or widens access: refused when its intent cannot be written.
    Widens,
    /// Only takes access away: made even when its intent cannot be written.
    Reduces,
}

/// A change in progress: the intent that was written for it, if one was.
#[derive(Debug)]
#[must_use = "a change's outcome has to be written with Journal::outcome"]
pub struct Op {
    id: Option<String>,
    /// For a change that only takes access away: when its waiting ends.
    deadline: Option<Instant>,
}

impl Op {
    /// The id the intent and the outcome share (none: no intent was written).
    #[cfg(test)]
    pub fn id(&self) -> Option<&str> {
        self.id.as_deref()
    }
}

/// How the segment before this run's ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreviousEnd {
    /// There was none: the journal is new.
    None,
    /// With a `seal` record: a clean stop.
    Sealed,
    /// Without one: the process stopped without a clean stop.
    Unsealed,
    /// With a line the process did not finish writing.
    Torn,
    /// With a record whose chain does not hold: changed, removed or inserted.
    Broken,
}

impl PreviousEnd {
    pub fn as_str(self) -> &'static str {
        match self {
            PreviousEnd::None => "none",
            PreviousEnd::Sealed => "sealed",
            PreviousEnd::Unsealed => "unsealed",
            PreviousEnd::Torn => "torn",
            PreviousEnd::Broken => "broken",
        }
    }
}

/// What the start found in the journal.
#[derive(Debug)]
pub struct Recovery {
    pub previous_end: PreviousEnd,
    /// The `seq` of the first record whose chain does not hold.
    pub broken_at: Option<u64>,
    /// The intents with no outcome: the intent's event, and its op id. Each
    /// already has an `unknown` record; the caller reports each.
    pub unknown: Vec<(String, Value)>,
}

/// The journal's health: written by the writer thread after each job (so in
/// the order of the writes), and marked failing by a caller whose write did
/// not finish in time; read without a lock.
#[derive(Debug, Default)]
struct Health {
    /// The last write failed, or one is stalled.
    failing: AtomicBool,
    /// The size of every segment, in bytes.
    bytes: AtomicU64,
    /// The number in the name of the segment being written: every segment
    /// numbered below it is complete, and can be archived.
    live: AtomicU64,
    /// Notes in the queue.
    notes: AtomicUsize,
}

/// What a failed write raises: a count, and at most once a minute a log line
/// and a `journal_failed` event. Shared with the writer thread, which raises
/// it for the records nobody waits for.
struct Alarm {
    events: Arc<EventLog>,
    failures: AtomicU64,
    last: Mutex<Option<Instant>>,
    /// The action of a note that found no place in the queue, to be reported
    /// by the writer thread (a note may be made under a lock, where nothing
    /// may be logged).
    lost_note: Mutex<Option<Action>>,
}

impl Alarm {
    fn new(events: Arc<EventLog>) -> Self {
        Self {
            events,
            failures: AtomicU64::new(0),
            last: Mutex::new(None),
            lost_note: Mutex::new(None),
        }
    }

    /// A write failed. The error text is the operating system's and names no
    /// value.
    fn raise(&self, action: Action, error: &io::Error) {
        self.failures.fetch_add(1, Ordering::Relaxed);
        self.report(action, error);
    }

    fn report(&self, action: Action, error: &io::Error) {
        let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        if last.is_some_and(|t| t.elapsed() < ALARM_INTERVAL) {
            return;
        }
        *last = Some(Instant::now());
        drop(last);
        tracing::error!(
            action = action.as_str(),
            "the audit journal could not be written ({error}): changes that widen access are refused until it can"
        );
        self.events.emit(
            SecurityEvent::new(Action::JournalFailed)
                .outcome(Outcome::Failure)
                .detail("for_action", action.as_str())
                .detail("failures", self.failures.load(Ordering::Relaxed)),
        );
    }

    /// A note found no place: counted now, reported by the writer thread.
    fn note_lost(&self, action: Action) {
        self.failures.fetch_add(1, Ordering::Relaxed);
        *self
            .lost_note
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(action);
    }

    fn report_lost_note(&self) {
        let lost = self
            .lost_note
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(action) = lost {
            self.report(action, &io::Error::other("the journal's queue is full"));
        }
    }
}

/// A record for the writer thread.
struct Append {
    kind: Kind,
    op: Option<String>,
    action: Action,
    value: Value,
    /// It counts against [`NOTE_QUEUE`].
    note: bool,
    /// None: nobody waits, the writer thread raises the alarm itself.
    reply: Option<oneshot::Sender<io::Result<()>>>,
}

/// One piece of work for the writer thread.
enum Job {
    Append(Append),
    Seal {
        reply: oneshot::Sender<io::Result<()>>,
    },
    /// End the segment now if it holds more than its `open` record, so what
    /// was written so far can be archived.
    Rotate {
        reply: oneshot::Sender<io::Result<()>>,
    },
    /// Measure the size again: the archive removed uploaded segments.
    Remeasure,
}

/// The journal. Off (every call succeeds and writes nothing) when no
/// directory is configured: then nothing is promised, and the `startup`
/// event says so.
///
/// Every record goes through one queue to one writer thread, so records are
/// written in the order they were asked for (an intent is always before its
/// outcome, even when its caller stopped waiting), and no caller waits
/// longer than [`WRITE_WAIT`] (or [`REDUCE_WAIT`] for a change that only
/// takes access away): a disk that hangs cannot hold a lock of the caller's
/// for longer than that.
pub struct Journal {
    queue: Option<SyncSender<Job>>,
    /// The writer itself, which only the writer thread uses (and tests).
    writer: Option<Arc<Mutex<Writer>>>,
    /// The directory of the segments.
    dir: Option<PathBuf>,
    /// The journal's id: random, made when the journal began and carried in
    /// every `open` record. The archive's object keys hold it, so two
    /// journals never share a key.
    journal_id: String,
    health: Arc<Health>,
    alarm: Arc<Alarm>,
    warn_bytes: u64,
    /// The size warning was logged and the size has not dropped under the
    /// limit since.
    size_warned: AtomicBool,
    /// The directory's lock, held for the life of the process: no second
    /// process writes the same journal.
    _dir_lock: Option<File>,
}

/// What the status shows of the journal (`GET /v1/admin/status`, the status
/// page): numbers and flags only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct Status {
    pub on: bool,
    pub failing: bool,
    pub failures: u64,
    pub bytes: u64,
    pub over_limit: bool,
}

impl std::fmt::Debug for Journal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Journal")
            .field("on", &self.writer.is_some())
            .field("failures", &self.failures())
            .finish_non_exhaustive()
    }
}

impl Journal {
    /// A journal that writes nothing.
    pub fn off(events: Arc<EventLog>) -> Self {
        Self {
            queue: None,
            writer: None,
            dir: None,
            journal_id: String::new(),
            health: Arc::new(Health::default()),
            alarm: Arc::new(Alarm::new(events)),
            warn_bytes: u64::MAX,
            size_warned: AtomicBool::new(false),
            _dir_lock: None,
        }
    }

    /// Open the journal in `dir` (made if missing, owner-only), lock it
    /// against a second process, check the segments since the last `open`
    /// record that can be read, start a new segment and the writer thread.
    /// The intents left with no outcome get their `unknown` records here;
    /// reporting them is the caller's.
    ///
    /// An error means the journal cannot be written at all (or another
    /// process has it): the start stops, since every change that widens
    /// access would be refused.
    pub fn open(
        dir: &Path,
        warn_bytes: u64,
        events: Arc<EventLog>,
    ) -> io::Result<(Self, Recovery)> {
        let dir_lock = lock_dir(dir)?;
        let (writer, recovery) = Writer::open(dir)?;
        let health = Arc::new(Health::default());
        health.bytes.store(writer.total_bytes, Ordering::Relaxed);
        health.live.store(writer.first_seq, Ordering::Relaxed);
        let journal_id = writer.journal_id.clone();
        let writer = Arc::new(Mutex::new(writer));
        let (queue, jobs) = std::sync::mpsc::sync_channel(QUEUE_LEN);
        let alarm = Arc::new(Alarm::new(events));
        {
            let (writer, health, alarm) = (writer.clone(), health.clone(), alarm.clone());
            std::thread::Builder::new()
                .name("audit-journal".to_string())
                .spawn(move || run_writer(&writer, &health, &alarm, &jobs))?;
        }
        let journal = Self {
            queue: Some(queue),
            writer: Some(writer),
            dir: Some(dir.to_path_buf()),
            journal_id,
            health,
            alarm,
            warn_bytes,
            size_warned: AtomicBool::new(false),
            _dir_lock: Some(dir_lock),
        };
        journal.warn_if_over_limit();
        Ok((journal, recovery))
    }

    /// Have the `events_dropped` events the event log makes recorded here too
    /// (best effort: they say events were lost, which the journal can show
    /// when the sinks cannot). At most one is on its way at a time: one that
    /// comes while another is being written is left to the event stream, so a
    /// slow disk cannot pile up work.
    pub fn record_events_dropped(self: &Arc<Self>) {
        if !self.is_on() {
            return;
        }
        let weak = Arc::downgrade(self);
        let busy = Arc::new(AtomicBool::new(false));
        self.alarm.events.attach_tap(Box::new(move |event| {
            let Some(journal) = weak.upgrade() else {
                return;
            };
            if busy.swap(true, Ordering::AcqRel) {
                return;
            }
            let event = event.clone();
            let busy = busy.clone();
            tokio::spawn(async move {
                let _ = journal.record(&event).await;
                busy.store(false, Ordering::Release);
            });
        }));
    }

    /// Tests: make every write fail (or work again).
    #[cfg(test)]
    pub(crate) fn fail_writes(&self, fail: bool) {
        if let Some(writer) = &self.writer {
            lock(writer).fail = fail;
        }
    }

    /// Whether the journal writes anything.
    pub fn is_on(&self) -> bool {
        self.queue.is_some()
    }

    /// How many writes failed (or did not finish in time) since the start.
    pub fn failures(&self) -> u64 {
        self.alarm.failures.load(Ordering::Relaxed)
    }

    /// Whether the last write failed, or one is stalled.
    pub fn is_failing(&self) -> bool {
        self.health.failing.load(Ordering::Relaxed)
    }

    /// The size of every segment, in bytes, as of the last write. It is
    /// measured again from the directory at each new segment (each start,
    /// each 64 MiB): segments moved away drop out of it then.
    pub fn bytes(&self) -> u64 {
        self.health.bytes.load(Ordering::Relaxed)
    }

    /// Whether the segments together are past the configured limit.
    pub fn over_limit(&self) -> bool {
        self.bytes() > self.warn_bytes
    }

    /// What the status shows.
    pub fn status(&self) -> Status {
        Status {
            on: self.is_on(),
            failing: self.is_failing(),
            failures: self.failures(),
            bytes: self.bytes(),
            over_limit: self.over_limit(),
        }
    }

    /// Log the size warning once each time the segments pass the limit.
    fn warn_if_over_limit(&self) {
        if self.over_limit() {
            if !self.size_warned.swap(true, Ordering::Relaxed) {
                tracing::warn!(
                    bytes = self.bytes(),
                    limit = self.warn_bytes,
                    "the audit journal is past audit.journal_warn_bytes; without the archive (audit.s3) Ferrowarden never deletes segments, so archive or remove old ones when they are safely kept elsewhere; with it, segments waiting for upload pile up while uploads fail"
                );
            }
        } else {
            self.size_warned.store(false, Ordering::Relaxed);
        }
    }

    /// Write the intent of a change, before it is made. `Err` only for an
    /// [`Effect::Widens`] change whose intent could not be written within
    /// [`WRITE_WAIT`]: refuse it (its refusal is queued after the intent, so
    /// an intent that lands late is closed).
    ///
    /// An [`Effect::Reduces`] change gets its op either way, and its intent
    /// and outcome share one [`REDUCE_WAIT`]: a disk that hangs must not hold
    /// up a revocation.
    pub async fn intent(&self, effect: Effect, event: &SecurityEvent) -> FerroResult<Op> {
        let deadline = match effect {
            Effect::Reduces => Some(Instant::now() + REDUCE_WAIT),
            Effect::Widens => None,
        };
        if !self.is_on() {
            return Ok(Op { id: None, deadline });
        }
        let Some(id) = crate::approvals::new_id() else {
            self.alarm(
                event.event.action,
                &io::Error::other("the system's random generator failed"),
            );
            return match effect {
                Effect::Widens => Err(FerroError::JournalUnavailable),
                Effect::Reduces => Ok(Op { id: None, deadline }),
            };
        };
        let wait = match deadline {
            Some(d) => d.saturating_duration_since(Instant::now()),
            None => WRITE_WAIT,
        };
        if let Err(e) = self
            .submit(Kind::Intent, Some(id.clone()), event, wait)
            .await
        {
            self.alarm(event.event.action, &e);
            if effect == Effect::Widens {
                // Closed in order behind the intent, whenever that lands.
                let refused = event
                    .clone()
                    .failed_with(&FerroError::JournalUnavailable)
                    .status(503);
                self.enqueue(Kind::Outcome, Some(id), &refused);
                return Err(FerroError::JournalUnavailable);
            }
        }
        Ok(Op {
            id: Some(id),
            deadline,
        })
    }

    /// Write the outcome of a change, after it was made and before it is
    /// answered. This is an attempt: a failure is alarmed and the answer goes
    /// out without a synced outcome (the change was made; refusing now would
    /// misstate it). The intent then stays without an outcome, and the next
    /// start reports it as unknown. A change whose intent could not be
    /// written gets its outcome as an `event` record (the writer thread knows
    /// which intents it wrote). A reducing change waits only for
    /// what is left of its [`REDUCE_WAIT`].
    pub async fn outcome(&self, op: Op, event: &SecurityEvent) {
        if !self.is_on() {
            return;
        }
        let kind = if op.id.is_some() {
            Kind::Outcome
        } else {
            Kind::Event
        };
        let wait = match op.deadline {
            Some(d) => d.saturating_duration_since(Instant::now()),
            None => WRITE_WAIT,
        };
        if wait.is_zero() {
            // The budget went on the intent: queued, in order, unwaited.
            self.enqueue(kind, op.id, event);
            return;
        }
        if let Err(e) = self.submit(kind, op.id, event, wait).await {
            self.alarm(event.event.action, &e);
        }
    }

    /// [`outcome`](Self::outcome) from a blocking thread (inside
    /// `spawn_blocking`), for a change made there: the outcome is written by
    /// the task that made the change, whatever happens to the request. The
    /// wait is bounded as for `outcome`.
    pub fn outcome_blocking(&self, op: Op, event: &SecurityEvent) {
        if !self.is_on() {
            return;
        }
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => handle.block_on(self.outcome(op, event)),
            Err(_) => {
                let kind = if op.id.is_some() {
                    Kind::Outcome
                } else {
                    Kind::Event
                };
                self.enqueue(kind, op.id, event);
            }
        }
    }

    /// [`outcome`](Self::outcome) for a change that may have been refused
    /// before it was attempted: with no `Op` (no intent was taken) nothing is
    /// written.
    pub async fn finish(&self, op: Option<Op>, event: &SecurityEvent) {
        if let Some(op) = op {
            self.outcome(op, event).await;
        }
    }

    /// Write one event that has no change of its own to wait for (`startup`,
    /// `shutdown`, `events_dropped`, ...), waiting at most [`WRITE_WAIT`].
    /// `Err` when it could not be written; it is also alarmed.
    pub async fn record(&self, event: &SecurityEvent) -> io::Result<()> {
        if !self.is_on() {
            return Ok(());
        }
        let result = self.submit(Kind::Event, None, event, WRITE_WAIT).await;
        if let Err(e) = &result {
            self.alarm(event.event.action, e);
        }
        result
    }

    /// [`record`](Self::record) for a change that only took access away
    /// (a lock no intent was taken for, an approver locked by the system):
    /// it waits at most [`REDUCE_WAIT`], and a failure is only alarmed.
    pub async fn record_reduced(&self, event: &SecurityEvent) {
        if !self.is_on() {
            return;
        }
        if let Err(e) = self.submit(Kind::Event, None, event, REDUCE_WAIT).await {
            self.alarm(event.event.action, &e);
        }
    }

    /// Write one record of something that is refused and held up by nothing:
    /// an expiry, a revocation that followed from another change, a sign-in.
    /// It is queued, in order, and not waited for. Never blocks and never
    /// logs, so it may be called under a lock; a note that cannot be written
    /// is counted and alarmed by the writer thread.
    pub fn note(&self, event: &SecurityEvent) {
        self.queue_note(event, None);
    }

    /// [`note`](Self::note) for a forward that sent a credential: waited for,
    /// so that the answer comes after the record, but for at most
    /// [`NOTE_WAIT`], and not at all while the journal is failing. The forward
    /// is answered either way: the credential has been used.
    pub async fn note_forward(&self, event: &SecurityEvent) {
        if !self.is_on() {
            return;
        }
        if self.is_failing() {
            self.note(event);
            return;
        }
        let (reply, answer) = oneshot::channel();
        if !self.queue_note(event, Some(reply)) {
            return;
        }
        match self.wait_for(answer, NOTE_WAIT).await {
            Ok(()) => self.warn_if_over_limit(),
            Err(e) => self.alarm(event.event.action, &e),
        }
    }

    /// Queue a note, if there is a place for it.
    fn queue_note(
        &self,
        event: &SecurityEvent,
        reply: Option<oneshot::Sender<io::Result<()>>>,
    ) -> bool {
        let Some(queue) = &self.queue else {
            return false;
        };
        let action = event.event.action;
        let Ok(value) = to_value(event) else {
            self.alarm.note_lost(action);
            return false;
        };
        let placed = self.health.notes.fetch_add(1, Ordering::AcqRel) < NOTE_QUEUE
            && queue
                .try_send(Job::Append(Append {
                    kind: Kind::Event,
                    op: None,
                    action,
                    value,
                    note: true,
                    reply,
                }))
                .is_ok();
        if !placed {
            self.health.notes.fetch_sub(1, Ordering::AcqRel);
            self.health.failing.store(true, Ordering::Relaxed);
            self.alarm.note_lost(action);
        }
        placed
    }

    /// End the current segment with a `seal` record: the clean stop. Waits
    /// at most [`WRITE_WAIT`]; a failure is alarmed like any other write.
    pub async fn seal(&self) -> io::Result<()> {
        let Some(queue) = &self.queue else {
            return Ok(());
        };
        let (reply, answer) = oneshot::channel();
        let result = match queue.try_send(Job::Seal { reply }) {
            Ok(()) => self.wait_for(answer, WRITE_WAIT).await,
            Err(e) => Err(self.not_queued(&e)),
        };
        if let Err(e) = &result {
            self.alarm(Action::Shutdown, e);
        }
        result
    }

    /// End the segment being written if it holds more than its `open`
    /// record, and start a new one: everything written so far is then in
    /// complete segments, numbered below [`live_segment`](Self::live_segment).
    /// Waits at most [`WRITE_WAIT`].
    /// A failure is alarmed like any other write.
    pub async fn rotate(&self) -> io::Result<()> {
        let Some(queue) = &self.queue else {
            return Ok(());
        };
        let (reply, answer) = oneshot::channel();
        let result = match queue.try_send(Job::Rotate { reply }) {
            Ok(()) => self.wait_for(answer, WRITE_WAIT).await,
            Err(e) => Err(self.not_queued(&e)),
        };
        if let Err(e) = &result {
            self.alarm(Action::AuditUploadFailed, e);
        }
        result
    }

    /// The number of the segment being written. Read it before listing the
    /// directory: every segment numbered below it is complete.
    pub fn live_segment(&self) -> u64 {
        self.health.live.load(Ordering::Relaxed)
    }

    /// The directory of the segments, when the journal is on.
    pub fn dir(&self) -> Option<&Path> {
        self.dir.as_deref()
    }

    /// The journal's id (empty when it is off).
    pub fn id(&self) -> &str {
        &self.journal_id
    }

    /// Have the size measured again (the archive removed segments). Not
    /// waited for; skipped when the queue is full.
    pub fn remeasure(&self) {
        if let Some(queue) = &self.queue {
            let _ = queue.try_send(Job::Remeasure);
        }
    }

    /// Queue one record and wait at most `wait` for it to be written and
    /// synced. A write that does not finish in time stays queued, and lands
    /// in order if the disk comes back; until then the journal shows as
    /// failing.
    async fn submit(
        &self,
        kind: Kind,
        op: Option<String>,
        event: &SecurityEvent,
        wait: Duration,
    ) -> io::Result<()> {
        let Some(queue) = &self.queue else {
            return Ok(());
        };
        let value = to_value(event)?;
        let (reply, answer) = oneshot::channel();
        let job = Job::Append(Append {
            kind,
            op,
            action: event.event.action,
            value,
            note: false,
            reply: Some(reply),
        });
        let result = match queue.try_send(job) {
            Ok(()) => self.wait_for(answer, wait).await,
            Err(e) => Err(self.not_queued(&e)),
        };
        if result.is_ok() {
            self.warn_if_over_limit();
        }
        result
    }

    /// Queue one record and do not wait for it.
    fn enqueue(&self, kind: Kind, op: Option<String>, event: &SecurityEvent) {
        let Some(queue) = &self.queue else {
            return;
        };
        let Ok(value) = to_value(event) else {
            return;
        };
        let job = Job::Append(Append {
            kind,
            op,
            action: event.event.action,
            value,
            note: false,
            reply: None,
        });
        if let Err(e) = queue.try_send(job) {
            let e = self.not_queued(&e);
            self.alarm(event.event.action, &e);
        }
    }

    async fn wait_for(
        &self,
        answer: oneshot::Receiver<io::Result<()>>,
        wait: Duration,
    ) -> io::Result<()> {
        match tokio::time::timeout(wait, answer).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(io::Error::other("the journal writer stopped")),
            Err(_) => {
                self.health.failing.store(true, Ordering::Relaxed);
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the journal write did not finish in time",
                ))
            }
        }
    }

    /// A job the queue did not take: it is full (the disk is far behind) or
    /// the writer is gone. Either way the journal is failing.
    fn not_queued<T>(&self, e: &TrySendError<T>) -> io::Error {
        self.health.failing.store(true, Ordering::Relaxed);
        match e {
            TrySendError::Full(_) => {
                io::Error::new(io::ErrorKind::WouldBlock, "the journal's queue is full")
            }
            TrySendError::Disconnected(_) => io::Error::other("the journal writer stopped"),
        }
    }

    /// A write failed: counted, and (at most once a minute) logged and
    /// reported as `journal_failed`. The writer (or the wait) marks the
    /// journal failing.
    fn alarm(&self, action: Action, error: &io::Error) {
        self.alarm.raise(action, error);
    }
}

/// `first` and the records that wait behind it, up to [`BATCH_MAX`] and
/// [`BATCH_MAX_BYTES`]. A job that is not a record ends the batch and is put
/// in `next`.
fn gather(first: Append, jobs: &Receiver<Job>, next: &mut Option<Job>) -> Vec<Append> {
    let mut bytes = encoded_len(&first.value);
    let mut batch = vec![first];
    while batch.len() < BATCH_MAX && bytes < BATCH_MAX_BYTES {
        match jobs.try_recv() {
            Ok(Job::Append(more)) => {
                bytes += encoded_len(&more.value);
                batch.push(more);
            }
            Ok(other) => {
                *next = Some(other);
                break;
            }
            Err(_) => break,
        }
    }
    batch
}

/// The writer thread: the jobs in the order they were queued, until the
/// journal is dropped. The records that wait together are written with one
/// sync. The health is set after each write, so it follows the order of the
/// writes, and before anybody is answered.
fn run_writer(writer: &Mutex<Writer>, health: &Health, alarm: &Alarm, jobs: &Receiver<Job>) {
    // What was taken from the queue while a batch was gathered and is not a
    // record: it comes after that batch.
    let mut next: Option<Job> = None;
    while let Some(job) = next.take().or_else(|| jobs.recv().ok()) {
        let mut w = lock(writer);
        let mut batch = Vec::new();
        let (result, reply) = match job {
            Job::Append(first) => {
                batch = gather(first, jobs, &mut next);
                let notes = batch.iter().filter(|a| a.note).count();
                health.notes.fetch_sub(notes, Ordering::AcqRel);
                (w.append(&batch), None)
            }
            Job::Seal { reply } => (w.seal(), Some(reply)),
            Job::Rotate { reply } => (w.rotate(), Some(reply)),
            Job::Remeasure => {
                w.remeasure();
                health.bytes.store(w.total_bytes, Ordering::Relaxed);
                continue;
            }
        };
        match &result {
            Ok(()) => {
                health.failing.store(false, Ordering::Relaxed);
                health.bytes.store(w.total_bytes, Ordering::Relaxed);
                // Only after a write that succeeded: the segment being
                // written then begins with a synced `open` record, so the
                // ones numbered below it may be archived and removed.
                health.live.store(w.first_seq, Ordering::Relaxed);
            }
            Err(_) => health.failing.store(true, Ordering::Relaxed),
        }
        drop(w);
        for record in batch {
            let one = match &result {
                Ok(()) => Ok(()),
                Err(e) => Err(io::Error::new(e.kind(), e.to_string())),
            };
            match (record.reply, one) {
                (Some(reply), one) => {
                    let _ = reply.send(one);
                }
                (None, Err(e)) => alarm.raise(record.action, &e),
                (None, Ok(())) => {}
            }
        }
        if let Some(reply) = reply {
            let _ = reply.send(result);
        }
        alarm.report_lost_note();
    }
}

/// How many bytes `value` is as JSON, without writing it anywhere.
fn encoded_len(value: &Value) -> usize {
    struct Count(usize);
    impl Write for Count {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0 += bytes.len();
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    // A value that cannot be written ends the batch: the write itself will
    // say what is wrong with it.
    match serde_json::to_writer(&mut count, value) {
        Ok(()) => count.0,
        Err(_) => BATCH_MAX_BYTES,
    }
}

fn to_value(event: &SecurityEvent) -> io::Result<Value> {
    serde_json::to_value(event)
        .map_err(|e| io::Error::other(format!("the event could not be serialized: {e}")))
}

/// Make `dir` (owner-only) and take its lock file's exclusive lock: a second
/// process on the same directory (an overlapping restart, a second instance
/// on the same volume) is refused before it reads or changes anything.
fn lock_dir(dir: &Path) -> io::Result<File> {
    // data-inventory: audit-journal
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // data-inventory: audit-journal
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    // data-inventory: audit-journal-lock
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(dir.join(LOCK_FILE))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "another process has the audit journal open",
        )),
        Err(std::fs::TryLockError::Error(e)) => Err(e),
    }
}

fn lock(writer: &Mutex<Writer>) -> std::sync::MutexGuard<'_, Writer> {
    // A poisoned lock means a write panicked; the writer notices a half
    // written line itself (`broken`) and opens a new segment.
    writer.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Open,
    Intent,
    Outcome,
    Unknown,
    Event,
    Seal,
}

impl Kind {
    fn as_str(self) -> &'static str {
        match self {
            Kind::Open => "open",
            Kind::Intent => "intent",
            Kind::Outcome => "outcome",
            Kind::Unknown => "unknown",
            Kind::Event => "event",
            Kind::Seal => "seal",
        }
    }
}

/// The open segment, and the chain's state.
struct Writer {
    dir: PathBuf,
    file: File,
    segment: String,
    /// The number in the segment's name: the `seq` of its first record.
    first_seq: u64,
    /// The records written to this segment.
    records: u64,
    /// See [`Journal::id`].
    journal_id: String,
    /// The bytes of this segment that were written and synced: the length
    /// it is cut back to when a write failed part way.
    segment_bytes: u64,
    total_bytes: u64,
    /// The `seq` the next record gets.
    seq: u64,
    /// The SHA-384 of the last line written.
    prev: Digest,
    /// The intents with no outcome yet: op id → intent event.
    pending: BTreeMap<String, Value>,
    /// A write failed: the segment may end in a partial or unsynced line, so
    /// the next write cuts it back to its last synced record and goes on in
    /// a new segment.
    broken: bool,
    /// The segment was sealed: the next write opens a new one.
    sealed: bool,
    /// Set by tests only ([`Journal::fail_writes`]): every write fails.
    fail: bool,
}

impl Writer {
    fn open(dir: &Path) -> io::Result<(Self, Recovery)> {
        let mut segments = list_segments(dir)?;
        // A segment the last run made and wrote nothing into (it stopped
        // between the file and its first record): there is nothing in it to
        // keep, and its name is the one this run's segment needs.
        if let Some((_, newest)) = segments.last() {
            if std::fs::metadata(newest)?.len() == 0 {
                // data-inventory: audit-journal
                std::fs::remove_file(newest)?;
                segments.pop();
            }
        }
        let total_bytes = segments_bytes(&segments)?;
        let scan = scan(&segments)?;
        let previous = segments
            .last()
            .map(|(_, p)| file_name(p))
            .unwrap_or_default();
        let mut writer = Writer::start_segment(dir, scan.next_seq, scan.prev, total_bytes)?;
        writer.pending = scan.pending;
        writer.journal_id = scan.journal_id.unwrap_or_else(new_journal_id);
        let mut note = json!({
            "previous_segment": previous,
            "previous_end": scan.end.as_str(),
        });
        if let Some(at) = scan.broken_at {
            note["broken_at"] = json!(at);
        }
        writer.write_open(note)?;
        // Every intent the last run left open is closed here as unknown.
        let unknown: Vec<(String, Value)> =
            std::mem::take(&mut writer.pending).into_iter().collect();
        for (op, event) in &unknown {
            writer.write_record(Kind::Unknown, Some(op), Some(event.clone()), None)?;
        }
        let recovery = Recovery {
            previous_end: scan.end,
            broken_at: scan.broken_at,
            unknown,
        };
        Ok((writer, recovery))
    }

    /// A new segment file whose first record will have `seq`.
    fn start_segment(dir: &Path, seq: u64, prev: Digest, total_bytes: u64) -> io::Result<Self> {
        let segment = format!("segment-{seq:020}.jsonl");
        let path = dir.join(&segment);
        // data-inventory: audit-journal
        let mut opts = std::fs::OpenOptions::new();
        opts.append(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = match opts.open(&path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                // A failed attempt to start this segment left a file under
                // its name. Nothing is in it that counts (the chain goes on
                // from the last complete line of the segment before), but
                // nothing is deleted: a file with anything in it is put
                // aside, under a name that is not a segment's.
                if std::fs::metadata(&path)?.len() == 0 {
                    // data-inventory: audit-journal
                    std::fs::remove_file(&path)?;
                } else {
                    let aside = dir.join(format!(
                        "{segment}.torn-{}",
                        Utc::now().timestamp_nanos_opt().unwrap_or_default()
                    ));
                    // data-inventory: audit-journal
                    std::fs::rename(&path, aside)?;
                }
                opts.open(&path)?
            }
            Err(e) => return Err(e),
        };
        // The new file's name has to reach the disk before anything in it
        // counts as written.
        #[cfg(unix)]
        crate::keys::sync_dir_chain(dir).map_err(|(_, e)| e)?;
        Ok(Self {
            dir: dir.to_path_buf(),
            file,
            segment,
            first_seq: seq,
            records: 0,
            journal_id: String::new(),
            segment_bytes: 0,
            total_bytes,
            seq,
            prev,
            pending: BTreeMap::new(),
            broken: false,
            sealed: false,
            fail: false,
        })
    }

    fn write_open(&mut self, mut note: Value) -> io::Result<()> {
        let pending: Vec<Value> = self
            .pending
            .iter()
            .map(|(op, event)| json!({ "op": op, "event": event }))
            .collect();
        note["pending"] = Value::Array(pending);
        note["journal_id"] = json!(self.journal_id);
        self.write_record(Kind::Open, None, None, Some(note))
    }

    /// Close this segment and continue the chain in a new one, carrying the
    /// open intents over. A broken segment is first cut back to its last
    /// synced record: a line whose write or sync failed may be on the disk
    /// in part or in whole, and the chain goes on from the record before it,
    /// so it must not stay. The size is measured again from the directory,
    /// so segments an operator moved away are no longer counted.
    fn roll(&mut self, end: &str) -> io::Result<()> {
        if self.broken {
            if self.fail {
                return Err(io::Error::other("a test made this write fail"));
            }
            self.cut_back()?;
        }
        let total = list_segments(&self.dir)
            .and_then(|s| segments_bytes(&s))
            .unwrap_or(self.total_bytes);
        let mut next = Writer::start_segment(&self.dir, self.seq, self.prev, total)?;
        next.pending = std::mem::take(&mut self.pending);
        next.journal_id = std::mem::take(&mut self.journal_id);
        next.fail = self.fail;
        let note = json!({ "previous_segment": self.segment, "previous_end": end });
        *self = next;
        self.write_open(note)
    }

    /// Cut the segment back to its last synced record.
    #[cfg(not(windows))]
    fn cut_back(&self) -> io::Result<()> {
        // data-inventory: audit-journal
        self.file.set_len(self.segment_bytes)?;
        self.file.sync_data()
    }

    /// Cut the segment back to its last synced record. Windows lets a handle
    /// that may only append do nothing but append ("Access is denied" for a
    /// change of the length), so the cut is made through a handle of its own.
    #[cfg(windows)]
    fn cut_back(&self) -> io::Result<()> {
        let path = self.dir.join(&self.segment);
        // data-inventory: audit-journal
        let file = std::fs::OpenOptions::new().write(true).open(path)?;
        file.set_len(self.segment_bytes)?;
        file.sync_data()
    }

    /// Append `batch` with one sync: all of it is on the disk, or none of it
    /// counts (the segment is cut back to its last synced record).
    ///
    /// An outcome whose intent is not in the journal (its write failed) is
    /// written as an event with a note that says so: an outcome that closes
    /// nothing is what a removed intent looks like. Only here is it known
    /// which intents were written, since one may land after its caller
    /// stopped waiting.
    fn append(&mut self, batch: &[Append]) -> io::Result<()> {
        if self.broken {
            self.roll("broken")?;
        } else if self.sealed {
            self.roll("sealed")?;
        } else if self.segment_bytes >= SEGMENT_MAX_BYTES {
            self.roll("full")?;
        }
        let no_intent = json!({ "intent": INTENT_NOT_WRITTEN });
        // What this batch does to the open intents, kept apart until it is on
        // the disk: `Some` for one it opens, `None` for one it closes.
        let mut changed: BTreeMap<&str, Option<&Value>> = BTreeMap::new();
        let mut records: Vec<Record<'_>> = Vec::with_capacity(batch.len());
        for a in batch {
            let mut record = Record {
                kind: a.kind,
                op: a.op.as_deref(),
                event: Some(&a.value),
                note: None,
            };
            match (a.kind, record.op) {
                (Kind::Intent, Some(op)) => {
                    changed.insert(op, Some(&a.value));
                }
                (Kind::Outcome, Some(op)) => {
                    let open = match changed.get(op) {
                        Some(state) => state.is_some(),
                        None => self.pending.contains_key(op),
                    };
                    if open {
                        changed.insert(op, None);
                    } else {
                        record.kind = Kind::Event;
                        record.op = None;
                        record.note = Some(&no_intent);
                    }
                }
                _ => {}
            }
            records.push(record);
        }
        self.write_records(&records)?;
        for (op, state) in changed {
            match state {
                Some(event) => {
                    self.pending.insert(op.to_string(), event.clone());
                }
                None => {
                    self.pending.remove(op);
                }
            }
        }
        Ok(())
    }

    /// End the segment with a `seal`. A broken segment is cut back and the
    /// seal goes in a new one: a seal is only reported when it is written.
    fn seal(&mut self) -> io::Result<()> {
        if self.sealed {
            return Ok(());
        }
        if self.broken {
            self.roll("broken")?;
        }
        let note = json!({ "pending": self.pending.len() });
        self.write_record(Kind::Seal, None, None, Some(note))?;
        self.sealed = true;
        Ok(())
    }

    /// End the segment now (see [`Journal::rotate`]). A segment with only
    /// its `open` record is left as it is: there is nothing in it to
    /// archive yet.
    fn rotate(&mut self) -> io::Result<()> {
        if self.broken {
            return self.roll("broken");
        }
        if self.sealed {
            return self.roll("sealed");
        }
        if self.records <= 1 {
            return Ok(());
        }
        self.seal()?;
        self.roll("sealed")
    }

    /// The size of the segments in the directory, measured again.
    fn remeasure(&mut self) {
        if let Ok(total) = list_segments(&self.dir).and_then(|s| segments_bytes(&s)) {
            self.total_bytes = total;
        }
    }

    /// Append one record and sync it.
    fn write_record(
        &mut self,
        kind: Kind,
        op: Option<&str>,
        event: Option<Value>,
        note: Option<Value>,
    ) -> io::Result<()> {
        self.write_records(&[Record {
            kind,
            op,
            event: event.as_ref(),
            note: note.as_ref(),
        }])
    }

    /// Append `records` and sync once. A failure marks the segment broken (see
    /// [`roll`](Self::roll)); the writer thread marks the journal failing.
    fn write_records(&mut self, records: &[Record<'_>]) -> io::Result<()> {
        let result = self.write_lines(records);
        if result.is_err() {
            self.broken = true;
        }
        result
    }

    /// The state moves on only after the sync: until then the last synced
    /// record is the chain's end.
    fn write_lines(&mut self, records: &[Record<'_>]) -> io::Result<()> {
        if self.fail {
            return Err(io::Error::other("a test made this write fail"));
        }
        let (mut seq, mut prev) = (self.seq, self.prev);
        let mut bytes = Vec::new();
        for r in records {
            let mut record = serde_json::Map::new();
            record.insert("v".into(), json!(VERSION));
            record.insert("seq".into(), json!(seq));
            record.insert(
                "ts".into(),
                json!(Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)),
            );
            record.insert("prev".into(), json!(hex(&prev)));
            record.insert("kind".into(), json!(r.kind.as_str()));
            if let Some(op) = r.op {
                record.insert("op".into(), json!(op));
            }
            if let Some(event) = r.event {
                record.insert("event".into(), event.clone());
            }
            if let Some(note) = r.note {
                record.insert("note".into(), note.clone());
            }
            let line = serde_json::to_vec(&Value::Object(record)).map_err(|e| {
                io::Error::other(format!("a journal record could not be serialized: {e}"))
            })?;
            prev = sha384(&line);
            seq += 1;
            bytes.extend_from_slice(&line);
            bytes.push(b'\n');
        }
        self.file.write_all(&bytes)?;
        self.file.sync_data()?;
        self.records += seq - self.seq;
        self.prev = prev;
        self.seq = seq;
        self.segment_bytes += bytes.len() as u64;
        self.total_bytes += bytes.len() as u64;
        Ok(())
    }
}

/// What one line of the journal holds, besides its place in the chain.
struct Record<'a> {
    kind: Kind,
    op: Option<&'a str>,
    event: Option<&'a Value>,
    note: Option<&'a Value>,
}

/// The size of `segments` together.
fn segments_bytes(segments: &[(u64, PathBuf)]) -> io::Result<u64> {
    let mut total = 0;
    for (_, path) in segments {
        total += std::fs::metadata(path)?.len();
    }
    Ok(total)
}

/// The segment files of `dir`, oldest first.
pub(crate) fn list_segments(dir: &Path) -> io::Result<Vec<(u64, PathBuf)>> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        let name = file_name(&path);
        if let Some(n) = name
            .strip_prefix("segment-")
            .and_then(|r| r.strip_suffix(".jsonl"))
            .and_then(|n| n.parse::<u64>().ok())
        {
            out.push((n, path));
        }
    }
    out.sort();
    Ok(out)
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// The SHA-384 of the last complete line of `path` (none if it has none).
fn last_line_hash(path: &Path) -> io::Result<Option<Digest>> {
    let data = std::fs::read(path)?;
    Ok(complete_lines(&data).0.last().map(|l| sha384(l)))
}

/// Whether the first complete line of `path` is an `open` record that can be
/// read: one that lists the intents open when the segment began.
fn starts_with_open(path: &Path) -> io::Result<bool> {
    let data = std::fs::read(path)?;
    Ok(complete_lines(&data)
        .0
        .first()
        .and_then(|l| serde_json::from_slice::<Value>(l).ok())
        .is_some_and(|r| r["kind"].as_str() == Some("open")))
}

/// The lines that end with a newline, and whether bytes follow the last one.
fn complete_lines(data: &[u8]) -> (Vec<&[u8]>, bool) {
    let mut lines: Vec<&[u8]> = data.split(|b| *b == b'\n').collect();
    // `split` gives what follows the last newline as a last element: empty
    // when the file ends with one.
    let tail = lines.pop().unwrap_or_default();
    (lines, !tail.is_empty())
}

/// What the segments since the last readable `open` hold.
struct Scan {
    next_seq: u64,
    prev: Digest,
    pending: BTreeMap<String, Value>,
    end: PreviousEnd,
    broken_at: Option<u64>,
    /// The id the newest readable `open` record names.
    journal_id: Option<String>,
}

/// A new journal's id: 16 random bytes in hex.
fn new_journal_id() -> String {
    let mut id = [0u8; 16];
    aws_lc_rs::rand::fill(&mut id).expect("the random generator failed");
    hex(&id)
}

/// Read the segments from the newest one that starts with a readable `open`
/// record (its list of open intents is where the count starts; a newest
/// segment whose `open` was torn falls back to the one before) to the newest.
/// Check their chain, from the last line of the segment before them (or the
/// genesis value), and work out the intents still open at the end.
fn scan(segments: &[(u64, PathBuf)]) -> io::Result<Scan> {
    let Some((newest_seq, _)) = segments.last() else {
        return Ok(Scan {
            next_seq: 0,
            prev: GENESIS,
            pending: BTreeMap::new(),
            end: PreviousEnd::None,
            broken_at: None,
            journal_id: None,
        });
    };
    let mut start = 0;
    for (i, (_, path)) in segments.iter().enumerate().rev() {
        if starts_with_open(path)? {
            start = i;
            break;
        }
    }
    let before = match start.checked_sub(1) {
        Some(i) => last_line_hash(&segments[i].1)?,
        // No segment before: the chain starts here, or the segments before
        // were archived and removed. The `open` record's own `prev` is then
        // where the local chain starts (the archive's copies carry the rest;
        // the review tool checks the whole chain).
        // Segment 0 is the first ever written: it is anchored to GENESIS,
        // whatever its record says.
        None if segments[start].0 == 0 => Some(GENESIS),
        None => first_prev(&segments[start].1)?,
    };
    let mut expected_prev = before.unwrap_or(GENESIS);
    let mut journal_id = None;
    let mut expected_seq: Option<u64> = None;
    let mut pending: BTreeMap<String, Value> = BTreeMap::new();
    let mut broken_at = None;
    let mut last_kind = None;
    let mut last_seq = None;
    let mut newest_torn = false;
    let mut newest_empty = false;
    for (i, (_, path)) in segments.iter().enumerate().skip(start) {
        let data = std::fs::read(path)?;
        let (lines, torn) = complete_lines(&data);
        if i + 1 == segments.len() {
            // Bytes after the last newline, or no whole record at all.
            newest_torn = torn || lines.is_empty();
            newest_empty = lines.is_empty();
        }
        for line in &lines {
            let record: Option<Value> = serde_json::from_slice(line).ok();
            let seq = record.as_ref().and_then(|r| r["seq"].as_u64());
            let holds = record.as_ref().is_some_and(|r| {
                r["v"].as_u64() == Some(VERSION)
                    && r["prev"].as_str() == Some(hex(&expected_prev).as_str())
                    && seq.is_some()
                    && expected_seq.is_none_or(|s| seq == Some(s))
            });
            if !holds && broken_at.is_none() {
                broken_at = Some(seq.or(expected_seq).unwrap_or(0));
            }
            expected_prev = sha384(line);
            if let Some(s) = seq {
                expected_seq = Some(s + 1);
                last_seq = Some(last_seq.map_or(s, |l: u64| l.max(s)));
            }
            let Some(record) = record else { continue };
            let kind = record["kind"].as_str().unwrap_or_default().to_string();
            let op = record["op"].as_str().map(str::to_string);
            match (kind.as_str(), op) {
                ("open", _) => {
                    if let Some(id) = record["note"]["journal_id"]
                        .as_str()
                        .filter(|id| !id.is_empty())
                    {
                        journal_id = Some(id.to_string());
                    }
                    for p in record["note"]["pending"].as_array().into_iter().flatten() {
                        if let Some(op) = p["op"].as_str() {
                            pending.insert(op.to_string(), p["event"].clone());
                        }
                    }
                }
                ("intent", Some(op)) => {
                    pending.insert(op, record["event"].clone());
                }
                ("outcome" | "unknown", Some(op)) => {
                    pending.remove(&op);
                }
                _ => {}
            }
            last_kind = Some(kind);
        }
    }
    let end = if broken_at.is_some() {
        PreviousEnd::Broken
    } else if newest_torn {
        PreviousEnd::Torn
    } else if last_kind.as_deref() == Some("seal") {
        PreviousEnd::Sealed
    } else {
        PreviousEnd::Unsealed
    };
    // The next segment's name sorts after every segment there is, whatever a
    // damaged record says: with no whole record in the newest segment, it
    // takes that segment's name (which then is put aside); otherwise it comes
    // after it.
    let floor = if newest_torn && newest_empty {
        *newest_seq
    } else {
        newest_seq.saturating_add(1)
    };
    Ok(Scan {
        next_seq: last_seq.map_or(0, |s| s.saturating_add(1)).max(floor),
        prev: expected_prev,
        pending,
        end,
        broken_at,
        journal_id,
    })
}

/// The `prev` of the first record of `path`, when it is a readable `open`
/// record.
fn first_prev(path: &Path) -> io::Result<Option<Digest>> {
    let data = std::fs::read(path)?;
    let (lines, _) = complete_lines(&data);
    let Some(record) = lines
        .first()
        .and_then(|l| serde_json::from_slice::<Value>(l).ok())
    else {
        return Ok(None);
    };
    if record["kind"].as_str() != Some("open") {
        return Ok(None);
    }
    Ok(record["prev"].as_str().and_then(unhex_digest))
}

/// A SHA-384 digest from its lowercase hex.
fn unhex_digest(s: &str) -> Option<Digest> {
    if s.len() != crate::digest::LEN * 2
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut out = [0u8; crate::digest::LEN];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
pub(crate) mod test_util {
    use super::*;

    /// [`Journal::open`] for a test that may open a directory again. The
    /// tests that kill a process start one, and between its fork and its exec
    /// that process has a copy of every file this one has open, the lock of a
    /// journal another test is just closing among them. So a lock that is
    /// held is waited for, for a bounded time. The server starts no process.
    pub(crate) fn open(
        dir: &Path,
        warn_bytes: u64,
        events: Arc<EventLog>,
    ) -> io::Result<(Journal, Recovery)> {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match Journal::open(dir, warn_bytes, events.clone()) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                done => return done,
            }
        }
    }
}

#[cfg(test)]
mod tests;
