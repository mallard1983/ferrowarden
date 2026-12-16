//! The security event stream.
//!
//! [`EventLog::emit`] is the one emitter. It is synchronous and never blocks:
//! the event goes into the in-memory ring buffer (behind
//! `GET /v1/admin/audit`) and is queued, with `try_send`, for a single writer
//! task that serializes it once and writes it to every enabled sink. When the
//! queue is full the event is counted as dropped instead of waiting; the
//! writer later reports the loss with an `events_dropped` event (and a
//! `tracing` warning, from the writer task: `emit` itself never writes to
//! stderr, which could be a full pipe). Remote sinks (syslog) do not share
//! that writer: each has its own bounded queue and task, so a stalled
//! collector delays and drops only its own events, with its own count. The push
//! notifier and the metrics consumer each get the event through their own
//! bounded queue with `try_send`, so neither can hold `emit` up.

pub mod schema;
pub mod sinks;

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

pub use schema::{truncate, Action, Outcome, Reason, SecurityEvent, MAX_ERROR_CHARS};
use sinks::Sink;

use crate::config::EventsConfig;
use crate::error::{FerroError, FerroResult};
use crate::middleware::request_context::RequestContext;
use crate::notify::Feed;
use crate::state::AgentKey;

/// Events written per sink flush.
const BATCH: usize = 256;

/// How long a flush waits to queue its marker, and for the acknowledgement.
const FLUSH_ENQUEUE_TIMEOUT: Duration = Duration::from_secs(5);
const FLUSH_ACK_TIMEOUT: Duration = Duration::from_secs(10);
/// The writer's wait for a remote sink's own acknowledgement (shorter than
/// [`FLUSH_ACK_TIMEOUT`], so the caller sees an explicit result).
const REMOTE_FLUSH_TIMEOUT: Duration = Duration::from_secs(8);

/// What [`EventLog::flush`] achieved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlushOutcome {
    /// Everything emitted before the call reached every sink and was flushed:
    /// no sink failed or discarded an event, and no event was dropped, since
    /// the last flush.
    Complete,
    /// The flush request could not be queued in time.
    EnqueueTimeout,
    /// The writer did not acknowledge in time.
    AckTimeout,
    /// The writer is gone.
    WriterGone,
    /// A sink reported a failure while flushing, or discarded an event it
    /// could not write (or a remote sink did not confirm in time).
    SinkFailed,
    /// The sinks flushed, but events were dropped since the last flush (a
    /// full queue), so not every emitted event reached every sink.
    EventsDropped,
}

impl FlushOutcome {
    pub fn is_complete(self) -> bool {
        self == Self::Complete
    }
}

enum Msg {
    Event(Arc<SecurityEvent>),
    Flush(oneshot::Sender<bool>),
}

/// A remote sink's queue: the serialized line is shared, not copied.
enum RemoteMsg {
    Line(Arc<SecurityEvent>, Arc<[u8]>),
    Flush(oneshot::Sender<bool>),
}

struct Shared {
    buffer: Mutex<VecDeque<Arc<SecurityEvent>>>,
    capacity: usize,
    /// Events dropped because the sink queue was full, not yet reported.
    dropped: AtomicU64,
    /// Events dropped since start (never reset); shown on the admin UI.
    dropped_total: AtomicU64,
    /// Events a remote sink's queue could not take, not yet reported. Counted
    /// apart from `dropped`: the local sinks lost nothing.
    remote_dropped: AtomicU64,
    /// Remote-sink drops since start (never reset).
    remote_dropped_total: AtomicU64,
    /// Each sink's name and failure counter (failed writes and flushes since
    /// start), set once when the sinks start.
    sink_failures: OnceLock<Vec<(&'static str, Arc<AtomicU64>)>>,
    /// `dropped_total` when the last flush finished: a flush after which it
    /// moved is not complete (an event never reached a sink).
    dropped_at_flush: AtomicU64,
    /// The push notifier's queue, once one is attached. Offering an event to
    /// it is a classification and a `try_send`: it cannot block.
    notify: OnceLock<Feed>,
    /// The metrics consumer's queue, once metrics are on. `offer` is a
    /// `try_send`: it cannot block either.
    metrics: OnceLock<crate::metrics::Feed>,
    /// Called with each `events_dropped` event the writer makes: the audit
    /// journal records it (best effort; `Journal::record_events_dropped`).
    tap: OnceLock<Tap>,
}

/// What [`EventLog::attach_tap`] takes.
pub type Tap = Box<dyn Fn(&SecurityEvent) + Send + Sync>;

impl Shared {
    fn lock(&self) -> MutexGuard<'_, VecDeque<Arc<SecurityEvent>>> {
        // A poisoned lock only means another thread panicked mid-push; the
        // buffer is still structurally valid and logging must never fail.
        self.buffer.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn push(&self, event: Arc<SecurityEvent>) {
        let mut buf = self.lock();
        if buf.len() >= self.capacity {
            buf.pop_front();
        }
        buf.push_back(event);
    }
}

pub struct EventLog {
    shared: Arc<Shared>,
    tx: Option<mpsc::Sender<Msg>>,
}

impl EventLog {
    /// Ring buffer only, no sinks (unit tests, and the default for state
    /// built without configuration).
    pub fn buffer_only(capacity: usize) -> Self {
        Self {
            shared: Arc::new(Shared {
                buffer: Mutex::new(VecDeque::with_capacity(capacity.min(4096))),
                capacity: capacity.max(1),
                dropped: AtomicU64::new(0),
                dropped_total: AtomicU64::new(0),
                remote_dropped: AtomicU64::new(0),
                remote_dropped_total: AtomicU64::new(0),
                dropped_at_flush: AtomicU64::new(0),
                sink_failures: OnceLock::new(),
                notify: OnceLock::new(),
                metrics: OnceLock::new(),
                tap: OnceLock::new(),
            }),
            tx: None,
        }
    }

    /// Start the event log with the sinks enabled in `cfg`. Must be called
    /// inside a Tokio runtime (it spawns the writer task).
    pub fn start(cfg: &EventsConfig, profile: crate::tls::Profile) -> FerroResult<Arc<Self>> {
        let sinks = Sink::from_config(cfg, profile)?;
        Ok(Arc::new(Self::with_sinks(
            cfg.buffer_size,
            cfg.queue_size,
            sinks,
        )))
    }

    pub fn with_sinks(buffer_size: usize, queue_size: usize, sinks: Vec<Sink>) -> Self {
        let mut log = Self::buffer_only(buffer_size);
        let _ = log
            .shared
            .sink_failures
            .set(sinks.iter().map(Sink::failure_counter).collect());
        let (tx, rx) = mpsc::channel(queue_size.max(1));
        tokio::spawn(run_writer(rx, sinks, log.shared.clone(), queue_size));
        log.tx = Some(tx);
        log
    }

    /// Connect the push notifier (docs/notifications.md). Only the first call
    /// has an effect.
    pub fn attach_notifier(&self, feed: Feed) {
        let _ = self.shared.notify.set(feed);
    }

    /// Connect the metrics consumer (docs/metrics.md). Only the first call
    /// has an effect.
    pub fn attach_metrics(&self, feed: crate::metrics::Feed) {
        let _ = self.shared.metrics.set(feed);
    }

    /// Call `tap` with every `events_dropped` event the writer makes. Only
    /// the first call has an effect.
    pub fn attach_tap(&self, tap: Tap) {
        let _ = self.shared.tap.set(tap);
    }

    /// Record an event. Never blocks, never fails.
    pub fn emit(&self, event: SecurityEvent) {
        self.emit_with_link(event, None);
    }

    /// Record an event, and give the push notifier a copy of it with `link`
    /// as the extra detail `link`. Used for the prompt of an approval, whose
    /// link carries the approval's own token: the token reaches the approver
    /// through the notifier and **nowhere else**. The ring buffer (and so the
    /// audit views and the admin API), the sinks and the metrics see the event
    /// without it.
    pub fn emit_with_link(&self, event: SecurityEvent, link: Option<String>) {
        let event = Arc::new(event);
        self.shared.push(event.clone());
        // The notifier has its own queue: a stalled sink cannot hold it up,
        // and it cannot hold up the sinks.
        if let Some(feed) = self.shared.notify.get() {
            match link {
                Some(link) => feed.offer(&Arc::new(event.as_ref().clone().detail("link", link))),
                None => feed.offer(&event),
            }
        }
        if let Some(feed) = self.shared.metrics.get() {
            feed.offer(&event);
        }
        let Some(tx) = &self.tx else { return };
        if tx.try_send(Msg::Event(event)).is_err() {
            // Queue full (or the writer is gone). Only count it: the writer
            // reports the total, as an event and a warning, when it has room.
            // Writing to stderr here could block the request path on a full
            // pipe.
            self.shared.dropped_total.fetch_add(1, Ordering::Relaxed);
            self.shared.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Wait (bounded) until everything emitted so far has been written to the
    /// sinks and flushed. Used at shutdown.
    ///
    /// The outcome says whether that happened; an incomplete flush is also
    /// logged as an error here, so every caller reports it.
    pub async fn flush(&self) -> FlushOutcome {
        let outcome = self.flush_inner().await;
        if !outcome.is_complete() {
            tracing::error!(
                outcome = ?outcome,
                "security events may not have been fully written to the sinks"
            );
        }
        outcome
    }

    async fn flush_inner(&self) -> FlushOutcome {
        let Some(tx) = &self.tx else {
            return FlushOutcome::Complete;
        };
        let (ack, done) = oneshot::channel();
        match tokio::time::timeout(FLUSH_ENQUEUE_TIMEOUT, tx.send(Msg::Flush(ack))).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => return FlushOutcome::WriterGone,
            Err(_) => return FlushOutcome::EnqueueTimeout,
        }
        let acked = tokio::time::timeout(FLUSH_ACK_TIMEOUT, done).await;
        // Every drop since the last flush is a loss this flush has to report,
        // whatever the sinks say about what they did receive.
        let dropped_now = self.shared.dropped_total.load(Ordering::Relaxed);
        let dropped_before = self
            .shared
            .dropped_at_flush
            .swap(dropped_now, Ordering::Relaxed);
        match acked {
            Ok(Ok(true)) if dropped_now != dropped_before => FlushOutcome::EventsDropped,
            Ok(Ok(true)) => FlushOutcome::Complete,
            Ok(Ok(false)) => FlushOutcome::SinkFailed,
            Ok(Err(_)) => FlushOutcome::WriterGone,
            Err(_) => FlushOutcome::AckTimeout,
        }
    }

    /// The newest `limit` events, newest first.
    pub fn recent(&self, limit: usize) -> Vec<Arc<SecurityEvent>> {
        self.shared
            .lock()
            .iter()
            .rev()
            .take(limit)
            .cloned()
            .collect()
    }

    /// Events that could not be queued for the sinks since start.
    pub fn dropped_total(&self) -> u64 {
        self.shared.dropped_total.load(Ordering::Relaxed)
    }

    /// Failed writes and flushes since start, per configured sink (by name:
    /// `stdout`, `file`, `syslog`). Empty when no sink runs.
    pub fn sink_failures(&self) -> Vec<(&'static str, u64)> {
        self.shared
            .sink_failures
            .get()
            .map(|all| {
                all.iter()
                    .map(|(name, n)| (*name, n.load(Ordering::Relaxed)))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Events a remote sink (syslog) could not take since start.
    #[cfg(test)]
    pub fn remote_dropped_total(&self) -> u64 {
        self.shared.remote_dropped_total.load(Ordering::Relaxed)
    }

    /// Ring buffer capacity (the largest useful `limit`).
    pub fn capacity(&self) -> usize {
        self.shared.capacity
    }

    /// Events dropped and not yet reported (tests, diagnostics).
    #[cfg(test)]
    pub fn pending_dropped(&self) -> u64 {
        self.shared.dropped.load(Ordering::Relaxed)
    }
}

/// Serialize once, write to every local sink, and offer the line to each
/// remote sink's queue (`try_send`: a stalled collector costs only its own
/// events).
async fn write_event(
    sinks: &mut [Sink],
    remotes: &[mpsc::Sender<RemoteMsg>],
    shared: &Shared,
    event: &Arc<SecurityEvent>,
) {
    let mut line = match serde_json::to_vec(&**event) {
        Ok(line) => line,
        Err(e) => {
            tracing::warn!(error = %e, "failed to serialize a security event");
            return;
        }
    };
    line.push(b'\n');
    for sink in sinks.iter_mut() {
        sink.write(event, &line).await;
    }
    if !remotes.is_empty() {
        let line: Arc<[u8]> = Arc::from(line);
        for remote in remotes {
            if remote
                .try_send(RemoteMsg::Line(event.clone(), line.clone()))
                .is_err()
            {
                shared.dropped_total.fetch_add(1, Ordering::Relaxed);
                shared.remote_dropped_total.fetch_add(1, Ordering::Relaxed);
                shared.remote_dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// One remote sink's task: drains its own queue, so its delays reach nobody
/// else.
async fn run_remote(mut rx: mpsc::Receiver<RemoteMsg>, mut sink: Sink) {
    // A failure since the last acknowledged flush: the batch flushes in
    // between must not forget it.
    let mut failed = false;
    while let Some(first) = rx.recv().await {
        let mut msg = Some(first);
        while let Some(m) = msg.take() {
            match m {
                RemoteMsg::Line(event, line) => sink.write(&event, &line).await,
                RemoteMsg::Flush(ack) => {
                    let ok = sink.flush() && !std::mem::take(&mut failed);
                    let _ = ack.send(ok);
                }
            }
            msg = rx.try_recv().ok();
        }
        failed |= !sink.flush();
    }
    sink.flush();
}

/// Ask every remote sink to flush and wait (bounded) for all of them. Runs
/// off the writer task so a stalled collector cannot stall the local sinks.
async fn flush_remotes(remotes: Vec<mpsc::Sender<RemoteMsg>>) -> bool {
    let mut waits = Vec::new();
    for tx in &remotes {
        let (ack, done) = oneshot::channel();
        match tokio::time::timeout(REMOTE_FLUSH_TIMEOUT, tx.send(RemoteMsg::Flush(ack))).await {
            Ok(Ok(())) => waits.push(done),
            _ => return false,
        }
    }
    for done in waits {
        if !matches!(
            tokio::time::timeout(REMOTE_FLUSH_TIMEOUT, done).await,
            Ok(Ok(true))
        ) {
            return false;
        }
    }
    true
}

async fn run_writer(
    mut rx: mpsc::Receiver<Msg>,
    sinks: Vec<Sink>,
    shared: Arc<Shared>,
    queue_size: usize,
) {
    let (mut sinks, remote_sinks): (Vec<Sink>, Vec<Sink>) =
        sinks.into_iter().partition(|s| !s.is_remote());
    let remotes: Vec<mpsc::Sender<RemoteMsg>> = remote_sinks
        .into_iter()
        .map(|sink| {
            let (tx, rx) = mpsc::channel(queue_size.max(1));
            tokio::spawn(run_remote(rx, sink));
            tx
        })
        .collect();
    let mut batch: Vec<Msg> = Vec::with_capacity(BATCH);
    // A local sink failed since the last acknowledged flush.
    let mut failed_since_ack = false;
    loop {
        let Some(first) = rx.recv().await else { break };
        batch.push(first);
        while batch.len() < BATCH {
            match rx.try_recv() {
                Ok(msg) => batch.push(msg),
                Err(_) => break,
            }
        }

        let mut acks = Vec::new();
        for msg in batch.drain(..) {
            match msg {
                Msg::Event(event) => write_event(&mut sinks, &remotes, &shared, &event).await,
                Msg::Flush(ack) => acks.push(ack),
            }
        }

        // The queue has room again: report what overflowed meanwhile.
        let dropped = shared.dropped.swap(0, Ordering::Relaxed);
        if dropped > 0 {
            tracing::warn!(
                dropped,
                "security event queue was full; events were dropped"
            );
            report_dropped(&mut sinks, &remotes, &shared, dropped, None).await;
        }
        let remote_dropped = shared.remote_dropped.swap(0, Ordering::Relaxed);
        if remote_dropped > 0 {
            tracing::warn!(
                dropped = remote_dropped,
                "a remote security event sink fell behind; events were dropped for it"
            );
            report_dropped(
                &mut sinks,
                &remotes,
                &shared,
                remote_dropped,
                Some("remote"),
            )
            .await;
        }

        for sink in sinks.iter_mut() {
            failed_since_ack |= !sink.flush();
        }
        if !acks.is_empty() {
            // Every batch since the last acknowledged flush counts, not only
            // this one.
            let local_ok = !std::mem::take(&mut failed_since_ack);
            if remotes.is_empty() {
                for ack in acks {
                    let _ = ack.send(local_ok);
                }
            } else {
                let remotes = remotes.clone();
                tokio::spawn(async move {
                    let ok = local_ok && flush_remotes(remotes).await;
                    for ack in acks {
                        let _ = ack.send(ok);
                    }
                });
            }
        }
    }
    for sink in sinks.iter_mut() {
        sink.flush();
    }
}

async fn report_dropped(
    sinks: &mut [Sink],
    remotes: &[mpsc::Sender<RemoteMsg>],
    shared: &Shared,
    dropped: u64,
    sink: Option<&'static str>,
) {
    let mut event = SecurityEvent::new(Action::EventsDropped)
        .outcome(Outcome::Unknown)
        .detail("dropped", dropped);
    if let Some(sink) = sink {
        event = event.detail("sink", sink);
    }
    let event = Arc::new(event);
    shared.push(event.clone());
    if let Some(feed) = shared.notify.get() {
        feed.offer(&event);
    }
    if let Some(feed) = shared.metrics.get() {
        feed.offer(&event);
    }
    if let Some(tap) = shared.tap.get() {
        tap(&event);
    }
    write_event(sinks, remotes, shared, &event).await;
}

/// Emit `request_rejected` for a body or query that failed parsing. `error`
/// is the same sanitized message the client receives.
pub fn emit_rejected(
    events: &EventLog,
    ctx: &RequestContext,
    key: Option<&AgentKey>,
    endpoint: &'static str,
    error: &FerroError,
) {
    let mut event = SecurityEvent::new(Action::RequestRejected)
        .request(ctx)
        .reason(Reason::from(error))
        .status(error.status_code().as_u16())
        .detail("endpoint", endpoint)
        .detail("error", truncate(&error.to_string(), MAX_ERROR_CHARS));
    if let Some(key) = key {
        event = event.key(key);
    }
    events.emit(event);
}

#[cfg(test)]
mod tests;
