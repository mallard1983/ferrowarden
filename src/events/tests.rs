use super::*;
use sinks::SinkKind;

fn ev(n: u64) -> SecurityEvent {
    SecurityEvent::new(Action::Forward).detail("n", n)
}

fn n_of(e: &SecurityEvent) -> u64 {
    e.ferrowarden.details.as_ref().unwrap()["n"]
        .as_u64()
        .unwrap()
}

fn memory_sink() -> (Sink, Arc<Mutex<Vec<String>>>) {
    let lines = Arc::new(Mutex::new(Vec::new()));
    (Sink::new("memory", SinkKind::Memory(lines.clone())), lines)
}

#[test]
fn ring_buffer_returns_newest_first_and_respects_limit() {
    let log = EventLog::buffer_only(10);
    for n in 0..5 {
        log.emit(ev(n));
    }
    let recent = log.recent(3);
    assert_eq!(
        recent.iter().map(|e| n_of(e)).collect::<Vec<_>>(),
        [4, 3, 2]
    );
    assert_eq!(log.recent(100).len(), 5);
}

#[test]
fn ring_buffer_evicts_oldest_at_capacity() {
    let log = EventLog::buffer_only(3);
    for n in 0..5 {
        log.emit(ev(n));
    }
    let recent = log.recent(10);
    assert_eq!(
        recent.iter().map(|e| n_of(e)).collect::<Vec<_>>(),
        [4, 3, 2]
    );
    assert_eq!(log.capacity(), 3);
}

#[tokio::test]
async fn writer_serializes_once_and_writes_to_every_sink() {
    let (a, a_lines) = memory_sink();
    let (b, b_lines) = memory_sink();
    let log = EventLog::with_sinks(10, 100, vec![a, b]);
    for n in 0..3 {
        log.emit(ev(n));
    }
    log.flush().await;

    let a = a_lines.lock().unwrap().clone();
    let b = b_lines.lock().unwrap().clone();
    assert_eq!(a.len(), 3);
    assert_eq!(a, b, "every sink gets identical lines");
    let first: serde_json::Value = serde_json::from_str(&a[0]).unwrap();
    assert_eq!(first["event"]["dataset"], "ferrowarden.security");
    assert_eq!(first["ferrowarden"]["details"]["n"], 0);
}

#[tokio::test]
async fn queue_overflow_counts_drops_then_reports_events_dropped() {
    let (sink, lines) = memory_sink();
    // Current-thread runtime: the writer cannot run until we await, so the
    // queue (capacity 2) overflows deterministically.
    let log = EventLog::with_sinks(100, 2, vec![sink]);
    for n in 0..5 {
        log.emit(ev(n));
    }
    assert_eq!(log.pending_dropped(), 3);
    // The ring buffer still has everything.
    assert_eq!(log.recent(100).len(), 5);

    log.flush().await;
    assert_eq!(log.pending_dropped(), 0);

    let lines = lines.lock().unwrap().clone();
    let events: Vec<serde_json::Value> = lines
        .iter()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let written_forward = events
        .iter()
        .filter(|e| e["event"]["action"] == "forward")
        .count();
    assert_eq!(written_forward, 2, "only the queued events were written");
    let report = events
        .iter()
        .find(|e| e["event"]["action"] == "events_dropped")
        .expect("events_dropped must be emitted");
    assert_eq!(report["ferrowarden"]["details"]["dropped"], 3);
    // ... and it is visible through the audit endpoint's buffer too.
    assert!(log
        .recent(100)
        .iter()
        .any(|e| e.event.action == Action::EventsDropped));
}

#[tokio::test]
async fn emit_does_not_block_when_the_queue_is_full() {
    let (sink, _lines) = memory_sink();
    let log = EventLog::with_sinks(10, 1, vec![sink]);
    // Would hang the test forever if emit awaited queue space.
    for n in 0..1000 {
        log.emit(ev(n));
    }
    assert_eq!(log.pending_dropped(), 999);
}

#[test]
fn emit_rejected_records_the_client_visible_error_only() {
    let log = EventLog::buffer_only(10);
    let ctx = RequestContext::new("10.1.2.3".parse().unwrap());
    emit_rejected(
        &log,
        &ctx,
        None,
        "/v1/forward",
        &FerroError::InvalidJson("duplicate key at depth 2".into()),
    );
    let e = &log.recent(1)[0];
    let v = serde_json::to_value(&**e).unwrap();
    assert_eq!(v["event"]["action"], "request_rejected");
    assert_eq!(v["event"]["reason"], "invalid_json");
    assert_eq!(v["http"]["response"]["status_code"], 400);
    assert_eq!(v["ferrowarden"]["details"]["endpoint"], "/v1/forward");
    assert_eq!(
        v["ferrowarden"]["details"]["error"],
        "Invalid JSON: duplicate key at depth 2"
    );
}

async fn wait_for(what: &str, mut ready: impl FnMut() -> bool) {
    for _ in 0..400 {
        if ready() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("timed out waiting for {what}");
}

#[tokio::test]
async fn a_stalled_remote_sink_does_not_hold_up_the_local_sinks() {
    let (local, local_lines) = memory_sink();
    let remote_lines = Arc::new(Mutex::new(Vec::new()));
    // Never opened: the remote sink stalls on its first write.
    let gate = Arc::new(tokio::sync::Notify::new());
    let remote = Sink::new(
        "remote",
        SinkKind::Gated(remote_lines.clone(), gate.clone()),
    );
    let log = EventLog::with_sinks(100, 4, vec![local, remote]);
    for n in 0..30 {
        log.emit(ev(n));
        // Let the writer drain its (small) queue between emits: wait for this
        // event itself (the drop reports are lines on the local sink too).
        let want = (n + 1) as usize;
        wait_for("local sink", || {
            local_lines
                .lock()
                .unwrap()
                .iter()
                .filter(|l| !l.contains("events_dropped"))
                .count()
                >= want
        })
        .await;
    }
    // Every drop since start was a remote one: the local sinks lost nothing.
    assert_eq!(
        log.dropped_total(),
        log.remote_dropped_total(),
        "the local queue never overflowed"
    );
    assert!(log.remote_dropped_total() > 0, "the remote queue did");
    assert!(remote_lines.lock().unwrap().is_empty());
    // The remote loss is reported on the local sinks, counted apart.
    wait_for("remote drop report", || {
        local_lines
            .lock()
            .unwrap()
            .iter()
            .any(|l| l.contains("events_dropped") && l.contains("\"sink\":\"remote\""))
    })
    .await;
    gate.notify_waiters();
}

#[tokio::test]
async fn flush_reports_a_failing_sink_and_keeps_the_lines_for_retry() {
    use sinks::test_util::FlakyFile;
    use std::sync::atomic::Ordering;
    let file = FlakyFile::default();
    let sink = Sink::new(
        "file",
        SinkKind::File(sinks::FileSink::over(
            file.clone(),
            std::path::PathBuf::from("unused"),
            1 << 20,
        )),
    );
    let log = EventLog::with_sinks(10, 10, vec![sink]);
    file.fail.store(true, Ordering::SeqCst);
    log.emit(ev(1));
    assert_eq!(log.flush().await, FlushOutcome::SinkFailed);
    assert!(file.data.lock().unwrap().is_empty());

    file.fail.store(false, Ordering::SeqCst);
    assert_eq!(log.flush().await, FlushOutcome::Complete);
    assert_eq!(
        file.data
            .lock()
            .unwrap()
            .iter()
            .filter(|b| **b == b'\n')
            .count(),
        1
    );
}

#[tokio::test]
async fn a_flush_after_a_discarded_write_is_not_complete() {
    // A collector that is down: its event is gone, and the flush says so.
    let log = EventLog::with_sinks(10, 10, vec![Sink::new("syslog", SinkKind::Failing)]);
    log.emit(ev(1));
    assert_eq!(log.flush().await, FlushOutcome::SinkFailed);
    // Nothing new since: nothing lost since the last flush.
    assert_eq!(log.flush().await, FlushOutcome::Complete);
}

#[tokio::test]
async fn every_failed_write_is_counted_for_its_sink() {
    // The warning is rate-limited; the counter is not: each failure counts.
    let (memory, _lines) = memory_sink();
    let log = EventLog::with_sinks(10, 10, vec![memory, Sink::new("syslog", SinkKind::Failing)]);
    for n in 0..3 {
        log.emit(ev(n));
    }
    log.flush().await;
    let failures = log.sink_failures();
    assert_eq!(failures.len(), 2, "{failures:?}");
    assert!(failures.contains(&("syslog", 3)), "{failures:?}");
    assert!(
        failures
            .iter()
            .any(|(name, n)| *name != "syslog" && *n == 0),
        "{failures:?}"
    );
    // No sinks, no counters.
    assert!(EventLog::buffer_only(5).sink_failures().is_empty());
}

#[tokio::test]
async fn a_flush_after_events_were_dropped_is_not_complete() {
    let (sink, _lines) = memory_sink();
    let log = EventLog::with_sinks(10, 1, vec![sink]);
    for n in 0..100 {
        log.emit(ev(n));
    }
    assert!(log.dropped_total() > 0);
    assert_eq!(log.flush().await, FlushOutcome::EventsDropped);
    // Reported once: a later flush with no new drop is complete.
    assert_eq!(log.flush().await, FlushOutcome::Complete);
}

#[tokio::test]
async fn flush_with_no_sinks_is_complete() {
    assert!(EventLog::buffer_only(5).flush().await.is_complete());
}
