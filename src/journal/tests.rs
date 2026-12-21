use super::*;
use crate::digest::{hex, sha384};
use crate::events::{Action, EventLog, SecurityEvent};

fn events() -> Arc<EventLog> {
    Arc::new(EventLog::buffer_only(100))
}

fn event(action: Action) -> SecurityEvent {
    SecurityEvent::new(action).detail("n", 1)
}

fn open(dir: &Path, log: &Arc<EventLog>) -> (Journal, Recovery) {
    test_util::open(dir, 1 << 30, log.clone()).unwrap()
}

/// The segment files of `dir`, oldest first.
fn segment_paths(dir: &Path) -> Vec<PathBuf> {
    list_segments(dir)
        .unwrap()
        .into_iter()
        .map(|(_, p)| p)
        .collect()
}

/// Every record of every segment, in order.
fn records(dir: &Path) -> Vec<Value> {
    let mut out = Vec::new();
    for path in segment_paths(dir) {
        let data = std::fs::read(path).unwrap();
        for line in complete_lines(&data).0 {
            out.push(serde_json::from_slice(line).unwrap());
        }
    }
    out
}

fn kinds(dir: &Path) -> Vec<String> {
    records(dir)
        .iter()
        .map(|r| r["kind"].as_str().unwrap().to_string())
        .collect()
}

/// Check the whole chain the way an auditor would: the first record's `prev`
/// is 48 zero bytes, every other is the SHA-384 of the line before it (across
/// segments), and `seq` counts up with no gap. `Err(seq)`: where it breaks.
fn verify_chain(dir: &Path) -> Result<(), u64> {
    let mut prev = hex(&[0u8; 48]);
    let mut seq = 0u64;
    for path in segment_paths(dir) {
        let data = std::fs::read(path).unwrap();
        for line in complete_lines(&data).0 {
            let record: Value = serde_json::from_slice(line).map_err(|_| seq)?;
            if record["prev"].as_str() != Some(prev.as_str()) || record["seq"].as_u64() != Some(seq)
            {
                return Err(seq);
            }
            prev = hex(&sha384(line));
            seq += 1;
        }
    }
    Ok(())
}

#[tokio::test]
async fn a_new_journal_has_no_previous_end_and_an_open_record() {
    let dir = tempfile::tempdir().unwrap();
    let (journal, recovery) = open(dir.path(), &events());
    assert_eq!(recovery.previous_end, PreviousEnd::None);
    assert_eq!(recovery.broken_at, None);
    assert!(recovery.unknown.is_empty());
    assert!(journal.is_on());
    assert_eq!(kinds(dir.path()), ["open"]);
    assert!(journal.bytes() > 0);
    assert_eq!(verify_chain(dir.path()), Ok(()));
}

#[tokio::test]
async fn an_off_journal_writes_nothing_and_never_refuses() {
    let journal = Journal::off(events());
    assert!(!journal.is_on());
    let op = journal
        .intent(Effect::Widens, &event(Action::KeyCreate))
        .await
        .unwrap();
    assert!(op.id().is_none());
    journal.outcome(op, &event(Action::KeyCreate)).await;
    assert!(journal.record(&event(Action::Startup)).await.is_ok());
    assert!(journal.seal().await.is_ok());
    assert_eq!(journal.failures(), 0);
}

#[tokio::test]
async fn an_intent_and_its_outcome_share_an_op_and_a_sealed_stop_is_seen() {
    let dir = tempfile::tempdir().unwrap();
    let log = events();
    {
        let (journal, _) = open(dir.path(), &log);
        let op = journal
            .intent(Effect::Widens, &event(Action::KeyCreate))
            .await
            .unwrap();
        let id = op.id().unwrap().to_string();
        journal.outcome(op, &event(Action::KeyCreate)).await;
        journal.seal().await.unwrap();
        let all = records(dir.path());
        assert_eq!(kinds(dir.path()), ["open", "intent", "outcome", "seal"]);
        assert!(all[1]["op"] == id.as_str());
        assert!(all[2]["op"] == id.as_str());
        assert_eq!(all[1]["event"]["event"]["action"], "key_create");
    }
    let (_, recovery) = open(dir.path(), &log);
    assert_eq!(recovery.previous_end, PreviousEnd::Sealed);
    assert!(recovery.unknown.is_empty());
    assert_eq!(verify_chain(dir.path()), Ok(()));
    assert_eq!(segment_paths(dir.path()).len(), 2);
}

#[tokio::test]
async fn a_stop_with_no_seal_is_unsealed() {
    let dir = tempfile::tempdir().unwrap();
    let log = events();
    {
        let (journal, _) = open(dir.path(), &log);
        journal.record(&event(Action::Startup)).await.unwrap();
    }
    let (_, recovery) = open(dir.path(), &log);
    assert_eq!(recovery.previous_end, PreviousEnd::Unsealed);
    assert!(recovery.unknown.is_empty());
    assert_eq!(verify_chain(dir.path()), Ok(()));
}

#[tokio::test]
async fn an_intent_with_no_outcome_is_reported_once_as_unknown() {
    let dir = tempfile::tempdir().unwrap();
    let log = events();
    let id = {
        let (journal, _) = open(dir.path(), &log);
        let op = journal
            .intent(Effect::Widens, &event(Action::CredentialCreate))
            .await
            .unwrap();
        let id = op.id().unwrap().to_string();
        // The process stops here: no outcome, no seal.
        std::mem::forget(op);
        id
    };
    let (journal, recovery) = open(dir.path(), &log);
    assert_eq!(recovery.unknown.len(), 1);
    assert!(recovery.unknown[0].0 == id);
    assert_eq!(
        recovery.unknown[0].1["event"]["action"],
        "credential_create"
    );
    assert!(kinds(dir.path()).contains(&"unknown".to_string()));
    assert_eq!(verify_chain(dir.path()), Ok(()));
    drop(journal);
    // It is closed now: the next start does not report it again.
    let (_, again) = open(dir.path(), &log);
    assert!(again.unknown.is_empty());
}

#[tokio::test]
async fn a_torn_last_line_is_found_and_the_chain_goes_on_from_the_last_whole_line() {
    let dir = tempfile::tempdir().unwrap();
    let log = events();
    {
        let (journal, _) = open(dir.path(), &log);
        journal.record(&event(Action::Startup)).await.unwrap();
    }
    let newest = segment_paths(dir.path()).pop().unwrap();
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(newest)
            .unwrap();
        f.write_all(b"{\"v\":1,\"seq\":9,\"pr").unwrap();
    }
    let (journal, recovery) = open(dir.path(), &log);
    assert_eq!(recovery.previous_end, PreviousEnd::Torn);
    journal.record(&event(Action::Shutdown)).await.unwrap();
    assert_eq!(verify_chain(dir.path()), Ok(()));
}

#[tokio::test]
async fn a_changed_line_is_found_at_its_seq() {
    let dir = tempfile::tempdir().unwrap();
    let log = events();
    {
        let (journal, _) = open(dir.path(), &log);
        for _ in 0..3 {
            journal.record(&event(Action::Startup)).await.unwrap();
        }
    }
    let newest = segment_paths(dir.path()).pop().unwrap();
    let text = std::fs::read_to_string(&newest).unwrap();
    // The `prev` of the record with seq 1 (the second line).
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    let second = &lines[1];
    let at = second.find("\"prev\":\"").unwrap() + "\"prev\":\"".len();
    let mut bytes = second.clone().into_bytes();
    bytes[at] = if bytes[at] == b'0' { b'1' } else { b'0' };
    lines[1] = String::from_utf8(bytes).unwrap();
    std::fs::write(&newest, lines.join("\n") + "\n").unwrap();
    assert_eq!(verify_chain(dir.path()), Err(1));
    let (_, recovery) = open(dir.path(), &log);
    assert_eq!(recovery.previous_end, PreviousEnd::Broken);
    assert_eq!(recovery.broken_at, Some(1));
}

#[tokio::test]
async fn an_empty_newest_segment_is_removed_and_its_name_reused() {
    let dir = tempfile::tempdir().unwrap();
    let empty = dir.path().join("segment-00000000000000000000.jsonl");
    std::fs::write(&empty, b"").unwrap();
    let (_, recovery) = open(dir.path(), &events());
    assert_eq!(recovery.previous_end, PreviousEnd::None);
    assert_eq!(segment_paths(dir.path()), std::slice::from_ref(&empty));
    assert!(std::fs::metadata(&empty).unwrap().len() > 0);
    assert_eq!(verify_chain(dir.path()), Ok(()));
}

#[tokio::test]
async fn a_write_after_the_seal_opens_a_new_segment_that_carries_the_open_intents() {
    let dir = tempfile::tempdir().unwrap();
    let log = events();
    {
        let (journal, _) = open(dir.path(), &log);
        let op = journal
            .intent(Effect::Widens, &event(Action::KeyCreate))
            .await
            .unwrap();
        let id = op.id().unwrap().to_string();
        journal.seal().await.unwrap();
        journal.outcome(op, &event(Action::KeyCreate)).await;
        let segments = segment_paths(dir.path());
        assert_eq!(segments.len(), 2);
        let all = records(dir.path());
        let second_open = all.iter().rfind(|r| r["kind"] == "open").unwrap();
        assert_eq!(second_open["note"]["previous_end"], "sealed");
        assert!(second_open["note"]["pending"][0]["op"] == id.as_str());
        assert_eq!(verify_chain(dir.path()), Ok(()));
    }
    let (_, recovery) = open(dir.path(), &log);
    assert!(recovery.unknown.is_empty());
    assert_eq!(verify_chain(dir.path()), Ok(()));
}

#[tokio::test]
async fn a_failing_journal_refuses_what_widens_and_lets_what_reduces_through() {
    let dir = tempfile::tempdir().unwrap();
    let log = events();
    let (journal, _) = open(dir.path(), &log);
    journal.fail_writes(true);

    let refused = journal
        .intent(Effect::Widens, &event(Action::KeyCreate))
        .await;
    assert!(matches!(refused, Err(FerroError::JournalUnavailable)));
    let reduce = journal
        .intent(Effect::Reduces, &event(Action::KeyRevoke))
        .await
        .unwrap();
    // It keeps its op: the outcome names it, and an intent that lands late
    // is closed by it.
    assert!(reduce.id().is_some());
    journal.outcome(reduce, &event(Action::KeyRevoke)).await;
    assert!(journal.record(&event(Action::Shutdown)).await.is_err());
    // Two intents, the refusal queued behind the first (nobody waits for
    // it), the revocation's outcome and the event.
    assert_eq!(journal.failures(), 5);
    assert!(journal.is_failing());
    assert!(journal.status().failing);

    // One `journal_failed` event for all of them: at most one a minute.
    let failed = log
        .recent(100)
        .iter()
        .filter(|e| e.event.action == Action::JournalFailed)
        .count();
    assert_eq!(failed, 1);

    // The disk comes back: writes work, and the status clears.
    journal.fail_writes(false);
    let op = journal
        .intent(Effect::Widens, &event(Action::KeyCreate))
        .await
        .unwrap();
    assert!(op.id().is_some());
    journal.outcome(op, &event(Action::KeyCreate)).await;
    assert!(!journal.is_failing());
    // Two intents, the refusal queued behind the first (nobody waits for
    // it), the revocation's outcome and the event.
    assert_eq!(journal.failures(), 5);
    assert_eq!(verify_chain(dir.path()), Ok(()));
}

#[tokio::test]
async fn the_size_limit_shows_in_the_status() {
    let dir = tempfile::tempdir().unwrap();
    let (journal, _) = Journal::open(dir.path(), 1, events()).unwrap();
    assert!(journal.over_limit());
    assert!(journal.status().over_limit);
    let (big, _) = Journal::open(&dir.path().join("other"), 1 << 30, events()).unwrap();
    assert!(!big.over_limit());
}

#[tokio::test]
async fn a_second_process_on_the_same_directory_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let log = events();
    let (first, _) = open(dir.path(), &log);
    let second = Journal::open(dir.path(), 1 << 30, log.clone());
    assert!(second.is_err());
    // Nothing of the first one's was touched.
    assert_eq!(segment_paths(dir.path()).len(), 1);
    drop(first);
    let (_, recovery) = open(dir.path(), &log);
    assert_eq!(recovery.previous_end, PreviousEnd::Unsealed);
}

#[tokio::test]
async fn a_torn_open_record_falls_back_to_the_segment_before_and_loses_no_intent() {
    let dir = tempfile::tempdir().unwrap();
    let log = events();
    let id = {
        let (journal, _) = open(dir.path(), &log);
        let op = journal
            .intent(Effect::Widens, &event(Action::KeyCreate))
            .await
            .unwrap();
        let id = op.id().unwrap().to_string();
        std::mem::forget(op);
        id
    };
    // The next segment's `open` was cut short by a crash.
    let next_seq = records(dir.path()).len();
    let torn = dir.path().join(format!("segment-{next_seq:020}.jsonl"));
    std::fs::write(&torn, b"{\"v\":1,\"seq\":2,\"kind\":\"op").unwrap();
    let (journal, recovery) = open(dir.path(), &log);
    assert_eq!(recovery.previous_end, PreviousEnd::Torn);
    assert_eq!(recovery.unknown.len(), 1);
    assert!(recovery.unknown[0].0 == id);
    journal.record(&event(Action::Shutdown)).await.unwrap();
    assert_eq!(verify_chain(dir.path()), Ok(()));
}

#[tokio::test]
async fn a_write_that_failed_part_way_is_cut_back_and_the_chain_holds() {
    let dir = tempfile::tempdir().unwrap();
    let log = events();
    let (journal, _) = open(dir.path(), &log);
    journal.record(&event(Action::Startup)).await.unwrap();
    {
        // A whole line reached the file but its sync failed: the writer
        // marked the segment broken and did not count the line.
        let mut writer = lock(journal.writer.as_ref().unwrap());
        writer
            .file
            .write_all(b"{\"v\":1,\"seq\":2,\"kind\":\"event\"}\n")
            .unwrap();
        writer.broken = true;
    }
    journal.record(&event(Action::Shutdown)).await.unwrap();
    assert_eq!(segment_paths(dir.path()).len(), 2);
    assert_eq!(verify_chain(dir.path()), Ok(()));
    let first = &segment_paths(dir.path())[0];
    let text = std::fs::read_to_string(first).unwrap();
    assert_eq!(text.lines().count(), 2);
    drop(journal);
    let (_, recovery) = open(dir.path(), &log);
    assert_eq!(recovery.previous_end, PreviousEnd::Unsealed);
}

#[tokio::test]
async fn a_seal_after_a_failed_write_is_written_in_a_new_segment_and_a_failed_seal_is_counted() {
    let dir = tempfile::tempdir().unwrap();
    let log = events();
    let (journal, _) = open(dir.path(), &log);
    journal.fail_writes(true);
    assert!(journal.record(&event(Action::Startup)).await.is_err());
    assert!(journal.seal().await.is_err());
    assert_eq!(journal.failures(), 2);
    assert!(journal.is_failing());
    journal.fail_writes(false);
    journal.seal().await.unwrap();
    assert!(!journal.is_failing());
    assert_eq!(kinds(dir.path()).last().map(String::as_str), Some("seal"));
    assert_eq!(verify_chain(dir.path()), Ok(()));
    drop(journal);
    let (_, recovery) = open(dir.path(), &log);
    assert_eq!(recovery.previous_end, PreviousEnd::Sealed);
}

#[tokio::test]
async fn the_size_is_measured_again_at_a_new_segment() {
    let dir = tempfile::tempdir().unwrap();
    let log = events();
    {
        let (journal, _) = open(dir.path(), &log);
        journal.seal().await.unwrap();
    }
    let (journal, _) = Journal::open(dir.path(), 400, log.clone()).unwrap();
    for _ in 0..3 {
        journal.record(&event(Action::Startup)).await.unwrap();
    }
    assert!(journal.over_limit());
    // An operator moves the older segment away; the next segment counts
    // only what is left.
    let oldest = segment_paths(dir.path()).remove(0);
    std::fs::rename(&oldest, dir.path().join("archived")).unwrap();
    journal.seal().await.unwrap();
    journal.record(&event(Action::Startup)).await.unwrap();
    let left: u64 = segment_paths(dir.path())
        .iter()
        .map(|p| std::fs::metadata(p).unwrap().len())
        .sum();
    assert_eq!(journal.bytes(), left);
}

/// A disk that hangs: the writer thread waits on its lock while the test
/// holds it. Time is paused, so the waits end at once.
#[tokio::test(start_paused = true)]
#[allow(clippy::await_holding_lock)] // the held lock is the hung disk
async fn a_hung_disk_refuses_what_widens_in_time_and_keeps_the_order() {
    let dir = tempfile::tempdir().unwrap();
    let log = events();
    let (journal, _) = open(dir.path(), &log);
    let hung = lock(journal.writer.as_ref().unwrap());

    let refused = journal
        .intent(Effect::Widens, &event(Action::KeyCreate))
        .await;
    assert!(matches!(refused, Err(FerroError::JournalUnavailable)));
    assert!(journal.is_failing());
    // A revocation is not held up: its intent and outcome share one wait.
    let op = journal
        .intent(Effect::Reduces, &event(Action::KeyRevoke))
        .await
        .unwrap();
    let revoked = op.id().unwrap().to_string();
    journal.outcome(op, &event(Action::KeyRevoke)).await;
    assert!(journal.failures() >= 2);

    // The disk comes back: what was queued lands, in order.
    drop(hung);
    // Real time again: the writes that land now take real disk time.
    tokio::time::resume();
    journal.record(&event(Action::Shutdown)).await.unwrap();
    assert!(!journal.is_failing());
    assert_eq!(
        kinds(dir.path()),
        ["open", "intent", "outcome", "intent", "outcome", "event"]
    );
    let all = records(dir.path());
    assert!(all[3]["op"] == revoked.as_str() && all[4]["op"] == revoked.as_str());
    assert_eq!(all[2]["event"]["event"]["outcome"], "failure");
    drop(journal);
    // Every intent is closed: nothing is unknown at the next start.
    let (_, recovery) = open(dir.path(), &log);
    assert!(recovery.unknown.is_empty());
    assert_eq!(verify_chain(dir.path()), Ok(()));
}

#[test]
fn a_batch_knows_the_intents_written_in_it_and_an_outcome_closes_one_once() {
    let dir = tempfile::tempdir().unwrap();
    let (mut writer, _) = Writer::open(dir.path()).unwrap();
    let append = |kind, op: &str| Append {
        kind,
        op: Some(op.to_string()),
        action: Action::KeyRevoke,
        value: to_value(&event(Action::KeyRevoke)).unwrap(),
        note: false,
        reply: None,
    };
    writer
        .append(&[
            append(Kind::Intent, "a"),
            append(Kind::Outcome, "a"),
            append(Kind::Outcome, "a"),
            append(Kind::Outcome, "b"),
            append(Kind::Intent, "c"),
        ])
        .unwrap();
    assert_eq!(
        kinds(dir.path()),
        ["open", "intent", "outcome", "event", "event", "intent"]
    );
    assert_eq!(writer.pending.keys().collect::<Vec<_>>(), ["c"]);
    // A batch that failed changes nothing: its intent was not written, and
    // the one it meant to close is still open.
    writer.fail = true;
    assert!(writer
        .append(&[append(Kind::Outcome, "c"), append(Kind::Intent, "d")])
        .is_err());
    writer.fail = false;
    writer
        .append(&[append(Kind::Outcome, "d"), append(Kind::Outcome, "c")])
        .unwrap();
    assert_eq!(
        kinds(dir.path())[6..],
        ["open".to_string(), "event".into(), "outcome".into()]
    );
    assert!(writer.pending.is_empty());
    assert_eq!(verify_chain(dir.path()), Ok(()));
}

#[tokio::test]
async fn a_damaged_seq_never_names_a_segment_before_the_newest() {
    let dir = tempfile::tempdir().unwrap();
    let log = events();
    for _ in 0..2 {
        let (journal, _) = open(dir.path(), &log);
        journal.record(&event(Action::Startup)).await.unwrap();
    }
    // The newest segment's last record now says seq 0.
    let newest = segment_paths(dir.path()).pop().unwrap();
    let text = std::fs::read_to_string(&newest).unwrap();
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    let last = lines.pop().unwrap();
    let mut record: Value = serde_json::from_str(&last).unwrap();
    record["seq"] = json!(0);
    lines.push(serde_json::to_string(&record).unwrap());
    std::fs::write(&newest, lines.join("\n") + "\n").unwrap();

    let (journal, recovery) = open(dir.path(), &log);
    assert_eq!(recovery.previous_end, PreviousEnd::Broken);
    journal.record(&event(Action::Shutdown)).await.unwrap();
    drop(journal);
    // The new segment sorts after every other, so the next start reads it.
    let names = segment_paths(dir.path());
    assert_eq!(names.len(), 3);
    assert!(names[2] != newest);
    let (_, again) = open(dir.path(), &log);
    assert_eq!(again.previous_end, PreviousEnd::Unsealed);
}

#[tokio::test]
async fn rotate_ends_a_segment_with_records_and_leaves_one_with_only_its_open() {
    let dir = tempfile::tempdir().unwrap();
    let log = events();
    let (journal, _) = open(dir.path(), &log);
    let first = journal.live_segment();
    // Only the open record: nothing to end.
    journal.rotate().await.unwrap();
    assert_eq!(journal.live_segment(), first);
    assert_eq!(segment_paths(dir.path()).len(), 1);

    journal.record(&event(Action::KeyCreate)).await.unwrap();
    journal.rotate().await.unwrap();
    let live = journal.live_segment();
    assert!(live > first);
    let paths = segment_paths(dir.path());
    assert_eq!(paths.len(), 2);
    // The ended segment is sealed, and the chain goes on in the new one.
    assert_eq!(kinds(dir.path()), ["open", "event", "seal", "open"]);
    assert_eq!(verify_chain(dir.path()), Ok(()));
    assert_eq!(list_segments(dir.path()).unwrap()[1].0, live);
}

#[tokio::test]
async fn the_journal_id_is_made_once_and_carried_in_every_open() {
    let dir = tempfile::tempdir().unwrap();
    let log = events();
    let id = {
        let (journal, _) = open(dir.path(), &log);
        journal.record(&event(Action::KeyCreate)).await.unwrap();
        journal.rotate().await.unwrap();
        journal.seal().await.unwrap();
        journal.id().to_string()
    };
    assert_eq!(id.len(), 32);
    let (journal, _) = open(dir.path(), &log);
    assert_eq!(journal.id(), id);
    let opens: Vec<String> = records(dir.path())
        .iter()
        .filter(|r| r["kind"] == "open")
        .map(|r| r["note"]["journal_id"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(opens.len(), 3);
    assert!(opens.iter().all(|o| *o == id));
    // A different journal gets a different id.
    let other = tempfile::tempdir().unwrap();
    let (journal_b, _) = open(other.path(), &log);
    assert_ne!(journal_b.id(), id);
}

#[tokio::test]
async fn segments_archived_and_removed_do_not_break_the_chain_at_the_next_start() {
    let dir = tempfile::tempdir().unwrap();
    let log = events();
    {
        let (journal, _) = open(dir.path(), &log);
        journal.record(&event(Action::KeyCreate)).await.unwrap();
        journal.rotate().await.unwrap();
        journal.record(&event(Action::KeyRevoke)).await.unwrap();
        // The archive took the complete segment away.
        let live = journal.live_segment();
        for (seq, path) in list_segments(dir.path()).unwrap() {
            if seq < live {
                std::fs::remove_file(path).unwrap();
            }
        }
        journal.remeasure();
        journal.seal().await.unwrap();
    }
    let (journal, recovery) = open(dir.path(), &log);
    assert_eq!(recovery.broken_at, None);
    assert_eq!(recovery.previous_end, PreviousEnd::Sealed);
    // The size counts what is left on the disk only.
    let on_disk: u64 = segment_paths(dir.path())
        .iter()
        .map(|p| std::fs::metadata(p).unwrap().len())
        .sum();
    journal.record(&event(Action::KeyCreate)).await.unwrap();
    assert!(journal.bytes() >= on_disk);
}

#[tokio::test]
async fn a_changed_first_record_after_archiving_is_still_caught() {
    let dir = tempfile::tempdir().unwrap();
    let log = events();
    {
        let (journal, _) = open(dir.path(), &log);
        journal.record(&event(Action::KeyCreate)).await.unwrap();
        journal.rotate().await.unwrap();
        journal.record(&event(Action::KeyRevoke)).await.unwrap();
        journal.seal().await.unwrap();
    }
    // The oldest segment was archived; a record after the open is changed.
    let paths = segment_paths(dir.path());
    std::fs::remove_file(&paths[0]).unwrap();
    let data = std::fs::read_to_string(&paths[1]).unwrap();
    std::fs::write(&paths[1], data.replace("key_revoke", "key_create")).unwrap();
    let (_, recovery) = open(dir.path(), &log);
    assert!(recovery.broken_at.is_some());
}

#[tokio::test]
async fn the_first_segment_is_anchored_to_the_start_of_the_chain_whatever_it_says() {
    let dir = tempfile::tempdir().unwrap();
    let log = events();
    {
        let (journal, _) = open(dir.path(), &log);
        journal.record(&event(Action::KeyCreate)).await.unwrap();
    }
    // Only segment 0 is there; its open record's prev is changed.
    let paths = segment_paths(dir.path());
    assert_eq!(paths.len(), 1);
    let data = std::fs::read_to_string(&paths[0]).unwrap();
    let zeros = "0".repeat(96);
    assert!(data.contains(&zeros));
    std::fs::write(&paths[0], data.replacen(&zeros, &"1".repeat(96), 1)).unwrap();
    let (_, recovery) = open(dir.path(), &log);
    assert!(recovery.broken_at.is_some());
}

// ── Notes and batches (#136) ──────────────────────────────────────────────────

/// The actions recorded, in order (`open` and `seal` have none).
fn actions(dir: &Path) -> Vec<String> {
    records(dir)
        .iter()
        .filter_map(|r| r["event"]["event"]["action"].as_str().map(str::to_string))
        .collect()
}

#[tokio::test]
async fn a_note_is_on_the_disk_before_the_outcome_of_the_change_that_follows_it() {
    let dir = tempfile::tempdir().unwrap();
    let (journal, _) = open(dir.path(), &events());
    let op = journal
        .intent(Effect::Reduces, &event(Action::KeyRevoke))
        .await
        .unwrap();
    journal.note(&event(Action::GrantRevoked));
    journal.outcome(op, &event(Action::KeyRevoke)).await;
    assert_eq!(
        actions(dir.path()),
        ["key_revoke", "grant_revoked", "key_revoke"]
    );
    assert_eq!(verify_chain(dir.path()), Ok(()));
    assert_eq!(journal.failures(), 0);
}

/// Records that waited together are written in order, in one chain, and
/// every caller is answered.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the held lock is the slow disk
async fn records_that_wait_together_keep_their_order_and_their_chain() {
    let dir = tempfile::tempdir().unwrap();
    let (journal, _) = open(dir.path(), &events());
    let journal = Arc::new(journal);
    let slow = lock(journal.writer.as_ref().unwrap());
    for _ in 0..300 {
        journal.note(&event(Action::SessionExpire));
    }
    let change = {
        let journal = journal.clone();
        tokio::spawn(async move {
            let op = journal
                .intent(Effect::Widens, &event(Action::KeyCreate))
                .await
                .unwrap();
            journal.outcome(op, &event(Action::KeyCreate)).await;
        })
    };
    tokio::task::yield_now().await;
    drop(slow);
    change.await.unwrap();
    let all = actions(dir.path());
    assert_eq!(all.len(), 302);
    assert!(all[..300].iter().all(|a| a == "session_expire"));
    assert_eq!(all[300..], ["key_create", "key_create"]);
    assert_eq!(verify_chain(dir.path()), Ok(()));
    assert_eq!(journal.failures(), 0);
}

/// Notes fill only their share of the queue: a change still finds a place,
/// and what was lost is counted and reported.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the held lock is the slow disk
async fn notes_cannot_crowd_out_a_change_and_a_lost_one_is_counted() {
    let dir = tempfile::tempdir().unwrap();
    let log = events();
    let (journal, _) = open(dir.path(), &log);
    let journal = Arc::new(journal);
    let slow = lock(journal.writer.as_ref().unwrap());
    for _ in 0..NOTE_QUEUE + 7 {
        journal.note(&event(Action::SessionExpire));
    }
    assert_eq!(journal.failures(), 7);
    assert!(journal.is_failing());
    let change = {
        let journal = journal.clone();
        tokio::spawn(async move {
            journal
                .intent(Effect::Widens, &event(Action::KeyCreate))
                .await
                .map(|_| ())
        })
    };
    tokio::task::yield_now().await;
    drop(slow);
    assert!(change.await.unwrap().is_ok(), "the change found a place");
    // The writer thread reports the loss after a batch: the seal is a job
    // after the first one.
    journal.seal().await.unwrap();
    let all = actions(dir.path());
    assert_eq!(all.len(), NOTE_QUEUE + 1);
    assert_eq!(all[NOTE_QUEUE], "key_create");
    assert_eq!(verify_chain(dir.path()), Ok(()));
    let reported = log
        .recent(100)
        .iter()
        .filter(|e| e.event.action == Action::JournalFailed)
        .count();
    assert_eq!(reported, 1);
}

/// A segment is only ended between batches, so a batch is bounded in bytes
/// too: large records that waited together are several.
#[test]
fn a_batch_is_bounded_in_records_and_in_bytes() {
    let batches = |count: usize, size: usize| {
        let (queue, jobs) = std::sync::mpsc::channel();
        for _ in 0..count {
            let job = Job::Append(Append {
                kind: Kind::Event,
                op: None,
                action: Action::SessionExpire,
                value: json!("x".repeat(size)),
                note: true,
                reply: None,
            });
            queue.send(job).unwrap();
        }
        let (reply, _answer) = oneshot::channel();
        queue.send(Job::Seal { reply }).unwrap();
        let (mut next, mut sizes) = (None, Vec::new());
        while let Some(Job::Append(first)) = next.take().or_else(|| jobs.try_recv().ok()) {
            sizes.push(gather(first, &jobs, &mut next).len());
        }
        sizes
    };
    assert_eq!(batches(300, 10), [256, 44]);
    assert_eq!(batches(10, BATCH_MAX_BYTES / 4), [4, 4, 2]);
    assert_eq!(batches(2, 2 * BATCH_MAX_BYTES), [1, 1]);
}

#[tokio::test]
async fn a_batch_that_fails_leaves_no_record_and_every_one_is_counted() {
    let dir = tempfile::tempdir().unwrap();
    let (journal, _) = open(dir.path(), &events());
    journal.fail_writes(true);
    for _ in 0..3 {
        journal.note(&event(Action::SessionExpire));
    }
    // In the queue's order: once the seal is answered, the three were tried
    // and counted.
    assert!(journal.seal().await.is_err());
    assert_eq!(journal.failures(), 4);
    journal.fail_writes(false);
    journal.record(&event(Action::Shutdown)).await.unwrap();
    assert_eq!(actions(dir.path()), ["shutdown"]);
    assert_eq!(verify_chain(dir.path()), Ok(()));
}

/// A disk that hangs holds one forward up for a moment, and the next ones not
/// at all. Time is paused, so a wait that is made shows on the clock.
#[tokio::test(start_paused = true)]
#[allow(clippy::await_holding_lock)] // the held lock is the hung disk
async fn a_hung_disk_holds_a_forward_up_once_and_for_a_bounded_time() {
    let dir = tempfile::tempdir().unwrap();
    let (journal, _) = open(dir.path(), &events());
    let hung = lock(journal.writer.as_ref().unwrap());
    let start = tokio::time::Instant::now();
    journal.note_forward(&event(Action::Forward)).await;
    assert!(start.elapsed() >= NOTE_WAIT && start.elapsed() < 2 * NOTE_WAIT);
    let start = tokio::time::Instant::now();
    journal.note_forward(&event(Action::Forward)).await;
    assert_eq!(start.elapsed(), Duration::ZERO);
    assert!(journal.is_failing());
    // The disk comes back: both were kept.
    drop(hung);
    tokio::time::resume();
    journal.record(&event(Action::Shutdown)).await.unwrap();
    assert_eq!(actions(dir.path()), ["forward", "forward", "shutdown"]);
}

/// The stream's queue overflows and its sink fails: the stream loses the
/// events and says so, and the journal has every one.
#[tokio::test]
async fn what_the_stream_loses_the_journal_keeps() {
    use crate::events::sinks::{Sink, SinkKind};
    let dir = tempfile::tempdir().unwrap();
    let log = Arc::new(EventLog::with_sinks(
        100,
        1,
        vec![Sink::new("syslog", SinkKind::Failing)],
    ));
    let (journal, _) = open(dir.path(), &log);
    // No await in between: the stream's writer cannot run, so its queue of
    // one overflows.
    for _ in 0..5 {
        let e = event(Action::GrantExpired);
        journal.note(&e);
        log.emit(e);
    }
    assert_eq!(log.dropped_total(), 4);
    assert!(!log.flush().await.is_complete());
    assert!(log.sink_failures().iter().any(|(_, n)| *n > 0));
    journal.seal().await.unwrap();
    assert_eq!(actions(dir.path()).len(), 5);
    assert_eq!(journal.failures(), 0);
}

/// The writer thread is not a Tokio thread. The alarm it raises itself, while
/// the stream's queue is full and the journal listens for dropped events,
/// must not end it.
#[tokio::test]
async fn the_writer_thread_outlives_an_alarm_the_stream_drops() {
    let dir = tempfile::tempdir().unwrap();
    let log = Arc::new(EventLog::with_sinks(100, 1, Vec::new()));
    let (journal, _) = open(dir.path(), &log);
    let journal = Arc::new(journal);
    journal.record_events_dropped();
    // The test's one thread does not yield here, so the stream's writer
    // cannot empty its queue of one.
    log.emit(event(Action::StatusRead));
    let before = log.dropped_total();
    journal.fail_writes(true);
    journal.note(&event(Action::SessionExpire));
    let deadline = Instant::now() + Duration::from_secs(30);
    while log.dropped_total() == before && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(log.dropped_total() > before, "the alarm was dropped");
    journal.fail_writes(false);
    journal.record(&event(Action::Shutdown)).await.unwrap();
    assert!(actions(dir.path()).contains(&"shutdown".to_string()));
}

// ── A process that is killed ──────────────────────────────────────────────────

const KILL_DIR: &str = "FW_TEST_KILL_DIR";
const KILL_AT: &str = "FW_TEST_KILL_AT";

/// Not a test of its own: the process that [`killed_at`] starts and kills.
/// Without the variables it does nothing.
#[tokio::test]
async fn the_process_that_is_killed() {
    let (Ok(dir), Ok(at)) = (std::env::var(KILL_DIR), std::env::var(KILL_AT)) else {
        return;
    };
    let dir = Path::new(&dir);
    let (journal, _) = open(&dir.join("audit"), &events());
    let op = journal
        .intent(Effect::Widens, &event(Action::KeyCreate))
        .await
        .unwrap();
    std::fs::write(dir.join("change"), b"made").unwrap();
    if at == "after_the_answer" {
        journal.outcome(op, &event(Action::KeyCreate)).await;
        journal.note_forward(&event(Action::Forward)).await;
    }
    // The stream's event would be emitted now: the kill comes first.
    std::fs::write(dir.join("ready"), b"").unwrap();
    std::thread::sleep(Duration::from_secs(120));
}

/// Run this test binary as a second process up to `at`, kill it (SIGKILL; on
/// Windows TerminateProcess), and open its journal as the next start does.
fn killed_at(dir: &Path, at: &str) -> Recovery {
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "journal::tests::the_process_that_is_killed"])
        .env(KILL_DIR, dir)
        .env(KILL_AT, at)
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    while !dir.join("ready").exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    let ready = dir.join("ready").exists();
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(ready, "the process got to where it is killed");
    assert!(dir.join("change").exists());
    open(&dir.join("audit"), &events()).1
}

#[tokio::test]
async fn a_process_killed_between_a_change_and_its_outcome_leaves_it_unknown() {
    let dir = tempfile::tempdir().unwrap();
    let recovery = killed_at(dir.path(), "before_the_outcome");
    assert_eq!(recovery.previous_end, PreviousEnd::Unsealed);
    assert_eq!(recovery.unknown.len(), 1);
    assert_eq!(recovery.unknown[0].1["event"]["action"], "key_create");
    assert_eq!(verify_chain(&dir.path().join("audit")), Ok(()));
}

#[tokio::test]
async fn a_process_killed_before_the_streams_event_lost_nothing_of_the_journal() {
    let dir = tempfile::tempdir().unwrap();
    let recovery = killed_at(dir.path(), "after_the_answer");
    assert!(recovery.unknown.is_empty());
    assert_eq!(
        actions(&dir.path().join("audit")),
        ["key_create", "key_create", "forward"]
    );
    assert_eq!(verify_chain(&dir.path().join("audit")), Ok(()));
}

#[test]
fn a_segment_whose_open_record_failed_is_started_again_under_its_name() {
    // The roll after a seal fails at the new segment's `open` record, so the
    // writer holds a handle on that empty file. The next roll starts the
    // segment again under the same name: the file is removed and made anew,
    // which must work on every platform, also while a handle was open on it.
    let dir = tempfile::tempdir().unwrap();
    let (mut writer, _) = Writer::open(dir.path()).unwrap();
    writer.write_record(Kind::Event, None, None, None).unwrap();
    writer.seal().unwrap();
    writer.fail = true;
    assert!(writer.rotate().is_err());
    assert_eq!(
        segment_paths(dir.path()).len(),
        2,
        "the new segment's file is there"
    );
    writer.fail = false;
    writer.seal().unwrap();
    assert_eq!(kinds(dir.path()), ["open", "event", "seal", "open", "seal"]);
    assert_eq!(verify_chain(dir.path()), Ok(()));
}
