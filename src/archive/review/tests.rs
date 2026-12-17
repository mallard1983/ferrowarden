//! The whole-journal check, on segments the real journal writes: an intact
//! journal passes, and each way of breaking one is found where it is.

use super::*;
use crate::events::{Action, EventLog, SecurityEvent};
use crate::journal::{list_segments, Effect, Journal};
use std::path::Path;
use std::sync::Arc;

fn event(action: Action) -> SecurityEvent {
    SecurityEvent::new(action).detail("n", 1)
}

fn open(dir: &Path) -> Journal {
    crate::journal::test_util::open(dir, 1 << 30, Arc::new(EventLog::buffer_only(100)))
        .unwrap()
        .0
}

/// A journal of three complete segments and a sealed fourth.
async fn journal(dir: &Path) -> String {
    let j = open(dir);
    for action in [Action::KeyCreate, Action::KeyRevoke, Action::KeyCreate] {
        j.record(&event(action)).await.unwrap();
        j.rotate().await.unwrap();
    }
    j.record(&event(Action::KeyRevoke)).await.unwrap();
    j.seal().await.unwrap();
    j.id().to_string()
}

fn day_of(data: &[u8]) -> (i32, u32, u32) {
    let first: Value = serde_json::from_slice(data.split(|&b| b == b'\n').next().unwrap()).unwrap();
    let t = DateTime::parse_from_rfc3339(first["ts"].as_str().unwrap())
        .unwrap()
        .with_timezone(&Utc);
    (t.year(), t.month(), t.day())
}

/// The segments of `dir`, the first `archived` of them as archived objects.
fn segments(dir: &Path, archived: usize) -> Vec<Segment> {
    list_segments(dir)
        .unwrap()
        .into_iter()
        .enumerate()
        .map(|(i, (seq, path))| {
            let data = std::fs::read(&path).unwrap();
            if i < archived {
                Segment {
                    seq,
                    origin: Origin::Archive(format!("journal/x/segment-{seq:020}.jsonl.age")),
                    key_day: Some(day_of(&data)),
                    data,
                    unreadable: None,
                }
            } else {
                Segment {
                    seq,
                    origin: Origin::Local(path.display().to_string()),
                    key_day: None,
                    data,
                    unreadable: None,
                }
            }
        })
        .collect()
}

fn problems(report: &Report) -> Vec<String> {
    report.problems.iter().map(ToString::to_string).collect()
}

#[tokio::test]
async fn an_intact_journal_archived_and_local_passes() {
    let dir = tempfile::tempdir().unwrap();
    let id = journal(dir.path()).await;
    let (report, records) = verify(&id, segments(dir.path(), 2));
    assert!(report.ok(), "{:?}", problems(&report));
    assert_eq!(report.segments, 4);
    assert_eq!(report.first_seq, Some(0));
    assert_eq!(report.records, records.len() as u64);
    assert_eq!(report.end, End::Sealed);
    assert!(records.iter().all(|r| r.verified));
    assert!(report.unknown.is_empty() && report.open_at_end.is_empty());
}

#[tokio::test]
async fn a_changed_record_is_found_and_what_follows_is_not_verified() {
    let dir = tempfile::tempdir().unwrap();
    let id = journal(dir.path()).await;
    let mut segs = segments(dir.path(), 4);
    let text = String::from_utf8(segs[1].data.clone()).unwrap();
    segs[1].data = text.replace("key_revoke", "key_create").into_bytes();
    let (report, records) = verify(&id, segs);
    assert!(!report.ok());
    let p = problems(&report);
    assert!(p.iter().any(|p| p.contains("does not link")), "{p:?}");
    let first_bad = records.iter().position(|r| !r.verified).unwrap();
    assert!(records[first_bad..].iter().all(|r| !r.verified));
    assert!(records[..first_bad].iter().all(|r| r.verified));
}

#[tokio::test]
async fn a_missing_segment_is_a_gap_and_missing_oldest_ones_only_a_notice() {
    let dir = tempfile::tempdir().unwrap();
    let id = journal(dir.path()).await;
    let mut segs = segments(dir.path(), 4);
    let gone = segs.remove(1);
    let (report, _) = verify(&id, segs.clone());
    let p = problems(&report);
    assert!(
        p.iter()
            .any(|p| p.contains(&format!("records {} to", gone.seq)) && p.contains("missing")),
        "{p:?}"
    );

    // Without the oldest one (expired): checked from where the archive
    // starts, which is a notice, not a problem.
    segs.remove(0);
    let (report, _) = verify(&id, segs);
    assert!(report.ok(), "{:?}", problems(&report));
    assert!(report
        .notices
        .iter()
        .any(|n| n.what.contains("checked from here")));
}

#[tokio::test]
async fn an_archived_copy_and_a_local_one_must_match() {
    let dir = tempfile::tempdir().unwrap();
    let id = journal(dir.path()).await;
    let local = segments(dir.path(), 0);
    let mut both = segments(dir.path(), 4);
    both.push(local[2].clone());
    let (report, _) = verify(&id, both.clone());
    assert!(report.ok(), "{:?}", problems(&report));
    assert!(report.notices.iter().any(|n| n.what.contains("identical")));

    let last = both.len() - 1;
    both[last].data.push(b'x');
    let (report, _) = verify(&id, both);
    assert!(problems(&report).iter().any(|p| p.contains("differs")));
}

#[tokio::test]
async fn another_journals_segments_and_a_wrong_date_are_problems() {
    let dir = tempfile::tempdir().unwrap();
    let id = journal(dir.path()).await;
    let (report, _) = verify("0123abcd", segments(dir.path(), 4));
    assert!(problems(&report)
        .iter()
        .any(|p| p.contains("another journal")));

    let mut segs = segments(dir.path(), 4);
    segs[2].key_day = Some((1999, 1, 1));
    let (report, _) = verify(&id, segs);
    assert!(problems(&report)
        .iter()
        .any(|p| p.contains("date in its key")));
}

#[tokio::test]
async fn an_intent_with_no_outcome_is_closed_as_unknown_at_the_next_start() {
    let dir = tempfile::tempdir().unwrap();
    let id = {
        let j = open(dir.path());
        let op = j
            .intent(Effect::Widens, &event(Action::KeyCreate))
            .await
            .unwrap();
        // The process stops before the outcome.
        std::mem::forget(op);
        j.id().to_string()
    };
    {
        let j = open(dir.path());
        j.record(&event(Action::KeyRevoke)).await.unwrap();
        let open_op = j
            .intent(Effect::Reduces, &event(Action::KeyRevoke))
            .await
            .unwrap();
        std::mem::forget(open_op);
    }
    let (report, _) = verify(&id, segments(dir.path(), 1));
    assert!(report.ok(), "{:?}", problems(&report));
    assert_eq!(report.unknown.len(), 1);
    assert_eq!(report.unknown[0].action, "key_create");
    assert!(report.unknown[0].intent_seq.is_some());
    assert_eq!(report.open_at_end.len(), 1);
    assert_eq!(report.open_at_end[0].action, "key_revoke");
    assert_eq!(report.end, End::Open);
}

#[tokio::test]
async fn a_cut_off_line_is_fine_when_the_next_start_reported_it() {
    let dir = tempfile::tempdir().unwrap();
    let id = {
        let j = open(dir.path());
        j.record(&event(Action::KeyCreate)).await.unwrap();
        j.id().to_string()
    };
    // The process died in the middle of a write.
    let newest = list_segments(dir.path()).unwrap().pop().unwrap().1;
    let mut data = std::fs::read(&newest).unwrap();
    data.extend_from_slice(b"{\"v\":1,\"seq\"");
    std::fs::write(&newest, &data).unwrap();
    {
        let j = open(dir.path());
        j.record(&event(Action::KeyRevoke)).await.unwrap();
    }
    let segs = segments(dir.path(), 1);
    let (report, _) = verify(&id, segs.clone());
    assert!(report.ok(), "{:?}", problems(&report));
    assert!(report.notices.iter().any(|n| n.what.contains("cut-off")));

    // The same cut-off line with no start after it to account for it.
    let mut segs = segs;
    let mut second = segs[1].clone();
    second.data = segs[1].data.clone();
    let lines: Vec<&[u8]> = second.data.split(|&b| b == b'\n').collect();
    // Drop the open record that reported it: the chain breaks too.
    second.data = lines[1..].join(&b'\n');
    segs[1] = second;
    let (report, _) = verify(&id, segs);
    assert!(problems(&report)
        .iter()
        .any(|p| p.contains("does not account for")));
}

#[test]
fn archive_keys_are_read_strictly() {
    let ok = parse_key(
        "ferrowarden/",
        "ferrowarden/journal/0a1b/2026/12/16/segment-00000000000000000042.jsonl.age",
    )
    .unwrap();
    assert_eq!(
        ok,
        ArchiveKey {
            journal_id: "0a1b".into(),
            day: (2026, 12, 16),
            seq: 42
        }
    );
    for bad in [
        "ferrowarden/journal/0a1b/2026/12/16/segment-42.jsonl.age",
        "ferrowarden/journal/0a1b/2026/13/16/segment-00000000000000000042.jsonl.age",
        "ferrowarden/journal/zz/2026/12/16/segment-00000000000000000042.jsonl.age",
        "ferrowarden/journal/0a1b/2026/12/16/segment-00000000000000000042.jsonl",
        "ferrowarden/journal/0a1b/2026/12/segment-00000000000000000042.jsonl.age",
        "other/journal/0a1b/2026/12/16/segment-00000000000000000042.jsonl.age",
    ] {
        assert_eq!(parse_key("ferrowarden/", bad), None, "{bad}");
    }
    assert_eq!(segment_seq("segment-00000000000000000007.jsonl"), Some(7));
    assert_eq!(segment_seq("segment-7.jsonl"), None);
}

#[tokio::test]
async fn a_wrong_dated_copy_is_found_even_beside_a_right_one() {
    let dir = tempfile::tempdir().unwrap();
    let id = journal(dir.path()).await;
    let mut segs = segments(dir.path(), 4);
    let mut twin = segs[1].clone();
    twin.key_day = Some((1999, 1, 1));
    twin.origin = Origin::Archive("journal/x/1999/01/01/twin".into());
    segs.push(twin);
    let (report, _) = verify(&id, segs);
    assert!(problems(&report)
        .iter()
        .any(|p| p.contains("date in its key")));
}

#[tokio::test]
async fn an_unreadable_segment_breaks_what_follows_but_not_what_came_before() {
    let dir = tempfile::tempdir().unwrap();
    let id = journal(dir.path()).await;
    let mut segs = segments(dir.path(), 4);
    let seq = segs[2].seq;
    segs[2].data.clear();
    segs[2].unreadable = Some("cannot be decrypted".into());
    let (report, records) = verify(&id, segs);
    let p = problems(&report);
    assert!(p.iter().any(|p| p.contains("cannot be decrypted")), "{p:?}");
    // Not also reported as a gap or as a chain start.
    assert!(!p.iter().any(|p| p.contains("missing")), "{p:?}");
    assert!(!report
        .notices
        .iter()
        .any(|n| n.what.contains("checked from here")));
    assert!(records.iter().filter(|r| r.seq < seq).all(|r| r.verified));
    assert!(records.iter().filter(|r| r.seq > seq).all(|r| !r.verified));
}

#[tokio::test]
async fn at_a_break_the_record_before_is_not_verified_either() {
    let dir = tempfile::tempdir().unwrap();
    let id = journal(dir.path()).await;
    let mut segs = segments(dir.path(), 4);
    // Change the last record of the first segment: the break shows at the
    // next record, and the changed one must not stay "verified".
    let text = String::from_utf8(segs[0].data.clone()).unwrap();
    let last = text.trim_end().lines().last().unwrap().to_string();
    let changed = last.replacen("\"seq\"", "\"x\":1,\"seq\"", 1);
    segs[0].data = text.replace(&last, &changed).into_bytes();
    let (report, records) = verify(&id, segs);
    assert!(!report.ok());
    let changed_seq: u64 = serde_json::from_str::<Value>(&last).unwrap()["seq"]
        .as_u64()
        .unwrap();
    let r = records.iter().find(|r| r.seq == changed_seq).unwrap();
    assert!(!r.verified);
}

#[tokio::test]
async fn a_start_that_reuses_a_cut_off_segments_name_is_accepted() {
    let dir = tempfile::tempdir().unwrap();
    let id = journal(dir.path()).await;
    let (before, _) = verify(&id, segments(dir.path(), 0));
    let next = before.last_seq.unwrap() + 1;
    // The process stopped during the first line of a new segment.
    std::fs::write(
        dir.path().join(format!("segment-{next:020}.jsonl")),
        b"{\"v\":1,\"seq\"",
    )
    .unwrap();
    drop(open(dir.path()));
    let segs = segments(dir.path(), 0);
    let last = segs.last().unwrap();
    let first: Value =
        serde_json::from_slice(last.data.split(|&b| b == b'\n').next().unwrap()).unwrap();
    assert_eq!(last.seq, next);
    assert_eq!(
        first["note"]["previous_segment"],
        format!("segment-{next:020}.jsonl")
    );
    let (report, _) = verify(&id, segs);
    assert!(report.ok(), "{:?}", problems(&report));
}

#[test]
fn the_highest_record_number_is_a_problem_not_a_panic() {
    let line = format!(
        "{{\"v\":1,\"seq\":{},\"ts\":\"2026-01-01T00:00:00Z\",\"prev\":\"{}\",\"kind\":\"open\",\"note\":{{\"journal_id\":\"ab\"}}}}\nnot json\n",
        u64::MAX,
        "0".repeat(96)
    );
    let segs = vec![Segment {
        seq: u64::MAX,
        origin: Origin::Local("x".into()),
        data: line.into_bytes(),
        key_day: None,
        unreadable: None,
    }];
    let (report, _) = verify("ab", segs);
    assert!(problems(&report).iter().any(|p| p.contains("highest")));
}
