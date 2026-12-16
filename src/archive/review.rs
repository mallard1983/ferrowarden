//! Checking an audit journal whole: the archived segments and the ones still
//! on the host, joined into one chain (`ferrowarden audit verify`, #35 part c).
//!
//! The start of the server checks only the chain from its last start on; it
//! cannot see the archive. This check reads every segment there is, in
//! order, and reports:
//!
//! - **problems** (the journal cannot be trusted as it is): a record that does
//!   not link to the one before it (changed, removed or inserted), records
//!   missing between two segments, a segment whose name, journal id or first
//!   record does not fit, a line that is not a record, a cut-off line that no
//!   later start accounted for, an outcome for an intent that was never
//!   written, an archived copy that differs from the local one, an object
//!   that could not be decrypted or that sits under the wrong date;
//! - **notices** (true, worth knowing, not a fault): where the chain starts
//!   when the oldest segments are gone, a segment both archived and still
//!   local, a cut-off line the next start reported, the end of the journal;
//! - the changes whose **outcome is unknown** (the process stopped between an
//!   intent and its outcome; the next start closed them as unknown) and the
//!   intents **still open** at the end (in flight, or a stop no start has
//!   looked at yet).
//!
//! The functions here are pure: the CLI fetches and decrypts, then calls
//! [`verify`].

use std::collections::BTreeMap;
use std::fmt;

use chrono::{DateTime, Datelike, Utc};
use serde_json::Value;

use crate::digest::{sha384, Digest};

/// The record format this check knows.
const VERSION: u64 = 1;

/// The chain's start: the `prev` of the very first record.
const GENESIS: Digest = [0u8; crate::digest::LEN];

/// Where a segment came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origin {
    /// An object in the archive, by key.
    Archive(String),
    /// A file in the local journal directory.
    Local(String),
}

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Origin::Archive(key) => write!(f, "archive {key}"),
            Origin::Local(path) => write!(f, "local {path}"),
        }
    }
}

/// One segment's plaintext, with the number in its name.
#[derive(Debug, Clone)]
pub struct Segment {
    pub seq: u64,
    pub origin: Origin,
    pub data: Vec<u8>,
    /// For an archived segment, the date in its key (`yyyy/mm/dd`), which
    /// must be the day of its first record.
    pub key_day: Option<(i32, u32, u32)>,
    /// Why the segment could not be read (an archived object that did not
    /// decrypt): its records are unknown, so the chain cannot be checked
    /// across it.
    pub unreadable: Option<String>,
}

/// One finding: what, where, and the record it is at when there is one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub seq: Option<u64>,
    pub origin: Option<Origin>,
    pub what: String,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(seq) = self.seq {
            write!(f, "record {seq}: ")?;
        }
        f.write_str(&self.what)?;
        if let Some(origin) = &self.origin {
            write!(f, " ({origin})")?;
        }
        Ok(())
    }
}

/// A change whose outcome is not known: its intent, and what closed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenChange {
    pub op: String,
    /// The `seq` of its intent, when this check saw it.
    pub intent_seq: Option<u64>,
    /// The `seq` of the `unknown` record that closed it; `None` while it is
    /// still open at the end of the journal.
    pub closed_seq: Option<u64>,
    pub action: String,
}

/// How the journal ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// No segment at all.
    Empty,
    /// The last record is a `seal`: a clean stop.
    Sealed,
    /// The last segment goes on (the server is running, or stopped without
    /// a seal and has not started since).
    Open,
    /// The last line is cut off.
    Torn,
}

impl End {
    pub fn as_str(self) -> &'static str {
        match self {
            End::Empty => "empty",
            End::Sealed => "sealed",
            End::Open => "open",
            End::Torn => "torn",
        }
    }
}

/// One checked record, for `show`.
#[derive(Debug, Clone)]
pub struct Record {
    pub seq: u64,
    /// The record as written.
    pub value: Value,
    /// False from the first problem in the chain on: what follows a break
    /// cannot be told apart from something written in its place.
    pub verified: bool,
}

/// What [`verify`] found for one journal.
#[derive(Debug, Clone)]
pub struct Report {
    pub journal_id: String,
    pub segments: usize,
    pub records: u64,
    pub first_seq: Option<u64>,
    pub last_seq: Option<u64>,
    pub first_ts: Option<String>,
    pub last_ts: Option<String>,
    pub end: End,
    pub problems: Vec<Finding>,
    pub notices: Vec<Finding>,
    pub unknown: Vec<OpenChange>,
    pub open_at_end: Vec<OpenChange>,
}

impl Report {
    pub fn ok(&self) -> bool {
        self.problems.is_empty()
    }
}

/// The whole and the cut-off part of `data`: the lines ending in `\n`, and
/// whether bytes follow the last one.
fn lines(data: &[u8]) -> (Vec<&[u8]>, bool) {
    let mut out: Vec<&[u8]> = data.split(|&b| b == b'\n').collect();
    let tail = out.pop().unwrap_or_default();
    (out, !tail.is_empty())
}

fn unhex_digest(s: &str) -> Option<Digest> {
    if s.len() != 2 * crate::digest::LEN || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; crate::digest::LEN];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// The number in a segment's file name (`segment-<20 digits>.jsonl`).
pub fn segment_seq(name: &str) -> Option<u64> {
    let digits = name.strip_prefix("segment-")?.strip_suffix(".jsonl")?;
    (digits.len() == 20 && digits.bytes().all(|b| b.is_ascii_digit()))
        .then(|| digits.parse().ok())
        .flatten()
}

struct Check<'a> {
    journal_id: &'a str,
    problems: Vec<Finding>,
    notices: Vec<Finding>,
    /// Set at the first problem: what comes after is not verified.
    broken: bool,
}

impl Check<'_> {
    fn problem(&mut self, seq: Option<u64>, origin: &Origin, what: impl Into<String>) {
        self.broken = true;
        self.problems.push(Finding {
            seq,
            origin: Some(origin.clone()),
            what: what.into(),
        });
    }

    fn notice(&mut self, seq: Option<u64>, origin: Option<&Origin>, what: impl Into<String>) {
        self.notices.push(Finding {
            seq,
            origin: origin.cloned(),
            what: what.into(),
        });
    }
}

fn action_of(event: &Value) -> String {
    event["event"]["action"]
        .as_str()
        .unwrap_or("(no action)")
        .to_string()
}

/// Check one journal's segments, archived and local together, and give the
/// report and every record read (in order).
pub fn verify(journal_id: &str, mut segments: Vec<Segment>) -> (Report, Vec<Record>) {
    let mut check = Check {
        journal_id,
        problems: Vec::new(),
        notices: Vec::new(),
        broken: false,
    };

    // Problems found before the chain is walked, reported when the walk
    // reaches their segment: what comes before it stays verified.
    let mut deferred: BTreeMap<u64, Vec<(Origin, String)>> = BTreeMap::new();
    for s in &segments {
        if let Some(why) = &s.unreadable {
            deferred
                .entry(s.seq)
                .or_default()
                .push((s.origin.clone(), why.clone()));
        } else if let Some(what) = key_day_problem(s) {
            // Every copy is checked, so a wrong copy cannot hide behind an
            // identical one under the right date.
            deferred
                .entry(s.seq)
                .or_default()
                .push((s.origin.clone(), what));
        }
    }
    // The same segment twice: archived and still local (the upload finished
    // and the delete did not), or archived under two keys. They must be the
    // same bytes. A readable copy is read before one that is not, and the
    // archived (locked) copy before the local one.
    segments.sort_by(|a, b| {
        a.seq
            .cmp(&b.seq)
            .then_with(|| a.unreadable.is_some().cmp(&b.unreadable.is_some()))
            .then_with(|| {
                matches!(b.origin, Origin::Archive(_)).cmp(&matches!(a.origin, Origin::Archive(_)))
            })
    });
    let mut merged: Vec<Segment> = Vec::with_capacity(segments.len());
    for s in segments {
        match merged.last() {
            Some(prev) if prev.seq == s.seq => {
                if s.unreadable.is_some() {
                    // Already a problem; the readable copy is read.
                } else if prev.data == s.data {
                    check.notice(
                        Some(s.seq),
                        Some(&s.origin),
                        format!("also at {} (identical): the upload ended before the local copy was deleted, or the segment was archived twice", prev.origin),
                    );
                } else {
                    let first = prev.origin.clone();
                    deferred.entry(s.seq).or_default().push((
                        s.origin.clone(),
                        format!("differs from the copy at {first}: one of them was changed"),
                    ));
                }
            }
            _ => merged.push(s),
        }
    }

    let mut records: Vec<Record> = Vec::new();
    let mut expected_seq: Option<u64> = None;
    let mut expected_prev: Option<Digest> = None;
    // Whether the pending set is known from the chain's start.
    let mut history_complete = false;
    let mut pending: BTreeMap<String, (Option<u64>, String)> = BTreeMap::new();
    let mut unknown: Vec<OpenChange> = Vec::new();
    let mut last_kind: Option<String> = None;
    let mut torn_before: Option<(u64, Origin)> = None;
    let mut previous_name: Option<String> = None;
    let mut first_ts = None;
    let mut last_ts = None;
    let mut end = End::Empty;
    // After a segment that could not be read: the next one is checked from
    // its own start, and that is not news.
    let mut after_unreadable = false;

    for (index, segment) in merged.iter().enumerate() {
        let origin = &segment.origin;
        for (where_, what) in deferred.remove(&segment.seq).unwrap_or_default() {
            check.problem(Some(segment.seq), &where_, what);
        }
        if segment.unreadable.is_some() {
            // Nothing of it is known: the chain starts again after it.
            expected_seq = None;
            expected_prev = None;
            history_complete = false;
            previous_name = None;
            torn_before = None;
            after_unreadable = true;
            if index + 1 == merged.len() {
                end = End::Open;
            }
            continue;
        }
        let (lines, torn) = lines(&segment.data);

        // How the segment begins: its number, and the link from the last.
        match expected_seq {
            None => {
                if segment.seq == 0 {
                    expected_prev = Some(GENESIS);
                    history_complete = true;
                } else if !after_unreadable {
                    check.notice(
                        Some(segment.seq),
                        Some(origin),
                        "the chain is checked from here: the segments before it are not in the archive or on the disk (removed after their retention, or missing)",
                    );
                }
            }
            Some(want) if segment.seq > want => {
                check.problem(
                    Some(want),
                    origin,
                    format!("records {want} to {} are missing", segment.seq - 1),
                );
                expected_prev = None;
                history_complete = false;
            }
            Some(want) if segment.seq < want => {
                check.problem(
                    Some(segment.seq),
                    origin,
                    format!(
                        "the segment starts at {}, inside the one before it (which ends at {})",
                        segment.seq,
                        want - 1
                    ),
                );
            }
            Some(_) => {}
        }
        after_unreadable = false;
        if let Some((seq, torn_origin)) = torn_before.take() {
            // The segment before ended in a cut-off line: only a start
            // (which reports it in its open record) may follow it.
            let first: Option<Value> = lines.first().and_then(|l| serde_json::from_slice(l).ok());
            let reported = first
                .as_ref()
                .is_some_and(|r| r["kind"] == "open" && r["note"]["previous_end"] == "torn");
            if reported {
                check.notice(
                    Some(seq),
                    Some(&torn_origin),
                    "ends in a cut-off line (the process stopped during a write); the next start reported it",
                );
            } else {
                check.problem(
                    Some(seq),
                    &torn_origin,
                    "ends in a cut-off line that the next segment does not account for",
                );
            }
        }

        if lines.is_empty() {
            check.problem(None, origin, "the segment holds no whole record");
        }
        for (n, line) in lines.iter().enumerate() {
            let record: Value = match serde_json::from_slice(line) {
                Ok(v @ Value::Object(_)) => v,
                _ => {
                    check.problem(expected_seq, origin, "a line that is not a journal record");
                    expected_prev = Some(sha384(line));
                    if let Some(s) = expected_seq.as_mut() {
                        *s += 1;
                    }
                    continue;
                }
            };
            let seq = record["seq"].as_u64();
            let kind = record["kind"].as_str().unwrap_or_default().to_string();
            if record["v"].as_u64() != Some(VERSION) {
                check.problem(seq, origin, "a record of an unknown format version");
            }
            let Some(seq) = seq else {
                check.problem(expected_seq, origin, "a record with no seq");
                continue;
            };
            if n == 0 && seq != segment.seq {
                check.problem(
                    Some(seq),
                    origin,
                    format!(
                        "the segment is named for record {} but begins with record {seq}",
                        segment.seq
                    ),
                );
            }
            if let Some(want) = expected_seq {
                if seq != want && !(n == 0 && segment.seq != want) {
                    check.problem(
                        Some(seq),
                        origin,
                        format!("comes where record {want} should"),
                    );
                }
            }
            let prev = record["prev"].as_str().and_then(unhex_digest);
            match (prev, expected_prev) {
                (None, _) => check.problem(Some(seq), origin, "a record with no valid prev"),
                (Some(p), Some(want)) if p != want => {
                    check.problem(
                        Some(seq),
                        origin,
                        "does not link to the record before it: a record was changed, removed or inserted",
                    );
                    // The record before may be the changed one.
                    if let Some(before) = records.last_mut() {
                        before.verified = false;
                    }
                }
                _ => {}
            }
            if n == 0 {
                check_open(&mut check, &record, seq, origin, previous_name.as_deref());
                if record["kind"] == "open" {
                    // The intents the writer carried into this segment.
                    let carried: BTreeMap<String, String> = record["note"]["pending"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|p| {
                            Some((p["op"].as_str()?.to_string(), action_of(&p["event"])))
                        })
                        .collect();
                    if history_complete {
                        let ours: Vec<&String> = pending.keys().collect();
                        let theirs: Vec<&String> = carried.keys().collect();
                        if ours != theirs {
                            check.problem(
                                Some(seq),
                                origin,
                                "the open intents it lists are not the ones the records before it left open",
                            );
                        }
                    }
                    for (op, action) in carried {
                        pending.entry(op).or_insert((None, action));
                    }
                }
            } else if kind == "open" {
                check.problem(Some(seq), origin, "an open record inside a segment");
            }
            let op = record["op"].as_str().map(str::to_string);
            match (kind.as_str(), op) {
                ("intent", Some(op)) => {
                    if pending
                        .insert(op.clone(), (Some(seq), action_of(&record["event"])))
                        .is_some()
                    {
                        check.problem(
                            Some(seq),
                            origin,
                            "a second intent for an operation still open",
                        );
                    }
                }
                ("outcome", Some(op)) => {
                    if pending.remove(&op).is_none() && history_complete {
                        check.problem(Some(seq), origin, "an outcome with no intent before it");
                    }
                }
                ("unknown", Some(op)) => match pending.remove(&op) {
                    Some((intent_seq, action)) => unknown.push(OpenChange {
                        op,
                        intent_seq,
                        closed_seq: Some(seq),
                        action,
                    }),
                    None => {
                        if history_complete {
                            check.problem(
                                Some(seq),
                                origin,
                                "an unknown outcome with no intent before it",
                            );
                        }
                        unknown.push(OpenChange {
                            op,
                            intent_seq: None,
                            closed_seq: Some(seq),
                            action: action_of(&record["event"]),
                        });
                    }
                },
                ("intent" | "outcome" | "unknown", None) => {
                    check.problem(
                        Some(seq),
                        origin,
                        format!("an {kind} record with no operation id"),
                    );
                }
                ("open" | "event" | "seal", _) => {}
                (other, _) => {
                    check.problem(
                        Some(seq),
                        origin,
                        format!("a record of unknown kind {other:?}"),
                    );
                }
            }
            if kind == "seal" && n + 1 != lines.len() {
                check.problem(
                    Some(seq),
                    origin,
                    "records after a seal in the same segment",
                );
            }
            if let Some(ts) = record["ts"].as_str() {
                if first_ts.is_none() {
                    first_ts = Some(ts.to_string());
                }
                last_ts = Some(ts.to_string());
            } else {
                check.problem(Some(seq), origin, "a record with no time");
            }
            records.push(Record {
                seq,
                value: record,
                verified: !check.broken,
            });
            expected_prev = Some(sha384(line));
            expected_seq = Some(seq + 1);
            last_kind = Some(kind);
        }
        if lines.is_empty() {
            // Nothing to continue from: the next segment is checked from
            // its own start.
            expected_prev = None;
            history_complete = false;
        }
        previous_name = Some(format!("segment-{:020}.jsonl", segment.seq));
        let is_last = index + 1 == merged.len();
        if torn {
            if is_last {
                end = End::Torn;
                let what = if matches!(origin, Origin::Local(_)) {
                    "the newest segment ends in a cut-off line: a write in progress, or a stop the next start will report"
                } else {
                    "the newest archived segment ends in a cut-off line, and no later segment is here to account for it"
                };
                check.notice(expected_seq, Some(origin), what);
            } else {
                torn_before = Some((expected_seq.unwrap_or(segment.seq), origin.clone()));
            }
        } else if is_last {
            end = if last_kind.as_deref() == Some("seal") {
                End::Sealed
            } else {
                End::Open
            };
        }
    }

    let open_at_end = pending
        .into_iter()
        .map(|(op, (intent_seq, action))| OpenChange {
            op,
            intent_seq,
            closed_seq: None,
            action,
        })
        .collect();
    let report = Report {
        journal_id: journal_id.to_string(),
        segments: merged.len(),
        records: records.len() as u64,
        first_seq: records.first().map(|r| r.seq),
        last_seq: records.last().map(|r| r.seq),
        first_ts,
        last_ts,
        end,
        problems: check.problems,
        notices: check.notices,
        unknown,
        open_at_end,
    };
    (report, records)
}

/// The first record of a segment must be its `open` record, naming this
/// journal and the segment before it.
fn check_open(
    check: &mut Check<'_>,
    record: &Value,
    seq: u64,
    origin: &Origin,
    previous: Option<&str>,
) {
    if record["kind"] != "open" {
        check.problem(
            Some(seq),
            origin,
            "the segment does not begin with an open record",
        );
        return;
    }
    match record["note"]["journal_id"].as_str() {
        Some(id) if id == check.journal_id => {}
        Some(_) => check.problem(Some(seq), origin, "the open record names another journal"),
        None => check.problem(Some(seq), origin, "the open record names no journal"),
    }
    if let (Some(want), Some(named)) = (previous, record["note"]["previous_segment"].as_str()) {
        if named != want {
            check.problem(
                Some(seq),
                origin,
                format!(
                    "the open record says the segment before it is {named:?}, but it is {want:?}"
                ),
            );
        }
    }
}

/// An archived segment sits under the day of its first record: what is
/// wrong, if anything.
fn key_day_problem(segment: &Segment) -> Option<String> {
    let day = segment.key_day?;
    let first = segment.data.split(|&b| b == b'\n').next()?;
    let record: Value = serde_json::from_slice(first).ok()?;
    let Some(ts) = record["ts"].as_str() else {
        return Some("the first record has no time".into());
    };
    match DateTime::parse_from_rfc3339(ts) {
        Ok(t) => {
            let t = t.with_timezone(&Utc);
            ((t.year(), t.month(), t.day()) != day).then(|| {
                "the object's date in its key is not the day of its first record".to_string()
            })
        }
        Err(_) => Some("the first record's time cannot be read".into()),
    }
}

/// The parts of an archived object's key under `{prefix}journal/`:
/// `{journal_id}/{yyyy}/{mm}/{dd}/segment-{seq:020}.jsonl.age`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveKey {
    pub journal_id: String,
    pub day: (i32, u32, u32),
    pub seq: u64,
}

/// Read an object key; `None` for anything that is not an archived segment.
pub fn parse_key(prefix: &str, key: &str) -> Option<ArchiveKey> {
    let rest = key.strip_prefix(prefix)?.strip_prefix("journal/")?;
    let parts: Vec<&str> = rest.split('/').collect();
    let [id, y, m, d, name] = parts.as_slice() else {
        return None;
    };
    let valid_id = !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_hexdigit());
    let num = |s: &str, len: usize| -> Option<u32> {
        (s.len() == len && s.bytes().all(|b| b.is_ascii_digit()))
            .then(|| s.parse().ok())
            .flatten()
    };
    let (y, m, d) = (num(y, 4)?, num(m, 2)?, num(d, 2)?);
    let seq = segment_seq(name.strip_suffix(".age")?)?;
    chrono::NaiveDate::from_ymd_opt(y as i32, m, d)?;
    valid_id.then(|| ArchiveKey {
        journal_id: (*id).to_string(),
        day: (y as i32, m, d),
        seq,
    })
}

#[cfg(test)]
mod tests;
