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
//! The functions here are pure: the CLI fetches and decrypts each segment
//! in turn and gives it to a [`Verifier`], which keeps only the chain's
//! state between segments, so a long journal is checked in the memory of
//! one segment.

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
    /// For an archived segment, the SHA-384 its key holds (none in the keys
    /// 0.5.0 made), which must be that of the segment.
    pub key_hash: Option<Digest>,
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

struct Check {
    journal_id: String,
    problems: Vec<Finding>,
    notices: Vec<Finding>,
    /// Set at the first problem: what comes after is not verified.
    broken: bool,
}

impl Check {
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
/// report and every record read (in order). All in memory: for tests and
/// small journals; the CLI feeds a [`Verifier`] one segment at a time.
#[cfg(test)]
pub fn verify(journal_id: &str, mut segments: Vec<Segment>) -> (Report, Vec<Record>) {
    segments.sort_by_key(|s| s.seq);
    let mut v = Verifier::new(journal_id);
    let mut records = Vec::new();
    let mut group: Vec<Segment> = Vec::new();
    for s in segments {
        if group.first().is_some_and(|g| g.seq != s.seq) {
            records.extend(v.feed(std::mem::take(&mut group)));
        }
        group.push(s);
    }
    if !group.is_empty() {
        records.extend(v.feed(group));
    }
    let (report, last) = v.finish();
    records.extend(last);
    (report, records)
}

/// The chain's state between segments.
pub struct Verifier {
    check: Check,
    segments: usize,
    records: u64,
    first_seq: Option<u64>,
    last_seq: Option<u64>,
    expected_seq: Option<u64>,
    expected_prev: Option<Digest>,
    /// Whether the pending set is known from the chain's start.
    history_complete: bool,
    pending: BTreeMap<String, (Option<u64>, String)>,
    unknown: Vec<OpenChange>,
    last_kind: Option<String>,
    /// The segment before ended in a cut-off line: where, and its origin.
    torn_before: Option<(u64, Origin)>,
    previous_name: Option<String>,
    first_ts: Option<String>,
    last_ts: Option<String>,
    /// The last segment could not be read.
    last_unreadable: bool,
    /// After a segment that could not be read: the next one is checked
    /// from its own start, and that is not news.
    after_unreadable: bool,
    /// The newest record, held back one step: a break at the next record
    /// makes it unverified too (it may be the changed one).
    held: Option<Record>,
    /// `expected_prev` is the digest of the held record (not of a line
    /// that was no record, nor the genesis or nothing).
    prev_is_held: bool,
}

impl Verifier {
    pub fn new(journal_id: &str) -> Self {
        Self {
            check: Check {
                journal_id: journal_id.to_string(),
                problems: Vec::new(),
                notices: Vec::new(),
                broken: false,
            },
            segments: 0,
            records: 0,
            first_seq: None,
            last_seq: None,
            expected_seq: None,
            expected_prev: None,
            history_complete: false,
            pending: BTreeMap::new(),
            unknown: Vec::new(),
            last_kind: None,
            torn_before: None,
            previous_name: None,
            first_ts: None,
            last_ts: None,
            last_unreadable: false,
            after_unreadable: false,
            held: None,
            prev_is_held: false,
        }
    }

    /// Check the next segment: every copy of it there is (archived, local,
    /// or not readable), all with the same number and higher than the
    /// last one fed. The records it makes final, in order.
    pub fn feed(&mut self, mut copies: Vec<Segment>) -> Vec<Record> {
        let mut out = Vec::new();
        let Some(seq) = copies.first().map(|c| c.seq) else {
            return out;
        };
        debug_assert!(copies.iter().all(|c| c.seq == seq));
        // Problems of the copies, reported before the walk: what comes
        // before this segment stays verified.
        let mut found: Vec<(Origin, String)> = Vec::new();
        for c in &copies {
            if let Some(why) = &c.unreadable {
                found.push((c.origin.clone(), why.clone()));
            } else if let Some(what) = key_day_problem(c) {
                // Every copy is checked, so a wrong copy cannot hide behind
                // an identical one under the right date.
                found.push((c.origin.clone(), what));
            }
            if c.unreadable.is_none() && c.key_hash.is_some_and(|h| h != sha384(&c.data)) {
                found.push((
                    c.origin.clone(),
                    "the hash in the object's key is not the hash of the segment in it".into(),
                ));
            }
        }
        // The same segment twice: archived and still local (the upload
        // finished and the delete did not), or archived under two keys.
        // They must be the same bytes. A readable copy is read before one
        // that is not, and the archived (locked) copy before the local one.
        copies.sort_by(|a, b| {
            a.unreadable
                .is_some()
                .cmp(&b.unreadable.is_some())
                .then_with(|| {
                    matches!(b.origin, Origin::Archive(_))
                        .cmp(&matches!(a.origin, Origin::Archive(_)))
                })
        });
        let mut copies = copies.into_iter();
        let segment = copies.next().expect("one copy at least");
        for other in copies {
            if other.unreadable.is_some() {
                // Already a problem; the readable copy is read.
            } else if other.data == segment.data {
                self.check.notice(
                    Some(seq),
                    Some(&other.origin),
                    format!("also at {} (identical): the upload ended before the local copy was deleted, or the segment was archived twice", segment.origin),
                );
            } else {
                found.push((
                    other.origin.clone(),
                    format!(
                        "differs from the copy at {}: one of them was changed, or the journal was restored from a backup and went on from there",
                        segment.origin
                    ),
                ));
            }
        }
        for (where_, what) in found {
            self.check.problem(Some(seq), &where_, what);
        }
        self.segments += 1;
        self.walk(&segment, &mut out);
        out
    }

    fn emit(&mut self, record: Record, out: &mut Vec<Record>) {
        self.records += 1;
        if self.first_seq.is_none() {
            self.first_seq = Some(record.seq);
        }
        self.last_seq = Some(record.seq);
        if let Some(before) = self.held.replace(record) {
            out.push(before);
        }
    }

    fn walk(&mut self, segment: &Segment, out: &mut Vec<Record>) {
        let origin = &segment.origin;
        self.last_unreadable = segment.unreadable.is_some();
        if segment.unreadable.is_some() {
            // Nothing of it is known: the chain starts again after it.
            self.expected_seq = None;
            self.expected_prev = None;
            self.history_complete = false;
            self.previous_name = None;
            self.torn_before = None;
            self.after_unreadable = true;
            self.prev_is_held = false;
            self.last_kind = None;
            return;
        }
        let (lines, torn) = lines(&segment.data);
        // How the journal ends is this segment's last record, not an
        // earlier segment's.
        self.last_kind = None;
        if self.expected_prev.is_none() || self.expected_seq.is_none() {
            self.prev_is_held = false;
        }

        // How the segment begins: its number, and the link from the last.
        match self.expected_seq {
            None => {
                if segment.seq == 0 {
                    self.expected_prev = Some(GENESIS);
                    self.prev_is_held = false;
                    self.history_complete = true;
                } else if !self.after_unreadable {
                    self.check.notice(
                        Some(segment.seq),
                        Some(origin),
                        "the chain is checked from here: the segments before it are not in the archive or on the disk (removed after their retention, or missing)",
                    );
                }
            }
            Some(want) if segment.seq > want => {
                self.check.problem(
                    Some(want),
                    origin,
                    format!("records {want} to {} are missing", segment.seq - 1),
                );
                self.expected_prev = None;
                self.prev_is_held = false;
                self.history_complete = false;
            }
            Some(want) if segment.seq < want => {
                self.check.problem(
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
        self.after_unreadable = false;
        if let Some((seq, torn_origin)) = self.torn_before.take() {
            // The segment before ended in a cut-off line: only a start
            // (which reports it in its open record) may follow it.
            let first: Option<Value> = lines.first().and_then(|l| serde_json::from_slice(l).ok());
            let reported = first
                .as_ref()
                .is_some_and(|r| r["kind"] == "open" && r["note"]["previous_end"] == "torn");
            if reported {
                self.check.notice(
                    Some(seq),
                    Some(&torn_origin),
                    "ends in a cut-off line (the process stopped during a write); the next start reported it",
                );
            } else {
                self.check.problem(
                    Some(seq),
                    &torn_origin,
                    "ends in a cut-off line that the next segment does not account for",
                );
            }
        }

        if lines.is_empty() {
            self.check
                .problem(None, origin, "the segment holds no whole record");
        }
        let own_name = format!("segment-{:020}.jsonl", segment.seq);
        for (n, line) in lines.iter().enumerate() {
            let record: Value = match serde_json::from_slice(line) {
                Ok(v @ Value::Object(_)) => v,
                _ => {
                    self.check.problem(
                        self.expected_seq,
                        origin,
                        "a line that is not a journal record",
                    );
                    self.expected_prev = Some(sha384(line));
                    self.prev_is_held = false;
                    self.expected_seq = self.expected_seq.and_then(|s| s.checked_add(1));
                    continue;
                }
            };
            let seq = record["seq"].as_u64();
            let kind = record["kind"].as_str().unwrap_or_default().to_string();
            if record["v"].as_u64() != Some(VERSION) {
                self.check
                    .problem(seq, origin, "a record of an unknown format version");
            }
            let Some(seq) = seq else {
                self.check
                    .problem(self.expected_seq, origin, "a record with no seq");
                continue;
            };
            if n == 0 && seq != segment.seq {
                self.check.problem(
                    Some(seq),
                    origin,
                    format!(
                        "the segment is named for record {} but begins with record {seq}",
                        segment.seq
                    ),
                );
            }
            if let Some(want) = self.expected_seq {
                if seq != want && !(n == 0 && segment.seq != want) {
                    self.check.problem(
                        Some(seq),
                        origin,
                        format!("comes where record {want} should"),
                    );
                }
            }
            let prev = record["prev"].as_str().and_then(unhex_digest);
            match (prev, self.expected_prev) {
                (None, _) => self
                    .check
                    .problem(Some(seq), origin, "a record with no valid prev"),
                (Some(p), Some(want)) if p != want => {
                    self.check.problem(
                        Some(seq),
                        origin,
                        "does not link to the record before it: a record was changed, removed or inserted",
                    );
                    // The record before may be the changed one.
                    if self.prev_is_held {
                        if let Some(before) = self.held.as_mut() {
                            before.verified = false;
                        }
                    }
                }
                _ => {}
            }
            if n == 0 {
                check_open(
                    &mut self.check,
                    &record,
                    seq,
                    origin,
                    self.previous_name.as_deref(),
                    &own_name,
                );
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
                    if self.history_complete {
                        let ours: Vec<&String> = self.pending.keys().collect();
                        let theirs: Vec<&String> = carried.keys().collect();
                        if ours != theirs {
                            self.check.problem(
                                Some(seq),
                                origin,
                                "the open intents it lists are not the ones the records before it left open",
                            );
                        }
                    }
                    if !self.history_complete {
                        // After a gap or an unreadable segment the open
                        // record is the one account of what is open: what
                        // it does not list was closed in what is missing.
                        self.pending.retain(|op, _| carried.contains_key(op));
                    }
                    for (op, action) in carried {
                        self.pending.entry(op).or_insert((None, action));
                    }
                }
            } else if kind == "open" {
                self.check
                    .problem(Some(seq), origin, "an open record inside a segment");
            }
            let op = record["op"].as_str().map(str::to_string);
            match (kind.as_str(), op) {
                ("intent", Some(op)) => {
                    if self
                        .pending
                        .insert(op.clone(), (Some(seq), action_of(&record["event"])))
                        .is_some()
                    {
                        self.check.problem(
                            Some(seq),
                            origin,
                            "a second intent for an operation still open",
                        );
                    }
                }
                ("outcome", Some(op)) => {
                    if self.pending.remove(&op).is_none() && self.history_complete {
                        self.check.problem(
                            Some(seq),
                            origin,
                            "an outcome with no intent before it",
                        );
                    }
                }
                ("unknown", Some(op)) => match self.pending.remove(&op) {
                    Some((intent_seq, action)) => self.unknown.push(OpenChange {
                        op,
                        intent_seq,
                        closed_seq: Some(seq),
                        action,
                    }),
                    None => {
                        if self.history_complete {
                            self.check.problem(
                                Some(seq),
                                origin,
                                "an unknown outcome with no intent before it",
                            );
                        }
                        self.unknown.push(OpenChange {
                            op,
                            intent_seq: None,
                            closed_seq: Some(seq),
                            action: action_of(&record["event"]),
                        });
                    }
                },
                ("intent" | "outcome" | "unknown", None) => {
                    self.check.problem(
                        Some(seq),
                        origin,
                        format!("an {kind} record with no operation id"),
                    );
                }
                ("open" | "event" | "seal", _) => {}
                (other, _) => {
                    self.check.problem(
                        Some(seq),
                        origin,
                        format!("a record of unknown kind {other:?}"),
                    );
                }
            }
            if kind == "seal" && n + 1 != lines.len() {
                self.check.problem(
                    Some(seq),
                    origin,
                    "records after a seal in the same segment",
                );
            }
            if let Some(ts) = record["ts"].as_str() {
                if self.first_ts.is_none() {
                    self.first_ts = Some(ts.to_string());
                }
                self.last_ts = Some(ts.to_string());
            } else {
                self.check
                    .problem(Some(seq), origin, "a record with no time");
            }
            self.expected_seq = seq.checked_add(1);
            if self.expected_seq.is_none() {
                self.check.problem(
                    Some(seq),
                    origin,
                    "the record number is the highest there can be: no record can follow it",
                );
            }
            let verified = !self.check.broken;
            self.emit(
                Record {
                    seq,
                    value: record,
                    verified,
                },
                out,
            );
            self.expected_prev = Some(sha384(line));
            self.prev_is_held = true;
            self.last_kind = Some(kind);
        }
        if lines.is_empty() {
            // Nothing to continue from: the next segment is checked from
            // its own start.
            self.expected_prev = None;
            self.history_complete = false;
        }
        self.previous_name = Some(own_name);
        if torn {
            self.torn_before = Some((self.expected_seq.unwrap_or(segment.seq), origin.clone()));
        }
    }

    /// The report, and the record held back.
    pub fn finish(mut self) -> (Report, Option<Record>) {
        let end = if self.segments == 0 {
            End::Empty
        } else if let Some((seq, origin)) = self.torn_before.take() {
            let what = if matches!(origin, Origin::Local(_)) {
                "the newest segment ends in a cut-off line: a write in progress, or a stop the next start will report"
            } else {
                "the newest archived segment ends in a cut-off line, and no later segment is here to account for it"
            };
            self.check.notice(Some(seq), Some(&origin), what);
            End::Torn
        } else if !self.last_unreadable && self.last_kind.as_deref() == Some("seal") {
            // The last segment's last whole line is a seal, and nothing
            // cut off follows it (that would be End::Torn above).
            End::Sealed
        } else {
            End::Open
        };
        let open_at_end = self
            .pending
            .into_iter()
            .map(|(op, (intent_seq, action))| OpenChange {
                op,
                intent_seq,
                closed_seq: None,
                action,
            })
            .collect();
        let report = Report {
            journal_id: self.check.journal_id,
            segments: self.segments,
            records: self.records,
            first_seq: self.first_seq,
            last_seq: self.last_seq,
            first_ts: self.first_ts,
            last_ts: self.last_ts,
            end,
            problems: self.check.problems,
            notices: self.check.notices,
            unknown: self.unknown,
            open_at_end,
        };
        (report, self.held)
    }
}

/// The first record of a segment must be its `open` record, naming this
/// journal and the segment before it.
fn check_open(
    check: &mut Check,
    record: &Value,
    seq: u64,
    origin: &Origin,
    previous: Option<&str>,
    own_name: &str,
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
        // A start after a segment that holds no whole record (its first
        // line was cut off) writes its own segment under that segment's
        // name, and says so: the segment before it is then its own name.
        let reused = named == own_name
            && matches!(
                record["note"]["previous_end"].as_str(),
                Some("torn" | "broken")
            );
        if named != want && !reused {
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
/// `{journal_id}/{yyyy}/{mm}/{dd}/segment-{seq:020}-{sha384}.jsonl.age`, or
/// without the `-{sha384}`, as 0.5.0 named them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveKey {
    pub journal_id: String,
    pub day: (i32, u32, u32),
    pub seq: u64,
    pub hash: Option<Digest>,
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
    let name = name.strip_suffix(".jsonl.age")?;
    // `segment-` and 20 digits, then the hash or nothing.
    let (numbered, hash) = match name.get(28..)?.strip_prefix('-') {
        Some(h) if !h.bytes().any(|b| b.is_ascii_uppercase()) => {
            (name.get(..28)?, Some(unhex_digest(h)?))
        }
        Some(_) => return None,
        None => (name, None),
    };
    let seq = segment_seq(&format!("{numbered}.jsonl"))?;
    chrono::NaiveDate::from_ymd_opt(y as i32, m, d)?;
    valid_id.then(|| ArchiveKey {
        journal_id: (*id).to_string(),
        day: (y as i32, m, d),
        seq,
        hash,
    })
}

#[cfg(test)]
mod tests;
