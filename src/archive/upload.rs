//! The archive's uploader: one task that, every `upload_interval_secs`, ends
//! the journal's segment being written ([`Journal::rotate`]) and uploads
//! every complete segment, oldest first, encrypted to the age recipients.
//! A segment is deleted from the disk only once the store has answered that
//! it holds it; a failed upload leaves it, and the ones after it, for the
//! next round (they keep their order). The journal on the disk stays the
//! durable record in the meantime: an upload failure refuses nothing.
//!
//! The object's name holds the SHA-384 of the segment. The writer may not
//! read the bucket, so when the store says an object is already there the
//! name is all there is to go by, and only the same segment has that name.
//! Without the hash, a journal restored from a backup would count up through
//! numbers the archive already has, and its new segments would be deleted as
//! if they had been archived.

use chrono::{DateTime, Datelike, Utc};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use super::age::Recipient;
use super::s3::{self, Put, Retention};
use crate::config::ArchiveConfig;
use crate::digest::{hex, sha384, Digest};
use crate::events::{Action, EventLog, Outcome, SecurityEvent};
use crate::journal::Journal;

/// At most one `audit_upload_failed` event a minute.
const ALARM_INTERVAL: Duration = Duration::from_secs(60);
/// The longest one upload may take (a segment is at most 64 MiB).
const PUT_TIMEOUT: Duration = Duration::from_secs(300);
/// After a failed round, the next one comes after this, doubling up to the
/// upload interval.
const RETRY_FIRST: Duration = Duration::from_secs(30);

/// What the status shows of the archive: numbers and flags only.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Status {
    pub on: bool,
    /// The last round could not upload everything.
    pub failing: bool,
    /// Complete segments not uploaded yet (as of the last round).
    pub pending: u64,
    /// Segments uploaded since the start.
    pub uploaded: u64,
    /// Failed uploads since the start.
    pub failures: u64,
    /// Objects are uploaded under Object Lock.
    pub object_lock: bool,
    /// When the last segment was uploaded (RFC 3339), if one was.
    pub last_upload: Option<String>,
}

impl Status {
    pub fn off() -> Self {
        Self {
            on: false,
            failing: false,
            pending: 0,
            uploaded: 0,
            failures: 0,
            object_lock: false,
            last_upload: None,
        }
    }
}

pub struct Archive {
    client: s3::Client,
    recipients: Vec<Recipient>,
    prefix: String,
    retention_days: u32,
    object_lock: bool,
    interval: Duration,
    journal: Arc<Journal>,
    events: Arc<EventLog>,
    failing: AtomicBool,
    pending: AtomicU64,
    uploaded: AtomicU64,
    failures: AtomicU64,
    last_upload: Mutex<Option<DateTime<Utc>>>,
    last_alarm: Mutex<Option<Instant>>,
}

impl std::fmt::Debug for Archive {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Archive")
            .field("bucket", &self.client.bucket.name)
            .field("recipients", &self.recipients)
            .finish_non_exhaustive()
    }
}

/// Read a recipients file: one `age1pq1…` per line, `#` comments and blank
/// lines allowed, at least one recipient.
/// The most recipients a segment is encrypted to.
pub const MAX_RECIPIENTS: usize = 64;

pub fn read_recipients(path: &Path) -> Result<Vec<Recipient>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| {
        format!(
            "audit.s3.recipients_file {} cannot be read: {}",
            path.display(),
            e.kind()
        )
    })?;
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        out.push(Recipient::parse(line).map_err(|e| {
            format!(
                "audit.s3.recipients_file {}, line {}: {e}",
                path.display(),
                n + 1
            )
        })?);
    }
    if out.is_empty() {
        return Err(format!(
            "audit.s3.recipients_file {} holds no recipient",
            path.display()
        ));
    }
    // Each recipient adds about 1.6 KB to every segment's header; the
    // review reads headers of at most 1 MiB (`age::decrypt`), so a file
    // with more recipients than this could make segments nobody reads.
    if out.len() > MAX_RECIPIENTS {
        return Err(format!(
            "audit.s3.recipients_file {} holds {} recipients; at most {MAX_RECIPIENTS}",
            path.display(),
            out.len()
        ));
    }
    Ok(out)
}

impl Archive {
    /// The archive for `cfg` (on, validated, its credentials loaded). An
    /// error stops the start: a configured archive that cannot work must
    /// not look as if it did.
    pub fn new(
        cfg: &ArchiveConfig,
        profile: crate::tls::Profile,
        journal: Arc<Journal>,
        events: Arc<EventLog>,
    ) -> Result<Self, String> {
        let recipients = read_recipients(
            cfg.recipients_file
                .as_deref()
                .ok_or("audit.s3.recipients_file must be set")?,
        )?;
        let credentials = cfg
            .credentials
            .clone()
            .ok_or("the audit archive's credentials were not loaded")?;
        let ca_file = cfg.ca_file.trim();
        let http = s3::https_client((!ca_file.is_empty()).then(|| Path::new(ca_file)), profile)?;
        Ok(Self {
            client: s3::Client {
                bucket: s3::Bucket {
                    endpoint: cfg.endpoint_url().map_err(|e| e.to_string())?,
                    region: cfg.region.trim().to_string(),
                    name: cfg.bucket.clone(),
                    path_style: cfg.path_style,
                },
                credentials,
                http,
            },
            recipients,
            prefix: prefix_with_slash(&cfg.prefix),
            retention_days: cfg.retention_days,
            object_lock: cfg.object_lock,
            interval: Duration::from_secs(cfg.upload_interval_secs),
            journal,
            events,
            failing: AtomicBool::new(false),
            pending: AtomicU64::new(0),
            uploaded: AtomicU64::new(0),
            failures: AtomicU64::new(0),
            last_upload: Mutex::new(None),
            last_alarm: Mutex::new(None),
        })
    }

    pub fn status(&self) -> Status {
        Status {
            on: true,
            failing: self.failing.load(Ordering::Relaxed),
            pending: self.pending.load(Ordering::Relaxed),
            uploaded: self.uploaded.load(Ordering::Relaxed),
            failures: self.failures.load(Ordering::Relaxed),
            object_lock: self.object_lock,
            last_upload: self
                .last_upload
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
        }
    }

    /// The recipients, in their short form (for the `startup` event).
    pub fn recipients_short(&self) -> Vec<String> {
        self.recipients.iter().map(Recipient::short).collect()
    }

    /// Run a round at once and then every interval (sooner after a failure),
    /// until `stop` turns true. A round in progress is cut off then: an
    /// upload cut off is made again at the next start, and a segment the
    /// store got but that was not deleted yet is found there (`412`, under a
    /// name that holds its hash) and deleted then. Nothing runs after the task ends, so the journal's
    /// last records (the stop and the seal) are written after it.
    pub fn spawn(
        self: Arc<Self>,
        mut stop: tokio::sync::watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut retry = RETRY_FIRST;
            loop {
                let result = tokio::select! {
                    r = self.round() => r,
                    _ = stop.wait_for(|s| *s) => return,
                };
                let wait = match result {
                    Ok(()) => {
                        retry = RETRY_FIRST;
                        self.interval
                    }
                    Err(()) => {
                        let wait = retry.min(self.interval);
                        retry = (retry * 2).min(self.interval);
                        wait
                    }
                };
                tokio::select! {
                    () = tokio::time::sleep(wait) => {}
                    _ = stop.wait_for(|s| *s) => return,
                }
            }
        })
    }

    /// One round: end the segment being written, then upload the complete
    /// segments in order, stopping at the first that fails.
    pub async fn round(&self) -> Result<(), ()> {
        if let Err(e) = self.journal.rotate().await {
            // The journal raised its own alarm. Nothing is uploaded or
            // deleted until a rotation succeeds: the segment being written
            // must hold a synced `open` record before the ones before it may
            // leave the disk, or the next start would have nothing to anchor
            // the local chain to.
            tracing::warn!(error = %e, "the audit journal's segment could not be ended for the archive: nothing is uploaded this round");
            return Err(());
        }
        let Some(dir) = self.journal.dir().map(Path::to_path_buf) else {
            return Ok(());
        };
        // Read before listing: every segment numbered below it is complete.
        let live = self.journal.live_segment();
        let complete = match complete_segments(&dir, live) {
            Ok(list) => list,
            Err(e) => {
                self.fail(&format!(
                    "the journal directory could not be listed: {}",
                    e.kind()
                ));
                return Err(());
            }
        };
        self.pending.store(complete.len() as u64, Ordering::Relaxed);
        for (seq, path) in complete {
            match self.upload(seq, &path).await {
                Ok(put) => {
                    if put == Put::AlreadyThere {
                        tracing::info!(
                            segment = seq,
                            "the archive already holds this journal segment (an earlier upload whose answer was lost): it is not uploaded again"
                        );
                    }
                    // The store holds it: count it now, whatever happens to
                    // the local file.
                    self.uploaded.fetch_add(1, Ordering::Relaxed);
                    *self
                        .last_upload
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner) = Some(Utc::now());
                    if let Err(e) = remove_segment(&dir, &path) {
                        // Uploaded: the next round finds it again, and the
                        // store answers that it has it.
                        self.fail(&format!(
                            "segment {seq} is archived but could not be deleted: {}",
                            e.kind()
                        ));
                        return Err(());
                    }
                    self.journal.remeasure();
                    self.pending.fetch_sub(1, Ordering::Relaxed);
                }
                Err(e) => {
                    self.fail(&format!("segment {seq}: {e}"));
                    return Err(());
                }
            }
        }
        self.failing.store(false, Ordering::Relaxed);
        Ok(())
    }

    /// The object key of segment `seq` whose first record is dated `day` and
    /// whose bytes have the SHA-384 `hash`.
    fn key(&self, seq: u64, day: DateTime<Utc>, hash: &Digest) -> String {
        format!(
            "{}journal/{}/{:04}/{:02}/{:02}/segment-{seq:020}-{}.jsonl.age",
            self.prefix,
            self.journal.id(),
            day.year(),
            day.month(),
            day.day(),
            hex(hash)
        )
    }

    async fn upload(&self, seq: u64, path: &Path) -> Result<Put, String> {
        let recipients = self.recipients.clone();
        let read = path.to_path_buf();
        let (day, hash, sealed) = tokio::task::spawn_blocking(move || {
            let data = std::fs::read(&read)
                .map_err(|e| format!("the segment could not be read: {}", e.kind()))?;
            let day = first_record_day(&data).unwrap_or_else(Utc::now);
            let sealed = super::age::encrypt(&recipients, &data).map_err(|e| e.to_string())?;
            Ok::<_, String>((day, sha384(&data), sealed))
        })
        .await
        .map_err(|_| "the encryption task failed".to_string())??;
        let retention = self.object_lock.then(|| Retention {
            until: Utc::now() + chrono::Duration::days(i64::from(self.retention_days)),
        });
        self.client
            .put_new(&self.key(seq, day, &hash), sealed, retention, PUT_TIMEOUT)
            .await
            .map_err(|e| e.to_string())
    }

    /// Count a failed upload, log it, and raise the alarm (at most once a
    /// minute).
    fn fail(&self, error: &str) {
        self.failing.store(true, Ordering::Relaxed);
        let failures = self.failures.fetch_add(1, Ordering::Relaxed) + 1;
        tracing::warn!(
            "the audit archive could not upload ({error}); the segments stay on the disk and are tried again"
        );
        let mut last = self
            .last_alarm
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if last.is_some_and(|t| t.elapsed() < ALARM_INTERVAL) {
            return;
        }
        *last = Some(Instant::now());
        drop(last);
        self.events.emit(
            SecurityEvent::new(Action::AuditUploadFailed)
                .outcome(Outcome::Failure)
                .detail_str("error", error)
                .detail("pending", self.pending.load(Ordering::Relaxed))
                .detail("failures", failures),
        );
    }
}

/// The prefix as the start of a key: empty, or ending with one `/`.
pub(crate) fn prefix_with_slash(prefix: &str) -> String {
    if prefix.is_empty() || prefix.ends_with('/') {
        prefix.to_string()
    } else {
        format!("{prefix}/")
    }
}

/// The segments numbered below `live`, oldest first.
fn complete_segments(dir: &Path, live: u64) -> std::io::Result<Vec<(u64, PathBuf)>> {
    Ok(crate::journal::list_segments(dir)?
        .into_iter()
        .filter(|(seq, _)| *seq < live)
        .collect())
}

/// Delete an uploaded segment, and make the deletion durable.
fn remove_segment(dir: &Path, path: &Path) -> std::io::Result<()> {
    // data-inventory: audit-journal
    std::fs::remove_file(path)?;
    #[cfg(unix)]
    crate::keys::sync_dir_chain(dir).map_err(|(_, e)| e)?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// The day of the segment's first record (its `ts`), for the object key.
fn first_record_day(data: &[u8]) -> Option<DateTime<Utc>> {
    let end = data.iter().position(|&b| b == b'\n')?;
    let record: serde_json::Value = serde_json::from_slice(&data[..end]).ok()?;
    record["ts"].as_str()?.parse().ok()
}

#[cfg(test)]
mod tests;
