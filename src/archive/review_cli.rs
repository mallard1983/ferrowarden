//! `ferrowarden audit verify | show`: read the audit archive back, with the
//! reader's credentials and the age identity, join the host's local journal
//! segments when given, check the whole chain ([`review::verify`]) and print
//! the report or the records (#35 part c). See docs/audit-archive.md.
//!
//! It runs where the reviewer keeps the identity (a workstation), not on the
//! Ferrowarden host: it reads no `ferrowarden.toml` and needs no vault.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{DateTime, NaiveDate, Utc};
use serde_json::{json, Value};

use super::age::decrypt::{decrypt, Identity};
use super::review::{self, Origin, Record, Report, Segment};
use super::s3;
use crate::config::secrets::{load_secret, Both};

/// The reader's credentials: environment (or `_FILE`) only, never an
/// argument, which other users of the machine could see.
pub const ENV_READER_ACCESS_KEY_ID: &str = "FERROWARDEN_AUDIT_READER_ACCESS_KEY_ID";
pub const ENV_READER_SECRET_ACCESS_KEY: &str = "FERROWARDEN_AUDIT_READER_SECRET_ACCESS_KEY";

/// The most bytes read for one archived object: a segment is closed once it
/// passes 64 MiB, so it is never far past that.
const MAX_OBJECT: usize = 128 * 1024 * 1024;

/// How long one request to the store may take.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

const USAGE: &str = "\
Usage: ferrowarden audit verify [SOURCE...] [--journal ID] [--json]
       ferrowarden audit show   [SOURCE...] [--journal ID] [FILTER...] [--format table|jsonl]

Read the audit journal back, from the archive and the host's journal
directory, and check its whole hash chain. Runs on the reviewer's machine;
it reads no ferrowarden.toml.

Sources (at least one):
  --endpoint URL       The archive's store (https://host[:port]); with
                       --bucket and --identity. Also FERROWARDEN_AUDIT__S3__ENDPOINT
  --bucket NAME        Also FERROWARDEN_AUDIT__S3__BUCKET
  --prefix P           Default ferrowarden/ (FERROWARDEN_AUDIT__S3__PREFIX)
  --region R           Default us-east-1 (FERROWARDEN_AUDIT__S3__REGION)
  --path-style BOOL    Default true (FERROWARDEN_AUDIT__S3__PATH_STYLE)
  --ca-file FILE       A private CA for the store (FERROWARDEN_AUDIT__S3__CA_FILE)
  --tls-profile P      compatible (default), cnsa1 or cnsa2
  --identity FILE      The age identity file (AGE-SECRET-KEY-PQ-1...)
  --journal-dir DIR    The host's journal directory (a copy of it is fine)
  The reader's credentials come from FERROWARDEN_AUDIT_READER_ACCESS_KEY_ID
  and FERROWARDEN_AUDIT_READER_SECRET_ACCESS_KEY (or their _FILE forms).

  --journal ID         Only this journal (default: every journal found)

verify:
  Prints the report: the problems, the notices, the changes whose outcome
  is unknown and those still open. --json prints it as one JSON object.
  Exit 0 when no problem was found, 1 when one was, 2 for a usage or
  configuration error, 3 when the sources could not be read.

show (prints the records, after the same check; a problem is reported on
stderr and the exit status is 1, records after it marked unverified):
  --since T, --until T  RFC 3339 time or YYYY-MM-DD (UTC; --until a day
                        includes the whole day)
  --action A            The event's action (repeatable), e.g. key_create
  --key K               The agent key's id or name
  --target T            The target's name
  --kind K              intent, outcome, unknown, event, open or seal
                        (repeatable; default: every kind but open and seal)
  --format F            table (default) or jsonl (the records as written)
";

#[derive(Debug, Default)]
struct Args {
    command: String,
    endpoint: Option<String>,
    bucket: Option<String>,
    prefix: Option<String>,
    region: Option<String>,
    path_style: Option<String>,
    ca_file: Option<PathBuf>,
    tls_profile: Option<String>,
    identity: Option<PathBuf>,
    journal_dir: Option<PathBuf>,
    journal: Option<String>,
    json: bool,
    since: Option<String>,
    until: Option<String>,
    actions: Vec<String>,
    key: Option<String>,
    target: Option<String>,
    kinds: Vec<String>,
    format: Option<String>,
}

fn parse(args: &[String]) -> Result<Args, String> {
    let mut out = Args::default();
    let mut it = args.iter();
    out.command = match it.next().map(String::as_str) {
        Some(c @ ("verify" | "show")) => c.to_string(),
        Some("--help" | "-h") | None => return Err(String::new()),
        Some(other) => return Err(format!("unknown command {other:?}")),
    };
    while let Some(flag) = it.next() {
        if flag == "--json" {
            out.json = true;
            continue;
        }
        let value = it
            .next()
            .ok_or_else(|| format!("{flag} needs a value"))?
            .clone();
        let one = |slot: &mut Option<String>| -> Result<(), String> {
            if slot.replace(value.clone()).is_some() {
                return Err(format!("{flag} given twice"));
            }
            Ok(())
        };
        match flag.as_str() {
            "--endpoint" => one(&mut out.endpoint)?,
            "--bucket" => one(&mut out.bucket)?,
            "--prefix" => one(&mut out.prefix)?,
            "--region" => one(&mut out.region)?,
            "--path-style" => one(&mut out.path_style)?,
            "--tls-profile" => one(&mut out.tls_profile)?,
            "--journal" => one(&mut out.journal)?,
            "--since" => one(&mut out.since)?,
            "--until" => one(&mut out.until)?,
            "--key" => one(&mut out.key)?,
            "--target" => one(&mut out.target)?,
            "--format" => one(&mut out.format)?,
            "--ca-file" => out.ca_file = Some(PathBuf::from(value)),
            "--identity" => out.identity = Some(PathBuf::from(value)),
            "--journal-dir" => out.journal_dir = Some(PathBuf::from(value)),
            "--action" => out.actions.push(value),
            "--kind" => out.kinds.push(value),
            other => return Err(format!("unknown option {other:?}")),
        }
    }
    if out.command == "verify" {
        for (set, name) in [
            (out.since.is_some(), "--since"),
            (out.until.is_some(), "--until"),
            (!out.actions.is_empty(), "--action"),
            (out.key.is_some(), "--key"),
            (out.target.is_some(), "--target"),
            (!out.kinds.is_empty(), "--kind"),
            (out.format.is_some(), "--format"),
        ] {
            if set {
                return Err(format!("{name} is for show"));
            }
        }
    } else if out.json {
        return Err("--json is for verify (show has --format jsonl)".into());
    }
    Ok(out)
}

/// A usage or configuration error (exit 2) or a source that could not be
/// read (exit 3).
enum Fail {
    Usage(String),
    Read(String),
}

/// The archive, when one is asked for.
struct Archive {
    client: s3::Client,
    prefix: String,
    identities: Vec<Identity>,
}

fn env_or(
    arg: Option<String>,
    name: &str,
    get: &impl Fn(&str) -> Option<String>,
) -> Option<String> {
    arg.or_else(|| get(name)).filter(|v| !v.is_empty())
}

fn archive_from(
    args: &Args,
    get: &impl Fn(&str) -> Option<String>,
    read: &impl Fn(&Path) -> std::io::Result<Vec<u8>>,
) -> Result<Option<Archive>, Fail> {
    let endpoint = env_or(
        args.endpoint.clone(),
        "FERROWARDEN_AUDIT__S3__ENDPOINT",
        get,
    );
    let Some(endpoint) = endpoint else {
        return Ok(None);
    };
    let bucket = env_or(args.bucket.clone(), "FERROWARDEN_AUDIT__S3__BUCKET", get)
        .ok_or_else(|| Fail::Usage("--bucket is needed with --endpoint".into()))?;
    let mut cfg = crate::config::ArchiveConfig {
        endpoint,
        bucket,
        ..crate::config::ArchiveConfig::default()
    };
    // An empty prefix is a prefix (the writer then uses `journal/` at the
    // bucket's top), so it is taken as given, not as unset.
    if let Some(p) = args
        .prefix
        .clone()
        .or_else(|| get("FERROWARDEN_AUDIT__S3__PREFIX"))
    {
        cfg.prefix = p;
    }
    if let Some(r) = env_or(args.region.clone(), "FERROWARDEN_AUDIT__S3__REGION", get) {
        cfg.region = r;
    }
    if let Some(p) = env_or(
        args.path_style.clone(),
        "FERROWARDEN_AUDIT__S3__PATH_STYLE",
        get,
    ) {
        cfg.path_style = match p.as_str() {
            "true" => true,
            "false" => false,
            _ => return Err(Fail::Usage("--path-style is true or false".into())),
        };
    }
    let ca_file = args
        .ca_file
        .clone()
        .or_else(|| env_or(None, "FERROWARDEN_AUDIT__S3__CA_FILE", get).map(PathBuf::from));
    // The same rules as the server's: https, a bucket name S3 accepts, a
    // safe prefix.
    cfg.validate_location()
        .map_err(|e| Fail::Usage(e.to_string().replace("audit.s3.", "")))?;
    cfg.prefix = super::upload::prefix_with_slash(&cfg.prefix);
    let url = cfg.endpoint_url().map_err(|e| Fail::Usage(e.to_string()))?;
    let profile = match args.tls_profile.as_deref() {
        None => crate::tls::Profile::default(),
        Some(p) => crate::tls::Profile::parse(p)
            .ok_or_else(|| Fail::Usage("--tls-profile is compatible, cnsa1 or cnsa2".into()))?,
    };

    let identity_path = args
        .identity
        .clone()
        .ok_or_else(|| Fail::Usage("--identity is needed to read the archive".into()))?;
    let text = read(&identity_path)
        .map_err(|e| Fail::Usage(format!("the identity file cannot be read: {}", e.kind())))?;
    let text = zeroize::Zeroizing::new(
        String::from_utf8(text).map_err(|_| Fail::Usage("the identity file is not text".into()))?,
    );
    let identities =
        Identity::parse_file(&text).map_err(|e| Fail::Usage(format!("the identity file: {e}")))?;

    let one = |name: &str| -> Result<zeroize::Zeroizing<String>, Fail> {
        let value = load_secret(name, Both::Error, get, read)
            .map_err(|e| Fail::Usage(e.to_string()))?
            .ok_or_else(|| {
                Fail::Usage(format!(
                    "set {name} (or {name}_FILE): the reader's credentials"
                ))
            })?;
        let value = zeroize::Zeroizing::new(value.trim().to_string());
        if value.is_empty() || !value.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(Fail::Usage(format!(
                "{name} must be printable ASCII without spaces"
            )));
        }
        Ok(value)
    };
    let credentials = s3::Credentials {
        access_key_id: one(ENV_READER_ACCESS_KEY_ID)?.to_string(),
        secret_access_key: one(ENV_READER_SECRET_ACCESS_KEY)?,
    };
    let http = s3::https_client(ca_file.as_deref(), profile).map_err(Fail::Usage)?;
    Ok(Some(Archive {
        client: s3::Client {
            bucket: s3::Bucket {
                endpoint: url,
                region: cfg.region.clone(),
                name: cfg.bucket.clone(),
                path_style: cfg.path_style,
            },
            credentials,
            http,
        },
        prefix: cfg.prefix.clone(),
        identities,
    }))
}

/// The journal id of a local directory's segments: the one their open
/// records name. Segments of two journals in one directory are refused:
/// the directory is not one the server wrote.
fn local_journal_id(segments: &[Segment]) -> Result<Option<String>, Fail> {
    let mut found: Option<String> = None;
    for s in segments {
        let Some(first) = s.data.split(|&b| b == b'\n').next() else {
            continue;
        };
        let Ok(record) = serde_json::from_slice::<Value>(first) else {
            continue;
        };
        let Some(id) = record["note"]["journal_id"]
            .as_str()
            .filter(|id| !id.is_empty())
        else {
            continue;
        };
        match &found {
            Some(f) if f != id => {
                return Err(Fail::Read(
                    "the journal directory holds segments of more than one journal".into(),
                ))
            }
            _ => found = Some(id.to_string()),
        }
    }
    Ok(found)
}

/// Every journal's segments: archived (fetched and decrypted) and local.
/// An object that cannot be fetched stops the read; one that cannot be
/// decrypted is a problem of its journal.
async fn collect(
    args: &Args,
    archive: Option<&Archive>,
) -> Result<
    (
        BTreeMap<String, Vec<Segment>>,
        BTreeMap<String, Vec<review::Finding>>,
    ),
    Fail,
> {
    let mut journals: BTreeMap<String, Vec<Segment>> = BTreeMap::new();
    let mut unreadable: BTreeMap<String, Vec<review::Finding>> = BTreeMap::new();
    let mut stray = Vec::new();

    if let Some(dir) = &args.journal_dir {
        let list = crate::journal::list_segments(dir).map_err(|e| {
            Fail::Read(format!(
                "the journal directory cannot be read: {}",
                e.kind()
            ))
        })?;
        let mut local = Vec::new();
        for (seq, path) in list {
            let data = match std::fs::read(&path) {
                Ok(data) => data,
                // Archived and deleted while this ran: the archive, listed
                // after this, has it.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    return Err(Fail::Read(format!(
                        "{} cannot be read: {}",
                        path.display(),
                        e.kind()
                    )))
                }
            };
            local.push(Segment {
                seq,
                origin: Origin::Local(path.display().to_string()),
                data,
                key_day: None,
                unreadable: None,
            });
        }
        if let Some(id) = local_journal_id(&local)? {
            journals.entry(id).or_default().extend(local);
        } else if !local.is_empty() {
            return Err(Fail::Read(
                "the journal directory's segments name no journal id".into(),
            ));
        }
    }

    if let Some(a) = archive {
        let under = format!("{}journal/", a.prefix);
        let listing = a
            .client
            .list(&under, REQUEST_TIMEOUT)
            .await
            .map_err(|e| Fail::Read(format!("the archive cannot be listed: {e}")))?;
        for object in listing {
            let Some(key) = review::parse_key(&a.prefix, &object.key) else {
                stray.push(object.key);
                continue;
            };
            if args.journal.as_deref().is_some_and(|j| j != key.journal_id) {
                continue;
            }
            let origin = Origin::Archive(object.key.clone());
            let body = a
                .client
                .get(&object.key, MAX_OBJECT, REQUEST_TIMEOUT)
                .await
                .map_err(|e| Fail::Read(format!("{} cannot be read: {e}", object.key)))?;
            let identities = &a.identities;
            let (data, unreadable) = match decrypt(identities, &body) {
                Ok(data) => (data, None),
                Err(f) => (Vec::new(), Some(format!("cannot be decrypted: {f}"))),
            };
            journals.entry(key.journal_id).or_default().push(Segment {
                seq: key.seq,
                origin,
                data,
                key_day: Some(key.day),
                unreadable,
            });
        }
    }
    if !stray.is_empty() {
        // Not under the archive's naming: reported once, for every journal.
        let finding = review::Finding {
            seq: None,
            origin: None,
            what: format!(
                "{} object(s) under journal/ that are not archived segments, e.g. {:?}",
                stray.len(),
                stray[0]
            ),
        };
        unreadable.entry(String::new()).or_default().push(finding);
    }
    if let Some(j) = &args.journal {
        journals.retain(|id, _| id == j);
    }
    Ok((journals, unreadable))
}

/// Run `ferrowarden audit ...`; the process's exit status.
pub async fn run_cli(args: &[String]) -> i32 {
    let get = |name: &str| std::env::var(name).ok();
    let read = |p: &Path| std::fs::read(p);
    let mut out = std::io::stdout().lock();
    let mut err = std::io::stderr();
    run(args, &get, &read, &mut out, &mut err).await
}

pub(crate) async fn run(
    args: &[String],
    get: &impl Fn(&str) -> Option<String>,
    read: &impl Fn(&Path) -> std::io::Result<Vec<u8>>,
    out: &mut impl std::io::Write,
    err: &mut impl std::io::Write,
) -> i32 {
    let args = match parse(args) {
        Ok(a) => a,
        Err(e) if e.is_empty() => {
            let _ = write!(out, "{USAGE}");
            return 0;
        }
        Err(e) => {
            let _ = writeln!(err, "ferrowarden audit: {e}\n\n{USAGE}");
            return 2;
        }
    };
    match run_parsed(&args, get, read, out, err).await {
        Ok(code) => code,
        Err(Fail::Usage(e)) => {
            let _ = writeln!(err, "ferrowarden audit: {e}");
            2
        }
        Err(Fail::Read(e)) => {
            let _ = writeln!(err, "ferrowarden audit: {e}");
            3
        }
    }
}

async fn run_parsed(
    args: &Args,
    get: &impl Fn(&str) -> Option<String>,
    read: &impl Fn(&Path) -> std::io::Result<Vec<u8>>,
    out: &mut impl std::io::Write,
    err: &mut impl std::io::Write,
) -> Result<i32, Fail> {
    let filter = Filter::from_args(args)?;
    let archive = archive_from(args, get, read)?;
    if archive.is_none() && args.journal_dir.is_none() {
        return Err(Fail::Usage(
            "nothing to read: give --endpoint (with --bucket and --identity) or --journal-dir"
                .into(),
        ));
    }
    let (journals, mut unreadable) = collect(args, archive.as_ref()).await?;
    let stray = unreadable.remove("").unwrap_or_default();
    let mut ids: Vec<String> = journals.keys().cloned().collect();
    for id in unreadable.keys() {
        if !ids.contains(id) {
            ids.push(id.clone());
        }
    }
    ids.sort();
    if ids.is_empty() {
        return Err(Fail::Read(match &args.journal {
            Some(j) => format!("no segment of journal {j} was found"),
            None => "no journal segment was found".into(),
        }));
    }

    let mut any_problem = !stray.is_empty();
    let mut reports = Vec::new();
    for id in &ids {
        let segments = journals.get(id).cloned().unwrap_or_default();
        let (mut report, records) = review::verify(id, segments);
        if let Some(found) = unreadable.remove(id) {
            report.problems.extend(found);
        }
        report.problems.extend(stray.iter().cloned());
        any_problem |= !report.ok();
        if args.command == "show" {
            for f in &report.problems {
                let _ = writeln!(err, "problem in journal {id}: {f}");
            }
            print_records(&records, &filter, args.format.as_deref(), out).map_err(write_fail)?;
        }
        reports.push(report);
    }
    if args.command == "verify" {
        if args.json {
            let all: Vec<Value> = reports.iter().map(report_json).collect();
            writeln!(out, "{}", json!({ "ok": !any_problem, "journals": all }))
                .map_err(write_fail)?;
        } else {
            for r in &reports {
                print_report(r, out).map_err(write_fail)?;
            }
        }
    }
    Ok(i32::from(any_problem))
}

fn write_fail(e: std::io::Error) -> Fail {
    Fail::Read(format!("cannot write the output: {}", e.kind()))
}

fn report_json(r: &Report) -> Value {
    let findings = |f: &[review::Finding]| -> Vec<Value> {
        f.iter()
            .map(|f| {
                json!({
                    "seq": f.seq,
                    "where": f.origin.as_ref().map(ToString::to_string),
                    "what": f.what,
                })
            })
            .collect()
    };
    let changes = |c: &[review::OpenChange]| -> Vec<Value> {
        c.iter()
            .map(|c| {
                json!({
                    "op": c.op, "action": c.action,
                    "intent_seq": c.intent_seq, "closed_seq": c.closed_seq,
                })
            })
            .collect()
    };
    json!({
        "journal_id": r.journal_id,
        "ok": r.ok(),
        "segments": r.segments,
        "records": r.records,
        "first_seq": r.first_seq,
        "last_seq": r.last_seq,
        "first_ts": r.first_ts,
        "last_ts": r.last_ts,
        "end": r.end.as_str(),
        "problems": findings(&r.problems),
        "notices": findings(&r.notices),
        "outcome_unknown": changes(&r.unknown),
        "open_at_end": changes(&r.open_at_end),
    })
}

fn print_report(r: &Report, out: &mut impl std::io::Write) -> std::io::Result<()> {
    writeln!(out, "journal {}", r.journal_id)?;
    writeln!(
        out,
        "  {} segment(s), {} record(s){}",
        r.segments,
        r.records,
        match (r.first_seq, r.last_seq) {
            (Some(a), Some(b)) => format!(", records {a} to {b}"),
            _ => String::new(),
        }
    )?;
    if let (Some(a), Some(b)) = (&r.first_ts, &r.last_ts) {
        writeln!(out, "  from {a} to {b}")?;
    }
    writeln!(out, "  ends: {}", r.end.as_str())?;
    if r.ok() {
        writeln!(out, "  chain: intact")?;
    } else {
        writeln!(out, "  PROBLEMS ({}):", r.problems.len())?;
        for f in &r.problems {
            writeln!(out, "    - {f}")?;
        }
    }
    for f in &r.notices {
        writeln!(out, "  note: {f}")?;
    }
    for c in &r.unknown {
        writeln!(
            out,
            "  outcome unknown: {} (op {}, intent {}, closed at {})",
            c.action,
            c.op,
            c.intent_seq.map_or("-".into(), |s| s.to_string()),
            c.closed_seq.map_or("-".into(), |s| s.to_string()),
        )?;
    }
    for c in &r.open_at_end {
        writeln!(
            out,
            "  still open at the end: {} (op {}, intent {})",
            c.action,
            c.op,
            c.intent_seq.map_or("-".into(), |s| s.to_string()),
        )?;
    }
    Ok(())
}

/// What `show` prints.
#[derive(Debug, Default)]
struct Filter {
    since: Option<DateTime<Utc>>,
    until: Option<DateTime<Utc>>,
    actions: Vec<String>,
    key: Option<String>,
    target: Option<String>,
    kinds: Vec<String>,
}

const KINDS: [&str; 6] = ["intent", "outcome", "unknown", "event", "open", "seal"];

fn parse_time(s: &str, end_of_day: bool) -> Result<DateTime<Utc>, Fail> {
    if let Ok(t) = DateTime::parse_from_rfc3339(s) {
        return Ok(t.with_timezone(&Utc));
    }
    let day = NaiveDate::parse_from_str(s, "%Y-%m-%d")
        .map_err(|_| Fail::Usage(format!("{s:?} is not an RFC 3339 time or a YYYY-MM-DD day")))?;
    let day = if end_of_day {
        day.succ_opt().unwrap_or(day)
    } else {
        day
    };
    Ok(day.and_hms_opt(0, 0, 0).expect("midnight").and_utc())
}

impl Filter {
    fn from_args(args: &Args) -> Result<Self, Fail> {
        for k in &args.kinds {
            if !KINDS.contains(&k.as_str()) {
                return Err(Fail::Usage(format!(
                    "--kind is one of {}",
                    KINDS.join(", ")
                )));
            }
        }
        if let Some(f) = &args.format {
            if f != "table" && f != "jsonl" {
                return Err(Fail::Usage("--format is table or jsonl".into()));
            }
        }
        Ok(Self {
            since: args
                .since
                .as_deref()
                .map(|s| parse_time(s, false))
                .transpose()?,
            // A day as --until includes that day: up to the next midnight.
            until: args
                .until
                .as_deref()
                .map(|s| parse_time(s, !s.contains('T')))
                .transpose()?,
            actions: args.actions.clone(),
            key: args.key.clone(),
            target: args.target.clone(),
            kinds: args.kinds.clone(),
        })
    }

    fn keeps(&self, r: &Value) -> bool {
        let kind = r["kind"].as_str().unwrap_or_default();
        let kinds_ok = if self.kinds.is_empty() {
            kind != "open" && kind != "seal"
        } else {
            self.kinds.iter().any(|k| k == kind)
        };
        let ts = r["ts"]
            .as_str()
            .and_then(|t| DateTime::parse_from_rfc3339(t).ok())
            .map(|t| t.with_timezone(&Utc));
        let time_ok = match ts {
            Some(t) => self.since.is_none_or(|s| t >= s) && self.until.is_none_or(|u| t < u),
            None => self.since.is_none() && self.until.is_none(),
        };
        let e = &r["event"];
        let action_ok = self.actions.is_empty()
            || self
                .actions
                .iter()
                .any(|a| e["event"]["action"] == a.as_str());
        let key_ok = self.key.as_ref().is_none_or(|k| {
            let key = &e["ferrowarden"]["key"];
            key["id"] == k.as_str() || key["name"] == k.as_str()
        });
        let target_ok = self
            .target
            .as_ref()
            .is_none_or(|t| e["ferrowarden"]["details"]["target"] == t.as_str());
        kinds_ok && time_ok && action_ok && key_ok && target_ok
    }
}

/// One column of the table: printable, no control characters, at most
/// `width` characters.
fn cell(v: &Value, width: usize) -> String {
    let s = match v {
        Value::Null => "-".to_string(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    let clean: String = s
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    if clean.chars().count() > width {
        let mut cut: String = clean.chars().take(width.saturating_sub(1)).collect();
        cut.push('~');
        cut
    } else {
        clean
    }
}

fn print_records(
    records: &[Record],
    filter: &Filter,
    format: Option<&str>,
    out: &mut impl std::io::Write,
) -> std::io::Result<()> {
    let jsonl = format == Some("jsonl");
    if !jsonl {
        writeln!(
            out,
            "{:<8} {:<24} {:<8} {:<22} {:<8} {:<20} {:<16} VERIFIED",
            "SEQ", "TIME", "KIND", "ACTION", "OUTCOME", "KEY", "TARGET"
        )?;
    }
    for r in records.iter().filter(|r| filter.keeps(&r.value)) {
        if jsonl {
            let mut v = r.value.clone();
            if !r.verified {
                v["unverified"] = json!(true);
            }
            writeln!(out, "{v}")?;
            continue;
        }
        let v = &r.value;
        let e = &v["event"];
        writeln!(
            out,
            "{:<8} {:<24} {:<8} {:<22} {:<8} {:<20} {:<16} {}",
            r.seq,
            cell(&v["ts"], 24),
            cell(&v["kind"], 8),
            cell(&e["event"]["action"], 22),
            cell(&e["event"]["outcome"], 8),
            cell(
                if e["ferrowarden"]["key"]["name"].is_null() {
                    &e["ferrowarden"]["key"]["id"]
                } else {
                    &e["ferrowarden"]["key"]["name"]
                },
                20
            ),
            cell(&e["ferrowarden"]["details"]["target"], 16),
            if r.verified { "yes" } else { "NO" },
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
