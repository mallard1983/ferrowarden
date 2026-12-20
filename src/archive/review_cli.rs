//! `ferrowarden audit verify | show`: read the audit archive back, with the
//! reader's credentials and the age identity, join the host's local journal
//! segments when given, check the whole chain ([`review::Verifier`]) and print
//! the report or the records (#35 part c). See docs/audit-archive.md.
//!
//! The sources are listed first, then read one segment at a time in order:
//! a long journal is checked in the memory of a segment, and a segment the
//! server archives and deletes while this runs is read from the archive.
//!
//! It runs where the reviewer keeps the identity (a workstation), not on the
//! Ferrowarden host: it reads no `ferrowarden.toml` and needs no vault.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{DateTime, NaiveDate, Utc};
use serde_json::{json, Value};

use super::age::decrypt::{decrypt, Identity};
use super::review::{self, ArchiveKey, Origin, Record, Report, Segment, Verifier};
use super::s3;
use crate::config::secrets::{load_secret, Both};

/// The reader's credentials: environment (or `_FILE`) only, never an
/// argument, which other users of the machine could see.
pub const ENV_READER_ACCESS_KEY_ID: &str = "FERROWARDEN_AUDIT_READER_ACCESS_KEY_ID";
pub const ENV_READER_SECRET_ACCESS_KEY: &str = "FERROWARDEN_AUDIT_READER_SECRET_ACCESS_KEY";

/// The most bytes read for one segment, archived or local: a segment is
/// closed once it passes 64 MiB, so it is never far past that.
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
    // From the server's setting, read as the server reads it (trimmed,
    // blank is unset); a path given as an argument is taken as it is.
    let ca_file = args.ca_file.clone().or_else(|| {
        get("FERROWARDEN_AUDIT__S3__CA_FILE")
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    });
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

/// Where one copy of a segment is.
enum Source {
    /// A file in the journal directory, with the day of its first record
    /// (where its archived copy would be).
    Local {
        path: PathBuf,
        day: Option<(i32, u32, u32)>,
    },
    /// An archived object: its key, and what the key says.
    Archive { key: String, named: ArchiveKey },
}

/// Every journal's segments by number, each with its copies; and the
/// objects under `journal/` that are not segments.
#[derive(Default)]
struct Plan {
    journals: BTreeMap<String, BTreeMap<u64, Vec<Source>>>,
    stray: Vec<String>,
    /// Local segments gone between the directory's listing and their
    /// first read: the archive must hold each.
    vanished: Vec<(u64, PathBuf)>,
}

fn vanished(path: &Path) -> Fail {
    Fail::Read(format!(
        "{} was removed while this ran (the server archived it) and the archive does not hold it: run again",
        path.display()
    ))
}

/// The first line of a local segment, at most `MAX_OBJECT` bytes; `None`
/// when the file is gone.
fn first_line(path: &Path) -> Result<Option<Vec<u8>>, Fail> {
    use std::io::{BufRead, Read};
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(Fail::Read(format!(
                "{} cannot be read: {}",
                path.display(),
                e.kind()
            )))
        }
    };
    let mut line = Vec::new();
    std::io::BufReader::new(file)
        .take(MAX_OBJECT as u64)
        .read_until(b'\n', &mut line)
        .map_err(|e| Fail::Read(format!("{} cannot be read: {}", path.display(), e.kind())))?;
    Ok(Some(line))
}

/// The journal id and the day an open record names.
fn open_note(line: &[u8]) -> (Option<String>, Option<(i32, u32, u32)>) {
    use chrono::Datelike;
    let Ok(record) = serde_json::from_slice::<Value>(line.trim_ascii_end()) else {
        return (None, None);
    };
    let id = record["note"]["journal_id"]
        .as_str()
        .filter(|id| !id.is_empty())
        .map(str::to_string);
    let day = record["ts"]
        .as_str()
        .and_then(|t| DateTime::parse_from_rfc3339(t).ok())
        .map(|t| {
            let t = t.with_timezone(&Utc);
            (t.year(), t.month(), t.day())
        });
    (id, day)
}

/// List the sources: the journal directory first, then the archive, so a
/// segment archived (and deleted) in between is in the archive's list.
async fn plan(args: &Args, archive: Option<&Archive>) -> Result<Plan, Fail> {
    let mut plan = Plan::default();
    // The journal the directory's segments name.
    let mut local_id: Option<String> = None;

    if let Some(dir) = &args.journal_dir {
        let list = crate::journal::list_segments(dir).map_err(|e| {
            Fail::Read(format!(
                "the journal directory cannot be read: {}",
                e.kind()
            ))
        })?;
        let mut id: Option<String> = None;
        let mut local = Vec::new();
        for (seq, path) in list {
            let Some(line) = first_line(&path)? else {
                // Archived and deleted since the directory was listed: the
                // archive, listed after this, must hold it.
                if archive.is_none() {
                    return Err(vanished(&path));
                }
                plan.vanished.push((seq, path));
                continue;
            };
            let (named, day) = open_note(&line);
            if let Some(named) = named {
                // Segments of two journals in one directory: not a
                // directory the server wrote.
                if id.as_ref().is_some_and(|i| *i != named) {
                    return Err(Fail::Read(
                        "the journal directory holds segments of more than one journal".into(),
                    ));
                }
                id = Some(named);
            }
            local.push((seq, Source::Local { path, day }));
        }
        local_id.clone_from(&id);
        match id {
            Some(id) => {
                let journal = plan.journals.entry(id).or_default();
                for (seq, source) in local {
                    journal.entry(seq).or_default().push(source);
                }
            }
            None if !local.is_empty() => {
                return Err(Fail::Read(
                    "the journal directory's segments name no journal id".into(),
                ))
            }
            None => {}
        }
    }

    if let Some(a) = archive {
        let under = format!("{}journal/", a.prefix);
        for object in list(a, &under).await? {
            let Some(key) = review::parse_key(&a.prefix, &object.key) else {
                plan.stray.push(object.key);
                continue;
            };
            plan.journals
                .entry(key.journal_id.clone())
                .or_default()
                .entry(key.seq)
                .or_default()
                .push(Source::Archive {
                    key: object.key,
                    named: key,
                });
        }
    }
    for (seq, path) in std::mem::take(&mut plan.vanished) {
        let accounted = plan.journals.iter().any(|(id, segments)| {
            local_id.as_ref().is_none_or(|l| l == id)
                && segments
                    .get(&seq)
                    .is_some_and(|s| s.iter().any(|s| matches!(s, Source::Archive { .. })))
        });
        if !accounted {
            return Err(vanished(&path));
        }
    }
    if let Some(j) = &args.journal {
        plan.journals.retain(|id, _| id == j);
    }
    Ok(plan)
}

/// The archive's objects whose key starts with `under`.
async fn list(a: &Archive, under: &str) -> Result<Vec<s3::Object>, Fail> {
    a.client
        .list(under, REQUEST_TIMEOUT)
        .await
        .map_err(|e| Fail::Read(format!("the archive cannot be listed: {e}")))
}

/// Fetch and decrypt one archived object. One that does not decrypt is a
/// copy that cannot be read (a problem of its journal), not a failure.
async fn fetch(a: &Archive, key: &str, named: &ArchiveKey) -> Result<Segment, Fail> {
    let body = a
        .client
        .get(key, MAX_OBJECT, REQUEST_TIMEOUT)
        .await
        .map_err(|e| Fail::Read(format!("{key} cannot be read: {e}")))?;
    let (data, unreadable) = match decrypt(&a.identities, &body) {
        Ok(data) => (data, None),
        Err(f) => (Vec::new(), Some(format!("cannot be decrypted: {f}"))),
    };
    Ok(Segment {
        seq: named.seq,
        origin: Origin::Archive(key.to_string()),
        data,
        key_day: Some(named.day),
        key_hash: named.hash,
        unreadable,
    })
}

/// Every copy of one segment, read. A local file the server archived and
/// deleted since it was listed is read from the archive.
async fn load(
    journal_id: &str,
    seq: u64,
    sources: &[Source],
    archive: Option<&Archive>,
) -> Result<Vec<Segment>, Fail> {
    use std::io::Read;
    let planned = |key: &str| {
        sources
            .iter()
            .any(|s| matches!(s, Source::Archive { key: k, .. } if k == key))
    };
    let archived = sources.iter().any(|s| matches!(s, Source::Archive { .. }));
    let mut copies = Vec::with_capacity(sources.len());
    for source in sources {
        match source {
            Source::Archive { key, named } => {
                let a = archive.expect("archive sources come from an archive");
                copies.push(fetch(a, key, named).await?);
            }
            Source::Local { path, day } => {
                let read = std::fs::File::open(path).and_then(|f| {
                    let mut data = Vec::new();
                    f.take(MAX_OBJECT as u64 + 1).read_to_end(&mut data)?;
                    Ok(data)
                });
                match read {
                    Ok(data) if data.len() > MAX_OBJECT => {
                        return Err(Fail::Read(format!(
                            "{} is larger than a segment can be",
                            path.display()
                        )))
                    }
                    Ok(data) => copies.push(Segment {
                        seq,
                        origin: Origin::Local(path.display().to_string()),
                        data,
                        key_day: None,
                        key_hash: None,
                        unreadable: None,
                    }),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        // Archived and deleted since it was listed: its
                        // copy is under the day of its first record, in a
                        // name that ends in its hash.
                        let (Some(a), Some(day)) = (archive, day) else {
                            return Err(vanished(path));
                        };
                        let under = format!(
                            "{}journal/{journal_id}/{:04}/{:02}/{:02}/segment-{seq:020}",
                            a.prefix, day.0, day.1, day.2
                        );
                        let mut there = false;
                        let objects = match list(a, &under).await {
                            Ok(objects) => objects,
                            // The listing only looks for another copy: one
                            // that was planned is read as its own source.
                            Err(_) if archived => Vec::new(),
                            Err(e) => return Err(e),
                        };
                        for object in objects {
                            let Some(named) = review::parse_key(&a.prefix, &object.key)
                                .filter(|_| object.key.starts_with(&under))
                            else {
                                continue;
                            };
                            there = true;
                            if !planned(&object.key) {
                                copies.push(fetch(a, &object.key, &named).await?);
                            }
                        }
                        // Not there, but another archived copy (under
                        // another day, a problem of its own) is read.
                        if !there && !archived {
                            return Err(vanished(path));
                        }
                    }
                    Err(e) => {
                        return Err(Fail::Read(format!(
                            "{} cannot be read: {}",
                            path.display(),
                            e.kind()
                        )))
                    }
                }
            }
        }
    }
    Ok(copies)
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
    let plan = plan(args, archive.as_ref()).await?;
    // Objects under journal/ that are not segments: a problem of the
    // archive, not of any one journal.
    let archive_problems: Vec<String> = if plan.stray.is_empty() {
        Vec::new()
    } else {
        vec![format!(
            "{} object(s) under journal/ that are not archived segments, e.g. {:?}",
            plan.stray.len(),
            plan.stray[0]
        )]
    };
    if plan.journals.is_empty() && archive_problems.is_empty() {
        return Err(Fail::Read(match &args.journal {
            Some(j) => format!("no segment of journal {j} was found"),
            None => "no journal segment was found".into(),
        }));
    }

    let show = args.command == "show";
    let jsonl = args.format.as_deref() == Some("jsonl");
    let mut any_problem = !archive_problems.is_empty();
    if show {
        for p in &archive_problems {
            let _ = writeln!(err, "problem in the archive: {p}");
        }
        if !jsonl {
            print_header(out).map_err(write_fail)?;
        }
    }
    let mut reports = Vec::new();
    for (id, segments) in &plan.journals {
        let mut verifier = Verifier::new(id);
        for (seq, sources) in segments {
            let copies = load(id, *seq, sources, archive.as_ref()).await?;
            let records = verifier.feed(copies);
            if show {
                print_records(&records, &filter, jsonl, out).map_err(write_fail)?;
            }
        }
        let (report, last) = verifier.finish();
        if show {
            print_records(last.as_slice(), &filter, jsonl, out).map_err(write_fail)?;
            for f in &report.problems {
                let _ = writeln!(err, "problem in journal {id}: {f}");
            }
        }
        any_problem |= !report.ok();
        reports.push(report);
    }
    if !show {
        if args.json {
            let all: Vec<Value> = reports.iter().map(report_json).collect();
            writeln!(
                out,
                "{}",
                json!({ "ok": !any_problem, "problems": archive_problems, "journals": all })
            )
            .map_err(write_fail)?;
        } else {
            for p in &archive_problems {
                writeln!(out, "archive: PROBLEM: {p}").map_err(write_fail)?;
            }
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

fn print_header(out: &mut impl std::io::Write) -> std::io::Result<()> {
    writeln!(
        out,
        "{:<8} {:<24} {:<8} {:<22} {:<8} {:<20} {:<16} VERIFIED",
        "SEQ", "TIME", "KIND", "ACTION", "OUTCOME", "KEY", "TARGET"
    )
}

fn print_records(
    records: &[Record],
    filter: &Filter,
    jsonl: bool,
    out: &mut impl std::io::Write,
) -> std::io::Result<()> {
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
