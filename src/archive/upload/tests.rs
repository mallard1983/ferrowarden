use super::*;
use crate::archive::age::tests::{decrypt, Identity};
use crate::test_tls::{serve_handler, Received};
use crate::test_values::random_secret;
use std::sync::atomic::AtomicUsize;

/// A fake store: every request is kept, and answered with `status(n)` for
/// the n-th request.
struct Store {
    got: Arc<Mutex<Vec<Received>>>,
    url: String,
    ca_pem: String,
}

async fn store(status: impl Fn(usize) -> u16 + Send + Sync + 'static) -> Store {
    let got: Arc<Mutex<Vec<Received>>> = Arc::default();
    let n = Arc::new(AtomicUsize::new(0));
    let server = serve_handler(Arc::new({
        let got = got.clone();
        move |r: &Received| {
            got.lock().unwrap().push(r.clone());
            status(n.fetch_add(1, Ordering::SeqCst))
        }
    }))
    .await;
    Store {
        got,
        url: format!("https://localhost:{}", server.addr.port()),
        ca_pem: server.ca_pem,
    }
}

struct Setup {
    dir: tempfile::TempDir,
    files: tempfile::TempDir,
    journal: Arc<Journal>,
    log: Arc<EventLog>,
    identity: Identity,
}

async fn setup() -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let log = Arc::new(EventLog::buffer_only(100));
    let (journal, _) = crate::journal::test_util::open(dir.path(), 1 << 30, log.clone()).unwrap();
    Setup {
        dir,
        files: tempfile::tempdir().unwrap(),
        journal: Arc::new(journal),
        log,
        identity: Identity::from_seed(&crate::test_values::random_bytes::<32>()).unwrap(),
    }
}

fn archive(s: &Setup, store: &Store, object_lock: bool) -> Archive {
    let recipients = s.files.path().join("recipients.txt");
    std::fs::write(
        &recipients,
        format!(
            "# the operator's key\n\n{}\n",
            s.identity.recipient().encode()
        ),
    )
    .unwrap();
    let ca = s.files.path().join("ca.pem");
    std::fs::write(&ca, &store.ca_pem).unwrap();
    let cfg = ArchiveConfig {
        endpoint: store.url.clone(),
        bucket: "audit".to_string(),
        ca_file: ca.to_string_lossy().into_owned(),
        recipients_file: Some(recipients),
        object_lock,
        credentials: Some(s3::Credentials {
            access_key_id: "writer".to_string(),
            secret_access_key: zeroize::Zeroizing::new(random_secret()),
        }),
        ..ArchiveConfig::default()
    };
    Archive::new(
        &cfg,
        crate::tls::Profile::Compatible,
        s.journal.clone(),
        s.log.clone(),
    )
    .unwrap()
}

fn event(action: Action) -> SecurityEvent {
    SecurityEvent::new(action).detail("n", 1)
}

fn segments(dir: &Path) -> Vec<u64> {
    crate::journal::list_segments(dir)
        .unwrap()
        .into_iter()
        .map(|(n, _)| n)
        .collect()
}

#[tokio::test]
async fn a_round_uploads_what_is_complete_encrypted_and_deletes_it() {
    let s = setup().await;
    let st = store(|_| 200).await;
    let a = archive(&s, &st, true);
    s.journal.record(&event(Action::KeyCreate)).await.unwrap();
    let before = std::fs::read(
        crate::journal::list_segments(s.dir.path()).unwrap()[0]
            .1
            .clone(),
    )
    .unwrap();

    a.round().await.unwrap();

    // The written segment was ended and uploaded; only the new one is left.
    assert_eq!(segments(s.dir.path()), [s.journal.live_segment()]);
    let got = st.got.lock().unwrap().clone();
    assert_eq!(got.len(), 1);
    let put = &got[0];
    assert_eq!(put.method, "PUT");
    // Dated by the segment's first record, not by the upload.
    let day = first_record_day(&before).unwrap();
    let want = format!(
        "/audit/ferrowarden/journal/{}/{:04}/{:02}/{:02}/segment-{:020}-{}.jsonl.age",
        s.journal.id(),
        day.year(),
        day.month(),
        day.day(),
        0,
        // The hash of the segment as it was uploaded, its seal included.
        hex(&sha384(&decrypt(&s.identity, &put.body).unwrap().1))
    );
    assert_eq!(put.path, want);
    assert_eq!(put.header("if-none-match"), Some("*"));
    assert_eq!(put.header("x-amz-object-lock-mode"), Some("COMPLIANCE"));
    let until: DateTime<Utc> = put
        .header("x-amz-object-lock-retain-until-date")
        .unwrap()
        .parse()
        .unwrap();
    assert!(
        (until - day - chrono::Duration::days(90))
            .num_minutes()
            .abs()
            < 5
    );
    assert!(put.header("x-amz-checksum-sha256").is_some());
    assert_eq!(put.header("x-amz-sdk-checksum-algorithm"), Some("SHA256"));
    assert!(put
        .header("authorization")
        .unwrap()
        .starts_with("AWS4-HMAC-SHA256 Credential=writer/"));
    // The body is an age file only the operator's identity opens, holding
    // the segment as it was plus its seal.
    let (_, plain) = decrypt(&s.identity, &put.body).unwrap();
    assert!(plain.starts_with(&before));
    assert!(String::from_utf8_lossy(&plain).contains("\"kind\":\"seal\""));
    let status = a.status();
    assert_eq!(
        (status.uploaded, status.pending, status.failing),
        (1, 0, false)
    );
    assert!(status.last_upload.is_some());
}

#[tokio::test]
async fn a_round_with_nothing_new_uploads_nothing() {
    let s = setup().await;
    let st = store(|_| 200).await;
    let a = archive(&s, &st, true);
    a.round().await.unwrap();
    a.round().await.unwrap();
    assert!(st.got.lock().unwrap().is_empty());
    assert_eq!(segments(s.dir.path()).len(), 1);
}

#[tokio::test]
async fn an_object_already_there_counts_as_archived() {
    let s = setup().await;
    let st = store(|_| 412).await;
    let a = archive(&s, &st, true);
    s.journal.record(&event(Action::KeyCreate)).await.unwrap();
    a.round().await.unwrap();
    assert_eq!(segments(s.dir.path()), [s.journal.live_segment()]);
    assert_eq!(a.status().uploaded, 1);
}

/// A store that keeps what it is sent and answers 412 for a key it has.
async fn keeping_store() -> Store {
    let got: Arc<Mutex<Vec<Received>>> = Arc::default();
    let server = serve_handler(Arc::new({
        let got = got.clone();
        move |r: &Received| {
            let mut got = got.lock().unwrap();
            if got.iter().any(|g| g.path == r.path) {
                return 412;
            }
            got.push(r.clone());
            200
        }
    }))
    .await;
    Store {
        got,
        url: format!("https://localhost:{}", server.addr.port()),
        ca_pem: server.ca_pem,
    }
}

/// A backup of the journal's directory is put back on the day it was made:
/// the journal goes on from there, under numbers the archive already has.
#[tokio::test]
async fn a_restored_journals_segments_are_archived_beside_the_ones_they_count_like() {
    let st = keeping_store().await;
    let s = setup().await;
    s.journal.record(&event(Action::KeyCreate)).await.unwrap();
    s.journal.seal().await.unwrap();
    let backup = tempfile::tempdir().unwrap();
    for (_, path) in crate::journal::list_segments(s.dir.path()).unwrap() {
        std::fs::copy(&path, backup.path().join(path.file_name().unwrap())).unwrap();
    }
    // The first timeline: its segments are archived and deleted.
    s.journal.record(&event(Action::KeyRevoke)).await.unwrap();
    archive(&s, &st, true).round().await.unwrap();
    let first: Vec<String> = st
        .got
        .lock()
        .unwrap()
        .iter()
        .map(|r| r.path.clone())
        .collect();
    assert_eq!(first.len(), 2);

    // The second, from the backup.
    let (journal, _) =
        crate::journal::test_util::open(backup.path(), 1 << 30, s.log.clone()).unwrap();
    let restored = Setup {
        dir: backup,
        files: tempfile::tempdir().unwrap(),
        journal: Arc::new(journal),
        log: s.log.clone(),
        identity: s.identity,
    };
    let only_here = Action::ApproverRemove;
    restored.journal.record(&event(only_here)).await.unwrap();
    archive(&restored, &st, true).round().await.unwrap();

    // The segment from the backup was there already; the new one was not,
    // though the archive holds one with its number, and it was uploaded
    // before it was deleted.
    assert_eq!(
        segments(restored.dir.path()),
        [restored.journal.live_segment()]
    );
    let got = st.got.lock().unwrap().clone();
    assert_eq!(got.len(), 3);
    let number = |path: &str| path.rsplit('/').next().unwrap()[..28].to_string();
    assert_eq!(number(&got[2].path), number(&first[1]));
    let (_, plain) = decrypt(&restored.identity, &got[2].body).unwrap();
    assert!(String::from_utf8_lossy(&plain).contains(only_here.as_str()));
}

#[tokio::test]
async fn a_failed_upload_keeps_the_segment_and_the_ones_after_it_and_raises_the_alarm() {
    let s = setup().await;
    // The first upload fails; the ones after it would work.
    let st = store(|n| if n == 0 { 503 } else { 200 }).await;
    let a = archive(&s, &st, true);
    s.journal.record(&event(Action::KeyCreate)).await.unwrap();
    s.journal.rotate().await.unwrap();
    s.journal.record(&event(Action::KeyRevoke)).await.unwrap();

    assert!(a.round().await.is_err());
    // Nothing deleted, and the second segment was not tried before the first.
    assert_eq!(segments(s.dir.path()).len(), 3);
    assert_eq!(st.got.lock().unwrap().len(), 1);
    let status = a.status();
    assert!(status.failing);
    assert_eq!(
        (status.failures, status.pending, status.uploaded),
        (1, 2, 0)
    );
    let alarms = s
        .log
        .recent(100)
        .iter()
        .filter(|e| e.event.action == Action::AuditUploadFailed)
        .count();
    assert_eq!(alarms, 1);

    // The next round uploads both, in order.
    a.round().await.unwrap();
    let got = st.got.lock().unwrap().clone();
    assert_eq!(got.len(), 3);
    assert!(got[1].path.contains(&format!("/segment-{:020}-", 0)));
    // The same segment has the same name on the second try.
    assert_eq!(got[0].path, got[1].path);
    // Oldest first: the keys sort by segment number.
    assert!(got[1].path < got[2].path);
    assert_eq!(segments(s.dir.path()), [s.journal.live_segment()]);
    assert!(!a.status().failing);
}

#[tokio::test]
async fn without_object_lock_no_retention_is_asked_for() {
    let s = setup().await;
    let st = store(|_| 200).await;
    let a = archive(&s, &st, false);
    s.journal.record(&event(Action::KeyCreate)).await.unwrap();
    a.round().await.unwrap();
    let got = st.got.lock().unwrap().clone();
    assert_eq!(got[0].header("x-amz-object-lock-mode"), None);
    assert_eq!(got[0].header("x-amz-object-lock-retain-until-date"), None);
    assert!(!a.status().object_lock);
}

#[tokio::test]
async fn an_untrusted_store_certificate_is_a_failure_not_an_upload() {
    let s = setup().await;
    let st = store(|_| 200).await;
    // The CA of another server: the store's certificate is not trusted.
    let other = crate::test_tls::serve().await;
    let st = Store {
        ca_pem: other.ca_pem,
        ..st
    };
    let a = archive(&s, &st, true);
    s.journal.record(&event(Action::KeyCreate)).await.unwrap();
    assert!(a.round().await.is_err());
    assert!(st.got.lock().unwrap().is_empty());
    assert_eq!(segments(s.dir.path()).len(), 2);
}

#[test]
fn recipients_files_take_comments_and_refuse_bad_lines() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("r.txt");
    let a = Identity::from_seed(&[1u8; 32]).unwrap().recipient();
    let b = Identity::from_seed(&[2u8; 32]).unwrap().recipient();
    std::fs::write(
        &path,
        format!("# ops\n{}\n\n  {}  \n", a.encode(), b.encode()),
    )
    .unwrap();
    assert_eq!(read_recipients(&path).unwrap(), vec![a.clone(), b]);

    std::fs::write(&path, "# nothing here\n\n").unwrap();
    assert!(read_recipients(&path).unwrap_err().contains("no recipient"));

    // An X25519 recipient on line 2: refused, by line.
    std::fs::write(
        &path,
        format!(
            "{}\nage1zvkyg2lqzraa2lnjvqej32nkuu0ues2s82hzrye869xeexvn73equnujwj\n",
            a.encode()
        ),
    )
    .unwrap();
    let err = read_recipients(&path).unwrap_err();
    assert!(
        err.contains("line 2") && err.contains("post-quantum"),
        "{err}"
    );

    assert!(read_recipients(&dir.path().join("missing"))
        .unwrap_err()
        .contains("cannot be read"));

    // More recipients than a review can read the header of: refused.
    let many: String = (0..=MAX_RECIPIENTS)
        .map(|_| {
            Identity::from_seed(&crate::test_values::random_bytes::<32>())
                .unwrap()
                .recipient()
                .encode()
                + "\n"
        })
        .collect();
    std::fs::write(&path, many).unwrap();
    assert!(read_recipients(&path).unwrap_err().contains("at most"));
}

#[test]
fn the_first_records_day_names_the_object() {
    let line = br#"{"v":1,"seq":0,"ts":"2026-03-04T05:06:07.000Z","kind":"open"}"#;
    let mut data = line.to_vec();
    data.push(b'\n');
    let day = first_record_day(&data).unwrap();
    assert_eq!((day.year(), day.month(), day.day()), (2026, 3, 4));
    assert_eq!(first_record_day(b"not json\n"), None);
    assert_eq!(first_record_day(b""), None);
}

#[test]
fn a_prefix_always_ends_the_way_a_key_needs() {
    assert_eq!(prefix_with_slash("ferrowarden/"), "ferrowarden/");
    assert_eq!(prefix_with_slash("audit"), "audit/");
    assert_eq!(prefix_with_slash("a/b"), "a/b/");
    assert_eq!(prefix_with_slash(""), "");
}

#[tokio::test]
async fn a_round_whose_rotation_fails_uploads_and_deletes_nothing() {
    let s = setup().await;
    let st = store(|_| 200).await;
    let a = archive(&s, &st, true);
    s.journal.record(&event(Action::KeyCreate)).await.unwrap();
    // An earlier complete segment exists too.
    s.journal.rotate().await.unwrap();
    s.journal.record(&event(Action::KeyRevoke)).await.unwrap();
    let before = segments(s.dir.path());
    let live = s.journal.live_segment();
    s.journal.fail_writes(true);
    assert!(a.round().await.is_err());
    assert!(st.got.lock().unwrap().is_empty());
    assert_eq!(segments(s.dir.path()), before);
    // The failed rotation did not move the frontier.
    assert_eq!(s.journal.live_segment(), live);
    s.journal.fail_writes(false);
    a.round().await.unwrap();
    assert_eq!(segments(s.dir.path()), [s.journal.live_segment()]);
}
