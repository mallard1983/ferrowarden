//! `ferrowarden audit`: the arguments, the filters, and runs on a journal
//! directory and on a fake archive.

use super::*;
use crate::events::{Action, EventLog, SecurityEvent};
use std::sync::Arc;

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_string()).collect()
}

async fn run_with(list: &[&str], env: &BTreeMap<String, String>) -> (i32, String, String) {
    let get = |name: &str| env.get(name).cloned();
    let read = |p: &Path| std::fs::read(p);
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run(&args(list), &get, &read, &mut out, &mut err).await;
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

/// A journal directory: a key made, a key revoked, one rotation, a seal.
async fn journal_dir() -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    let j =
        crate::journal::test_util::open(dir.path(), 1 << 30, Arc::new(EventLog::buffer_only(100)))
            .unwrap()
            .0;
    let key = SecurityEvent::new(Action::KeyCreate).detail("target", "web");
    let op = j
        .intent(crate::journal::Effect::Widens, &key)
        .await
        .unwrap();
    j.outcome(op, &key).await;
    j.rotate().await.unwrap();
    j.record(&SecurityEvent::new(Action::KeyRevoke))
        .await
        .unwrap();
    j.seal().await.unwrap();
    let id = j.id().to_string();
    (dir, id)
}

#[test]
fn arguments_are_checked_before_anything_is_read() {
    assert!(parse(&args(&[])).unwrap_err().is_empty());
    assert!(parse(&args(&["--help"])).unwrap_err().is_empty());
    assert!(parse(&args(&["list"]))
        .unwrap_err()
        .contains("unknown command"));
    assert!(parse(&args(&["verify", "--since", "2026-01-01"]))
        .unwrap_err()
        .contains("for show"));
    assert!(parse(&args(&["show", "--json"]))
        .unwrap_err()
        .contains("for verify"));
    assert!(parse(&args(&["show", "--key"]))
        .unwrap_err()
        .contains("needs a value"));
    assert!(parse(&args(&["show", "--key", "a", "--key", "b"]))
        .unwrap_err()
        .contains("twice"));
    let a = parse(&args(&[
        "show", "--action", "a", "--action", "b", "--kind", "event",
    ]))
    .unwrap();
    assert_eq!(a.actions, ["a", "b"]);
}

#[tokio::test]
async fn nothing_to_read_and_bad_settings_are_usage_errors() {
    let env = BTreeMap::new();
    let (code, _, err) = run_with(&["verify"], &env).await;
    assert_eq!(code, 2);
    assert!(err.contains("nothing to read"), "{err}");

    let (code, _, err) = run_with(
        &[
            "verify",
            "--endpoint",
            "http://store.test",
            "--bucket",
            "audit",
        ],
        &env,
    )
    .await;
    assert_eq!(code, 2);
    assert!(err.contains("https"), "{err}");

    let (code, _, err) = run_with(
        &[
            "verify",
            "--endpoint",
            "https://store.test",
            "--bucket",
            "audit",
        ],
        &env,
    )
    .await;
    assert_eq!(code, 2);
    assert!(err.contains("--identity"), "{err}");
}

#[tokio::test]
async fn verify_on_a_journal_directory_reports_an_intact_chain() {
    let (dir, id) = journal_dir().await;
    let env = BTreeMap::new();
    let d = dir.path().to_str().unwrap();
    let (code, out, err) = run_with(&["verify", "--journal-dir", d], &env).await;
    assert_eq!(code, 0, "{out}{err}");
    assert!(out.contains(&format!("journal {id}")), "{out}");
    assert!(out.contains("chain: intact"), "{out}");
    assert!(out.contains("ends: sealed"), "{out}");

    let (code, out, _) = run_with(&["verify", "--journal-dir", d, "--json"], &env).await;
    assert_eq!(code, 0);
    let v: Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["journals"][0]["journal_id"], id.as_str());

    // Another journal id: nothing found.
    let (code, _, err) = run_with(&["verify", "--journal-dir", d, "--journal", "ffff"], &env).await;
    assert_eq!(code, 3, "{err}");
}

#[tokio::test]
async fn a_changed_record_makes_verify_fail_and_show_mark_it() {
    let (dir, _) = journal_dir().await;
    let first = crate::journal::list_segments(dir.path()).unwrap()[0]
        .1
        .clone();
    let text = std::fs::read_to_string(&first).unwrap();
    std::fs::write(&first, text.replacen("\"web\"", "\"api\"", 1)).unwrap();
    let env = BTreeMap::new();
    let d = dir.path().to_str().unwrap();
    let (code, out, _) = run_with(&["verify", "--journal-dir", d], &env).await;
    assert_eq!(code, 1);
    assert!(out.contains("PROBLEMS"), "{out}");

    let (code, out, err) = run_with(&["show", "--journal-dir", d, "--format", "jsonl"], &env).await;
    assert_eq!(code, 1);
    assert!(err.contains("problem in journal"), "{err}");
    assert!(
        out.lines().any(|l| l.contains("\"unverified\":true")),
        "{out}"
    );
}

#[tokio::test]
async fn show_filters_by_kind_action_target_and_time() {
    let (dir, _) = journal_dir().await;
    let env = BTreeMap::new();
    let d = dir.path().to_str().unwrap();
    let lines = |out: &str| -> Vec<Value> {
        out.lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    };

    let (code, out, _) = run_with(&["show", "--journal-dir", d, "--format", "jsonl"], &env).await;
    assert_eq!(code, 0);
    let all = lines(&out);
    // Default: no open or seal records.
    assert!(all
        .iter()
        .all(|r| r["kind"] != "open" && r["kind"] != "seal"));
    assert_eq!(all.len(), 3);

    let (_, out, _) = run_with(
        &[
            "show",
            "--journal-dir",
            d,
            "--format",
            "jsonl",
            "--action",
            "key_create",
            "--kind",
            "outcome",
        ],
        &env,
    )
    .await;
    let got = lines(&out);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0]["kind"], "outcome");

    let (_, out, _) = run_with(
        &[
            "show",
            "--journal-dir",
            d,
            "--format",
            "jsonl",
            "--target",
            "web",
        ],
        &env,
    )
    .await;
    assert_eq!(lines(&out).len(), 2);

    let (_, out, _) = run_with(
        &[
            "show",
            "--journal-dir",
            d,
            "--format",
            "jsonl",
            "--until",
            "2000-01-01",
        ],
        &env,
    )
    .await;
    assert!(lines(&out).is_empty());

    let (code, out, _) = run_with(&["show", "--journal-dir", d], &env).await;
    assert_eq!(code, 0);
    assert!(out.starts_with("SEQ"), "{out}");
    assert!(out.contains("key_revoke"), "{out}");

    let (code, _, err) =
        run_with(&["show", "--journal-dir", d, "--since", "yesterday"], &env).await;
    assert_eq!(code, 2, "{err}");
}

#[test]
fn table_cells_hold_no_control_characters_and_are_cut_to_width() {
    assert_eq!(cell(&json!("a\u{1b}[31mb"), 20), "a?[31mb");
    assert_eq!(cell(&json!("abcdef"), 4), "abc~");
    assert_eq!(cell(&Value::Null, 4), "-");
}

/// A fake store holding `objects` (key, body) in bucket `audit`: listing and
/// getting, path-style. Requests are not checked for their signature here
/// (the s3 tests do that).
async fn fake_store(objects: Vec<(String, Vec<u8>)>) -> crate::test_tls::TlsServer {
    fake_store_that_lists(objects, true).await
}

/// [`fake_store`], whose listing fails when `lists` is false.
async fn fake_store_that_lists(
    objects: Vec<(String, Vec<u8>)>,
    lists: bool,
) -> crate::test_tls::TlsServer {
    use crate::test_tls::{serve_replies, Received, Reply};
    let objects = Arc::new(objects);
    serve_replies(Arc::new(move |r: &Received| {
        if r.method != "GET" {
            return Reply {
                status: 405,
                ..Reply::default()
            };
        }
        if r.path == "/audit/" && r.query.contains("list-type=2") && !lists {
            return Reply {
                status: 500,
                ..Reply::default()
            };
        }
        if r.path == "/audit/" && r.query.contains("list-type=2") {
            let mut x = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Name>audit</Name><IsTruncated>false</IsTruncated>");
            for (k, body) in objects.iter() {
                x.push_str(&format!(
                    "<Contents><Key>{k}</Key><Size>{}</Size></Contents>",
                    body.len()
                ));
            }
            x.push_str("</ListBucketResult>");
            return Reply {
                status: 200,
                body: x.into_bytes(),
                ..Reply::default()
            };
        }
        match objects
            .iter()
            .find(|(k, _)| r.path == format!("/audit/{k}"))
        {
            Some((_, body)) => Reply {
                status: 200,
                body: body.clone(),
                ..Reply::default()
            },
            None => Reply {
                status: 404,
                body: b"<Error><Code>NoSuchKey</Code></Error>".to_vec(),
                ..Reply::default()
            },
        }
    }))
    .await
}

/// The archive's key for a segment, dated by its first record: with its
/// hash, or for segment 0 without, as 0.5.0 named it.
fn object_key(id: &str, seq: u64, data: &[u8]) -> String {
    let first: Value = serde_json::from_slice(data.split(|&b| b == b'\n').next().unwrap()).unwrap();
    let t: DateTime<Utc> = first["ts"].as_str().unwrap().parse().unwrap();
    let hash = match seq {
        0 => String::new(),
        _ => format!("-{}", crate::digest::hex(&crate::digest::sha384(data))),
    };
    format!(
        "ferrowarden/journal/{id}/{}/segment-{seq:020}{hash}.jsonl.age",
        t.format("%Y/%m/%d")
    )
}

/// An archive in `store`, read with the identity of `seed`.
fn test_archive(
    store: &crate::test_tls::TlsServer,
    files: &std::path::Path,
    seed: &[u8; 32],
) -> Archive {
    use crate::archive::age::decrypt::Identity;
    let ca = files.join("ca.pem");
    std::fs::write(&ca, &store.ca_pem).unwrap();
    Archive {
        client: s3::Client {
            bucket: s3::Bucket {
                endpoint: format!("https://localhost:{}", store.addr.port())
                    .parse()
                    .unwrap(),
                region: "us-east-1".into(),
                name: "audit".into(),
                path_style: true,
            },
            credentials: s3::Credentials {
                access_key_id: "reader".into(),
                secret_access_key: zeroize::Zeroizing::new(crate::test_values::random_secret()),
            },
            http: s3::https_client(Some(&ca), crate::tls::Profile::default()).unwrap(),
        },
        prefix: "ferrowarden/".into(),
        identities: vec![Identity::from_seed(seed).unwrap()],
    }
}

/// A local file that is gone when it is read, with an archived copy planned
/// beside it: a listing that fails doesn't stop that copy from being read.
#[tokio::test]
async fn a_planned_archived_copy_is_read_when_the_listing_fails() {
    use crate::archive::age::{decrypt::Identity, encrypt};
    let (dir, id) = journal_dir().await;
    let seed = crate::test_values::random_bytes::<32>();
    let recipient = Identity::from_seed(&seed).unwrap().recipient();
    let (seq, path) = crate::journal::list_segments(dir.path()).unwrap()[1].clone();
    let data = std::fs::read(&path).unwrap();
    let (_, day) = open_note(&first_line(&path).ok().flatten().unwrap());
    let key = object_key(&id, seq, &data);
    let body = encrypt(std::slice::from_ref(&recipient), &data).unwrap();
    std::fs::remove_file(&path).unwrap();
    let store = fake_store_that_lists(vec![(key.clone(), body)], false).await;
    let files = tempfile::tempdir().unwrap();
    let a = test_archive(&store, files.path(), &seed);
    let local = || Source::Local {
        path: path.clone(),
        day,
    };
    let archived = Source::Archive {
        named: review::parse_key(&a.prefix, &key).unwrap(),
        key,
    };
    let copies = load(&id, seq, &[local(), archived], Some(&a))
        .await
        .ok()
        .unwrap();
    assert_eq!(copies.len(), 1);
    assert!(copies[0].data == data);
    // With no copy planned the failed listing is the answer.
    assert!(load(&id, seq, &[local()], Some(&a)).await.is_err());
}

/// A segment the server archived and deleted after the directory was listed
/// is read from the archive, whichever way its object is named; one that is
/// not there is an error.
#[tokio::test]
async fn a_segment_archived_while_the_tool_runs_is_found_by_its_number() {
    use crate::archive::age::{decrypt::Identity, encrypt};
    let (dir, id) = journal_dir().await;
    let seed = crate::test_values::random_bytes::<32>();
    let recipient = Identity::from_seed(&seed).unwrap().recipient();
    let list = crate::journal::list_segments(dir.path()).unwrap();
    let mut objects = Vec::new();
    let mut gone = Vec::new();
    for (seq, path) in &list[..2] {
        let data = std::fs::read(path).unwrap();
        let (_, day) = open_note(&first_line(path).ok().flatten().unwrap());
        let body = encrypt(std::slice::from_ref(&recipient), &data).unwrap();
        objects.push((object_key(&id, *seq, &data), body));
        gone.push((
            *seq,
            Source::Local {
                path: path.clone(),
                day,
            },
            data,
        ));
        std::fs::remove_file(path).unwrap();
    }
    let store = fake_store(objects).await;
    let files = tempfile::tempdir().unwrap();
    let a = test_archive(&store, files.path(), &seed);
    for (seq, source, data) in gone {
        let copies = load(&id, seq, &[source], Some(&a)).await.ok().unwrap();
        assert_eq!(copies.len(), 1);
        assert!(copies[0].data == data);
        assert_eq!(copies[0].key_hash.is_some(), seq != 0);
    }
    let missing = Source::Local {
        path: dir.path().join("gone"),
        day: Some((2026, 1, 1)),
    };
    assert!(load(&id, 999, &[missing], Some(&a)).await.is_err());
}

#[tokio::test]
async fn verify_reads_the_archive_and_joins_the_local_segments() {
    use crate::archive::age::{decrypt::Identity, encrypt};
    let (dir, id) = journal_dir().await;
    let seed = crate::test_values::random_bytes::<32>();
    let identity = Identity::from_seed(&seed).unwrap();
    // Every segment but the newest is archived and gone from the disk.
    let mut list = crate::journal::list_segments(dir.path()).unwrap();
    list.pop();
    let mut objects = Vec::new();
    for (seq, path) in &list {
        let data = std::fs::read(path).unwrap();
        objects.push((
            object_key(&id, *seq, &data),
            encrypt(&[identity.recipient()], &data).unwrap(),
        ));
        std::fs::remove_file(path).unwrap();
    }

    let files = tempfile::tempdir().unwrap();
    let identity_file = files.path().join("identity.txt");
    std::fs::write(
        &identity_file,
        format!(
            "# created by a test\n{}\n",
            crate::archive::bech32::encode("age-secret-key-pq-", &seed).to_ascii_uppercase()
        ),
    )
    .unwrap();
    let env: BTreeMap<String, String> = [
        (
            ENV_READER_ACCESS_KEY_ID.to_string(),
            crate::test_values::random_secret(),
        ),
        (
            ENV_READER_SECRET_ACCESS_KEY.to_string(),
            crate::test_values::random_secret(),
        ),
    ]
    .into();

    let run_against = |objects: Vec<(String, Vec<u8>)>, local: bool| {
        let env = env.clone();
        let identity_file = identity_file.clone();
        let files = files.path().to_path_buf();
        let dir = dir.path().to_path_buf();
        async move {
            let store = fake_store(objects).await;
            let ca = files.join("ca.pem");
            std::fs::write(&ca, &store.ca_pem).unwrap();
            let endpoint = format!("https://localhost:{}", store.addr.port());
            let mut args = vec![
                "verify",
                "--json",
                "--endpoint",
                &endpoint,
                "--bucket",
                "audit",
                "--ca-file",
                ca.to_str().unwrap(),
                "--identity",
                identity_file.to_str().unwrap(),
            ];
            if local {
                args.extend(["--journal-dir", dir.to_str().unwrap()]);
            }
            run_with(&args, &env).await
        }
    };

    let (code, out, err) = run_against(objects.clone(), true).await;
    assert_eq!(code, 0, "{out}{err}");
    let v: Value = serde_json::from_str(out.trim()).unwrap();
    let j = &v["journals"][0];
    assert_eq!(j["journal_id"], id.as_str());
    assert_eq!(j["segments"], list.len() as u64 + 1);
    assert_eq!(j["first_seq"], 0);
    assert_eq!(j["end"], "sealed");

    // An object for someone else's identity, and one that is not a segment.
    let other = Identity::from_seed(&crate::test_values::random_bytes::<32>()).unwrap();
    let mut bad = objects.clone();
    bad[0].1 = encrypt(&[other.recipient()], b"x\n").unwrap();
    bad.push(("ferrowarden/journal/notes.txt".into(), b"hello".to_vec()));
    let (code, out, _) = run_against(bad, true).await;
    assert_eq!(code, 1, "{out}");
    let v: Value = serde_json::from_str(out.trim()).unwrap();
    let problems = v["journals"][0]["problems"].to_string();
    assert!(problems.contains("cannot be decrypted"), "{problems}");
    let archive = v["problems"].to_string();
    assert!(archive.contains("not archived segments"), "{archive}");

    // Only an object that is not a segment: a problem (1), not "nothing
    // found" (3).
    let (code, out, _) = run_against(
        vec![("ferrowarden/journal/notes.txt".into(), b"hello".to_vec())],
        false,
    )
    .await;
    assert_eq!(code, 1, "{out}");
    let v: Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(v["ok"], false);
    assert_eq!(v["journals"], json!([]));
    assert!(v["problems"].to_string().contains("not archived segments"));
}

#[tokio::test]
async fn a_directory_holding_two_journals_is_refused() {
    let (a, _) = journal_dir().await;
    let (b, _) = journal_dir().await;
    // Segment 0 of another journal, under a name after a's segments.
    let from_b = crate::journal::list_segments(b.path()).unwrap()[0]
        .1
        .clone();
    std::fs::copy(&from_b, a.path().join(format!("segment-{:020}.jsonl", 999))).unwrap();
    let env = BTreeMap::new();
    let (code, _, err) = run_with(
        &["verify", "--journal-dir", a.path().to_str().unwrap()],
        &env,
    )
    .await;
    assert_eq!(code, 3, "{err}");
    assert!(err.contains("more than one journal"), "{err}");
}
