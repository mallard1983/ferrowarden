use super::*;

/// Write a store file as the store would: mode 0600 on Unix, so that a test
/// of its content is not refused for its mode first.
fn write_private(path: &std::path::Path, content: impl AsRef<[u8]>) {
    std::fs::write(path, content).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

/// A store in a fresh directory. The directory goes with the value.
fn file_store() -> (ApproverStore, tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("approvers.json");
    (ApproverStore::new(Some(path.clone())), dir, path)
}

/// The code the authenticator app shows for `secret` at unix time `t`.
fn code_at(secret: &str, t: u64) -> String {
    totp::code(secret, t).unwrap().to_string()
}

/// An enrolled approver and a time in the middle of a step.
fn enrolled(store: &ApproverStore, name: &str) -> (Zeroizing<String>, u64) {
    let e = store.enrol(name, Utc::now()).unwrap();
    // The middle of a step, far from both ends, and far enough from 0 that
    // the step before exists.
    (e.secret, 1_700_000_000 / STEP_SECS * STEP_SECS + 15)
}

// ── Names and codes ───────────────────────────────────────────────────────────

#[test]
fn names_are_plain_and_short() {
    for good in ["a", "alice", "Bob-2", "ops_team", "j.doe", &"x".repeat(64)] {
        assert!(valid_name(good), "{good}");
    }
    for bad in [
        "",
        " ",
        "a b",
        "a/b",
        "a:b",
        "a@b",
        "é",
        "a\nb",
        "<b>",
        &"x".repeat(65),
    ] {
        assert!(!valid_name(bad), "{bad:?}");
    }
    assert_eq!(name_for_event("alice"), "alice");
    assert_eq!(name_for_event("a b\nc"), "invalid");
}

#[test]
fn a_code_is_six_digits() {
    assert!(valid_code_shape("012345"));
    for bad in ["", "12345", "1234567", "12345a", " 12345", "١٢٣٤٥٦"] {
        assert!(!valid_code_shape(bad), "{bad:?}");
    }
}

#[test]
fn base32_matches_rfc_4648_and_what_the_totp_reader_decodes() {
    // RFC 4648 section 10, without padding.
    for (raw, want) in [
        ("", ""),
        ("f", "MY"),
        ("fo", "MZXQ"),
        ("foo", "MZXW6"),
        ("foob", "MZXW6YQ"),
        ("fooba", "MZXW6YTB"),
        ("foobar", "MZXW6YTBOI"),
    ] {
        assert_eq!(base32_encode(raw.as_bytes()), want, "{raw}");
    }
    // A made secret is 160 bits: 32 characters, which the TOTP reader takes.
    let (store, _dir, _path) = file_store();
    let e = store.enrol("alice", Utc::now()).unwrap();
    assert_eq!(e.secret.len(), 32);
    assert!(totp::code(&e.secret, 59).is_some());
}

// ── Enrolling ─────────────────────────────────────────────────────────────────

#[test]
fn enrolling_gives_the_uri_once_and_lists_show_no_secret() {
    let (store, _dir, path) = file_store();
    let e = store.enrol("alice", Utc::now()).unwrap();
    assert_eq!(e.name, "alice");
    assert!(e
        .uri
        .starts_with("otpauth://totp/Ferrowarden:alice?secret="));
    for part in [
        "issuer=Ferrowarden",
        "algorithm=SHA1",
        "digits=6",
        "period=30",
    ] {
        assert!(e.uri.contains(part), "{part}");
    }
    assert!(
        e.uri.contains(e.secret.as_str()),
        "the URI carries the secret"
    );

    let list = store.list().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].name, "alice");
    let shown = serde_json::to_string(&list).unwrap();
    assert!(!shown.contains(e.secret.as_str()), "the list has no secret");
    assert!(!format!("{list:?}").contains(e.secret.as_str()));
    assert!(!format!("{store:?}").contains(e.secret.as_str()));
    assert_eq!(store.count().unwrap(), 1);
    assert!(path.exists());
}

#[test]
fn two_enrolments_have_different_secrets() {
    let (store, _dir, _path) = file_store();
    let a = store.enrol("alice", Utc::now()).unwrap();
    let b = store.enrol("bob", Utc::now()).unwrap();
    assert_ne!(a.secret.as_str(), b.secret.as_str());
}

#[test]
fn a_bad_duplicate_or_surplus_name_is_refused() {
    let (store, _dir, _path) = file_store();
    assert_eq!(
        store.enrol("a b", Utc::now()).err(),
        Some(EnrolError::InvalidName)
    );
    store.enrol("alice", Utc::now()).unwrap();
    assert_eq!(
        store.enrol("alice", Utc::now()).err(),
        Some(EnrolError::Exists)
    );
    assert_eq!(
        store.enrol("ALICE", Utc::now()).err(),
        Some(EnrolError::Exists),
        "names that differ only in case are the same name"
    );
    for i in 1..MAX_APPROVERS {
        store.enrol(&format!("a{i}"), Utc::now()).unwrap();
    }
    assert_eq!(
        store.enrol("one-too-many", Utc::now()).err(),
        Some(EnrolError::Full)
    );
}

#[test]
fn removing_an_approver_ends_its_codes() {
    let (store, _dir, _path) = file_store();
    let (secret, now) = enrolled(&store, "alice");
    assert!(store.remove("alice").unwrap());
    assert!(!store.remove("alice").unwrap(), "already gone");
    assert_eq!(
        store.verify("alice", &code_at(&secret, now), now),
        Err(VerifyError::Invalid)
    );
    assert_eq!(store.count().unwrap(), 0);
}

// ── Verifying ─────────────────────────────────────────────────────────────────

#[test]
fn the_right_code_is_accepted() {
    let (store, _dir, _path) = file_store();
    let (secret, now) = enrolled(&store, "alice");
    assert_eq!(store.verify("alice", &code_at(&secret, now), now), Ok(()));
}

#[test]
fn the_steps_either_side_are_accepted_and_no_others() {
    for (offset, ok) in [(-2i64, false), (-1, true), (0, true), (1, true), (2, false)] {
        let (store, _dir, _path) = file_store();
        let (secret, now) = enrolled(&store, "alice");
        let t = u64::try_from(i64::try_from(now).unwrap() + offset * STEP_SECS as i64).unwrap();
        let got = store.verify("alice", &code_at(&secret, t), now);
        assert_eq!(got.is_ok(), ok, "offset {offset}");
        if !ok {
            assert_eq!(got, Err(VerifyError::Invalid), "offset {offset}");
        }
    }
}

#[test]
fn a_wrong_or_malformed_code_is_refused() {
    let (store, _dir, _path) = file_store();
    let (secret, now) = enrolled(&store, "alice");
    let right = code_at(&secret, now);
    // Another code of the right shape: change one digit.
    let wrong = wrong_code_for(&secret, now);
    for bad in [wrong.as_str(), "", "12345", "1234567", " 123456", "abcdef"] {
        assert!(store.verify("alice", bad, now).is_err(), "{bad:?}");
    }
    // None of that used the real one up.
    assert_eq!(store.verify("alice", &right, now), Ok(()));
}

#[test]
fn a_code_works_once() {
    let (store, _dir, _path) = file_store();
    let (secret, now) = enrolled(&store, "alice");
    let code = code_at(&secret, now);
    assert_eq!(store.verify("alice", &code, now), Ok(()));
    assert_eq!(
        store.verify("alice", &code, now),
        Err(VerifyError::Replay),
        "the same code again"
    );
    // Not in the next step either: it is still inside the window there.
    assert_eq!(
        store.verify("alice", &code, now + STEP_SECS),
        Err(VerifyError::Replay)
    );
}

#[test]
fn a_code_at_or_before_the_last_one_is_refused_and_a_later_one_is_not() {
    let (store, _dir, _path) = file_store();
    let (secret, now) = enrolled(&store, "alice");
    // The newest step the window allows is used first...
    let ahead = code_at(&secret, now + STEP_SECS);
    assert_eq!(store.verify("alice", &ahead, now), Ok(()));
    // ...so the current and the previous step are both behind it now.
    assert_eq!(
        store.verify("alice", &code_at(&secret, now), now),
        Err(VerifyError::Replay)
    );
    assert_eq!(
        store.verify("alice", &code_at(&secret, now - STEP_SECS), now),
        Err(VerifyError::Replay)
    );
    // The step after it is fine once the clock gets there.
    assert_eq!(
        store.verify(
            "alice",
            &code_at(&secret, now + 2 * STEP_SECS),
            now + 2 * STEP_SECS
        ),
        Ok(())
    );
}

#[test]
fn replay_is_refused_after_a_restart() {
    let (store, _dir, path) = file_store();
    let (secret, now) = enrolled(&store, "alice");
    let code = code_at(&secret, now);
    assert_eq!(store.verify("alice", &code, now), Ok(()));
    drop(store);
    // A new process reads the file: the step is in it.
    let again = ApproverStore::new(Some(path));
    assert_eq!(
        again.verify("alice", &code, now),
        Err(VerifyError::Replay),
        "the used code, after a restart"
    );
    assert_eq!(
        again.verify("alice", &code_at(&secret, now + STEP_SECS), now + STEP_SECS),
        Ok(())
    );
}

#[test]
fn each_approver_has_its_own_last_step() {
    let (store, _dir, _path) = file_store();
    let (a, now) = enrolled(&store, "alice");
    let (b, _) = enrolled(&store, "bob");
    assert_eq!(store.verify("alice", &code_at(&a, now), now), Ok(()));
    assert_eq!(store.verify("bob", &code_at(&b, now), now), Ok(()));
    // Alice's code is not Bob's.
    assert!(store
        .verify("bob", &code_at(&a, now + STEP_SECS), now + STEP_SECS)
        .is_err());
}

#[test]
fn nobody_enrolled_or_an_unknown_name_is_the_same_refusal() {
    let (store, _dir, _path) = file_store();
    // No approver at all.
    assert_eq!(
        store.verify("alice", "123456", 1_700_000_000),
        Err(VerifyError::Invalid)
    );
    let (secret, now) = enrolled(&store, "alice");
    // Someone else's name with a code that is right for Alice.
    assert_eq!(
        store.verify("mallory", &code_at(&secret, now), now),
        Err(VerifyError::Invalid)
    );
    // Not the name's case either.
    assert_eq!(
        store.verify("ALICE", &code_at(&secret, now), now),
        Err(VerifyError::Invalid)
    );
    // And a wrong code for a real one is a refusal as well; the callers say the
    // same thing for both.
    assert!(store
        .verify("alice", &wrong_code_for(&secret, now), now)
        .is_err());
}

#[test]
fn the_comparison_looks_at_every_step_in_constant_time() {
    // `matching_step` has no early exit and compares with `ct_eq`: this
    // checks the one place a code is compared.
    let source = include_str!("../approvers.rs");
    let body = &source[source.find("fn matching_step").unwrap()..];
    let body = &body[..body.find("\nimpl ApproverStore").unwrap()];
    assert!(body.contains("ct_eq"));
    assert!(!body.contains("break"));
    assert!(!body.contains("return"));
    // Behaviour: the steps either side, the one it is, and nothing else.
    let (store, _dir, _path) = file_store();
    let e = store.enrol("alice", Utc::now()).unwrap();
    let now = 1_700_000_000u64 / STEP_SECS * STEP_SECS + 15;
    let step = now / STEP_SECS;
    for (d, want) in [
        (-2i64, None),
        (-1, Some(step - 1)),
        (0, Some(step)),
        (1, Some(step + 1)),
        (2, None),
    ] {
        let t = u64::try_from(i64::try_from(now).unwrap() + d * 30).unwrap();
        assert_eq!(
            matching_step(&e.secret, &code_at(&e.secret, t), now),
            want,
            "{d}"
        );
    }
    assert_eq!(matching_step(&e.secret, "12345", now), None);
}

#[test]
fn no_store_file_means_no_codes_survive_a_restart_but_work_meanwhile() {
    let store = ApproverStore::new(None);
    let (secret, now) = enrolled(&store, "alice");
    let code = code_at(&secret, now);
    assert_eq!(store.verify("alice", &code, now), Ok(()));
    assert_eq!(store.verify("alice", &code, now), Err(VerifyError::Replay));
    assert!(store.path().is_none());
}

// ── The file ──────────────────────────────────────────────────────────────────

#[cfg(unix)]
#[test]
fn the_file_and_its_lock_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let (store, dir, path) = file_store();
    store.enrol("alice", Utc::now()).unwrap();
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&path), 0o600);
    assert_eq!(mode(&dir.path().join("approvers.json.lock")), 0o600);
}

#[test]
fn writing_is_atomic_and_leaves_no_temporary_file() {
    let (store, dir, path) = file_store();
    store.enrol("alice", Utc::now()).unwrap();
    store.enrol("bob", Utc::now()).unwrap();
    store.remove("alice").unwrap();
    let mut names: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, ["approvers.json", "approvers.json.lock"]);
    // Whole, valid JSON at every point we can see.
    let raw = std::fs::read(&path).unwrap();
    let parsed: Vec<serde_json::Value> = serde_json::from_slice(&raw).unwrap();
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0]["name"], "bob");
}

#[test]
fn the_debug_output_of_a_stored_approver_has_no_secret() {
    let (store, _dir, path) = file_store();
    let e = store.enrol("alice", Utc::now()).unwrap();
    let stored = load(&path).unwrap();
    let shown = format!("{stored:?}");
    assert!(shown.contains("alice"));
    assert!(shown.contains("<redacted>"));
    assert!(!shown.contains(e.secret.as_str()));
}

#[test]
fn a_store_that_cannot_be_read_accepts_nothing_and_is_never_treated_as_empty() {
    let (store, _dir, path) = file_store();
    let (secret, now) = enrolled(&store, "alice");
    let code = code_at(&secret, now);
    for broken in [
        "not json".to_string(),
        "{}".to_string(),
        r#"[{"name":"alice"}]"#.to_string(),
        // An unknown field, and a name that is not one.
        r#"[{"name":"alice","secret":"MZXW6YTB","created_at":"2026-01-01T00:00:00Z","extra":1}]"#
            .to_string(),
        r#"[{"name":"a b","secret":"MZXW6YTB","created_at":"2026-01-01T00:00:00Z"}]"#.to_string(),
        // A secret that is not base32.
        r#"[{"name":"alice","secret":"!!!","created_at":"2026-01-01T00:00:00Z"}]"#.to_string(),
        // The same key twice.
        r#"[{"name":"a","name":"b","secret":"MZXW6YTB","created_at":"2026-01-01T00:00:00Z"}]"#
            .to_string(),
    ] {
        write_private(&path, broken);
        assert_eq!(
            store.verify("alice", &code, now),
            Err(VerifyError::Unavailable)
        );
        assert!(store.check().is_err());
        assert!(store.list().is_err());
        assert!(store.enrol("bob", Utc::now()).is_err());
    }
}

#[test]
fn a_file_that_is_not_there_is_an_empty_store() {
    let (store, _dir, path) = file_store();
    assert!(!path.exists());
    store.check().unwrap();
    assert_eq!(store.count().unwrap(), 0);
}

#[test]
fn the_store_sits_beside_the_key_file_unless_told_otherwise() {
    assert_eq!(
        store_path(None, Some(Path::new("/data/agent_keys.json"))),
        Some(PathBuf::from("/data/approvers.json"))
    );
    assert_eq!(
        store_path(
            Some(Path::new("/x/a.json")),
            Some(Path::new("/data/agent_keys.json"))
        ),
        Some(PathBuf::from("/x/a.json"))
    );
    assert_eq!(store_path(None, None), None);
    assert_eq!(
        store_path(None, Some(Path::new("keys.json"))),
        Some(PathBuf::from("./approvers.json"))
    );
}

#[test]
fn two_stores_on_one_file_see_each_others_changes() {
    // A CLI in another process and the server are two of these.
    let (a, _dir, path) = file_store();
    let b = ApproverStore::new(Some(path));
    let e = a.enrol("alice", Utc::now()).unwrap();
    assert_eq!(b.count().unwrap(), 1, "the other sees it at once");
    let now = 1_700_000_000u64 / STEP_SECS * STEP_SECS + 15;
    assert_eq!(b.verify("alice", &code_at(&e.secret, now), now), Ok(()));
    assert_eq!(
        a.verify("alice", &code_at(&e.secret, now), now),
        Err(VerifyError::Replay),
        "and the use of a code"
    );
    assert!(b.remove("alice").unwrap());
    assert_eq!(a.count().unwrap(), 0);
}

// ── The command line ──────────────────────────────────────────────────────────

fn cli(args: &[&str], path: Option<PathBuf>) -> (i32, String, String) {
    let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run_cli_at(&args, path, &mut out, &mut err);
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

#[test]
fn the_cli_adds_lists_and_removes() {
    let (_store, _dir, path) = file_store();

    let (code, out, err) = cli(&["add", "alice"], Some(path.clone()));
    assert_eq!(code, 0, "{err}");
    // Stdout is the URI and nothing else; the note is on stderr.
    assert_eq!(out.lines().count(), 1);
    assert!(out.starts_with("otpauth://totp/Ferrowarden:alice?secret="));
    assert!(!err.contains("otpauth"));
    assert!(!err.contains("secret="));
    let secret = out
        .split("secret=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap()
        .to_string();

    // The enrolment is real: its codes work against the store.
    let store = ApproverStore::new(Some(path.clone()));
    let now = 1_700_000_000u64 / STEP_SECS * STEP_SECS + 15;
    assert_eq!(store.verify("alice", &code_at(&secret, now), now), Ok(()));

    let (code, out, _) = cli(&["add", "bob"], Some(path.clone()));
    assert_eq!(code, 0);
    assert!(out.contains("Ferrowarden:bob"));

    let (code, out, err) = cli(&["list"], Some(path.clone()));
    assert_eq!(code, 0, "{err}");
    let names: Vec<&str> = out.lines().map(|l| l.split('\t').next().unwrap()).collect();
    assert_eq!(names, ["alice", "bob"]);
    assert!(!out.contains(&secret), "a list has no secret");
    assert!(!out.contains("secret"));

    let (code, out, err) = cli(&["remove", "alice"], Some(path.clone()));
    assert_eq!(code, 0, "{err}");
    assert!(out.is_empty());
    let (_, out, _) = cli(&["list"], Some(path.clone()));
    assert_eq!(out.lines().count(), 1);
    assert!(out.starts_with("bob\t"));
}

#[test]
fn the_cli_lists_a_lock_and_unlocks_it() {
    let (store, _dir, path) = file_store();
    let (_, out, _) = cli(&["add", "alice"], Some(path.clone()));
    let secret = out
        .split("secret=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap()
        .to_string();
    let now = 1_700_000_000u64 / STEP_SECS * STEP_SECS + 15;
    for _ in 0..MAX_FAILED_CODES {
        let _ = store.verify("alice", &wrong_code_for(&secret, now), now);
    }
    let (code, out, _) = cli(&["list"], Some(path.clone()));
    assert_eq!(code, 0);
    assert!(out.trim_end().ends_with("locked"), "{out}");
    let (code, out, err) = cli(&["unlock", "alice"], Some(path.clone()));
    assert_eq!(code, 0, "{err}");
    assert!(out.is_empty());
    assert!(err.contains("Unlocked alice"), "{err}");
    let (_, out, _) = cli(&["list"], Some(path.clone()));
    assert!(!out.contains("locked"), "{out}");
    assert_eq!(store.verify("alice", &code_at(&secret, now), now), Ok(()));
    // Not locked: still cleared, and said so.
    let (code, _, err) = cli(&["unlock", "alice"], Some(path.clone()));
    assert_eq!(code, 0);
    assert!(err.contains("was not locked"), "{err}");
}

#[test]
fn the_cli_refuses_what_it_cannot_do() {
    let (_store, _dir, path) = file_store();
    cli(&["add", "alice"], Some(path.clone()));
    for (args, want) in [
        (vec!["add", "alice"], 1),
        (vec!["add", "a b"], 1),
        (vec!["remove", "nobody"], 1),
        (vec!["unlock", "nobody"], 1),
        (vec!["unlock"], 2),
        (vec!["unlock", "a", "b"], 2),
        (vec!["add"], 2),
        (vec!["add", "a", "b"], 2),
        (vec!["list", "x"], 2),
        (vec!["remove"], 2),
        (vec!["frobnicate"], 2),
        (vec![], 2),
    ] {
        let (code, out, _) = cli(&args, Some(path.clone()));
        assert_eq!(code, want, "{args:?}");
        assert!(!out.contains("otpauth"), "{args:?}");
    }
    // No store configured.
    let (code, out, err) = cli(&["list"], None);
    assert_eq!(code, 1);
    assert!(out.is_empty());
    assert!(err.contains("approvers_file"));
}

#[test]
fn the_cli_does_not_print_a_secret_from_a_store_it_cannot_read() {
    let (_store, _dir, path) = file_store();
    cli(&["add", "alice"], Some(path.clone()));
    write_private(&path, "broken");
    let (code, out, err) = cli(&["list"], Some(path.clone()));
    assert_eq!(code, 1);
    assert!(out.is_empty());
    assert!(!err.contains("broken"));
}

#[test]
fn names_made_only_of_dots_are_not_names() {
    for bad in [".", "..", "..."] {
        assert!(!valid_name(bad), "{bad}");
    }
    assert!(valid_name("ops.v2") && valid_name(".a") && valid_name("a."));
    let (store, _dir, _path) = file_store();
    assert_eq!(
        store.enrol("..", Utc::now()).err(),
        Some(EnrolError::InvalidName)
    );
}

#[test]
fn a_store_with_a_duplicate_name_or_too_many_entries_is_refused_on_load() {
    let (store, _dir, path) = file_store();
    let entry = |name: &str| {
        format!(
            r#"{{"name":"{name}","secret":"MZXW6YTBMZXW6YTB","created_at":"2026-01-01T00:00:00Z"}}"#
        )
    };
    // The same name twice, in two cases.
    write_private(&path, format!("[{},{}]", entry("alice"), entry("ALICE")));
    assert!(store.check().is_err());
    // Exactly the limit loads; one more does not.
    let many = |n: usize| {
        let list: Vec<String> = (0..n).map(|i| entry(&format!("a{i}"))).collect();
        format!("[{}]", list.join(","))
    };
    write_private(&path, many(MAX_APPROVERS));
    assert!(store.check().is_ok());
    write_private(&path, many(MAX_APPROVERS + 1));
    assert!(store.check().is_err());
}

#[test]
fn the_store_is_never_the_key_file() {
    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("approvers.json");
    std::fs::write(&keys, "[]").unwrap();
    // The default (`approvers.json` beside the key file) is the key file here.
    let default = store_path(None, Some(&keys)).unwrap();
    assert!(same_file(&keys, &default));
    // Explicit, spelled another way.
    let sneaky = dir.path().join(".").join("approvers.json");
    assert!(same_file(&keys, &sneaky));
    assert!(!same_file(&keys, &dir.path().join("other.json")));
}

#[test]
fn same_file_sees_aliases_below_a_directory_that_does_not_exist_yet() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing");
    let x = missing.join("x.json");
    assert!(same_file(&x, &missing.join(".").join("x.json")));
    assert!(same_file(
        &x,
        &missing.join("sub").join("..").join("x.json")
    ));
    assert!(!same_file(&x, &missing.join("y.json")));
    // A relative path and its absolute form, with nothing on disk.
    let relative = Path::new("target")
        .join(format!("fw-missing-{}", uuid::Uuid::new_v4().simple()))
        .join("x.json");
    let absolute = std::env::current_dir().unwrap().join(&relative);
    assert!(same_file(&relative, &absolute));
    assert!(!relative.parent().unwrap().exists());
}

/// `..` after a symlink is the parent of the link's target, as the
/// filesystem resolves it, also when the file itself does not exist yet.
#[cfg(unix)]
#[test]
fn same_file_resolves_a_symlink_before_the_dot_dot_that_follows_it() {
    let dir = tempfile::tempdir().unwrap();
    let real_sub = dir.path().join("real").join("sub");
    std::fs::create_dir_all(&real_sub).unwrap();
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&real_sub, &link).unwrap();
    let via_link = link.join("..").join("new.json");
    // link/.. is real/, not the directory that holds the link.
    assert!(same_file(
        &via_link,
        &dir.path().join("real").join("new.json")
    ));
    assert!(!same_file(&via_link, &dir.path().join("new.json")));
    assert!(!via_link.exists());
}

#[cfg(unix)]
#[test]
fn a_file_that_others_can_read_is_refused_with_the_fix() {
    use std::os::unix::fs::PermissionsExt;
    let (store, _dir, path) = file_store();
    store.enrol("alice", Utc::now()).unwrap();
    for mode in [0o644, 0o640, 0o604, 0o660] {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        let Err(err) = store.list() else {
            panic!("an unsafe mode is refused");
        };
        let text = err.to_string();
        assert!(text.contains("chmod 600"), "{text}");
        assert!(text.contains(&path.display().to_string()), "{text}");
    }
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(store.list().unwrap().len(), 1);
}

// ── Ten wrong codes in 30 days lock an approver ─────────────────────────────

/// `n` wrong codes for `name` at time `at`; each is refused as wrong.
fn refuse(store: &ApproverStore, name: &str, secret: &str, at: u64, n: u32) {
    for _ in 0..n {
        assert_eq!(
            store.verify(name, &wrong_code_for(secret, at), at),
            Err(VerifyError::Invalid)
        );
    }
}

#[test]
fn a_right_code_does_not_reset_the_count() {
    let (store, _dir, _path) = file_store();
    let (secret, now) = enrolled(&store, "alice");
    refuse(&store, "alice", &secret, now, MAX_FAILED_CODES - 1);
    assert_eq!(store.verify("alice", &code_at(&secret, now), now), Ok(()));
    // Nine were counted before the right code: the next wrong one is the
    // tenth, whatever came between.
    let later = now + STEP_SECS;
    assert_eq!(
        store.verify("alice", &wrong_code_for(&secret, later), later),
        Err(VerifyError::JustLocked)
    );
    assert!(store.list_at(later).unwrap()[0].locked);
}

#[test]
fn ten_wrong_codes_lock_and_a_right_one_is_then_refused() {
    let (store, _dir, _path) = file_store();
    let (secret, now) = enrolled(&store, "alice");
    refuse(&store, "alice", &secret, now, MAX_FAILED_CODES - 1);
    // The tenth is the one that locks, and is told once.
    assert_eq!(
        store.verify("alice", &wrong_code_for(&secret, now), now),
        Err(VerifyError::JustLocked)
    );
    assert!(store.list_at(now).unwrap()[0].locked);
    // From now on nothing is accepted, the right code of any step included.
    for t in [now, now + STEP_SECS, now + 5 * STEP_SECS] {
        assert_eq!(
            store.verify("alice", &code_at(&secret, t), t),
            Err(VerifyError::Locked)
        );
    }
    // Others are not affected.
    let (other, _) = enrolled(&store, "bob");
    assert_eq!(store.verify("bob", &code_at(&other, now), now), Ok(()));
}

#[test]
fn a_wrong_code_counts_for_thirty_days_and_no_longer() {
    let (store, _dir, _path) = file_store();
    let (secret, now) = enrolled(&store, "alice");
    refuse(&store, "alice", &secret, now, MAX_FAILED_CODES - 1);
    // Exactly one window later the nine are out: this one is the first.
    let aged = now + FAILURE_WINDOW_SECS;
    refuse(&store, "alice", &secret, aged, 1);
    assert!(!store.list_at(aged).unwrap()[0].locked);
    // Eight more in the new window make nine, and one more locks.
    refuse(&store, "alice", &secret, aged, MAX_FAILED_CODES - 2);
    assert_eq!(
        store.verify("alice", &wrong_code_for(&secret, aged), aged),
        Err(VerifyError::JustLocked)
    );
}

#[test]
fn a_wrong_code_one_second_inside_the_window_still_counts() {
    let (store, _dir, _path) = file_store();
    let (secret, now) = enrolled(&store, "alice");
    refuse(&store, "alice", &secret, now, MAX_FAILED_CODES - 1);
    let edge = now + FAILURE_WINDOW_SECS - 1;
    assert_eq!(
        store.verify("alice", &wrong_code_for(&secret, edge), edge),
        Err(VerifyError::JustLocked)
    );
}

#[test]
fn a_lock_does_not_expire() {
    let (store, _dir, _path) = file_store();
    let (secret, now) = enrolled(&store, "alice");
    refuse(&store, "alice", &secret, now, MAX_FAILED_CODES - 1);
    assert_eq!(
        store.verify("alice", &wrong_code_for(&secret, now), now),
        Err(VerifyError::JustLocked)
    );
    for days in [31u64, 365, 3650] {
        let t = now + days * 24 * 60 * 60;
        assert_eq!(
            store.verify("alice", &code_at(&secret, t), t),
            Err(VerifyError::Locked)
        );
        assert!(store.list_at(t).unwrap()[0].locked);
    }
}

#[test]
fn at_most_ten_times_are_kept() {
    let (store, _dir, path) = file_store();
    let (secret, now) = enrolled(&store, "alice");
    refuse(&store, "alice", &secret, now, MAX_FAILED_CODES - 1);
    for _ in 0..6 {
        let _ = store.verify("alice", &wrong_code_for(&secret, now), now);
    }
    let text = std::fs::read_to_string(&path).unwrap();
    let file: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        file[0]["failed_at"].as_array().unwrap().len(),
        MAX_FAILED_CODES as usize
    );
    assert_eq!(file[0]["locked"], true);
}

#[test]
fn a_used_code_counts_as_a_wrong_one() {
    let (store, _dir, _path) = file_store();
    let (secret, now) = enrolled(&store, "alice");
    let code = code_at(&secret, now);
    assert_eq!(store.verify("alice", &code, now), Ok(()));
    for _ in 0..MAX_FAILED_CODES - 1 {
        assert_eq!(store.verify("alice", &code, now), Err(VerifyError::Replay));
    }
    assert_eq!(
        store.verify("alice", &code, now),
        Err(VerifyError::JustLocked)
    );
}

#[test]
fn the_count_and_the_lock_survive_a_reload_of_the_store() {
    let (store, _dir, path) = file_store();
    let (secret, now) = enrolled(&store, "alice");
    for _ in 0..MAX_FAILED_CODES {
        let _ = store.verify("alice", &wrong_code_for(&secret, now), now);
    }
    drop(store);
    let again = ApproverStore::new(Some(path.clone()));
    assert!(again.list_at(now).unwrap()[0].locked);
    assert_eq!(again.locked_names().unwrap(), vec!["alice".to_string()]);
    assert_eq!(
        again.verify("alice", &code_at(&secret, now), now),
        Err(VerifyError::Locked)
    );
    // A count short of the limit survives too.
    let (store, _dir2, path2) = file_store();
    let (secret, now) = enrolled(&store, "bob");
    refuse(&store, "bob", &secret, now, MAX_FAILED_CODES - 1);
    drop(store);
    let again = ApproverStore::new(Some(path2));
    assert_eq!(
        again.verify("bob", &wrong_code_for(&secret, now), now),
        Err(VerifyError::JustLocked)
    );
}

#[test]
fn unlock_clears_the_lock_and_the_history() {
    let (store, _dir, path) = file_store();
    let (secret, now) = enrolled(&store, "alice");
    for _ in 0..MAX_FAILED_CODES {
        let _ = store.verify("alice", &wrong_code_for(&secret, now), now);
    }
    assert!(store.list_at(now).unwrap()[0].locked);
    assert_eq!(store.unlock("alice").unwrap(), Some(true));
    assert!(!store.list_at(now).unwrap()[0].locked);
    assert!(store.locked_names().unwrap().is_empty());
    // The file holds no history: the full budget is back.
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(
        !text.contains("failed_at") && !text.contains("locked"),
        "{text}"
    );
    assert_eq!(store.verify("alice", &code_at(&secret, now), now), Ok(()));
    let later = now + STEP_SECS;
    refuse(&store, "alice", &secret, later, MAX_FAILED_CODES - 1);
    // Unlocking one that is not locked clears its count; an unknown name is
    // reported.
    assert_eq!(store.unlock("alice").unwrap(), Some(false));
    refuse(&store, "alice", &secret, later, MAX_FAILED_CODES - 1);
    assert_eq!(store.unlock("nobody").unwrap(), None);
    // Another approver is not touched.
    let (other, _) = enrolled(&store, "bob");
    refuse(&store, "bob", &other, now, 3);
    assert_eq!(store.unlock("alice").unwrap(), Some(false));
    refuse(&store, "bob", &other, now, MAX_FAILED_CODES - 4);
    assert_eq!(
        store.verify("bob", &wrong_code_for(&other, now), now),
        Err(VerifyError::JustLocked)
    );
}

#[test]
fn enrolling_again_also_clears_the_lock() {
    let (store, _dir, _path) = file_store();
    let (secret, now) = enrolled(&store, "alice");
    for _ in 0..MAX_FAILED_CODES {
        let _ = store.verify("alice", &wrong_code_for(&secret, now), now);
    }
    assert!(store.list_at(now).unwrap()[0].locked);
    assert!(store.remove("alice").unwrap());
    let fresh = store.enrol("alice", Utc::now()).unwrap();
    assert!(!store.list_at(now).unwrap()[0].locked);
    assert_eq!(
        store.verify("alice", &code_at(&fresh.secret, now), now),
        Ok(())
    );
    // The old secret is no use.
    assert!(store
        .verify("alice", &code_at(&secret, now + STEP_SECS), now + STEP_SECS)
        .is_err());
}

#[test]
fn a_file_without_failure_times_loads_and_nothing_is_written_for_none() {
    let (store, _dir, path) = file_store();
    write_private(
        &path,
        r#"[{"name":"alice","secret":"MZXW6YTBMZXW6YTB","created_at":"2026-01-01T00:00:00Z","last_step":5}]"#,
    );
    let list = store.list_at(1_700_000_000).unwrap();
    assert_eq!(list.len(), 1);
    assert!(!list[0].locked);
    // One wrong code is written down as a time.
    assert_eq!(
        store.verify("alice", "000000", 1_700_000_000),
        Err(VerifyError::Invalid)
    );
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("1700000000"), "{text}");
    assert!(!text.contains("failed_codes"), "{text}");
}

#[test]
fn a_legacy_failure_count_is_migrated_to_times_and_not_written_again() {
    const SECRET: &str = "MZXW6YTBMZXW6YTB";
    let now = 1_700_000_000 / STEP_SECS * STEP_SECS + 15;
    let legacy = |name: &str, n: u32| {
        format!(
            r#"[{{"name":"{name}","secret":"{SECRET}","created_at":"2026-01-01T00:00:00Z","failed_codes":{n}}}]"#
        )
    };
    // Nine counted, from the first check: the next wrong one locks.
    let (store, _dir, path) = file_store();
    write_private(&path, legacy("alice", 9));
    assert_eq!(
        store.verify("alice", &wrong_code_for(SECRET, now), now),
        Err(VerifyError::JustLocked)
    );
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(!text.contains("failed_codes"), "{text}");
    assert!(text.contains("\"locked\": true"), "{text}");

    // A legacy count at the limit is a lock, not a clean slate.
    let (store, _dir, path) = file_store();
    write_private(&path, legacy("bob", 10));
    assert!(store.list_at(now).unwrap()[0].locked);
    assert_eq!(
        store.verify("bob", &code_at(SECRET, now), now),
        Err(VerifyError::Locked)
    );

    // A small legacy count ages out like any failure.
    let (store, _dir, path) = file_store();
    write_private(&path, legacy("carol", 4));
    assert!(!store.list_at(now).unwrap()[0].locked);
    refuse(
        &store,
        "carol",
        SECRET,
        now + FAILURE_WINDOW_SECS,
        MAX_FAILED_CODES - 1,
    );
}

#[test]
fn a_legacy_count_survives_a_save_made_for_another_approver() {
    const SECRET: &str = "MZXW6YTBMZXW6YTB";
    let now = 1_700_000_000 / STEP_SECS * STEP_SECS + 15;
    let (store, _dir, path) = file_store();
    write_private(
        &path,
        format!(
            r#"[{{"name":"alice","secret":"{SECRET}","created_at":"2026-01-01T00:00:00Z","failed_codes":10}}]"#
        ),
    );
    // Enrolling another approver saves the whole list before alice is checked.
    store
        .enrol(
            "bob",
            chrono::DateTime::from_timestamp(now as i64, 0).unwrap(),
        )
        .unwrap();
    // Alice is still locked: her legacy count was kept, then migrated.
    let alice = store
        .list_at(now)
        .unwrap()
        .into_iter()
        .find(|a| a.name == "alice")
        .unwrap();
    assert!(alice.locked);
    assert_eq!(
        store.verify("alice", &code_at(SECRET, now), now),
        Err(VerifyError::Locked)
    );
}

#[test]
fn more_times_than_the_limit_in_a_file_load_as_a_lock() {
    let (store, _dir, path) = file_store();
    let times: Vec<u64> = (0..12).map(|i| 1_700_000_000 + i).collect();
    let json = serde_json::json!([{
        "name": "alice",
        "secret": "MZXW6YTBMZXW6YTB",
        "created_at": "2026-01-01T00:00:00Z",
        "failed_at": times,
    }]);
    write_private(&path, json.to_string());
    assert!(store.list_at(1_700_000_100).unwrap()[0].locked);
}

#[test]
fn an_approver_that_does_not_exist_leaves_no_trace() {
    let (store, _dir, path) = file_store();
    let _ = enrolled(&store, "alice");
    let before = std::fs::read_to_string(&path).unwrap();
    for _ in 0..MAX_FAILED_CODES + 2 {
        assert_eq!(
            store.verify("mallory", "000000", 1_700_000_000),
            Err(VerifyError::Invalid)
        );
    }
    assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
}

// ── Failures the store reports rather than hides ─────────────────────────────

/// A writer that refuses everything, like a closed pipe.
struct Refusing;

impl io::Write for Refusing {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::other("closed"))
    }
    fn flush(&mut self) -> io::Result<()> {
        Err(io::Error::other("closed"))
    }
}

#[test]
fn every_enrolment_refusal_has_its_own_message() {
    let all = [
        EnrolError::InvalidName,
        EnrolError::Exists,
        EnrolError::Full,
        EnrolError::Unavailable,
    ];
    let messages: std::collections::BTreeSet<_> = all.iter().map(EnrolError::message).collect();
    assert_eq!(messages.len(), all.len());
    assert!(EnrolError::Full.message().contains("as many approvers"));
    assert!(EnrolError::Unavailable.message().contains("approvers_file"));
}

#[test]
fn a_code_is_never_matched_against_a_secret_that_makes_no_codes() {
    // A stored secret is checked when the store is read, so this cannot be
    // reached through the store; the check must still refuse, not accept.
    assert_eq!(
        matching_step("not base32 !!", "123456", 1_700_000_000),
        None
    );
}

#[test]
fn a_store_path_that_names_no_file_is_refused() {
    let store = ApproverStore::new(Some(PathBuf::from("..")));
    let e = store.list().unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
}

#[test]
fn a_store_that_is_not_a_readable_file_is_an_error_naming_it_and_never_empty() {
    // A directory where the file should be: opening or reading it fails, and
    // the failure is not taken for "no approvers".
    let dir = tempfile::tempdir().unwrap();
    let e = read_private(dir.path(), "approver file").unwrap_err();
    assert_ne!(e.kind(), io::ErrorKind::NotFound);
    // On Unix the mode check of the directory refuses it first; elsewhere
    // reading it fails. Either way the error names the file.
    let path = dir.path().display().to_string();
    assert!(
        e.to_string()
            .starts_with(&format!("approver file {path}: ")),
        "{e}"
    );
    let store = ApproverStore::new(Some(dir.path().join("sub")));
    std::fs::create_dir(dir.path().join("sub")).unwrap();
    assert!(store.list().is_err());
    assert!(store.enrol("alice", Utc::now()).is_err());
}

#[test]
fn the_cli_says_so_when_the_link_cannot_be_written_and_when_the_store_cannot_be_updated() {
    let (store, dir, path) = file_store();
    let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();

    // The link goes nowhere: the approver exists, and the operator is told how to start again.
    let mut err = Vec::new();
    let code = run_cli_at(
        &args(&["add", "alice"]),
        Some(path.clone()),
        &mut Refusing,
        &mut err,
    );
    assert_eq!(code, 1);
    let err = String::from_utf8(err).unwrap();
    assert!(
        err.contains("was enrolled but its link could not be written"),
        "{err}"
    );
    assert!(!err.contains("secret="), "{err}");
    assert_eq!(store.count().unwrap(), 1);

    // A store that cannot be read: remove and unlock say so and change nothing.
    let broken = dir.path().join("broken.json");
    std::fs::create_dir(&broken).unwrap();
    for verb in ["remove", "unlock"] {
        let (code, out, err) = cli(&[verb, "alice"], Some(broken.clone()));
        assert_eq!(code, 1, "{verb}");
        assert!(out.is_empty());
        assert!(err.contains("cannot update the store"), "{verb}: {err}");
    }
}
