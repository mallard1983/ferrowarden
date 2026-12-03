use super::*;
use crate::approvers::{wrong_code_for, STEP_SECS};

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

/// A fresh random password: no literal secret in the sources.
fn random_password() -> String {
    let mut raw = [0u8; 16];
    getrandom::fill(&mut raw).unwrap();
    base32_encode(&raw)
}

/// The base32 secret in an `otpauth://` URI.
fn secret_of(uri: &str) -> String {
    let start = uri.find("secret=").expect("a secret") + "secret=".len();
    uri[start..].split('&').next().unwrap().to_string()
}

fn code_at(secret: &str, t: u64) -> String {
    crate::vault::totp::code(secret, t).unwrap().to_string()
}

/// A time in the middle of a step, far from both ends.
fn mid_step() -> u64 {
    1_700_000_000 / STEP_SECS * STEP_SECS + 15
}

/// Add an account whose secret is random, but whose codes at the steps
/// `now + k * STEP_SECS` (for each `k` in `offsets`) are all different. Six
/// digits repeat now and then, and a test that asserts "this step is accepted"
/// or "that step is refused" is wrong when two steps share a code. The secret
/// is made again until they differ, so the test never depends on luck.
fn add_with_distinct_codes(store: &LocalAccounts, name: &str, now: u64, offsets: &[i64]) -> String {
    loop {
        let secret = secret_of(&store.add(name, &random_password(), Utc::now()).unwrap().uri);
        let codes: Vec<String> = offsets
            .iter()
            .map(|k| {
                code_at(
                    &secret,
                    now.checked_add_signed(*k * STEP_SECS as i64).unwrap(),
                )
            })
            .collect();
        let mut unique = codes.clone();
        unique.sort();
        unique.dedup();
        if unique.len() == codes.len() {
            return secret;
        }
        assert!(store.remove(name).unwrap());
    }
}

fn file_store() -> (LocalAccounts, tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ui_accounts.json");
    (LocalAccounts::new(Some(path.clone())), dir, path)
}

// ── Paths ─────────────────────────────────────────────────────────────────────

#[test]
fn the_default_path_is_next_to_the_approver_store() {
    let keys = Path::new("/data/keys.json");
    assert_eq!(
        store_path(None, None, Some(keys)),
        Some(PathBuf::from("/data/ui_accounts.json"))
    );
    assert_eq!(
        store_path(None, Some(Path::new("/other/approvers.json")), Some(keys)),
        Some(PathBuf::from("/other/ui_accounts.json"))
    );
    assert_eq!(
        store_path(Some(Path::new("/x/a.json")), None, Some(keys)),
        Some(PathBuf::from("/x/a.json"))
    );
    assert_eq!(store_path(None, None, None), None);
}

// ── The store ─────────────────────────────────────────────────────────────────

#[test]
fn an_account_is_added_listed_and_removed() {
    let (store, _dir, _path) = file_store();
    assert!(store.list().unwrap().is_empty());
    let pw = random_password();
    let e = store.add("alice", &pw, Utc::now()).unwrap();
    assert!(e
        .uri
        .starts_with("otpauth://totp/Ferrowarden-UI:alice?secret="));
    assert!(e.uri.contains("algorithm=SHA1&digits=6&period=30"));
    let names: Vec<_> = store.list().unwrap().into_iter().map(|a| a.name).collect();
    assert_eq!(names, ["alice"]);
    assert_eq!(store.count().unwrap(), 1);
    assert!(store.remove("alice").unwrap());
    assert!(!store.remove("alice").unwrap());
    assert!(store.list().unwrap().is_empty());
}

#[test]
fn the_file_is_private_atomic_and_holds_a_hash_not_the_password() {
    let (store, dir, path) = file_store();
    let pw = random_password();
    store.add("alice", &pw, Utc::now()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("$argon2id$v=19$m=65536,t=3,p=1$"));
    assert!(!text.contains(&pw), "the password is not in the file");
    // No temporary file is left behind by the atomic write.
    let leftovers: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".tmp"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
    // A second store on the same file sees the account at once.
    let other = LocalAccounts::new(Some(path));
    assert_eq!(other.count().unwrap(), 1);
}

#[test]
fn names_and_passwords_are_checked_before_anything_is_stored() {
    let (store, _dir, _path) = file_store();
    let pw = random_password();
    for bad in ["", "a b", "a/b", "..", ".", "é", "a:b", &"x".repeat(65)] {
        assert_eq!(
            store.add(bad, &pw, Utc::now()).err(),
            Some(AddError::InvalidName),
            "{bad:?}"
        );
    }
    // Names are the sign-in usernames: '@' is allowed.
    store.add("a.b@c-d_e", &pw, Utc::now()).unwrap();
    // Empty, 11 and 5 characters: all below the 12-character minimum.
    let long = crate::test_values::random_secret();
    for short in [String::new(), long[..11].to_string(), long[..5].to_string()] {
        assert_eq!(
            store.add("bob", &short, Utc::now()).err(),
            Some(AddError::BadPassword)
        );
    }
    assert_eq!(
        store
            .add("bob", &"x".repeat(MAX_PASSWORD_BYTES + 1), Utc::now())
            .err(),
        Some(AddError::BadPassword)
    );
    assert_eq!(store.count().unwrap(), 1);
}

#[test]
fn a_name_exists_once_whatever_its_case() {
    let (store, _dir, _path) = file_store();
    let pw = random_password();
    store.add("alice", &pw, Utc::now()).unwrap();
    assert_eq!(
        store.add("alice", &pw, Utc::now()).err(),
        Some(AddError::Exists)
    );
    assert_eq!(
        store.add("ALICE", &pw, Utc::now()).err(),
        Some(AddError::Exists)
    );
}

#[test]
fn the_password_and_the_code_are_each_checked() {
    let (store, _dir, _path) = file_store();
    let pw = random_password();
    let e = store.add("alice", &pw, Utc::now()).unwrap();
    let secret = secret_of(&e.uri);
    assert!(store.check_password("alice", &pw).unwrap());
    assert!(!store.check_password("alice", &random_password()).unwrap());
    assert!(!store.check_password("nobody", &pw).unwrap());
    let empty = String::new();
    assert!(!store.check_password("alice", &empty).unwrap());

    let now = mid_step();
    assert_eq!(
        store.verify_code("alice", &wrong_code_for(&secret, now), now),
        Err(CodeError::Invalid)
    );
    assert_eq!(
        store.verify_code("alice", "12345", now),
        Err(CodeError::Invalid)
    );
    assert_eq!(
        store.verify_code("nobody", &code_at(&secret, now), now),
        Err(CodeError::Invalid)
    );
    assert_eq!(
        store.verify_code("alice", &code_at(&secret, now), now),
        Ok(())
    );
}

#[test]
fn a_code_is_good_once_and_the_step_is_kept_across_a_restart() {
    let (store, _dir, path) = file_store();
    let now = mid_step();
    let secret = add_with_distinct_codes(&store, "alice", now, &[-1, 0, 1]);
    let code = code_at(&secret, now);
    store.verify_code("alice", &code, now).unwrap();
    assert_eq!(
        store.verify_code("alice", &code, now),
        Err(CodeError::Replay)
    );
    // An older code is a replay too; a newer one is fine.
    assert_eq!(
        store.verify_code("alice", &code_at(&secret, now - STEP_SECS), now),
        Err(CodeError::Replay)
    );
    // A new store over the same file (a restart) still refuses it.
    let restarted = LocalAccounts::new(Some(path));
    assert_eq!(
        restarted.verify_code("alice", &code, now),
        Err(CodeError::Replay)
    );
    assert_eq!(
        restarted.verify_code("alice", &code_at(&secret, now + STEP_SECS), now),
        Ok(())
    );
}

#[test]
fn the_accepted_steps_are_the_one_before_this_one_and_the_next() {
    let (store, _dir, _path) = file_store();
    let now = mid_step();
    let secret = add_with_distinct_codes(&store, "a", now, &[-1, 0, 1, 2]);
    assert_eq!(
        store.verify_code("a", &code_at(&secret, now + 2 * STEP_SECS), now),
        Err(CodeError::Invalid)
    );
    assert_eq!(
        store.verify_code("a", &code_at(&secret, now - STEP_SECS), now),
        Ok(())
    );
}

#[test]
fn an_unreadable_or_foreign_file_is_an_error_never_an_empty_store() {
    let (store, _dir, path) = file_store();
    store.add("alice", &random_password(), Utc::now()).unwrap();
    let good = std::fs::read_to_string(&path).unwrap();

    for (what, text) in [
        ("garbage", "not json".to_string()),
        (
            "unknown field",
            good.replace("\"name\"", "\"extra\": 1, \"name\""),
        ),
        ("bad name", good.replace("\"alice\"", "\"a b\"")),
        (
            "weak parameters",
            good.replace("m=65536,t=3,p=1", "m=8,t=1,p=1"),
        ),
        (
            "huge parameters",
            good.replace("m=65536,t=3,p=1", "m=1048576,t=3,p=1"),
        ),
        ("not argon2id", good.replace("$argon2id$", "$argon2i$")),
    ] {
        write_private(&path, text);
        let fresh = LocalAccounts::new(Some(path.clone()));
        assert!(fresh.check().is_err(), "{what}");
        assert!(fresh.list().is_err(), "{what}");
        assert!(
            fresh.check_password("alice", &random_password()).is_err(),
            "{what}"
        );
    }
    // Two entries of one name.
    let one: Vec<serde_json::Value> = serde_json::from_str(&good).unwrap();
    let two = serde_json::to_string(&[one[0].clone(), one[0].clone()]).unwrap();
    write_private(&path, two);
    assert!(LocalAccounts::new(Some(path)).check().is_err());
}

#[test]
fn the_store_is_full_at_its_limit() {
    let store = LocalAccounts::new(None);
    let pw = random_password();
    // Fill the in-memory list directly: hashing 32 passwords would take long.
    {
        let hash = hash_password(&pw).unwrap();
        let mut mem = store.memory.lock().unwrap();
        for i in 0..MAX_ACCOUNTS {
            mem.push(StoredAccount {
                name: format!("user{i}"),
                password_hash: hash.clone(),
                secret: Zeroizing::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string()),
                created_at: Utc::now(),
                last_step: None,
            });
        }
    }
    assert_eq!(
        store.add("one-more", &pw, Utc::now()).err(),
        Some(AddError::Full)
    );
}

#[test]
fn nothing_secret_shows_in_debug_output() {
    let store = LocalAccounts::new(None);
    let pw = random_password();
    let e = store.add("alice", &pw, Utc::now()).unwrap();
    let secret = secret_of(&e.uri);
    let mem = store.memory.lock().unwrap();
    let shown = format!("{:?} {:?}", mem[0], store);
    assert!(!shown.contains(&secret));
    assert!(!shown.contains("argon2id"));
    assert!(shown.contains("<redacted>"));
}

#[test]
fn the_dummy_hash_is_a_valid_hash_with_our_parameters() {
    assert!(hash_is_ours(dummy_hash()));
    assert!(!password_matches(&random_password(), dummy_hash()));
}

// ── The command line ──────────────────────────────────────────────────────────

struct Run {
    code: i32,
    out: String,
    err: String,
}

fn run(args: &[&str], path: Option<PathBuf>, enabled: bool, stdin: &str) -> Run {
    let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let mut input = std::io::Cursor::new(stdin.as_bytes().to_vec());
    let code = run_cli_at(&args, path, enabled, &mut input, &mut out, &mut err);
    Run {
        code,
        out: String::from_utf8(out).unwrap(),
        err: String::from_utf8(err).unwrap(),
    }
}

#[test]
fn the_cli_adds_lists_and_removes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ui_accounts.json");
    let pw = random_password();
    let added = run(
        &["add", "alice"],
        Some(path.clone()),
        true,
        &format!("{pw}\n"),
    );
    assert_eq!(added.code, 0, "{}", added.err);
    // The URI alone on stdout; the instructions on stderr; no password.
    assert_eq!(added.out.lines().count(), 1);
    assert!(added
        .out
        .starts_with("otpauth://totp/Ferrowarden-UI:alice?secret="));
    assert!(added.err.contains("Added alice"));
    assert!(!added.out.contains(&pw) && !added.err.contains(&pw));
    assert!(!added.err.contains("local accounts are off"));

    let listed = run(&["list"], Some(path.clone()), true, "");
    assert_eq!(listed.code, 0);
    assert!(listed.out.starts_with("alice\t"));
    assert!(!listed.out.contains("secret") && !listed.out.contains("argon2"));

    let dup = run(
        &["add", "alice"],
        Some(path.clone()),
        true,
        &format!("{pw}\n"),
    );
    assert_eq!(dup.code, 1);
    assert!(dup.err.contains("exists already") && dup.out.is_empty());

    let gone = run(&["remove", "alice"], Some(path.clone()), true, "");
    assert_eq!(gone.code, 0);
    assert!(gone.err.contains("Removed alice"));
    let again = run(&["remove", "alice"], Some(path), true, "");
    assert_eq!(again.code, 1);
    assert!(again.err.contains("there is no account alice"));
}

#[test]
fn the_cli_takes_the_password_from_stdin_only_and_trims_only_the_newline() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ui_accounts.json");
    let pw = format!(" {} ", random_password());
    // Surrounding spaces belong to the password; CRLF and LF are removed.
    for ending in ["\n", "\r\n", ""] {
        let name = format!("u{}", ending.len());
        let r = run(
            &["add", &name],
            Some(path.clone()),
            true,
            &format!("{pw}{ending}"),
        );
        assert_eq!(r.code, 0, "{}", r.err);
        let store = LocalAccounts::new(Some(path.clone()));
        assert!(store.check_password(&name, &pw).unwrap(), "{ending:?}");
    }
    // A password as an argument is not an option.
    let r = run(
        &["add", "bob", &random_password()],
        Some(path.clone()),
        true,
        "",
    );
    assert_eq!(r.code, 2);
    assert!(r.err.contains("usage"));
    // Only the first line is the password.
    let r = run(
        &["add", "carol"],
        Some(path.clone()),
        true,
        &format!("{pw}\nsecond line\n"),
    );
    assert_eq!(r.code, 0);
    assert!(LocalAccounts::new(Some(path))
        .check_password("carol", &pw)
        .unwrap());
}

#[test]
fn the_cli_refuses_a_short_or_missing_password_and_a_bad_name() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ui_accounts.json");
    for input in ["", "\n", "short\n", "elevenchars\n"] {
        let r = run(&["add", "alice"], Some(path.clone()), true, input);
        assert_eq!(r.code, 1, "{input:?}");
        assert!(r.err.contains("at least 12 characters"), "{}", r.err);
        assert!(r.out.is_empty());
    }
    let r = run(
        &["add", "a b"],
        Some(path.clone()),
        true,
        &format!("{}\n", random_password()),
    );
    assert_eq!(r.code, 1);
    assert!(r.err.contains("account name"));
    assert!(!path.exists() || LocalAccounts::new(Some(path)).count().unwrap() == 0);
}

#[test]
fn the_cli_says_when_local_accounts_are_off_and_still_manages_the_store() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ui_accounts.json");
    let r = run(
        &["add", "alice"],
        Some(path.clone()),
        false,
        &format!("{}\n", random_password()),
    );
    assert_eq!(r.code, 0);
    assert!(r.err.contains("local accounts are off"));
    assert!(r.out.starts_with("otpauth://"));
    let l = run(&["list"], Some(path), false, "");
    assert_eq!(l.code, 0);
    assert!(l.err.contains("local accounts are off"));
}

#[test]
fn the_cli_needs_a_store_and_a_known_command() {
    let r = run(&["list"], None, true, "");
    assert_eq!(r.code, 1);
    assert!(r.err.contains("no account store"));
    let dir = tempfile::tempdir().unwrap();
    let path = Some(dir.path().join("a.json"));
    for args in [&["bogus"][..], &[], &["add"], &["remove"], &["list", "x"]] {
        let r = run(args, path.clone(), true, "");
        assert_eq!(r.code, 2, "{args:?}");
        assert!(r.err.contains("usage"));
    }
}

#[test]
fn a_password_stream_without_a_newline_is_bounded() {
    let mut huge = std::io::Cursor::new(vec![b'x'; 1_000_000]);
    let read = read_password(&mut huge).unwrap();
    assert!(read.len() <= MAX_PASSWORD_BYTES + 2);
    // ... and so is refused as a password.
    let store = LocalAccounts::new(None);
    assert_eq!(
        store.add("alice", &read, Utc::now()).err(),
        Some(AddError::BadPassword)
    );
}

#[cfg(unix)]
#[test]
fn a_file_that_others_can_read_is_refused_with_the_fix() {
    use std::os::unix::fs::PermissionsExt;
    let (store, _dir, path) = file_store();
    store.add("alice", &random_password(), Utc::now()).unwrap();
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

// ── Paths and messages not met above ──────────────────────────────────────────

#[test]
fn a_store_next_to_a_bare_approver_file_name_lands_in_the_current_directory() {
    assert_eq!(
        store_path(None, Some(Path::new("approvers.json")), None),
        Some(Path::new(".").join(DEFAULT_FILE_NAME))
    );
}

#[test]
fn every_add_error_has_its_own_message() {
    let all = [
        AddError::InvalidName,
        AddError::BadPassword,
        AddError::Exists,
        AddError::Full,
        AddError::Unavailable,
    ];
    let mut seen: Vec<&str> = all.iter().map(AddError::message).collect();
    assert!(seen.iter().all(|m| !m.is_empty()));
    seen.sort_unstable();
    seen.dedup();
    assert_eq!(seen.len(), all.len());
}

#[test]
fn a_hash_that_is_not_a_hash_matches_nothing_and_is_not_ours() {
    assert!(!password_matches(&random_password(), "not a hash"));
    assert!(!hash_is_ours("not a hash"));
}

#[test]
fn a_store_path_without_a_file_name_is_unavailable_and_nothing_is_accepted() {
    // `..` has no file name to lock beside.
    let store = LocalAccounts::new(Some(PathBuf::from("..")));
    assert_eq!(
        store.add("alice", &random_password(), Utc::now()).err(),
        Some(AddError::Unavailable)
    );
    assert!(store.check_password("alice", &random_password()).is_err());
    assert_eq!(
        store.verify_code("alice", "123456", mid_step()).err(),
        Some(CodeError::Unavailable)
    );
}

#[test]
fn a_store_file_in_the_current_directory_works_without_a_parent() {
    // A bare file name has an empty parent: no directory is created. A name
    // of this test's own, removed afterwards with its lock file.
    let name = format!("fw-test-accounts-{}.json", random_password());
    let store = LocalAccounts::new(Some(PathBuf::from(&name)));
    let added = store.add("alice", &random_password(), Utc::now());
    let listed = store.list();
    let _ = std::fs::remove_file(&name);
    let _ = std::fs::remove_file(format!("{name}.lock"));
    assert!(added.is_ok());
    assert_eq!(listed.unwrap().len(), 1);
}

#[test]
fn a_file_with_too_many_accounts_or_a_bad_secret_is_an_error() {
    let (store, _dir, path) = file_store();
    store.add("alice", &random_password(), Utc::now()).unwrap();
    let good = std::fs::read_to_string(&path).unwrap();
    let one: Vec<serde_json::Value> = serde_json::from_str(&good).unwrap();

    let many: Vec<serde_json::Value> = (0..=MAX_ACCOUNTS)
        .map(|i| {
            let mut e = one[0].clone();
            e["name"] = format!("user{i}").into();
            e
        })
        .collect();
    write_private(&path, serde_json::to_string(&many).unwrap());
    let err = LocalAccounts::new(Some(path.clone())).check().unwrap_err();
    assert!(err.to_string().contains("more accounts"), "{err}");

    let mut bad = one[0].clone();
    bad["secret"] = "!!!".into();
    write_private(&path, serde_json::to_string(&[bad]).unwrap());
    let err = LocalAccounts::new(Some(path)).check().unwrap_err();
    assert!(err.to_string().contains("invalid secret"), "{err}");
}

// ── The command line when its streams or the store fail ───────────────────────

/// A writer that refuses everything.
struct Refusing;

impl io::Write for Refusing {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::other("refused"))
    }
    fn flush(&mut self) -> io::Result<()> {
        Err(io::Error::other("refused"))
    }
}

#[test]
fn the_cli_reports_a_password_that_is_not_utf8() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ui_accounts.json");
    let args = vec!["add".to_string(), "alice".to_string()];
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let mut input = std::io::Cursor::new(vec![0xff, 0xfe, b'\n']);
    let code = run_cli_at(
        &args,
        Some(path.clone()),
        true,
        &mut input,
        &mut out,
        &mut err,
    );
    assert_eq!(code, 1);
    assert!(String::from_utf8(err)
        .unwrap()
        .contains("cannot read the password from standard input"));
    assert!(!path.exists(), "nothing was stored");
}

#[test]
fn the_cli_says_when_the_link_could_not_be_shown_and_the_account_stays() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ui_accounts.json");
    let args = vec!["add".to_string(), "alice".to_string()];
    let mut err = Vec::new();
    let mut input = std::io::Cursor::new(format!("{}\n", random_password()).into_bytes());
    let code = run_cli_at(
        &args,
        Some(path.clone()),
        true,
        &mut input,
        &mut Refusing,
        &mut err,
    );
    assert_eq!(code, 1);
    let text = String::from_utf8(err).unwrap();
    assert!(
        text.contains("was added but its link could not be written"),
        "{text}"
    );
    assert!(text.contains("ui-account remove alice"), "{text}");
    // The account is there, as the message says.
    assert_eq!(LocalAccounts::new(Some(path)).list().unwrap().len(), 1);
}

#[test]
fn the_cli_reports_a_store_it_cannot_read() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ui_accounts.json");
    write_private(&path, "not json");
    let list = run(&["list"], Some(path.clone()), true, "");
    assert_eq!(list.code, 1);
    assert!(list.err.contains("cannot read the store"), "{}", list.err);
    let remove = run(&["remove", "alice"], Some(path), true, "");
    assert_eq!(remove.code, 1);
    assert!(
        remove.err.contains("cannot update the store"),
        "{}",
        remove.err
    );
}
