use super::*;
use std::fs;

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "fw-install-key-{name}-{}",
        uuid::Uuid::new_v4().simple()
    ));
    fs::create_dir_all(&d).unwrap();
    d
}

fn key_of(opened: Opened) -> Box<InstallKey> {
    match opened {
        Opened::Key(key) => key,
        Opened::Unavailable(_) => panic!("a key was expected"),
    }
}

#[test]
fn the_default_place_is_beside_the_key_file_and_a_setting_wins() {
    let keys = Path::new("/data/agent_keys.json");
    assert_eq!(
        store_path(None, Some(keys)),
        Some(PathBuf::from("/data/install_key.pk8"))
    );
    assert_eq!(
        store_path(Some(Path::new("/run/secrets/k")), Some(keys)),
        Some(PathBuf::from("/run/secrets/k"))
    );
    assert_eq!(store_path(None, None), None);
    // A bare file name has the current directory as its directory.
    assert_eq!(
        store_path(None, Some(Path::new("keys.json"))),
        Some(PathBuf::from("./install_key.pk8"))
    );
}

#[test]
fn a_missing_file_is_made_and_the_same_key_is_loaded_next_time() {
    let d = dir("make");
    let path = d.join("nested").join(DEFAULT_FILE_NAME);
    let first = key_of(open(&path, Origin::Own).unwrap());
    assert_eq!(first.public_raw().len(), PUBLIC_KEY_LEN);
    let second = key_of(open(&path, Origin::Own).unwrap());
    assert_eq!(first.public_raw(), second.public_raw());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    // No temporary file is left beside it.
    let names: Vec<_> = fs::read_dir(path.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names.len(), 1);
    fs::remove_dir_all(&d).unwrap();
}

#[test]
fn a_key_signs_tickets_that_its_public_half_verifies() {
    let d = dir("sign");
    let path = d.join(DEFAULT_FILE_NAME);
    let key = key_of(open(&path, Origin::Own).unwrap());
    let t = ticket::Ticket {
        target: "host".to_string(),
        path: "/srv/x".to_string(),
        group: None,
        sha384: [7; 48],
        size: 3,
        ticket_id: [1; 16],
        not_before: 1000,
        expires: 1300,
        approval_id: "a".to_string(),
    };
    let bytes = t.encode_signed(key.pair());
    let read = ticket::Ticket::verify(&bytes, key.public_raw(), 1100).unwrap();
    assert_eq!(read, t);
    fs::remove_dir_all(&d).unwrap();
}

#[test]
fn the_public_key_is_given_in_base64_and_by_its_hash() {
    let (key, _der) = InstallKey::generate().unwrap();
    let raw = STANDARD.decode(key.public_base64()).unwrap();
    assert_eq!(raw, key.public_raw());
    assert_eq!(key.public_sha256_hex().len(), 64);
    assert!(key
        .public_sha256_hex()
        .bytes()
        .all(|b| b.is_ascii_hexdigit()));
}

#[test]
fn a_file_that_is_not_a_key_stops_the_start() {
    let d = dir("junk");
    let path = d.join(DEFAULT_FILE_NAME);
    fs::write(&path, b"not a key").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let err = open(&path, Origin::Own).unwrap_err();
    assert!(err.contains("not a PKCS#8 ML-DSA-87 private key"), "{err}");
    assert!(!err.contains("not a key"), "the file's text is not echoed");
    fs::remove_dir_all(&d).unwrap();
}

#[test]
fn a_file_that_is_too_long_or_not_a_regular_file_stops_the_start() {
    let d = dir("shape");
    let big = d.join("big");
    fs::write(&big, vec![0u8; MAX_FILE_BYTES as usize + 1]).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&big, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let err = open(&big, Origin::Own).unwrap_err();
    assert!(err.contains("longer than any ML-DSA-87 key"), "{err}");
    // A directory where the file should be.
    let sub = d.join("dir");
    fs::create_dir(&sub).unwrap();
    assert!(open(&sub, Origin::Own).is_err());
    fs::remove_dir_all(&d).unwrap();
}

#[cfg(unix)]
#[test]
fn modes_are_refused_by_whose_file_it_is() {
    use std::os::unix::fs::PermissionsExt;
    let d = dir("mode");
    let path = d.join(DEFAULT_FILE_NAME);
    key_of(open(&path, Origin::Own).unwrap());
    let set = |mode| fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
    // Made by Ferrowarden: no access for group or others.
    set(0o640);
    assert!(open(&path, Origin::Own).is_err());
    set(0o604);
    assert!(open(&path, Origin::Own).is_err());
    // Mounted by the operator: readable by others is what a file secret is,
    // but never writable by them.
    set(0o644);
    key_of(open(&path, Origin::Named).unwrap());
    set(0o444);
    key_of(open(&path, Origin::Named).unwrap());
    set(0o664);
    assert!(open(&path, Origin::Named).is_err());
    set(0o602);
    assert!(open(&path, Origin::Named).is_err());
    set(0o600);
    key_of(open(&path, Origin::Own).unwrap());
    fs::remove_dir_all(&d).unwrap();
}

#[test]
fn a_key_that_cannot_be_made_is_not_a_failed_start() {
    let d = dir("ro");
    // The directory's place is a file, so nothing can be made below it.
    let blocker = d.join("blocker");
    fs::write(&blocker, b"x").unwrap();
    let path = blocker.join(DEFAULT_FILE_NAME);
    match open(&path, Origin::Own).unwrap() {
        Opened::Unavailable(why) => {
            assert!(why.contains("write-file is unavailable"), "{why}");
        }
        Opened::Key(_) => panic!("no key could have been made there"),
    }
    fs::remove_dir_all(&d).unwrap();
}

#[test]
fn the_command_that_prints_the_key_never_makes_one() {
    let d = dir("existing");
    let path = d.join(DEFAULT_FILE_NAME);
    let err = open_existing(&path, Origin::Own).unwrap_err();
    assert!(err.contains("there is no key yet"), "{err}");
    assert!(!path.exists());
    let made = key_of(open(&path, Origin::Own).unwrap());
    let read = open_existing(&path, Origin::Own).unwrap();
    assert_eq!(made.public_raw(), read.public_raw());
    fs::remove_dir_all(&d).unwrap();
}

#[test]
fn the_debug_text_of_a_key_shows_nothing_of_it() {
    let (key, _der) = InstallKey::generate().unwrap();
    assert_eq!(format!("{key:?}"), "InstallKey(ML-DSA-87)");
}

// Reads the key pair of the test stack (`secrets-test/test_install_key`, made
// by Node's crypto: docker/gen-install-key.js) and checks that aws-lc-rs reads
// it, and that it is the pair whose public half the stack's ssh-target holds
// (`test_install_key.pub`). Skipped where the files are not (a checkout that
// never ran scripts/dev-setup.*). Prints nothing of either file.
#[test]
fn the_test_stacks_node_made_key_is_read_and_matches_its_public_half() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("secrets-test");
    let (private, public) = (
        root.join("test_install_key"),
        root.join("test_install_key.pub"),
    );
    let (Ok(der), Ok(public)) = (fs::read(&private), fs::read(&public)) else {
        return;
    };
    let key = InstallKey::from_pkcs8(&der).expect("aws-lc-rs reads the Node-made key");
    assert_eq!(key.public_raw(), public.as_slice());
}

/// A key Ferrowarden may have made is one it owns in a directory it can
/// write; the same owner's key in a directory it cannot write (a mounted
/// secret) is not, so a failed sync does not make that one unavailable.
#[cfg(unix)]
#[test]
fn a_key_in_a_directory_ferrowarden_cannot_write_is_not_one_it_made() {
    use std::os::unix::fs::PermissionsExt;
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        return; // root writes any directory
    }
    let d = dir("mounted");
    let file = d.join("install_key.pk8");
    fs::write(&file, b"x").unwrap();
    assert!(made_by_us(&file));
    fs::set_permissions(&d, fs::Permissions::from_mode(0o555)).unwrap();
    let made = made_by_us(&file);
    fs::set_permissions(&d, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(!made);
}
