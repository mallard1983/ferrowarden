use super::*;

fn dir() -> PathBuf {
    let d = std::env::temp_dir().join(format!("fw-written-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn record(path: &str, target: &str, credentials: &[&str]) -> WrittenRecord {
    WrittenRecord {
        path: path.to_string(),
        target: target.to_string(),
        credentials: credentials.iter().map(|c| (*c).to_string()).collect(),
        at: Utc::now(),
    }
}

#[test]
fn the_default_place_is_beside_the_key_file_and_a_setting_wins() {
    assert_eq!(
        store_path(None, Some(Path::new("/data/agent_keys.json"))),
        Some(PathBuf::from("/data/ssh_written.json"))
    );
    assert_eq!(
        store_path(
            Some(Path::new("/x/w.json")),
            Some(Path::new("/data/k.json"))
        ),
        Some(PathBuf::from("/x/w.json"))
    );
    assert_eq!(store_path(None, None), None);
}

#[test]
fn a_recorded_path_is_listed_for_its_host_only() {
    let store = WrittenStore::new(None);
    assert_eq!(store.paths_of("h1").unwrap(), Vec::<String>::new());
    assert_eq!(
        store.record("h1", &record("/srv/a", "t", &["x"])).unwrap(),
        Recorded::New
    );
    store.record("h2", &record("/srv/b", "t", &["y"])).unwrap();
    assert_eq!(store.paths_of("h1").unwrap(), ["/srv/a"]);
    assert_eq!(store.paths_of("h2").unwrap(), ["/srv/b"]);
    assert!(store.paths_of("h3").unwrap().is_empty());
}

#[test]
fn a_path_written_again_keeps_the_names_of_every_write_and_the_latest_target() {
    let store = WrittenStore::new(None);
    store
        .record("h", &record("/srv/a", "first", &["b", "a"]))
        .unwrap();
    assert_eq!(
        store
            .record("h", &record("/srv/a", "second", &["c", "a"]))
            .unwrap(),
        Recorded::Again
    );
    let records = store.records_of("h").unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].target, "second");
    assert_eq!(records[0].credentials, ["a", "b", "c"]);
}

#[test]
fn a_host_holds_so_many_paths_and_a_known_path_is_always_welcome() {
    let store = WrittenStore::new(None);
    for i in 0..MAX_WRITTEN_PER_HOST {
        store
            .record("h", &record(&format!("/srv/f{i}"), "t", &[]))
            .unwrap();
    }
    assert_eq!(
        store.check_room("h", "/srv/new", &[]),
        Err(WrittenError::Full)
    );
    assert_eq!(
        store.record("h", &record("/srv/new", "t", &[])),
        Err(WrittenError::Full)
    );
    assert_eq!(store.paths_of("h").unwrap().len(), MAX_WRITTEN_PER_HOST);
    assert_eq!(store.check_room("h", "/srv/f3", &[]), Ok(()));
    assert_eq!(
        store.record("h", &record("/srv/f3", "t", &["z"])).unwrap(),
        Recorded::Again
    );
    // Another host has its own room.
    assert_eq!(store.check_room("other", "/srv/new", &[]), Ok(()));
}

#[test]
fn the_file_keeps_records_across_stores_and_holds_no_value() {
    let d = dir();
    let path = d.join("nested").join(DEFAULT_FILE_NAME);
    let store = WrittenStore::new(Some(path.clone()));
    // Nothing is made by looking.
    assert!(store.paths_of("h").unwrap().is_empty());
    assert!(!path.exists());
    store
        .record("h", &record("/srv/a/.env", "t", &["db_password"]))
        .unwrap();
    let again = WrittenStore::new(Some(path.clone()));
    assert_eq!(again.paths_of("h").unwrap(), ["/srv/a/.env"]);
    assert!(again.check().is_ok());
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("db_password") && text.contains("/srv/a/.env"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn a_file_that_cannot_be_trusted_is_an_error_and_never_an_empty_list() {
    let d = dir();
    let path = d.join(DEFAULT_FILE_NAME);
    let store = WrittenStore::new(Some(path.clone()));
    let write = |text: &str| {
        std::fs::write(&path, text).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    };
    write("not json");
    assert!(matches!(
        store.paths_of("h"),
        Err(WrittenError::Unavailable(_))
    ));
    assert!(store.check().is_err());
    // An unknown member is refused, as in every store.
    write(
        r#"[{"host":"h","path":"/a/b","target":"t","credentials":[],"at":"2026-01-01T00:00:00Z","extra":1}]"#,
    );
    assert!(store.check().is_err());
    // A path that could not be sent to the host as a protected path.
    write(
        r#"[{"host":"h","path":"relative","target":"t","credentials":[],"at":"2026-01-01T00:00:00Z"}]"#,
    );
    assert!(store.check().is_err());
    write(
        r#"[{"host":"h","path":"/a/b","target":"t","credentials":[],"at":"2026-01-01T00:00:00Z"}]"#,
    );
    assert_eq!(store.paths_of("h").unwrap(), ["/a/b"]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(store.check().is_err());
    }
    std::fs::remove_dir_all(&d).unwrap();
}

#[tokio::test]
async fn a_call_runs_on_a_blocking_thread() {
    let store = Arc::new(WrittenStore::new(None));
    store.record("h", &record("/srv/a", "t", &[])).unwrap();
    let paths = store.blocking(|s| s.paths_of("h")).await.unwrap();
    assert_eq!(paths, ["/srv/a"]);
}

/// A save whose directory cannot be synced is in effect but not confirmed on
/// disk: the record is not counted as made, so the write does not go on. The
/// record stays, and a retry saves and syncs it again.
#[cfg(unix)]
#[test]
fn a_record_that_is_not_confirmed_on_disk_is_unavailable_and_kept_for_a_retry() {
    use std::os::unix::fs::PermissionsExt;
    let _serial = crate::durability::test_lock();
    let root = dir();
    let place = root.join("w");
    std::fs::create_dir(&place).unwrap();
    let file = place.join("written.json");
    let store = WrittenStore::new(Some(file.clone()));
    store.record("h", &record("/srv/first", "t", &[])).unwrap();
    std::fs::set_permissions(&place, std::fs::Permissions::from_mode(0o300)).unwrap();
    // Root, or a process with CAP_DAC_OVERRIDE, opens and syncs the directory
    // anyway: then no save is uncertain, and there is nothing to test.
    if std::fs::File::open(&place).is_ok() {
        std::fs::set_permissions(&place, std::fs::Permissions::from_mode(0o700)).unwrap();
        return;
    }
    let first = store.record("h", &record("/srv/second", "t", &[]));
    // The directory can be written but not opened: the lock file and the
    // saved file were made before it was closed to this process, so reading
    // is not possible either; restore the mode to look.
    std::fs::set_permissions(&place, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        matches!(first, Err(WrittenError::Unavailable(_))),
        "an unconfirmed save is not a made record"
    );
    // In effect on disk: the path is protected.
    assert!(store
        .paths_of("h")
        .unwrap()
        .contains(&"/srv/second".to_string()));
    // A retry saves and syncs it again, and is confirmed.
    assert_eq!(
        store.record("h", &record("/srv/second", "t", &[])).unwrap(),
        Recorded::Again
    );
}

/// The start's check reads the file under its lock and syncs its directory.
#[test]
fn the_check_passes_for_a_good_file_and_stops_for_one_that_cannot_be_read() {
    let root = dir();
    let file = root.join("written.json");
    let store = WrittenStore::new(Some(file.clone()));
    assert!(store.check().is_ok(), "no file is a fresh start");
    store.record("h", &record("/srv/a", "t", &[])).unwrap();
    assert!(store.check().is_ok());
    std::fs::write(&file, b"not json").unwrap();
    assert!(store.check().is_err());
}

#[test]
fn a_full_store_is_found_before_anybody_is_asked_and_a_known_path_still_has_room() {
    let at = Utc::now();
    let list: Vec<Stored> = (0..MAX_RECORDS)
        .map(|i| Stored {
            host: format!("h{}", i % 1000),
            path: format!("/srv/f{i}"),
            target: "t".to_string(),
            credentials: Vec::new(),
            at,
        })
        .collect();
    assert_eq!(
        room(&list, "new-host", "/srv/x", &[]),
        Err(WrittenError::StoreFull)
    );
    assert_eq!(room(&list, "h7", "/srv/f7", &[]), Ok(()));
}

#[test]
fn a_record_never_drops_a_credential_name_and_one_too_many_is_refused() {
    let store = WrittenStore::new(None);
    let names: Vec<String> = (0..MAX_CREDENTIALS).map(|i| format!("c{i:03}")).collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    store.record("h", &record("/srv/a", "t", &refs)).unwrap();
    // The same names again fit; one more does not, before or at the record.
    assert_eq!(store.check_room("h", "/srv/a", &names), Ok(()));
    let more = vec!["extra".to_string()];
    assert_eq!(
        store.check_room("h", "/srv/a", &more),
        Err(WrittenError::TooManyCredentials)
    );
    assert_eq!(
        store.record("h", &record("/srv/a", "t", &["extra"])),
        Err(WrittenError::TooManyCredentials)
    );
    assert_eq!(store.labels_of("h").unwrap().len(), MAX_CREDENTIALS);
    // A new path with too many names is refused too.
    let mut many = names.clone();
    many.push("extra".to_string());
    assert_eq!(
        store.check_room("h", "/srv/b", &many),
        Err(WrittenError::TooManyCredentials)
    );
}
