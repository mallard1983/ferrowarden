use super::*;
use tempfile::tempdir;

#[test]
fn hash_is_deterministic() {
    assert_eq!(hash_token("abc"), hash_token("abc"));
}

#[test]
fn hash_differs_for_different_inputs() {
    assert_ne!(hash_token("abc"), hash_token("xyz"));
}

#[test]
fn hash_matches_known_sha384_vectors() {
    // FIPS 180-4 test vectors. Agent key files store this exact tagged
    // lowercase hex form, so a dependency upgrade that changed it would
    // invalidate every persisted agent key.
    assert_eq!(
        hash_token(""),
        "sha384:38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b"
    );
    assert_eq!(
        hash_token("abc"),
        "sha384:cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
    );
}

#[test]
fn the_legacy_hash_is_the_sha256_that_release_0_3_wrote() {
    // FIPS 180-2: what a 0.3.x key file holds, bare, for the token "abc".
    assert_eq!(
        legacy_hash_token("abc"),
        "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert!(is_legacy_hash(&legacy_hash_token("abc")));
    assert!(!is_legacy_hash(&hash_token("abc")));
}

#[test]
fn a_key_file_written_by_release_0_3_loads_and_is_saved_tagged() {
    // The exact shape 0.3.x wrote: a bare 64-digit SHA-256 hex.
    let dir = tempdir().unwrap();
    let path = dir.path().join("keys.json");
    let bare = legacy_hash_token("old-token")
        .strip_prefix("sha256:")
        .unwrap()
        .to_string();
    std::fs::write(
        &path,
        format!(
            r#"[{{"id":"i","name":"n","token_hash":"{bare}","created_at":"2024-01-01T00:00:00Z","credentials":["a_*"],"methods":["GET"]}}]"#
        ),
    )
    .unwrap();
    let keys = load(&path).unwrap();
    assert_eq!(keys[0].token_hash, legacy_hash_token("old-token"));
    // The next save writes it tagged, and it loads the same again.
    let _ = save(&path, &keys).unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    let tagged_line = format!("\"token_hash\": \"sha256:{bare}\"");
    assert!(text.contains(&tagged_line), "{text}");
    assert_eq!(load(&path).unwrap()[0].token_hash, keys[0].token_hash);
    // With the tag taken off (what `keys untag-sha256` writes), the entry is
    // exactly what 0.3.x wrote, and this release reads it as the same key.
    let untagged = text.replace(&tagged_line, &format!("\"token_hash\": \"{bare}\""));
    std::fs::write(&path, untagged).unwrap();
    assert_eq!(load(&path).unwrap()[0].token_hash, keys[0].token_hash);
}

#[test]
fn a_token_hash_ferrowarden_did_not_write_fails_startup_naming_the_entry() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("keys.json");
    let sha384 = hash_token("t");
    let upper = sha384.to_uppercase();
    let bare_384 = sha384.strip_prefix("sha384:").unwrap().to_string();
    for bad in ["h", "", "md5:abc", upper.as_str(), bare_384.as_str()] {
        std::fs::write(
            &path,
            format!(
                r#"[{{"id":"the-id","name":"the-name","token_hash":"{bad}","created_at":"2024-01-01T00:00:00Z","credentials":["a_*"],"methods":["GET"]}}]"#
            ),
        )
        .unwrap();
        let msg = load(&path).unwrap_err().to_string();
        assert!(
            msg.contains("the-id") && msg.contains("token_hash"),
            "{bad:?}: {msg}"
        );
    }
}

#[test]
fn a_new_key_hash_is_sha384_and_names_it() {
    let h = hash_token("any_token");
    assert!(h.starts_with("sha384:"), "{h}");
    assert_eq!(h.len(), "sha384:".len() + 96);
}

#[test]
fn load_returns_empty_for_missing_file() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("keys.json");
    let keys = load(&path).unwrap();
    assert!(keys.is_empty());
}

#[test]
fn save_and_load_roundtrip() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("keys.json");

    let keys = vec![
        StoredKey {
            id: "id-1".to_string(),
            name: "agent-one".to_string(),
            token_hash: hash_token("secret-token-one"),
            created_at: Utc::now(),
            credentials: vec![],
            methods: vec![],
            approval: None,
            create: None,
            rotate: None,
        },
        StoredKey {
            id: "id-2".to_string(),
            name: "agent-two".to_string(),
            token_hash: hash_token("secret-token-two"),
            created_at: Utc::now(),
            credentials: vec![],
            methods: vec![],
            approval: None,
            create: None,
            rotate: None,
        },
    ];

    let _ = save(&path, &keys).unwrap();
    let loaded = load(&path).unwrap();

    assert_eq!(loaded.len(), 2);
    assert_eq!(loaded[0].id, "id-1");
    assert_eq!(loaded[1].name, "agent-two");
    assert_eq!(loaded[0].token_hash, hash_token("secret-token-one"));
}

#[test]
fn save_is_atomic_tmp_file_cleaned_up() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("keys.json");

    let _ = save(&path, &[]).unwrap();

    assert!(path.exists(), "key file should exist after save");
    let entries = std::fs::read_dir(dir.path()).unwrap().count();
    assert_eq!(entries, 1, "no temporary file may be left behind");
}

#[test]
fn a_key_file_named_tmp_survives_save() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("keys.tmp");
    let _ = save(&path, &[]).unwrap();
    let _ = save(&path, &[]).unwrap();
    assert!(load(&path).unwrap().is_empty());
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn a_failed_save_removes_its_temporary_file() {
    let dir = tempdir().unwrap();
    // The rename target is a non-empty directory, so the rename fails.
    let path = dir.path().join("keys.json");
    std::fs::create_dir(&path).unwrap();
    std::fs::write(path.join("x"), b"x").unwrap();
    assert!(save(&path, &[]).is_err());
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn write_private_never_opens_an_existing_entry() {
    let dir = tempdir().unwrap();
    let existing = dir.path().join("victim");
    std::fs::write(&existing, b"keep").unwrap();
    assert!(write_private(&existing, b"new").is_err());
    assert_eq!(std::fs::read(&existing).unwrap(), b"keep");
}

#[test]
fn an_unreadable_store_is_an_error_not_an_empty_store() {
    let dir = tempdir().unwrap();
    // A directory where the file should be: exists, but cannot be read.
    let path = dir.path().join("keys.json");
    std::fs::create_dir(&path).unwrap();
    assert!(load(&path).is_err());
}

#[test]
fn save_overwrites_existing_file() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("keys.json");

    let v1 = vec![StoredKey {
        id: "original".to_string(),
        name: "old".to_string(),
        token_hash: hash_token("token-1"),
        created_at: Utc::now(),
        credentials: vec![],
        methods: vec![],
        approval: None,
        create: None,
        rotate: None,
    }];
    let _ = save(&path, &v1).unwrap();

    let _ = save(&path, &[]).unwrap();
    let loaded = load(&path).unwrap();
    assert!(
        loaded.is_empty(),
        "overwrite should replace previous contents"
    );
}

fn write_raw(contents: &str) -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempdir().unwrap();
    let path = dir.path().join("keys.json");
    std::fs::write(&path, contents).unwrap();
    (dir, path)
}

/// A valid entry: the policy fields every entry needs.
const WITH_POLICY: &str = r#"{"id":"i","name":"n","token_hash":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad","created_at":"2024-01-01T00:00:00Z","credentials":["a_*"],"methods":["GET"]}"#;

/// An entry without a policy, as release 0.1.0 wrote it. Tests add the
/// policy fields they need (`ONE.replace('}', ...)`).
const ONE: &str = r#"{"id":"i","name":"n","token_hash":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad","created_at":"2024-01-01T00:00:00Z"}"#;

#[test]
fn load_accepts_valid_key_file() {
    let (_d, p) = write_raw(&format!(
        "[{}]",
        ONE.replace('}', r#","credentials":[],"methods":[]}"#)
    ));
    let keys = load(&p).unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].id, "i");
}

#[test]
fn load_rejects_duplicate_keys_in_an_entry() {
    let (_d, p) = write_raw(
        r#"[{"id":"i","id":"j","name":"n","token_hash":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad","created_at":"2024-01-01T00:00:00Z"}]"#,
    );
    let e = load(&p).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::InvalidData);
    assert!(e.to_string().contains("duplicate key"), "{e}");
}

#[test]
fn load_rejects_unknown_fields() {
    let (_d, p) = write_raw(&format!("[{}]", ONE.replace('}', r#","role":"admin"}"#)));
    let e = load(&p).unwrap_err();
    assert!(e.to_string().contains("unknown field `role`"), "{e}");
}

#[test]
fn load_rejects_malformed_and_trailing_data() {
    let (_d, p) = write_raw("[");
    assert!(load(&p).is_err());
    let (_d, p) = write_raw(&format!(
        "[{}] []",
        ONE.replace('}', r#","credentials":[],"methods":[]}"#)
    ));
    assert!(load(&p).is_err());
}

// ── policy fields ─────────────────────────────────────────────────────────

#[test]
fn an_entry_without_a_policy_fails_the_load_and_names_the_entry() {
    // What release 0.1.0 wrote: no `credentials`, no `methods`.
    let (_d, p) = write_raw(&format!("[{ONE}]"));
    let e = load(&p).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::InvalidData);
    let msg = e.to_string();
    assert!(msg.contains("no policy"), "{msg}");
    assert!(msg.contains("0.1.0 are no longer supported"), "{msg}");
    assert!(msg.contains("revoke it"), "{msg}");
    assert!(msg.contains(r#"key "i" ("n")"#), "{msg}");
    assert!(!msg.contains("token_hash"), "{msg}");
}

#[test]
fn an_entry_with_only_one_policy_field_fails_the_load() {
    for field in [r#","credentials":["*"]}"#, r#","methods":["GET"]}"#] {
        let (_d, p) = write_raw(&format!("[{}]", ONE.replace('}', field)));
        let e = load(&p).unwrap_err();
        assert!(
            e.to_string().contains("no longer supported"),
            "{field}: {e}"
        );
    }
}

#[test]
fn entry_with_both_fields_has_a_policy() {
    let (_d, p) = write_raw(&format!(
        "[{}]",
        ONE.replace('}', r#","credentials":["a_*","a_*"],"methods":["get"]}"#)
    ));
    let keys = load(&p).unwrap();
    let policy = keys[0].policy();
    assert_eq!(policy.credentials, vec!["a_*".to_string()]);
    assert_eq!(policy.methods, vec!["GET".to_string()]);
}

#[test]
fn explicit_empty_lists_are_a_set_deny_all_policy() {
    let (_d, p) = write_raw(&format!(
        "[{}]",
        ONE.replace('}', r#","credentials":[],"methods":[]}"#)
    ));
    let keys = load(&p).unwrap();
    assert!(keys[0].policy().credentials.is_empty());
}

#[test]
fn null_policy_fields_fail_the_load() {
    for field in ["credentials", "methods"] {
        let (_d, p) = write_raw(&format!(
            "[{}]",
            ONE.replace('}', &format!(r#","{field}":null}}"#))
        ));
        let e = load(&p).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        assert!(e.to_string().contains(&format!("`{field}`")), "{e}");
    }
}

#[test]
fn invalid_policy_values_fail_the_load() {
    for extra in [
        r#","credentials":[""]"#,
        r#","credentials":["a
b"]"#,
        r#","credentials":"*""#,
        r#","methods":["TRACE"]"#,
        r#","methods":["*","GET"]"#,
    ] {
        // The other policy field is present, so the value is what fails.
        let other = if extra.contains("credentials") {
            r#","methods":["GET"]"#
        } else {
            r#","credentials":["a_*"]"#
        };
        let (_d, p) = write_raw(&format!(
            "[{}]",
            ONE.replace('}', &format!("{extra}{other}}}"))
        ));
        let e = load(&p).unwrap_err();
        assert!(
            !e.to_string().contains("no longer supported"),
            "{extra}: {e}"
        );
    }
}

#[test]
fn policy_roundtrips_and_is_always_written_explicitly() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("keys.json");
    let policy = KeyPolicy::from_raw(
        vec!["lab_*".into()],
        vec!["*".into()],
        vec![],
        vec![],
        vec![],
    )
    .unwrap();
    let keys = vec![StoredKey::new(
        "i".into(),
        "n".into(),
        hash_token("t"),
        Utc::now(),
        &policy,
    )];
    let _ = save(&path, &keys).unwrap();
    let raw = std::fs::read_to_string(&path).unwrap();
    assert!(
        raw.contains("\"credentials\"") && raw.contains("\"methods\""),
        "{raw}"
    );
    let loaded = load(&path).unwrap();
    assert_eq!(loaded[0].policy(), policy);
}

// ── approval patterns in the key file ─────────────────────────────────────

#[test]
fn an_entry_without_approval_loads_with_none_and_still_has_a_policy() {
    // The 0.2.0 shape: credentials and methods, no `approval`.
    let (_d, p) = write_raw(&format!(
        "[{}]",
        ONE.replace('}', r#","credentials":["a_*"],"methods":["GET"]}"#)
    ));
    let keys = load(&p).unwrap();
    assert_eq!(keys[0].approval, None);
    assert!(keys[0].policy().approval.is_empty());
}

#[test]
fn approval_is_read_validated_and_never_null() {
    let (_d, p) = write_raw(&format!(
        "[{}]",
        ONE.replace(
            '}',
            r#","credentials":["*"],"methods":["GET"],"approval":["p_*","p_*","q"]}"#
        )
    ));
    assert_eq!(load(&p).unwrap()[0].policy().approval, ["p_*", "q"]);

    let (_d, p) = write_raw(&format!(
        "[{}]",
        WITH_POLICY.replace('}', r#","approval":null}"#)
    ));
    let e = load(&p).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::InvalidData);
    assert!(e.to_string().contains("`approval`"), "{e}");
    for extra in [
        r#","approval":[""]"#,
        r#","approval":"*""#,
        r#","approval":[1]"#,
    ] {
        let (_d, p) = write_raw(&format!(
            "[{}]",
            WITH_POLICY.replace('}', &format!("{extra}}}"))
        ));
        let e = load(&p).unwrap_err();
        assert!(
            !e.to_string().contains("no longer supported"),
            "{extra}: {e}"
        );
    }
}

#[test]
fn approval_roundtrips_and_a_changed_policy_writes_it() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("keys.json");
    let policy = KeyPolicy::from_raw(
        vec!["*".into()],
        vec!["GET".into()],
        vec!["nas_*".into()],
        vec![],
        vec![],
    )
    .unwrap();
    let mut key = StoredKey::new("i".into(), "n".into(), hash_token("t"), Utc::now(), &policy);
    let _ = save(&path, std::slice::from_ref(&key)).unwrap();
    assert!(std::fs::read_to_string(&path)
        .unwrap()
        .contains("\"approval\""));
    assert_eq!(load(&path).unwrap()[0].policy(), policy);

    // Setting a policy on an entry that had no approval list writes one.
    key.approval = None;
    let wider =
        KeyPolicy::from_raw(vec!["*".into()], vec!["GET".into()], vec![], vec![], vec![]).unwrap();
    key.set_policy(&wider);
    assert_eq!(key.approval, Some(vec![]));
}

// ── create patterns in the key file ───────────────────────────────────────────

#[test]
fn an_entry_without_create_loads_with_none_and_creates_nothing() {
    // The 0.2.0 shape: no `create`.
    let (_d, p) = write_raw(&format!(
        "[{}]",
        ONE.replace(
            '}',
            r#","credentials":["a_*"],"methods":["GET"],"approval":[]}"#
        )
    ));
    let keys = load(&p).unwrap();
    assert_eq!(keys[0].create, None);
    assert!(keys[0].policy().create.is_empty());
    assert!(!keys[0].policy().allows_create("anything"));
}

#[test]
fn create_is_read_validated_and_never_null() {
    let (_d, p) = write_raw(&format!(
        "[{}]",
        ONE.replace(
            '}',
            r#","credentials":["*"],"methods":["GET"],"create":["agent_*","agent_*","q"]}"#
        )
    ));
    assert_eq!(load(&p).unwrap()[0].policy().create, ["agent_*", "q"]);

    let (_d, p) = write_raw(&format!(
        "[{}]",
        WITH_POLICY.replace('}', r#","create":null}"#)
    ));
    let e = load(&p).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::InvalidData);
    assert!(e.to_string().contains("`create`"), "{e}");
    for extra in [r#","create":[""]"#, r#","create":"*""#, r#","create":[1]"#] {
        let (_d, p) = write_raw(&format!(
            "[{}]",
            WITH_POLICY.replace('}', &format!("{extra}}}"))
        ));
        let e = load(&p).unwrap_err();
        assert!(
            !e.to_string().contains("no longer supported"),
            "{extra}: {e}"
        );
    }
}

#[test]
fn create_roundtrips_and_a_changed_policy_writes_it() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("keys.json");
    let policy = KeyPolicy::from_raw(
        vec!["*".into()],
        vec!["GET".into()],
        vec![],
        vec!["agent_*".into()],
        vec![],
    )
    .unwrap();
    let mut key = StoredKey::new("i".into(), "n".into(), hash_token("t"), Utc::now(), &policy);
    let _ = save(&path, std::slice::from_ref(&key)).unwrap();
    assert!(std::fs::read_to_string(&path)
        .unwrap()
        .contains("\"create\""));
    assert_eq!(load(&path).unwrap()[0].policy(), policy);

    // Setting a policy on an entry that had no create list writes one.
    key.create = None;
    let wider =
        KeyPolicy::from_raw(vec!["*".into()], vec!["GET".into()], vec![], vec![], vec![]).unwrap();
    key.set_policy(&wider);
    assert_eq!(key.create, Some(vec![]));
}

#[test]
fn an_entry_without_rotate_loads_with_none_and_rotates_nothing() {
    // The 0.3.0 shape (part 1): a `create` list and no `rotate`.
    let (_d, p) = write_raw(&format!(
        "[{}]",
        ONE.replace(
            '}',
            r#","credentials":["a_*"],"methods":["GET"],"approval":[],"create":["agent_*"]}"#
        )
    ));
    let keys = load(&p).unwrap();
    assert_eq!(keys[0].rotate, None);
    assert!(keys[0].policy().rotate.is_empty());
    assert!(!keys[0].policy().allows_rotate("agent_x"));
    assert!(keys[0].policy().allows_create("agent_x"));
}

#[test]
fn rotate_is_read_validated_and_never_null() {
    let (_d, p) = write_raw(&format!(
        "[{}]",
        ONE.replace(
            '}',
            r#","credentials":["*"],"methods":["GET"],"rotate":["agent_*","agent_*","q"]}"#
        )
    ));
    assert_eq!(load(&p).unwrap()[0].policy().rotate, ["agent_*", "q"]);

    let (_d, p) = write_raw(&format!(
        "[{}]",
        WITH_POLICY.replace('}', r#","rotate":null}"#)
    ));
    let e = load(&p).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::InvalidData);
    assert!(e.to_string().contains("`rotate`"), "{e}");
    for extra in [r#","rotate":[""]"#, r#","rotate":"*""#, r#","rotate":[1]"#] {
        let (_d, p) = write_raw(&format!(
            "[{}]",
            WITH_POLICY.replace('}', &format!("{extra}}}"))
        ));
        let e = load(&p).unwrap_err();
        assert!(
            !e.to_string().contains("no longer supported"),
            "{extra}: {e}"
        );
    }
}

#[test]
fn rotate_roundtrips_and_a_changed_policy_writes_it() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("keys.json");
    let policy = KeyPolicy::from_raw(
        vec!["*".into()],
        vec!["GET".into()],
        vec![],
        vec![],
        vec!["agent_*".into()],
    )
    .unwrap();
    let mut key = StoredKey::new("i".into(), "n".into(), hash_token("t"), Utc::now(), &policy);
    let _ = save(&path, std::slice::from_ref(&key)).unwrap();
    assert!(std::fs::read_to_string(&path)
        .unwrap()
        .contains("\"rotate\""));
    assert_eq!(load(&path).unwrap()[0].policy(), policy);

    key.rotate = None;
    let wider =
        KeyPolicy::from_raw(vec!["*".into()], vec!["GET".into()], vec![], vec![], vec![]).unwrap();
    key.set_policy(&wider);
    assert_eq!(key.rotate, Some(vec![]));
}

#[test]
fn a_path_without_a_file_name_is_refused_and_touches_nothing() {
    // `..` names no file.
    let err = write_atomic(Store::AgentKeys, Path::new(".."), b"data").unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
}

#[test]
fn a_bare_file_name_is_written_in_the_current_directory() {
    // No parent to create: the temporary file goes next to it, in ".". A name
    // of this test's own, removed afterwards.
    let name = format!("fw-test-write-atomic-{}", uuid::Uuid::new_v4().simple());
    let wrote = write_atomic(Store::AgentKeys, Path::new(&name), b"data");
    let read = std::fs::read(&name);
    let _ = std::fs::remove_file(&name);
    assert_eq!(wrote.unwrap(), Durability::Confirmed);
    assert_eq!(read.unwrap(), b"data");
}

// ── keys untag-sha256: the way back to 0.3.x ─────────────────────────────────

/// A key file as this release saves it after loading a 0.3.x file and adding
/// a key: one `sha256:` entry, one `sha384:` entry. Returns the bare hex of
/// the old one.
fn a_key_file_with_an_old_and_a_new_key(path: &Path) -> String {
    let policy = KeyPolicy {
        credentials: vec!["a_*".into()],
        methods: vec!["GET".into()],
        ..KeyPolicy::default()
    };
    let at = "2024-01-01T00:00:00Z".parse().unwrap();
    let old = StoredKey::new(
        "old".into(),
        "old".into(),
        legacy_hash_token("old-token"),
        at,
        &policy,
    );
    let new = StoredKey::new(
        "new".into(),
        "new".into(),
        hash_token("new-token"),
        at,
        &policy,
    );
    let _ = save(path, &[old, new]).unwrap();
    legacy_hash_token("old-token")
        .strip_prefix("sha256:")
        .unwrap()
        .to_string()
}

#[test]
fn untag_sha256_writes_the_old_keys_as_0_3_wrote_them_and_keeps_the_rest() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("keys.json");
    let bare = a_key_file_with_an_old_and_a_new_key(&path);

    let done = untag_sha256(&path).unwrap();
    assert_eq!(
        done,
        Untagged {
            keys: 2,
            sha256: 1,
            written: true,
            durability: Durability::Confirmed
        }
    );

    let text = std::fs::read_to_string(&path).unwrap();
    assert!(
        text.contains(&format!("\"token_hash\": \"{bare}\"")),
        "{text}"
    );
    assert!(!text.contains("sha256:"), "{text}");
    assert!(text.contains(&format!("\"token_hash\": \"{}\"", hash_token("new-token"))));
    // This release still reads the file, as the same two keys and policies.
    let keys = load(&path).unwrap();
    assert_eq!(keys[0].token_hash, legacy_hash_token("old-token"));
    assert_eq!(keys[1].token_hash, hash_token("new-token"));
    assert_eq!(keys[0].policy(), keys[1].policy());
    assert_eq!(keys[0].credentials, vec!["a_*".to_string()]);
    // No temporary file is left beside it, only the (empty) lock file.
    let mut names: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, ["keys.json", "keys.json.lock"]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[test]
fn untag_sha256_run_again_or_without_old_keys_writes_nothing() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("keys.json");
    a_key_file_with_an_old_and_a_new_key(&path);
    untag_sha256(&path).unwrap();
    let before = std::fs::read(&path).unwrap();
    let again = untag_sha256(&path).unwrap();
    assert_eq!((again.sha256, again.written), (1, false));
    assert_eq!(std::fs::read(&path).unwrap(), before);

    // Only keys made by this release: nothing to do, whatever the layout.
    let compact = format!(
        r#"[{{"id":"n","name":"n","token_hash":"{}","created_at":"2024-01-01T00:00:00Z","credentials":["a_*"],"methods":["GET"]}}]"#,
        hash_token("new-token")
    );
    std::fs::write(&path, &compact).unwrap();
    let none = untag_sha256(&path).unwrap();
    assert_eq!((none.keys, none.sha256, none.written), (1, 0, false));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), compact);
}

#[test]
fn untag_sha256_leaves_a_file_as_0_3_wrote_it_untouched() {
    // Compact, bare SHA-256: already what 0.3.x reads, so not rewritten even
    // though `save` would lay it out differently.
    let dir = tempdir().unwrap();
    let path = dir.path().join("keys.json");
    let bare = legacy_hash_token("old-token")
        .strip_prefix("sha256:")
        .unwrap()
        .to_string();
    let compact = format!(
        r#"[{{"id":"o","name":"o","token_hash":"{bare}","created_at":"2024-01-01T00:00:00Z","credentials":["a_*"],"methods":["GET"]}}]"#
    );
    std::fs::write(&path, &compact).unwrap();
    let done = untag_sha256(&path).unwrap();
    assert_eq!((done.keys, done.sha256, done.written), (1, 1, false));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), compact);
}

#[test]
fn untag_sha256_refuses_while_another_process_holds_the_key_file() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("keys.json");
    a_key_file_with_an_old_and_a_new_key(&path);
    let before = std::fs::read(&path).unwrap();

    // What the running server holds.
    let held = lock(&path).unwrap();
    let err = untag_sha256(&path).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
    assert!(err.to_string().contains("stop it first"), "{err}");
    assert_eq!(std::fs::read(&path).unwrap(), before);
    // A second server on the same file is refused the same way.
    assert_eq!(lock(&path).unwrap_err().kind(), io::ErrorKind::WouldBlock);

    drop(held);
    assert!(untag_sha256(&path).unwrap().written);
}

#[test]
fn the_key_file_lock_is_an_owner_only_empty_file_beside_it() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("sub").join("keys.json");
    let held = lock(&path).unwrap();
    let lock_path = dir.path().join("sub").join("keys.json.lock");
    assert_eq!(std::fs::metadata(&lock_path).unwrap().len(), 0);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&lock_path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    // Released on drop; the file stays, so every process locks the same one.
    drop(held);
    assert!(lock_path.exists());
    drop(lock(&path).unwrap());
}

#[test]
fn untag_sha256_refuses_a_missing_or_unreadable_key_file() {
    let dir = tempdir().unwrap();
    let missing = dir.path().join("keys.json");
    let err = untag_sha256(&missing).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::NotFound);
    assert!(!missing.exists());

    std::fs::write(&missing, "not json").unwrap();
    assert!(untag_sha256(&missing).is_err());
    assert_eq!(std::fs::read_to_string(&missing).unwrap(), "not json");
}

#[test]
fn the_keys_command_runs_only_untag_sha256_on_a_configured_file() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("keys.json");
    a_key_file_with_an_old_and_a_new_key(&path);
    let run = |args: &[&str], path: Option<&Path>| {
        let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run_cli_at(&args, path, &mut out, &mut err);
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    };

    let (code, _, err) = run(&[], Some(&path));
    assert_eq!(code, 2);
    assert!(err.contains("usage: ferrowarden keys untag-sha256"));
    assert_eq!(run(&["untag-sha256", "x"], Some(&path)).0, 2);
    let (code, _, err) = run(&["untag-sha256"], None);
    assert_eq!(code, 1);
    assert!(err.contains("keys_file"), "{err}");

    let (code, out, _) = run(&["untag-sha256"], Some(&path));
    assert_eq!(code, 0);
    assert!(out.contains("took the sha256: tag off the 1"), "{out}");
    let (code, out, _) = run(&["untag-sha256"], Some(&path));
    assert_eq!(code, 0);
    assert!(out.contains("already has no sha256: tag"), "{out}");
}

/// Every spelling of one key file takes the same lock: `..` here, and a
/// directory symlink below.
#[test]
fn two_spellings_of_one_key_file_share_one_lock() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys.json");
    let _held = lock(&path).unwrap();
    let other = dir.path().join("sub").join("..").join("keys.json");
    assert_eq!(lock(&other).unwrap_err().kind(), io::ErrorKind::WouldBlock);
}

#[cfg(unix)]
#[test]
fn a_key_file_reached_through_a_directory_symlink_shares_the_lock() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("real");
    std::fs::create_dir(&real).unwrap();
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let _held = lock(&real.join("keys.json")).unwrap();
    assert_eq!(
        lock(&link.join("keys.json")).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

/// A save replaces the file by a rename: a symlinked or hard-linked key file
/// would split into two files with two locks, so it is refused.
#[cfg(unix)]
#[test]
fn a_symlinked_or_hard_linked_key_file_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("keys.json");
    std::fs::write(&real, "[]").unwrap();
    let sym = dir.path().join("sym.json");
    std::os::unix::fs::symlink(&real, &sym).unwrap();
    let err = lock(&sym).unwrap_err().to_string();
    assert!(err.contains("is a symlink"), "{err}");

    let hard = dir.path().join("hard.json");
    std::fs::hard_link(&real, &hard).unwrap();
    for name in [&real, &hard] {
        let err = lock(name).unwrap_err().to_string();
        assert!(err.contains("2 names (hard links)"), "{err}");
    }
    std::fs::remove_file(&hard).unwrap();
    assert!(lock(&real).is_ok());
}

/// The rename is what makes a write happen: when the directory cannot be
/// synced afterwards (here it cannot be opened: write and search permission,
/// no read), the write still counts as done, so a caller that goes on to
/// update its memory (a revoked key) keeps it in step with the file. The save
/// says it is not confirmed, is counted and listed, and the next confirmed
/// save of the store takes it off the list.
#[cfg(unix)]
#[test]
fn a_directory_that_cannot_be_synced_does_not_undo_a_done_write() {
    use std::os::unix::fs::PermissionsExt;
    let _serial = crate::durability::test_lock();
    let count = |name: &str| {
        crate::durability::failure_counts()
            .into_iter()
            .find(|(n, _)| *n == name)
            .unwrap()
            .1
    };
    let dir = tempfile::tempdir().unwrap();
    let place = dir.path().join("keys");
    std::fs::create_dir(&place).unwrap();
    let path = place.join("approvers.json");
    assert_eq!(
        write_atomic(Store::Approvers, &path, b"[1]").unwrap(),
        Durability::Confirmed
    );
    let before = count("approvers");
    std::fs::set_permissions(&place, std::fs::Permissions::from_mode(0o300)).unwrap();
    // Root, or a process with CAP_DAC_OVERRIDE, opens and syncs the directory
    // anyway: then no save is uncertain, and there is nothing to test.
    if std::fs::File::open(&place).is_ok() {
        std::fs::set_permissions(&place, std::fs::Permissions::from_mode(0o700)).unwrap();
        return;
    }
    let written = write_atomic(Store::Approvers, &path, b"[2]");
    std::fs::set_permissions(&place, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(written.unwrap(), Durability::Uncertain);
    assert_eq!(std::fs::read(&path).unwrap(), b"[2]");
    assert_eq!(count("approvers"), before + 1);
    assert!(crate::durability::unconfirmed().contains(&"approvers"));
    // Another store is not touched.
    assert!(!crate::durability::unconfirmed().contains(&"reminders"));

    assert_eq!(
        write_atomic(Store::Approvers, &path, b"[3]").unwrap(),
        Durability::Confirmed
    );
    assert!(!crate::durability::unconfirmed().contains(&"approvers"));
    assert_eq!(count("approvers"), before + 1, "a count never goes back");
}

/// A directory the save makes is an entry in its parent, and that entry has
/// to reach the disk as well: here the new `a/b` is made inside a directory
/// that can be written but not opened, so its entry cannot be synced and the
/// save is not confirmed, although `a/b` itself syncs.
#[cfg(unix)]
#[test]
fn a_new_directory_whose_parent_cannot_be_synced_is_not_confirmed() {
    use std::os::unix::fs::PermissionsExt;
    let _serial = crate::durability::test_lock();
    let dir = tempfile::tempdir().unwrap();
    let place = dir.path().join("base");
    std::fs::create_dir(&place).unwrap();
    let path = place.join("a").join("b").join("reminders.json");
    std::fs::set_permissions(&place, std::fs::Permissions::from_mode(0o300)).unwrap();
    // Root, or a process with CAP_DAC_OVERRIDE, opens and syncs the directory
    // anyway: then no save is uncertain, and there is nothing to test.
    if std::fs::File::open(&place).is_ok() {
        std::fs::set_permissions(&place, std::fs::Permissions::from_mode(0o700)).unwrap();
        return;
    }
    let written = write_atomic(Store::Reminders, &path, b"[1]");
    // The next save makes no directory, but the entry of `a` in `base` is
    // still not on disk: it stays uncertain until `base` syncs.
    let again = write_atomic(Store::Reminders, &path, b"[1]");
    std::fs::set_permissions(&place, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(written.unwrap(), Durability::Uncertain);
    assert_eq!(again.unwrap(), Durability::Uncertain);
    assert_eq!(std::fs::read(&path).unwrap(), b"[1]");

    // Made in a directory that syncs, the same save is confirmed.
    let other = dir.path().join("c").join("d").join("reminders.json");
    assert_eq!(
        write_atomic(Store::Reminders, &other, b"[2]").unwrap(),
        Durability::Confirmed
    );
    // The first path is not cleared by the second: each file has its entry.
    assert!(crate::durability::unconfirmed().contains(&"reminders"));
    assert_eq!(
        write_atomic(Store::Reminders, &path, b"[3]").unwrap(),
        Durability::Confirmed
    );
    assert!(!crate::durability::unconfirmed().contains(&"reminders"));
}

/// A directory the process may read but not search (`0600`) hides whether its
/// child exists: the check reports that error on the child, rather than take
/// the child for absent and check only the readable directory above it.
#[cfg(unix)]
#[test]
fn an_ancestor_that_cannot_be_searched_is_reported_not_skipped() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let blocked = dir.path().join("blocked");
    std::fs::create_dir(&blocked).unwrap();
    let store = blocked.join("child");
    std::fs::set_permissions(&blocked, std::fs::Permissions::from_mode(0o600)).unwrap();
    // Root, or a process with CAP_DAC_OVERRIDE, searches it anyway: then the
    // child is simply absent, and there is nothing to test.
    let searchable =
        !std::fs::metadata(&store).is_err_and(|e| e.kind() == io::ErrorKind::PermissionDenied);
    let result = open_dir_chain(&store);
    std::fs::set_permissions(&blocked, std::fs::Permissions::from_mode(0o700)).unwrap();
    if searchable {
        return;
    }
    let (failed, e) = result.unwrap_err();
    assert_eq!(failed, store);
    assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
}
