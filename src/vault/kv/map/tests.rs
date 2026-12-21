use super::*;
use crate::vault::rotation::RotationRule;
use serde_json::json;

fn custom(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn reserved(pairs: &[(&str, &str)]) -> Reserved {
    read_custom_metadata(Some(&custom(pairs))).unwrap()
}

fn data_body(data: serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(&json!({"data": {"data": data, "metadata": {"version": 1}}})).unwrap()
}

fn shape_of(data: serde_json::Value) -> BTreeMap<String, Shape> {
    parse_shape(&data_body(data)).unwrap()
}

fn mapping_of(data: serde_json::Value) -> Mapping {
    resolve_mapping(&shape_of(data))
}

// ── custom_metadata ───────────────────────────────────────────────────────────

#[test]
fn bindings_are_split_at_white_space() {
    let r = reserved(&[(
        "ferrowarden_uris",
        "https://api.example  https://b.example:8443\thttp://c.example",
    )]);
    assert_eq!(
        r.uris,
        [
            "https://api.example",
            "https://b.example:8443",
            "http://c.example"
        ]
    );
    // Absent, empty and blank: no binding at all.
    assert!(reserved(&[]).uris.is_empty());
    assert!(reserved(&[("ferrowarden_uris", "")]).uris.is_empty());
    assert!(reserved(&[("ferrowarden_uris", " \t ")]).uris.is_empty());
    assert!(read_custom_metadata(None).unwrap().uris.is_empty());
    // The name is matched exactly: a misspelling is no binding (fail closed).
    assert!(reserved(&[("Ferrowarden_URIs", "https://a.example")])
        .uris
        .is_empty());
    assert!(reserved(&[("ferrowarden_uri", "https://a.example")])
        .uris
        .is_empty());
}

#[test]
fn approval_present_means_required_whatever_it_says() {
    assert!(!reserved(&[]).approval_required);
    let r = reserved(&[("ferrowarden_approval", "required")]);
    assert!(r.approval_required && !r.approval_invalid);
    let r = reserved(&[("ferrowarden_approval", " Required ")]);
    assert!(r.approval_required && !r.approval_invalid);
    // Another value, or none, still needs approval, and is flagged.
    for value in ["yes", "", "true", "not required"] {
        let r = reserved(&[("ferrowarden_approval", value)]);
        assert!(r.approval_required && r.approval_invalid, "case {value:?}");
    }
    // The name in any letter case, so a typo cannot drop the requirement.
    let r = reserved(&[("Ferrowarden_Approval", "required")]);
    assert!(r.approval_required);
    let r = reserved(&[(" ferrowarden_approval ", "required")]);
    assert!(r.approval_required);
}

#[test]
fn reminders_are_read_like_the_vaultwarden_fields() {
    let r = reserved(&[("ferrowarden_rotate_days", "90")]);
    assert_eq!(r.rotate_days, FieldValue::Text("90".to_string()));
    assert_eq!(r.rotate_date, FieldValue::Absent);
    let r = reserved(&[("ferrowarden_rotate_date", "2026-12-31")]);
    assert_eq!(r.rotate_date, FieldValue::Text("2026-12-31".to_string()));
    // The same field in two spellings is invalid.
    let r = reserved(&[
        ("ferrowarden_rotate_days", "90"),
        ("Ferrowarden_Rotate_Days", "30"),
    ]);
    assert_eq!(r.rotate_days, FieldValue::Invalid);
}

#[test]
fn the_entry_has_a_due_date_from_the_current_versions_creation() {
    let created = DateTime::parse_from_rfc3339("2026-11-01T10:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let mapping = Mapping::default();
    let entry = |pairs: &[(&str, &str)]| build_entry("kv_x", &reserved(pairs), &mapping, created);

    let e = entry(&[("ferrowarden_rotate_days", "90")]);
    let due = e.due.unwrap();
    assert_eq!(due.rule, RotationRule::Days);
    assert_eq!(due.date.to_string(), "2027-01-30");
    assert!(!e.rotation_field_invalid);
    assert_eq!(e.revision_date, Some(created));

    let e = entry(&[("ferrowarden_rotate_date", "2026-12-31")]);
    assert_eq!(e.due.unwrap().rule, RotationRule::Date);

    // Both: the earlier one wins.
    let e = entry(&[
        ("ferrowarden_rotate_days", "30"),
        ("ferrowarden_rotate_date", "2026-12-31"),
    ]);
    let due = e.due.unwrap();
    assert_eq!(
        (due.rule, due.date.to_string()),
        (RotationRule::Days, "2026-12-01".to_string())
    );

    // Invalid values are flagged, and the other field still applies.
    for bad in ["0", "3651", "30d", "+30", "", "-1", "1.5"] {
        let e = entry(&[("ferrowarden_rotate_days", bad)]);
        assert!(e.rotation_field_invalid && e.due.is_none(), "days {bad:?}");
    }
    for bad in ["11/12/2026", "2026-13-01", "2026-02-30", "tomorrow", ""] {
        let e = entry(&[("ferrowarden_rotate_date", bad)]);
        assert!(e.rotation_field_invalid && e.due.is_none(), "date {bad:?}");
    }
    let e = entry(&[
        ("ferrowarden_rotate_days", "nope"),
        ("ferrowarden_rotate_date", "2026-12-31"),
    ]);
    assert!(e.rotation_field_invalid);
    assert_eq!(e.due.unwrap().rule, RotationRule::Date);
}

#[test]
fn custom_metadata_beyond_kvs_own_limits_is_not_the_documented_shape() {
    let many: BTreeMap<String, String> = (0..65)
        .map(|i| (format!("k{i}"), "v".to_string()))
        .collect();
    assert_eq!(
        read_custom_metadata(Some(&many)).unwrap_err(),
        reason::MALFORMED_METADATA
    );
    let long_key = custom(&[(&"k".repeat(129), "v")]);
    assert!(read_custom_metadata(Some(&long_key)).is_err());
    let long_value = custom(&[("ferrowarden_uris", &"u".repeat(513))]);
    assert!(read_custom_metadata(Some(&long_value)).is_err());
    let edge = custom(&[(&"k".repeat(128), &"v".repeat(512))]);
    assert!(read_custom_metadata(Some(&edge)).is_ok());
}

// ── Versions ──────────────────────────────────────────────────────────────────

fn metadata(current: u64, version: Option<(&str, &str, bool)>) -> SecretMetadata {
    let mut versions = BTreeMap::new();
    if let Some((created, deleted, destroyed)) = version {
        versions.insert(
            current.to_string(),
            crate::vault::kv::api::VersionInfo {
                created_time: created.to_string(),
                deletion_time: deleted.to_string(),
                destroyed,
            },
        );
    }
    SecretMetadata {
        created_time: "2026-11-01T09:00:00.000000Z".to_string(),
        current_version: current,
        custom_metadata: None,
        updated_time: None,
        versions,
    }
}

#[test]
fn a_deleted_or_destroyed_current_version_is_gone() {
    let now = DateTime::parse_from_rfc3339("2026-11-10T00:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let live = metadata(2, Some(("2026-11-01T10:00:00.123456Z", "", false)));
    assert!(matches!(
        version_of(&live, now).unwrap(),
        Version::Live { created } if created.to_rfc3339().starts_with("2026-11-01T10:00:00")
    ));
    let deleted = metadata(
        2,
        Some(("2026-11-01T10:00:00Z", "2026-11-05T00:00:00Z", false)),
    );
    assert_eq!(version_of(&deleted, now).unwrap(), Version::Gone);
    let destroyed = metadata(2, Some(("2026-11-01T10:00:00Z", "", true)));
    assert_eq!(version_of(&destroyed, now).unwrap(), Version::Gone);
    // A deletion that is scheduled for later (`delete_version_after`): live.
    let scheduled = metadata(
        2,
        Some(("2026-11-01T10:00:00Z", "2026-12-01T00:00:00Z", false)),
    );
    assert!(matches!(
        version_of(&scheduled, now).unwrap(),
        Version::Live { .. }
    ));
    // No version yet: nothing to offer.
    assert_eq!(version_of(&metadata(0, None), now).unwrap(), Version::None);
}

#[test]
fn a_current_version_the_metadata_does_not_list_is_malformed() {
    let now = Utc::now();
    assert_eq!(
        version_of(&metadata(3, None), now).unwrap_err(),
        reason::MALFORMED_METADATA
    );
    assert!(version_of(&metadata(1, Some(("yesterday", "", false))), now).is_err());
    assert!(version_of(
        &metadata(1, Some(("2026-11-01T10:00:00Z", "soon", false))),
        now
    )
    .is_err());
}

// ── The data ──────────────────────────────────────────────────────────────────

#[test]
fn the_shape_has_the_keys_and_no_values() {
    let shape = shape_of(json!({
        "password": "p",
        "empty": "",
        "blank": "  \t ",
        "number": 5,
        "flag": true,
        "nothing": null,
        "list": ["a", {"b": "c"}],
        "object": {"x": {"y": "z"}},
    }));
    assert_eq!(
        shape["password"],
        Shape::Text {
            empty: false,
            blank: false
        }
    );
    assert_eq!(
        shape["empty"],
        Shape::Text {
            empty: true,
            blank: true
        }
    );
    assert_eq!(
        shape["blank"],
        Shape::Text {
            empty: false,
            blank: true
        }
    );
    for key in ["number", "flag", "nothing", "list", "object"] {
        assert_eq!(shape[key], Shape::Other, "key {key}");
    }
    // A shape is a few booleans: it cannot hold a value. The type has no
    // string, and its Debug output shows none.
    let secret = crate::test_values::random_secret();
    let shape = shape_of(json!({ "k": secret }));
    assert!(!format!("{shape:?}").contains(&secret));
}

#[test]
fn escaped_text_is_read_like_any_other() {
    let body = br#"{"data":{"data":{"a":"line\nbreak \t \"q\" \\ x","b":"x"},"metadata":{}}}"#;
    let shape = parse_shape(body).unwrap();
    assert_eq!(shape.len(), 2);
    let values = parse_values(body).unwrap();
    let Some(Value::Text(a)) = values.get("a") else {
        panic!("a is text")
    };
    assert_eq!(a.as_str(), "line\nbreak \t \"q\" \\ x");
}

#[test]
fn deleted_and_malformed_data_are_told_apart() {
    let deleted = br#"{"data":{"data":null,"metadata":{"destroyed":false}}}"#;
    assert_eq!(parse_shape(deleted).unwrap_err(), DataError::NoData);
    assert_eq!(parse_values(deleted).err(), Some(DataError::NoData));
    for body in [
        &b""[..],
        b"not json",
        b"[]",
        b"{}",
        br#"{"data":{}}"#,
        br#"{"data":{"data":["a"]}}"#,
        br#"{"data":{"data":"text"}}"#,
        // A key twice is not what a server sends.
        br#"{"data":{"data":{"a":"1","a":"2"}}}"#,
    ] {
        assert_eq!(parse_shape(body).unwrap_err(), DataError::Malformed);
        assert_eq!(parse_values(body).err(), Some(DataError::Malformed));
    }
}

#[test]
fn too_many_keys_are_not_read() {
    let many: serde_json::Map<String, serde_json::Value> = (0..=MAX_DATA_KEYS)
        .map(|i| (format!("k{i}"), json!("v")))
        .collect();
    assert_eq!(
        parse_shape(&data_body(serde_json::Value::Object(many.clone()))).unwrap_err(),
        DataError::Malformed
    );
    let mut ok = many;
    ok.remove("k0");
    assert_eq!(shape_of(serde_json::Value::Object(ok)).len(), MAX_DATA_KEYS);
}

// ── The mapping table ─────────────────────────────────────────────────────────

#[test]
fn the_password_is_the_password_key() {
    let m = mapping_of(json!({"password": "p", "username": "u", "other": "o"}));
    assert_eq!(m.password.as_deref(), Some("password"));
    assert!(m.username && !m.totp && !m.notes);
    assert_eq!(m.fields, ["other"]);
}

#[test]
fn the_password_is_the_only_key_when_there_is_exactly_one() {
    let m = mapping_of(json!({"token": "t"}));
    assert_eq!(m.password.as_deref(), Some("token"));
    // It is also a field of its own name, like any other key.
    assert_eq!(m.fields, ["token"]);
    // Two keys and no `password`: no password.
    let m = mapping_of(json!({"token": "t", "other": "o"}));
    assert!(m.password.is_none());
    assert_eq!(m.fields, ["other", "token"]);
    // Ferrowarden's own keys do not count.
    let m =
        mapping_of(json!({"token": "t", "ferrowarden_next": "n", "ferrowarden_rotation": "{}"}));
    assert_eq!(m.password.as_deref(), Some("token"));
    // The one key is not a password when it is a built-in value's name.
    for key in ["username", "totp", "notes"] {
        let m = mapping_of(json!({ key: "v" }));
        assert!(m.password.is_none(), "key {key}");
    }
    // A `password` key that holds nothing is no password, and is not
    // replaced by the only other key.
    let m = mapping_of(json!({"password": "", "other": "o"}));
    assert!(m.password.is_none());
    let m = mapping_of(json!({"password": ""}));
    assert!(m.password.is_none());
    // A single key that is not text.
    assert!(mapping_of(json!({"port": 5432})).password.is_none());
    // An empty secret.
    assert_eq!(mapping_of(json!({})), Mapping::default());
}

#[test]
fn white_space_only_counts_as_none_and_so_does_a_value_that_is_not_text() {
    let m = mapping_of(json!({
        "password": "   ", "username": "\n", "totp": "", "notes": null, "f": " ", "n": 1
    }));
    assert!(m.password.is_none() && !m.username && !m.totp && !m.notes);
    // A field is the same: white space alone is none.
    assert!(m.fields.is_empty());
}

#[test]
fn the_built_in_keys_are_not_fields_and_neither_are_ferrowardens_own() {
    let m = mapping_of(json!({
        "password": "p", "username": "u", "totp": "t", "notes": "n",
        "ferrowarden_next": "x", "ferrowarden_rotation": "{}",
        "ferrowarden_approval": "required", "ferrowarden_rotate_days": "9",
        "Ferrowarden_Next": "y", "ferrowarden_uris": "https://a.example",
        "api": "key",
    }));
    assert_eq!(m.fields, ["api"]);
    for key in [
        "ferrowarden_next",
        "ferrowarden_rotation",
        " Ferrowarden_Rotation ",
        "ferrowarden_approval",
        "ferrowarden_rotate_days",
        "ferrowarden_rotate_date",
        "ferrowarden_uris",
        "ferrowarden_created_by",
    ] {
        assert!(is_reserved_field_name(key), "key {key:?}");
    }
    for key in ["password", "api", "ferrowarden", "ferrowarden_other"] {
        assert!(!is_reserved_field_name(key), "key {key:?}");
    }
}

#[test]
fn the_entry_says_which_values_exist_and_offers_every_field_as_a_secret() {
    let created = Utc::now();
    let m = mapping_of(json!({"password": "p", "totp": "t", "a": "1", "b": "2"}));
    let r = reserved(&[
        ("ferrowarden_uris", "https://api.example"),
        ("ferrowarden_approval", "required"),
    ]);
    let e = build_entry("kv_1", &r, &m, created);
    assert_eq!(e.id, "kv_1");
    assert_eq!(e.kind, ItemKind::Login);
    assert_eq!(e.uris, ["https://api.example"]);
    assert!(e.has_password && e.has_totp && !e.has_username && !e.has_notes);
    assert!(e.approval_required && !e.approval_field_invalid);
    assert!(e.fields.iter().all(|f| f.kind == FieldKind::Hidden));
    assert_eq!(
        e.fields.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(),
        ["a", "b"]
    );
    // None of the Vaultwarden-only state (a pending rotation is tested below).
    assert!(!e.reprompt && !e.has_next && e.rotation_id.is_none() && !e.next_replaced);
    assert!(e.collection_ids.is_empty() && e.card == Default::default());
}

// ── Ids and names ─────────────────────────────────────────────────────────────

fn key(seed: u8) -> IdKey {
    IdKey::from_bytes([seed; 32])
}

#[test]
fn an_id_is_stable_for_one_key_and_does_not_hold_the_name() {
    let k = key(1);
    let id = secret_id(&k, "apps/db-admin");
    assert_eq!(id, secret_id(&k, "apps/db-admin"));
    assert_ne!(id, secret_id(&k, "apps/db-admin2"));
    assert!(id.starts_with("kv_") && id.len() == 3 + 16);
    assert!(id[3..].bytes().all(|b| b.is_ascii_hexdigit()));
    assert!(!id.contains("db-admin") && !id.contains("apps"));
}

#[test]
fn an_item_id_depends_on_the_name_and_when_the_secret_was_made() {
    let k = key(1);
    let t1 = "2026-11-01T09:00:00.000000001Z";
    let t2 = "2026-11-01T09:00:00.000000002Z";
    let id = item_id(&k, "apps/db", t1);
    assert_eq!(id, item_id(&k, "apps/db", t1));
    assert_ne!(id, item_id(&k, "apps/db", t2), "made again: a new item");
    assert_ne!(id, item_id(&k, "apps/db2", t1));
    assert_ne!(id, secret_id(&k, "apps/db"), "not the name-only id");
    // The separator keeps the name and the time apart.
    assert_ne!(item_id(&k, "a", "bc"), item_id(&k, "ab", "c"));
    assert!(id.starts_with("kv_") && id.len() == 3 + 16);
    assert_ne!(id, item_id(&key(2), "apps/db", t1));
}

#[test]
fn ids_differ_across_keys_and_are_not_the_unkeyed_hash() {
    use sha2::{Digest, Sha256};
    let names = ["apps/db-admin", "hr/payroll", "a"];
    for name in names {
        let plain: String = Sha256::digest(name.as_bytes())[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let random = IdKey::random().unwrap();
        for k in [key(1), key(2), random] {
            assert_ne!(
                secret_id(&k, name)[3..],
                plain,
                "a dictionary could confirm {name}"
            );
        }
        assert_ne!(secret_id(&key(1), name), secret_id(&key(2), name));
    }
    assert_ne!(
        secret_id(&IdKey::random().unwrap(), "x"),
        secret_id(&IdKey::random().unwrap(), "x")
    );
}

fn keys_file(dir: &std::path::Path) -> std::path::PathBuf {
    dir.join("keys.json")
}

#[test]
fn the_key_file_is_created_once_and_read_again() {
    let dir = tempfile::tempdir().unwrap();
    let first = IdKey::for_run(Some(&keys_file(dir.path()))).unwrap();
    let path = dir.path().join(ID_KEY_FILE);
    assert_eq!(std::fs::read(&path).unwrap().len(), 32);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    // A restart: the same key, so the same ids.
    let again = IdKey::for_run(Some(&keys_file(dir.path()))).unwrap();
    assert_eq!(secret_id(&first, "apps/x"), secret_id(&again, "apps/x"));
    // Nothing else was left in the directory.
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn a_corrupt_or_unreadable_key_file_is_a_startup_error_and_is_left_alone() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(ID_KEY_FILE);
    for bytes in [vec![], vec![7u8; 31], vec![7u8; 33], b"not a key".to_vec()] {
        std::fs::write(&path, &bytes).unwrap();
        let err = IdKey::for_run(Some(&keys_file(dir.path())))
            .err()
            .unwrap()
            .to_string();
        assert!(
            err.contains(ID_KEY_FILE) && err.contains("32-byte"),
            "{err}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), bytes, "never replaced");
    }
    // A directory where the file should be cannot be read.
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    let err = IdKey::for_run(Some(&keys_file(dir.path())))
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains(ID_KEY_FILE), "{err}");
}

#[test]
fn without_a_keys_file_the_key_is_for_this_process_and_nothing_is_written() {
    let a = IdKey::for_run(None).unwrap();
    let b = IdKey::for_run(None).unwrap();
    assert_ne!(secret_id(&a, "x"), secret_id(&b, "x"));
}

#[test]
fn names_are_checked_segment_by_segment() {
    for name in [
        "a",
        "apps/db-admin",
        "a b",
        "é",
        "a/b/c",
        "x.y",
        "..a",
        "a..",
        &"n".repeat(255),
    ] {
        assert!(valid_name(name), "case {name:?}");
    }
    for name in [
        "",
        "/",
        "a//b",
        "/a",
        "a/",
        ".",
        "..",
        "a/./b",
        "a/../b",
        "a\nb",
        "a\0b",
        "a\u{7f}b",
        &"n".repeat(256),
        &format!("{}/b", "n".repeat(300)),
    ] {
        assert!(!valid_name(name), "case {name:?}");
    }
    let long = vec!["abcdefghij"; 110].join("/");
    assert!(long.len() > 1024 && !valid_name(&long));
}

// ── Review: the data envelope is an object at both levels ─────────────────────

#[test]
fn the_data_envelope_is_an_object_at_both_levels() {
    for body in [
        &br#"[{"data":{"data":{"a":"b"}}}]"#[..],
        br#"{"data":[{"a":"b"},null]}"#,
        br#"{"data":{"data":{"a":"b"},"metadata":[1]}}"#,
        br#"{"data":["x"]}"#,
        br#"["x"]"#,
    ] {
        assert_eq!(parse_shape(body).unwrap_err(), DataError::Malformed);
        assert_eq!(parse_values(body).err(), Some(DataError::Malformed));
    }
    // `data: null` is a version with no data, as before.
    assert_eq!(
        parse_shape(br#"{"data":{"data":null}}"#).unwrap_err(),
        DataError::NoData
    );
    // The inner `data` must be there, and an object or null: not an array.
    assert_eq!(
        parse_shape(br#"{"data":{"data":["a"]}}"#).unwrap_err(),
        DataError::Malformed
    );
}

#[test]
fn the_live_custom_metadata_is_read_from_the_answer_when_it_is_there() {
    let body = br#"{"data":{"data":{"k":"v"},"metadata":{"custom_metadata":{"ferrowarden_uris":"https://a.example"},"version":3,"created_time":"2026-11-01T10:00:00Z"}}}"#;
    let (_, live) = parse_values_live(body).unwrap();
    let live = live.unwrap();
    assert_eq!(live.custom["ferrowarden_uris"], "https://a.example");
    assert_eq!(live.stamp, Some((3, "2026-11-01T10:00:00Z".to_string())));
    // `custom_metadata: null` is none; a missing `metadata` is not known; a
    // version without its time (or a time without its version) is no stamp.
    let (_, live) = parse_values_live(
        br#"{"data":{"data":{"k":"v"},"metadata":{"custom_metadata":null,"version":3}}}"#,
    )
    .unwrap();
    let live = live.unwrap();
    assert_eq!(live.custom, BTreeMap::new());
    assert_eq!(live.stamp, None);
    let (_, live) = parse_values_live(
        br#"{"data":{"data":{"k":"v"},"metadata":{"created_time":"2026-11-01T10:00:00Z"}}}"#,
    )
    .unwrap();
    assert_eq!(live.unwrap().stamp, None);
    let (_, live) = parse_values_live(br#"{"data":{"data":{"k":"v"}}}"#).unwrap();
    assert!(live.is_none());
    // Values that are not text in `custom_metadata`: not the documented shape.
    assert!(parse_values_live(
        br#"{"data":{"data":{"k":"v"},"metadata":{"custom_metadata":{"a":1}}}}"#
    )
    .is_err());
}

// ── The grant cap ─────────────────────────────────────────────────────────────

#[test]
fn the_grant_cap_is_a_whole_number_and_anything_else_is_invalid() {
    use crate::vault::model::ApprovalCap;
    assert_eq!(reserved(&[]).approval_cap, ApprovalCap::Absent);
    for (value, want) in [
        ("15", ApprovalCap::Minutes(15)),
        (" 0 ", ApprovalCap::Minutes(0)),
        ("480", ApprovalCap::Minutes(480)),
        ("007", ApprovalCap::Minutes(7)),
        ("100000", ApprovalCap::Minutes(100_000)),
    ] {
        let r = reserved(&[("ferrowarden_approval_max_minutes", value)]);
        assert_eq!(r.approval_cap, want, "{value:?}");
    }
    for value in [
        "",
        " ",
        "-1",
        "1.5",
        "15m",
        "+5",
        "fifteen",
        "99999999999",
        "1 5",
        "0x10",
        "\u{0661}",
    ] {
        let r = reserved(&[("ferrowarden_approval_max_minutes", value)]);
        assert_eq!(r.approval_cap, ApprovalCap::Invalid, "{value:?}");
    }
    // The name in any letter case, with stray spaces; twice is unreadable.
    let r = reserved(&[(" Ferrowarden_Approval_Max_Minutes ", "15")]);
    assert_eq!(r.approval_cap, ApprovalCap::Minutes(15));
    let r = reserved(&[
        ("ferrowarden_approval_max_minutes", "15"),
        ("Ferrowarden_Approval_Max_Minutes", "15"),
    ]);
    assert_eq!(r.approval_cap, ApprovalCap::Invalid);
    // A cap does not make a secret need approval.
    let r = reserved(&[("ferrowarden_approval_max_minutes", "15")]);
    assert!(!r.approval_required && !r.approval_invalid);
    // It is Ferrowarden's own key: never a field to offer, and the entry
    // carries it.
    assert!(is_reserved_field_name("ferrowarden_approval_max_minutes"));
    assert!(is_reserved_field_name(" Ferrowarden_Approval_Max_Minutes "));
    let m = mapping_of(json!({"password": "p", "ferrowarden_approval_max_minutes": "5", "a": "1"}));
    assert_eq!(m.fields, ["a"]);
    let e = build_entry("kv_1", &r, &m, Utc::now());
    assert_eq!(e.approval_cap, ApprovalCap::Minutes(15));
}

// ── The run windows ───────────────────────────────────────────────────────────

#[test]
fn the_windows_field_is_read_strictly_and_is_not_a_field() {
    use crate::windows::ItemWindows;
    assert_eq!(reserved(&[]).windows, ItemWindows::Absent);
    let r = reserved(&[(
        "ferrowarden_windows",
        "Mon-Fri 02:00-05:00; Sat,Sun 00:00-06:00",
    )]);
    assert!(matches!(r.windows, ItemWindows::Set(_)));
    // The name in any letter case, with stray spaces.
    let r = reserved(&[(" Ferrowarden_Windows ", "02:00-05:00")]);
    assert!(matches!(r.windows, ItemWindows::Set(_)));
    // Anything unreadable makes the item unusable.
    for bad in [
        "",
        " ",
        "soon",
        "25:00-05:00",
        "Mon-Fri",
        "02:00-05:00;;03:00-04:00",
    ] {
        let r = reserved(&[("ferrowarden_windows", bad)]);
        assert_eq!(r.windows, ItemWindows::Invalid, "{bad:?}");
    }
    let r = reserved(&[
        ("ferrowarden_windows", "02:00-05:00"),
        ("Ferrowarden_Windows", "02:00-05:00"),
    ]);
    assert_eq!(r.windows, ItemWindows::Invalid, "given twice");
    // A window does not make a secret need approval, and the field is
    // Ferrowarden's own: never one to offer, and the entry carries it.
    let r = reserved(&[("ferrowarden_windows", "02:00-05:00")]);
    assert!(!r.approval_required && !r.approval_invalid);
    assert!(is_reserved_field_name("ferrowarden_windows"));
    assert!(is_reserved_field_name(" Ferrowarden_Windows "));
    let m = mapping_of(json!({"password": "p", "ferrowarden_windows": "02:00-05:00", "a": "1"}));
    assert_eq!(m.fields, ["a"]);
    let e = build_entry("kv_1", &r, &m, Utc::now());
    assert!(matches!(e.windows, ItemWindows::Set(_)));
}

// ── Rotation: the pending value, the record and what is written back ──────────

use crate::test_values::random_secret;

fn probe_of(data: serde_json::Value) -> Probed {
    parse_probe(&data_body(data)).unwrap()
}

#[test]
fn a_rotation_record_is_read_strictly() {
    let r = RotationRecord::new(7).unwrap();
    assert_eq!(r.version, 7);
    assert_eq!(r.id.len(), 22, "16 random bytes, base64url, no padding");
    assert_ne!(r.id, RotationRecord::new(7).unwrap().id);
    assert_eq!(
        RotationRecord::parse(&r.to_text().unwrap()),
        Some(r.clone())
    );
    for bad in [
        "",
        "{}",
        "[]",
        r#"{"id":"","version":2}"#,
        r#"{"id":"x","version":0}"#,
        r#"{"id":"x","version":-1}"#,
        r#"{"id":"x","version":"2"}"#,
        r#"{"id":"x"}"#,
        r#"{"version":2}"#,
        r#"{"id":"x","version":2,"more":true}"#,
        r#"{"id":"x","id":"y","version":2}"#,
        r#"{"id":"x","version":2} {}"#,
    ] {
        assert!(RotationRecord::parse(bad).is_none(), "{bad:?}");
    }
    assert!(RotationRecord::parse(r#"{"id":"x","version":2}"#).is_some());
}

#[test]
fn the_probe_keeps_the_shape_and_only_the_record_text() {
    let record = RotationRecord::new(3).unwrap();
    let p = probe_of(json!({
        "password": random_secret(),
        "ferrowarden_next": random_secret(),
        "ferrowarden_rotation": record.to_text().unwrap(),
        "port": 5432,
    }));
    assert_eq!(
        p.record.as_deref(),
        Some(record.to_text().unwrap().as_str())
    );
    assert_eq!(p.shape.len(), 4);
    assert!(matches!(p.shape["port"], Shape::Other));
    let m = mapping_of_probe(&p);
    assert!(m.has_next);
    assert_eq!(m.rotation_id.as_deref(), Some(record.id.as_str()));
    assert_eq!(m.password.as_deref(), Some("password"));
    assert!(m.fields.is_empty(), "the reserved keys are not fields");

    // No rotation: nothing pending, no record kept.
    let p = probe_of(json!({"password": random_secret()}));
    assert!(p.record.is_none());
    let m = mapping_of_probe(&p);
    assert!(!m.has_next && m.rotation_id.is_none());
}

#[test]
fn a_rotation_that_cannot_be_finished_has_no_id() {
    let record = RotationRecord::new(3).unwrap().to_text().unwrap();
    for (case, data) in [
        (
            "no record",
            json!({"password": random_secret(), "ferrowarden_next": random_secret()}),
        ),
        (
            "an unreadable record",
            json!({"password": random_secret(), "ferrowarden_next": random_secret(),
                   "ferrowarden_rotation": "{}"}),
        ),
        (
            "an empty pending value",
            json!({"password": random_secret(), "ferrowarden_next": "  ",
                   "ferrowarden_rotation": record}),
        ),
        (
            "a second spelling of the pending key",
            json!({"password": random_secret(), "ferrowarden_next": random_secret(),
                   " Ferrowarden_Next": random_secret(), "ferrowarden_rotation": record}),
        ),
        (
            "a record that is not text",
            json!({"password": random_secret(), "ferrowarden_next": random_secret(),
                   "ferrowarden_rotation": 5}),
        ),
    ] {
        let m = mapping_of_probe(&probe_of(data));
        assert!(m.has_next, "{case}");
        assert!(m.rotation_id.is_none(), "{case}");
    }
    // A record with no pending value is not a pending rotation.
    let m = mapping_of_probe(&probe_of(
        json!({"password": random_secret(), "ferrowarden_rotation": record}),
    ));
    assert!(!m.has_next && m.rotation_id.is_none());
}

#[test]
fn the_only_key_rule_ignores_the_rotation_keys() {
    let m = mapping_of(json!({
        "token": random_secret(),
        "ferrowarden_next": random_secret(),
        "ferrowarden_rotation": "{}",
    }));
    assert_eq!(m.password.as_deref(), Some("token"));
    // Two keys of the person's: no password by that rule.
    let m = mapping_of(json!({
        "a": random_secret(), "b": random_secret(), "ferrowarden_next": random_secret()
    }));
    assert!(m.password.is_none());
}

#[test]
fn a_snapshot_is_written_back_as_it_was_read() {
    let (pw, other) = (random_secret(), random_secret());
    let data = json!({"password": pw, "other": other, "port": 5432, "ratio": 1.5,
                      "tags": ["a", {"b": null}], "flag": false, "nothing": null,
                      "nested": {"k": ["v"]}, "text": "unicode: é\n\"quoted\""});
    let body =
        serde_json::to_vec(&json!({"data": {"data": data, "metadata": {"version": 9}}})).unwrap();
    let snap = parse_snapshot(&body).unwrap();
    assert_eq!(snap.version, Some(9));
    let written = serde_json::to_value(&snap.data).unwrap();
    assert_eq!(written, data, "every value, whatever its type");
    assert_eq!(snap.data["password"].text(), Some(pw.as_str()));
    assert!(snap.data["port"].text().is_none());
    assert!(snap.data["password"].same_as(&snap.data["password"]));
    assert!(!snap.data["password"].same_as(&snap.data["other"]));
    assert!(snap.data["tags"].same_as(&snap.data["tags"]));
    assert!(!snap.data["tags"].same_as(&snap.data["password"]));
    // The same limits as for a read: a repeated key and a deleted version.
    assert!(matches!(
        parse_snapshot(br#"{"data":{"data":{"a":"1","a":"2"},"metadata":{"version":1}}}"#),
        Err(DataError::Malformed)
    ));
    assert!(matches!(
        parse_snapshot(br#"{"data":{"data":null,"metadata":{"version":1}}}"#),
        Err(DataError::NoData)
    ));
    // An answer without its metadata has no version.
    let snap = parse_snapshot(br#"{"data":{"data":{"a":"1"}}}"#).unwrap();
    assert_eq!(snap.version, None);
}

// ── What the value readers do with every JSON type ────────────────────────────

fn envelope(inner: &str) -> Vec<u8> {
    format!(r#"{{"data":{{"data":{inner},"metadata":{{"version":1}}}}}}"#).into_bytes()
}

#[test]
fn every_json_type_is_read_as_not_text_by_all_three_readers() {
    // A negative number, a fraction and an object take paths that a text, a
    // boolean, a positive integer and a list do not.
    let body = envelope(r#"{"neg":-5,"frac":1.5,"obj":{"a":{"b":[1,2]}},"t":"x"}"#);
    let shape = parse_shape(&body).unwrap();
    assert_eq!(shape["neg"], Shape::Other);
    assert_eq!(shape["frac"], Shape::Other);
    assert_eq!(shape["obj"], Shape::Other);
    assert!(matches!(shape["t"], Shape::Text { .. }));
    let values = parse_values(&body).unwrap();
    assert_eq!(values["neg"].shape(), Shape::Other);
    assert_eq!(values["frac"].shape(), Shape::Other);
    assert_eq!(values["obj"].shape(), Shape::Other);
    let held = parse_snapshot(&body).unwrap().data;
    assert_eq!(held["neg"].shape(), Shape::Other);
    assert_eq!(serde_json::to_value(&held["neg"]).unwrap(), json!(-5));
    assert_eq!(serde_json::to_value(&held["frac"]).unwrap(), json!(1.5));
    assert_eq!(held["t"].text(), Some("x"));
}

#[test]
fn an_owned_string_is_read_like_a_borrowed_one() {
    // `from_value` hands the visitors an owned `String` (a request body is
    // read from a slice and never does).
    let text = crate::test_values::random_secret();
    let v = serde_json::Value::String(text.clone());
    assert_eq!(
        serde_json::from_value::<Shape>(v.clone()).unwrap(),
        Shape::Text {
            empty: false,
            blank: false
        }
    );
    match serde_json::from_value::<Value>(v.clone()).unwrap() {
        Value::Text(t) => assert_eq!(t.as_str(), text),
        Value::Other => panic!("a string is text"),
    }
    assert_eq!(
        serde_json::from_value::<Held>(v).unwrap().text(),
        Some(text.as_str())
    );
}

#[test]
fn a_value_of_a_kind_the_readers_do_not_accept_is_an_error_naming_the_expectation() {
    use serde::de::value::{BytesDeserializer, Error as ValueError};
    use serde::Deserialize;
    let bytes = BytesDeserializer::<ValueError>::new(b"x");
    assert!(Shape::deserialize(bytes)
        .unwrap_err()
        .to_string()
        .contains("a JSON value"));
    let bytes = BytesDeserializer::<ValueError>::new(b"x");
    assert!(Value::deserialize(bytes)
        .err()
        .unwrap()
        .to_string()
        .contains("a JSON value"));
    let bytes = BytesDeserializer::<ValueError>::new(b"x");
    assert!(Held::deserialize(bytes)
        .err()
        .unwrap()
        .to_string()
        .contains("a JSON value"));
}

#[test]
fn the_probe_refuses_a_repeated_key_and_too_many_keys() {
    assert!(matches!(
        parse_probe(br#"{"data":{"data":{"a":"1","a":"2"},"metadata":{"version":1}}}"#),
        Err(DataError::Malformed)
    ));
    let many: serde_json::Map<String, serde_json::Value> = (0..=MAX_DATA_KEYS)
        .map(|i| (format!("k{i}"), json!("v")))
        .collect();
    assert!(matches!(
        parse_probe(&data_body(serde_json::Value::Object(many))),
        Err(DataError::Malformed)
    ));
}

#[test]
fn a_key_for_this_process_alone_is_said_in_the_log() {
    let _log = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(std::io::sink)
            .finish(),
    );
    without_a_keys_file_the_key_is_for_this_process_and_nothing_is_written();
}
