use super::super::api::{RawLogin, RawUri};
use super::super::enc::test_support::{encrypt2, key};
use super::*;
use crate::vault::model::{FieldLookup, APPROVAL_FIELD};

// Stand-in secrets: random, made once per test run (no literal in the source).
macro_rules! stand_in {
    ($name:ident, $make:expr) => {
        fn $name() -> &'static str {
            static SLOT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
            SLOT.get_or_init($make).as_str()
        }
    };
}
stand_in!(pass, crate::test_values::random_secret);
stand_in!(notes, crate::test_values::random_secret);
stand_in!(hidden_field, crate::test_values::random_secret);
stand_in!(pending, crate::test_values::random_secret);
// A base32 TOTP seed of 16 characters.
stand_in!(totp_seed, || {
    const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    crate::test_values::random_bytes::<16>()
        .iter()
        .map(|b| char::from(BASE32[usize::from(b & 31)]))
        .collect()
});

// A synthetic vault: the user key, one organisation key, and items
// encrypted the way a client does (with and without per-item keys).
struct Vault {
    ring: KeyRing,
    user: SymKey,
    org: SymKey,
}

fn vault() -> Vault {
    let mut org = HashMap::new();
    org.insert("org1".to_string(), key(40));
    Vault {
        ring: KeyRing {
            user: key(1),
            rsa: None,
            org,
        },
        user: key(1),
        org: key(40),
    }
}

fn e(k: &SymKey, s: &str) -> Option<String> {
    Some(encrypt2(k, s.as_bytes()))
}

fn login(k: &SymKey) -> RawCipher {
    RawCipher {
        id: "id-1".into(),
        organization_id: None,
        item_type: 1,
        reprompt: 0,
        name: e(k, "grafana"),
        notes: e(k, notes()),
        key: None,
        deleted_date: None,
        archived_date: None,
        creation_date: None,
        revision_date: None,
        view_password: None,
        collection_ids: Vec::new(),
        card: None,
        ssh_key: None,
        login: Some(RawLogin {
            username: e(k, "USER"),
            password: e(k, pass()),
            totp: e(k, totp_seed()),
            uris: Some(vec![
                RawUri {
                    uri: e(k, "https://a.example"),
                    match_type: None,
                },
                RawUri {
                    uri: e(k, "^re$"),
                    match_type: Some(4),
                },
                RawUri {
                    uri: e(k, "https://never.example"),
                    match_type: Some(5),
                },
                RawUri {
                    uri: e(k, "b.example"),
                    match_type: Some(0),
                },
            ]),
            password_revision_date: None,
        }),
        fields: Some(vec![
            RawField {
                name: e(k, "api"),
                value: e(k, hidden_field()),
                field_type: 1,
                linked_id: None,
            },
            RawField {
                name: e(k, "lu"),
                value: None,
                field_type: 3,
                linked_id: Some(100),
            },
            RawField {
                name: e(k, "lp"),
                value: None,
                field_type: 3,
                linked_id: Some(101),
            },
            RawField {
                name: e(k, "dup"),
                value: e(k, "1"),
                field_type: 0,
                linked_id: None,
            },
            RawField {
                name: e(k, "dup"),
                value: e(k, "2"),
                field_type: 0,
                linked_id: None,
            },
            RawField {
                name: e(k, "unknown"),
                value: e(k, "x"),
                field_type: 9,
                linked_id: None,
            },
        ]),
    }
}

#[test]
fn metadata_lists_what_the_item_offers() {
    let v = vault();
    let (name, entry) = build_metadata(&v.ring.view(), &login(&v.user)).unwrap();
    assert_eq!(name, "grafana");
    assert_eq!(entry.kind, ItemKind::Login);
    assert_eq!(entry.uris, vec!["https://a.example", "b.example"]);
    assert!(entry.has_username && entry.has_password && entry.has_totp && entry.has_notes);
    assert!(!entry.reprompt);
    let names: Vec<_> = entry
        .fields
        .iter()
        .map(|f| (f.name.as_str(), f.kind))
        .collect();
    assert_eq!(
        names,
        vec![
            ("api", FieldKind::Hidden),
            ("lu", FieldKind::LinkedUsername),
            ("lp", FieldKind::LinkedPassword),
            ("dup", FieldKind::Text),
            ("dup", FieldKind::Text),
        ],
        "unknown field types are not offered"
    );
    // No secret in the debug form.
    let dbg = format!("{entry:?}");
    assert!(!dbg.contains(pass()) && !dbg.contains(&totp_seed()[..4]));
}

#[test]
fn bindings_field_overrides_uris_and_is_hidden() {
    let v = vault();
    let mut c = login(&v.user);
    c.fields = Some(vec![RawField {
        name: e(&v.user, BINDINGS_FIELD),
        value: e(
            &v.user,
            "https://api.example, ssh://host\nhttps://m.example",
        ),
        field_type: 0,
        linked_id: None,
    }]);
    let (_, entry) = build_metadata(&v.ring.view(), &c).unwrap();
    assert_eq!(
        entry.uris,
        vec!["https://api.example", "ssh://host", "https://m.example"]
    );
    assert!(entry.fields.is_empty());
}

#[test]
fn secure_notes_and_presence_flags() {
    let v = vault();
    let c = RawCipher {
        item_type: 2,
        login: None,
        fields: None,
        notes: e(&v.user, "body"),
        ..login(&v.user)
    };
    let (_, entry) = build_metadata(&v.ring.view(), &c).unwrap();
    assert_eq!(entry.kind, ItemKind::SecureNote);
    assert!(entry.has_notes && !entry.has_password && !entry.has_username && !entry.has_totp);
    // An empty ciphertext string counts as absent.
    let mut empty = login(&v.user);
    empty.login.as_mut().unwrap().password = Some(String::new());
    assert!(
        !build_metadata(&v.ring.view(), &empty)
            .unwrap()
            .1
            .has_password
    );
}

#[test]
fn unsupported_kinds_are_not_candidates() {
    let v = vault();
    for t in [0u32, 4, 6, 99, 100_000] {
        let c = RawCipher {
            item_type: t,
            ..login(&v.user)
        };
        assert!(!is_supported_kind(&c), "type {t}");
        assert!(!is_card(&c), "type {t}");
    }
    assert!(is_supported_kind(&login(&v.user)));
    // A card is recognised; whether it is used is `vault.allow_cards`.
    let card = RawCipher {
        item_type: 3,
        ..login(&v.user)
    };
    assert!(is_supported_kind(&card));
    assert!(is_card(&card));
    // So is an SSH key, which only the SSH client reads.
    let ssh = RawCipher {
        item_type: 5,
        ..login(&v.user)
    };
    assert!(is_supported_kind(&ssh));
    assert!(is_ssh_key(&ssh));
    assert!(!is_card(&ssh));
}

#[test]
fn per_item_key_user_and_organisation_paths() {
    let v = vault();
    // User item with its own key.
    let item_key_bytes = crate::test_values::random_bytes::<64>();
    let ik = SymKey::from_slice(&item_key_bytes).unwrap();
    let mut c = login(&ik);
    c.key = Some(encrypt2(&v.user, &item_key_bytes));
    let (name, _) = build_metadata(&v.ring.view(), &c).unwrap();
    assert_eq!(name, "grafana");
    // Value decryption goes through the same key.
    assert_eq!(
        builtin_value(&v.ring.view(), &c, Builtin::Password, 0, "x")
            .unwrap()
            .as_str(),
        pass()
    );

    // Organisation item, with and without its own key.
    let mut o = login(&v.org);
    o.organization_id = Some("org1".into());
    assert!(build_metadata(&v.ring.view(), &o).is_ok());
    let oik_bytes = crate::test_values::random_bytes::<64>();
    let oik = SymKey::from_slice(&oik_bytes).unwrap();
    let mut o2 = login(&oik);
    o2.organization_id = Some("org1".into());
    o2.key = Some(encrypt2(&v.org, &oik_bytes));
    assert!(build_metadata(&v.ring.view(), &o2).is_ok());
    assert_eq!(
        builtin_value(&v.ring.view(), &o2, Builtin::Username, 0, "x")
            .unwrap()
            .as_str(),
        "USER"
    );
}

#[test]
fn fail_closed_reasons() {
    let v = vault();
    let reason_of = |c: &RawCipher| build_metadata(&v.ring.view(), c).unwrap_err();

    // Organisation without a key.
    let mut c = login(&v.org);
    c.organization_id = Some("unknown-org".into());
    assert_eq!(reason_of(&c), reason::MISSING_ORG_KEY);

    // Encrypted with the wrong key: MAC failure.
    assert_eq!(reason_of(&login(&key(77))), "mac_failure");

    // Type 0 name (no MAC): refused, never decrypted.
    let mut c = login(&v.user);
    c.name = Some("0.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==".into());
    assert_eq!(reason_of(&c), "unsupported_encstring_type");

    // Unknown and legacy type numbers.
    for t in ["1", "5", "6", "7", "9", "255"] {
        let mut c = login(&v.user);
        c.name = Some(format!("{t}.AAAA|BBBB|CCCC"));
        assert_eq!(reason_of(&c), "unsupported_encstring_type", "type {t}");
    }

    // Garbage.
    let mut c = login(&v.user);
    c.name = Some("not an encstring".into());
    assert_eq!(reason_of(&c), "malformed_encstring");
    let mut c = login(&v.user);
    c.name = Some("2.!!!|@@@|###".into());
    assert_eq!(reason_of(&c), "malformed_encstring");

    // Per-item key of the wrong length (32 bytes).
    let mut c = login(&v.user);
    c.key = Some(encrypt2(&v.user, &crate::test_values::random_bytes::<32>()));
    assert_eq!(reason_of(&c), "bad_key_length");
    // Per-item key under the wrong wrapping key.
    let mut c = login(&v.user);
    c.key = Some(encrypt2(
        &key(99),
        &crate::test_values::random_bytes::<64>(),
    ));
    assert_eq!(reason_of(&c), reason::ITEM_KEY);

    // A bad URI poisons the item, but a bad non-binding URI does not.
    let mut c = login(&v.user);
    c.login.as_mut().unwrap().uris.as_mut().unwrap()[0].uri = Some("2.AA==|AA==|AA==".into());
    assert_eq!(reason_of(&c), "malformed_encstring");
    let mut c = login(&v.user);
    c.login.as_mut().unwrap().uris.as_mut().unwrap()[1].uri = Some("garbage".into());
    assert!(build_metadata(&v.ring.view(), &c).is_ok());

    // Invalid UTF-8 plaintext in the name.
    let mut c = login(&v.user);
    c.name = Some(encrypt2(&v.user, &[0xff, 0xfe, 0xfd]));
    assert_eq!(reason_of(&c), "invalid_utf8");

    // No name at all.
    let mut c = login(&v.user);
    c.name = None;
    assert_eq!(reason_of(&c), reason::MISSING_NAME);
}

#[test]
fn values_are_decrypted_on_demand() {
    let v = vault();
    let c = login(&v.user);
    let val = |w| builtin_value(&v.ring.view(), &c, w, 59, "x").unwrap();
    assert_eq!(val(Builtin::Password).as_str(), pass());
    assert_eq!(val(Builtin::Username).as_str(), "USER");
    assert_eq!(val(Builtin::Notes).as_str(), notes());
    // TOTP: the code for the secret, not the secret.
    let code = val(Builtin::Totp);
    assert_eq!(code.len(), 6);
    assert!(code.bytes().all(|b| b.is_ascii_digit()));
    assert_ne!(code.as_str(), totp_seed());

    assert_eq!(
        field_value(&v.ring.view(), &c, "api", "x")
            .unwrap()
            .as_str(),
        hidden_field()
    );
    assert_eq!(
        field_value(&v.ring.view(), &c, "lu", "x").unwrap().as_str(),
        "USER"
    );
    assert_eq!(
        field_value(&v.ring.view(), &c, "lp", "x").unwrap().as_str(),
        pass()
    );
    assert!(matches!(
        field_value(&v.ring.view(), &c, "dup", "x"),
        Err(FerroError::AmbiguousField { .. })
    ));
    assert!(matches!(
        field_value(&v.ring.view(), &c, "missing", "x"),
        Err(FerroError::CredentialNotFound(_))
    ));
}

#[test]
fn missing_blank_and_malformed_values_are_not_found() {
    let v = vault();
    let mut c = login(&v.user);
    c.login.as_mut().unwrap().password = e(&v.user, "   ");
    c.login.as_mut().unwrap().totp = e(&v.user, "not base32 !");
    c.login.as_mut().unwrap().username = None;
    c.notes = None;
    for w in [
        Builtin::Password,
        Builtin::Totp,
        Builtin::Username,
        Builtin::Notes,
    ] {
        assert!(
            matches!(
                builtin_value(&v.ring.view(), &c, w, 0, "x"),
                Err(FerroError::CredentialNotFound(_))
            ),
            "{w:?}"
        );
    }
    // A secure note has no login values.
    let n = RawCipher {
        item_type: 2,
        ..login(&v.user)
    };
    assert!(matches!(
        builtin_value(&v.ring.view(), &n, Builtin::Password, 0, "x"),
        Err(FerroError::CredentialNotFound(_))
    ));
}

#[test]
fn a_tampered_value_is_never_decrypted() {
    let v = vault();
    let mut c = login(&v.user);
    // Flip one ciphertext byte of the password: the MAC must reject it.
    let s = c.login.as_ref().unwrap().password.clone().unwrap();
    let (head, rest) = s.split_once('|').unwrap();
    let (ct, mac) = rest.split_once('|').unwrap();
    let mut ct = ct.to_string().into_bytes();
    ct[0] = if ct[0] == b'A' { b'B' } else { b'A' };
    c.login.as_mut().unwrap().password =
        Some(format!("{head}|{}|{mac}", String::from_utf8(ct).unwrap()));
    let err = builtin_value(&v.ring.view(), &c, Builtin::Password, 0, "x").unwrap_err();
    assert!(matches!(err, FerroError::Internal(_)));
    // The message the agent sees carries no detail.
    assert!(!err.to_string().contains("mac"));
}

#[test]
fn debug_of_the_key_ring_shows_no_key() {
    let v = vault();
    let dbg = format!("{:?}", v.ring);
    assert!(dbg.contains("KeyRing") && !dbg.contains("SymKey"));
    let _ = v.org;
}

#[test]
fn only_an_explicit_false_hides_the_password() {
    let k = key(1);
    let mut c = login(&k);
    assert!(!is_password_hidden(&c), "absent: an older server");
    c.view_password = Some(true);
    assert!(!is_password_hidden(&c));
    c.view_password = Some(false);
    assert!(is_password_hidden(&c));
}

// ── The reserved approval field ───────────────────────────────────────────

fn with_approval_field(v: &Vault, value: Option<&str>) -> RawCipher {
    with_named_approval_field(v, APPROVAL_FIELD, value)
}

fn with_named_approval_field(v: &Vault, name: &str, value: Option<&str>) -> RawCipher {
    let mut c = login(&v.user);
    c.fields.as_mut().unwrap().push(RawField {
        name: e(&v.user, name),
        value: value.and_then(|v2| e(&v.user, v2)),
        field_type: 0,
        linked_id: None,
    });
    c
}

#[test]
fn an_item_without_the_approval_field_does_not_need_approval() {
    let v = vault();
    let (_, entry) = build_metadata(&v.ring.view(), &login(&v.user)).unwrap();
    assert!(!entry.approval_required && !entry.approval_field_invalid);
}

#[test]
fn the_value_required_in_any_spelling_needs_approval_and_is_not_a_warning() {
    let v = vault();
    for value in [
        "required",
        "REQUIRED",
        "Required",
        "  required\n",
        "\trequired ",
    ] {
        let (_, entry) =
            build_metadata(&v.ring.view(), &with_approval_field(&v, Some(value))).unwrap();
        assert!(entry.approval_required, "{value:?}");
        assert!(!entry.approval_field_invalid, "{value:?}");
    }
}

#[test]
fn the_field_name_matches_in_any_letter_case_and_with_spaces() {
    let v = vault();
    for name in [
        "Ferrowarden_Approval",
        "FERROWARDEN_APPROVAL",
        " ferrowarden_approval ",
    ] {
        let c = with_named_approval_field(&v, name, Some("required"));
        let (_, entry) = build_metadata(&v.ring.view(), &c).unwrap();
        assert!(entry.approval_required, "{name:?}");
        assert!(
            entry
                .fields
                .iter()
                .all(|f| !f.name.eq_ignore_ascii_case(name.trim())),
            "{name:?} must not be offered as a field"
        );
    }
}

#[test]
fn any_other_value_including_none_still_needs_approval_and_is_flagged() {
    let v = vault();
    // Fail closed: a typo, a no, an empty value or no value all mean required.
    for value in [
        Some("requird"),
        Some("optional"),
        Some("false"),
        Some("no"),
        Some("0"),
        Some("requiredx"),
        Some("not required"),
        Some(""),
        Some("   "),
        None,
    ] {
        let (_, entry) = build_metadata(&v.ring.view(), &with_approval_field(&v, value)).unwrap();
        assert!(entry.approval_required, "{value:?}");
        assert!(entry.approval_field_invalid, "{value:?}");
    }
}

#[test]
fn the_approval_field_is_not_a_field_and_its_value_is_not_kept() {
    let v = vault();
    let c = with_approval_field(&v, Some("required"));
    let (_, entry) = build_metadata(&v.ring.view(), &c).unwrap();
    // Excluded from the custom fields, like the bindings field.
    assert!(entry.fields.iter().all(|f| f.name != APPROVAL_FIELD));
    assert!(matches!(
        entry.field(APPROVAL_FIELD),
        crate::vault::model::FieldLookup::Missing
    ));
    assert_eq!(entry.fields.len(), 5, "the same fields as without it");
    // The other fields and the bindings are unchanged.
    assert_eq!(entry.uris, vec!["https://a.example", "b.example"]);
    let dbg = format!("{entry:?}");
    assert!(!dbg.contains("required\""), "{dbg}");
    // A name the item does not have is "no such field". (The marker's own name
    // is refused by `NativeVault::get_field`, before this helper is reached:
    // see `the_reserved_approval_field_is_not_a_field_to_read` in the backend's
    // tests.)
    let err = field_value(&v.ring.view(), &c, "nope", "x").unwrap_err();
    assert!(matches!(err, FerroError::CredentialNotFound(_)));
}

#[test]
fn the_approval_field_works_on_secure_notes_and_next_to_the_bindings_field() {
    let v = vault();
    let c = RawCipher {
        item_type: 2,
        login: None,
        notes: e(&v.user, "body"),
        fields: Some(vec![
            RawField {
                name: e(&v.user, BINDINGS_FIELD),
                value: e(&v.user, "https://api.example"),
                field_type: 0,
                linked_id: None,
            },
            RawField {
                name: e(&v.user, APPROVAL_FIELD),
                value: e(&v.user, "required"),
                field_type: 0,
                linked_id: None,
            },
        ]),
        ..login(&v.user)
    };
    let (_, entry) = build_metadata(&v.ring.view(), &c).unwrap();
    assert!(entry.approval_required && !entry.approval_field_invalid);
    assert_eq!(entry.uris, vec!["https://api.example"]);
    assert!(entry.fields.is_empty());
}

#[test]
fn an_unreadable_approval_field_leaves_the_item_out_rather_than_unguarded() {
    let v = vault();
    let mut c = with_approval_field(&v, Some("required"));
    // Corrupt the ciphertext of the field's value: the item cannot be read
    // safely, so it is excluded (never offered without its approval rule).
    let last = c.fields.as_mut().unwrap().last_mut().unwrap();
    last.value = Some("2.AAAA|BBBB|CCCC".to_string());
    assert!(build_metadata(&v.ring.view(), &c).is_err());
    // Likewise a name that cannot be decrypted.
    let mut c = with_approval_field(&v, Some("required"));
    let last = c.fields.as_mut().unwrap().last_mut().unwrap();
    last.name = Some("2.AAAA|BBBB|CCCC".to_string());
    assert!(build_metadata(&v.ring.view(), &c).is_err());
}

// ── The reserved pending-rotation field ───────────────────────────────────────

fn with_next_field(v: &Vault, names_and_values: &[(&str, &str)]) -> RawCipher {
    let mut c = login(&v.user);
    for (name, value) in names_and_values {
        c.fields.as_mut().unwrap().push(RawField {
            name: e(&v.user, name),
            value: e(&v.user, value),
            field_type: 1,
            linked_id: None,
        });
    }
    c
}

#[test]
fn an_item_without_a_pending_rotation_has_none() {
    let v = vault();
    let (_, entry) = build_metadata(&v.ring.view(), &login(&v.user)).unwrap();
    assert!(!entry.has_next);
    assert!(entry.collection_ids.is_empty());
}

#[test]
fn a_pending_rotation_is_flagged_and_its_field_is_never_listed() {
    let v = vault();
    let before = build_metadata(&v.ring.view(), &login(&v.user)).unwrap().1;
    for name in [
        "ferrowarden_next",
        "Ferrowarden_Next",
        "  ferrowarden_next  ",
    ] {
        let c = with_next_field(&v, &[(name, "PENDING")]);
        let (_, entry) = build_metadata(&v.ring.view(), &c).unwrap();
        assert!(entry.has_next, "{name:?}");
        // The listing's fields are those of the item without it.
        assert_eq!(entry.fields, before.fields, "{name:?}");
        assert!(matches!(
            entry.field("ferrowarden_next"),
            FieldLookup::Missing
        ));
    }
    // Two of them are still flagged (the vault refuses to guess later).
    let c = with_next_field(&v, &[("ferrowarden_next", "A"), ("ferrowarden_next", "B")]);
    assert!(build_metadata(&v.ring.view(), &c).unwrap().1.has_next);
}

#[test]
fn the_entry_carries_the_collections_of_the_item() {
    let v = vault();
    let mut c = login(&v.user);
    c.collection_ids = vec!["c-1".into(), "c-2".into()];
    let (_, entry) = build_metadata(&v.ring.view(), &c).unwrap();
    assert_eq!(entry.collection_ids, ["c-1", "c-2"]);
}

#[test]
fn the_pending_value_is_read_through_next_and_only_through_it() {
    let v = vault();
    let c = with_next_field(&v, &[("ferrowarden_next", pending())]);
    let value = builtin_value(&v.ring.view(), &c, Builtin::Next, 0, "x").unwrap();
    assert_eq!(value.as_str(), pending());
    // The password is still the password.
    let value = builtin_value(&v.ring.view(), &c, Builtin::Password, 0, "x").unwrap();
    assert_eq!(value.as_str(), pass());
    // The credential map never lists the field (see the test above), so a
    // `field:ferrowarden_next` placeholder is refused before it gets here.
}

#[test]
fn next_without_a_pending_value_is_not_found_and_two_of_them_are_ambiguous() {
    let v = vault();
    let none = builtin_value(&v.ring.view(), &login(&v.user), Builtin::Next, 0, "x");
    assert!(matches!(none, Err(FerroError::CredentialNotFound(_))));

    let two = with_next_field(&v, &[("ferrowarden_next", "A"), ("Ferrowarden_Next", "B")]);
    let err = builtin_value(&v.ring.view(), &two, Builtin::Next, 0, "x").unwrap_err();
    assert!(
        matches!(&err, FerroError::AmbiguousField { field, .. } if field == "ferrowarden_next"),
        "{err}"
    );

    // An empty value, or a value that is not readable, is not handed out.
    let mut empty = with_next_field(&v, &[("ferrowarden_next", "x")]);
    empty.fields.as_mut().unwrap().last_mut().unwrap().value = None;
    assert!(builtin_value(&v.ring.view(), &empty, Builtin::Next, 0, "x").is_err());
    let mut wrong = with_next_field(&v, &[("ferrowarden_next", "x")]);
    wrong.fields.as_mut().unwrap().last_mut().unwrap().value = e(&key(99), "WRONG");
    assert!(builtin_value(&v.ring.view(), &wrong, Builtin::Next, 0, "x").is_err());
}

fn bindings_item(v: &Vault, value: Option<Option<&str>>) -> RawCipher {
    let mut c = login(&v.user);
    c.fields = Some(match value {
        None => vec![],
        // `Some(None)`: the field with no value; `Some(Some(t))`: with `t`.
        Some(value) => vec![RawField {
            name: e(&v.user, BINDINGS_FIELD),
            value: value.and_then(|t| e(&v.user, t)),
            field_type: 0,
            linked_id: None,
        }],
    });
    c
}

#[test]
fn an_empty_bindings_override_clears_the_login_uris_and_a_missing_one_does_not() {
    let v = vault();
    let uris = |c: &RawCipher| build_metadata(&v.ring.view(), c).unwrap().1.uris;
    // No field: the login's own URIs.
    assert_eq!(
        uris(&bindings_item(&v, None)),
        ["https://a.example", "b.example"]
    );
    // The field present with a null value, an empty text, or an encrypted
    // empty text: an empty override, all the same.
    for value in [None, Some(""), Some("  ,\n")] {
        let c = bindings_item(&v, Some(value));
        assert!(uris(&c).is_empty(), "{value:?}");
    }
}

#[test]
fn login_uris_are_not_decoded_when_an_override_exists() {
    let v = vault();
    let mut c = bindings_item(&v, Some(Some("https://api.example")));
    // An old URI that does not decrypt (wrong key).
    c.login.as_mut().unwrap().uris = Some(vec![RawUri {
        uri: e(&key(77), "https://old.example"),
        match_type: None,
    }]);
    let (_, entry) = build_metadata(&v.ring.view(), &c).unwrap();
    assert_eq!(entry.uris, ["https://api.example"]);
    // Without the override the unreadable URI is still what excludes the item.
    c.fields = Some(vec![]);
    assert!(build_metadata(&v.ring.view(), &c).is_err());
}

#[test]
fn unknown_type_custom_fields_are_ignored_by_the_listing_and_the_lookup() {
    let v = vault();
    let mut c = login(&v.user);
    // A supported field and an unknown-type one with the same name.
    c.fields.as_mut().unwrap().push(RawField {
        name: e(&v.user, "api"),
        value: e(&v.user, "other"),
        field_type: 9,
        linked_id: None,
    });
    let (_, entry) = build_metadata(&v.ring.view(), &c).unwrap();
    assert_eq!(entry.fields.iter().filter(|f| f.name == "api").count(), 1);
    // The listed field can be selected: no ambiguity with the unlisted one.
    assert_eq!(
        field_value(&v.ring.view(), &c, "api", "x")
            .unwrap()
            .as_str(),
        hidden_field()
    );
    // A name only the unknown-type field has is not there at all.
    assert!(matches!(
        field_value(&v.ring.view(), &c, "unknown", "x"),
        Err(FerroError::CredentialNotFound(_))
    ));
}

// ── The reserved rotation reminder fields ─────────────────────────────────────

/// A login created on 2026-09-01, its password changed on 2026-10-01, last
/// edited on 2026-11-20, with the given reminder fields: (name, value,
/// field type).
fn with_reminder_fields(v: &Vault, fields: &[(&str, Option<&str>, u32)]) -> RawCipher {
    let mut c = login(&v.user);
    c.creation_date = Some("2026-09-01T10:00:00.000000Z".to_string());
    c.revision_date = Some("2026-11-20T10:00:00.000000Z".to_string());
    c.login.as_mut().unwrap().password_revision_date = Some("2026-10-01T10:00:00.000000Z".into());
    for (name, value, field_type) in fields {
        c.fields.as_mut().unwrap().push(RawField {
            name: e(&v.user, name),
            value: value.and_then(|text| e(&v.user, text)),
            field_type: *field_type,
            linked_id: None,
        });
    }
    c
}

fn due_of(v: &Vault, c: &RawCipher) -> (Option<(String, &'static str)>, bool) {
    let (_, entry) = build_metadata(&v.ring.view(), c).unwrap();
    (
        entry.due.map(|d| (d.date.to_string(), d.rule.as_str())),
        entry.rotation_field_invalid,
    )
}

fn days_due(date: &str) -> Option<(String, &'static str)> {
    Some((date.to_string(), "days"))
}

fn date_due(date: &str) -> Option<(String, &'static str)> {
    Some((date.to_string(), "date"))
}

#[test]
fn an_item_without_reminder_fields_has_no_due_date() {
    let v = vault();
    let (_, entry) = build_metadata(&v.ring.view(), &login(&v.user)).unwrap();
    assert_eq!(entry.due, None);
    assert!(!entry.rotation_field_invalid);
    assert_eq!(entry.revision_date, None);
}

#[test]
fn rotate_days_counts_from_the_password_revision_date() {
    let v = vault();
    // A text field and a hidden one work alike.
    for field_type in [0, 1] {
        let c = with_reminder_fields(&v, &[("ferrowarden_rotate_days", Some("30"), field_type)]);
        assert_eq!(due_of(&v, &c), (days_due("2026-10-31"), false));
    }
}

#[test]
fn rotate_days_counts_from_the_creation_date_while_the_password_never_changed() {
    let v = vault();
    let mut c = with_reminder_fields(&v, &[("ferrowarden_rotate_days", Some("30"), 0)]);
    // Vaultwarden leaves it null until the password is first changed.
    c.login.as_mut().unwrap().password_revision_date = None;
    assert_eq!(due_of(&v, &c), (days_due("2026-10-01"), false));
    // Neither date: nothing to count from, and nothing to fix in the field.
    c.creation_date = None;
    assert_eq!(due_of(&v, &c), (None, false));
}

#[test]
fn rotate_days_of_an_item_without_a_password_counts_from_its_last_edit() {
    let v = vault();
    // A secure note.
    let mut c = with_reminder_fields(&v, &[("ferrowarden_rotate_days", Some("10"), 0)]);
    c.item_type = 2;
    c.login = None;
    assert_eq!(due_of(&v, &c), (days_due("2026-11-30"), false));
    // A login with no password.
    let mut c = with_reminder_fields(&v, &[("ferrowarden_rotate_days", Some("10"), 0)]);
    c.login.as_mut().unwrap().password = None;
    assert_eq!(due_of(&v, &c), (days_due("2026-11-30"), false));
}

#[test]
fn rotate_date_is_the_due_date_whatever_the_item_holds() {
    let v = vault();
    let c = with_reminder_fields(&v, &[("ferrowarden_rotate_date", Some("2026-12-24"), 0)]);
    assert_eq!(due_of(&v, &c), (date_due("2026-12-24"), false));
}

#[test]
fn field_names_match_in_any_case_and_with_stray_spaces() {
    let v = vault();
    let c = with_reminder_fields(
        &v,
        &[
            ("  Ferrowarden_Rotate_Date ", Some(" 2026-12-24 "), 0),
            ("FERROWARDEN_ROTATE_DAYS", Some("500"), 0),
        ],
    );
    // The earlier date wins: the fixed one.
    assert_eq!(due_of(&v, &c), (date_due("2026-12-24"), false));
}

#[test]
fn with_both_fields_the_earlier_date_wins() {
    let v = vault();
    let both = |days: &str, date: &str| {
        let c = with_reminder_fields(
            &v,
            &[
                ("ferrowarden_rotate_days", Some(days), 0),
                ("ferrowarden_rotate_date", Some(date), 0),
            ],
        );
        due_of(&v, &c)
    };
    assert_eq!(both("30", "2026-12-24"), (days_due("2026-10-31"), false));
    assert_eq!(both("90", "2026-12-24"), (date_due("2026-12-24"), false));
}

#[test]
fn an_invalid_value_is_flagged_and_the_other_field_still_applies() {
    let v = vault();
    for (i, days) in ["0", "3651", "30d", "", "-5"].into_iter().enumerate() {
        let c = with_reminder_fields(
            &v,
            &[
                ("ferrowarden_rotate_days", Some(days), 0),
                ("ferrowarden_rotate_date", Some("2026-12-24"), 0),
            ],
        );
        assert_eq!(due_of(&v, &c), (date_due("2026-12-24"), true), "case {i}");
    }
    for (i, date) in ["2026-02-30", "11/12/2026", "2026-1-5", "2026-12-24T09:00"]
        .into_iter()
        .enumerate()
    {
        let c = with_reminder_fields(
            &v,
            &[
                ("ferrowarden_rotate_days", Some("30"), 0),
                ("ferrowarden_rotate_date", Some(date), 0),
            ],
        );
        assert_eq!(due_of(&v, &c), (days_due("2026-10-31"), true), "case {i}");
    }
    // A field with no value at all.
    let c = with_reminder_fields(&v, &[("ferrowarden_rotate_date", None, 0)]);
    assert_eq!(due_of(&v, &c), (None, true));
}

#[test]
fn a_repeated_field_is_invalid_and_not_used() {
    let v = vault();
    let c = with_reminder_fields(
        &v,
        &[
            ("ferrowarden_rotate_days", Some("30"), 0),
            ("Ferrowarden_Rotate_Days", Some("60"), 0),
        ],
    );
    assert_eq!(due_of(&v, &c), (None, true));
    // The other field is not affected by it.
    let c = with_reminder_fields(
        &v,
        &[
            ("ferrowarden_rotate_days", Some("30"), 0),
            ("ferrowarden_rotate_days", Some("30"), 0),
            ("ferrowarden_rotate_date", Some("2026-12-24"), 0),
        ],
    );
    assert_eq!(due_of(&v, &c), (date_due("2026-12-24"), true));
}

#[test]
fn a_boolean_or_linked_reminder_field_is_invalid() {
    let v = vault();
    for field_type in [2u32, 3] {
        let c = with_reminder_fields(
            &v,
            &[("ferrowarden_rotate_date", Some("2026-12-24"), field_type)],
        );
        assert_eq!(due_of(&v, &c), (None, true), "type {field_type}");
    }
}

#[test]
fn a_reminder_value_that_cannot_be_read_flags_the_field_not_the_item() {
    let v = vault();
    let mut c = with_reminder_fields(&v, &[("ferrowarden_rotate_date", Some("2026-12-24"), 0)]);
    c.fields.as_mut().unwrap().last_mut().unwrap().value = Some("2.AAAA|BBBB|CCCC".to_string());
    // The item is still there (an agent can use it), without a due date.
    assert_eq!(due_of(&v, &c), (None, true));
}

#[test]
fn the_reminder_fields_are_never_listed_as_fields() {
    let v = vault();
    let before = build_metadata(&v.ring.view(), &login(&v.user)).unwrap().1;
    let c = with_reminder_fields(
        &v,
        &[
            ("ferrowarden_rotate_days", Some("30"), 0),
            ("ferrowarden_rotate_date", Some("2026-12-24"), 1),
            ("ferrowarden_rotate_date", Some("2026-12-25"), 1),
        ],
    );
    let (_, entry) = build_metadata(&v.ring.view(), &c).unwrap();
    assert_eq!(entry.fields, before.fields);
    assert!(matches!(
        entry.field("ferrowarden_rotate_days"),
        FieldLookup::Missing
    ));
    assert!(matches!(
        entry.field("ferrowarden_rotate_date"),
        FieldLookup::Missing
    ));
}

#[test]
fn the_entry_carries_the_items_last_edit() {
    let v = vault();
    let c = with_reminder_fields(&v, &[]);
    let (_, entry) = build_metadata(&v.ring.view(), &c).unwrap();
    assert_eq!(
        entry.revision_date.map(|t| t.to_rfc3339()),
        Some("2026-11-20T10:00:00+00:00".to_string())
    );
}

// ── The reserved run-windows field ────────────────────────────────────────

#[test]
fn the_windows_field_is_read_strictly_and_is_not_a_field() {
    use crate::windows::{ItemWindows, WINDOWS_FIELD};
    let v = vault();
    let (_, plain) = build_metadata(&v.ring.view(), &login(&v.user)).unwrap();
    assert_eq!(plain.windows, ItemWindows::Absent);
    for (name, value, valid) in [
        (WINDOWS_FIELD, Some("Mon-Fri 02:00-05:00"), true),
        (WINDOWS_FIELD, Some("02:00-05:00; Sat 00:00-06:00"), true),
        (" Ferrowarden_Windows ", Some("22:00-02:00"), true),
        (WINDOWS_FIELD, Some("soon"), false),
        (WINDOWS_FIELD, Some("24:00-05:00"), false),
        (WINDOWS_FIELD, Some(""), false),
        (WINDOWS_FIELD, None, false),
    ] {
        let c = with_named_approval_field(&v, name, value);
        let (_, entry) = build_metadata(&v.ring.view(), &c).unwrap();
        assert_eq!(
            matches!(entry.windows, ItemWindows::Set(_)),
            valid,
            "{name:?} {value:?}"
        );
        assert_eq!(
            entry.windows == ItemWindows::Invalid,
            !valid,
            "{name:?} {value:?}"
        );
        // Not a field, and no approval by itself.
        assert_eq!(entry.fields.len(), plain.fields.len(), "{name:?}");
        assert!(!entry.approval_required, "{name:?}");
    }
    // Given twice, it is unreadable.
    let mut c = with_named_approval_field(&v, WINDOWS_FIELD, Some("02:00-05:00"));
    c.fields.as_mut().unwrap().push(RawField {
        name: e(&v.user, "FERROWARDEN_WINDOWS"),
        value: e(&v.user, "02:00-05:00"),
        field_type: 0,
        linked_id: None,
    });
    let (_, entry) = build_metadata(&v.ring.view(), &c).unwrap();
    assert_eq!(entry.windows, ItemWindows::Invalid);
}

#[test]
fn windows_that_do_not_decrypt_keep_the_item_flagged_unreadable() {
    use crate::windows::{ItemWindows, WINDOWS_FIELD};
    let v = vault();
    // A well-formed ciphertext type with garbage in it, and plain nonsense.
    for bad in ["2.AAAA|AAAA|AAAA", "not a ciphertext"] {
        let mut c = login(&v.user);
        c.fields.as_mut().unwrap().push(RawField {
            name: e(&v.user, WINDOWS_FIELD),
            value: Some(bad.to_string()),
            field_type: 0,
            linked_id: None,
        });
        // The item is still built (a duplicate name still sees it), and its
        // windows are unreadable: never absent.
        let (_, entry) = build_metadata(&v.ring.view(), &c).unwrap();
        assert_eq!(entry.windows, ItemWindows::Invalid, "{bad:?}");
    }
}

// ── The reserved grant-cap field ──────────────────────────────────────────

#[test]
fn the_grant_cap_field_is_read_and_is_not_a_field() {
    use crate::vault::model::{ApprovalCap, APPROVAL_MAX_MINUTES_FIELD};
    let v = vault();
    let (_, plain) = build_metadata(&v.ring.view(), &login(&v.user)).unwrap();
    assert_eq!(plain.approval_cap, ApprovalCap::Absent);
    for (name, value, want) in [
        (
            APPROVAL_MAX_MINUTES_FIELD,
            Some("15"),
            ApprovalCap::Minutes(15),
        ),
        (
            APPROVAL_MAX_MINUTES_FIELD,
            Some(" 0 "),
            ApprovalCap::Minutes(0),
        ),
        (
            " Ferrowarden_Approval_Max_Minutes ",
            Some("30"),
            ApprovalCap::Minutes(30),
        ),
        (
            APPROVAL_MAX_MINUTES_FIELD,
            Some("soon"),
            ApprovalCap::Invalid,
        ),
        (APPROVAL_MAX_MINUTES_FIELD, Some("-5"), ApprovalCap::Invalid),
        (APPROVAL_MAX_MINUTES_FIELD, Some(""), ApprovalCap::Invalid),
        (APPROVAL_MAX_MINUTES_FIELD, None, ApprovalCap::Invalid),
    ] {
        let c = with_named_approval_field(&v, name, value);
        let (_, entry) = build_metadata(&v.ring.view(), &c).unwrap();
        assert_eq!(entry.approval_cap, want, "{name:?} {value:?}");
        // Not a field, and no approval by itself.
        assert_eq!(entry.fields.len(), plain.fields.len(), "{name:?}");
        assert!(!entry.approval_required, "{name:?}");
    }
    // Given twice, it is unreadable.
    let mut c = with_named_approval_field(&v, APPROVAL_MAX_MINUTES_FIELD, Some("15"));
    c.fields.as_mut().unwrap().push(RawField {
        name: e(&v.user, "FERROWARDEN_APPROVAL_MAX_MINUTES"),
        value: e(&v.user, "15"),
        field_type: 0,
        linked_id: None,
    });
    let (_, entry) = build_metadata(&v.ring.view(), &c).unwrap();
    assert_eq!(entry.approval_cap, ApprovalCap::Invalid);
}
