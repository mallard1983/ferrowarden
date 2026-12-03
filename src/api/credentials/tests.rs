use super::*;
use crate::proxy::placeholder::scan;
use crate::vault::model::FieldInfo;

/// A fixed day: the tests do not depend on the date they run on.
fn today() -> chrono::NaiveDate {
    chrono::NaiveDate::from_ymd_opt(2026, 11, 29).unwrap()
}

fn field(name: &str, kind: FieldKind) -> FieldInfo {
    FieldInfo {
        name: name.into(),
        kind,
    }
}

#[test]
fn detail_offers_ready_placeholders_that_parse_back() {
    let mut e = CredentialEntry::login("1", &["https://pve.lan:8006"]);
    e.has_username = true;
    e.has_totp = true;
    e.fields = vec![
        field("api secret", FieldKind::Hidden),
        field("flag", FieldKind::Boolean),
        field("dup", FieldKind::Text),
        field("dup", FieldKind::Text),
        field("card", FieldKind::LinkedOther),
    ];
    let d = detail("Proxmox (prod)", &[e], today());
    assert_eq!(d.kind, Some("login"));
    assert_eq!(d.placeholder.as_deref(), Some("{{vault:'Proxmox (prod)'}}"));
    assert_eq!(
        d.username.as_deref(),
        Some("{{vault:'Proxmox (prod)':username}}")
    );
    assert_eq!(d.totp.as_deref(), Some("{{vault:'Proxmox (prod)':totp}}"));
    assert_eq!(d.notes, None);
    assert_eq!(
        d.fields["api secret"],
        "{{vault:'Proxmox (prod)':field:'api secret'}}"
    );
    assert!(d.fields.contains_key("flag"));
    assert!(d.unavailable_fields["dup"].starts_with("ambiguous"));
    assert!(d.unavailable_fields.contains_key("card"));
    assert_eq!(d.bound_to, vec!["https://pve.lan:8006"]);
    // Every offered placeholder parses back to this item.
    for p in [&d.placeholder, &d.username, &d.totp]
        .into_iter()
        .flatten()
        .chain(d.fields.values())
    {
        let occ = scan(p).unwrap();
        assert_eq!(occ.len(), 1);
        assert!(
            matches!(&occ[0].token, crate::proxy::placeholder::Token::Vault(p) if p.item == "Proxmox (prod)")
        );
    }
}

#[test]
fn detail_marks_ambiguous_and_reprompt_items_unavailable() {
    let a = CredentialEntry::login("1", &[]);
    let d = detail("same", &[a.clone(), a], today());
    assert!(d.unavailable.unwrap().starts_with("ambiguous: 2"));
    assert!(d.placeholder.is_none() && d.kind.is_none());

    let mut rp = CredentialEntry::login("2", &["https://x.example"]);
    rp.reprompt = true;
    let d = detail("guarded", &[rp], today());
    assert!(d.unavailable.unwrap().contains("re-prompt"));
    assert!(d.placeholder.is_none());
}

fn q(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

#[test]
fn detail_param_accepts_existing_values() {
    assert!(!parse_detail(&[]).unwrap());
    for v in ["", "1", "true", "TRUE", "yes"] {
        assert!(parse_detail(&q(&[("detail", v)])).unwrap(), "{v}");
    }
    for v in ["false", "0", "no", "bogus"] {
        assert!(!parse_detail(&q(&[("detail", v)])).unwrap(), "{v}");
    }
}

#[test]
fn detail_param_rejects_unknown_and_repeated() {
    assert!(parse_detail(&q(&[("detial", "true")])).is_err());
    assert!(parse_detail(&q(&[("detail", "true"), ("x", "1")])).is_err());
    assert!(parse_detail(&q(&[("detail", "true"), ("detail", "false")])).is_err());
    assert!(parse_detail(&q(&[("detail", "true"), ("detail", "true")])).is_err());
    assert!(parse_detail(&q(&[("Detail", "true")])).is_err());
}

#[test]
fn detail_secure_note() {
    let mut n = CredentialEntry::login("3", &["https://n.example"]);
    n.kind = ItemKind::SecureNote;
    n.has_password = false;
    n.has_notes = true;
    n.fields = vec![field("token", FieldKind::Hidden)];
    let d = detail("note", &[n], today());
    assert_eq!(d.kind, Some("secure_note"));
    assert!(d.placeholder.is_none());
    assert_eq!(d.notes.as_deref(), Some("{{vault:note:notes}}"));
    assert_eq!(d.fields["token"], "{{vault:note:field:token}}");
}

#[test]
fn detail_shows_the_next_placeholder_and_the_flag_only_while_a_rotation_is_pending() {
    let mut e = CredentialEntry::login("1", &["https://a.example"]);
    let d = detail("svc", &[e.clone()], today());
    assert_eq!(d.next, None);
    assert!(!d.rotation_pending);
    let json = serde_json::to_value(&d).unwrap();
    assert!(json.get("next").is_none() && json.get("rotation_pending").is_none());

    e.has_next = true;
    let d = detail("Service (prod)", &[e.clone()], today());
    assert_eq!(d.next.as_deref(), Some("{{vault:'Service (prod)':next}}"));
    assert!(d.rotation_pending);
    assert_eq!(d.placeholder.as_deref(), Some("{{vault:'Service (prod)'}}"));
    let json = serde_json::to_value(&d).unwrap();
    assert_eq!(json["rotation_pending"], true);
    assert_eq!(json["next"], "{{vault:'Service (prod)':next}}");
    // It parses back to the same item with the `next` selector.
    let occ = scan(d.next.as_deref().unwrap()).unwrap();
    assert!(matches!(
        &occ[0].token,
        crate::proxy::placeholder::Token::Vault(p)
            if p.item == "Service (prod)" && p.selector == Selector::Next
    ));
    // Not for an item that cannot be used (re-prompt) or a note.
    e.reprompt = true;
    assert_eq!(detail("svc", &[e.clone()], today()).next, None);
    e.reprompt = false;
    e.kind = ItemKind::SecureNote;
    assert_eq!(detail("svc", &[e], today()).next, None);
}

#[test]
fn a_rotation_id_whose_pending_value_a_person_replaced_is_not_listed() {
    let mut e = CredentialEntry::login("1", &["https://a.example"]);
    e.has_next = true;
    e.rotation_id = Some("r1".to_string());
    assert_eq!(
        detail("svc", &[e.clone()], today()).rotation_id.as_deref(),
        Some("r1")
    );
    // The record names another value than the one on the item: still
    // pending, but no id to commit with.
    e.next_replaced = true;
    let d = detail("svc", &[e], today());
    assert!(d.rotation_pending);
    assert_eq!(d.rotation_id, None);
    assert!(serde_json::to_value(&d)
        .unwrap()
        .get("rotation_id")
        .is_none());
}

// ── Rotation reminders ────────────────────────────────────────────────────────

fn due_on(y: i32, m: u32, d: u32) -> crate::vault::rotation::RotationDue {
    crate::vault::rotation::RotationDue {
        date: chrono::NaiveDate::from_ymd_opt(y, m, d).unwrap(),
        rule: crate::vault::rotation::RotationRule::Date,
    }
}

#[test]
fn the_listing_shows_a_due_date_and_when_it_is_time_to_rotate() {
    // Today is 2026-11-29. (due date, rotation_due, rotation_overdue)
    for (due, rotation_due, overdue) in [
        ((2027, 3, 1), false, false),
        ((2026, 12, 7), false, false), // 8 days left
        ((2026, 12, 6), true, false),  // 7 days left
        ((2026, 11, 30), true, false),
        ((2026, 11, 29), true, false), // today
        ((2026, 11, 28), true, true),
        ((2025, 1, 1), true, true),
    ] {
        let mut e = CredentialEntry::login("1", &["https://a.example"]);
        e.due = Some(due_on(due.0, due.1, due.2));
        let d = detail("svc", &[e], today());
        assert_eq!(
            d.due_date.as_deref(),
            Some(format!("{:04}-{:02}-{:02}", due.0, due.1, due.2).as_str())
        );
        assert_eq!(
            (d.rotation_due, d.rotation_overdue),
            (rotation_due, overdue),
            "{due:?}"
        );
    }
}

#[test]
fn an_item_without_a_due_date_has_none_of_the_rotation_keys() {
    let e = CredentialEntry::login("1", &["https://a.example"]);
    let json = serde_json::to_value(detail("svc", &[e], today())).unwrap();
    for key in ["due_date", "rotation_due", "rotation_overdue"] {
        assert!(json.get(key).is_none(), "{key}");
    }
}

#[test]
fn the_rotation_keys_are_plain_json() {
    let mut e = CredentialEntry::login("1", &["https://a.example"]);
    e.due = Some(due_on(2026, 11, 20));
    let json = serde_json::to_value(detail("svc", &[e], today())).unwrap();
    assert_eq!(json["due_date"], "2026-11-20");
    assert_eq!(json["rotation_due"], true);
    assert_eq!(json["rotation_overdue"], true);
    // A date that is far off: only the date.
    let mut e = CredentialEntry::login("1", &["https://a.example"]);
    e.due = Some(due_on(2027, 5, 1));
    let json = serde_json::to_value(detail("svc", &[e], today())).unwrap();
    assert_eq!(json["due_date"], "2027-05-01");
    assert!(json.get("rotation_due").is_none());
}

#[test]
fn an_ambiguous_name_shows_no_due_date() {
    let mut a = CredentialEntry::login("1", &["https://a.example"]);
    a.due = Some(due_on(2026, 11, 20));
    let d = detail("twin", &[a.clone(), a], today());
    assert!(d.unavailable.is_some());
    assert_eq!(d.due_date, None);
}

#[test]
fn a_card_lists_only_the_values_it_holds() {
    let mut c = CredentialEntry::login("4", &["https://pay.example"]);
    c.kind = ItemKind::Card;
    c.has_password = false;
    c.card = crate::vault::model::CardParts {
        number: true,
        brand: true,
        ..Default::default()
    };
    let d = detail("Visa", &[c], today());
    assert_eq!(d.approval, Some("every_use"));
    let listed: Vec<&str> = d.card.keys().copied().collect();
    assert_eq!(listed, ["brand", "number"]);
    assert_eq!(d.card["number"], "{{vault:Visa:number}}");
    assert!(d.placeholder.is_none());
}

#[test]
fn a_linked_field_on_an_item_that_is_not_a_login_is_not_offered() {
    let mut n = CredentialEntry::login("3", &["https://n.example"]);
    n.kind = ItemKind::SecureNote;
    n.has_password = false;
    n.fields = vec![
        field("as user", FieldKind::LinkedUsername),
        field("as password", FieldKind::LinkedPassword),
        field("plain", FieldKind::Text),
    ];
    let d = detail("note", &[n], today());
    assert_eq!(d.fields.keys().collect::<Vec<_>>(), ["plain"]);
    for name in ["as user", "as password"] {
        assert_eq!(
            d.unavailable_fields[name], "linked field on a non-login item",
            "{name}"
        );
    }
}
