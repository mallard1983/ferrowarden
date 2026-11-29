use super::*;

fn day(y: i32, m: u32, d: u32) -> NaiveDate {
    NaiveDate::from_ymd_opt(y, m, d).unwrap()
}

fn text(s: &str) -> FieldValue {
    FieldValue::Text(s.to_string())
}

#[test]
fn field_names_match_trimmed_and_in_any_case() {
    for name in [
        "ferrowarden_rotate_days",
        "  Ferrowarden_Rotate_Days ",
        "FERROWARDEN_ROTATE_DAYS",
    ] {
        assert!(is_rotate_days_field_name(name), "{name:?}");
        assert!(is_rotation_reminder_field_name(name), "{name:?}");
        assert!(!is_rotate_date_field_name(name), "{name:?}");
    }
    for name in ["\tferrowarden_rotate_date\n", "Ferrowarden_Rotate_DATE"] {
        assert!(is_rotate_date_field_name(name), "{name:?}");
        assert!(is_rotation_reminder_field_name(name), "{name:?}");
        assert!(!is_rotate_days_field_name(name), "{name:?}");
    }
    for name in [
        "ferrowarden_rotate",
        "ferrowarden_rotate_days_",
        "x_ferrowarden_rotate_date",
        "",
    ] {
        assert!(!is_rotation_reminder_field_name(name), "{name:?}");
    }
}

#[test]
fn rotate_days_takes_whole_numbers_from_1_to_3650() {
    for (value, want) in [
        ("1", Some(1)),
        ("30", Some(30)),
        ("  90 ", Some(90)),
        ("090", Some(90)),
        ("3650", Some(3650)),
        ("0", None),
        ("3651", None),
        ("-1", None),
        ("+30", None),
        ("30d", None),
        ("30 days", None),
        ("3.5", None),
        ("1e2", None),
        ("", None),
        ("   ", None),
        ("99999999999", None),
        ("٣٠", None),
    ] {
        assert_eq!(parse_rotate_days(value), want, "{value:?}");
    }
}

#[test]
fn rotate_date_is_iso_and_a_real_calendar_date() {
    for (value, want) in [
        ("2026-12-31", Some(day(2026, 12, 31))),
        (" 2026-01-05 ", Some(day(2026, 1, 5))),
        ("2028-02-29", Some(day(2028, 2, 29))),
        ("2026-02-30", None),
        ("2026-02-29", None),
        ("2026-13-01", None),
        ("2026-00-10", None),
        ("2026-04-31", None),
        ("11/12/2026", None),
        ("2026-1-5", None),
        ("26-01-05", None),
        ("2026/01/05", None),
        ("20260105", None),
        ("2026-01-05T10:00:00Z", None),
        ("2026-01-05 10:00", None),
        ("2026-01-05, renew", None),
        ("+026-01-05", None),
        ("", None),
    ] {
        assert_eq!(parse_rotate_date(value), want, "{value:?}");
    }
}

#[test]
fn days_count_from_the_last_change() {
    let (due, invalid) = resolve(&text("90"), &FieldValue::Absent, Some(day(2026, 11, 1)));
    assert!(!invalid);
    assert_eq!(
        due,
        Some(RotationDue {
            date: day(2027, 1, 30),
            rule: RotationRule::Days
        })
    );
    // Without a date to count from there is nothing to track, and nothing
    // wrong with the field.
    assert_eq!(
        resolve(&text("90"), &FieldValue::Absent, None),
        (None, false)
    );
}

#[test]
fn a_fixed_date_is_the_due_date() {
    let (due, invalid) = resolve(&FieldValue::Absent, &text("2026-12-24"), None);
    assert!(!invalid);
    assert_eq!(
        due,
        Some(RotationDue {
            date: day(2026, 12, 24),
            rule: RotationRule::Date
        })
    );
}

#[test]
fn with_both_set_the_earlier_date_wins() {
    let last = Some(day(2026, 11, 1));
    // 30 days: 2026-12-01, before the fixed date.
    let (due, invalid) = resolve(&text("30"), &text("2026-12-24"), last);
    assert!(!invalid);
    assert_eq!(due.unwrap().rule, RotationRule::Days);
    assert_eq!(due.unwrap().date, day(2026, 12, 1));
    // 90 days: 2027-01-30, after the fixed date.
    let (due, _) = resolve(&text("90"), &text("2026-12-24"), last);
    assert_eq!(due.unwrap().rule, RotationRule::Date);
    assert_eq!(due.unwrap().date, day(2026, 12, 24));
    // The same day: the one that is not a fixed date, either is fine, but it
    // must be one of them.
    let (due, _) = resolve(&text("30"), &text("2026-12-01"), last);
    assert_eq!(due.unwrap().date, day(2026, 12, 1));
}

#[test]
fn an_invalid_field_is_flagged_and_the_other_still_applies() {
    let last = Some(day(2026, 11, 1));
    for bad_days in [
        text("0"),
        text("3651"),
        text("30d"),
        text(""),
        FieldValue::Invalid,
    ] {
        let (due, invalid) = resolve(&bad_days, &text("2026-12-24"), last);
        assert!(invalid, "{bad_days:?}");
        assert_eq!(due.unwrap().rule, RotationRule::Date, "{bad_days:?}");
    }
    for bad_date in [
        text("2026-02-30"),
        text("11/12/2026"),
        text("2026-1-5"),
        text("2026-12-24T09:00"),
        text(""),
        FieldValue::Invalid,
    ] {
        let (due, invalid) = resolve(&text("30"), &bad_date, last);
        assert!(invalid, "{bad_date:?}");
        assert_eq!(due.unwrap().rule, RotationRule::Days, "{bad_date:?}");
    }
    // Both unusable: nothing tracked, flagged.
    assert_eq!(
        resolve(&FieldValue::Invalid, &text("soon"), last),
        (None, true)
    );
    // Nothing at all: not flagged either.
    assert_eq!(
        resolve(&FieldValue::Absent, &FieldValue::Absent, last),
        (None, false)
    );
}

#[test]
fn days_left_counts_calendar_days() {
    let due = RotationDue {
        date: day(2026, 12, 1),
        rule: RotationRule::Date,
    };
    assert_eq!(due.days_left(day(2026, 11, 24)), 7);
    assert_eq!(due.days_left(day(2026, 12, 1)), 0);
    assert_eq!(due.days_left(day(2026, 12, 3)), -2);
    assert_eq!(RotationRule::Days.as_str(), "days");
    assert_eq!(RotationRule::Date.as_str(), "date");
}

#[test]
fn timestamps_become_utc_days() {
    assert_eq!(
        utc_day(Some("2026-11-26T23:59:59.123456Z")),
        Some(day(2026, 11, 26))
    );
    // An offset is converted: 01:30 at +02:00 is still the day before in UTC.
    assert_eq!(
        utc_day(Some("2026-11-27T01:30:00+02:00")),
        Some(day(2026, 11, 26))
    );
    assert_eq!(utc_day(Some("yesterday")), None);
    assert_eq!(utc_day(Some("")), None);
    assert_eq!(utc_day(None), None);
}

#[test]
fn the_last_change_of_a_login_is_its_password_revision_or_its_creation() {
    let pw = Some("2026-10-01T10:00:00Z");
    let created = Some("2026-09-01T10:00:00Z");
    let edited = Some("2026-11-20T10:00:00Z");
    assert_eq!(
        last_change_date(true, pw, created, edited),
        Some(day(2026, 10, 1))
    );
    // Vaultwarden leaves the password revision null until the first change.
    assert_eq!(
        last_change_date(true, None, created, edited),
        Some(day(2026, 9, 1))
    );
    assert_eq!(
        last_change_date(true, Some("garbage"), created, edited),
        Some(day(2026, 9, 1))
    );
    assert_eq!(last_change_date(true, None, None, edited), None);
}

#[test]
fn an_item_without_a_password_uses_its_last_edit() {
    let pw = Some("2026-10-01T10:00:00Z");
    let created = Some("2026-09-01T10:00:00Z");
    let edited = Some("2026-11-20T10:00:00Z");
    // A card, a secure note or a login with no password.
    assert_eq!(
        last_change_date(false, pw, created, edited),
        Some(day(2026, 11, 20))
    );
    assert_eq!(last_change_date(false, None, created, None), None);
}
