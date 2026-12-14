use super::*;
use chrono::Weekday;
use chrono_tz::{
    America::{Chicago, Havana},
    Europe::London,
    UTC,
};

fn utc(y: i32, m: u32, d: u32, h: u32, mi: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(y, m, d, h, mi, 0).unwrap()
}

fn set(entries: &[&str]) -> WindowSet {
    WindowSet::parse_entries(entries).unwrap()
}

#[test]
fn the_calendar_the_tests_rely_on() {
    // 2026-12-18 is a Friday: the weekday tests below are written from it.
    assert_eq!(utc(2026, 12, 18, 0, 0).weekday(), Weekday::Fri);
}

// ── Parsing ───────────────────────────────────────────────────────────────────

#[test]
fn every_documented_form_parses() {
    for ok in [
        "02:00-05:00",
        "00:00-00:00",
        "23:59-00:01",
        "Mon-Fri 02:00-05:00",
        "Sat,Sun 00:00-06:00",
        "Mon 01:00-02:00",
        "Mon-Wed,Sat 01:00-02:00",
        "Fri-Mon 22:00-06:00",
        "Sun 09:30-09:30",
    ] {
        assert!(Window::parse(ok).is_ok(), "{ok}");
    }
}

#[test]
fn weekdays_are_read_as_written() {
    let w = Window::parse("Mon-Wed,Sat 01:00-02:00").unwrap();
    assert_eq!(w.days, 0b010_0111);
    let wrap = Window::parse("Fri-Mon 01:00-02:00").unwrap();
    assert_eq!(wrap.days, 0b111_0001, "Fri Sat Sun Mon");
    assert_eq!(Window::parse("01:00-02:00").unwrap().days, 0b111_1111);
}

#[test]
fn every_invalid_form_is_refused() {
    for bad in [
        "",
        " ",
        " 02:00-05:00",
        "02:00-05:00 ",
        "2:00-5:00",
        "02:00",
        "02:00-",
        "-05:00",
        "02:00-05:00-06:00",
        "02-05",
        "24:00-05:00",
        "02:60-05:00",
        "02:00-05:00:00",
        "02.00-05.00",
        "0200-0500",
        "02:00 - 05:00",
        "02:00–05:00",
        "Mon-Fri",
        "Mon-Fri  02:00-05:00",
        "Mon-Fri 02:00-05:00 extra",
        "02:00-05:00 Mon",
        "mon 02:00-05:00",
        "MON 02:00-05:00",
        "Monday 02:00-05:00",
        "Mo 02:00-05:00",
        "Mon,,Tue 02:00-05:00",
        "Mon, Tue 02:00-05:00",
        ",Mon 02:00-05:00",
        "Mon- 02:00-05:00",
        "Mon-Tue-Wed 02:00-05:00",
        "Funday 02:00-05:00",
        "Mon\t02:00-05:00",
        "٠٢:٠٠-٠٥:٠٠",
    ] {
        assert!(Window::parse(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn a_refusal_says_what_is_wrong_and_names_the_text() {
    let e = Window::parse("Mon-Fri 25:00-05:00").unwrap_err();
    assert!(e.contains("25:00") && e.contains("time of day"), "{e}");
    let e = Window::parse("Someday 02:00-05:00").unwrap_err();
    assert!(e.contains("Someday") && e.contains("weekday"), "{e}");
}

#[test]
fn a_set_holds_sixteen_windows_at_most() {
    let sixteen = vec!["01:00-02:00"; 16];
    assert!(WindowSet::parse_entries(&sixteen).is_ok());
    let seventeen = vec!["01:00-02:00"; 17];
    let e = WindowSet::parse_entries(&seventeen).unwrap_err();
    assert!(e.contains("16"), "{e}");
    assert!(WindowSet::parse_entries::<&str>(&[]).unwrap().is_empty());
    assert!(WindowSet::parse_entries(&["02:00-05:00", "bad"]).is_err());
}

#[test]
fn a_field_is_split_at_semicolons_and_new_lines() {
    let one = WindowSet::parse_field("Mon-Fri 02:00-05:00; Sat,Sun 00:00-06:00").unwrap();
    assert_eq!(one, set(&["Mon-Fri 02:00-05:00", "Sat,Sun 00:00-06:00"]));
    let lines = WindowSet::parse_field("Mon-Fri 02:00-05:00\r\nSat,Sun 00:00-06:00\n").unwrap();
    assert_eq!(lines, one);
    assert!(WindowSet::parse_field("  01:00-02:00  ").is_ok());
    for bad in [
        "",
        "   ",
        ";",
        "01:00-02:00;",
        ";01:00-02:00",
        "01:00-02:00;;03:00-04:00",
        "01:00-02:00\n\n03:00-04:00",
        "01:00-02:00, 03:00-04:00",
        "required",
    ] {
        assert!(WindowSet::parse_field(bad).is_err(), "{bad:?}");
    }
    let many = vec!["01:00-02:00"; 17].join(";");
    assert!(WindowSet::parse_field(&many).is_err());
}

#[test]
fn an_item_field_fails_closed() {
    assert_eq!(ItemWindows::default(), ItemWindows::Absent);
    assert!(matches!(
        ItemWindows::parse("02:00-05:00"),
        ItemWindows::Set(_)
    ));
    assert!(ItemWindows::parse("nonsense").is_invalid());
    assert!(ItemWindows::parse("").is_invalid());
    // Given twice: unusable, even when both are fine.
    let once = ItemWindows::Absent.again("02:00-05:00");
    assert!(matches!(once, ItemWindows::Set(_)));
    assert!(once.again("02:00-05:00").is_invalid());
    assert!(ItemWindows::Absent.again("bad").is_invalid());
    assert!(is_windows_field_name(" Ferrowarden_Windows "));
    assert!(!is_windows_field_name("ferrowarden_window"));
}

// ── Contains ──────────────────────────────────────────────────────────────────

#[test]
fn the_start_is_inclusive_and_the_end_exclusive() {
    let s = set(&["02:00-05:00"]);
    assert!(!s.contains(UTC, utc(2026, 12, 14, 1, 59)));
    assert!(s.contains(UTC, utc(2026, 12, 14, 2, 0)));
    assert!(s.contains(UTC, utc(2026, 12, 14, 4, 59)));
    assert!(!s.contains(UTC, utc(2026, 12, 14, 5, 0)));
}

#[test]
fn an_empty_set_limits_nothing() {
    let s = WindowSet::default();
    assert!(s.contains(UTC, utc(2026, 12, 14, 3, 0)));
    assert_eq!(
        s.next_open(UTC, utc(2026, 12, 14, 3, 0)),
        Some(utc(2026, 12, 14, 3, 0))
    );
}

#[test]
fn weekdays_limit_the_days_a_range_starts_on() {
    // Mon 2026-12-14 .. Sun 2026-12-20.
    let s = set(&["Mon-Fri 02:00-05:00"]);
    assert!(s.contains(UTC, utc(2026, 12, 14, 3, 0)), "Monday");
    assert!(s.contains(UTC, utc(2026, 12, 18, 3, 0)), "Friday");
    assert!(!s.contains(UTC, utc(2026, 12, 19, 3, 0)), "Saturday");
    assert!(!s.contains(UTC, utc(2026, 12, 20, 3, 0)), "Sunday");
}

#[test]
fn a_range_that_crosses_midnight_belongs_to_the_day_it_starts() {
    // Fri 22:00 to Sat 06:00.
    let s = set(&["Fri 22:00-06:00"]);
    assert!(!s.contains(UTC, utc(2026, 12, 18, 21, 59)));
    assert!(s.contains(UTC, utc(2026, 12, 18, 22, 0)));
    assert!(s.contains(UTC, utc(2026, 12, 18, 23, 59)));
    assert!(
        s.contains(UTC, utc(2026, 12, 19, 0, 0)),
        "Saturday, started Friday"
    );
    assert!(s.contains(UTC, utc(2026, 12, 19, 5, 59)));
    assert!(
        !s.contains(UTC, utc(2026, 12, 19, 6, 0)),
        "the end is exclusive"
    );
    assert!(
        !s.contains(UTC, utc(2026, 12, 19, 22, 0)),
        "Saturday night is not Friday's"
    );
    assert!(
        !s.contains(UTC, utc(2026, 12, 18, 3, 0)),
        "Friday morning is the end of Thursday's range"
    );
    // The range that starts on Sunday runs into Monday.
    let sun = set(&["Sun 23:00-01:00"]);
    assert!(sun.contains(UTC, utc(2026, 12, 21, 0, 30)), "Monday 00:30");
    assert!(
        sun.contains(UTC, utc(2026, 12, 14, 0, 30)),
        "Monday 00:30, started Sunday 13th"
    );
    assert!(
        !sun.contains(UTC, utc(2026, 12, 15, 0, 30)),
        "Tuesday 00:30: Monday's range is not Sunday's"
    );
}

#[test]
fn equal_ends_are_the_whole_day() {
    let all = set(&["00:00-00:00"]);
    for (h, m) in [(0, 0), (6, 30), (12, 0), (23, 59)] {
        assert!(all.contains(UTC, utc(2026, 12, 15, h, m)), "{h}:{m}");
    }
    // On one weekday: that day, midnight to midnight.
    let mon = set(&["Mon 00:00-00:00"]);
    assert!(!mon.contains(UTC, utc(2026, 12, 13, 23, 59)), "Sunday");
    assert!(mon.contains(UTC, utc(2026, 12, 14, 0, 0)));
    assert!(mon.contains(UTC, utc(2026, 12, 14, 23, 59)));
    assert!(!mon.contains(UTC, utc(2026, 12, 15, 0, 0)), "Tuesday");
    // Any equal pair is a day long, from its start.
    let from_nine = set(&["09:00-09:00"]);
    assert!(from_nine.contains(UTC, utc(2026, 12, 15, 9, 0)));
    assert!(
        from_nine.contains(UTC, utc(2026, 12, 15, 8, 59)),
        "until 09:00 next day"
    );
}

#[test]
fn any_window_of_a_set_allows() {
    let s = set(&["01:00-02:00", "Sat,Sun 12:00-13:00"]);
    assert!(s.contains(UTC, utc(2026, 12, 14, 1, 30)));
    assert!(!s.contains(UTC, utc(2026, 12, 14, 12, 30)));
    assert!(s.contains(UTC, utc(2026, 12, 19, 12, 30)));
}

// ── Next open ─────────────────────────────────────────────────────────────────

#[test]
fn next_open_is_now_when_open_and_the_next_start_otherwise() {
    let s = set(&["Mon-Fri 02:00-05:00"]);
    let open = utc(2026, 12, 14, 3, 0);
    assert_eq!(s.next_open(UTC, open), Some(open));
    // Before today's window: today's start.
    assert_eq!(
        s.next_open(UTC, utc(2026, 12, 14, 1, 0)),
        Some(utc(2026, 12, 14, 2, 0))
    );
    // After it: tomorrow's.
    assert_eq!(
        s.next_open(UTC, utc(2026, 12, 14, 5, 0)),
        Some(utc(2026, 12, 15, 2, 0))
    );
    // Friday night: Monday.
    assert_eq!(
        s.next_open(UTC, utc(2026, 12, 18, 6, 0)),
        Some(utc(2026, 12, 21, 2, 0))
    );
}

#[test]
fn a_week_long_gap_is_within_the_lookahead() {
    let s = set(&["Mon 01:00-02:00"]);
    // Monday 02:00, just after: the next one is seven days less an hour away.
    assert_eq!(
        s.next_open(UTC, utc(2026, 12, 14, 2, 0)),
        Some(utc(2026, 12, 21, 1, 0))
    );
}

#[test]
fn next_open_is_in_the_configured_zone() {
    // 02:00 in Chicago in winter is 08:00 UTC.
    let s = set(&["02:00-05:00"]);
    assert_eq!(
        s.next_open(Chicago, utc(2026, 12, 14, 0, 0)),
        Some(utc(2026, 12, 14, 8, 0))
    );
    assert!(s.contains(Chicago, utc(2026, 12, 14, 8, 0)));
    assert!(
        !s.contains(Chicago, utc(2026, 12, 14, 2, 0)),
        "02:00 UTC is 20:00 the day before"
    );
}

#[test]
fn several_sets_must_all_allow() {
    let a = set(&["Mon-Fri 02:00-05:00"]);
    let b = set(&["04:00-06:00"]);
    let now = utc(2026, 12, 14, 0, 0);
    assert_eq!(
        next_common_open(&[a, b], UTC, now),
        Some(utc(2026, 12, 14, 4, 0))
    );
    // Open in both now.
    let both = utc(2026, 12, 14, 4, 30);
    assert_eq!(next_common_open(&[a, b], UTC, both), Some(both));
    // After a's window the next time both are open is tomorrow's overlap.
    assert_eq!(
        next_common_open(&[a, b], UTC, utc(2026, 12, 14, 5, 30)),
        Some(utc(2026, 12, 15, 4, 0))
    );
    // Sets that never overlap within the lookahead give no time.
    let mon = set(&["Mon 01:00-02:00"]);
    let tue = set(&["Tue 01:00-02:00"]);
    assert_eq!(next_common_open(&[mon, tue], UTC, now), None);
    // No sets: now.
    assert_eq!(next_common_open(&[], UTC, now), Some(now));
}

// ── Daylight-saving time: Chicago ─────────────────────────────────────────────

#[test]
fn chicago_spring_forward_moves_a_missing_start_to_the_first_valid_instant() {
    // 2026-03-08: at 02:00 CST the clocks jump to 03:00 CDT.
    let s = set(&["02:00-05:00"]);
    assert!(!s.contains(Chicago, utc(2026, 3, 8, 7, 59)), "01:59 CST");
    assert!(
        s.contains(Chicago, utc(2026, 3, 8, 8, 0)),
        "03:00 CDT, the first valid instant"
    );
    assert!(s.contains(Chicago, utc(2026, 3, 8, 9, 59)), "04:59 CDT");
    assert!(!s.contains(Chicago, utc(2026, 3, 8, 10, 0)), "05:00 CDT");
    assert_eq!(
        s.next_open(Chicago, utc(2026, 3, 8, 6, 0)),
        Some(utc(2026, 3, 8, 8, 0))
    );
    // The day before and the day after are ordinary.
    assert!(s.contains(Chicago, utc(2026, 3, 7, 8, 0)), "02:00 CST");
    assert!(s.contains(Chicago, utc(2026, 3, 9, 7, 0)), "02:00 CDT");
    assert!(!s.contains(Chicago, utc(2026, 3, 9, 6, 59)));
}

#[test]
fn chicago_spring_forward_moves_a_missing_end_too() {
    // 01:00 to 02:30: the end does not exist and is 03:00 CDT.
    let s = set(&["01:00-02:30"]);
    assert!(s.contains(Chicago, utc(2026, 3, 8, 7, 0)), "01:00 CST");
    assert!(s.contains(Chicago, utc(2026, 3, 8, 7, 59)), "01:59 CST");
    assert!(!s.contains(Chicago, utc(2026, 3, 8, 8, 0)), "03:00 CDT");
    // A range that lies wholly inside the gap is empty that night.
    let gap = set(&["02:10-02:50"]);
    assert!(!gap.contains(Chicago, utc(2026, 3, 8, 7, 30)));
    assert!(!gap.contains(Chicago, utc(2026, 3, 8, 8, 0)));
    assert_eq!(
        gap.next_open(Chicago, utc(2026, 3, 8, 6, 0)),
        Some(utc(2026, 3, 9, 7, 10)),
        "the next night, 02:10 CDT"
    );
}

#[test]
fn chicago_fall_back_uses_the_first_of_a_repeated_time() {
    // 2026-11-01: at 02:00 CDT the clocks go back to 01:00 CST, so 01:00 to
    // 02:00 happens twice (06:00Z-07:00Z, then 07:00Z-08:00Z).
    let s = set(&["01:00-01:30"]);
    assert!(!s.contains(Chicago, utc(2026, 11, 1, 5, 59)), "00:59 CDT");
    assert!(s.contains(Chicago, utc(2026, 11, 1, 6, 0)), "first 01:00");
    assert!(s.contains(Chicago, utc(2026, 11, 1, 6, 29)));
    assert!(!s.contains(Chicago, utc(2026, 11, 1, 6, 30)), "first 01:30");
    assert!(
        !s.contains(Chicago, utc(2026, 11, 1, 7, 15)),
        "the second 01:15 is not in it"
    );
    assert_eq!(
        s.next_open(Chicago, utc(2026, 11, 1, 6, 30)),
        Some(utc(2026, 11, 2, 7, 0)),
        "the next day, 01:00 CST"
    );
}

#[test]
fn chicago_fall_back_makes_a_range_across_it_an_hour_longer() {
    // 00:00 to 02:00 on the night of the change: 02:00 happens once (CST).
    let s = set(&["00:00-02:00"]);
    assert!(s.contains(Chicago, utc(2026, 11, 1, 5, 0)), "00:00 CDT");
    assert!(
        s.contains(Chicago, utc(2026, 11, 1, 7, 30)),
        "the second 01:30"
    );
    assert!(!s.contains(Chicago, utc(2026, 11, 1, 8, 0)), "02:00 CST");
}

#[test]
fn a_range_across_midnight_and_the_change_keeps_its_wall_clock_end() {
    // Sat 22:00 to Sun 06:00 on the night the clocks go forward (Sun 03-08).
    let s = set(&["Sat 22:00-06:00"]);
    assert!(
        !s.contains(Chicago, utc(2026, 3, 8, 3, 59)),
        "21:59 CST on Saturday"
    );
    assert!(
        s.contains(Chicago, utc(2026, 3, 8, 4, 0)),
        "22:00 CST on Saturday"
    );
    assert!(
        s.contains(Chicago, utc(2026, 3, 8, 10, 59)),
        "05:59 CDT on Sunday"
    );
    assert!(
        !s.contains(Chicago, utc(2026, 3, 8, 11, 0)),
        "06:00 CDT on Sunday"
    );
}

// ── Daylight-saving time: London ──────────────────────────────────────────────

#[test]
fn london_spring_forward() {
    // 2026-03-29: at 01:00 GMT the clocks go to 02:00 BST.
    let s = set(&["01:00-03:00"]);
    assert!(!s.contains(London, utc(2026, 3, 29, 0, 59)));
    assert!(s.contains(London, utc(2026, 3, 29, 1, 0)), "02:00 BST");
    assert!(s.contains(London, utc(2026, 3, 29, 1, 59)));
    assert!(!s.contains(London, utc(2026, 3, 29, 2, 0)), "03:00 BST");
    assert_eq!(
        s.next_open(London, utc(2026, 3, 28, 12, 0)),
        Some(utc(2026, 3, 29, 1, 0)),
        "01:00 does not exist: the first valid instant is 01:00Z"
    );
}

#[test]
fn london_fall_back() {
    // 2026-10-25: at 02:00 BST the clocks go to 01:00 GMT: 01:00 to 02:00
    // happens twice (00:00Z-01:00Z, then 01:00Z-02:00Z).
    let s = set(&["01:00-01:30"]);
    assert!(
        s.contains(London, utc(2026, 10, 25, 0, 0)),
        "first 01:00 BST"
    );
    assert!(s.contains(London, utc(2026, 10, 25, 0, 29)));
    assert!(!s.contains(London, utc(2026, 10, 25, 0, 30)));
    assert!(
        !s.contains(London, utc(2026, 10, 25, 1, 15)),
        "the second 01:15"
    );
    assert_eq!(
        s.next_open(London, utc(2026, 10, 25, 0, 45)),
        Some(utc(2026, 10, 26, 1, 0)),
        "the next day, 01:00 GMT"
    );
}

#[test]
fn local_to_utc_resolves_gaps_forward_and_repeats_to_the_first() {
    let at = |y, m, d, h, mi| {
        chrono::NaiveDate::from_ymd_opt(y, m, d)
            .unwrap()
            .and_hms_opt(h, mi, 0)
            .unwrap()
    };
    assert_eq!(
        local_to_utc(Chicago, at(2026, 3, 8, 2, 30)),
        utc(2026, 3, 8, 8, 0)
    );
    assert_eq!(
        local_to_utc(Chicago, at(2026, 11, 1, 1, 30)),
        utc(2026, 11, 1, 6, 30)
    );
    assert_eq!(
        local_to_utc(Chicago, at(2026, 12, 14, 2, 30)),
        utc(2026, 12, 14, 8, 30)
    );
    assert_eq!(
        local_to_utc(UTC, at(2026, 12, 14, 2, 30)),
        utc(2026, 12, 14, 2, 30)
    );
}

#[test]
fn a_time_is_shown_in_the_zone_with_its_offset() {
    let t = in_zone(Chicago, utc(2026, 12, 14, 8, 0));
    assert_eq!(
        t.to_rfc3339_opts(chrono::SecondsFormat::Secs, false),
        "2026-12-14T02:00:00-06:00"
    );
    let t = in_zone(Chicago, utc(2026, 7, 14, 7, 0));
    assert_eq!(
        t.to_rfc3339_opts(chrono::SecondsFormat::Secs, false),
        "2026-07-14T02:00:00-05:00"
    );
}

// ── The check ─────────────────────────────────────────────────────────────────

fn restriction(by: &str, entries: &[&str]) -> Restriction {
    Restriction {
        by: by.to_string(),
        windows: set(entries),
    }
}

#[test]
fn a_request_inside_every_window_may_run() {
    let r = [
        restriction("credential a", &["02:00-05:00"]),
        restriction("rule 0 of SSH target t", &["Mon-Fri 01:00-06:00"]),
    ];
    assert!(check(&r, UTC, utc(2026, 12, 14, 3, 0)).is_ok());
    assert!(check(&[], UTC, utc(2026, 12, 14, 3, 0)).is_ok());
}

#[test]
fn outside_a_window_the_error_names_what_is_closed_and_when_it_opens() {
    let r = [
        restriction("credential a", &["02:00-05:00"]),
        restriction("profile p of SSH target t", &["Mon-Fri 04:00-06:00"]),
    ];
    // 01:00 Monday: both closed.
    let e = check(&r, Chicago, utc(2026, 12, 14, 7, 0)).unwrap_err();
    let crate::error::FerroError::OutsideWindow { by, runs_after } = &e else {
        panic!("not outside_window");
    };
    assert_eq!(by, "credential a, profile p of SSH target t");
    // Both open at 04:00 Chicago, 10:00Z.
    assert_eq!(
        runs_after
            .unwrap()
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, false),
        "2026-12-14T04:00:00-06:00"
    );
    assert_eq!(e.status_code(), axum::http::StatusCode::CONFLICT);
    assert_eq!(e.approval_code(), Some("outside_window"));
    let text = e.to_string();
    assert!(
        text.contains("credential a") && text.contains("2026-12-14T04:00:00-06:00"),
        "{text}"
    );
    // Only the closed one is named.
    let e = check(&r, UTC, utc(2026, 12, 14, 3, 0)).unwrap_err();
    let text = e.to_string();
    assert!(
        text.contains("profile p") && !text.contains("credential a"),
        "{text}"
    );
}

#[test]
fn no_opening_within_the_lookahead_is_said() {
    let r = [
        restriction("a", &["Mon 01:00-02:00"]),
        restriction("b", &["Tue 01:00-02:00"]),
    ];
    let e = check(&r, UTC, utc(2026, 12, 14, 12, 0)).unwrap_err();
    let crate::error::FerroError::OutsideWindow { runs_after, .. } = &e else {
        panic!("not outside_window");
    };
    assert!(runs_after.is_none());
    assert!(e
        .to_string()
        .contains("no window opens within the next 8 days"));
}

#[test]
fn an_unreadable_item_field_cannot_be_used_and_the_error_has_no_value() {
    let e = item_restriction("credential x", ItemWindows::Invalid).unwrap_err();
    assert_eq!(e.approval_code(), Some("credential_windows_invalid"));
    assert_eq!(e.status_code(), axum::http::StatusCode::FORBIDDEN);
    assert!(e.to_string().contains("credential x"));
    assert!(item_restriction("credential x", ItemWindows::Absent)
        .unwrap()
        .is_none());
}

// ── Not before ────────────────────────────────────────────────────────────────

#[test]
fn not_before_is_at_most_a_day_ahead_and_not_in_the_past() {
    let now = utc(2026, 12, 14, 12, 0);
    let later = now + Duration::hours(2);
    assert_eq!(check_not_before(later, now), Ok(Some(later)));
    let edge = now + Duration::hours(24);
    assert_eq!(check_not_before(edge, now), Ok(Some(edge)));
    let e = check_not_before(edge + Duration::seconds(1), now).unwrap_err();
    assert!(e.contains("24 hours"), "{e}");
    // A moment ago is now: nothing to wait for.
    assert_eq!(check_not_before(now, now), Ok(None));
    assert_eq!(check_not_before(now - Duration::seconds(60), now), Ok(None));
    let e = check_not_before(now - Duration::seconds(61), now).unwrap_err();
    assert!(e.contains("past"), "{e}");
}

#[test]
fn next_common_open_searches_to_the_horizon_however_many_rounds_it_takes() {
    // Three sets of 15 daily windows that are never all open at once during
    // the week except at one place (the Sunday window each has): finding it
    // takes many rounds, one 32 minute step at a time. Checked against a scan
    // of every minute.
    let hm = |m: i64| {
        let m = m.rem_euclid(1440);
        format!("{:02}:{:02}", m / 60, m % 60)
    };
    let entries = |from: i64, to: i64, k: i64| {
        let mut v: Vec<String> = (0..15)
            .map(|k| format!("{}-{}", hm(96 * k + from), hm(96 * k + to)))
            .collect();
        let _ = k;
        v.push("Sun 12:00-13:00".to_string());
        v
    };
    let a = WindowSet::parse_entries(&entries(32, 96, 0)).unwrap();
    let b = WindowSet::parse_entries(&entries(64, 128, 0)).unwrap();
    let c = WindowSet::parse_entries(&entries(0, 64, 0)).unwrap();
    let now = utc(2026, 12, 14, 0, 0);
    let mut want = None;
    for m in 0..(8 * 24 * 60) {
        let t = now + Duration::minutes(m);
        if a.contains(UTC, t) && b.contains(UTC, t) && c.contains(UTC, t) {
            want = Some(t);
            break;
        }
    }
    assert!(want.is_some(), "the scan finds an opening within 8 days");
    assert_eq!(next_common_open(&[a, b, c], UTC, now), want);
}

#[test]
fn a_not_before_is_kept_in_whole_seconds() {
    let now = utc(2026, 12, 14, 12, 0);
    let nb = now + Duration::seconds(30) + Duration::milliseconds(900);
    assert_eq!(
        check_not_before(nb, now),
        Ok(Some(now + Duration::seconds(30)))
    );
    // Cut to a time no later than now it is no wait at all.
    assert_eq!(
        check_not_before(now + Duration::milliseconds(900), now),
        Ok(None)
    );
}

#[test]
fn next_open_scans_to_the_local_date_of_the_horizon() {
    // Havana, Saturday 2026-03-07 04:50Z (Friday night there). The clocks go
    // forward at midnight on Sunday the 8th, so that Sunday has no 00:10; the
    // next one, Sunday the 15th 00:10 (04:10Z), is inside the 8 days but on
    // the ninth local date from today.
    let s = set(&["Sun 00:10-00:30"]);
    let now = Utc.with_ymd_and_hms(2026, 3, 7, 4, 50, 0).unwrap();
    assert_eq!(s.next_open(Havana, now), Some(utc(2026, 3, 15, 4, 10)));
}

#[test]
fn a_time_in_a_gap_is_the_first_valid_instant_whatever_its_seconds() {
    let local = chrono::NaiveDate::from_ymd_opt(2026, 3, 8)
        .unwrap()
        .and_hms_opt(2, 30, 30)
        .unwrap();
    assert_eq!(local_to_utc(Chicago, local), utc(2026, 3, 8, 8, 0));
    // A time that exists keeps its seconds.
    let ok = chrono::NaiveDate::from_ymd_opt(2026, 12, 14)
        .unwrap()
        .and_hms_opt(2, 30, 30)
        .unwrap();
    assert_eq!(
        local_to_utc(Chicago, ok),
        utc(2026, 12, 14, 8, 30) + Duration::seconds(30)
    );
}

#[test]
fn not_before_bounds_are_checked_before_it_is_cut() {
    let now = utc(2026, 12, 14, 12, 0) + Duration::milliseconds(500);
    // 59.75 s ago: inside the minute, and no wait.
    let recent = utc(2026, 12, 14, 11, 59) + Duration::milliseconds(750);
    assert_eq!(check_not_before(recent, now), Ok(None));
    // 24 h and 250 ms ahead: too far, though cut it would be 23 h 59 m 59 s.
    let far = utc(2026, 12, 15, 12, 0) + Duration::milliseconds(750);
    assert!(check_not_before(far, now).is_err());
}
