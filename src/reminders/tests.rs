use std::sync::Arc;

use super::*;
use crate::config::Config;
use crate::events::EventLog;
use crate::vault::rotation::RotationDue;

fn day(y: i32, m: u32, d: u32) -> NaiveDate {
    NaiveDate::from_ymd_opt(y, m, d).unwrap()
}

/// 2026-11-29 at the given time, UTC.
fn at(h: u32, m: u32) -> DateTime<Utc> {
    day(2026, 11, 29).and_hms_opt(h, m, 0).unwrap().and_utc()
}

fn nine() -> NaiveTime {
    NaiveTime::from_hms_opt(9, 0, 0).unwrap()
}

/// An entry due `days_left` days after 2026-11-29.
fn due_in(id: &str, days_left: i64, rule: RotationRule) -> CredentialEntry {
    let mut e = CredentialEntry::login(id, &["https://a.example"]);
    e.due = Some(RotationDue {
        date: day(2026, 11, 29) + chrono::Duration::days(days_left),
        rule,
    });
    e
}

fn map(items: Vec<(&str, CredentialEntry)>) -> CredentialMap {
    let mut m = CredentialMap::new();
    for (name, entry) in items {
        m.entry(name.to_string()).or_default().push(entry);
    }
    m
}

fn names(items: &[DueItem]) -> Vec<&str> {
    items.iter().map(|i| i.name.as_str()).collect()
}

// ── The stage rule ────────────────────────────────────────────────────────────

#[test]
fn a_normal_day_reports_only_the_stages() {
    // gap 1: 7, 3, 1 and 0 days left, nothing else.
    for days_left in -3..=40 {
        let want = matches!(days_left, 7 | 3 | 1 | 0);
        assert_eq!(stage_reached(days_left, 1), want, "{days_left} days left");
    }
}

#[test]
fn the_same_day_again_reports_nothing() {
    // A restart after the day's check: gap 0, so no repeat.
    for days_left in -3..=40 {
        assert!(!stage_reached(days_left, 0), "{days_left} days left");
    }
}

#[test]
fn a_missed_day_does_not_lose_a_stage() {
    // (days_left, gap, reached): the stage fell inside the days the check
    // covers, or it did not.
    for (days_left, gap, want) in [
        (6, 2, true),  // 7 was yesterday
        (6, 1, false), // but not with a check yesterday
        (5, 2, false), // 7 is two days back, 3 is ahead
        (5, 3, true),  // 7 was two days back
        (2, 2, true),  // 3 was yesterday
        (2, 1, false),
        (4, 2, false), // 7 is three back, 3 is ahead
        (4, 3, false), // 7 is three days ahead of the due date, out of reach
        (4, 4, true),
        (0, 2, true),
        (-1, 2, true), // 0 was yesterday (reported as overdue by the check)
        (-1, 1, false),
        (-2, 2, false),
        (7, 7, true),
        (1, 7, true),
        (15, 7, false),
        (8, 7, false), // a stage is never reached before it is due
    ] {
        assert_eq!(
            stage_reached(days_left, gap),
            want,
            "{days_left} days left, gap {gap}"
        );
    }
}

#[test]
fn the_gap_is_the_days_since_the_last_check() {
    let today = day(2026, 11, 29);
    assert_eq!(gap_days(None, today), 1, "no record");
    assert_eq!(gap_days(Some(day(2026, 11, 28)), today), 1);
    assert_eq!(gap_days(Some(day(2026, 11, 27)), today), 2);
    assert_eq!(gap_days(Some(day(2026, 11, 22)), today), 7);
    // Capped: a long outage does not turn into a long flood.
    assert_eq!(gap_days(Some(day(2026, 10, 1)), today), MAX_GAP_DAYS);
    // The same day (a restart): no repeat. A clock that went back: neither.
    assert_eq!(gap_days(Some(today), today), 0);
    assert_eq!(gap_days(Some(day(2026, 12, 5)), today), 0);
}

// ── What a check reports ──────────────────────────────────────────────────────

#[test]
fn due_items_are_reported_on_their_stages_only() {
    let m = map(vec![
        ("seven", due_in("1", 7, RotationRule::Date)),
        ("five", due_in("2", 5, RotationRule::Date)),
        ("three", due_in("3", 3, RotationRule::Days)),
        ("one", due_in("4", 1, RotationRule::Date)),
        ("today", due_in("5", 0, RotationRule::Date)),
        ("far", due_in("6", 60, RotationRule::Date)),
    ]);
    let report = evaluate(&m, at(9, 0), 1);
    // Most urgent first.
    assert_eq!(names(&report.due), ["today", "one", "three", "seven"]);
    assert!(report.overdue.is_empty() && report.pending.is_empty());
    assert_eq!(report.tracked, 6);
    let three = &report.due[2];
    assert_eq!(three.days_left, 3);
    assert_eq!(three.due_date, day(2026, 12, 2));
    assert_eq!(three.rule, RotationRule::Days);
    assert_eq!(three.id, "3");
}

#[test]
fn a_restart_the_same_day_reports_no_stage_again_but_still_the_overdue() {
    let m = map(vec![
        ("seven", due_in("1", 7, RotationRule::Date)),
        ("late", due_in("2", -4, RotationRule::Date)),
    ]);
    let report = evaluate(&m, at(10, 0), 0);
    assert!(report.due.is_empty());
    assert_eq!(names(&report.overdue), ["late"]);
}

#[test]
fn a_two_day_gap_reports_the_stage_that_fell_in_it() {
    let m = map(vec![
        ("crossed", due_in("1", 6, RotationRule::Date)),
        ("not_yet", due_in("2", 5, RotationRule::Date)),
    ]);
    assert_eq!(names(&evaluate(&m, at(9, 0), 2).due), ["crossed"]);
    assert!(evaluate(&m, at(9, 0), 1).due.is_empty());
}

#[test]
fn overdue_items_are_reported_every_check_most_overdue_first() {
    let m = map(vec![
        ("a_day", due_in("1", -1, RotationRule::Date)),
        ("a_month", due_in("2", -30, RotationRule::Days)),
        ("a_week", due_in("3", -7, RotationRule::Date)),
    ]);
    for gap in [0, 1, 2, 7] {
        let report = evaluate(&m, at(9, 0), gap);
        assert_eq!(
            names(&report.overdue),
            ["a_month", "a_week", "a_day"],
            "gap {gap}"
        );
        assert_eq!(report.overdue[0].days_left, -30);
    }
}

#[test]
fn an_item_that_became_overdue_in_a_gap_is_reported_as_overdue_only() {
    // Stage 0 fell in the gap, and the item is overdue now: one report.
    let m = map(vec![("late", due_in("1", -1, RotationRule::Date))]);
    let report = evaluate(&m, at(9, 0), 2);
    assert!(report.due.is_empty());
    assert_eq!(names(&report.overdue), ["late"]);
}

#[test]
fn items_without_a_due_date_are_not_tracked() {
    let m = map(vec![(
        "plain",
        CredentialEntry::login("1", &["https://a.example"]),
    )]);
    let report = evaluate(&m, at(9, 0), 1);
    assert_eq!(report, Report::default());
}

#[test]
fn every_item_of_an_ambiguous_name_is_checked() {
    let m = map(vec![
        ("twin", due_in("1", 3, RotationRule::Date)),
        ("twin", due_in("2", -2, RotationRule::Days)),
    ]);
    let report = evaluate(&m, at(9, 0), 1);
    assert_eq!(report.due[0].id, "1");
    assert_eq!(report.overdue[0].id, "2");
}

/// An item whose rotation was started `hours` before 2026-11-29 09:00.
fn pending_for(id: &str, hours: i64) -> CredentialEntry {
    let mut e = CredentialEntry::login(id, &["https://a.example"]);
    e.has_next = true;
    e.revision_date = Some(at(9, 0) - chrono::Duration::hours(hours));
    e
}

#[test]
fn a_rotation_left_pending_for_over_a_day_is_reported_every_check() {
    let m = map(vec![
        ("fresh", pending_for("1", 23)),
        ("exactly_a_day", pending_for("2", 24)),
        ("stuck", pending_for("3", 25)),
        ("old", pending_for("4", 24 * 20)),
    ]);
    for gap in [0, 1, 3] {
        let report = evaluate(&m, at(9, 0), gap);
        // Oldest first; not the ones that are a day old or less.
        let stuck: Vec<&str> = report.pending.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(stuck, ["old", "stuck"], "gap {gap}");
    }
    let report = evaluate(&m, at(9, 0), 1);
    assert_eq!(report.pending[1].id, "3");
    assert_eq!(
        report.pending[1].revision_date,
        at(9, 0) - chrono::Duration::hours(25)
    );
    assert_eq!(report.tracked, 0, "a pending rotation has no due date");
}

#[test]
fn a_pending_rotation_without_a_revision_date_is_not_reported() {
    let mut e = pending_for("1", 100);
    e.revision_date = None;
    let report = evaluate(&map(vec![("x", e)]), at(9, 0), 1);
    assert!(report.pending.is_empty());
    // And an item with a revision date but no pending field is not either.
    let mut e = pending_for("1", 100);
    e.has_next = false;
    let report = evaluate(&map(vec![("x", e)]), at(9, 0), 1);
    assert!(report.pending.is_empty());
}

#[test]
fn the_gauges_count_by_state_whatever_the_last_check_said() {
    let m = map(vec![
        ("seven", due_in("1", 7, RotationRule::Date)),
        ("eight", due_in("2", 8, RotationRule::Date)),
        ("today", due_in("3", 0, RotationRule::Days)),
        ("late", due_in("4", -1, RotationRule::Date)),
        ("later", due_in("5", -90, RotationRule::Date)),
        ("stuck", pending_for("6", 30)),
        ("fresh", pending_for("7", 2)),
    ]);
    assert_eq!(
        counts(&m, at(9, 0)),
        Counts {
            due: 2,
            overdue: 2,
            pending: 1
        }
    );
    // A day later, "eight" is due and "today" is overdue.
    assert_eq!(
        counts(&m, at(9, 0) + chrono::Duration::days(1)),
        Counts {
            due: 2,
            overdue: 3,
            // "fresh" has been waiting for over a day by then.
            pending: 2
        }
    );
    assert_eq!(counts(&CredentialMap::new(), at(9, 0)), Counts::default());
}

// ── The schedule ──────────────────────────────────────────────────────────────

#[test]
fn the_next_run_is_today_when_the_time_is_still_to_come() {
    assert_eq!(next_run(at(8, 59), nine()), at(9, 0));
    assert_eq!(next_run(at(0, 0), nine()), at(9, 0));
}

#[test]
fn the_next_run_is_tomorrow_once_the_time_has_come() {
    let tomorrow = at(9, 0) + chrono::Duration::days(1);
    assert_eq!(next_run(at(9, 0), nine()), tomorrow);
    assert_eq!(next_run(at(9, 1), nine()), tomorrow);
    assert_eq!(next_run(at(23, 59), nine()), tomorrow);
    // Across a month and a year end.
    let new_year = day(2026, 12, 31).and_hms_opt(12, 0, 0).unwrap().and_utc();
    assert_eq!(
        next_run(new_year, nine()),
        day(2027, 1, 1).and_hms_opt(9, 0, 0).unwrap().and_utc()
    );
}

#[test]
fn a_check_runs_at_startup_only_when_todays_was_missed() {
    let today = day(2026, 11, 29);
    // Before today's time: the schedule will do it.
    assert!(!catch_up_due(at(8, 59), nine(), None));
    assert!(!catch_up_due(at(8, 59), nine(), Some(day(2026, 11, 27))));
    // After it, with no record or an earlier one: run now.
    assert!(catch_up_due(at(9, 0), nine(), None));
    assert!(catch_up_due(at(14, 0), nine(), Some(day(2026, 11, 28))));
    assert!(catch_up_due(at(14, 0), nine(), Some(day(2026, 10, 1))));
    // Today's is recorded: a restart neither repeats nor skips.
    assert!(!catch_up_due(at(14, 0), nine(), Some(today)));
    // A record from "the future" (the clock went back) is not a missed day.
    assert!(!catch_up_due(at(14, 0), nine(), Some(day(2026, 12, 1))));
}

// ── The state file ────────────────────────────────────────────────────────────

#[test]
fn the_state_file_sits_next_to_the_agent_keys() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::new(Some(&dir.path().join("agent_keys.json")));
    assert_eq!(store.load(), None, "no file yet");
    let _ = store.save(day(2026, 11, 29)).unwrap();
    assert!(dir.path().join(STATE_FILE_NAME).is_file());
    assert_eq!(store.load(), Some(day(2026, 11, 29)));
    // A new store reads it back (a restart).
    let again = Store::new(Some(&dir.path().join("agent_keys.json")));
    assert_eq!(again.load(), Some(day(2026, 11, 29)));
    let raw = std::fs::read_to_string(dir.path().join(STATE_FILE_NAME)).unwrap();
    assert_eq!(raw, r#"{"last_check":"2026-11-29"}"#);
}

#[test]
fn a_corrupt_or_foreign_state_file_is_no_record() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(STATE_FILE_NAME);
    let store = Store::new(Some(&dir.path().join("agent_keys.json")));
    for (i, content) in [
        "",
        "not json",
        "[]",
        r#"{"last_check":"11/29/2026"}"#,
        r#"{"last_check":"2026-02-30"}"#,
        r#"{"last_check":null}"#,
        r#"{"last_check":"2026-11-29","extra":1}"#,
        r#"{"last_check":"2026-11-29","last_check":"2026-11-28"}"#,
        "{}",
    ]
    .into_iter()
    .enumerate()
    {
        std::fs::write(&path, content).unwrap();
        assert_eq!(store.load(), None, "case {i}");
    }
    // Saving over a corrupt file repairs it.
    let _ = store.save(day(2026, 11, 29)).unwrap();
    assert_eq!(store.load(), Some(day(2026, 11, 29)));
}

#[test]
fn an_unreadable_state_file_is_no_record() {
    let dir = tempfile::tempdir().unwrap();
    // A directory where the file should be cannot be read as one.
    std::fs::create_dir(dir.path().join(STATE_FILE_NAME)).unwrap();
    let store = Store::new(Some(&dir.path().join("agent_keys.json")));
    assert_eq!(store.load(), None);
    assert!(store.save(day(2026, 11, 29)).is_err());
}

#[test]
fn the_state_file_is_written_atomically_and_privately() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::new(Some(&dir.path().join("agent_keys.json")));
    let _ = store.save(day(2026, 11, 28)).unwrap();
    let _ = store.save(day(2026, 11, 29)).unwrap();
    // No temporary file is left behind: only the state file is there.
    let files: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(files, [STATE_FILE_NAME]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.path().join(STATE_FILE_NAME))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    // A failed write (the directory is gone) leaves nothing behind and says so.
    let gone = Store::new(Some(&dir.path().join("missing/dir/agent_keys.json")));
    // `write_atomic` creates the parents, as the key store does.
    assert!(gone.save(day(2026, 11, 29)).is_ok());
    assert_eq!(gone.load(), Some(day(2026, 11, 29)));
}

#[test]
fn without_a_key_store_nothing_is_kept() {
    let store = Store::new(None);
    assert!(store.save(day(2026, 11, 29)).is_ok());
    assert_eq!(store.load(), None);
}

// ── Running a check ───────────────────────────────────────────────────────────

/// An unlocked state, with its agent key store (and so the reminders' state
/// file) at `keys_file`.
async fn state(keys_file: Option<&std::path::Path>) -> AppState {
    let state = locked_state(keys_file);
    state.set_unlocked().await;
    state
}

fn locked_state(keys_file: Option<&std::path::Path>) -> AppState {
    let mut cfg: Config = serde_json::from_value(serde_json::json!({
        "admin_key": "a".repeat(32),
        "unlock_mode": "manual"
    }))
    .unwrap();
    cfg.keys_file = keys_file.map(Path::to_path_buf);
    AppState::new(cfg, Arc::new(EventLog::buffer_only(1000)))
}

fn fake(state: &AppState) -> &crate::vault::fake::FakeVault {
    match &*state.vault {
        crate::vault::ActiveVault::Fake(f) => f,
        _ => unreachable!(),
    }
}

/// The events of one action, oldest first, as JSON.
fn events_of(state: &AppState, action: &str) -> Vec<serde_json::Value> {
    let mut found: Vec<_> = state
        .events
        .recent(1000)
        .iter()
        .map(|e| serde_json::to_value(&**e).unwrap())
        .filter(|v| v["event"]["action"] == action)
        .collect();
    found.reverse();
    found
}

fn rotation_events(state: &AppState) -> usize {
    [
        "rotation_due",
        "rotation_overdue",
        "rotation_pending",
        "rotation_check",
    ]
    .iter()
    .map(|a| events_of(state, a).len())
    .sum()
}

/// A state with a store in a temporary directory and a few items: one due in
/// three days, one overdue, one far off, one with a stuck rotation.
async fn seeded() -> (tempfile::TempDir, AppState) {
    let dir = tempfile::tempdir().unwrap();
    let state = state(Some(&dir.path().join("agent_keys.json"))).await;
    let f = fake(&state);
    f.add_item_with("due_soon", |e| {
        *e = due_in(&e.id.clone(), 3, RotationRule::Date);
    });
    f.add_item_with("overdue", |e| {
        *e = due_in(&e.id.clone(), -2, RotationRule::Days);
    });
    f.add_item_with("far", |e| {
        *e = due_in(&e.id.clone(), 90, RotationRule::Date);
    });
    f.add_item_with("stuck", |e| {
        *e = pending_for(&e.id.clone(), 49);
    });
    (dir, state)
}

#[tokio::test]
async fn a_check_emits_one_event_per_item_and_a_summary_and_records_the_day() {
    let (dir, state) = seeded().await;
    let summary = state
        .reminders
        .run(&state, at(9, 0), Trigger::Schedule, false)
        .await
        .unwrap();
    assert_eq!(
        summary,
        Summary {
            date: day(2026, 11, 29),
            gap_days: 1,
            tracked: 3,
            due: 1,
            overdue: 1,
            pending: 1,
        }
    );

    let due = events_of(&state, "rotation_due");
    assert_eq!(due.len(), 1);
    assert_eq!(
        due[0]["ferrowarden"]["credentials"],
        serde_json::json!(["due_soon"])
    );
    let d = &due[0]["ferrowarden"]["details"];
    assert_eq!(d["due_date"], "2026-12-02");
    assert_eq!(d["days_left"], 3);
    assert_eq!(d["rule"], "date");
    assert!(d["item_id"].is_string());
    // These are the system's own events: no agent key, no request.
    assert!(due[0].get("source").is_none());
    assert!(due[0]["ferrowarden"].get("key").is_none());
    assert_eq!(due[0]["event"]["category"], serde_json::json!(["iam"]));
    assert_eq!(due[0]["event"]["type"], serde_json::json!(["info"]));

    let overdue = events_of(&state, "rotation_overdue");
    assert_eq!(overdue.len(), 1);
    assert_eq!(overdue[0]["ferrowarden"]["details"]["days_left"], -2);
    assert_eq!(overdue[0]["ferrowarden"]["details"]["rule"], "days");

    let pending = events_of(&state, "rotation_pending");
    assert_eq!(pending.len(), 1);
    assert_eq!(
        pending[0]["ferrowarden"]["credentials"],
        serde_json::json!(["stuck"])
    );
    assert_eq!(
        pending[0]["ferrowarden"]["details"]["revision_date"],
        "2026-11-27T08:00:00.000Z"
    );

    let check = events_of(&state, "rotation_check");
    assert_eq!(check.len(), 1);
    let c = &check[0]["ferrowarden"]["details"];
    assert_eq!(c["trigger"], "schedule");
    assert_eq!(c["date"], "2026-11-29");
    assert_eq!(c["gap_days"], 1);
    assert_eq!(c["due_count"], 1);
    assert_eq!(c["overdue_count"], 1);
    assert_eq!(c["pending_count"], 1);
    assert_eq!(c["due"][0]["credential"], "due_soon");
    assert_eq!(c["overdue"][0]["days_left"], -2);
    assert_eq!(c["pending"][0]["credential"], "stuck");

    // The day is recorded, in the file next to the keys.
    assert_eq!(
        std::fs::read_to_string(dir.path().join(STATE_FILE_NAME)).unwrap(),
        r#"{"last_check":"2026-11-29"}"#
    );
    // The far item was neither due nor overdue: not reported.
    assert!(!serde_json::to_string(&check[0]).unwrap().contains("far"));
}

#[tokio::test]
async fn a_restart_the_same_day_does_not_repeat_the_stages() {
    let (_dir, state) = seeded().await;
    state
        .reminders
        .run(&state, at(9, 0), Trigger::Schedule, false)
        .await
        .unwrap();
    // The process restarts at 14:00: the record says today is done.
    let again = state
        .reminders
        .run(&state, at(14, 0), Trigger::Startup, false)
        .await
        .unwrap();
    assert_eq!((again.gap_days, again.due), (0, 0));
    // The overdue and the stuck are reported at every check.
    assert_eq!((again.overdue, again.pending), (1, 1));
    assert_eq!(events_of(&state, "rotation_due").len(), 1);
    assert_eq!(events_of(&state, "rotation_overdue").len(), 2);
}

#[tokio::test]
async fn a_missed_day_is_covered_by_the_next_check() {
    let (_dir, state) = seeded().await;
    // The last completed check was the day before yesterday, on the 27th. An
    // item due in six days had its 7-day stage on the 28th, the day that was
    // missed.
    let _ = state.reminders.store().save(day(2026, 11, 27)).unwrap();
    fake(&state).add_item_with("six_days", |e| {
        *e = due_in("six", 6, RotationRule::Date);
    });
    let summary = state
        .reminders
        .run(&state, at(9, 0), Trigger::Schedule, false)
        .await
        .unwrap();
    assert_eq!(summary.gap_days, 2);
    // The item due in six days (its 7-day stage fell on the missed day), and
    // the one due in three (its stage is today's).
    assert_eq!(summary.due, 2, "the 7-day stage fell on the missed day");
    let reported: Vec<_> = events_of(&state, "rotation_due")
        .iter()
        .map(|e| e["ferrowarden"]["credentials"][0].clone())
        .collect();
    assert_eq!(reported, [serde_json::json!("due_soon"), "six_days".into()]);
    // And the day after, it is not reported again.
    let next = state
        .reminders
        .run(
            &state,
            at(9, 0) + chrono::Duration::days(1),
            Trigger::Schedule,
            false,
        )
        .await
        .unwrap();
    // (Due in two days and in five: no stage today.)
    assert_eq!((next.gap_days, next.due), (1, 0));
}

#[tokio::test]
async fn replay_reports_todays_stages_again_and_records_the_day() {
    let (_dir, state) = seeded().await;
    state
        .reminders
        .run(&state, at(9, 0), Trigger::Schedule, false)
        .await
        .unwrap();
    let replay = state
        .reminders
        .run(&state, at(9, 5), Trigger::Api, true)
        .await
        .unwrap();
    assert_eq!((replay.gap_days, replay.due), (1, 1));
    let checks = events_of(&state, "rotation_check");
    assert_eq!(checks[1]["ferrowarden"]["details"]["trigger"], "api");
}

#[tokio::test]
async fn a_locked_vault_emits_nothing_and_records_nothing() {
    let (dir, state) = seeded().await;
    fake(&state).set_locked(true);
    let result = state
        .reminders
        .run(&state, at(9, 0), Trigger::Schedule, false)
        .await;
    assert_eq!(result, Err(Skipped::Locked));
    assert_eq!(rotation_events(&state), 0);
    assert!(!dir.path().join(STATE_FILE_NAME).exists());
    // The next check tries again, and covers the day that was missed.
    fake(&state).set_locked(false);
    state.set_unlocked().await;
    let summary = state
        .reminders
        .run(&state, at(9, 0), Trigger::Schedule, false)
        .await
        .unwrap();
    assert_eq!(summary.due, 1);
    assert!(dir.path().join(STATE_FILE_NAME).exists());
}

#[tokio::test]
async fn a_failed_sync_emits_nothing_and_does_not_count_as_done() {
    let (dir, state) = seeded().await;
    fake(&state).fail_sync(true);
    let result = state
        .reminders
        .run(&state, at(9, 0), Trigger::Schedule, false)
        .await;
    assert_eq!(result, Err(Skipped::SyncFailed));
    assert_eq!(rotation_events(&state), 0);
    assert!(!dir.path().join(STATE_FILE_NAME).exists());
    assert_eq!(state.reminders.store().load(), None);
}

#[tokio::test]
async fn a_check_whose_date_cannot_be_recorded_still_reports() {
    // The "directory" of the state file is a file: the write fails.
    let dir = tempfile::tempdir().unwrap();
    let blocker = dir.path().join("blocker");
    std::fs::write(&blocker, "x").unwrap();
    let state = state(Some(&blocker.join("agent_keys.json"))).await;
    fake(&state).add_item_with("x", |e| *e = due_in("1", 1, RotationRule::Date));
    let summary = state
        .reminders
        .run(&state, at(9, 0), Trigger::Schedule, false)
        .await
        .unwrap();
    assert_eq!(summary.due, 1);
    assert_eq!(events_of(&state, "rotation_check").len(), 1);
}

#[tokio::test]
async fn a_check_with_nothing_to_report_still_leaves_its_summary() {
    let state = state(None).await;
    fake(&state).add_item_with("far", |e| *e = due_in("1", 90, RotationRule::Date));
    let summary = state
        .reminders
        .run(&state, at(9, 0), Trigger::Schedule, false)
        .await
        .unwrap();
    assert_eq!(
        (
            summary.tracked,
            summary.due,
            summary.overdue,
            summary.pending
        ),
        (1, 0, 0, 0)
    );
    let check = events_of(&state, "rotation_check");
    assert_eq!(check.len(), 1);
    assert_eq!(check[0]["ferrowarden"]["details"]["due_count"], 0);
    assert_eq!(rotation_events(&state), 1);
}

#[test]
fn the_summary_lists_are_cut_at_ten_with_the_full_counts() {
    let report = Report {
        due: (0..14)
            .map(|i| DueItem {
                name: format!("svc_{i:02}"),
                id: format!("id-{i}"),
                due_date: day(2026, 12, 1),
                days_left: 2,
                rule: RotationRule::Date,
            })
            .collect(),
        ..Report::default()
    };
    let event = serde_json::to_value(summary_event(
        &report,
        day(2026, 11, 29),
        1,
        Trigger::Startup,
    ))
    .unwrap();
    let d = &event["ferrowarden"]["details"];
    assert_eq!(d["due_count"], 14);
    assert_eq!(d["due"].as_array().unwrap().len(), LIST_LIMIT);
    assert_eq!(d["due"][0]["credential"], "svc_00");
    assert_eq!(d["trigger"], "startup");
}

#[test]
fn a_summary_event_never_holds_an_item_id_or_a_value() {
    let report = Report {
        due: vec![DueItem {
            name: "svc".into(),
            id: "secret-looking-item-id".into(),
            due_date: day(2026, 12, 1),
            days_left: 2,
            rule: RotationRule::Date,
        }],
        ..Report::default()
    };
    let event =
        serde_json::to_string(&summary_event(&report, day(2026, 11, 29), 1, Trigger::Api)).unwrap();
    // The per-item events carry the item id; the digest's source does not.
    assert!(!event.contains("secret-looking-item-id"));
}

// ── The task ──────────────────────────────────────────────────────────────────

#[tokio::test]
async fn the_task_is_not_started_when_reminders_are_off() {
    let mut cfg: Config = serde_json::from_value(serde_json::json!({
        "admin_key": "a".repeat(32),
        "unlock_mode": "manual",
        "reminders": { "enabled": false }
    }))
    .unwrap();
    cfg.keys_file = None;
    let state = Arc::new(AppState::new(cfg, Arc::new(EventLog::buffer_only(10))));
    let (_tx, rx) = tokio::sync::watch::channel(false);
    assert!(spawn(state, rx).is_none());
}

#[tokio::test]
async fn the_task_stops_when_told_to() {
    let state = Arc::new(state(None).await);
    let (tx, rx) = tokio::sync::watch::channel(false);
    let task = spawn(state, rx).expect("reminders are on by default");
    tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("the task stops within the grace period")
        .unwrap();
}

#[tokio::test]
async fn a_second_run_on_the_same_day_repeats_no_stage_even_without_a_state_file() {
    // No key store, so nothing is written: the day is remembered in memory.
    let state = state(None).await;
    fake(&state).add_item_with("x", |e| *e = due_in("1", 1, RotationRule::Date));
    let first = state
        .reminders
        .run(&state, at(9, 0), Trigger::Schedule, false)
        .await
        .unwrap();
    assert_eq!((first.gap_days, first.due), (1, 1));
    let second = state
        .reminders
        .run(&state, at(10, 0), Trigger::Api, false)
        .await
        .unwrap();
    assert_eq!((second.gap_days, second.due), (0, 0));
    assert_eq!(
        state.reminders.last_check().await,
        Some(at(9, 0).date_naive())
    );
}
