use super::*;

fn ip(last: u8) -> IpAddr {
    IpAddr::from([10, 0, 0, last])
}

#[test]
fn first_429_emits_then_the_window_aggregates() {
    let reports = RateLimitReports::default();
    let t0 = Instant::now();

    assert_eq!(
        reports.note(ip(1), t0),
        Some(0),
        "first event, nothing suppressed"
    );
    for i in 1..=5 {
        assert_eq!(
            reports.note(ip(1), t0 + Duration::from_secs(i)),
            None,
            "folded into the next event"
        );
    }
    // A different IP has its own window.
    assert_eq!(reports.note(ip(2), t0 + Duration::from_secs(2)), Some(0));

    // Window over: next event reports the 5 suppressed 429s, then resets.
    assert_eq!(reports.note(ip(1), t0 + Duration::from_secs(61)), Some(5));
    assert_eq!(reports.note(ip(1), t0 + Duration::from_secs(62)), None);
    assert_eq!(reports.note(ip(1), t0 + Duration::from_secs(125)), Some(1));
}

#[test]
fn flood_produces_one_event_per_window() {
    let reports = RateLimitReports::default();
    let t0 = Instant::now();
    let emitted = (0..10_000)
        .filter(|i| {
            reports
                .note(ip(9), t0 + Duration::from_millis(*i as u64))
                .is_some()
        })
        .count();
    assert_eq!(emitted, 1);
}

#[test]
fn stale_entries_are_pruned_when_the_table_grows() {
    let reports = RateLimitReports::default();
    let t0 = Instant::now();
    for i in 0..(REPORT_TABLE_SOFT_CAP as u32 + 5) {
        let a = IpAddr::from(i.to_be_bytes());
        reports.note(a, t0);
    }
    // Far in the future every entry is stale; the next call prunes.
    reports.note(ip(250), t0 + Duration::from_secs(3600));
    assert!(reports.table.lock().unwrap().map.len() < 10);
}

fn nth_ip(i: u32) -> IpAddr {
    IpAddr::from(i.to_be_bytes())
}

#[test]
fn pruning_keeps_the_suppressed_counts_of_the_entries_it_drops() {
    let reports = RateLimitReports::default();
    let t0 = Instant::now();
    assert_eq!(reports.note(nth_ip(1), t0), Some(0));
    for _ in 0..3 {
        assert_eq!(reports.note(nth_ip(1), t0), None);
    }
    for i in 2..REPORT_TABLE_SOFT_CAP as u32 + 5 {
        reports.note(nth_ip(i), t0);
    }
    // The window is over for everyone: the prune drops ip 1 with 3 suppressed.
    reports.note(ip(250), t0 + Duration::from_secs(3600));
    assert!(reports.table.lock().unwrap().map.len() < 10);
    assert_eq!(reports.take_folded(), 3);
    assert_eq!(reports.take_folded(), 0, "reported once");
}

#[test]
fn the_table_is_not_scanned_on_every_429_above_the_soft_cap() {
    let reports = RateLimitReports::default();
    let t0 = Instant::now();
    for i in 0..REPORT_TABLE_SOFT_CAP as u32 {
        reports.note(nth_ip(i), t0);
    }
    reports.note(nth_ip(0), t0);
    let first = reports.table.lock().unwrap().last_prune;
    assert_eq!(first, Some(t0));
    // Inside the interval the table is left alone, however many 429s arrive.
    for ms in 1..100 {
        reports.note(nth_ip(0), t0 + Duration::from_millis(ms));
    }
    assert_eq!(reports.table.lock().unwrap().last_prune, first);
    // After it, the next 429 may prune again.
    reports.note(nth_ip(0), t0 + REPORT_PRUNE_INTERVAL);
    assert_eq!(
        reports.table.lock().unwrap().last_prune,
        Some(t0 + REPORT_PRUNE_INTERVAL)
    );
}

#[test]
fn the_table_has_a_hard_cap_and_counts_what_it_cannot_track() {
    let reports = RateLimitReports::default();
    let t0 = Instant::now();
    for i in 0..REPORT_TABLE_HARD_CAP as u32 {
        assert_eq!(reports.note(nth_ip(i), t0), Some(0));
    }
    assert_eq!(reports.note(nth_ip(u32::MAX), t0), None);
    assert_eq!(reports.note(nth_ip(u32::MAX - 1), t0), None);
    assert_eq!(
        reports.table.lock().unwrap().map.len(),
        REPORT_TABLE_HARD_CAP
    );
    assert_eq!(reports.take_folded(), 2);
    // Tracked addresses keep their normal suppression.
    assert_eq!(reports.note(nth_ip(0), t0), None);
}

#[test]
fn retry_after_rounds_up_to_whole_seconds() {
    assert_eq!(retry_after_secs(Duration::ZERO), 1);
    assert_eq!(retry_after_secs(Duration::from_millis(1)), 1);
    assert_eq!(retry_after_secs(Duration::from_secs(1)), 1);
    assert_eq!(retry_after_secs(Duration::from_millis(1001)), 2);
    assert_eq!(retry_after_secs(Duration::from_millis(2500)), 3);
    assert_eq!(retry_after_secs(Duration::from_secs(7)), 7);
}

#[tokio::test]
async fn middleware_emits_one_aggregated_event_for_a_burst_of_429s() {
    use axum::{body::Body, http::Request as HttpRequest, middleware, routing::get, Router};
    use tower::ServiceExt;

    let events = Arc::new(EventLog::buffer_only(100));
    // burst 1, very slow refill: every request after the first is a 429.
    let state = LimitState::new("agent", 1, 1, events.clone());
    let app = Router::new()
        .route("/", get(|| async { "ok" }))
        .layer(middleware::from_fn(rate_limit))
        .layer(Extension(state));

    let mut statuses = Vec::new();
    for _ in 0..6 {
        let resp = app
            .clone()
            .oneshot(HttpRequest::get("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        statuses.push(resp.status());
    }
    assert_eq!(statuses[0], StatusCode::OK);
    assert!(statuses[1..]
        .iter()
        .all(|s| *s == StatusCode::TOO_MANY_REQUESTS));

    let recent = events.recent(10);
    assert_eq!(recent.len(), 1, "five 429s, one event");
    let v = serde_json::to_value(&*recent[0]).unwrap();
    assert_eq!(v["event"]["action"], "rate_limited");
    assert_eq!(v["event"]["reason"], "rate_limited");
    assert_eq!(v["http"]["response"]["status_code"], 429);
    assert_eq!(v["ferrowarden"]["details"]["limiter"], "agent");
    assert_eq!(v["ferrowarden"]["details"]["suppressed"], 0);
}

#[test]
fn a_limiter_can_be_made_without_a_runtime() {
    // No Tokio runtime here: the sweeper is simply not started.
    let limiter = new_limiter(60, 2);
    let ip = ip(1);
    assert!(limiter.check_key(&ip).is_ok());
    assert!(limiter.check_key(&ip).is_ok());
    assert!(limiter.check_key(&ip).is_err());
}

#[tokio::test]
async fn the_event_carries_the_429s_of_addresses_that_could_not_be_tracked() {
    use axum::{body::Body, http::Request as HttpRequest, middleware, routing::get, Router};
    use tower::ServiceExt;

    let events = Arc::new(EventLog::buffer_only(100));
    let state = LimitState::new("agent", 1, 1, events.clone());
    // A full table of old reports, and two more addresses that found no room.
    let old = Instant::now()
        .checked_sub(REPORT_WINDOW + Duration::from_secs(1))
        .expect("the clock has run for longer than a report window");
    for i in 0..REPORT_TABLE_HARD_CAP as u32 {
        assert_eq!(state.reports.note(nth_ip(i), old), Some(0));
    }
    assert_eq!(state.reports.note(nth_ip(u32::MAX), old), None);
    assert_eq!(state.reports.note(nth_ip(u32::MAX - 1), old), None);

    let app = Router::new()
        .route("/", get(|| async { "ok" }))
        .layer(middleware::from_fn(rate_limit))
        .layer(Extension(state));
    for _ in 0..2 {
        app.clone()
            .oneshot(HttpRequest::get("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
    }
    let recent = events.recent(10);
    assert_eq!(recent.len(), 1);
    let v = serde_json::to_value(&*recent[0]).unwrap();
    assert_eq!(v["ferrowarden"]["details"]["suppressed_other_clients"], 2);
}
