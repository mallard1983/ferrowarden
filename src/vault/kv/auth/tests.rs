use super::*;
use crate::vault::kv::tests::mock::{ManualClock, Mock, CA_FILE};

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

fn grant(lease: u64, renewable: bool) -> TokenGrant {
    TokenGrant {
        token: crate::test_values::random_secret().into(),
        lease_secs: lease,
        renewable,
    }
}

fn session(lease: u64, renewable: bool, now: Instant) -> Session {
    Session::new(
        crate::test_values::random_secret().into(),
        secs(lease),
        renewable,
        now,
    )
}

// ── The schedule ──────────────────────────────────────────────────────────────

#[test]
fn a_token_is_renewed_at_two_thirds_of_its_lease() {
    assert_eq!(renew_after(secs(3600)), secs(2400));
    assert_eq!(renew_after(secs(90)), secs(60));
    let now = Instant::now();
    let s = session(300, true, now);
    assert_eq!(s.renew_at, Some(now + secs(200)));
    assert_eq!(s.expires_at, Some(now + secs(300)));
    assert!(!s.renewal_due(now + secs(199)));
    assert!(s.renewal_due(now + secs(200)));
    assert!(!s.expired(now + secs(299)));
    assert!(s.expired(now + secs(300)));
    assert_eq!(s.remaining(now + secs(100)), Some(secs(200)));
    assert_eq!(s.remaining(now + secs(400)), Some(Duration::ZERO));
}

#[test]
fn a_token_that_cannot_be_renewed_is_never_due_and_one_without_a_lease_never_ends() {
    let now = Instant::now();
    let fixed = session(300, false, now);
    assert_eq!(fixed.renew_at, None);
    assert!(!fixed.renewal_due(now + secs(10_000)));
    assert!(fixed.expired(now + secs(300)));

    let endless = session(0, true, now);
    assert_eq!((endless.expires_at, endless.renew_at), (None, None));
    assert!(!endless.expired(now + secs(10_000_000)));
    assert_eq!(endless.remaining(now), None);
}

#[test]
fn a_renewal_moves_both_deadlines() {
    let now = Instant::now();
    let mut s = session(300, true, now);
    let later = now + secs(200);
    assert_eq!(s.renewed(later, &grant(300, true)), Renewal::Extended);
    assert_eq!(s.renew_at, Some(later + secs(200)));
    assert_eq!(s.expires_at, Some(later + secs(300)));
    // A renewal can turn renewing off.
    s.renewed(later, &grant(300, false));
    assert_eq!(s.renew_at, None);
}

#[test]
fn a_short_lease_means_the_maximum_lifetime_is_near() {
    let now = Instant::now();
    let mut s = session(3600, true, now);
    // 90% or more of the longest lease seen is still a normal renewal.
    assert_eq!(s.renewed(now, &grant(3240, true)), Renewal::Extended);
    assert_eq!(s.renewed(now, &grant(3239, true)), Renewal::MaxTtlNear);
    assert_eq!(s.renewed(now, &grant(60, true)), Renewal::MaxTtlNear);
    // A lease of none is a token that does not end: not short.
    assert_eq!(s.renewed(now, &grant(0, true)), Renewal::Extended);
    assert_eq!(s.expires_at, None);
    // The longest lease is the one that counts: a token that came with
    // little left (a static token near its end) and is renewed to its full
    // lifetime is not "short" afterwards.
    let mut s = session(100, true, now);
    assert_eq!(s.renewed(now, &grant(3600, true)), Renewal::Extended);
    assert_eq!(s.renewed(now, &grant(3600, true)), Renewal::Extended);
}

#[test]
fn a_failed_renewal_is_tried_again_soon_and_before_the_token_ends() {
    let now = Instant::now();
    let mut s = session(3000, true, now);
    let at = now + secs(2000);
    s.retry_renewal(at);
    assert_eq!(s.renew_at, Some(at + secs(10)));
    // Nearly out of time: halfway to the end.
    let mut s = session(300, true, now);
    s.retry_renewal(now + secs(290));
    assert_eq!(s.renew_at, Some(now + secs(290) + secs(5)));
    s.stop_renewing();
    assert_eq!(s.renew_at, None);
    assert!(s.expires_at.is_some(), "the token is used until it ends");
}

#[test]
fn the_timer_sleeps_until_the_next_deadline_within_bounds() {
    let now = Instant::now();
    let s = session(3600, true, now);
    // Far away: the longest sleep, so a new session is noticed.
    assert_eq!(s.next_wake(now), MAX_SLEEP);
    // Close: until it.
    assert_eq!(s.next_wake(now + secs(2400) - secs(7)), secs(7));
    // A deadline closer than the old one-second floor is not slept past, so
    // a retry or the token's end is met on time.
    assert_eq!(
        s.next_wake(now + secs(2400) - Duration::from_millis(300)),
        Duration::from_millis(300)
    );
    let mut retrying = session(3000, true, now);
    retrying.retry_renewal(now + secs(2000));
    assert_eq!(retrying.next_wake(now + secs(2000)), secs(10));
    let mut ending = session(100, true, now);
    ending.stop_renewing();
    assert_eq!(
        ending.next_wake(now + secs(100) - Duration::from_millis(40)),
        Duration::from_millis(40)
    );
    // Past, and not met: not a busy loop.
    assert_eq!(s.next_wake(now + secs(2500)), MIN_SLEEP);
    // Nothing to wait for.
    assert_eq!(session(0, false, now).next_wake(now), MAX_SLEEP);
    // Renewal off: the end is the deadline.
    let fixed = session(20, false, now);
    assert_eq!(fixed.next_wake(now), secs(20).clamp(MIN_SLEEP, MAX_SLEEP));
}

// ── Credential files ──────────────────────────────────────────────────────────

#[test]
fn a_credential_file_is_read_without_its_line_end_and_errors_do_not_show_it() {
    let dir = tempfile::tempdir().unwrap();
    let value = crate::test_values::random_secret();
    let file = dir.path().join("f");
    for text in [format!("{value}\n"), format!("{value}\r\n"), value.clone()] {
        std::fs::write(&file, text).unwrap();
        assert_eq!(
            read_secret_file("s", file.to_str().unwrap())
                .unwrap()
                .as_str(),
            value
        );
    }
    // Inner white space is part of the secret.
    std::fs::write(&file, format!("{value} x\n")).unwrap();
    assert_eq!(
        read_secret_file("s", file.to_str().unwrap())
            .unwrap()
            .as_str(),
        format!("{value} x")
    );
    for (case, bytes) in [
        ("empty", &b""[..]),
        ("newline", b"\n"),
        ("bytes", &[0xff, 0xfe, 0xfd][..]),
    ] {
        std::fs::write(&file, bytes).unwrap();
        let LoginError::Files(m) =
            read_secret_file("vault.kv.x_file", file.to_str().unwrap()).unwrap_err()
        else {
            panic!("case {case}: not a file error")
        };
        assert!(m.contains("vault.kv.x_file"), "case {case}");
    }
    let LoginError::Files(m) =
        read_secret_file("vault.kv.x_file", "/nonexistent/secret").unwrap_err()
    else {
        panic!("not a file error")
    };
    assert!(
        m.contains("vault.kv.x_file") && m.contains("NotFound"),
        "{m}"
    );
    // The path is not in the message either: it can be a Docker secret's name.
    assert!(!m.contains("nonexistent"));
}

// ── Signing in ────────────────────────────────────────────────────────────────

async fn api(mock: &Mock) -> Api {
    Api::new(
        &mock.address(),
        CA_FILE,
        None,
        crate::tls::Profile::Compatible,
    )
    .unwrap()
}

#[tokio::test]
async fn an_approle_login_reads_its_files_each_time() {
    let mock = Mock::start().await;
    let dir = tempfile::tempdir().unwrap();
    let kv = mock.approle_files(dir.path());
    let creds = Credentials::from_config(&kv);
    let api = api(&mock).await;
    let clock = ManualClock::new();

    let s = creds.login(&api, &*clock).await.unwrap();
    assert_eq!(s.expires_at, Some(clock.now() + secs(3600)));
    assert!(s.renewable);
    assert_eq!(creds.method(), KvAuth::AppRole);

    // A secret ID replaced on disk is used by the next login.
    let fresh = crate::test_values::random_secret();
    std::fs::write(dir.path().join("secret_id"), &fresh).unwrap();
    assert!(matches!(
        creds.login(&api, &*clock).await,
        Err(LoginError::Rejected)
    ));
    mock.with(|m| m.secret_id = fresh);
    assert!(creds.login(&api, &*clock).await.is_ok());
}

#[tokio::test]
async fn a_token_login_looks_the_token_up_for_its_lease() {
    let mock = Mock::start().await;
    let dir = tempfile::tempdir().unwrap();
    let (kv, _) = mock.token_config(dir.path(), 600, true);
    let creds = Credentials::from_config(&kv);
    let clock = ManualClock::new();
    let s = creds.login(&api(&mock).await, &*clock).await.unwrap();
    assert_eq!(s.expires_at, Some(clock.now() + secs(600)));
    assert_eq!(s.renew_at, Some(clock.now() + secs(400)));
    assert_eq!(mock.count("lookup-self"), 1);

    // A token the server does not know is rejected.
    std::fs::write(
        dir.path().join("token"),
        crate::test_values::random_secret(),
    )
    .unwrap();
    assert!(matches!(
        creds.login(&api(&mock).await, &*clock).await,
        Err(LoginError::Rejected)
    ));
    // One that cannot go in a header is refused before it is sent.
    std::fs::write(dir.path().join("token"), "has space").unwrap();
    mock.clear_log();
    assert!(matches!(
        creds.login(&api(&mock).await, &*clock).await,
        Err(LoginError::Files(_))
    ));
    assert!(mock.log().is_empty());
}

#[tokio::test]
async fn login_failures_are_sorted_and_carry_nothing_from_the_server() {
    let mock = Mock::start().await;
    let dir = tempfile::tempdir().unwrap();
    let kv = mock.approle_files(dir.path());
    let creds = Credentials::from_config(&kv);
    let api = api(&mock).await;
    let clock = ManualClock::new();
    mock.with(|s| s.down = true);
    assert!(matches!(
        creds.login(&api, &*clock).await,
        Err(LoginError::Unavailable)
    ));
    mock.with(|s| {
        s.down = false;
        s.overrides.push(crate::vault::kv::tests::mock::Override {
            prefix: "auth/approle/login".into(),
            status: 200,
            body: r#"{"auth":{}}"#.into(),
            location: None,
        });
    });
    assert!(matches!(
        creds.login(&api, &*clock).await,
        Err(LoginError::BadResponse)
    ));
    // A missing file never reaches the server.
    std::fs::remove_file(dir.path().join("role_id")).unwrap();
    mock.clear_log();
    assert!(matches!(
        creds.login(&api, &*clock).await,
        Err(LoginError::Files(_))
    ));
    assert!(mock.log().is_empty());
}
