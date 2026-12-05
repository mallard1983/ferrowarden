use super::*;

const IDLE: Duration = Duration::from_secs(15 * 60);
const MAX: Duration = Duration::from_secs(8 * 3600);

fn secs(s: u64) -> Duration {
    Duration::from_secs(s)
}

fn store() -> SessionStore {
    SessionStore::new(IDLE, MAX)
}

fn ip(n: u8) -> IpAddr {
    IpAddr::from([192, 168, 1, n])
}

/// The stored authentication hash: made once at run time (see
/// `crate::test_values`), the same for the whole test process.
fn pending_hash() -> &'static str {
    static SLOT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    SLOT.get_or_init(crate::test_values::random_secret)
}

fn pending(now: Instant) -> PendingLogin {
    PendingLogin::new(
        Zeroizing::new(pending_hash().to_string()),
        "admin@example.test".to_string(),
        TwoFactorRequired {
            providers: vec![Provider::Authenticator, Provider::Email],
            email_hint: None,
        },
        ip(1),
        now,
    )
}

// ── tokens ──

#[test]
fn tokens_are_43_chars_of_base64url_and_unique() {
    let a = random_token().unwrap();
    let b = random_token().unwrap();
    assert_eq!(a.len(), 43);
    assert!(a
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'));
    assert_ne!(*a, *b);
}

#[test]
fn secret_comparison() {
    assert!(secrets_equal("abc", "abc"));
    assert!(!secrets_equal("abc", "abd"));
    assert!(!secrets_equal("abc", "abcd"));
    assert!(!secrets_equal("", "a"));
    assert!(secrets_equal("", ""));
}

// ── sessions ──

#[test]
fn create_and_lookup_by_hash() {
    let t0 = Instant::now();
    let mut s = store();
    let (id, csrf) = s.create(t0).unwrap();
    // The map holds the digest, never the id.
    assert!(s.sessions.contains_key(&digest(&id)));
    assert!(!s.sessions.keys().any(|k| k.as_slice() == id.as_bytes()));
    match s.lookup(&id, t0 + secs(1)) {
        Lookup::Valid(v) => assert_eq!(*v.csrf, *csrf),
        _ => panic!("expected a valid session"),
    }
    assert!(matches!(s.lookup("nope", t0), Lookup::Missing));
    assert!(matches!(s.lookup("", t0), Lookup::Missing));
}

#[test]
fn idle_timeout_slides_but_absolute_limit_does_not() {
    let t0 = Instant::now();
    let mut s = store();
    let (id, _) = s.create(t0).unwrap();
    // Activity every 10 minutes keeps it alive ...
    let mut t = t0;
    for _ in 0..40 {
        t += secs(600);
        if t.duration_since(t0) >= MAX {
            break;
        }
        assert!(matches!(s.lookup(&id, t), Lookup::Valid(_)));
    }
    // ... until the absolute limit.
    let end = t0 + MAX;
    assert!(matches!(s.lookup(&id, end), Lookup::Expired));
    assert!(matches!(s.lookup(&id, end), Lookup::Missing));
}

#[test]
fn idle_expiry() {
    let t0 = Instant::now();
    let mut s = store();
    let (id, _) = s.create(t0).unwrap();
    assert!(matches!(
        s.lookup(&id, t0 + IDLE - secs(1)),
        Lookup::Valid(_)
    ));
    // The lookup above refreshed the timer; idle from there.
    assert!(matches!(
        s.lookup(&id, t0 + IDLE - secs(1) + IDLE),
        Lookup::Expired
    ));
}

#[test]
fn expires_at_is_the_earlier_of_idle_and_absolute() {
    let t0 = Instant::now();
    let mut s = SessionStore::new(secs(600), secs(1000));
    let (id, _) = s.create(t0).unwrap();
    let Lookup::Valid(v) = s.lookup(&id, t0 + secs(100)) else {
        panic!()
    };
    assert_eq!(v.expires_at, t0 + secs(700));
    let Lookup::Valid(v) = s.lookup(&id, t0 + secs(600)) else {
        panic!()
    };
    assert_eq!(v.expires_at, t0 + secs(1000));
}

#[test]
fn at_most_eight_sessions_and_the_oldest_is_evicted() {
    let t0 = Instant::now();
    let mut s = store();
    let ids: Vec<_> = (0..MAX_SESSIONS)
        .map(|i| s.create(t0 + secs(i as u64)).unwrap().0)
        .collect();
    assert_eq!(s.len(), MAX_SESSIONS);
    let newest = s.create(t0 + secs(100)).unwrap().0;
    assert_eq!(s.len(), MAX_SESSIONS);
    assert!(matches!(s.lookup(&ids[0], t0 + secs(101)), Lookup::Missing));
    assert!(matches!(
        s.lookup(&ids[1], t0 + secs(101)),
        Lookup::Valid(_)
    ));
    assert!(matches!(
        s.lookup(&newest, t0 + secs(101)),
        Lookup::Valid(_)
    ));
}

#[test]
fn expired_sessions_are_dropped_when_a_new_one_starts() {
    let t0 = Instant::now();
    let mut s = store();
    for _ in 0..5 {
        s.create(t0).unwrap();
    }
    s.create(t0 + IDLE + secs(1)).unwrap();
    assert_eq!(s.len(), 1);
}

#[test]
fn destroy_removes_the_session() {
    let t0 = Instant::now();
    let mut s = store();
    let (id, _) = s.create(t0).unwrap();
    assert!(s.destroy(&id));
    assert!(!s.destroy(&id));
    assert!(matches!(s.lookup(&id, t0), Lookup::Missing));
}

#[test]
fn every_session_has_its_own_id_and_csrf() {
    let t0 = Instant::now();
    let mut s = store();
    let (id1, c1) = s.create(t0).unwrap();
    let (id2, c2) = s.create(t0).unwrap();
    assert_ne!(*id1, *id2);
    assert_ne!(*c1, *c2);
    assert_ne!(*id1, *c1);
}

// ── pending login ──

#[test]
fn pending_is_found_by_its_cookie_and_bound_to_the_ip() {
    let t0 = Instant::now();
    let mut slot = PendingSlot::new();
    let id = slot.set(pending(t0)).unwrap();
    assert!(slot.peek(&id, ip(1), t0 + secs(1)).is_ok());
    assert!(matches!(
        slot.peek(&id, ip(2), t0 + secs(1)),
        Err(PendingCheck::WrongIp)
    ));
    assert!(matches!(
        slot.peek("other", ip(1), t0 + secs(1)),
        Err(PendingCheck::Missing)
    ));
    // A wrong IP does not destroy the legitimate pending login.
    assert!(slot.peek(&id, ip(1), t0 + secs(2)).is_ok());
}

#[test]
fn pending_expires_after_three_minutes() {
    let t0 = Instant::now();
    let mut slot = PendingSlot::new();
    let id = slot.set(pending(t0)).unwrap();
    assert!(slot.peek(&id, ip(1), t0 + PENDING_TTL - secs(1)).is_ok());
    assert!(matches!(
        slot.peek(&id, ip(1), t0 + PENDING_TTL),
        Err(PendingCheck::Expired)
    ));
    assert!(slot.is_empty());
    assert!(matches!(
        slot.peek(&id, ip(1), t0 + PENDING_TTL),
        Err(PendingCheck::Missing)
    ));
}

#[test]
fn take_validates_and_consumes_in_one_step() {
    let t0 = Instant::now();
    let mut slot = PendingSlot::new();
    let id = slot
        .set(pending(t0).with_next(Some("/ui/keys".into())))
        .unwrap();

    // Another address, or another id: refused, and the login is kept.
    assert!(matches!(
        slot.take(&id, ip(9), t0),
        Err(PendingCheck::WrongIp)
    ));
    assert!(matches!(
        slot.take("not-the-id", ip(1), t0),
        Err(PendingCheck::Missing)
    ));
    assert!(!slot.is_empty());

    // The match consumes it, with its `next`; a second take finds nothing.
    let login = slot.take(&id, ip(1), t0).unwrap();
    assert_eq!(login.next.as_deref(), Some("/ui/keys"));
    assert!(slot.is_empty());
    assert!(matches!(
        slot.take(&id, ip(1), t0),
        Err(PendingCheck::Missing)
    ));
}

#[test]
fn take_refuses_an_expired_login_and_never_takes_a_replacement() {
    let t0 = Instant::now();
    let mut slot = PendingSlot::new();
    let old = slot.set(pending(t0)).unwrap();
    assert!(matches!(
        slot.take(&old, ip(1), t0 + secs(181)),
        Err(PendingCheck::Expired)
    ));
    assert!(slot.is_empty());

    // A login stored after the first one is not taken by the old id.
    let old = slot.set(pending(t0)).unwrap();
    let new = slot.set(pending(t0)).unwrap();
    assert!(matches!(
        slot.take(&old, ip(1), t0),
        Err(PendingCheck::Missing)
    ));
    assert!(!slot.is_empty(), "the newer login is untouched");
    assert!(slot.take(&new, ip(1), t0).is_ok());
}

#[test]
fn a_new_password_step_replaces_the_older_pending_login() {
    let t0 = Instant::now();
    let mut slot = PendingSlot::new();
    let first = slot.set(pending(t0)).unwrap();
    let second = slot.set(pending(t0 + secs(5))).unwrap();
    assert!(matches!(
        slot.peek(&first, ip(1), t0 + secs(6)),
        Err(PendingCheck::Missing)
    ));
    assert!(slot.peek(&second, ip(1), t0 + secs(6)).is_ok());
}

#[test]
fn three_wrong_codes_remove_the_pending_login() {
    let t0 = Instant::now();
    let mut slot = PendingSlot::new();
    let id = slot.set(pending(t0)).unwrap();
    for n in 1..=3 {
        let (hash, email) = slot.begin_code_attempt(&id, ip(1), t0).unwrap();
        assert_eq!(hash.as_str(), pending_hash());
        assert_eq!(email, "admin@example.test");
        let gone = slot.code_rejected(&id);
        assert_eq!(gone, n == 3, "attempt {n}");
    }
    assert!(slot.is_empty());
    assert!(matches!(
        slot.begin_code_attempt(&id, ip(1), t0),
        Err(PendingCheck::Missing)
    ));
}

#[test]
fn attempts_are_reserved_before_the_call_so_races_cannot_exceed_the_limit() {
    let t0 = Instant::now();
    let mut slot = PendingSlot::new();
    let id = slot.set(pending(t0)).unwrap();
    // Four overlapping requests, none finished yet: the 4th is refused.
    for _ in 0..3 {
        assert!(slot.begin_code_attempt(&id, ip(1), t0).is_ok());
    }
    assert!(slot.begin_code_attempt(&id, ip(1), t0).is_err());
    assert!(slot.is_empty());
}

#[test]
fn a_refunded_attempt_does_not_count() {
    let t0 = Instant::now();
    let mut slot = PendingSlot::new();
    let id = slot.set(pending(t0)).unwrap();
    slot.begin_code_attempt(&id, ip(1), t0).unwrap();
    slot.refund_code_attempt(&id);
    assert_eq!(slot.peek(&id, ip(1), t0).unwrap().attempts(), 0);
}

#[test]
fn email_resend_is_limited_to_once_a_minute() {
    let t0 = Instant::now();
    let mut slot = PendingSlot::new();
    let id = slot.set(pending(t0)).unwrap();
    assert!(slot.begin_email_send(&id, ip(1), t0).unwrap().is_some());
    assert!(slot
        .begin_email_send(&id, ip(1), t0 + secs(59))
        .unwrap()
        .is_none());
    assert!(slot
        .begin_email_send(&id, ip(1), t0 + secs(60))
        .unwrap()
        .is_some());
}

#[test]
fn email_is_only_sent_when_the_server_offered_it() {
    let t0 = Instant::now();
    let mut slot = PendingSlot::new();
    let login = PendingLogin::new(
        Zeroizing::new(pending_hash().to_string()),
        "a@b.test".to_string(),
        TwoFactorRequired {
            providers: vec![Provider::Authenticator],
            email_hint: None,
        },
        ip(1),
        t0,
    );
    let id = slot.set(login).unwrap();
    assert!(slot.begin_email_send(&id, ip(1), t0).unwrap().is_none());
}

#[test]
fn clear_wipes_the_slot() {
    let t0 = Instant::now();
    let mut slot = PendingSlot::new();
    slot.set(pending(t0)).unwrap();
    assert!(!slot.is_empty());
    slot.clear();
    assert!(slot.is_empty());
}

#[test]
fn pending_login_is_zeroized_on_drop() {
    // The hash is a `Zeroizing<String>` and the type derives
    // `ZeroizeOnDrop`; both are checked at compile time.
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<PendingLogin>();
    fn assert_hash_type(p: &PendingLogin) -> &Zeroizing<String> {
        &p.secret
    }
    let p = pending(Instant::now());
    assert_eq!(assert_hash_type(&p).as_str(), pending_hash());

    // And behaviourally: zeroizing a String wipes its bytes in place.
    use zeroize::Zeroize;
    let mut s = String::from("secret-hash");
    let ptr = s.as_ptr();
    let len = s.len();
    s.zeroize();
    // SAFETY: the String is alive and keeps its allocation (capacity >= len).
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
    assert!(bytes.iter().all(|b| *b == 0));
}

#[test]
fn live_counts_only_sessions_that_have_not_expired() {
    let mut s = store();
    let t0 = Instant::now();
    assert_eq!(s.live(t0), 0);
    s.create(t0).unwrap();
    s.create(t0 + secs(600)).unwrap();
    assert_eq!(s.live(t0 + secs(700)), 2);
    // The first has been idle for more than 15 minutes, the second has not;
    // the expired one is still stored but not counted.
    assert_eq!(s.live(t0 + secs(16 * 60)), 1);
    assert_eq!(s.len(), 2);
    assert_eq!(s.live(t0 + secs(40 * 60)), 0);
}

// ── how the session signed in ──

#[test]
fn a_session_knows_its_method_and_account() {
    let mut s = store();
    let t0 = Instant::now();
    let (vw, _) = s.create(t0).unwrap();
    let (kv, _) = s
        .create_for(t0, Method::KvUserpass, Some("admin".to_string()))
        .unwrap();
    let Lookup::Valid(view) = s.lookup(&vw, t0) else {
        panic!("valid")
    };
    assert_eq!((view.method, view.account), (Method::Vaultwarden, None));
    let Lookup::Valid(view) = s.lookup(&kv, t0) else {
        panic!("valid")
    };
    assert_eq!(view.method, Method::KvUserpass);
    assert_eq!(view.account.as_deref(), Some("admin"));
}

fn kv_pending(now: Instant) -> PendingLogin {
    PendingLogin::kv(
        Zeroizing::new(pending_hash().to_string()),
        "method-1".to_string(),
        "admin".to_string(),
        ip(1),
        now,
    )
}

#[test]
fn a_kv_pending_login_gives_its_request_id_and_counts_attempts() {
    let t0 = Instant::now();
    let mut slot = PendingSlot::new();
    let id = slot
        .set(kv_pending(t0).with_next(Some("/ui/keys".into())))
        .unwrap();
    assert!(slot.peek(&id, ip(1), t0).unwrap().is_kv());
    assert!(slot.peek(&id, ip(1), t0).unwrap().providers().is_empty());
    for _ in 0..MAX_CODE_ATTEMPTS {
        let (request, method, user) = slot.begin_kv_code_attempt(&id, ip(1), t0).unwrap();
        assert_eq!(
            (request.as_str(), method.as_str(), user.as_str()),
            (pending_hash(), "method-1", "admin")
        );
        // Each check ends before the next one starts.
        slot.finish_check(&id);
    }
    assert!(slot.begin_kv_code_attempt(&id, ip(1), t0).is_err());
    assert!(slot.is_empty(), "the fourth attempt ends it");
}

#[test]
fn the_two_kinds_of_pending_login_do_not_answer_each_others_steps() {
    let t0 = Instant::now();
    let mut slot = PendingSlot::new();
    let kv = slot.set(kv_pending(t0)).unwrap();
    assert!(slot.begin_code_attempt(&kv, ip(1), t0).is_err());
    assert!(slot.begin_email_send(&kv, ip(1), t0).unwrap().is_none());
    let vw = slot.set(pending(t0)).unwrap();
    assert!(slot.begin_kv_code_attempt(&vw, ip(1), t0).is_err());
    // The mismatch used an attempt, as any attempt does, but gives nothing.
    assert_eq!(slot.peek(&vw, ip(1), t0).unwrap().attempts(), 1);
}

#[test]
fn a_kv_pending_login_is_taken_once_and_only_by_its_own_address() {
    let t0 = Instant::now();
    let mut slot = PendingSlot::new();
    let id = slot
        .set(kv_pending(t0).with_next(Some("/ui/keys".into())))
        .unwrap();
    assert!(matches!(
        slot.take(&id, ip(2), t0),
        Err(PendingCheck::WrongIp)
    ));
    let login = slot.take(&id, ip(1), t0).unwrap();
    assert_eq!(login.next.as_deref(), Some("/ui/keys"));
    assert!(slot.take(&id, ip(1), t0).is_err());
}

#[test]
fn a_second_code_check_is_refused_while_one_is_in_flight_and_costs_nothing() {
    let t0 = Instant::now();
    let mut slot = PendingSlot::new();
    let id = slot.set(kv_pending(t0)).unwrap();
    // Two failed checks first: one attempt is left.
    for _ in 0..MAX_CODE_ATTEMPTS - 1 {
        slot.begin_kv_code_attempt(&id, ip(1), t0).unwrap();
        assert!(!slot.code_rejected(&id));
    }
    slot.begin_kv_code_attempt(&id, ip(1), t0).unwrap();
    // The last attempt is running: a duplicate is refused, does not use up the
    // attempts and does not remove the login (the first may still succeed).
    for _ in 0..3 {
        assert!(matches!(
            slot.begin_kv_code_attempt(&id, ip(1), t0),
            Err(PendingCheck::Busy)
        ));
    }
    assert_eq!(
        slot.peek(&id, ip(1), t0).unwrap().attempts(),
        MAX_CODE_ATTEMPTS
    );
    // The first one succeeds: the login is taken.
    assert!(slot.take(&id, ip(1), t0).is_ok());
}

#[test]
fn the_in_flight_mark_ends_with_every_outcome() {
    let t0 = Instant::now();
    let busy = |slot: &mut PendingSlot, id: &str| {
        matches!(
            slot.begin_kv_code_attempt(id, ip(1), t0),
            Err(PendingCheck::Busy)
        )
    };
    let mut slot = PendingSlot::new();
    let id = slot.set(kv_pending(t0)).unwrap();

    // No verdict: the attempt is given back and the mark ends.
    slot.begin_kv_code_attempt(&id, ip(1), t0).unwrap();
    assert!(busy(&mut slot, &id));
    slot.refund_code_attempt(&id);
    assert_eq!(slot.peek(&id, ip(1), t0).unwrap().attempts(), 0);

    // A wrong code: counted, and the mark ends.
    slot.begin_kv_code_attempt(&id, ip(1), t0).unwrap();
    assert!(busy(&mut slot, &id));
    assert!(!slot.code_rejected(&id));
    assert_eq!(slot.peek(&id, ip(1), t0).unwrap().attempts(), 1);

    // The request went away: the mark ends without a verdict.
    slot.begin_kv_code_attempt(&id, ip(1), t0).unwrap();
    assert!(busy(&mut slot, &id));
    slot.finish_check(&id);
    assert!(slot.begin_kv_code_attempt(&id, ip(1), t0).is_ok());

    // A replaced login is not touched by the old one's end.
    let newer = slot.set(kv_pending(t0)).unwrap();
    slot.begin_kv_code_attempt(&newer, ip(1), t0).unwrap();
    slot.finish_check(&id);
    assert!(busy(&mut slot, &newer));
}

#[test]
fn clearing_takes_only_the_login_of_the_cookie_presented() {
    let t0 = Instant::now();
    let mut slot = PendingSlot::new();
    let id = slot.set(kv_pending(t0)).unwrap();
    // Another browser's cookie, or none that matches: the login stays.
    slot.clear_if("not-the-cookie-of-this-login");
    assert!(!slot.is_empty());
    slot.clear_if(&id);
    assert!(slot.is_empty());
    // A newer login is not removed by the older one's cookie.
    let old = slot.set(kv_pending(t0)).unwrap();
    let newer = slot.set(kv_pending(t0)).unwrap();
    slot.clear_if(&old);
    assert!(slot.peek(&newer, ip(1), t0).is_ok());
}

// ── paths that refuse or do nothing ──

#[test]
fn form_ids_of_a_session_that_is_gone_are_refused_and_not_restored() {
    let mut s = store();
    let t0 = Instant::now();
    let (id, _) = s.create(t0).unwrap();
    let Lookup::Valid(view) = s.lookup(&id, t0) else {
        panic!("valid")
    };
    let form = s.issue_form_id(&view).unwrap();
    assert!(s.destroy(&id));
    assert!(!s.consume_form_id(&view, &form));
    assert!(!s.form_id_valid(&view, &form));
    // Nothing to restore it into: no session appears.
    s.restore_form_id(&view, &form);
    assert_eq!(s.len(), 0);
}

#[test]
fn restoring_a_form_id_at_the_cap_drops_the_oldest() {
    let mut s = store();
    let t0 = Instant::now();
    let (id, _) = s.create(t0).unwrap();
    let Lookup::Valid(view) = s.lookup(&id, t0) else {
        panic!("valid")
    };
    let first = s.issue_form_id(&view).unwrap();
    assert!(s.consume_form_id(&view, &first));
    let mut issued = Vec::new();
    for _ in 0..MAX_FORM_IDS {
        issued.push(s.issue_form_id(&view).unwrap());
    }
    // The set is full; putting the used one back evicts the oldest.
    s.restore_form_id(&view, &first);
    assert!(s.form_id_valid(&view, &first));
    assert!(!s.form_id_valid(&view, &issued[0]));
    assert!(s.form_id_valid(&view, &issued[1]));
    // Restoring one that is already outstanding changes nothing.
    s.restore_form_id(&view, &first);
    assert!(s.form_id_valid(&view, &issued[1]));
}

#[test]
fn a_kv_pending_login_has_no_email_hint() {
    let t0 = Instant::now();
    assert_eq!(kv_pending(t0).email_hint(), None);
}

#[test]
fn code_and_email_steps_refuse_an_unknown_or_foreign_login() {
    let t0 = Instant::now();
    let mut slot = PendingSlot::new();
    let id = slot.set(kv_pending(t0)).unwrap();
    assert!(matches!(
        slot.begin_kv_code_attempt("not-the-cookie", ip(1), t0),
        Err(PendingCheck::Missing)
    ));
    assert!(matches!(
        slot.begin_kv_code_attempt(&id, ip(2), t0),
        Err(PendingCheck::WrongIp)
    ));
    assert!(matches!(
        slot.begin_email_send("not-the-cookie", ip(1), t0),
        Err(PendingCheck::Missing)
    ));
    assert!(matches!(
        slot.begin_email_send(&id, ip(2), t0),
        Err(PendingCheck::WrongIp)
    ));
    // Neither refusal counted an attempt.
    assert_eq!(slot.peek(&id, ip(1), t0).unwrap().attempts(), 0);
}

#[test]
fn giving_back_an_attempt_of_another_login_changes_nothing() {
    let t0 = Instant::now();
    let mut slot = PendingSlot::new();
    let id = slot.set(kv_pending(t0)).unwrap();
    slot.begin_kv_code_attempt(&id, ip(1), t0).unwrap();
    slot.refund_code_attempt("not-the-cookie");
    assert_eq!(slot.peek(&id, ip(1), t0).unwrap().attempts(), 1);
    // The check is still marked running.
    assert!(matches!(
        slot.begin_kv_code_attempt(&id, ip(1), t0),
        Err(PendingCheck::Busy)
    ));
}

// ── pending logins of several users ──

fn pending_of(user: &str, now: Instant) -> PendingLogin {
    PendingLogin::kv(
        Zeroizing::new(pending_hash().to_string()),
        "totp".to_string(),
        user.to_string(),
        ip(1),
        now,
    )
}

#[test]
fn two_users_have_pending_logins_side_by_side() {
    let t0 = Instant::now();
    let mut slot = PendingSlot::new();
    let a = slot.set(pending_of("alice", t0)).unwrap();
    let b = slot.set(pending_of("bob", t0)).unwrap();
    assert_eq!(slot.len(), 2);
    assert!(slot.peek(&a, ip(1), t0).is_ok());
    assert!(slot.peek(&b, ip(1), t0).is_ok());
    // Taking one leaves the other.
    slot.take(&a, ip(1), t0).unwrap();
    assert!(slot.peek(&b, ip(1), t0).is_ok());
    slot.clear_if(&b);
    assert!(slot.is_empty());
}

#[test]
fn a_second_password_step_replaces_only_the_same_users_login() {
    let t0 = Instant::now();
    let mut slot = PendingSlot::new();
    let a1 = slot.set(pending_of("alice", t0)).unwrap();
    let b = slot.set(pending_of("bob", t0)).unwrap();
    // The same account, spelled with another case, is the same user.
    let a2 = slot.set(pending_of(" Alice ", t0 + secs(1))).unwrap();
    assert_eq!(slot.len(), 2);
    assert!(matches!(
        slot.peek(&a1, ip(1), t0 + secs(1)),
        Err(PendingCheck::Missing)
    ));
    assert!(slot.peek(&a2, ip(1), t0 + secs(1)).is_ok());
    assert!(slot.peek(&b, ip(1), t0 + secs(1)).is_ok());
}

#[test]
fn one_users_repeated_steps_never_remove_anothers() {
    let t0 = Instant::now();
    let mut slot = PendingSlot::new();
    let admin = slot.set(pending_of("admin", t0)).unwrap();
    for n in 0..50 {
        slot.set(pending_of("mallory", t0 + secs(n))).unwrap();
        assert!(slot.peek(&admin, ip(1), t0 + secs(n)).is_ok());
    }
    assert_eq!(slot.len(), 2);
}

#[test]
fn the_map_is_bounded_and_a_full_map_refuses_a_new_user_without_evicting() {
    let t0 = Instant::now();
    let mut slot = PendingSlot::new();
    let ids: Vec<_> = (0..MAX_PENDING_LOGINS)
        .map(|n| slot.set(pending_of(&format!("user{n}"), t0)).unwrap())
        .collect();
    assert_eq!(slot.len(), MAX_PENDING_LOGINS);
    assert_eq!(
        slot.set(pending_of("newcomer", t0 + secs(1))).err(),
        Some(PendingSetError::Full)
    );
    assert_eq!(slot.len(), MAX_PENDING_LOGINS);
    for id in &ids {
        assert!(slot.peek(id, ip(1), t0 + secs(1)).is_ok(), "nobody evicted");
    }
    // A user who already has an entry can still replace it.
    let again = slot.set(pending_of("user3", t0 + secs(2))).unwrap();
    assert_eq!(slot.len(), MAX_PENDING_LOGINS);
    assert!(slot.peek(&again, ip(1), t0 + secs(2)).is_ok());
    assert!(matches!(
        slot.peek(&ids[3], ip(1), t0 + secs(2)),
        Err(PendingCheck::Missing)
    ));
}

#[test]
fn expiry_frees_room_in_a_full_map() {
    let t0 = Instant::now();
    let mut slot = PendingSlot::new();
    for n in 0..MAX_PENDING_LOGINS {
        slot.set(pending_of(&format!("user{n}"), t0)).unwrap();
    }
    assert!(slot.set(pending_of("late", t0 + secs(10))).is_err());
    let id = slot.set(pending_of("late", t0 + PENDING_TTL)).unwrap();
    assert_eq!(slot.len(), 1);
    assert!(slot.peek(&id, ip(1), t0 + PENDING_TTL).is_ok());
}

#[test]
fn failure_and_expiry_remove_only_their_own_entry() {
    let t0 = Instant::now();
    let mut slot = PendingSlot::new();
    let a = slot.set(pending_of("alice", t0)).unwrap();
    let b = slot.set(pending_of("bob", t0 + secs(100))).unwrap();
    // Alice's TTL runs out; Bob's stays.
    assert!(matches!(
        slot.peek(&a, ip(1), t0 + PENDING_TTL),
        Err(PendingCheck::Expired)
    ));
    assert_eq!(slot.len(), 1);
    assert!(slot.peek(&b, ip(1), t0 + PENDING_TTL).is_ok());
    // Three wrong codes of Bob remove Bob's alone.
    let c = slot.set(pending_of("carol", t0 + secs(100))).unwrap();
    for _ in 0..MAX_CODE_ATTEMPTS {
        slot.begin_kv_code_attempt(&b, ip(1), t0 + secs(101))
            .unwrap();
        slot.code_rejected(&b);
    }
    assert!(matches!(
        slot.peek(&b, ip(1), t0 + secs(101)),
        Err(PendingCheck::Missing)
    ));
    assert!(slot.peek(&c, ip(1), t0 + secs(101)).is_ok());
}
