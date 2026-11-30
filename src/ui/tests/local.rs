//! The admin UI with local accounts (`ui.local_accounts`): the sign-in form
//! with a name, a password and an authenticator code, in the same order of
//! checks as the other sign-ins, and the warnings that go with it.
//!
//! The rules these tests hold: every way of failing (an unknown name, a wrong
//! password, a wrong code, a replayed code, a name or a code of the wrong
//! shape) gives the identical page and exactly one lockout failure, and the
//! events do not tell them apart or carry what was typed.

use super::*;
use crate::approvers::{unix_now, wrong_code_for};
use crate::ui::session::Method;

const WARNING: &str = "Local accounts are on. They are less secure than signing in through the vault and are not the recommended setup.";

/// A fresh random password: no literal secret in the sources.
fn random_password() -> String {
    let mut raw = [0u8; 16];
    getrandom::fill(&mut raw).unwrap();
    format!("pw-{}", crate::approvers::base32_encode(&raw))
}

struct Account {
    name: String,
    password: String,
    secret: String,
}

impl Account {
    /// The code the authenticator app shows `ahead` steps from now.
    fn code(&self, ahead: u64) -> String {
        crate::vault::totp::code(&self.secret, unix_now() + ahead * 30)
            .unwrap()
            .to_string()
    }
}

async fn local_harness() -> Harness {
    harness(Opts {
        local_accounts: true,
        ..Opts::default()
    })
    .await
}

/// Add an account to the harness's store (off the async workers: hashing).
async fn add_account(h: &Harness, name: &str) -> Account {
    let store = h.ui.local.clone().expect("local accounts are on");
    let password = random_password();
    let (n, p) = (name.to_string(), password.clone());
    let enrolment =
        crate::ui::local_accounts::blocking(&store, move |s| s.add(&n, &p, chrono::Utc::now()))
            .await
            .unwrap()
            .unwrap();
    let uri = enrolment.uri.to_string();
    let start = uri.find("secret=").unwrap() + "secret=".len();
    let secret = uri[start..].split('&').next().unwrap().to_string();
    Account {
        name: name.to_string(),
        password,
        secret,
    }
}

impl Browser {
    /// GET the local form, then POST it.
    async fn local_sign_in(
        &mut self,
        h: &Harness,
        username: &str,
        password: &str,
        code: &str,
    ) -> Resp {
        let page = self.get(h, "/ui/login/local").await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.body);
        let csrf = page.csrf();
        self.post(
            h,
            "/ui/login/local",
            &[
                ("csrf", &csrf),
                ("username", username),
                ("password", password),
                ("code", code),
            ],
        )
        .await
    }
}

/// A page with the CSRF token (which differs per browser) taken out, so two
/// pages can be compared.
fn comparable(r: &Resp) -> String {
    let csrf = r.csrf();
    r.body.replace(&csrf, "CSRF")
}

// ── Sign-in ───────────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_local_account_signs_in_with_a_password_and_a_code() {
    let h = local_harness().await;
    let a = add_account(&h, "alice").await;
    let mut b = Browser::new();
    let r = b.local_sign_in(&h, &a.name, &a.password, &a.code(0)).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(r.location(), "/ui/");
    let cookie = r.set_cookie("__Host-fw_session").expect("session cookie");
    for attr in ["Path=/", "HttpOnly", "Secure", "SameSite=Strict"] {
        assert!(cookie.contains(attr), "{cookie}");
    }
    assert!(b.cookie("__Host-fw_login").is_none());

    // The session is a local one, as the account.
    let status = b.get(&h, "/ui/").await;
    assert_eq!(status.status, StatusCode::OK);
    assert!(status.body.contains("alice"), "the account is in the nav");
    assert!(!status.body.contains(EMAIL));
    let view = {
        let id = b.cookie("__Host-fw_session").unwrap().to_string();
        match crate::ui::lock(&h.ui.sessions).lookup(&id, h.ui.now()) {
            crate::ui::session::Lookup::Valid(v) => v,
            _ => panic!("a live session"),
        }
    };
    assert_eq!(view.method, Method::Local);
    assert_eq!(view.account.as_deref(), Some("alice"));

    let e = h.last_login_event();
    assert_eq!(e["event"]["outcome"], "success");
    assert_eq!(e["ferrowarden"]["details"]["method"], "local");
    assert_eq!(e["ferrowarden"]["details"]["account"], "alice");
    h.assert_not_logged(&[&a.password, &a.secret]);
}

#[tokio::test]
async fn a_code_with_a_space_in_the_middle_is_accepted_as_an_app_shows_it() {
    let h = local_harness().await;
    let a = add_account(&h, "alice").await;
    let code = a.code(0);
    let spaced = format!("{} {}", &code[..3], &code[3..]);
    let mut b = Browser::new();
    let r = b.local_sign_in(&h, &a.name, &a.password, &spaced).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(r.location(), "/ui/");
}

#[tokio::test]
async fn the_approver_recorded_for_a_decision_is_the_local_account() {
    let h = local_harness().await;
    let a = add_account(&h, "alice").await;
    let mut b = Browser::new();
    let r = b.local_sign_in(&h, &a.name, &a.password, &a.code(0)).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location(), "/ui/");
    let id = b.cookie("__Host-fw_session").unwrap().to_string();
    let view = match crate::ui::lock(&h.ui.sessions).lookup(&id, h.ui.now()) {
        crate::ui::session::Lookup::Valid(v) => v,
        _ => panic!("a live session"),
    };
    assert_eq!(h.ui.session_account(&view).await, "alice");
    assert_eq!(h.ui.session_account_or(&view, "fallback").await, "alice");
    // The recorded actor names the method, and the navigation name does not.
    assert_eq!(
        h.ui.session_actor_or(&view, "fallback").await,
        "alice (local)"
    );
}

#[tokio::test]
async fn every_way_of_failing_is_the_same_page_and_one_lockout_failure() {
    let h = local_harness().await;
    let a = add_account(&h, "alice").await;
    // One good sign-in first: it uses the current step, so the replay below
    // has a code to replay, and it clears the failures of this address.
    let used = a.code(0);
    let mut ok = Browser::new();
    let r = ok.local_sign_in(&h, &a.name, &a.password, &used).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(r.location(), "/ui/");

    let wrong_pw = random_password();
    let wrong_code = wrong_code_for(&a.secret, unix_now());
    let other = random_password();
    let cases: Vec<(&str, String, String, String)> = vec![
        (
            "unknown user",
            "nobody".into(),
            a.password.clone(),
            a.code(1),
        ),
        ("wrong password", a.name.clone(), wrong_pw, a.code(1)),
        ("wrong code", a.name.clone(), a.password.clone(), wrong_code),
        ("replayed code", a.name.clone(), a.password.clone(), used),
        // A password typed into the username box, and a code of the wrong shape.
        (
            "bad username",
            other.clone() + " /x",
            a.password.clone(),
            a.code(1),
        ),
        (
            "bad code shape",
            a.name.clone(),
            a.password.clone(),
            "12345".into(),
        ),
    ];
    assert_eq!(cases.len(), 6);
    // The limit is five per address: five failures, all answered, then a lock.
    let mut pages = Vec::new();
    for (what, user, pw, code) in cases.iter().take(5) {
        let mut b = Browser::new();
        let r = b.local_sign_in(&h, user, pw, code).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{what}: {}", r.body);
        assert!(r.body.contains("Invalid password or code."), "{what}");
        assert!(b.cookie("__Host-fw_session").is_none(), "{what}");
        pages.push((what, comparable(&r)));
    }
    for (what, page) in &pages {
        assert_eq!(page, &pages[0].1, "{what} differs from the first");
    }
    // The sixth is refused by the lockout, before anything is checked, even
    // with everything right.
    let mut b = Browser::new();
    let r = b.local_sign_in(&h, &a.name, &a.password, &a.code(1)).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "{}", r.body);
    assert!(b.cookie("__Host-fw_session").is_none());

    // The sixth class (a code of the wrong shape) in a fresh window: the
    // same page, one more failure.
    crate::ui::lock(&h.ui.lockouts).record_success([127, 0, 0, 1].into());
    let (what, user, pw, code) = &cases[5];
    let mut b = Browser::new();
    let r = b.local_sign_in(&h, user, pw, code).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{what}");
    assert_eq!(comparable(&r), pages[0].1, "{what}");

    // The events: the same reason for all six, no name, no secret.
    let failures: Vec<Value> = h
        .events_of("ui_login")
        .into_iter()
        .filter(|e| e["event"]["reason"] == "invalid_credentials")
        .collect();
    assert_eq!(failures.len(), 6);
    for e in &failures {
        assert_eq!(e["event"]["outcome"], "failure");
        assert_eq!(e["ferrowarden"]["details"]["method"], "local");
        assert!(e["ferrowarden"]["details"].get("account").is_none());
        assert_eq!(e["http"]["response"]["status_code"], 401);
    }
    let locked = h
        .events_of("ui_login")
        .into_iter()
        .find(|e| e["event"]["reason"] == "login_locked_out")
        .expect("a lockout event");
    assert_eq!(locked["ferrowarden"]["details"]["method"], "local");
    h.assert_not_logged(&[&a.password, &a.secret, &other]);
}

#[tokio::test]
async fn the_one_code_cannot_sign_in_twice() {
    let h = local_harness().await;
    let a = add_account(&h, "alice").await;
    let code = a.code(0);
    let mut first = Browser::new();
    let r = first.local_sign_in(&h, &a.name, &a.password, &code).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location(), "/ui/");
    let mut second = Browser::from("192.0.2.9");
    let r = second.local_sign_in(&h, &a.name, &a.password, &code).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    // A newer code works.
    let r = second
        .local_sign_in(&h, &a.name, &a.password, &a.code(1))
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(r.location(), "/ui/");
}

#[tokio::test]
async fn empty_fields_and_unknown_fields_are_a_bad_request_and_not_counted() {
    let h = local_harness().await;
    let a = add_account(&h, "alice").await;
    let mut b = Browser::new();
    let page = b.get(&h, "/ui/login/local").await;
    let csrf = page.csrf();
    for (user, pw, code) in [
        ("", "x", "123456"),
        ("alice", "", "123456"),
        ("alice", "x", ""),
        ("alice", "x", "  "),
    ] {
        let r = b
            .post(
                &h,
                "/ui/login/local",
                &[
                    ("csrf", &csrf),
                    ("username", user),
                    ("password", pw),
                    ("code", code),
                ],
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{user}/{pw}/{code}");
    }
    let r = b
        .post(
            &h,
            "/ui/login/local",
            &[
                ("csrf", &csrf),
                ("username", "alice"),
                ("password", "x"),
                ("code", "123456"),
                ("extra", "1"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // None of that counted: six more attempts are not locked out yet, and a
    // good sign-in still works.
    let r = b.local_sign_in(&h, &a.name, &a.password, &a.code(0)).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(r.location(), "/ui/");
}

#[tokio::test]
async fn the_post_is_refused_without_the_origin_proof_or_the_csrf_token() {
    let h = local_harness().await;
    let a = add_account(&h, "alice").await;
    let mut b = Browser::new();
    let page = b.get(&h, "/ui/login/local").await;
    let csrf = page.csrf();
    let code = a.code(0);
    let fields = [
        ("csrf", csrf.as_str()),
        ("username", "alice"),
        ("password", a.password.as_str()),
        ("code", code.as_str()),
    ];
    let r = b.post_with(&h, "/ui/login/local", &fields, &[]).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = b
        .post_with(
            &h,
            "/ui/login/local",
            &fields,
            &[("sec-fetch-site", "cross-site")],
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = b
        .post(
            &h,
            "/ui/login/local",
            &[
                ("csrf", "nope"),
                ("username", "alice"),
                ("password", &a.password),
                ("code", &code),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(b.cookie("__Host-fw_session").is_none());
    // The right token still works afterwards: nothing was spent.
    let r = b.post(&h, "/ui/login/local", &fields).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(r.location(), "/ui/");
}

#[tokio::test]
async fn a_concurrent_sign_in_is_refused_by_the_gate_without_counting() {
    let h = local_harness().await;
    let a = add_account(&h, "alice").await;
    let permit = h.ui.login_gate.clone().try_acquire_owned().unwrap();
    let mut b = Browser::new();
    let r = b.local_sign_in(&h, &a.name, &a.password, &a.code(0)).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(r.body.contains("Another sign-in is being checked"));
    drop(permit);
    let r = b.local_sign_in(&h, &a.name, &a.password, &a.code(0)).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(r.location(), "/ui/");
}

// ── On and off, and the warnings ──────────────────────────────────────────────

#[tokio::test]
async fn without_local_accounts_the_form_is_a_404_and_nothing_mentions_it() {
    let h = harness(Opts::default()).await;
    assert!(h.ui.local.is_none());
    let mut b = Browser::new();
    let r = b.get(&h, "/ui/login/local").await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r = b
        .post(&h, "/ui/login/local", &[("csrf", "x"), ("username", "a")])
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    // The usual page has neither the link nor the warning.
    let page = b.get(&h, "/ui/login").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(!page.body.contains("/ui/login/local"));
    assert!(!page.body.contains("Local accounts are on"));
    // A signed-in page has no banner, and the path is a 404 for a session too.
    let r = b.sign_in(&h, password()).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location(), "/ui/");
    let status = b.get(&h, "/ui/").await;
    assert!(!status.body.contains("Local accounts are on"));
    let r = b.get(&h, "/ui/login/local").await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert!(!r.body.contains("Local accounts are on"));
}

#[tokio::test]
async fn with_local_accounts_both_login_pages_and_every_signed_in_page_warn() {
    let h = local_harness().await;
    let a = add_account(&h, "alice").await;
    let mut b = Browser::new();

    let page = b.get(&h, "/ui/login").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains(WARNING), "{}", page.body);
    assert!(page.body.contains("href=\"/ui/login/local\""));
    assert!(page.body.contains("Sign in with a local account"));

    let local = b.get(&h, "/ui/login/local").await;
    assert_eq!(local.status, StatusCode::OK);
    assert!(local.body.contains(WARNING));
    for field in ["name=\"username\"", "name=\"password\"", "name=\"code\""] {
        assert!(local.body.contains(field), "{field}");
    }
    assert!(local.body.contains("action=\"/ui/login/local\""));
    assert_security_headers(&local);

    let r = b.local_sign_in(&h, &a.name, &a.password, &a.code(0)).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location(), "/ui/");
    for path in [
        "/ui/",
        "/ui/keys",
        "/ui/approvals",
        "/ui/approvers",
        "/ui/audit",
    ] {
        let r = b.get(&h, path).await;
        assert_eq!(r.status, StatusCode::OK, "{path}");
        assert!(r.body.contains(WARNING), "{path}");
    }
    // A message page inside the frame has it too.
    let missing = b.get(&h, "/ui/nothing-here").await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    assert!(missing.body.contains(WARNING));
}

#[tokio::test]
async fn the_local_form_keeps_next_and_sends_a_stale_local_session_back_to_it() {
    let h = local_harness().await;
    let a = add_account(&h, "alice").await;
    let mut b = Browser::new();
    // `next` survives the form.
    let page = b.get(&h, "/ui/login/local?next=/ui/keys/new").await;
    assert!(page.body.contains("name=\"next\" value=\"/ui/keys/new\""));
    let csrf = page.csrf();
    let code = a.code(0);
    let r = b
        .post(
            &h,
            "/ui/login/local",
            &[
                ("csrf", &csrf),
                ("username", "alice"),
                ("password", &a.password),
                ("code", &code),
                ("next", "/ui/keys/new"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location(), "/ui/keys/new");

    // Past the sudo window: the local form again, not the usual one.
    h.ui.advance(Duration::from_secs(11 * 60));
    let r = b.get(&h, "/ui/keys/new").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location(), "/ui/login/local?m=sudo&next=/ui/keys/new");
    let form = b.get(&h, r.location()).await;
    assert_eq!(form.status, StatusCode::OK);
    assert!(form.body.contains("Sign in again to continue."));
    assert!(form.body.contains("action=\"/ui/login/local\""));
}

#[tokio::test]
async fn a_session_that_ran_out_gets_the_local_form_back() {
    let h = local_harness().await;
    let a = add_account(&h, "alice").await;
    let mut b = Browser::new();
    let r = b.local_sign_in(&h, &a.name, &a.password, &a.code(0)).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location(), "/ui/");
    h.ui.advance(Duration::from_secs(16 * 60));
    let r = b.get(&h, "/ui/login/local").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("action=\"/ui/login/local\""));
    assert!(r.body.contains("Your session ended."));
}

#[tokio::test]
async fn a_local_sign_in_leaves_the_pending_login_of_another_browser_alone() {
    let h = harness(Opts {
        two_fa: Some(TwoFa::totp()),
        local_accounts: true,
        ..Opts::default()
    })
    .await;
    // Browser one has given its password and waits at the second step.
    let mut waiting = Browser::new();
    let step1 = waiting.sign_in(&h, password()).await;
    assert_eq!(step1.location(), "/ui/login/2fa");
    // Browser two signs in with a local account meanwhile.
    let a = add_account(&h, "alice").await;
    let mut other = Browser::new();
    let r = other
        .local_sign_in(&h, &a.name, &a.password, &a.code(0))
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(r.location(), "/ui/");
    assert!(!crate::ui::lock(&h.ui.pending).is_empty());
    // Browser one still completes its sign-in.
    let r = waiting.second_factor(&h, "0", "verify", totp()).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(r.location(), "/ui/");
}
