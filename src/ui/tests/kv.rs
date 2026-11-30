//! The admin UI with the KV backend: sign-in through the store's userpass
//! login, its login MFA (one TOTP method) and the sentinel authorization,
//! against the mock KV server of the backend's own tests (TLS, the test CA).
//!
//! The rules these tests hold: the store's words reach no page and no event;
//! a password typed into the username box reaches no log; Ferrowarden keeps
//! no user token (every token the store issued is revoked before the reply);
//! Ferrowarden's own token is never sent; and the lockouts, the gate, the CSRF
//! and the cookies are the ones of the Vaultwarden sign-in.

use super::*;
use crate::config::{KvConfig, VaultBackend};
use crate::ui::session::Method;
use crate::vault::kv::tests::mock::{
    openbao_health, openbao_seal_status, vault_health, vault_seal_status, Mock as KvMock,
    MockState, Override, CA_FILE, MFA_METHOD,
};

struct Rig {
    h: Harness,
    store: KvMock,
    admin: String,
    admin_pw: String,
    reader: String,
    reader_pw: String,
    nomfa: String,
    nomfa_pw: String,
}

/// The UI over an `AppState` whose backend is KV, with a mock store that has
/// three accounts: `admin` (MFA, may administer), `reader` (MFA, may not) and
/// `nomfa` (no MFA, may administer). The backend itself is never unlocked.
async fn rig_with(require_mfa: bool, tweak: impl FnOnce(&mut MockState)) -> Rig {
    let h = harness(Opts::default()).await;
    let store = KvMock::start().await;
    let (admin_pw, reader_pw, nomfa_pw) = store.with(|s| {
        let passwords = (
            s.add_user("admin", true, true),
            s.add_user("reader", true, false),
            s.add_user("nomfa", false, true),
        );
        tweak(s);
        passwords
    });
    let mut config = h.app.config.clone();
    config.vault.backend = VaultBackend::Kv;
    config.vault.kv = KvConfig {
        address: store.address(),
        ca_file: CA_FILE.to_string(),
        prefix: "agents/".to_string(),
        role_id_file: "/nonexistent/role_id".to_string(),
        secret_id_file: "/nonexistent/secret_id".to_string(),
        ..Default::default()
    };
    config.ui.kv_require_mfa = require_mfa;
    let app = Arc::new(AppState::try_new(config, h.app.events.clone()).unwrap());
    assert_eq!(crate::vault::Vault::name(&*app.vault), "kv");
    let ui = UiState::new(app.clone()).unwrap();
    Rig {
        h: Harness {
            router: router(ui.clone()),
            ui,
            app,
            ..h
        },
        store,
        admin: "admin".to_string(),
        admin_pw,
        reader: "reader".to_string(),
        reader_pw,
        nomfa: "nomfa".to_string(),
        nomfa_pw,
    }
}

async fn rig() -> Rig {
    rig_with(true, |_| {}).await
}

impl Rig {
    /// The TOTP code the store accepts now.
    fn code(&self) -> String {
        self.store.with(|s| s.mfa_code.clone())
    }

    fn revoked(&self) -> Vec<String> {
        self.store.with(|s| s.revoked.clone())
    }

    fn issued(&self) -> Vec<String> {
        self.store.with(|s| s.issued.clone())
    }

    /// Every token the store issued was revoked: nothing is kept.
    fn assert_all_revoked(&self) {
        let mut issued = self.issued();
        let mut revoked = self.revoked();
        issued.sort();
        revoked.sort();
        assert_eq!(issued, revoked, "every issued token is revoked, once");
    }

    /// Nothing secret in any page, event or log line: the passwords, the code
    /// and every token the store issued.
    fn assert_clean(&self, extra: &[&str]) {
        let mut secrets: Vec<String> = vec![
            self.admin_pw.clone(),
            self.reader_pw.clone(),
            self.nomfa_pw.clone(),
            self.code(),
        ];
        secrets.extend(self.issued());
        secrets.extend(extra.iter().map(|s| s.to_string()));
        let seen = self.h.seen.lock().unwrap().join("\n");
        let events = serde_json::to_string(&self.h.events()).unwrap();
        let logs = self.h.logs.text();
        for s in &secrets {
            assert!(!leaks(&seen, s), "a secret in a response");
            assert!(!leaks(&events, s), "a secret in an event");
            assert!(!leaks(&logs, s), "a secret in a log line");
        }
        // The store's own words are in none of them.
        for words in ["permission denied", "invalid username or password"] {
            assert!(!seen.contains(words) && !events.contains(words));
        }
    }

    /// The login page, then the form POST.
    async fn sign_in(&self, b: &mut Browser, user: &str, password: &str) -> Resp {
        let page = b.get(&self.h, "/ui/login").await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.body);
        let csrf = page.csrf();
        b.post(
            &self.h,
            "/ui/login",
            &[("csrf", &csrf), ("username", user), ("password", password)],
        )
        .await
    }

    /// The second-step page, then the code.
    async fn code_step(&self, b: &mut Browser, code: &str) -> Resp {
        let page = b.get(&self.h, "/ui/login/2fa").await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.body);
        let csrf = page.csrf();
        b.post(
            &self.h,
            "/ui/login/2fa",
            &[("csrf", &csrf), ("action", "verify"), ("code", code)],
        )
        .await
    }

    async fn signed_in(&self) -> Browser {
        let mut b = Browser::new();
        let r = self.sign_in(&mut b, &self.admin, &self.admin_pw).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
        assert_eq!(r.location(), "/ui/login/2fa");
        let r = self.code_step(&mut b, &self.code()).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
        assert_eq!(r.location(), "/ui/");
        b
    }
}

fn detail<'a>(event: &'a Value, key: &str) -> &'a Value {
    &event["ferrowarden"]["details"][key]
}

// ── The form ──────────────────────────────────────────────────────────────────

#[tokio::test]
async fn the_sign_in_form_asks_for_a_username_and_a_password_and_names_the_store() {
    let r = rig().await;
    let mut b = Browser::new();
    for path in ["/ui/login", "/ui/login?next=%2Fui%2Fapprovals"] {
        let page = b.get(&r.h, path).await;
        assert_eq!(page.status, StatusCode::OK, "{path}");
        assert!(page.body.contains("name=\"username\""));
        assert!(page.body.contains("name=\"password\""));
        assert!(page.body.contains("OpenBao account"), "{}", page.body);
        assert!(!page.body.contains("Master password"));
        assert!(page.set_cookie("__Host-fw_login").is_some());
    }
    // `/ui/` sends the browser to it.
    let r2 = b.get(&r.h, "/ui/").await;
    assert_eq!(r2.status, StatusCode::SEE_OTHER);
    assert_eq!(r2.location(), "/ui/login");
    // The store is told apart from the server it is.
    let v = rig_with(true, |s| {
        s.health = vault_health();
        s.seal_status = vault_seal_status();
    })
    .await;
    let page = Browser::new().get(&v.h, "/ui/login").await;
    assert!(page.body.contains("HashiCorp Vault account"));
    // Nothing was sent to the store but the two unauthenticated questions.
    r.store.with(|s| assert!(s.with_token.is_empty()));
    let _ = (openbao_health(), openbao_seal_status());
}

// ── Sign-in ───────────────────────────────────────────────────────────────────

#[tokio::test]
async fn an_account_with_mfa_signs_in_with_a_code_and_the_token_is_not_kept() {
    let r = rig().await;
    let mut b = Browser::new();

    // Step one: the password; the store asks for the code. No session yet.
    let step1 = r.sign_in(&mut b, &r.admin, &r.admin_pw).await;
    assert_eq!(step1.status, StatusCode::SEE_OTHER, "{}", step1.body);
    assert_eq!(step1.location(), "/ui/login/2fa");
    let pending = step1
        .set_cookie("__Host-fw_pending")
        .expect("pending cookie");
    for attr in ["Path=/", "HttpOnly", "Secure", "SameSite=Strict"] {
        assert!(pending.contains(attr), "{pending}");
    }
    assert!(b.cookie("__Host-fw_session").is_none());
    assert_eq!(r.h.ui.live_sessions(), 0);
    let e = r.h.last_login_event();
    assert_eq!(e["event"]["outcome"], "unknown");
    assert_eq!(e["event"]["reason"], "two_factor_required");
    assert_eq!(detail(&e, "method"), "kv_userpass");
    // The account is not named before the sign-in is complete.
    assert!(detail(&e, "account").is_null());

    // The code page has one field and no choice of provider.
    let page = b.get(&r.h, "/ui/login/2fa").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("Authenticator app code"));
    assert!(!page.body.contains("send_email") && !page.body.contains("YubiKey"));

    // Step two: the code.
    let done = r.code_step(&mut b, &r.code()).await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.body);
    assert_eq!(done.location(), "/ui/");
    let cookie = done
        .set_cookie("__Host-fw_session")
        .expect("session cookie");
    for attr in ["Path=/", "HttpOnly", "Secure", "SameSite=Strict"] {
        assert!(cookie.contains(attr), "{cookie}");
    }
    assert!(b.cookie("__Host-fw_pending").is_none());
    assert_eq!(r.h.ui.live_sessions(), 1);

    // The event: success, the method, the account, the provider.
    let e = r.h.last_login_event();
    assert_eq!(e["event"]["outcome"], "success");
    assert_eq!(detail(&e, "method"), "kv_userpass");
    assert_eq!(detail(&e, "account"), "admin");
    assert_eq!(detail(&e, "provider"), "authenticator");

    // The status page names the account, not the vault's email.
    let status = b.get(&r.h, "/ui/").await;
    assert_eq!(status.status, StatusCode::OK, "{}", status.body);
    assert!(status.body.contains("admin"));
    assert!(!status.body.contains(EMAIL));

    // No token is kept: the one the store issued was revoked, and the only
    // calls with a token were the question and the revocation. The login and
    // the validation carried none (and Ferrowarden's own token never did).
    r.assert_all_revoked();
    assert_eq!(r.issued().len(), 1);
    r.store.with(|s| {
        assert!(s.with_token.iter().all(|l| {
            l == "POST /v1/sys/capabilities-self" || l == "POST /v1/auth/token/revoke-self"
        }));
        assert_eq!(s.with_token.len(), 2);
        assert!(s.all_marked);
    });
    r.assert_clean(&[]);
    // The Vaultwarden mock was never asked.
    assert_eq!(r.h.mock.token_calls(), 0);
}

#[tokio::test]
async fn a_wrong_password_is_401_with_the_one_message_and_counts_as_a_failure() {
    let r = rig().await;
    let mut b = Browser::new();
    let wrong = crate::test_values::random_secret();
    let resp = r.sign_in(&mut b, &r.admin, &wrong).await;
    assert_eq!(resp.status, StatusCode::UNAUTHORIZED);
    assert!(resp.body.contains("Invalid password or code."));
    assert!(resp.body.contains("name=\"username\""), "the form again");
    assert!(b.cookie("__Host-fw_session").is_none());
    let e = r.h.last_login_event();
    assert_eq!(e["event"]["outcome"], "failure");
    assert_eq!(e["event"]["reason"], "invalid_credentials");
    assert_eq!(e["http"]["response"]["status_code"], 401);
    assert_eq!(detail(&e, "method"), "kv_userpass");
    assert!(detail(&e, "account").is_null(), "no account on a failure");
    assert!(r.issued().is_empty());
    r.assert_clean(&[&wrong]);
}

#[tokio::test]
async fn an_unknown_user_is_the_same_401() {
    let r = rig().await;
    let mut b = Browser::new();
    let resp = r
        .sign_in(&mut b, "nobody", &crate::test_values::random_secret())
        .await;
    assert_eq!(resp.status, StatusCode::UNAUTHORIZED);
    assert!(resp.body.contains("Invalid password or code."));
    assert_eq!(r.store.count("POST /v1/auth/userpass/login/nobody"), 1);
}

#[tokio::test]
async fn a_password_typed_into_the_username_box_goes_nowhere() {
    let r = rig().await;
    let mut b = Browser::new();
    // Every one of these is not a username: refused before any upstream call,
    // as a wrong password, and counted.
    let typed = format!("{}/with slash", crate::test_values::random_secret());
    let pw = crate::test_values::random_secret();
    for bad in [typed.as_str(), "..", "a b", &"x".repeat(65)] {
        let resp = r.sign_in(&mut b, bad, &pw).await;
        assert_eq!(resp.status, StatusCode::UNAUTHORIZED, "{bad:?}");
        assert!(resp.body.contains("Invalid password or code."));
        assert!(!resp.body.contains(bad), "the username is not echoed");
        let e = r.h.last_login_event();
        assert_eq!(e["event"]["reason"], "invalid_credentials");
        assert!(detail(&e, "account").is_null());
    }
    assert_eq!(r.store.count("auth/userpass"), 0);
    r.assert_clean(&[&typed, &pw]);
    // Five failures lock the address, before anything is asked of the store.
    let resp = r.sign_in(&mut b, "x y", &pw).await;
    assert_eq!(resp.status, StatusCode::UNAUTHORIZED);
    let resp = r.sign_in(&mut b, "x y", &pw).await;
    assert_eq!(resp.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        r.h.last_login_event()["event"]["reason"],
        "login_locked_out"
    );
    assert_eq!(detail(&r.h.last_login_event(), "method"), "kv_userpass");
}

#[tokio::test]
async fn empty_fields_are_a_400_and_not_counted() {
    let r = rig().await;
    let mut b = Browser::new();
    let pw = crate::test_values::random_secret();
    let empty = String::new();
    for (u, p) in [
        ("", pw.as_str()),
        ("admin", empty.as_str()),
        ("", empty.as_str()),
    ] {
        let resp = r.sign_in(&mut b, u, p).await;
        assert_eq!(resp.status, StatusCode::BAD_REQUEST, "{u:?} {p:?}");
        assert!(resp.body.contains("Enter the username and the password."));
    }
    assert!(r.store.log().iter().all(|l| !l.contains("userpass")));
    // Not failures: the next real attempt is not locked out.
    let resp = r.sign_in(&mut b, &r.admin, &r.admin_pw).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    assert_eq!(resp.location(), "/ui/login/2fa");
}

#[tokio::test]
async fn the_post_order_is_origin_then_csrf_then_form() {
    let r = rig().await;
    let mut b = Browser::new();
    let page = b.get(&r.h, "/ui/login").await;
    let csrf = page.csrf();
    let fields = [
        ("csrf", csrf.as_str()),
        ("username", "admin"),
        ("password", r.admin_pw.as_str()),
    ];
    // No same-origin proof, or another origin: refused, nothing sent.
    let resp = b.post_with(&r.h, "/ui/login", &fields, &[]).await;
    assert_eq!(resp.status, StatusCode::FORBIDDEN);
    let resp = b
        .post_with(
            &r.h,
            "/ui/login",
            &fields,
            &[("sec-fetch-site", "cross-site")],
        )
        .await;
    assert_eq!(resp.status, StatusCode::FORBIDDEN);
    // A wrong or missing CSRF token.
    let resp = b
        .post(
            &r.h,
            "/ui/login",
            &[("csrf", "nope"), ("username", "admin"), ("password", "x")],
        )
        .await;
    assert_eq!(resp.status, StatusCode::FORBIDDEN);
    // A field the form does not have.
    let resp = b
        .post(
            &r.h,
            "/ui/login",
            &[
                ("csrf", &csrf),
                ("username", "admin"),
                ("password", "x"),
                ("extra", "1"),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::BAD_REQUEST);
    assert!(r.store.log().iter().all(|l| !l.contains("userpass")));
    assert!(b.cookie("__Host-fw_session").is_none());
}

#[tokio::test]
async fn a_wrong_code_is_refused_and_three_end_the_pending_login() {
    let r = rig().await;
    let mut b = Browser::new();
    let step1 = r.sign_in(&mut b, &r.admin, &r.admin_pw).await;
    assert_eq!(step1.location(), "/ui/login/2fa");
    let real = r.code();
    let wrong = if real == "000000" { "111111" } else { "000000" };

    for attempt in 1..=2 {
        let resp = r.code_step(&mut b, wrong).await;
        assert_eq!(resp.status, StatusCode::UNAUTHORIZED, "attempt {attempt}");
        assert!(resp.body.contains("Invalid password or code."));
        let e = r.h.last_login_event();
        assert_eq!(e["event"]["reason"], "two_factor_failed");
        assert_eq!(detail(&e, "method"), "kv_userpass");
        assert_eq!(detail(&e, "provider"), "authenticator");
        assert!(detail(&e, "account").is_null());
    }
    // The third wrong code ends the pending login.
    let resp = r.code_step(&mut b, wrong).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    assert_eq!(resp.location(), "/ui/login?m=failed");
    assert!(b.cookie("__Host-fw_pending").is_none());
    // Even the right code finds nothing to complete.
    let page = b.get(&r.h, "/ui/login/2fa").await;
    assert_eq!(page.status, StatusCode::SEE_OTHER);
    assert_eq!(page.location(), "/ui/login?m=expired");
    assert_eq!(r.store.with(|s| s.validations.len()), 3);
    assert_eq!(r.h.ui.live_sessions(), 0);
    // Nothing was issued, so nothing is left to revoke.
    assert!(r.issued().is_empty());
    r.assert_clean(&[wrong]);
}

#[tokio::test]
async fn a_code_of_the_wrong_shape_is_not_sent() {
    let r = rig().await;
    let mut b = Browser::new();
    r.sign_in(&mut b, &r.admin, &r.admin_pw).await;
    for bad in ["", "12345", "abcdef", "123456789", "12 34"] {
        let resp = r.code_step(&mut b, bad).await;
        assert_eq!(resp.status, StatusCode::BAD_REQUEST, "{bad:?}");
    }
    assert!(r.store.with(|s| s.validations.is_empty()));
    // And a code with spaces in it, as an app shows it, is normalised.
    let code = r.code();
    let spaced = format!("{} {}", &code[..3], &code[3..]);
    let resp = r.code_step(&mut b, &spaced).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    assert_eq!(resp.location(), "/ui/");
}

#[tokio::test]
async fn an_account_that_may_not_administer_is_refused_and_its_token_revoked() {
    let r = rig().await;
    let mut b = Browser::new();
    let step1 = r.sign_in(&mut b, &r.reader, &r.reader_pw).await;
    assert_eq!(step1.location(), "/ui/login/2fa");
    let resp = r.code_step(&mut b, &r.code()).await;
    assert_eq!(resp.status, StatusCode::FORBIDDEN);
    assert!(resp
        .body
        .contains("This account may not administer Ferrowarden"));
    assert!(b.cookie("__Host-fw_session").is_none());
    assert!(b.cookie("__Host-fw_pending").is_none());
    assert_eq!(r.h.ui.live_sessions(), 0);
    let e = r.h.last_login_event();
    assert_eq!(e["event"]["outcome"], "failure");
    assert_eq!(e["event"]["reason"], "not_authorized");
    assert_eq!(e["http"]["response"]["status_code"], 403);
    assert_eq!(detail(&e, "method"), "kv_userpass");
    assert_eq!(detail(&e, "account"), "reader");
    r.assert_all_revoked();
    assert_eq!(r.issued().len(), 1);
    r.assert_clean(&[]);
}

#[tokio::test]
async fn a_refused_account_counts_toward_the_lockout() {
    let r = rig_with(false, |_| {}).await;
    // `nomfa` may administer; make `reader` the one without MFA that may not.
    r.store.with(|s| {
        s.users.get_mut("reader").unwrap().mfa = false;
    });
    let mut b = Browser::new();
    for _ in 0..5 {
        let resp = r.sign_in(&mut b, &r.reader, &r.reader_pw).await;
        assert_eq!(resp.status, StatusCode::FORBIDDEN);
    }
    let resp = r.sign_in(&mut b, &r.reader, &r.reader_pw).await;
    assert_eq!(resp.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(r.store.count("POST /v1/auth/userpass/login/reader"), 5);
    r.assert_all_revoked();
}

#[tokio::test]
async fn a_sign_in_without_mfa_is_refused_when_mfa_is_required() {
    let r = rig().await;
    let mut b = Browser::new();
    let resp = r.sign_in(&mut b, &r.nomfa, &r.nomfa_pw).await;
    assert_eq!(resp.status, StatusCode::FORBIDDEN);
    assert!(resp.body.contains("second factor"));
    assert!(b.cookie("__Host-fw_session").is_none());
    assert_eq!(r.h.ui.live_sessions(), 0);
    let e = r.h.last_login_event();
    assert_eq!(e["event"]["outcome"], "failure");
    assert_eq!(e["event"]["reason"], "second_factor_missing");
    assert_eq!(detail(&e, "method"), "kv_userpass");
    assert!(detail(&e, "account").is_null());
    // The token the store issued was revoked at once, and never asked about.
    r.assert_all_revoked();
    assert_eq!(r.issued().len(), 1);
    assert_eq!(r.store.count("sys/capabilities-self"), 0);
    r.assert_clean(&[]);
}

#[tokio::test]
async fn without_the_mfa_requirement_the_password_alone_signs_in() {
    let r = rig_with(false, |_| {}).await;
    let mut b = Browser::new();
    let resp = r.sign_in(&mut b, &r.nomfa, &r.nomfa_pw).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    assert_eq!(resp.location(), "/ui/");
    let e = r.h.last_login_event();
    assert_eq!(e["event"]["outcome"], "success");
    assert_eq!(detail(&e, "account"), "nomfa");
    assert!(detail(&e, "provider").is_null());
    assert_eq!(b.get(&r.h, "/ui/").await.status, StatusCode::OK);
    r.assert_all_revoked();
    r.assert_clean(&[]);
}

#[tokio::test]
async fn a_login_mfa_the_ui_cannot_complete_is_refused_at_the_password_step() {
    let r = rig_with(true, |s| {
        s.mfa_constraints = Some(json!({"e1": {"any": [{"type": "duo", "id": "d1"}]},
            "e2": {"any": [{"type": "totp", "id": MFA_METHOD}]}}));
    })
    .await;
    let mut b = Browser::new();
    let resp = r.sign_in(&mut b, &r.admin, &r.admin_pw).await;
    assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(resp.body.contains("second factor"));
    assert!(b.cookie("__Host-fw_pending").is_none());
    let e = r.h.last_login_event();
    assert_eq!(e["event"]["reason"], "two_factor_required");
    assert_eq!(e["event"]["outcome"], "failure");
}

#[tokio::test]
async fn a_rate_limited_or_failing_store_is_not_a_wrong_password() {
    let r = rig().await;
    r.store.with(|s| {
        s.overrides.push(Override {
            prefix: "auth/userpass/login/".to_string(),
            status: 429,
            body: "{}".to_string(),
            location: None,
        });
    });
    let mut b = Browser::new();
    for _ in 0..7 {
        let resp = r.sign_in(&mut b, &r.admin, &r.admin_pw).await;
        assert_eq!(resp.status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            r.h.last_login_event()["event"]["reason"],
            "upstream_rate_limited"
        );
    }
    // Not counted: seven refusals later, the address is not locked out.
    r.store.with(|s| s.overrides.clear());
    let resp = r.sign_in(&mut b, &r.admin, &r.admin_pw).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    assert_eq!(resp.location(), "/ui/login/2fa");

    r.store.with(|s| s.down = true);
    let resp = r.sign_in(&mut Browser::new(), &r.admin, &r.admin_pw).await;
    assert_eq!(resp.status, StatusCode::BAD_GATEWAY);
    assert!(resp.body.contains("KV store"));
    let e = r.h.last_login_event();
    assert_eq!(e["event"]["reason"], "upstream_error");
    assert_eq!(detail(&e, "method"), "kv_userpass");
}

#[tokio::test]
async fn a_failing_store_at_the_code_step_gives_the_attempt_back() {
    let r = rig().await;
    let mut b = Browser::new();
    r.sign_in(&mut b, &r.admin, &r.admin_pw).await;
    r.store.with(|s| {
        s.overrides.push(Override {
            prefix: "sys/mfa/validate".to_string(),
            status: 500,
            body: "{}".to_string(),
            location: None,
        });
    });
    // Five refusals later the attempts are not used up: the login is still
    // pending and the right code still completes it.
    for _ in 0..5 {
        let resp = r.code_step(&mut b, &r.code()).await;
        assert_eq!(resp.status, StatusCode::BAD_GATEWAY);
        assert!(resp.body.contains("name=\"code\""), "the code page again");
    }
    r.store.with(|s| s.overrides.clear());
    let resp = r.code_step(&mut b, &r.code()).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    assert_eq!(resp.location(), "/ui/");
}

#[tokio::test]
async fn a_revoke_that_fails_does_not_stop_a_sign_in_that_succeeded() {
    let r = rig().await;
    r.store.with(|s| s.revoke_fails = true);
    let mut b = Browser::new();
    r.sign_in(&mut b, &r.admin, &r.admin_pw).await;
    let resp = r.code_step(&mut b, &r.code()).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    assert_eq!(resp.location(), "/ui/");
    assert!(r.h.logs.text().contains("did not revoke the token"));
    r.assert_clean(&[]);
}

#[tokio::test]
async fn the_gate_refuses_a_second_submission_while_one_is_being_checked() {
    let r = rig().await;
    let _held = r.h.ui.login_gate.clone().try_acquire_owned().unwrap();
    let mut b = Browser::new();
    let resp = r.sign_in(&mut b, &r.admin, &r.admin_pw).await;
    assert_eq!(resp.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(r.store.log().iter().all(|l| !l.contains("userpass")));
    assert_eq!(
        r.h.last_login_event()["event"]["reason"],
        "login_locked_out"
    );
}

#[tokio::test]
async fn a_password_only_sign_in_leaves_the_pending_login_of_another_browser_alone() {
    let r = rig_with(false, |_| {}).await;
    // Browser one waits at the code step.
    let mut waiting = Browser::new();
    let step1 = r.sign_in(&mut waiting, &r.admin, &r.admin_pw).await;
    assert_eq!(step1.location(), "/ui/login/2fa");
    // Browser two signs in with a password alone.
    let mut other = Browser::new();
    let resp = r.sign_in(&mut other, &r.nomfa, &r.nomfa_pw).await;
    assert_eq!(resp.location(), "/ui/", "{}", resp.body);
    assert!(!crate::ui::lock(&r.h.ui.pending).is_empty());
    // Browser one still gets its session.
    let resp = r.code_step(&mut waiting, &r.code()).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    assert_eq!(resp.location(), "/ui/");
}

#[tokio::test]
async fn a_code_that_is_being_checked_refuses_a_second_submission_and_keeps_the_login() {
    let r = rig().await;
    let mut b = Browser::new();
    let step1 = r.sign_in(&mut b, &r.admin, &r.admin_pw).await;
    assert_eq!(step1.location(), "/ui/login/2fa");
    // Two wrong codes are spent; a check of the third is running.
    for _ in 0..2 {
        let resp = r.code_step(&mut b, "000000").await;
        assert_eq!(resp.status, StatusCode::UNAUTHORIZED, "{}", resp.body);
    }
    let id = b.cookie("__Host-fw_pending").unwrap().to_string();
    crate::ui::lock(&r.h.ui.pending)
        .begin_kv_code_attempt(&id, "127.0.0.1".parse().unwrap(), r.h.ui.now())
        .unwrap();
    // A duplicate while it runs: refused as busy, not as a wrong code.
    let resp = r.code_step(&mut b, "000000").await;
    assert_eq!(resp.status, StatusCode::TOO_MANY_REQUESTS, "{}", resp.body);
    assert!(resp.body.contains("already being checked"));
    assert!(!crate::ui::lock(&r.h.ui.pending).is_empty());
    // The first check ends without a verdict (its attempt is given back):
    // the login can still be completed, and is.
    crate::ui::lock(&r.h.ui.pending).refund_code_attempt(&id);
    let resp = r.code_step(&mut b, &r.code()).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    assert_eq!(resp.location(), "/ui/", "{}", resp.body);
}

// ── Sessions ──────────────────────────────────────────────────────────────────

#[tokio::test]
async fn sign_out_ends_the_session_and_needs_no_token() {
    let r = rig().await;
    let mut b = r.signed_in().await;
    let before = r.revoked().len();
    let csrf = b.get(&r.h, "/ui/").await.csrf();
    let out = b.post(&r.h, "/ui/logout", &[("csrf", &csrf)]).await;
    assert_eq!(out.status, StatusCode::SEE_OTHER);
    assert_eq!(out.location(), "/ui/login?m=logged_out");
    assert_eq!(b.get(&r.h, "/ui/").await.status, StatusCode::SEE_OTHER);
    // Nothing was held, so nothing is revoked on the way out.
    assert_eq!(r.revoked().len(), before);
}

#[tokio::test]
async fn a_stale_sign_in_goes_back_through_the_form_of_its_own_method() {
    let r = rig().await;
    let mut b = r.signed_in().await;
    // Fresh: the sensitive page opens.
    assert_eq!(b.get(&r.h, "/ui/keys/new").await.status, StatusCode::OK);

    // Past the sudo window: the sign-in form again, with the way back.
    r.h.ui.advance(Duration::from_secs(11 * 60));
    let resp = b.get(&r.h, "/ui/keys/new").await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    assert_eq!(resp.location(), "/ui/login?m=sudo&next=/ui/keys/new");
    let form = b.get(&r.h, resp.location()).await;
    assert_eq!(form.status, StatusCode::OK);
    assert!(form.body.contains("name=\"username\""));
    assert!(form.body.contains("Sign in again to continue."));
    assert!(form.body.contains("name=\"next\" value=\"/ui/keys/new\""));

    // Signing in again (MFA included) lands on the page it wanted.
    let csrf = form.csrf();
    let step1 = b
        .post(
            &r.h,
            "/ui/login",
            &[
                ("csrf", &csrf),
                ("username", &r.admin),
                ("password", &r.admin_pw),
                ("next", "/ui/keys/new"),
            ],
        )
        .await;
    assert_eq!(step1.location(), "/ui/login/2fa");
    let done = r.code_step(&mut b, &r.code()).await;
    assert_eq!(done.status, StatusCode::SEE_OTHER);
    assert_eq!(done.location(), "/ui/keys/new");
    assert_eq!(b.get(&r.h, "/ui/keys/new").await.status, StatusCode::OK);
    r.assert_all_revoked();
}

#[test]
fn each_method_has_its_own_sign_in_page_and_name() {
    assert_eq!(Method::Vaultwarden.login_path(), "/ui/login");
    assert_eq!(Method::KvUserpass.login_path(), "/ui/login");
    assert_eq!(Method::Local.login_path(), "/ui/login/local");
    assert_eq!(Method::Vaultwarden.name(), "vaultwarden");
    assert_eq!(Method::KvUserpass.name(), "kv_userpass");
    assert_eq!(Method::Local.name(), "local");
}

#[tokio::test]
async fn an_approval_is_decided_by_the_signed_in_account() {
    let r = rig().await;
    let mut b = r.signed_in().await;
    // The list and the approver recorded come from the session, not the
    // vault account's email (the KV backend has none).
    let list = b.get(&r.h, "/ui/approvals").await;
    assert_eq!(list.status, StatusCode::OK, "{}", list.body);
    let page = b.get(&r.h, "/ui/approvers").await;
    assert_eq!(page.status, StatusCode::OK);
    // The recorded actor names the sign-in method; the plain name is for the nav.
    let id = b.cookie("__Host-fw_session").unwrap().to_string();
    let view = match crate::ui::lock(&r.h.ui.sessions).lookup(&id, r.h.ui.now()) {
        crate::ui::session::Lookup::Valid(v) => v,
        _ => panic!("a live session"),
    };
    assert_eq!(r.h.ui.session_account(&view).await, r.admin);
    assert_eq!(
        r.h.ui.session_actor_or(&view, "ui").await,
        format!("{} (kv)", r.admin)
    );
}

#[tokio::test]
async fn the_vaultwarden_sign_in_still_says_who_it_was() {
    // The native path: `details.method` is `vaultwarden`, and no account.
    let h = harness(Opts::default()).await;
    let mut b = Browser::new();
    let resp = b.sign_in(&h, password()).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    assert_eq!(resp.location(), "/ui/");
    let e = h.last_login_event();
    assert_eq!(detail(&e, "method"), "vaultwarden");
    assert!(detail(&e, "account").is_null());
}

#[tokio::test]
async fn a_forged_second_factor_post_does_not_start_a_session() {
    let r = rig().await;
    let mut b = Browser::new();
    let resp = b
        .post(
            &r.h,
            "/ui/login/2fa",
            &[("csrf", "x"), ("action", "verify"), ("code", "123456")],
        )
        .await;
    assert_ne!(resp.status, StatusCode::OK);
    assert_eq!(r.h.ui.live_sessions(), 0);
    assert!(b.cookies.iter().all(|(n, _)| !n.contains("session")));
    assert!(r.store.with(|s| s.validations.is_empty()));
}
