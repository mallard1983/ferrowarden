//! Branches of the sign-in and admin handlers that the other UI tests left
//! unrun (issue #102): the access-control and CSRF decisions among them.

use super::*;

const ABSENT_ID: &str = "00000000-0000-4000-8000-000000000000";

async fn signed_in(h: &Harness) -> Browser {
    let mut b = Browser::new();
    let r = b.sign_in(h, password()).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    b
}

#[tokio::test]
async fn login_notices_are_a_fixed_list_and_unknown_codes_are_not_echoed() {
    let h = harness(Opts::default()).await;
    let mut b = Browser::new();
    let failed = b.get(&h, "/ui/login?m=failed").await;
    assert_eq!(failed.status, StatusCode::OK);
    assert!(failed.body.contains("Invalid password or code."));
    let unknown = b.get(&h, "/ui/login?m=zzz-not-a-code").await;
    assert_eq!(unknown.status, StatusCode::OK);
    assert!(!unknown.body.contains("zzz-not-a-code"));
}

#[tokio::test]
async fn the_second_factor_post_refuses_a_cross_site_request_before_anything_else() {
    let h = harness(Opts {
        two_fa: Some(TwoFa::totp()),
        ..Opts::default()
    })
    .await;
    let mut b = Browser::new();
    start_two_factor(&h, &mut b).await;
    let page = b.get(&h, "/ui/login/2fa").await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    let csrf = page.csrf();
    let calls = h.mock.token_calls();
    let fields = [
        ("csrf", csrf.as_str()),
        ("provider", "totp"),
        ("action", "verify"),
        ("code", "123456"),
    ];
    for headers in [
        vec![("sec-fetch-site", "cross-site")],
        vec![("origin", "https://evil.example")],
        vec![],
    ] {
        let r = b.post_with(&h, "/ui/login/2fa", &fields, &headers).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{headers:?}");
    }
    assert_eq!(h.mock.token_calls(), calls, "nothing reached Vaultwarden");
}

#[tokio::test]
async fn the_second_factor_post_rejects_a_missing_provider_and_an_unknown_action() {
    let h = harness(Opts {
        two_fa: Some(TwoFa::totp()),
        ..Opts::default()
    })
    .await;
    let mut b = Browser::new();
    start_two_factor(&h, &mut b).await;
    let csrf = b.get(&h, "/ui/login/2fa").await.csrf();
    // No provider field at all.
    let r = b
        .post(
            &h,
            "/ui/login/2fa",
            &[("csrf", &csrf), ("action", "verify"), ("code", "123456")],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // An action the form never offers.
    let r = b
        .post(
            &h,
            "/ui/login/2fa",
            &[("csrf", &csrf), ("provider", "totp"), ("action", "bogus")],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // A pending sign-in that has since expired is gone, not an error.
    h.ui.advance(Duration::from_secs(4 * 60));
    let r = b
        .post(
            &h,
            "/ui/login/2fa",
            &[("csrf", &csrf), ("provider", "totp"), ("action", "verify")],
        )
        .await;
    assert!(
        r.status == StatusCode::SEE_OTHER || r.status.is_client_error(),
        "{}",
        r.status
    );
}

#[tokio::test]
async fn logout_with_an_expired_session_sends_the_browser_to_sign_in_again() {
    let h = harness(Opts::default()).await;
    let mut b = signed_in(&h).await;
    let csrf = b.get(&h, "/ui/").await.csrf();
    h.ui.advance(Duration::from_secs(16 * 60));
    let r = b.post(&h, "/ui/logout", &[("csrf", &csrf)]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location(), "/ui/login?m=session");
    assert!(b.cookie("__Host-fw_session").is_none());
}

#[tokio::test]
async fn logout_also_ends_the_pending_sign_in_of_the_same_browser() {
    let h = harness(Opts {
        two_fa: Some(TwoFa::totp()),
        ..Opts::default()
    })
    .await;
    let mut b = Browser::new();
    start_two_factor(&h, &mut b).await;
    let r = b.second_factor(&h, "0", "verify", totp()).await;
    assert_eq!(r.location(), "/ui/");
    let csrf = b.get(&h, "/ui/").await.csrf();

    // A sign-in that stopped at its second factor, whose cookie the signed-in
    // browser also holds (a second tab that started over, say). A signed-in
    // browser is sent away from the login page, so another one starts it.
    let mut other = Browser::new();
    start_two_factor(&h, &mut other).await;
    let pending = other.cookie("__Host-fw_pending").unwrap().to_string();
    b.set_cookie_value("__Host-fw_pending", &pending);
    assert!(!h.ui.pending.lock().unwrap().is_empty());

    let r = b.post(&h, "/ui/logout", &[("csrf", &csrf)]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location(), "/ui/login?m=logged_out");
    assert!(
        h.ui.pending.lock().unwrap().is_empty(),
        "the pending sign-in is gone"
    );
    // Nothing is left to complete: the second-factor page sends it back to
    // the start.
    let page = other.get(&h, "/ui/login/2fa").await;
    assert_eq!(page.status, StatusCode::SEE_OTHER);
    assert!(
        page.location().starts_with("/ui/login"),
        "{}",
        page.location()
    );
}

#[tokio::test]
async fn the_key_draft_pages_need_a_session_and_a_real_key() {
    let h = harness(Opts::default()).await;
    let mut anon = Browser::new();
    for path in [
        "/ui/keys/new/draft/abc".to_string(),
        format!("/ui/keys/{ABSENT_ID}/draft/abc"),
    ] {
        let r = anon.get(&h, &path).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{path}");
        assert_eq!(r.location(), "/ui/login", "{path}");
    }
    let mut b = signed_in(&h).await;
    // An id of the wrong shape and one that names no key are both "not found".
    for path in [
        "/ui/keys/bad_id/draft/abc".to_string(),
        format!("/ui/keys/{ABSENT_ID}/draft/abc"),
        format!("/ui/keys/{ABSENT_ID}"),
        format!("/ui/keys/{ABSENT_ID}/revoke"),
    ] {
        let r = b.get(&h, &path).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{path}");
    }
}

#[tokio::test]
async fn key_posts_for_a_malformed_or_unknown_id_are_not_found() {
    let h = harness(Opts::default()).await;
    let mut b = signed_in(&h).await;
    let csrf = b.get(&h, "/ui/keys").await.csrf();
    for path in [
        "/ui/keys/bad_id".to_string(),
        "/ui/keys/bad_id/revoke".to_string(),
        format!("/ui/keys/{ABSENT_ID}"),
        format!("/ui/keys/{ABSENT_ID}/revoke"),
    ] {
        let r = b.post(&h, &path, &[("csrf", &csrf), ("op", "save")]).await;
        assert!(
            r.status == StatusCode::NOT_FOUND || r.status == StatusCode::BAD_REQUEST,
            "{path}: {}",
            r.status
        );
    }
}
