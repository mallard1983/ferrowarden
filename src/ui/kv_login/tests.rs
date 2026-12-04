use serde_json::{json, Value};

use super::*;
use crate::config::{KvConfig, UiConfig};
use crate::vault::kv::tests::mock::{Mock, MFA_METHOD};

// ── The username ──────────────────────────────────────────────────────────────

#[test]
fn a_username_is_one_to_sixty_four_safe_characters() {
    for ok in [
        "a",
        "fw-ui-admin",
        "first.last@example.test",
        "A_b-1.2",
        &"x".repeat(64),
    ] {
        assert!(valid_username(ok), "{ok}");
    }
    for bad in [
        "",
        &"x".repeat(65),
        "has space",
        "slash/in",
        "back\\slash",
        "percent%2e",
        "question?",
        "hash#",
        "colon:",
        "tab\t",
        "new\nline",
        "ünïcode",
        "semi;colon",
        // A path segment a URL would resolve.
        ".",
        "..",
    ] {
        assert!(!valid_username(bad), "{bad:?}");
    }
}

// ── Response classes ──────────────────────────────────────────────────────────

fn token_body(token: &str) -> Vec<u8> {
    json!({"auth": {"client_token": token, "policies": ["default"]}})
        .to_string()
        .into_bytes()
}

fn mfa_body(constraints: Value) -> Vec<u8> {
    json!({"auth": {"client_token": "", "mfa_requirement": {
        "mfa_request_id": "request-id", "mfa_constraints": constraints}}})
    .to_string()
    .into_bytes()
}

fn totp(id: &str) -> Value {
    json!({"type": "totp", "id": id, "uses_passcode": true})
}

fn other(kind: &str, id: &str) -> Value {
    json!({"type": kind, "id": id, "uses_passcode": false})
}

#[test]
fn each_status_is_one_class() {
    let secret = crate::test_values::random_secret();
    match classify_login(200, &token_body(&secret)) {
        Ok(Login::Token(t)) => assert_eq!(t.as_str(), secret),
        _ => panic!("a token"),
    }
    for status in [400, 403] {
        assert_eq!(
            classify_login(status, b"{\"errors\":[\"nope\"]}").err(),
            Some(KvError::InvalidCredentials),
            "{status}"
        );
    }
    assert_eq!(classify_login(429, b"").err(), Some(KvError::RateLimited));
    for status in [401, 404, 500, 502, 503, 301, 204] {
        assert_eq!(
            classify_login(status, b"").err(),
            Some(KvError::Upstream),
            "{status}"
        );
    }
}

#[test]
fn a_200_that_is_not_the_documented_shape_is_an_upstream_error() {
    for body in [
        &b""[..],
        b"not json",
        b"[]",
        b"{}",
        b"{\"auth\":null}",
        b"{\"auth\":[]}",
        b"{\"auth\":{}}",
        b"{\"auth\":{\"client_token\":\"\"}}",
        b"{\"auth\":{\"client_token\":null}}",
        b"{\"auth\":{\"mfa_requirement\":[]}}",
        b"{\"auth\":{\"mfa_requirement\":{\"mfa_request_id\":\"\"}}}",
    ] {
        assert_eq!(
            classify_login(200, body).err(),
            Some(KvError::Upstream),
            "{}",
            String::from_utf8_lossy(body)
        );
    }
}

#[test]
fn one_totp_method_is_what_the_ui_completes() {
    let ok = |constraints: Value| match classify_login(200, &mfa_body(constraints)) {
        Ok(Login::Mfa(c)) => {
            assert_eq!(c.request_id.as_str(), "request-id");
            Some(c.method_id)
        }
        Ok(Login::NoSupportedFactor) => None,
        _ => panic!("an MFA answer"),
    };
    // One enforcement, one TOTP method.
    assert_eq!(
        ok(json!({"e1": {"any": [totp("m1")]}})).as_deref(),
        Some("m1")
    );
    // Two enforcements, even on the same method: the store checks the code once
    // per enforcement and rejects the second check as a replay.
    assert_eq!(
        ok(json!({"e1": {"any": [totp("m1")]}, "e2": {"any": [totp("m1")]}})),
        None
    );
    // A TOTP method beside others that the UI cannot do: the TOTP one.
    assert_eq!(
        ok(json!({"e1": {"any": [other("duo", "d1"), totp("m1"), other("okta", "o1")]}}))
            .as_deref(),
        Some("m1")
    );
    // Two enforcements that need different methods: no one code satisfies both.
    assert_eq!(
        ok(json!({"e1": {"any": [totp("m1")]}, "e2": {"any": [totp("m2")]}})),
        None
    );
    // Two TOTP methods in one enforcement: which one is not for us to guess.
    assert_eq!(ok(json!({"e1": {"any": [totp("m1"), totp("m2")]}})), None);
    // Only methods the UI cannot complete.
    assert_eq!(
        ok(json!({"e1": {"any": [other("duo", "d1"), other("pingid", "p1")]}})),
        None
    );
    // One enforcement the UI can complete, one it cannot.
    assert_eq!(
        ok(json!({"e1": {"any": [totp("m1")]}, "e2": {"any": [other("duo", "d1")]}})),
        None
    );
    // Nothing is asked of us, and nothing is a method.
    assert_eq!(ok(json!({})), None);
    assert_eq!(ok(json!({"e1": {"any": []}})), None);
    assert_eq!(ok(json!({"e1": {"any": [totp("")]}})), None);
}

// ── The client, against the mock store ────────────────────────────────────────

struct Rig {
    mock: Mock,
    kv: KvLogin,
}

async fn rig_with(namespace: &str) -> Rig {
    let mock = Mock::start().await;
    let config = KvConfig {
        address: mock.address(),
        ca_file: crate::vault::kv::tests::mock::CA_FILE.to_string(),
        prefix: "agents/".to_string(),
        namespace: namespace.to_string(),
        ..Default::default()
    };
    let kv = KvLogin::new(
        &config,
        &UiConfig::default(),
        crate::tls::Profile::Compatible,
    )
    .unwrap();
    Rig { mock, kv }
}

async fn rig() -> Rig {
    rig_with("").await
}

#[tokio::test]
async fn a_login_without_mfa_gives_a_token_and_sends_none() {
    let r = rig().await;
    let pw = r.mock.with(|s| s.add_user("admin", false, true));
    let Ok(Login::Token(token)) = r.kv.login("admin", &pw).await else {
        panic!("a token");
    };
    assert!(!token.is_empty());
    assert_eq!(r.mock.log(), ["POST /v1/auth/userpass/login/admin"]);
    // No X-Vault-Token on the login, and every request was marked.
    r.mock.with(|s| {
        assert!(s.with_token.is_empty());
        assert!(s.all_marked);
    });
}

#[tokio::test]
async fn a_wrong_password_and_an_unknown_user_look_the_same() {
    let r = rig().await;
    r.mock.with(|s| s.add_user("admin", false, true));
    let wrong = crate::test_values::random_secret();
    for (user, pw) in [("admin", wrong.as_str()), ("nobody", wrong.as_str())] {
        assert_eq!(
            r.kv.login(user, pw).await.err(),
            Some(KvError::InvalidCredentials),
            "{user}"
        );
    }
}

#[tokio::test]
async fn a_username_is_a_path_segment_of_its_own() {
    let r = rig().await;
    // `@` and `.` stay valid; nothing can add a segment or a query.
    r.mock.with(|s| s.add_user("a.b@c", false, true));
    let pw = r.mock.with(|s| s.users["a.b@c"].password.clone());
    assert!(r.kv.login("a.b@c", &pw).await.is_ok());
    assert_eq!(r.mock.log(), ["POST /v1/auth/userpass/login/a.b%40c"]);
}

#[tokio::test]
async fn the_login_mount_is_configurable() {
    let mock = Mock::start().await;
    let config = KvConfig {
        address: mock.address(),
        ca_file: crate::vault::kv::tests::mock::CA_FILE.to_string(),
        ..Default::default()
    };
    let ui = UiConfig {
        kv_login_mount: "/corp/people/".to_string(),
        ..Default::default()
    };
    let kv = KvLogin::new(&config, &ui, crate::tls::Profile::Compatible).unwrap();
    let _ = kv
        .login("admin", &crate::test_values::random_secret())
        .await;
    assert_eq!(mock.log(), ["POST /v1/auth/corp/people/login/admin"]);
}

#[tokio::test]
async fn the_namespace_header_goes_with_the_calls() {
    let r = rig_with("team-a").await;
    let pw = r.mock.with(|s| s.add_user("admin", false, true));
    let _ = r.kv.login("admin", &pw).await;
    assert_eq!(
        r.mock.with(|s| s.namespaces.clone()),
        [Some("team-a".to_string())]
    );
}

#[tokio::test]
async fn a_login_with_mfa_asks_for_the_code_then_gives_the_token() {
    let r = rig().await;
    let pw = r.mock.with(|s| s.add_user("admin", true, true));
    let code = r.mock.with(|s| s.mfa_code.clone());
    let Ok(Login::Mfa(challenge)) = r.kv.login("admin", &pw).await else {
        panic!("an MFA challenge");
    };
    assert_eq!(challenge.method_id, MFA_METHOD);

    // A wrong code is refused; the right one gives a token.
    let wrong = if code == "000000" { "111111" } else { "000000" };
    assert_eq!(
        r.kv.validate(&challenge.request_id, &challenge.method_id, wrong)
            .await
            .err(),
        Some(KvError::InvalidCredentials)
    );
    let token =
        r.kv.validate(&challenge.request_id, &challenge.method_id, &code)
            .await
            .unwrap();
    assert!(!token.is_empty());
    // The payload names the method and holds the code; no token went along.
    r.mock.with(|s| {
        assert_eq!(s.validations.len(), 2);
        assert_eq!(s.validations[1], json!({ MFA_METHOD: [code] }));
        assert!(s.with_token.is_empty());
    });
    // The request id is used up.
    assert_eq!(
        r.kv.validate(&challenge.request_id, &challenge.method_id, &code)
            .await
            .err(),
        Some(KvError::InvalidCredentials)
    );
}

#[tokio::test]
async fn a_login_that_needs_a_factor_the_ui_cannot_do_says_so() {
    let r = rig().await;
    let pw = r.mock.with(|s| {
        s.mfa_constraints = Some(json!({"e1": {"any": [other("duo", "d1")]}}));
        s.add_user("admin", true, true)
    });
    assert!(matches!(
        r.kv.login("admin", &pw).await,
        Ok(Login::NoSupportedFactor)
    ));
}

#[tokio::test]
async fn the_sentinel_decides_who_may_administer() {
    let r = rig().await;
    let admin_pw = r.mock.with(|s| s.add_user("admin", false, true));
    let reader_pw = r.mock.with(|s| s.add_user("reader", false, false));
    let Ok(Login::Token(admin)) = r.kv.login("admin", &admin_pw).await else {
        panic!("a token");
    };
    let Ok(Login::Token(reader)) = r.kv.login("reader", &reader_pw).await else {
        panic!("a token");
    };
    assert_eq!(r.kv.authorized(&admin).await, Ok(true));
    assert_eq!(r.kv.authorized(&reader).await, Ok(false));
    // The question is about the sentinel under the KV mount and prefix, asked
    // with the user's token.
    r.mock.with(|s| {
        assert!(s
            .with_token
            .iter()
            .all(|l| l == "POST /v1/sys/capabilities-self"));
    });
    // A token the store does not know cannot ask: not authorized.
    assert_eq!(r.kv.authorized("not-a-token").await, Ok(false));
}

#[tokio::test]
async fn the_sentinel_path_is_under_the_mount_and_the_prefix() {
    let r = rig().await;
    assert_eq!(r.kv.sentinel, "secret/data/agents/.ferrowarden-admin");
    let mock = Mock::start().await;
    let config = KvConfig {
        address: mock.address(),
        ca_file: crate::vault::kv::tests::mock::CA_FILE.to_string(),
        mount: "kv2".to_string(),
        ..Default::default()
    };
    let kv = KvLogin::new(
        &config,
        &UiConfig::default(),
        crate::tls::Profile::Compatible,
    )
    .unwrap();
    assert_eq!(kv.sentinel, "kv2/data/.ferrowarden-admin");
}

#[tokio::test]
async fn a_token_is_revoked_with_its_own_call() {
    let r = rig().await;
    let pw = r.mock.with(|s| s.add_user("admin", false, true));
    let Ok(Login::Token(token)) = r.kv.login("admin", &pw).await else {
        panic!("a token");
    };
    assert!(r.kv.revoke(&token).await);
    assert_eq!(r.mock.with(|s| s.revoked.clone()), vec![token.to_string()]);
    // Gone: the store no longer knows it.
    assert_eq!(r.kv.authorized(&token).await, Ok(false));
    assert!(!r.kv.revoke(&token).await);
    // A refused revocation is reported.
    let Ok(Login::Token(second)) = r.kv.login("admin", &pw).await else {
        panic!("a token");
    };
    r.mock.with(|s| s.revoke_fails = true);
    assert!(!r.kv.revoke(&second).await);
}

#[tokio::test]
async fn rate_limiting_and_failures_are_their_own_classes() {
    let r = rig().await;
    r.mock.with(|s| {
        s.overrides.push(crate::vault::kv::tests::mock::Override {
            prefix: "auth/userpass/login/limited".to_string(),
            status: 429,
            body: "{}".to_string(),
            location: None,
        });
    });
    assert_eq!(
        r.kv.login("limited", &crate::test_values::random_secret())
            .await
            .err(),
        Some(KvError::RateLimited)
    );
    r.mock.with(|s| s.down = true);
    assert_eq!(
        r.kv.login("admin", &crate::test_values::random_secret())
            .await
            .err(),
        Some(KvError::Upstream)
    );
    assert_eq!(
        r.kv.validate("id", "m", "123456").await.err(),
        Some(KvError::Upstream)
    );
}

#[tokio::test]
async fn a_redirect_is_not_followed() {
    let r = rig().await;
    // A reachable target (same CA): if the client followed, it would arrive.
    let target = Mock::start().await;
    let location = format!("{}/v1/auth/userpass/login/admin", target.address());
    r.mock.with(|s| {
        s.overrides.push(crate::vault::kv::tests::mock::Override {
            prefix: "auth/userpass/login/".to_string(),
            status: 307,
            body: String::new(),
            location: Some(location),
        });
    });
    assert_eq!(
        r.kv.login("admin", &crate::test_values::random_secret())
            .await
            .err(),
        Some(KvError::Upstream)
    );
    assert!(
        target.log().is_empty(),
        "the redirect target got a request: {:?}",
        target.log()
    );
}

#[tokio::test]
async fn a_server_with_another_ca_is_refused() {
    let mock = Mock::start().await;
    let config = KvConfig {
        address: mock.address(),
        ca_file: crate::vault::kv::tests::mock::OTHER_CA_FILE.to_string(),
        ..Default::default()
    };
    let kv = KvLogin::new(
        &config,
        &UiConfig::default(),
        crate::tls::Profile::Compatible,
    )
    .unwrap();
    assert_eq!(
        kv.login("admin", &crate::test_values::random_secret())
            .await
            .err(),
        Some(KvError::Upstream)
    );
    assert!(
        mock.log().is_empty(),
        "no request got through the handshake"
    );
}

fn answer(r: &Rig, prefix: &str, status: u16, body: Value) {
    r.mock.with(|s| {
        s.overrides.push(crate::vault::kv::tests::mock::Override {
            prefix: prefix.to_string(),
            status,
            body: body.to_string(),
            location: None,
        });
    });
}

#[tokio::test]
async fn an_mfa_validation_that_asks_again_or_gives_no_token_is_not_a_sign_in() {
    let r = rig().await;
    // The store asks for the second factor again.
    answer(
        &r,
        "sys/mfa/validate",
        200,
        json!({"auth": {"client_token": "", "policies": null,
            "mfa_requirement": {"mfa_request_id": "again",
                "mfa_constraints": {"e": {"any": [totp("m1")]}}}}}),
    );
    assert_eq!(
        r.kv.validate("id", "m1", "123456").await.err(),
        Some(KvError::InvalidCredentials)
    );
    // A requirement the UI cannot complete.
    r.mock.with(|s| s.overrides.clear());
    answer(
        &r,
        "sys/mfa/validate",
        200,
        json!({"auth": {"client_token": "", "policies": null,
            "mfa_requirement": {"mfa_request_id": "again",
                "mfa_constraints": {"e": {"any": [other("duo", "d1")]}}}}}),
    );
    assert_eq!(
        r.kv.validate("id", "m1", "123456").await.err(),
        Some(KvError::InvalidCredentials)
    );
}

#[tokio::test]
async fn the_sentinel_question_fails_closed_when_the_store_limits_or_is_down() {
    let r = rig().await;
    answer(&r, "sys/capabilities-self", 429, json!({}));
    assert_eq!(r.kv.authorized("a-token").await, Err(KvError::RateLimited));
    r.mock.with(|s| s.overrides.clear());
    answer(&r, "sys/capabilities-self", 503, json!({}));
    assert_eq!(r.kv.authorized("a-token").await, Err(KvError::Upstream));
}
