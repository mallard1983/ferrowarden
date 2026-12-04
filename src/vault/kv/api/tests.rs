use super::*;
use crate::vault::kv::tests::mock::{
    openbao_health, openbao_seal_status, secret, vault_health, vault_seal_status, Mock, Override,
    CA_FILE, OTHER_CA_FILE,
};
use serde_json::json;

async fn api(mock: &Mock) -> Api {
    Api::new(
        &mock.address(),
        CA_FILE,
        None,
        crate::tls::Profile::Compatible,
    )
    .unwrap()
}

fn token(mock: &Mock) -> String {
    mock.with(|s| s.mint(3600, true))
}

fn canned(mock: &Mock, prefix: &str, status: u16, body: &str) {
    mock.with(|s| {
        s.overrides.push(Override {
            prefix: prefix.to_string(),
            status,
            body: body.to_string(),
            location: None,
        })
    });
}

// ── The client ────────────────────────────────────────────────────────────────

#[test]
fn only_an_https_address_builds_a_client() {
    for address in [
        "http://127.0.0.1:8200",
        "http://openbao.internal",
        "ftp://x",
        "openbao",
        "",
    ] {
        assert!(
            Api::new(address, "", None, crate::tls::Profile::Compatible).is_err(),
            "case {address:?} is refused"
        );
    }
    assert!(Api::new(
        "https://openbao.internal:8200/",
        "",
        None,
        crate::tls::Profile::Compatible
    )
    .is_ok());
    assert_eq!(
        Api::new(
            "https://openbao.internal:8200/",
            "",
            None,
            crate::tls::Profile::Compatible
        )
        .unwrap()
        .base(),
        "https://openbao.internal:8200"
    );
}

#[test]
fn the_ca_file_has_to_be_a_usable_pem_bundle() {
    let err = Api::new(
        "https://x",
        "/nonexistent/ca.crt",
        None,
        crate::tls::Profile::Compatible,
    )
    .err()
    .unwrap();
    assert!(err.contains("vault.kv.ca_file"), "{err}");
    let dir = tempfile::tempdir().unwrap();
    let junk = dir.path().join("junk.crt");
    std::fs::write(&junk, "nothing here\n").unwrap();
    let err = Api::new(
        "https://x",
        junk.to_str().unwrap(),
        None,
        crate::tls::Profile::Compatible,
    )
    .err()
    .unwrap();
    assert!(err.contains("vault.kv.ca_file"), "{err}");
    assert!(Api::new("https://x", CA_FILE, None, crate::tls::Profile::Compatible).is_ok());
}

#[test]
fn a_namespace_that_is_not_a_header_value_is_refused() {
    let err = Api::new(
        "https://x",
        "",
        Some("a\nb"),
        crate::tls::Profile::Compatible,
    )
    .err()
    .unwrap();
    assert!(err.contains("vault.kv.namespace"), "{err}");
}

#[tokio::test]
async fn the_configured_ca_is_the_only_trust() {
    let mock = Mock::start().await;
    let ok = api(&mock).await;
    assert!(ok.health().await.is_ok());
    // Another CA does not vouch for the server's certificate.
    let other = Api::new(
        &mock.address(),
        OTHER_CA_FILE,
        None,
        crate::tls::Profile::Compatible,
    )
    .unwrap();
    assert_eq!(other.health().await.unwrap_err(), ApiError::Unavailable);
    // Nor does the public root store when no CA is configured (the test
    // CA is not in it).
    let none = Api::new(&mock.address(), "", None, crate::tls::Profile::Compatible).unwrap();
    assert_eq!(none.health().await.unwrap_err(), ApiError::Unavailable);
}

#[tokio::test]
async fn a_redirect_is_not_followed_and_the_token_goes_nowhere_else() {
    let mock = Mock::start().await;
    let other = Mock::start().await;
    mock.with(|s| {
        s.overrides.push(Override {
            prefix: "secret/data/".to_string(),
            status: 307,
            body: String::new(),
            location: Some(format!("{}/v1/secret/data/x", other.address())),
        })
    });
    let t = token(&mock);
    let err = api(&mock).await.data(&t, "secret", "x").await.unwrap_err();
    assert_eq!(err, ApiError::Unavailable);
    assert!(other.log().is_empty(), "the redirect target was not called");
}

#[tokio::test]
async fn the_namespace_and_the_request_marker_are_sent_on_every_request() {
    let mock = Mock::start().await;
    let a = Api::new(
        &mock.address(),
        CA_FILE,
        Some("team-a"),
        crate::tls::Profile::Compatible,
    )
    .unwrap();
    let t = token(&mock);
    a.health().await.unwrap();
    a.lookup_self(&t).await.unwrap();
    assert_eq!(
        mock.with(|s| s.namespaces.clone()),
        vec![Some("team-a".to_string()); 2]
    );
    assert!(mock.with(|s| s.all_marked));
    // None configured: none sent.
    mock.with(|s| s.namespaces.clear());
    api(&mock).await.health().await.unwrap();
    assert_eq!(mock.with(|s| s.namespaces.clone()), vec![None]);
}

// ── Statuses and bounds ───────────────────────────────────────────────────────

#[test]
fn statuses_are_sorted_into_the_few_categories() {
    let c = |s: u16| Api::classify(StatusCode::from_u16(s).unwrap());
    assert!(c(200).is_ok() && c(204).is_ok());
    assert_eq!(c(400), Err(ApiError::Rejected));
    assert_eq!(c(401), Err(ApiError::Forbidden));
    assert_eq!(c(403), Err(ApiError::Forbidden));
    assert_eq!(c(404), Err(ApiError::NotFound));
    assert_eq!(c(429), Err(ApiError::RateLimited));
    for status in [301, 307, 412, 500, 502, 503] {
        assert_eq!(c(status), Err(ApiError::Unavailable), "status {status}");
    }
}

#[tokio::test]
async fn a_response_beyond_its_limit_is_a_bad_response() {
    let mock = Mock::start().await;
    canned(&mock, "secret/data/", 200, &"x".repeat(MAX_DATA_BODY + 1));
    let t = token(&mock);
    let err = api(&mock).await.data(&t, "secret", "x").await.unwrap_err();
    assert_eq!(err, ApiError::BadResponse);

    canned(
        &mock,
        "secret/metadata/",
        200,
        &"x".repeat(MAX_METADATA_BODY + 1),
    );
    let err = api(&mock)
        .await
        .metadata(&t, "secret", "x")
        .await
        .unwrap_err();
    assert_eq!(err, ApiError::BadResponse);
}

#[tokio::test]
async fn the_server_going_down_and_answering_404_are_different() {
    let mock = Mock::start().await;
    let a = api(&mock).await;
    let t = token(&mock);
    assert_eq!(
        a.metadata(&t, "secret", "nope").await.unwrap_err(),
        ApiError::NotFound
    );
    assert_eq!(
        a.data(&t, "secret", "nope").await.unwrap_err(),
        ApiError::NotFound
    );
    // A listing with nothing in it is `404` on the server: empty, not an error.
    assert!(a.list(&t, "secret", "agents/").await.unwrap().is_empty());
    mock.with(|s| s.down = true);
    assert_eq!(
        a.list(&t, "secret", "agents/").await.unwrap_err(),
        ApiError::Unavailable
    );
    assert_eq!(a.lookup_self(&t).await.unwrap_err(), ApiError::Unavailable);
}

#[tokio::test]
async fn a_refused_token_is_forbidden_and_a_bad_login_is_rejected() {
    let mock = Mock::start().await;
    let a = api(&mock).await;
    assert_eq!(
        a.lookup_self("not-a-token").await.unwrap_err(),
        ApiError::Forbidden
    );
    assert_eq!(
        a.metadata("not-a-token", "secret", "x").await.unwrap_err(),
        ApiError::Forbidden
    );
    let wrong = crate::test_values::random_secret();
    assert_eq!(
        a.approle_login(&wrong, &wrong).await.err(),
        Some(ApiError::Rejected)
    );
    let (role, secret) = mock.with(|s| (s.role_id.clone(), s.secret_id.clone()));
    let grant = a.approle_login(&role, &secret).await.unwrap();
    assert_eq!(grant.lease_secs, 3600);
    assert!(grant.renewable);
    assert!(!grant.token.is_empty());
}

// ── The documented shapes, and nothing else ───────────────────────────────────

#[tokio::test]
async fn a_login_without_a_token_or_a_lease_is_a_bad_response() {
    let mock = Mock::start().await;
    let a = api(&mock).await;
    let (role, secret) = mock.with(|s| (s.role_id.clone(), s.secret_id.clone()));
    for (case, body) in [
        ("no auth", r#"{"data":{}}"#),
        ("null auth", r#"{"auth":null}"#),
        (
            "no token",
            r#"{"auth":{"lease_duration":10,"renewable":true}}"#,
        ),
        (
            "empty token",
            r#"{"auth":{"client_token":"","lease_duration":10,"renewable":true}}"#,
        ),
        (
            "no lease",
            r#"{"auth":{"client_token":"t","renewable":true}}"#,
        ),
        (
            "lease as text",
            r#"{"auth":{"client_token":"t","lease_duration":"10","renewable":true}}"#,
        ),
        (
            "no renewable",
            r#"{"auth":{"client_token":"t","lease_duration":10}}"#,
        ),
        ("not json", "<html>"),
        ("an array", "[]"),
    ] {
        canned(&mock, "auth/approle/login", 200, body);
        assert_eq!(
            a.approle_login(&role, &secret).await.err(),
            Some(ApiError::BadResponse),
            "case {case}"
        );
        mock.with(|s| s.overrides.clear());
    }
    // Members this client does not know are ignored.
    canned(
        &mock,
        "auth/approle/login",
        200,
        r#"{"auth":{"client_token":"t","lease_duration":10,"renewable":false,"future":{"x":1}},"warnings":["w"]}"#,
    );
    let grant = a.approle_login(&role, &secret).await.unwrap();
    assert_eq!((grant.lease_secs, grant.renewable), (10, false));
}

#[tokio::test]
async fn lookup_reads_the_lease_and_a_root_token_has_no_renewable_member() {
    let mock = Mock::start().await;
    let a = api(&mock).await;
    let t = mock.with(|s| s.mint(120, true));
    assert_eq!(
        a.lookup_self(&t).await.unwrap(),
        TokenInfo {
            ttl_secs: 120,
            renewable: true
        }
    );
    let t = mock.with(|s| s.mint(0, false));
    assert_eq!(
        a.lookup_self(&t).await.unwrap(),
        TokenInfo {
            ttl_secs: 0,
            renewable: false
        }
    );
    for body in [
        r#"{"data":{"renewable":true}}"#,
        r#"{"data":{"ttl":"1"}}"#,
        r#"{"data":null}"#,
        "{}",
    ] {
        canned(&mock, "auth/token/lookup-self", 200, body);
        assert_eq!(
            a.lookup_self(&t).await.unwrap_err(),
            ApiError::BadResponse,
            "{body}"
        );
        mock.with(|s| s.overrides.clear());
    }
}

#[tokio::test]
async fn the_mount_answer_has_a_type_a_path_and_maybe_a_version() {
    let mock = Mock::start().await;
    let a = api(&mock).await;
    let t = token(&mock);
    assert_eq!(
        a.mount_info(&t, "secret").await.unwrap(),
        MountInfo {
            kind: "kv".into(),
            version: Some("2".into()),
            path: "secret/".into()
        }
    );
    // Version 1: no options.
    mock.with(|s| s.mount_version = None);
    assert_eq!(a.mount_info(&t, "secret").await.unwrap().version, None);
    for body in [
        r#"{"data":{"options":{"version":"2"},"path":"secret/"}}"#,
        r#"{"data":{"type":"kv"}}"#,
        r#"{"data":{"type":"kv","path":"s/","options":{"version":2}}}"#,
    ] {
        canned(&mock, "sys/internal/ui/mounts/", 200, body);
        assert_eq!(
            a.mount_info(&t, "secret").await.unwrap_err(),
            ApiError::BadResponse,
            "{body}"
        );
        mock.with(|s| s.overrides.clear());
    }
    // A mount the token cannot see is refused.
    assert_eq!(
        a.mount_info(&t, "other").await.unwrap_err(),
        ApiError::Forbidden
    );
}

#[tokio::test]
async fn capabilities_come_back_in_the_order_asked_and_every_path_must_be_there() {
    let mock = Mock::start().await;
    let a = api(&mock).await;
    let t = token(&mock);
    mock.with(|s| {
        s.caps.insert(
            "secret/data/a/*".to_string(),
            vec!["read".into(), "delete".into()],
        );
    });
    let paths = vec![
        "secret/metadata/a/".to_string(),
        "secret/data/a/*".to_string(),
    ];
    let caps = a.capabilities(&t, &paths).await.unwrap();
    assert_eq!(caps[0], ["read", "list"]);
    assert_eq!(caps[1], ["read", "delete"]);
    for body in [
        r#"{"data":{"secret/metadata/a/":["read"]}}"#,
        r#"{"data":{"secret/metadata/a/":"read","secret/data/a/*":["read"]}}"#,
        r#"{"data":{"secret/metadata/a/":[1],"secret/data/a/*":["read"]}}"#,
        r#"{"secret/metadata/a/":["read"],"secret/data/a/*":["read"]}"#,
    ] {
        canned(&mock, "sys/capabilities-self", 200, body);
        assert_eq!(
            a.capabilities(&t, &paths).await.unwrap_err(),
            ApiError::BadResponse,
            "{body}"
        );
        mock.with(|s| s.overrides.clear());
    }
}

#[tokio::test]
async fn listing_returns_names_and_folders_and_refuses_what_is_not_a_list() {
    let mock = Mock::start().await;
    mock.with(|s| {
        for name in ["agents/a", "agents/sub/b", "agents/sub/deep/c", "other/x"] {
            s.secrets
                .insert(name.to_string(), secret(json!({"k": "v"}), None));
        }
    });
    let a = api(&mock).await;
    let t = token(&mock);
    assert_eq!(
        a.list(&t, "secret", "agents/").await.unwrap(),
        ["a", "sub/"]
    );
    assert_eq!(
        a.list(&t, "secret", "agents/sub/").await.unwrap(),
        ["b", "deep/"]
    );
    assert_eq!(
        a.list(&t, "secret", "").await.unwrap(),
        ["agents/", "other/"]
    );
    for body in [
        r#"{"data":{"keys":"a"}}"#,
        r#"{"data":{}}"#,
        r#"{"data":{"keys":[1]}}"#,
        r#"{"keys":["a"]}"#,
    ] {
        canned(&mock, "secret/metadata/", 200, body);
        assert_eq!(
            a.list(&t, "secret", "agents/").await.unwrap_err(),
            ApiError::BadResponse,
            "{body}"
        );
        mock.with(|s| s.overrides.clear());
    }
    // More names than a folder may hold.
    let many: Vec<String> = (0..=MAX_LIST_KEYS).map(|i| format!("s{i}")).collect();
    canned(
        &mock,
        "secret/metadata/",
        200,
        &json!({"data": {"keys": many}}).to_string(),
    );
    assert_eq!(
        a.list(&t, "secret", "agents/").await.unwrap_err(),
        ApiError::BadResponse
    );
}

#[tokio::test]
async fn metadata_is_read_without_a_value_and_must_name_its_versions() {
    let mock = Mock::start().await;
    let value = crate::test_values::random_secret();
    mock.put(
        "agents/a",
        json!({"password": value}),
        json!({"ferrowarden_uris": "https://api.example"}),
    );
    let a = api(&mock).await;
    let t = token(&mock);
    let m = a.metadata(&t, "secret", "agents/a").await.unwrap();
    assert_eq!(m.current_version, 1);
    assert_eq!(
        m.custom_metadata.as_ref().unwrap()["ferrowarden_uris"],
        "https://api.example"
    );
    assert_eq!(
        m.current().unwrap().created_time,
        "2026-11-01T10:00:00.000000Z"
    );
    assert!(
        !format!("{m:?}").contains(&value),
        "metadata never holds a value"
    );
    for body in [
        r#"{"data":{"current_version":1}}"#,
        r#"{"data":{"versions":{}}}"#,
        r#"{"data":{"current_version":1,"versions":{"1":{}}}}"#,
        r#"{"data":{"current_version":1,"custom_metadata":{"a":1},"versions":{"1":{"created_time":"t"}}}}"#,
        r#"{"data":{"current_version":"1","versions":{}}}"#,
    ] {
        canned(&mock, "secret/metadata/", 200, body);
        assert_eq!(
            a.metadata(&t, "secret", "agents/a").await.unwrap_err(),
            ApiError::BadResponse,
            "{body}"
        );
        mock.with(|s| s.overrides.clear());
    }
    // `custom_metadata: null` is fine: there is none.
    canned(
        &mock,
        "secret/metadata/",
        200,
        r#"{"data":{"current_version":1,"custom_metadata":null,"versions":{"1":{"created_time":"t"}}}}"#,
    );
    assert!(a
        .metadata(&t, "secret", "agents/a")
        .await
        .unwrap()
        .custom_metadata
        .is_none());
}

#[tokio::test]
async fn a_name_cannot_change_which_path_is_asked_for() {
    assert_eq!(encode_path("a/b c/d?e#f%g"), "a/b%20c/d%3Fe%23f%25g");
    assert_eq!(encode_path("é"), "%C3%A9");
    assert_eq!(encode_path("a/../b"), "a/../b");
    // Over the wire, a name with a space is one secret, found by its name.
    let mock = Mock::start().await;
    mock.put("agents/with space/x?y", json!({"k": "v"}), json!({}));
    let a = api(&mock).await;
    let t = token(&mock);
    assert!(a
        .metadata(&t, "secret", "agents/with space/x?y")
        .await
        .is_ok());
    assert_eq!(
        a.list(&t, "secret", "agents/with space/").await.unwrap(),
        ["x?y"]
    );
}

// ── Health and who built the server ───────────────────────────────────────────

#[tokio::test]
async fn health_is_read_whatever_its_status_and_tells_the_servers_apart() {
    let mock = Mock::start().await;
    let a = api(&mock).await;
    assert_eq!(
        a.health().await.unwrap(),
        Health {
            sealed: false,
            vault_members: false
        }
    );
    assert_eq!(
        a.seal_status().await.unwrap(),
        SealStatus {
            build_date: false,
            commit_date: true
        }
    );
    mock.with(|s| {
        s.health = vault_health();
        s.seal_status = vault_seal_status();
    });
    assert_eq!(
        a.health().await.unwrap(),
        Health {
            sealed: false,
            vault_members: true
        }
    );
    assert_eq!(
        a.seal_status().await.unwrap(),
        SealStatus {
            build_date: true,
            commit_date: false
        }
    );
    // A sealed server answers 503 with the same body.
    canned(
        &mock,
        "sys/health",
        503,
        &json!({"initialized": true, "sealed": true}).to_string(),
    );
    assert_eq!(
        a.health().await.unwrap(),
        Health {
            sealed: true,
            vault_members: false
        }
    );
    // Not a health answer.
    mock.with(|s| s.overrides.clear());
    canned(&mock, "sys/health", 200, "<html>");
    assert_eq!(a.health().await.unwrap_err(), ApiError::BadResponse);
    mock.with(|s| s.overrides.clear());
    canned(&mock, "sys/health", 307, "");
    assert_eq!(a.health().await.unwrap_err(), ApiError::Unavailable);
    let _ = (openbao_health(), openbao_seal_status());
}

#[test]
fn the_debug_output_of_a_grant_shows_no_token() {
    let t = crate::test_values::random_secret();
    let session = crate::vault::kv::auth::Session::new(
        t.clone().into(),
        std::time::Duration::from_secs(60),
        true,
        std::time::Instant::now(),
    );
    assert!(!format!("{session:?}").contains(&t));
}

// ── Review: objects only, tokens that end, and the Vault-only members ─────────

#[test]
fn a_grant_prints_without_its_token() {
    let token = crate::test_values::random_secret();
    let grant = TokenGrant {
        token: token.clone().into(),
        lease_secs: 3600,
        renewable: true,
    };
    let shown = format!("{grant:?} {grant:#?}");
    assert!(!shown.contains(&token), "the token is redacted");
    assert!(shown.contains("lease_secs") && shown.contains("renewable"));
}

#[tokio::test]
async fn only_json_objects_are_taken_for_the_auth_response_and_the_envelopes() {
    let mock = Mock::start().await;
    let a = api(&mock).await;
    let t = token(&mock);
    let (role, secret) = mock.with(|s| (s.role_id.clone(), s.secret_id.clone()));
    // An array reads as a struct field by field: the token, lease, renewable.
    for body in [
        r#"{"auth":["a-token",3600,true]}"#,
        r#"[{"client_token":"a-token","lease_duration":3600,"renewable":true}]"#,
    ] {
        canned(&mock, "auth/approle/login", 200, body);
        assert_eq!(
            a.approle_login(&role, &secret).await.err(),
            Some(ApiError::BadResponse),
            "{body}"
        );
        mock.with(|s| s.overrides.clear());
    }
    for body in [r#"{"data":[3600,true]}"#, r#"[{"ttl":1}]"#] {
        canned(&mock, "auth/token/lookup-self", 200, body);
        assert_eq!(
            a.lookup_self(&t).await.unwrap_err(),
            ApiError::BadResponse,
            "{body}"
        );
        mock.with(|s| s.overrides.clear());
    }
    canned(&mock, "secret/metadata/", 200, r#"{"data":[1,{},{}]}"#);
    assert_eq!(
        a.metadata(&t, "secret", "agents/a").await.unwrap_err(),
        ApiError::BadResponse
    );
}

#[tokio::test]
async fn a_token_with_no_ttl_but_an_end_keeps_that_end() {
    let mock = Mock::start().await;
    let a = api(&mock).await;
    let t = token(&mock);
    let in_a_minute = (chrono::Utc::now() + chrono::Duration::seconds(90)).to_rfc3339();
    let long_ago = (chrono::Utc::now() - chrono::Duration::seconds(90)).to_rfc3339();
    let body = |ttl: u64, expire: &str| {
        format!(r#"{{"data":{{"ttl":{ttl},"renewable":true,"expire_time":{expire}}}}}"#)
    };

    // `ttl: 0` with an end: finite, with what is left.
    canned(
        &mock,
        "auth/token/lookup-self",
        200,
        &body(0, &format!("\"{in_a_minute}\"")),
    );
    let info = a.lookup_self(&t).await.unwrap();
    assert!((60..=90).contains(&info.ttl_secs), "{}", info.ttl_secs);
    // Nothing left: not a token to use.
    mock.with(|s| s.overrides.clear());
    canned(
        &mock,
        "auth/token/lookup-self",
        200,
        &body(0, &format!("\"{long_ago}\"")),
    );
    assert_eq!(a.lookup_self(&t).await.unwrap_err(), ApiError::Forbidden);
    // An end that is not a time.
    mock.with(|s| s.overrides.clear());
    canned(&mock, "auth/token/lookup-self", 200, &body(0, "\"soon\""));
    assert_eq!(a.lookup_self(&t).await.unwrap_err(), ApiError::BadResponse);
    // No end, and no ttl: it does not expire.
    for expire in ["null", "\"\""] {
        mock.with(|s| s.overrides.clear());
        canned(&mock, "auth/token/lookup-self", 200, &body(0, expire));
        let info = a.lookup_self(&t).await.unwrap();
        assert_eq!(info.ttl_secs, 0, "expire_time {expire}");
    }
    // A ttl is the ttl.
    mock.with(|s| s.overrides.clear());
    canned(
        &mock,
        "auth/token/lookup-self",
        200,
        &body(120, &format!("\"{in_a_minute}\"")),
    );
    assert_eq!(a.lookup_self(&t).await.unwrap().ttl_secs, 120);
}

#[tokio::test]
async fn performance_standby_does_not_make_a_server_vault() {
    use crate::vault::kv::tests::mock::openbao_health_25;
    let mock = Mock::start().await;
    let a = api(&mock).await;
    mock.with(|s| s.health = openbao_health_25());
    assert_eq!(
        a.health().await.unwrap(),
        Health {
            sealed: false,
            vault_members: false
        }
    );
    mock.with(|s| s.health = json!({"sealed": false, "enterprise": false}));
    assert!(a.health().await.unwrap().vault_members);
    mock.with(|s| s.health = json!({"sealed": false, "echo_duration_ms": 1}));
    assert!(a.health().await.unwrap().vault_members);
}

// ── Writes ────────────────────────────────────────────────────────────────────

fn write_body(cas: u64) -> Vec<u8> {
    serde_json::to_vec(&json!({"options": {"cas": cas}, "data": {"k": "v"}})).unwrap()
}

#[tokio::test]
async fn a_data_write_returns_the_version_and_a_cas_mismatch_is_a_conflict() {
    let mock = Mock::start().await;
    let a = api(&mock).await;
    let t = token(&mock);
    // A new secret: version 1. Then version 2 on top of version 1.
    assert_eq!(
        a.write_data(&t, "secret", "x/y", &write_body(0)).await,
        Ok(1)
    );
    assert_eq!(
        a.write_data(&t, "secret", "x/y", &write_body(1)).await,
        Ok(2)
    );
    // Not the current version: refused (400, "check-and-set"), and only then
    // is it a conflict; the secret is as it was.
    for stale in [0, 1, 7] {
        assert_eq!(
            a.write_data(&t, "secret", "x/y", &write_body(stale)).await,
            Err(ApiError::Conflict),
            "cas {stale}"
        );
    }
    assert_eq!(mock.with(|s| s.secrets["x/y"].version), 2);
    // Another 400 is a plain refusal, whatever it says.
    assert_eq!(
        a.write_data(&t, "secret", "x/y", b"{\"options\":{\"cas\":2}}")
            .await,
        Err(ApiError::Rejected)
    );
    canned(
        &mock,
        "secret/data/",
        400,
        r#"{"errors":["something else is wrong"]}"#,
    );
    assert_eq!(
        a.write_data(&t, "secret", "x/y", &write_body(2)).await,
        Err(ApiError::Rejected)
    );
    mock.with(|s| s.overrides.clear());
    // The other statuses.
    for (status, expected) in [
        (403, ApiError::Forbidden),
        (404, ApiError::NotFound),
        (429, ApiError::RateLimited),
        (500, ApiError::Unavailable),
        (503, ApiError::Unavailable),
    ] {
        canned(&mock, "secret/data/", status, "{}");
        assert_eq!(
            a.write_data(&t, "secret", "x/y", &write_body(2)).await,
            Err(expected),
            "status {status}"
        );
        mock.with(|s| s.overrides.clear());
    }
    // A success whose body is not the documented shape: the write may have
    // been applied, and the answer cannot say so.
    canned(&mock, "secret/data/", 200, r#"{"data":{"nope":1}}"#);
    assert_eq!(
        a.write_data(&t, "secret", "x/y", &write_body(2)).await,
        Err(ApiError::BadResponse)
    );
}

#[tokio::test]
async fn metadata_is_merge_patched_and_old_versions_are_read() {
    let mock = Mock::start().await;
    let a = api(&mock).await;
    let t = token(&mock);
    a.write_data(&t, "secret", "m/n", &write_body(0))
        .await
        .unwrap();
    a.write_data(&t, "secret", "m/n", &write_body(1))
        .await
        .unwrap();
    mock.with(|s| {
        s.secrets.get_mut("m/n").unwrap().custom = Some(json!({"keep": "me", "x": "old"}));
    });
    let body = serde_json::to_vec(&json!({"custom_metadata": {"a": "b", "x": "new"}})).unwrap();
    a.patch_metadata(&t, "secret", "m/n", &body).await.unwrap();
    let custom = a
        .metadata(&t, "secret", "m/n")
        .await
        .unwrap()
        .custom_metadata
        .unwrap();
    assert_eq!(custom["a"], "b");
    assert_eq!(custom["x"], "new");
    assert_eq!(custom["keep"], "me", "a key that was not patched stays");
    for v in [1, 2] {
        let raw = a.data_version(&t, "secret", "m/n", v).await.unwrap();
        assert!(String::from_utf8_lossy(&raw).contains("\"version\""));
    }
    assert_eq!(
        a.data_version(&t, "secret", "m/n", 9).await.unwrap_err(),
        ApiError::NotFound
    );
    // Without a token the server refuses.
    assert_eq!(
        a.patch_metadata("not-a-token", "secret", "m/n", &body)
            .await
            .unwrap_err(),
        ApiError::Forbidden
    );
}

#[test]
fn a_pem_block_that_does_not_decode_is_not_a_certificate_bundle() {
    let f = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(
        f.path(),
        "-----BEGIN CERTIFICATE-----\n!!!not base64!!!\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    let err = Api::new(
        "https://localhost:8200",
        f.path().to_str().unwrap(),
        None,
        crate::tls::Profile::Compatible,
    )
    .err()
    .unwrap();
    assert!(err.contains("vault.kv.ca_file"), "{err}");
}

#[tokio::test]
async fn a_token_that_is_not_a_header_value_goes_as_no_token_and_is_refused() {
    let mock = Mock::start().await;
    let a = api(&mock).await;
    assert_eq!(
        a.lookup_self("not\na\nheader").await.unwrap_err(),
        ApiError::Forbidden
    );
}
