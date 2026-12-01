use super::*;

fn classify(status: u16, body: &str) -> Result<LoginOutcome, VwError> {
    classify_token_response(status, body.as_bytes())
}

#[test]
fn device_identifier_is_stable_and_normalized() {
    let a = device_identifier("admin@example.test");
    assert_eq!(a, device_identifier("  ADMIN@Example.Test "));
    assert_ne!(a, device_identifier("other@example.test"));
    assert_eq!(a.get_version_num(), 5);
    // Pinned: a change here would add a second device to every account.
    assert_eq!(
        device_identifier("admin@example.test").to_string(),
        Uuid::new_v5(
            &DEVICE_NAMESPACE,
            b"ferrowarden-admin-ui:admin@example.test"
        )
        .to_string()
    );
}

#[test]
fn a_200_is_authenticated_whatever_the_body_says() {
    let body = r#"{"access_token":"TOKEN","refresh_token":"R","Key":"K"}"#;
    assert_eq!(classify(200, body), Ok(LoginOutcome::Authenticated));
    assert_eq!(classify(200, ""), Ok(LoginOutcome::Authenticated));
}

#[test]
fn two_factor_required_lists_only_supported_providers() {
    let body = r#"{"error":"invalid_grant","error_description":"Two factor required.",
            "TwoFactorProviders":["0","1","3","7","2","8"],
            "TwoFactorProviders2":{"0":null,"1":{"Email":"a***@example.com"},"3":{"Nfc":false},
                                   "7":{"challenge":"x"},"2":{"AuthUrl":"https://d"},"8":null}}"#;
    assert_eq!(
        classify(400, body),
        Ok(LoginOutcome::TwoFactorRequired(TwoFactorRequired {
            providers: vec![Provider::Authenticator, Provider::Email, Provider::YubiKey],
            email_hint: Some("a***@example.com".to_string()),
        }))
    );
}

#[test]
fn unsupported_only_providers_yield_an_empty_list() {
    let body = r#"{"TwoFactorProviders":["7","2"],"TwoFactorProviders2":{"7":null,"2":null}}"#;
    assert_eq!(
        classify(400, body),
        Ok(LoginOutcome::TwoFactorRequired(TwoFactorRequired {
            providers: vec![],
            email_hint: None,
        }))
    );
}

#[test]
fn provider_ids_may_be_numbers_and_duplicates_collapse() {
    let body = r#"{"TwoFactorProviders":[0,"0",1]}"#;
    let Ok(LoginOutcome::TwoFactorRequired(t)) = classify(400, body) else {
        panic!("expected two-factor");
    };
    assert_eq!(t.providers, vec![Provider::Authenticator, Provider::Email]);
}

#[test]
fn a_malformed_email_hint_is_dropped_not_rendered() {
    for hint in ["", "<script>x</script>", &"a".repeat(101), "a b@c"] {
        let body = format!(
            r#"{{"TwoFactorProviders":["1"],"TwoFactorProviders2":{{"1":{{"Email":{}}}}}}}"#,
            serde_json::to_string(hint).unwrap()
        );
        let Ok(LoginOutcome::TwoFactorRequired(t)) = classify(400, &body) else {
            panic!("expected two-factor");
        };
        assert_eq!(t.email_hint, None, "{hint:?}");
    }
}

#[test]
fn other_400s_are_invalid_credentials() {
    let wrong = r#"{"error":"","message":"Username or password is incorrect. Try again"}"#;
    assert_eq!(classify(400, wrong), Ok(LoginOutcome::InvalidCredentials));
    assert_eq!(
        classify(400, "not json"),
        Ok(LoginOutcome::InvalidCredentials)
    );
    assert_eq!(classify(400, ""), Ok(LoginOutcome::InvalidCredentials));
    // A wrong code carries no provider list.
    let bad_code = r#"{"message":"Invalid TOTP code! Server time: 2026 IP: 10.0.0.1"}"#;
    assert_eq!(
        classify(400, bad_code),
        Ok(LoginOutcome::InvalidCredentials)
    );
}

#[test]
fn rate_limit_and_everything_else() {
    assert_eq!(classify(429, ""), Err(VwError::RateLimited));
    for status in [401, 403, 404, 500, 502, 503, 301, 204] {
        assert_eq!(classify(status, "{}"), Err(VwError::Upstream), "{status}");
    }
}

#[test]
fn prelogin_pbkdf2_and_argon2() {
    let ok = r#"{"kdf":0,"kdfIterations":600000,"kdfMemory":null,"kdfParallelism":null}"#;
    assert_eq!(
        parse_prelogin(200, ok.as_bytes()),
        Ok(Kdf::Pbkdf2 {
            iterations: 600_000
        })
    );
    let argon = r#"{"kdf":1,"kdfIterations":3,"kdfMemory":64,"kdfParallelism":4}"#;
    assert_eq!(
        parse_prelogin(200, argon.as_bytes()),
        Ok(Kdf::Argon2id {
            memory_mib: 64,
            iterations: 3,
            parallelism: 4
        })
    );
}

#[test]
fn prelogin_rejects_hostile_or_malformed_parameters() {
    let cases = [
        // too weak
        r#"{"kdf":0,"kdfIterations":4999}"#,
        r#"{"kdf":1,"kdfIterations":1,"kdfMemory":64,"kdfParallelism":4}"#,
        r#"{"kdf":1,"kdfIterations":3,"kdfMemory":15,"kdfParallelism":4}"#,
        // too expensive
        r#"{"kdf":0,"kdfIterations":2000001}"#,
        r#"{"kdf":0,"kdfIterations":4294967295}"#,
        r#"{"kdf":1,"kdfIterations":3,"kdfMemory":1025,"kdfParallelism":4}"#,
        r#"{"kdf":1,"kdfIterations":11,"kdfMemory":64,"kdfParallelism":4}"#,
        r#"{"kdf":1,"kdfIterations":3,"kdfMemory":64,"kdfParallelism":17}"#,
        // incomplete or unknown
        r#"{"kdf":1,"kdfIterations":3,"kdfMemory":null,"kdfParallelism":4}"#,
        r#"{"kdf":1,"kdfIterations":3,"kdfMemory":64}"#,
        r#"{"kdf":2,"kdfIterations":600000}"#,
        r#"{"kdf":0}"#,
        r#"{}"#,
        r#"[]"#,
        "",
    ];
    for body in cases {
        assert_eq!(
            parse_prelogin(200, body.as_bytes()),
            Err(VwError::Upstream),
            "{body}"
        );
    }
    assert_eq!(parse_prelogin(429, b""), Err(VwError::RateLimited));
    assert_eq!(parse_prelogin(500, b"{}"), Err(VwError::Upstream));
}

#[test]
fn code_formats() {
    let totp = Provider::Authenticator;
    assert_eq!(totp.normalize_code("123456").unwrap().as_str(), "123456");
    assert_eq!(totp.normalize_code("123 456").unwrap().as_str(), "123456");
    assert_eq!(
        totp.normalize_code("12345678").unwrap().as_str(),
        "12345678"
    );
    for bad in [
        "",
        "12345",
        "123456789",
        "12345a",
        "١٢٣٤٥٦",
        "123\n456",
        " ",
    ] {
        assert!(totp.normalize_code(bad).is_none(), "{bad:?}");
    }
    assert!(Provider::Email.normalize_code("654321").is_some());
    assert!(Provider::Email.normalize_code("65432").is_none());

    let key = "ccccccdefghijklnrtuvccccccdefghijklnrtuvbbbb";
    assert_eq!(key.len(), 44);
    assert!(Provider::YubiKey.normalize_code(key).is_some());
    assert_eq!(
        Provider::YubiKey
            .normalize_code(&key.to_uppercase())
            .unwrap()
            .as_str(),
        key
    );
    for bad in [
        &key[..43],
        &format!("{key}c"),
        &format!("a{}", &key[1..]),
        "",
    ] {
        assert!(Provider::YubiKey.normalize_code(bad).is_none(), "{bad:?}");
    }
}

#[test]
fn provider_ids_round_trip() {
    for p in [Provider::Authenticator, Provider::Email, Provider::YubiKey] {
        assert_eq!(Provider::from_id(&p.id().to_string()), Some(p));
    }
    for bad in ["2", "5", "7", "8", "", "00", "x"] {
        assert_eq!(Provider::from_id(bad), None);
    }
}

// ── reading the body of an upstream answer ──

/// A one-shot server that sends `head` + `body`, then closes the connection.
async fn raw_server(response: Vec<u8>) -> VwClient {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let response = response.clone();
            tokio::spawn(async move {
                // Read the request (head and the small form body), then answer.
                let mut buf = vec![0u8; 8192];
                let _ = sock.read(&mut buf).await;
                let _ = sock.write_all(&response).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    let cfg = UiConfig {
        vaultwarden_url: base,
        ..UiConfig::default()
    };
    VwClient::new(&cfg).unwrap()
}

fn answer_400(declared_length: usize, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 400 Bad Request\r\ncontent-type: application/json\r\ncontent-length: {declared_length}\r\nconnection: close\r\n\r\n"
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

async fn token_via(client: &VwClient) -> Result<LoginOutcome, VwError> {
    client
        .token("a@example.test", &crate::test_values::random_secret(), None)
        .await
}

#[tokio::test]
async fn a_body_that_fails_after_a_400_is_upstream_not_invalid_credentials() {
    // The headers promise 100 bytes; the connection ends before any arrives.
    let c = raw_server(answer_400(100, b"")).await;
    assert!(matches!(token_via(&c).await, Err(VwError::Upstream)));
    // Some arrive, not all: a parseable prefix is not a complete answer.
    let c = raw_server(answer_400(100, br#"{"message":"x"}"#)).await;
    assert!(matches!(token_via(&c).await, Err(VwError::Upstream)));
}

#[tokio::test]
async fn a_429_is_rate_limiting_however_its_body_ends() {
    // The headers promise a body that never arrives: the status alone says it.
    let head = |len: usize| {
        format!(
            "HTTP/1.1 429 Too Many Requests\r\ncontent-length: {len}\r\nconnection: close\r\n\r\n"
        )
        .into_bytes()
    };
    let c = raw_server(head(100)).await;
    assert!(matches!(token_via(&c).await, Err(VwError::RateLimited)));
    // And one far over the limit.
    let mut big = head(MAX_ERROR_BODY + 1);
    big.extend(std::iter::repeat_n(b' ', MAX_ERROR_BODY + 1));
    let c = raw_server(big).await;
    assert!(matches!(token_via(&c).await, Err(VwError::RateLimited)));
}

#[tokio::test]
async fn an_oversized_body_is_upstream() {
    let big = vec![b' '; MAX_ERROR_BODY + 1];
    let c = raw_server(answer_400(big.len(), &big)).await;
    assert!(matches!(token_via(&c).await, Err(VwError::Upstream)));
}

#[tokio::test]
async fn a_complete_400_keeps_its_classification() {
    let body = br#"{"error":"invalid_grant","message":"nope"}"#;
    let c = raw_server(answer_400(body.len(), body)).await;
    assert!(matches!(
        token_via(&c).await,
        Ok(LoginOutcome::InvalidCredentials)
    ));
    let body = br#"{"TwoFactorProviders":[0]}"#;
    let c = raw_server(answer_400(body.len(), body)).await;
    assert!(matches!(
        token_via(&c).await,
        Ok(LoginOutcome::TwoFactorRequired(_))
    ));
}

#[tokio::test]
async fn a_truncated_prelogin_is_upstream() {
    let full = br#"{"kdf":0,"kdfIterations":600000}"#;
    let head = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        full.len() + 40
    );
    let mut resp = head.into_bytes();
    resp.extend_from_slice(full);
    let c = raw_server(resp).await;
    assert!(matches!(
        c.prelogin("a@example.test").await,
        Err(VwError::Upstream)
    ));
}

fn vw_client(ca_file: &str) -> Client {
    let cfg = UiConfig {
        vaultwarden_url: "https://localhost".to_string(),
        vaultwarden_ca_file: ca_file.to_string(),
        ..Default::default()
    };
    VwClient::new(&cfg).unwrap().client
}

// ── The connection trusts only the configured CA ─────────────────────────────

fn ca_file_with(pem: &str) -> tempfile::NamedTempFile {
    use std::io::Write;
    let mut f = tempfile::NamedTempFile::new().unwrap();
    f.write_all(pem.as_bytes()).unwrap();
    f
}

#[tokio::test]
async fn only_the_configured_ca_is_trusted() {
    let server = crate::test_tls::serve().await;
    let own = ca_file_with(&server.ca_pem);
    let client = vw_client(own.path().to_str().unwrap());
    let resp = client.get(server.url()).send().await.unwrap();
    assert_eq!(resp.status(), 200);

    // A certificate that does not chain to the configured CA is refused.
    let other = ca_file_with(&crate::test_tls::unrelated_ca_pem());
    let client = vw_client(other.path().to_str().unwrap());
    assert!(client.get(server.url()).send().await.is_err());
}

/// Needs the internet. Run with `cargo test -- --ignored`: a server whose
/// certificate chains to a public root is refused once a CA file is set,
/// which shows the built-in roots are off (and it is accepted without one).
#[tokio::test]
#[ignore]
async fn a_public_certificate_is_refused_when_a_ca_file_is_set() {
    let other = ca_file_with(&crate::test_tls::unrelated_ca_pem());
    let client = vw_client(other.path().to_str().unwrap());
    assert!(client.get("https://example.com/").send().await.is_err());
    let client = vw_client("");
    assert!(client.get("https://example.com/").send().await.is_ok());
}
