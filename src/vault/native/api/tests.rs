use super::*;

#[test]
fn device_identifier_is_stable_and_per_key() {
    let a = device_identifier("user.aaaa");
    assert_eq!(a, device_identifier("user.aaaa"));
    assert_ne!(a, device_identifier("user.bbbb"));
    assert_eq!(a.get_version_num(), 5);
}

#[test]
fn sync_parsing_ignores_unknown_fields_and_keeps_ciphertext_only() {
    let body = r#"{"object":"sync","extra":1,
            "profile":{"email":"a@b.test","key":"2.x|y|z","securityStamp":"s","organizations":[{"id":"o","key":"4.k","other":true}],"junk":{}},
            "ciphers":[{"id":"1","type":1,"name":"2.n|n|n","login":{"password":"2.p|p|p","uris":[{"uri":"2.u|u|u","match":null}]},
                        "fields":[{"name":"2.f|f|f","value":null,"type":3,"linkedId":100}],"unknownField":[1,2]},
                       {"id":"2","type":5,"sshKey":{"privateKey":"2.k|k|k"},"deletedDate":"2026-01-01T00:00:00Z"}]}"#;
    let s: SyncResponse = serde_json::from_str(body).unwrap();
    assert_eq!(s.profile.email, "a@b.test");
    assert_eq!(s.ciphers.len(), 2);
    assert_eq!(
        s.ciphers[0]
            .login
            .as_ref()
            .unwrap()
            .uris
            .as_ref()
            .unwrap()
            .len(),
        1
    );
    assert!(s.ciphers[1].deleted_date.is_some());
    // Debug of a cipher shows no ciphertext.
    assert!(!format!("{:?}", s.ciphers[0]).contains("2.p"));
}

#[test]
fn classify_maps_statuses() {
    let c = |s: u16, login| Api::classify(StatusCode::from_u16(s).unwrap(), login);
    assert!(c(200, false).is_ok());
    assert_eq!(c(401, false), Err(ApiError::Unauthorized));
    assert_eq!(c(400, true), Err(ApiError::Unauthorized));
    assert_eq!(c(400, false), Err(ApiError::Unavailable));
    assert_eq!(c(429, false), Err(ApiError::RateLimited));
    assert_eq!(c(500, false), Err(ApiError::Unavailable));
    assert_eq!(c(302, false), Err(ApiError::Unavailable));
}

#[test]
fn a_missing_ca_file_is_a_clear_error() {
    let err = Api::new(
        "https://vaultwarden",
        "/nonexistent/ca.crt",
        crate::tls::Profile::Compatible,
    )
    .err()
    .unwrap();
    assert!(err.contains("vault.ca_file"), "{err}");
}

#[test]
fn a_sync_without_ciphers_is_not_an_empty_vault() {
    let profile = r#""profile":{"email":"a@b.test","key":"2.x|y|z"}"#;
    assert!(serde_json::from_str::<SyncResponse>(&format!("{{{profile}}}")).is_err());
    let empty: SyncResponse =
        serde_json::from_str(&format!("{{{profile},\"ciphers\":[]}}")).unwrap();
    assert!(empty.ciphers.is_empty());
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
    let client = Api::new(
        "https://localhost",
        own.path().to_str().unwrap(),
        crate::tls::Profile::Compatible,
    )
    .unwrap()
    .client;
    let resp = client.get(server.url()).send().await.unwrap();
    assert_eq!(resp.status(), 200);

    // A certificate that does not chain to the configured CA is refused.
    let other = ca_file_with(&crate::test_tls::unrelated_ca_pem());
    let client = Api::new(
        "https://localhost",
        other.path().to_str().unwrap(),
        crate::tls::Profile::Compatible,
    )
    .unwrap()
    .client;
    assert!(client.get(server.url()).send().await.is_err());
}

/// Needs the internet. Run with `cargo test -- --ignored`: a server whose
/// certificate chains to a public root is refused once a CA file is set,
/// which shows the built-in roots are off (and it is accepted without one).
#[tokio::test]
#[ignore]
async fn a_public_certificate_is_refused_when_a_ca_file_is_set() {
    let other = ca_file_with(&crate::test_tls::unrelated_ca_pem());
    let client = Api::new(
        "https://localhost",
        other.path().to_str().unwrap(),
        crate::tls::Profile::Compatible,
    )
    .unwrap()
    .client;
    assert!(client.get("https://example.com/").send().await.is_err());
    let client = Api::new("https://localhost", "", crate::tls::Profile::Compatible)
        .unwrap()
        .client;
    assert!(client.get("https://example.com/").send().await.is_ok());
}

#[test]
fn a_raw_collection_debug_prints_the_id_and_not_the_name() {
    let c: RawCollection = serde_json::from_str(
        r#"{"id":"col1","organizationId":"o","name":"2.secretname|x|y","readOnly":false}"#,
    )
    .unwrap();
    let shown = format!("{c:?}");
    assert!(shown.contains("col1"), "{shown}");
    assert!(!shown.contains("secretname"), "{shown}");
}

#[test]
fn a_ca_file_that_is_not_pem_or_holds_no_certificate_is_refused() {
    for body in ["not a certificate at all", ""] {
        let f = ca_file_with(body);
        let err = Api::new(
            "https://vaultwarden",
            f.path().to_str().unwrap(),
            crate::tls::Profile::Compatible,
        )
        .err()
        .unwrap();
        assert!(err.contains("vault.ca_file"), "{err}");
    }
}

#[tokio::test]
async fn an_item_id_that_is_not_an_id_never_reaches_the_network() {
    // The base is not listening: the answer must come before any request.
    let api = Api::new("https://127.0.0.1:1", "", crate::tls::Profile::Compatible).unwrap();
    for bad in ["", "../x", "a/b", "a?b", "a b"] {
        assert_eq!(
            api.get_cipher("t", bad).await.err(),
            Some(ApiError::BadResponse)
        );
        assert_eq!(
            api.put_cipher("t", bad, &serde_json::json!({})).await.err(),
            Some(ApiError::Refused)
        );
    }
}

// ── Answers a real server would not send, and one that cannot be reached ─────

/// A server that answers every request with `reply`, bytes as they are.
async fn raw_server(reply: Vec<u8>) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let reply = reply.clone();
            tokio::spawn(async move {
                let (mut buf, mut got) = (vec![0u8; 4096], Vec::new());
                while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                    match socket.read(&mut buf).await {
                        Ok(n) if n > 0 => got.extend_from_slice(&buf[..n]),
                        _ => return,
                    }
                }
                let _ = socket.write_all(&reply).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    format!("http://{addr}")
}

fn http(status: &str, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {status}\r\n{headers}Connection: close\r\n\r\n").into_bytes();
    out.extend_from_slice(body);
    out
}

#[tokio::test]
async fn a_revision_that_is_not_a_number_or_is_too_big_is_a_bad_response() {
    let not_a_number = raw_server(http("200 OK", "Content-Length: 3\r\n", b"abc")).await;
    let api = Api::new(&not_a_number, "", crate::tls::Profile::Compatible).unwrap();
    assert_eq!(api.revision_date("t").await, Err(ApiError::BadResponse));

    // Longer than the limit, and said so up front.
    let long = raw_server(http("200 OK", "Content-Length: 2000\r\n", &[b'1'; 2000])).await;
    let api = Api::new(&long, "", crate::tls::Profile::Compatible).unwrap();
    assert_eq!(api.revision_date("t").await, Err(ApiError::BadResponse));

    // Longer than the limit without saying so: sent in pieces.
    let mut chunked = Vec::new();
    for _ in 0..2 {
        chunked.extend_from_slice(b"258\r\n");
        chunked.extend_from_slice(&[b'1'; 600]);
        chunked.extend_from_slice(b"\r\n");
    }
    chunked.extend_from_slice(b"0\r\n\r\n");
    let pieces = raw_server(http("200 OK", "Transfer-Encoding: chunked\r\n", &chunked)).await;
    let api = Api::new(&pieces, "", crate::tls::Profile::Compatible).unwrap();
    assert_eq!(api.revision_date("t").await, Err(ApiError::BadResponse));
}

#[tokio::test]
async fn a_refusal_of_a_read_that_is_not_about_a_missing_item_is_unavailable() {
    let other = raw_server(http(
        "400 Bad Request",
        "Content-Type: application/json\r\nContent-Length: 28\r\n",
        br#"{"message":"something else"}"#,
    ))
    .await;
    let api = Api::new(&other, "", crate::tls::Profile::Compatible).unwrap();
    assert_eq!(
        api.get_cipher("t", "c1").await.err(),
        Some(ApiError::Unavailable)
    );
}

#[tokio::test]
async fn a_server_that_cannot_be_reached_is_unavailable_for_every_call() {
    // Nothing listens on port 1.
    let api = Api::new("http://127.0.0.1:1", "", crate::tls::Profile::Compatible).unwrap();
    assert_eq!(
        api.login("user.x", "secret-not-used").await.err(),
        Some(ApiError::Unavailable)
    );
    assert_eq!(api.revision_date("t").await, Err(ApiError::Unavailable));
    assert_eq!(
        api.get_cipher("t", "c1").await.err(),
        Some(ApiError::Unavailable)
    );
    assert_eq!(
        api.put_cipher("t", "c1", &serde_json::json!({}))
            .await
            .err(),
        Some(ApiError::Unavailable)
    );
    assert_eq!(
        api.create_cipher("t", &serde_json::json!({})).await.err(),
        Some(ApiError::Unavailable)
    );
}

#[test]
fn a_pem_block_that_does_not_decode_is_not_a_certificate_bundle() {
    let f =
        ca_file_with("-----BEGIN CERTIFICATE-----\n!!!not base64!!!\n-----END CERTIFICATE-----\n");
    let err = Api::new(
        "https://vaultwarden",
        f.path().to_str().unwrap(),
        crate::tls::Profile::Compatible,
    )
    .err()
    .unwrap();
    assert!(err.contains("vault.ca_file"), "{err}");
}
