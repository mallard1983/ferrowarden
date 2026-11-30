use super::*;
use crate::config::{Config, UnlockMode};

fn policy(allowed: &str) -> Arc<TargetPolicy> {
    Arc::new(TargetPolicy::from_config(&Config {
        bind_addr: "127.0.0.1:3000".to_string(),
        bw_serve_url: None,
        unlock_mode: UnlockMode::Manual,
        unlock_file: None,
        admin_key: "a".repeat(32).into(),
        keys_file: None,
        approvers_file: None,
        tls_enabled: false,
        tls_cert_file: None,
        tls_key_file: None,
        allow_private_targets: false,
        allowed_targets: allowed.to_string(),
        enforce_credential_hosts: true,
        allow_http_credentials: false,
        refresh_interval_secs: 0,
        max_response_bytes: 1024,
        forward_timeout_secs: 5,
        forward_ca_file: String::new(),
        trusted_proxies: String::new(),
        api_prefix: String::new(),
        agent_rate_limit_per_minute: 120,
        agent_rate_limit_burst: 20,
        admin_rate_limit_per_minute: 30,
        admin_rate_limit_burst: 5,
        events: Default::default(),
        ui: Default::default(),
        notify: Default::default(),
        // An IP literal: the default `vaultwarden` resolves only in Docker,
        // and the deny list refuses to forward while it can't be resolved.
        vault: crate::config::VaultConfig {
            url: "https://127.0.0.2:9".to_string(),
            ..Default::default()
        },
        metrics: Default::default(),
        sessions: Default::default(),
        approval: Default::default(),
        reminders: Default::default(),
    }))
}

fn limits() -> ForwardLimits {
    ForwardLimits {
        timeout: Duration::from_secs(5),
        max_response_bytes: 1024,
        roots: Default::default(),
    }
}

async fn fwd(method: &str, url: &str, allowed: &str) -> FerroResult<ProxyResponse> {
    let up = send_request(
        method,
        &Url::parse(url).unwrap(),
        HashMap::new(),
        None,
        &policy(allowed),
        &limits(),
    )
    .await?;
    Ok(render_response(&up, &[], false))
}

#[tokio::test]
async fn rejects_invalid_method() {
    let err = fwd("BAD METHOD", "http://localhost/", "localhost")
        .await
        .unwrap_err();
    assert!(matches!(err, FerroError::InvalidTargetUrl(_)));
}

#[tokio::test]
async fn blocks_internal_name_at_resolution() {
    let err = fwd("GET", "http://localhost:1/", "").await.unwrap_err();
    assert!(matches!(err, FerroError::TargetBlocked(_)), "{err:?}");
}

#[tokio::test]
async fn connection_error_never_contains_url_or_secret() {
    // Allowed internal target with nothing listening.
    let url = "http://localhost:1/path?key=SUPERSECRETVALUE";
    let err = fwd("GET", url, "localhost").await.unwrap_err();
    assert!(matches!(err, FerroError::ForwardFailed(_)), "{err:?}");
    let text = err.to_string();
    assert!(!text.contains("SUPERSECRETVALUE"), "{text}");
    assert!(!text.contains("localhost"), "{text}");
}

fn parse(json: &str) -> Result<ProxyRequest, String> {
    crate::api::strict_json::parse_strict(json.as_bytes())
}

#[test]
fn validate_rejects_case_insensitive_duplicate_headers() {
    let r = parse(
        r#"{"method":"GET","url":"http://x","headers":{"Authorization":"a","authorization":"b"}}"#,
    )
    .unwrap();
    let e = r.validate().unwrap_err().to_string();
    assert!(e.contains("more than once"), "{e}");

    let r = parse(r#"{"method":"GET","url":"http://x","headers":{"X-A":"1","x-a":"1","X-B":"2"}}"#)
        .unwrap();
    assert!(r.validate().is_err());
}

#[test]
fn validate_accepts_distinct_headers() {
    let r =
        parse(r#"{"method":"GET","url":"http://x","headers":{"Authorization":"a","X-Other":"a"}}"#)
            .unwrap();
    assert!(r.validate().is_ok());
    let r = parse(r#"{"method":"GET","url":"http://x"}"#).unwrap();
    assert!(r.validate().is_ok());
}

#[test]
fn proxy_request_rejects_unknown_fields_and_duplicate_keys() {
    let e = parse(r#"{"method":"GET","url":"http://x","extra":1}"#).unwrap_err();
    assert!(e.contains("unknown field `extra`"), "{e}");
    assert!(parse(r#"{"method":"GET","method":"POST","url":"http://x"}"#).is_err());
    assert!(parse(r#"{"method":"GET","url":"http://x","headers":{"a":"1","a":"2"}}"#).is_err());
    assert!(parse(r#"{"method":"GET","url":"http://x","body":{"k":{"a":1,"a":2}}}"#).is_err());
}

/// A server that answers every request with `body`, once per connection.
async fn body_server(body: Vec<u8>) -> std::net::SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await;
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = s.write_all(head.as_bytes()).await;
            let _ = s.write_all(&body).await;
        }
    });
    addr
}

#[tokio::test]
async fn the_upstream_body_size_is_recorded_but_never_sent_to_the_agent() {
    // Text: the size of the body as received, before scrubbing.
    let addr = body_server(vec![b'a'; 700]).await;
    let resp = fwd("GET", &format!("http://{addr}/"), "127.0.0.1")
        .await
        .unwrap();
    assert_eq!(resp.upstream_bytes, 700);
    assert_eq!(resp.body_encoding, "utf8");
    // Bytes that are not text: the size of the bytes, not of their base64.
    let addr = body_server(vec![0xff; 30]).await;
    let resp = fwd("GET", &format!("http://{addr}/"), "127.0.0.1")
        .await
        .unwrap();
    assert_eq!(resp.upstream_bytes, 30);
    assert_eq!(resp.body_encoding, "base64");
    assert!(resp.body.len() > 30);
    // It is bookkeeping for the event: the response the agent gets has no
    // such field (the API description does not list one).
    let json = serde_json::to_value(&resp).unwrap();
    assert!(json.get("upstream_bytes").is_none(), "{json}");
}

// ── What a response to a card forward is scrubbed of ─────────────────────────

fn answer(body: &[u8], headers: &[(&str, &str)]) -> UpstreamResponse {
    let mut map = reqwest::header::HeaderMap::new();
    for (k, v) in headers {
        map.insert(
            reqwest::header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
            reqwest::header::HeaderValue::from_str(v).unwrap(),
        );
    }
    UpstreamResponse {
        status: 200,
        headers: map,
        body: Zeroizing::new(body.to_vec()),
    }
}

#[test]
fn a_card_forward_scrubs_card_shapes_from_headers_and_text_and_withholds_binary() {
    let pan = crate::test_values::random_card_number();
    let json = serde_json::json!({"cvv": "123", "n": pan, "ok": true}).to_string();
    let up = answer(json.as_bytes(), &[("x-card", &pan)]);

    let plain = render_response(&up, &[], false);
    assert!(plain.body.contains(&pan), "not a card forward: untouched");
    assert!(plain.headers["x-card"].contains(&pan));

    let scrubbed = render_response(&up, &[], true);
    assert!(!scrubbed.body.contains(&pan));
    assert!(!scrubbed.headers["x-card"].contains(&pan));
    let body: serde_json::Value = serde_json::from_str(&scrubbed.body).unwrap();
    assert_eq!(body["cvv"], "[REDACTED]");
    assert_eq!(body["n"], "[REDACTED]");
    assert_eq!(body["ok"], true);

    // A body that is not valid UTF-8 is withheld whole: a security code in
    // it could be written in any encoding.
    let mut binary = vec![0xff, 0xfe];
    binary.extend_from_slice(pan.as_bytes());
    binary.extend_from_slice(b"\"cvv\":\"123\"");
    let up = answer(&binary, &[]);
    let withheld = render_response(&up, &[], true);
    assert_eq!(withheld.body_encoding, "utf8");
    assert_eq!(withheld.body, CARD_BINARY_WITHHELD);
    assert_eq!(withheld.upstream_bytes, binary.len());
    let untouched = render_response(&up, &[], false);
    assert_eq!(STANDARD.decode(&untouched.body).unwrap(), binary);

    // The exact-value scrub runs first and replaces a stored card number
    // under a bare `number`; the object is still a card, so its bare `code`
    // goes too.
    let code = crate::test_values::random_digits(3);
    let echoed = serde_json::json!({"card": {"number": pan, "code": code}}).to_string();
    let up = answer(echoed.as_bytes(), &[]);
    let scrubbed = render_response(&up, &[Secret::redacted(&pan)], true);
    let body: serde_json::Value = serde_json::from_str(&scrubbed.body).unwrap();
    assert_eq!(body["card"]["number"], "[REDACTED]");
    assert_eq!(body["card"]["code"], "[REDACTED]");
    assert!(!scrubbed.body.contains(&code));

    // A body with nothing in it keeps its exact bytes.
    let calm = "{ \"a\" : 1,  \"id\": 1700000000000 }";
    let up = answer(calm.as_bytes(), &[]);
    assert_eq!(render_response(&up, &[], true).body, calm);
}

#[test]
fn a_response_header_whose_name_holds_a_secret_or_is_hop_by_hop_is_left_out() {
    let secret = crate::test_values::random_secret();
    let pan = crate::test_values::random_card_number();
    let up = answer(
        b"{}",
        &[
            (&format!("x-{secret}"), "harmless"),
            (&format!("x-{pan}"), "harmless"),
            ("connection", "x-hop, Keep-Alive"),
            ("x-hop", "per-connection"),
            ("x-kept", "end-to-end"),
        ],
    );
    let out = render_response(&up, &[Secret::redacted(&secret)], false);
    let names: Vec<&str> = out.headers.keys().map(String::as_str).collect();
    assert!(!names.iter().any(|n| n.contains(&secret)), "{names:?}");
    assert!(
        !names.contains(&"connection") && !names.contains(&"x-hop"),
        "{names:?}"
    );
    assert!(names.contains(&"x-kept"), "{names:?}");
    // Not a card forward: a card-shaped name is not looked for.
    assert!(names.iter().any(|n| n.contains(&pan)), "{names:?}");
    let card = render_response(&up, &[Secret::redacted(&secret)], true);
    assert!(!card.headers.keys().any(|n| n.contains(&pan)));
}
