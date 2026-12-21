use super::*;
use crate::config::{Config, UnlockMode};
use crate::proxy::scrub::Secret;

/// [`super::render_response`], given the secrets themselves.
fn render_response(
    up: &UpstreamResponse,
    secrets: &[Secret<'_>],
    card: bool,
    redact: &RedactSet,
) -> ProxyResponse {
    super::render_response(up, &ScrubSet::new(secrets), card, redact)
}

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
        connections: Default::default(),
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
        audit: Default::default(),
        crypto: Default::default(),
        ssh: Default::default(),
    }))
}

fn limits() -> ForwardLimits {
    ForwardLimits {
        timeout: Duration::from_secs(5),
        max_response_bytes: 1024,
        tls: Arc::new(
            crate::tls::client_config(
                crate::tls::Profile::Compatible,
                crate::tls::Class::Forward,
                crate::tls::public_roots(),
            )
            .unwrap(),
        ),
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
    Ok(render_response(
        &up,
        &[],
        false,
        &crate::redact::RedactSet::default(),
    ))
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
        tls: None,
    }
}

#[test]
fn a_card_forward_scrubs_card_shapes_from_headers_and_text_and_withholds_binary() {
    let pan = crate::test_values::random_card_number();
    let json = serde_json::json!({"cvv": "123", "n": pan, "ok": true}).to_string();
    let up = answer(json.as_bytes(), &[("x-card", &pan)]);

    let plain = render_response(&up, &[], false, &crate::redact::RedactSet::default());
    assert!(plain.body.contains(&pan), "not a card forward: untouched");
    assert!(plain.headers["x-card"].contains(&pan));

    let scrubbed = render_response(&up, &[], true, &crate::redact::RedactSet::default());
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
    let withheld = render_response(&up, &[], true, &crate::redact::RedactSet::default());
    assert_eq!(withheld.body_encoding, "utf8");
    assert_eq!(withheld.body, CARD_BINARY_WITHHELD);
    assert_eq!(withheld.upstream_bytes, binary.len());
    let untouched = render_response(&up, &[], false, &crate::redact::RedactSet::default());
    assert_eq!(STANDARD.decode(&untouched.body).unwrap(), binary);

    // The exact-value scrub runs first and replaces a stored card number
    // under a bare `number`; the object is still a card, so its bare `code`
    // goes too.
    let code = crate::test_values::random_digits(3);
    let echoed = serde_json::json!({"card": {"number": pan, "code": code}}).to_string();
    let up = answer(echoed.as_bytes(), &[]);
    let scrubbed = render_response(
        &up,
        &[Secret::redacted(&pan)],
        true,
        &crate::redact::RedactSet::default(),
    );
    let body: serde_json::Value = serde_json::from_str(&scrubbed.body).unwrap();
    assert_eq!(body["card"]["number"], "[REDACTED]");
    assert_eq!(body["card"]["code"], "[REDACTED]");
    assert!(!scrubbed.body.contains(&code));

    // A body with nothing in it keeps its exact bytes.
    let calm = "{ \"a\" : 1,  \"id\": 1700000000000 }";
    let up = answer(calm.as_bytes(), &[]);
    assert_eq!(
        render_response(&up, &[], true, &crate::redact::RedactSet::default()).body,
        calm
    );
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
    let out = render_response(
        &up,
        &[Secret::redacted(&secret)],
        false,
        &crate::redact::RedactSet::default(),
    );
    let names: Vec<&str> = out.headers.keys().map(String::as_str).collect();
    assert!(!names.iter().any(|n| n.contains(&secret)), "{names:?}");
    assert!(
        !names.contains(&"connection") && !names.contains(&"x-hop"),
        "{names:?}"
    );
    assert!(names.contains(&"x-kept"), "{names:?}");
    // Not a card forward: a card-shaped name is not looked for.
    assert!(names.iter().any(|n| n.contains(&pan)), "{names:?}");
    let card = render_response(
        &up,
        &[Secret::redacted(&secret)],
        true,
        &crate::redact::RedactSet::default(),
    );
    assert!(!card.headers.keys().any(|n| n.contains(&pan)));
}

// ── No Ferrowarden credential reaches a target ───────────────────────────────

fn with_headers(headers: &[(&str, &str)]) -> ProxyRequest {
    ProxyRequest {
        method: "GET".to_string(),
        url: "http://x".to_string(),
        headers: headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        body: None,
    }
}

#[test]
fn the_headers_of_a_forwarded_request_are_capped_at_64_kib_in_total() {
    let limit = super::MAX_HEADER_BYTES;
    assert_eq!(limit, 64 * 1024);
    // Names and values are both counted: exactly the limit passes.
    let name = "X-Big";
    let at_limit = with_headers(&[(name, &"a".repeat(limit - name.len()))]);
    assert!(at_limit.validate().is_ok());
    assert!(at_limit.check_no_ferrowarden_credentials(&["k"]).is_ok());
    // One byte more is refused with the ordinary 400, before any scan.
    let over = with_headers(&[(name, &"a".repeat(limit - name.len() + 1))]);
    for result in [
        over.validate(),
        over.check_header_size(),
        over.check_no_ferrowarden_credentials(&["k"]),
    ] {
        let err = result.unwrap_err();
        assert!(matches!(err, FerroError::InvalidRequest(_)));
        assert_eq!(err.status_code(), reqwest::StatusCode::BAD_REQUEST);
        assert_eq!(err.approval_code(), None);
        let text = err.to_string();
        assert!(text.contains(&(limit + 1).to_string()) && text.contains(&limit.to_string()));
        assert!(
            !text.contains("X-Big") && !text.contains("aaaa"),
            "no header in it"
        );
    }
    // The sum is over all headers, not each one.
    let half = "b".repeat(limit / 2);
    assert!(with_headers(&[("A", &half), ("B", &half)])
        .validate()
        .is_err());
    assert!(
        with_headers(&[("A", &half[..half.len() - 2]), ("B", &half)])
            .validate()
            .is_ok()
    );
    // A 2 MiB value is refused at once, not scanned.
    let huge = with_headers(&[("X-Huge", &"c".repeat(2 * 1024 * 1024))]);
    assert!(huge.validate().is_err());
    assert!(huge.check_no_ferrowarden_credentials(&["k"]).is_err());
}

#[test]
fn headers_named_for_a_ferrowarden_key_are_refused_in_any_case() {
    for name in ["x-agent-key", "X-Agent-Key", "X-ADMIN-KEY", "x-admin-key"] {
        let err = with_headers(&[(name, "anything")])
            .check_no_ferrowarden_credentials(&[])
            .unwrap_err();
        assert!(matches!(err, FerroError::ForbiddenHeader(_)), "{name}");
        assert_eq!(err.approval_code(), Some("forbidden_header"));
        assert_eq!(err.status_code(), reqwest::StatusCode::BAD_REQUEST);
    }
}

#[test]
fn a_value_that_carries_the_agent_or_admin_key_is_refused_in_any_header() {
    let agent = crate::test_values::random_secret();
    let admin = crate::test_values::random_secret();
    let secrets = [agent.as_str(), admin.as_str()];
    let b64 = |s: &str| STANDARD.encode(s);
    let cases = [
        agent.clone(),
        format!("Bearer {admin}"),
        format!("prefix-{agent}-suffix"),
        format!("token={}", urlencoding::encode(&agent)),
        b64(&admin),
        format!("Basic {}", b64(&format!("someone:{agent}"))),
        format!("basic {}", b64(&format!("{admin}:x"))),
    ];
    for value in &cases {
        let err = with_headers(&[("X-Anything", value)])
            .check_no_ferrowarden_credentials(&secrets)
            .unwrap_err();
        let text = err.to_string();
        assert!(matches!(err, FerroError::ForbiddenHeader(_)));
        // The answer names the header, never the value.
        assert!(!text.contains(agent.as_str()) && !text.contains(admin.as_str()));
        assert!(text.contains("X-Anything"), "{text}");
    }
}

#[test]
fn ordinary_headers_pass_the_ferrowarden_credential_check() {
    let agent = crate::test_values::random_secret();
    let other = crate::test_values::random_secret();
    let basic = format!("Basic {}", STANDARD.encode(format!("user:{other}")));
    let req = with_headers(&[
        ("Authorization", "Bearer {{vault:github}}"),
        ("Accept", "application/json"),
        ("X-Other", &other),
        ("Authorization-Extra", &basic),
        ("X-Agent-Key-Note", "a header that only starts like it"),
    ]);
    assert!(req.check_no_ferrowarden_credentials(&[&agent]).is_ok());
    // An empty secret never matches.
    assert!(with_headers(&[("a", "b")])
        .check_no_ferrowarden_credentials(&[""])
        .is_ok());
}

#[test]
fn the_constant_time_search_agrees_with_the_ordinary_one() {
    for (hay, needle) in [
        ("abcdef", "cde"),
        ("abcdef", "abcdef"),
        ("abcdef", "abcdefg"),
        ("abcdef", "xyz"),
        ("aaa", "aa"),
        ("", "a"),
        ("a", ""),
    ] {
        assert_eq!(
            contains_ct(hay.as_bytes(), needle.as_bytes()),
            !needle.is_empty() && hay.contains(needle),
            "{hay} {needle}"
        );
    }
}

// ── What the client does and does not do (docs/security.md) ──────────────────

/// A server that records the head of every request it gets and answers each
/// with `reply` (a full HTTP response).
async fn recording_server(
    reply: String,
) -> (std::net::SocketAddr, Arc<std::sync::Mutex<Vec<String>>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let log = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let mut buf = vec![0u8; 8192];
            let n = s.read(&mut buf).await.unwrap_or(0);
            log.lock()
                .unwrap()
                .push(String::from_utf8_lossy(&buf[..n]).into_owned());
            let _ = s.write_all(reply.as_bytes()).await;
        }
    });
    (addr, seen)
}

fn ok_reply() -> String {
    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_string()
}

fn zheaders(pairs: &[(&str, &str)]) -> ZeroizingHeaders {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), Zeroizing::new(v.to_string())))
        .collect()
}

#[tokio::test]
async fn a_redirect_is_returned_to_the_agent_and_never_followed() {
    let (target, target_seen) = recording_server(ok_reply()).await;
    let (redirector, _) = recording_server(format!(
        "HTTP/1.1 302 Found\r\nLocation: http://{target}/elsewhere\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    ))
    .await;
    let up = send_request(
        "GET",
        &Url::parse(&format!("http://{redirector}/")).unwrap(),
        zheaders(&[("X-Carried", "a header a redirect must not carry")]),
        None,
        &policy("127.0.0.1"),
        &limits(),
    )
    .await
    .unwrap();
    assert_eq!(up.status, 302);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(target_seen.lock().unwrap().is_empty(), "redirect followed");
}

#[tokio::test]
async fn x_fw_and_hop_by_hop_headers_are_not_forwarded() {
    let (target, seen) = recording_server(ok_reply()).await;
    send_request(
        "GET",
        &Url::parse(&format!("http://{target}/")).unwrap(),
        zheaders(&[
            ("X-FW-Internal", "one"),
            ("x-fw-other", "two"),
            ("Keep-Alive", "timeout=5"),
            ("X-Kept", "three"),
        ]),
        None,
        &policy("127.0.0.1"),
        &limits(),
    )
    .await
    .unwrap();
    let head = seen.lock().unwrap()[0].to_ascii_lowercase();
    assert!(head.contains("x-kept: three"), "{head}");
    assert!(!head.contains("x-fw-"), "{head}");
    assert!(!head.contains("keep-alive"), "{head}");
}

#[tokio::test]
async fn proxy_environment_variables_are_ignored() {
    let (proxy, proxy_seen) = recording_server(ok_reply()).await;
    let (target, target_seen) = recording_server(ok_reply()).await;
    // Only this test touches these variables; they are put back at the end.
    let names = ["HTTP_PROXY", "http_proxy", "ALL_PROXY"];
    let before: Vec<_> = names.iter().map(|k| (*k, std::env::var(k).ok())).collect();
    for k in names {
        std::env::set_var(k, format!("http://{proxy}"));
    }
    let result = send_request(
        "GET",
        &Url::parse(&format!("http://{target}/")).unwrap(),
        HashMap::new(),
        None,
        &policy("127.0.0.1"),
        &limits(),
    )
    .await;
    for (k, v) in &before {
        match v {
            Some(v) => std::env::set_var(k, v),
            None => std::env::remove_var(k),
        }
    }
    result.unwrap();
    assert_eq!(target_seen.lock().unwrap().len(), 1);
    assert!(proxy_seen.lock().unwrap().is_empty(), "proxy was used");
}

// ── Routing headers (docs/security.md, property 13) ──────────────────────────

#[test]
fn a_header_that_names_the_host_is_refused_in_any_case() {
    for name in [
        "Host",
        "host",
        "HOST",
        "X-Forwarded-Host",
        "x-FORWARDED-host",
        "Forwarded",
        "FORWARDED",
        "X-Original-URL",
        "x-original-url",
        "X-Rewrite-URL",
        "X-REWRITE-url",
    ] {
        let err = with_headers(&[("Accept", "*/*"), (name, "other.example")])
            .check_no_routing_headers()
            .unwrap_err();
        assert!(matches!(err, FerroError::ForbiddenHeader(_)), "{name}");
        let text = err.to_string();
        assert!(text.contains(name), "{text}");
        assert!(!text.contains("other.example"), "{text}");
    }
    // Names that only look like them pass.
    assert!(
        with_headers(&[("X-Host", "a"), ("Hostname", "b"), ("Forwarded-For", "c")])
            .check_no_routing_headers()
            .is_ok()
    );
}

// ── Content coding and ranges (docs/security.md, properties 8 and 20) ────────

fn head_of(seen: &Arc<std::sync::Mutex<Vec<String>>>) -> String {
    seen.lock().unwrap()[0].to_ascii_lowercase()
}

#[tokio::test]
async fn accept_encoding_is_always_identity() {
    let (target, seen) = recording_server(ok_reply()).await;
    send_request(
        "GET",
        &Url::parse(&format!("http://{target}/")).unwrap(),
        zheaders(&[
            ("Accept-Encoding", "gzip, br"),
            ("accept-encoding", "deflate"),
        ]),
        None,
        &policy("127.0.0.1"),
        &limits(),
    )
    .await
    .unwrap();
    let head = head_of(&seen);
    assert_eq!(head.matches("accept-encoding").count(), 1, "{head}");
    assert!(head.contains("accept-encoding: identity"), "{head}");
    assert!(
        !head.contains("gzip") && !head.contains("deflate"),
        "{head}"
    );
}

#[tokio::test]
async fn accept_encoding_is_identity_when_the_agent_sent_none() {
    let (target, seen) = recording_server(ok_reply()).await;
    send_request(
        "GET",
        &Url::parse(&format!("http://{target}/")).unwrap(),
        HashMap::new(),
        None,
        &policy("127.0.0.1"),
        &limits(),
    )
    .await
    .unwrap();
    assert!(head_of(&seen).contains("accept-encoding: identity"));
}

#[tokio::test]
async fn range_and_if_range_are_not_forwarded() {
    let (target, seen) = recording_server(ok_reply()).await;
    send_request(
        "GET",
        &Url::parse(&format!("http://{target}/")).unwrap(),
        zheaders(&[
            ("Range", "bytes=0-9"),
            ("if-range", "\"etag\""),
            ("X-Kept", "yes"),
        ]),
        None,
        &policy("127.0.0.1"),
        &limits(),
    )
    .await
    .unwrap();
    let head = head_of(&seen);
    assert!(!head.contains("range"), "{head}");
    assert!(head.contains("x-kept: yes"), "{head}");
}

fn encoded_reply(coding: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: {coding}\r\nContent-Length: 14\r\nConnection: close\r\n\r\n{{\"a\":\"secret\"}}"
    )
}

#[tokio::test]
async fn an_encoded_response_is_withheld_whatever_the_request_asked() {
    for coding in [
        "gzip",
        "GZIP",
        "br",
        "deflate",
        "identity, gzip",
        "gzip, br",
        "x-unknown",
    ] {
        let (target, _) = recording_server(encoded_reply(coding)).await;
        let up = send_request(
            "GET",
            &Url::parse(&format!("http://{target}/")).unwrap(),
            zheaders(&[("Accept-Encoding", "gzip")]),
            None,
            &policy("127.0.0.1"),
            &limits(),
        )
        .await
        .unwrap();
        assert!(up.is_content_encoded(), "{coding}");
        for card in [false, true] {
            let out = render_response(&up, &[], card, &crate::redact::RedactSet::default());
            assert_eq!(out.body, ENCODED_BODY_WITHHELD, "{coding}");
            assert_eq!(out.body_encoding, "utf8");
            assert!(
                !out.headers
                    .keys()
                    .any(|n| n.eq_ignore_ascii_case("content-encoding")),
                "{coding}: {:?}",
                out.headers
            );
            // The rest of the answer is returned.
            assert_eq!(out.status, 200);
            assert!(out.headers.contains_key("content-type"));
        }
    }
}

#[tokio::test]
async fn an_identity_response_is_returned_as_before() {
    for coding in ["identity", "Identity"] {
        let (target, _) = recording_server(encoded_reply(coding)).await;
        let up = send_request(
            "GET",
            &Url::parse(&format!("http://{target}/")).unwrap(),
            HashMap::new(),
            None,
            &policy("127.0.0.1"),
            &limits(),
        )
        .await
        .unwrap();
        assert!(!up.is_content_encoded());
        let out = render_response(&up, &[], false, &crate::redact::RedactSet::default());
        assert_eq!(out.body, r#"{"a":"secret"}"#);
        assert!(out.headers.contains_key("content-encoding"));
    }
}

#[tokio::test]
async fn a_response_that_grows_the_buffer_arrives_whole() {
    // No Content-Length: the buffer starts at 8 KiB and grows.
    let body = "x".repeat(20 * 1024);
    let reply = format!("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{body}");
    let (target, _) = recording_server(reply).await;
    let up = send_request(
        "GET",
        &Url::parse(&format!("http://{target}/")).unwrap(),
        HashMap::new(),
        None,
        &policy("127.0.0.1"),
        &ForwardLimits {
            max_response_bytes: 64 * 1024,
            ..limits()
        },
    )
    .await
    .unwrap();
    assert!(up.body.as_slice() == body.as_bytes());
}

// ── Failures of the forward itself ───────────────────────────────────────────

/// A server that reads the request, writes `reply`, and then either keeps the
/// connection open (a target that stops answering) or closes it.
async fn scripted_server(reply: Vec<u8>, hold: bool) -> std::net::SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf).await;
            let _ = s.write_all(&reply).await;
            if hold {
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        }
    });
    addr
}

/// Send a bare GET to `url` (allowed as 127.0.0.1) and return the error.
async fn send_failure(url: &str, headers: ZeroizingHeaders, limits: &ForwardLimits) -> FerroError {
    match send_request(
        "GET",
        &Url::parse(url).unwrap(),
        headers,
        None,
        &policy("127.0.0.1"),
        limits,
    )
    .await
    {
        Ok(_) => panic!("the forward must fail"),
        Err(e) => e,
    }
}

fn forward_failed(err: FerroError) -> String {
    match err {
        FerroError::ForwardFailed(m) => m,
        other => panic!("expected ForwardFailed, got {other:?}"),
    }
}

#[tokio::test]
async fn a_target_url_with_no_port_is_refused_before_a_client_is_built() {
    // `file:` has no default port: refused, whatever the caller checked.
    let err = send_failure("file:///etc/hostname", HashMap::new(), &limits()).await;
    assert!(
        matches!(&err, FerroError::InvalidTargetUrl(m) if m.contains("no port")),
        "{err:?}"
    );
}

#[tokio::test]
async fn a_header_name_or_value_the_library_cannot_carry_is_refused_without_naming_it() {
    let addr = scripted_server(ok_reply().into_bytes(), false).await;
    let url = format!("http://{addr}/");
    let marker = crate::test_values::random_secret();
    for headers in [
        // A name with a space.
        vec![("bad name", marker.as_str())],
        // A value with a line break.
        vec![("X-Ok", "a\r\nb")],
    ] {
        let headers: ZeroizingHeaders = headers
            .iter()
            .map(|(k, v)| (k.to_string(), Zeroizing::new(format!("{v}{marker}"))))
            .collect();
        let m = forward_failed(send_failure(&url, headers, &limits()).await);
        assert_eq!(m, INVALID_HEADERS);
        assert!(!m.contains(&marker));
    }
}

#[tokio::test]
async fn a_response_that_declares_more_than_the_limit_is_refused_unread() {
    // limits() allows 1024 bytes.
    let addr = body_server(vec![b'a'; 4096]).await;
    let err = send_failure(&format!("http://{addr}/"), HashMap::new(), &limits()).await;
    assert!(matches!(err, FerroError::ResponseTooLarge(1024)), "{err:?}");
}

#[tokio::test]
async fn a_response_that_grows_past_the_limit_without_declaring_it_is_cut_off() {
    // No Content-Length: only the bytes as they arrive show the size.
    let reply = format!(
        "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{}",
        "a".repeat(4096)
    );
    let addr = scripted_server(reply.into_bytes(), false).await;
    let err = send_failure(&format!("http://{addr}/"), HashMap::new(), &limits()).await;
    assert!(matches!(err, FerroError::ResponseTooLarge(1024)), "{err:?}");
}

#[tokio::test]
async fn each_kind_of_send_failure_has_its_own_message_and_names_no_url() {
    let marker = crate::test_values::random_secret();

    // A target that never answers: the timeout.
    let slow = scripted_server(Vec::new(), true).await;
    let quick = ForwardLimits {
        timeout: Duration::from_millis(300),
        ..limits()
    };
    let m = forward_failed(
        send_failure(
            &format!("http://{slow}/?k={marker}"),
            HashMap::new(),
            &quick,
        )
        .await,
    );
    assert_eq!(m, "request to target timed out");

    // A body cut short: the connection closes before the declared length.
    let cut = scripted_server(
        b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\n0123456789".to_vec(),
        false,
    )
    .await;
    let m = forward_failed(
        send_failure(
            &format!("http://{cut}/?k={marker}"),
            HashMap::new(),
            &limits(),
        )
        .await,
    );
    assert_eq!(m, "failed to read target response");

    // A target that closes the connection without answering.
    let mute = scripted_server(Vec::new(), false).await;
    let m = forward_failed(
        send_failure(
            &format!("http://{mute}/?k={marker}"),
            HashMap::new(),
            &limits(),
        )
        .await,
    );
    assert_eq!(m, "request to target failed");

    // A scheme the client does not speak: it refuses to build the request.
    let m = forward_failed(send_failure("ftp://127.0.0.1/?k=1", HashMap::new(), &limits()).await);
    assert_eq!(m, "invalid request (check header names and values)");

    assert!(!m.contains(&marker));
}

#[tokio::test]
async fn the_debug_text_of_a_send_error_is_its_causes_and_never_its_url() {
    // An error with a cause: the causes, joined.
    let err = crate::test_tls::public_client()
        .get("ftp://127.0.0.1/?k=hidden")
        .send()
        .await
        .unwrap_err();
    let text = err.without_url_ref();
    assert!(text.contains("scheme"), "{text}");
    assert!(
        !text.contains("hidden") && !text.contains("127.0.0.1"),
        "{text}"
    );

    // An error with no cause at all (a status error): a fixed text.
    let resp = reqwest::Response::from(
        axum::http::Response::builder()
            .status(500)
            .body(String::new())
            .unwrap(),
    );
    let err = resp.error_for_status().unwrap_err();
    assert_eq!(err.without_url_ref(), "unknown error");
}

#[test]
fn a_content_encoding_header_that_is_not_text_counts_as_encoded() {
    // Unreadable means unknown, and an unknown coding is withheld.
    let mut up = answer(b"{}", &[]);
    up.headers.insert(
        reqwest::header::CONTENT_ENCODING,
        reqwest::header::HeaderValue::from_bytes(&[0xff, 0xfe]).unwrap(),
    );
    assert!(up.is_content_encoded());
}

#[test]
fn an_unpadded_or_url_safe_basic_value_that_carries_the_agent_key_is_refused() {
    use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    let agent = crate::test_values::random_secret();
    let secrets = [agent.as_str()];
    // 40 bytes: padded, it would end in `==`. "???" encodes as `Pz8/`, `Pz8_`
    // URL-safe; 37 bytes need padding too.
    let unpadded = STANDARD_NO_PAD.encode(format!("someone:{agent}"));
    let url_user = format!("???:{agent}~");
    let cases = [
        unpadded,
        URL_SAFE.encode(&url_user),
        URL_SAFE_NO_PAD.encode(&url_user),
    ];
    for token in &cases {
        let value = format!("Basic {token}");
        assert!(
            with_headers(&[("Authorization", value.as_str())])
                .check_no_ferrowarden_credentials(&secrets)
                .is_err(),
            "a Basic form was let through"
        );
    }
}

#[test]
fn a_basic_value_that_is_not_base64_is_checked_as_it_is_and_not_decoded() {
    let agent = crate::test_values::random_secret();
    let secrets = [agent.as_str()];
    // Undecodable: nothing to find inside it, so it passes.
    assert!(with_headers(&[("Authorization", "Basic !!!not-base64!!!")])
        .check_no_ferrowarden_credentials(&secrets)
        .is_ok());
    // The same undecodable form that carries the secret as it is: refused.
    let carrying = format!("Basic !!!{agent}!!!");
    assert!(with_headers(&[("Authorization", carrying.as_str())])
        .check_no_ferrowarden_credentials(&secrets)
        .is_err());
}

/// Limits whose TLS trusts `ca_pem` only.
fn limits_trusting(ca_pem: &str) -> ForwardLimits {
    let roots =
        crate::tls::roots_of(&crate::tls::parse_pem_certs(ca_pem.as_bytes(), "test CA").unwrap())
            .unwrap();
    ForwardLimits {
        tls: Arc::new(
            crate::tls::client_config(
                crate::tls::Profile::Compatible,
                crate::tls::Class::Forward,
                roots,
            )
            .unwrap(),
        ),
        ..limits()
    }
}

/// #112: a forward reports what its own handshake with the target
/// negotiated: the hybrid with a post-quantum target, P-384 with a
/// classical one, and nothing over plain HTTP.
#[tokio::test]
async fn a_forward_reports_the_tls_its_handshake_negotiated() {
    for (profile, group) in [
        (crate::tls::Profile::Compatible, "X25519MLKEM768"),
        (crate::tls::Profile::Cnsa1, "secp384r1"),
    ] {
        let server = crate::test_tls::serve_with_profile(profile).await;
        let up = send_request(
            "GET",
            &Url::parse(&server.url()).unwrap(),
            HashMap::new(),
            None,
            &policy("localhost"),
            &limits_trusting(&server.ca_pem),
        )
        .await
        .unwrap();
        assert_eq!(up.status, 200);
        let tls = render_response(&up, &[], false, &crate::redact::RedactSet::default())
            .tls
            .expect("a TLS forward");
        assert_eq!((tls.version, tls.group), ("1.3", group), "{profile:?}");
        assert_eq!(tls.cipher, Some("TLS_AES_256_GCM_SHA384"), "{profile:?}");
        assert_eq!(
            tls.post_quantum(),
            profile == crate::tls::Profile::Compatible
        );
    }
}

// A used secret that is also the name of a member the rules name: scrubbing
// the secret would rename the member, so the rules read the body first.
#[test]
fn a_member_is_redacted_even_when_its_name_is_a_scrubbed_secret() {
    let name = crate::test_values::random_secret();
    let value = crate::test_values::random_secret();
    let rules = crate::redact::RedactSpec {
        json_fields: vec![name.clone()],
        patterns: vec![],
    }
    .compile()
    .unwrap();
    let body = format!(r#"{{"{name}":"{value}"}}"#);
    let up = answer(body.as_bytes(), &[]);
    let out = render_response(&up, &[Secret::redacted(&name)], false, &rules);
    assert!(!out.body.contains(&value), "the member's value is left");
    // The same bytes as a body that is not text.
    let mut raw = vec![0xff];
    raw.extend_from_slice(body.as_bytes());
    let up = answer(&raw, &[]);
    let out = render_response(&up, &[Secret::redacted(&name)], false, &rules);
    assert_eq!(out.body, REDACT_BINARY_WITHHELD);
}

#[test]
fn headers_that_name_another_host_or_method_are_refused() {
    for name in [
        "Host",
        "X-Original-URL",
        "X-HTTP-Method-Override",
        "x-http-method",
        "X-Method-Override",
        "X_HTTP_Method_Override",
        "X_Forwarded_Host",
    ] {
        let request: ProxyRequest = serde_json::from_value(serde_json::json!({
            "method": "POST", "url": "http://h/", "headers": { name: "DELETE" }
        }))
        .unwrap();
        let err = request.check_no_routing_headers().unwrap_err();
        assert!(matches!(err, FerroError::ForbiddenHeader(_)), "{name}");
    }
    let request: ProxyRequest = serde_json::from_value(serde_json::json!({
        "method": "POST", "url": "http://h/", "headers": { "X-Method": "a" }
    }))
    .unwrap();
    assert!(request.check_no_routing_headers().is_ok());
}

#[test]
fn a_header_sent_more_than_once_keeps_every_value_scrubbed() {
    let secret = crate::test_values::random_secret();
    let mut headers = HeaderMap::new();
    for (name, value) in [
        ("link", "<a>".to_string()),
        ("link", "<b>".to_string()),
        ("set-cookie", format!("sid={secret}; Path=/")),
        (
            "set-cookie",
            "lang=en; Expires=Thu, 01 Jan 2026 00:00:00 GMT".to_string(),
        ),
        ("x-one", "1".to_string()),
    ] {
        headers.append(
            reqwest::header::HeaderName::from_static(name),
            value.parse().unwrap(),
        );
    }
    let up = UpstreamResponse {
        status: 200,
        headers,
        body: b"{}".to_vec().into(),
        tls: None,
    };
    let out = render_response(
        &up,
        &[Secret::redacted(&secret)],
        false,
        &RedactSet::default(),
    );
    assert_eq!(out.headers["link"], "<a>, <b>");
    assert_eq!(
        out.headers["set-cookie"],
        "sid=[REDACTED]; Path=/\nlang=en; Expires=Thu, 01 Jan 2026 00:00:00 GMT"
    );
    assert_eq!(out.headers["x-one"], "1");
}

#[test]
fn a_secret_that_joining_repeated_values_would_make_is_not_returned() {
    let (a, b) = (
        crate::test_values::random_secret(),
        crate::test_values::random_secret(),
    );
    let mut headers = HeaderMap::new();
    for (name, value) in [("x-echo", &a), ("x-echo", &b), ("x-other", &a)] {
        headers.append(
            reqwest::header::HeaderName::from_static(name),
            value.parse().unwrap(),
        );
    }
    let up = UpstreamResponse {
        status: 200,
        headers,
        body: b"{}".to_vec().into(),
        tls: None,
    };
    let whole = format!("{a}, {b}");
    let out = render_response(
        &up,
        &[Secret::redacted(&whole)],
        false,
        &RedactSet::default(),
    );
    assert!(out.headers["x-echo"] == crate::proxy::scrub::REDACTED);
    assert!(out.headers["x-other"] == a, "a part of it is no secret");
}

/// Who the token is for: a user, a password or both, with their escapes
/// decoded, as the HTTP client sends them (an API test compares the two).
#[test]
fn the_basic_token_of_a_url_holds_its_user_and_password_decoded() {
    for (url, pair) in [
        ("http://user:pa%20ss%2Fw@h/", "user:pa ss/w"),
        ("http://user@h/", "user:"),
        ("http://:word@h/", ":word"),
    ] {
        let token = basic_token(&Url::parse(url).unwrap()).unwrap();
        assert!(*token == STANDARD.encode(pair));
    }
    assert!(basic_token(&Url::parse("http://h/").unwrap()).is_none());
}

/// A redaction pattern that the values of a repeated header match only when
/// they are joined, as they are returned.
#[test]
fn a_pattern_that_the_joined_values_of_a_header_match_is_applied() {
    let redact = crate::redact::RedactSpec {
        json_fields: vec![],
        patterns: vec!["BEGIN, [A-Z]+, END".to_string()],
    }
    .compile()
    .unwrap();
    let mut headers = HeaderMap::new();
    for value in ["BEGIN", "CONFIDENTIAL", "END"] {
        headers.append("x-result", value.parse().unwrap());
    }
    headers.append("x-other", "BEGIN".parse().unwrap());
    let up = UpstreamResponse {
        status: 200,
        headers,
        body: b"{}".to_vec().into(),
        tls: None,
    };
    let out = render_response(&up, &[], false, &redact);
    assert!(!out.headers["x-result"].contains("CONFIDENTIAL"));
    assert_eq!(out.headers["x-other"], "BEGIN");
}

/// In answer to a card use, repeated values that join into a card code's
/// shape (`"cvv":` and `"123"` in two `Set-Cookie` headers) are not returned.
#[test]
fn a_card_shape_that_joined_values_make_is_not_returned() {
    let mut headers = HeaderMap::new();
    for value in ["\"cvv\":", "\"123\""] {
        headers.append("set-cookie", value.parse().unwrap());
    }
    let up = UpstreamResponse {
        status: 200,
        headers,
        body: b"{}".to_vec().into(),
        tls: None,
    };
    let out = render_response(&up, &[], true, &crate::redact::RedactSet::default());
    assert!(
        !out.headers["set-cookie"].contains("123"),
        "{:?}",
        out.headers
    );
}
