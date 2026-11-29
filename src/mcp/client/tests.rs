use super::*;

#[test]
fn request_id_must_be_plain() {
    assert_eq!(
        sanitize_request_id("0191a2b3-c4d5-7e6f-8a9b-0c1d2e3f4a5b").as_deref(),
        Some("0191a2b3-c4d5-7e6f-8a9b-0c1d2e3f4a5b")
    );
    assert_eq!(sanitize_request_id("a b"), None);
    assert_eq!(sanitize_request_id("<script>"), None);
    assert_eq!(sanitize_request_id(&"a".repeat(65)), None);
    assert_eq!(sanitize_request_id(""), None);
}

#[test]
fn redactor_replaces_key_and_prefix() {
    let base = Url::parse("https://f.example.com/pfx123abc").unwrap();
    let r = Redactor::new("KEY0123456789", &base);
    let s = r.scrub_error_text("bad KEY0123456789 at /pfx123abc/v1/forward");
    assert!(!s.contains("KEY0123456789") && !s.contains("pfx123abc"));
    // Success output only loses the key.
    let t = r.scrub_key("KEY0123456789 /pfx123abc");
    assert!(!t.contains("KEY0123456789") && t.contains("pfx123abc"));
    let mut v = serde_json::json!({"a": ["x KEY0123456789"], "KEY0123456789": 1});
    r.scrub_value(&mut v);
    assert!(!v.to_string().contains("KEY0123456789"));
}

/// Set in the child process of [`environment_proxies_never_see_the_agent_key`]:
/// the port of the proxy listener it inherits the proxy variables for.
const PROXY_CHILD: &str = "FERROWARDEN_MCP_TEST_PROXY_PORT";

/// The agent key must never be sent to an environment-configured proxy, even
/// for a loopback base URL (which is allowed over plain HTTP).
///
/// The proxy variables are set for a child run of this one test, never in
/// this process: changing the environment while other test threads read it
/// is a data race.
#[test]
fn environment_proxies_never_see_the_agent_key() {
    if std::env::var_os(PROXY_CHILD).is_some() {
        return tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(no_proxy_child());
    }
    let proxy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = proxy.local_addr().unwrap().port();
    let proxy_url = format!("http://127.0.0.1:{port}");
    // The listener stays open in the child only: this one is closed, and the
    // child binds the same port again (nothing else is told about it).
    drop(proxy);
    let mut child = std::process::Command::new(std::env::current_exe().unwrap());
    child
        .args([
            "--exact",
            "mcp::client::tests::environment_proxies_never_see_the_agent_key",
            "--test-threads=1",
        ])
        .env(PROXY_CHILD, port.to_string())
        .env_remove("NO_PROXY")
        .env_remove("no_proxy");
    for var in ["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"] {
        child.env(var, &proxy_url);
    }
    let out = child.output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "the child run failed:\n{stdout}");
    // The child really ran the check (a filter that matched nothing passes).
    assert!(
        stdout.contains("1 passed"),
        "the child ran no test:\n{stdout}"
    );
}

async fn no_proxy_child() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let port: u16 = std::env::var(PROXY_CHILD).unwrap().parse().unwrap();
    let proxy = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
    proxy.set_nonblocking(true).unwrap();
    let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();

    let config = Config::from_lookup(|name| {
        Ok(match name {
            "FERROWARDEN_URL" => Some(format!("http://127.0.0.1:{target_port}")),
            "FERROWARDEN_AGENT_KEY" => Some("KEY0123456789".to_string()),
            _ => None,
        })
    })
    .unwrap();
    let client = FerroClient::new(&config).unwrap();

    let server = tokio::spawn(async move {
        let (mut sock, _) = target.accept().await.unwrap();
        let mut buf = [0u8; 2048];
        let _ = sock.read(&mut buf).await;
        let _ = sock
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\n[]")
            .await;
    });
    let call = tokio::spawn(async move { client.list_credentials().await });
    let reached = tokio::time::timeout(std::time::Duration::from_secs(3), server).await;
    call.abort();
    assert!(
        matches!(reached, Ok(Ok(()))),
        "the request did not reach the target directly"
    );
    assert!(
        matches!(proxy.accept(), Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "the request went through the environment proxy"
    );
}
