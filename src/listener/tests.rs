use super::*;
use axum::routing::{get, post};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Short, so that the tests are; long enough that a busy machine reads a
/// whole request in it.
const HEADERS_IN: Duration = Duration::from_millis(1500);
/// The idle time, as far above the first limit as the real one is.
const IDLE: Duration = Duration::from_millis(6000);
/// When a connection that had to be closed has not been: far past it.
const PATIENCE: Duration = Duration::from_secs(30);

fn limits(max: usize, max_per_address: usize, proxies: &[&str]) -> Limits {
    Limits {
        connections: ConnectionsConfig {
            max,
            max_per_address,
        },
        proxies: Arc::new(proxies.iter().map(|p| Cidr::parse(p).unwrap()).collect()),
        first_request_timeout: HEADERS_IN,
        idle_timeout: IDLE,
    }
}

/// `/` answers at once, `/held` after twice the header timeout (an approval
/// that is waited for), `/upload` with the size of the body.
fn router() -> axum::Router {
    axum::Router::new()
        .route("/", get(|| async { "here" }))
        .route(
            "/held",
            get(|| async {
                tokio::time::sleep(HEADERS_IN * 2).await;
                "approved"
            }),
        )
        .route(
            "/upload",
            post(|body: axum::body::Bytes| async move { body.len().to_string() }),
        )
}

struct Running {
    addr: SocketAddr,
    stop: tokio::sync::watch::Sender<bool>,
    done: tokio::task::JoinHandle<io::Result<()>>,
}

async fn start(limits: Limits, tls: Option<RustlsConfig>) -> Running {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let done = tokio::spawn(serve_on("Test", router(), listener, tls, limits, stopped));
    Running { addr, stop, done }
}

/// What the server sends until it closes the connection, which it has to do
/// within [`PATIENCE`]. A reset is a close too.
async fn until_closed(stream: &mut TcpStream) -> String {
    let mut got = Vec::new();
    let _ = tokio::time::timeout(PATIENCE, stream.read_to_end(&mut got))
        .await
        .expect("the server closes the connection");
    String::from_utf8_lossy(&got).into_owned()
}

/// Read until `end` has arrived.
async fn until(stream: &mut TcpStream, end: &str) -> String {
    let mut got = Vec::new();
    let mut chunk = [0u8; 1024];
    while !String::from_utf8_lossy(&got).contains(end) {
        let n = tokio::time::timeout(PATIENCE, stream.read(&mut chunk))
            .await
            .expect("the server answers")
            .unwrap();
        assert!(n > 0, "closed before {end:?}");
        got.extend_from_slice(&chunk[..n]);
    }
    String::from_utf8_lossy(&got).into_owned()
}

#[tokio::test]
async fn a_client_that_does_not_finish_its_headers_is_disconnected() {
    let server = start(limits(10, 10, &[]), None).await;
    for sent in [
        // Nothing at all; headers with no end; the start of HTTP/2's preface.
        "",
        "GET / HTTP/1.1\r\nHost: x\r\nX-Slow: ",
        "PRI * HTTP/2.0\r\n",
    ] {
        let mut stream = TcpStream::connect(server.addr).await.unwrap();
        stream.write_all(sent.as_bytes()).await.unwrap();
        let got = until_closed(&mut stream).await;
        assert!(!got.contains("here"), "{sent:?}: {got}");
    }
    // One byte at a time does not help: the time is for all of them, and it
    // is the first request's, not the longer one of an idle connection.
    let mut stream = TcpStream::connect(server.addr).await.unwrap();
    let started = Instant::now();
    let mut bytes = "GET / HTTP/1.1\r\nX-Slow: "
        .bytes()
        .chain(b"a".iter().copied().cycle());
    while stream.write_all(&[bytes.next().unwrap()]).await.is_ok() {
        assert!(started.elapsed() < IDLE, "still open");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A reverse proxy sends the next request on a connection that has been idle.
#[tokio::test]
async fn a_kept_alive_connection_is_usable_after_the_first_limit_and_closed_in_the_end() {
    let server = start(limits(10, 10, &[]), None).await;
    let mut stream = TcpStream::connect(server.addr).await.unwrap();
    for idle in [Duration::ZERO, HEADERS_IN * 2] {
        tokio::time::sleep(idle).await;
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        until(&mut stream, "here").await;
    }
    // Headers that are never finished have the same limit as no headers.
    stream.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
    let started = Instant::now();
    until_closed(&mut stream).await;
    assert!(started.elapsed() > HEADERS_IN);
}

#[tokio::test]
async fn a_held_request_and_a_slow_upload_outlive_the_header_timeout() {
    let server = start(limits(10, 10, &[]), None).await;
    let mut stream = TcpStream::connect(server.addr).await.unwrap();
    stream
        .write_all(b"GET /held HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    until(&mut stream, "approved").await;
    // The same connection, for a body that takes longer than the timeout.
    stream
        .write_all(b"POST /upload HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\n")
        .await
        .unwrap();
    for _ in 0..5 {
        tokio::time::sleep(HEADERS_IN / 2).await;
        stream.write_all(b"x").await.unwrap();
    }
    until(&mut stream, "\r\n\r\n5").await;
    // Idle now: closed, with nothing more sent.
    assert_eq!(until_closed(&mut stream).await, "");
}

#[tokio::test]
async fn one_address_cannot_take_every_connection() {
    let server = start(limits(3, 2, &[]), None).await;
    let ask = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n";
    let mut held = Vec::new();
    for _ in 0..2 {
        let mut stream = TcpStream::connect(server.addr).await.unwrap();
        stream.write_all(ask).await.unwrap();
        until(&mut stream, "here").await;
        held.push(stream);
    }
    // From here the one left open would be closed for being idle after IDLE,
    // which would free a place too: the place has to come free well before.
    let quiet = Instant::now();
    // The third is closed without an answer.
    let mut third = TcpStream::connect(server.addr).await.unwrap();
    let _ = third.write_all(ask).await;
    assert_eq!(until_closed(&mut third).await, "");
    // A place is free again once one of the others is closed.
    drop(held.pop());
    loop {
        let mut again = TcpStream::connect(server.addr).await.unwrap();
        let _ = again
            .write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .await;
        let answered = until_closed(&mut again).await.contains("here");
        assert!(
            quiet.elapsed() < IDLE / 2,
            "no place came free while the other was open"
        );
        if answered {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[test]
fn a_trusted_proxy_has_only_the_limit_in_all_and_a_64_counts_as_one_address() {
    let gate = |max, per, proxies: &[&str]| {
        Arc::new(Gate {
            name: "Test",
            limits: limits(max, per, proxies),
            open: Mutex::default(),
        })
    };
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();

    let g = gate(3, 1, &["172.17.0.1"]);
    // The proxy as a dual-stack listener sees it.
    let a = g.enter(ip("172.17.0.1"));
    let b = g.enter(ip("::ffff:172.17.0.1"));
    assert!(a.is_some() && b.is_some());
    let c = g.enter(ip("10.0.0.1"));
    assert!(c.is_some());
    assert!(g.enter(ip("10.0.0.2")).is_none(), "the limit in all");
    drop(a);
    assert!(
        g.enter(ip("10.0.0.1")).is_none(),
        "the limit of one address"
    );
    assert!(g.enter(ip("::ffff:10.0.0.1")).is_none(), "the same address");
    assert!(g.enter(ip("10.0.0.2")).is_some());

    let g = gate(10, 1, &[]);
    let one = g.enter(ip("2001:db8:0:1::1"));
    assert!(one.is_some());
    assert!(g.enter(ip("2001:db8:0:1:ffff::2")).is_none());
    assert!(g.enter(ip("2001:db8:0:2::1")).is_some());
    drop(one);
    assert!(g.lock().by_address.is_empty());
    assert_eq!(g.lock().total, 0);
}

#[tokio::test]
async fn the_limits_hold_with_tls() {
    let (config, ca_pem) = crate::test_tls::server_identity(crate::tls::Profile::Compatible);
    let server = start(
        limits(10, 2, &[]),
        Some(RustlsConfig::from_config(Arc::new(config))),
    )
    .await;
    // Connected, and no handshake: they count, so the next one is refused.
    let quiet = [
        TcpStream::connect(server.addr).await.unwrap(),
        TcpStream::connect(server.addr).await.unwrap(),
    ];
    let mut third = TcpStream::connect(server.addr).await.unwrap();
    let started = Instant::now();
    until_closed(&mut third).await;
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "refused, not timed out in the handshake"
    );
    drop(quiet);

    let mut roots = crate::tls::public_roots();
    let ca = crate::tls::parse_pem_certs(ca_pem.as_bytes(), "the test CA").unwrap();
    crate::tls::add_roots(&mut roots, &ca).unwrap();
    let client = crate::tls::client_config(
        crate::tls::Profile::Compatible,
        crate::tls::Class::Forward,
        roots,
    )
    .unwrap();
    let client = crate::tls::http_client(&client).build().unwrap();
    let url = format!("https://localhost:{}/held", server.addr.port());
    let started = Instant::now();
    let answer = loop {
        match client.get(&url).send().await {
            Ok(answer) => break answer,
            // The places of the two are not free yet.
            Err(_) if started.elapsed() < PATIENCE => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(e) => panic!("{e}"),
        }
    };
    assert_eq!(answer.text().await.unwrap(), "approved");
}

/// A client that speaks HTTP/2 from the start gets HTTP/2: the server's
/// SETTINGS frame, and a 200 on stream 1.
#[tokio::test]
async fn http2_is_served() {
    let server = start(limits(10, 10, &[]), None).await;
    let mut h2 = TcpStream::connect(server.addr).await.unwrap();
    let mut out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    // An empty SETTINGS frame, then a HEADERS frame on stream 1 (flags
    // END_STREAM and END_HEADERS) with GET, http and / from HPACK's static
    // table.
    out.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
    out.extend_from_slice(&[0, 0, 3, 1, 5, 0, 0, 0, 1, 0x82, 0x86, 0x84]);
    h2.write_all(&out).await.unwrap();
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    let deadline = Instant::now() + PATIENCE;
    // Frames until a HEADERS frame on stream 1.
    let status = loop {
        assert!(Instant::now() < deadline, "no answer on stream 1");
        let n = tokio::time::timeout(PATIENCE, h2.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0, "closed: {got:?}");
        got.extend_from_slice(&buf[..n]);
        let mut at = 0;
        let mut found = None;
        while got.len() >= at + 9 {
            let len = usize::from(got[at]) << 16
                | usize::from(got[at + 1]) << 8
                | usize::from(got[at + 2]);
            let kind = got[at + 3];
            let stream = u32::from_be_bytes([got[at + 5], got[at + 6], got[at + 7], got[at + 8]]);
            if got.len() < at + 9 + len {
                break;
            }
            if at == 0 {
                assert_eq!(kind, 4, "the server's first frame is its SETTINGS");
            }
            if kind == 1 && stream == 1 {
                found = got.get(at + 9).copied();
            }
            at += 9 + len;
        }
        if let Some(first) = found {
            break first;
        }
    };
    // HPACK's static table, entry 8: `:status: 200`.
    assert_eq!(status, 0x88);
}

#[tokio::test]
async fn a_stop_lets_a_request_finish_and_does_not_wait_for_an_idle_client() {
    // The idle client would be closed for being idle only after the grace,
    // so a stop that waited for it would take longer than that.
    let server = start(
        Limits {
            idle_timeout: SHUTDOWN_GRACE + Duration::from_secs(5),
            ..limits(10, 10, &[])
        },
        None,
    )
    .await;
    let mut held = TcpStream::connect(server.addr).await.unwrap();
    held.write_all(b"GET /held HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let mut idle = TcpStream::connect(server.addr).await.unwrap();
    idle.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    until(&mut idle, "here").await;
    let started = Instant::now();
    server.stop.send(true).unwrap();
    until(&mut held, "approved").await;
    tokio::time::timeout(PATIENCE, server.done)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(started.elapsed() < SHUTDOWN_GRACE);
    assert!(TcpStream::connect(server.addr).await.is_err());
}
