use super::*;
use tempfile::tempdir;
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;

fn event(action: Action) -> SecurityEvent {
    SecurityEvent::new(action)
}

fn line(e: &SecurityEvent) -> Vec<u8> {
    let mut l = serde_json::to_vec(e).unwrap();
    l.push(b'\n');
    l
}

// ── file ──

#[test]
fn file_sink_appends_and_creates_parent_dirs() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("nested/dir/events.jsonl");
    let mut sink = FileSink::new(path.clone(), 1 << 20, 3).unwrap();
    sink.write(b"one\n").unwrap();
    sink.write(b"two\n").unwrap();
    sink.flush().unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), "one\ntwo\n");

    // A second sink on the same path appends instead of truncating.
    let mut again = FileSink::new(path.clone(), 1 << 20, 3).unwrap();
    again.write(b"three\n").unwrap();
    again.flush().unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), "one\ntwo\nthree\n");
}

#[cfg(unix)]
#[test]
fn file_sink_creates_file_with_mode_0640() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempdir().unwrap();
    let path = dir.path().join("events.jsonl");
    let _sink = FileSink::new(path.clone(), 1024, 2).unwrap();
    let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o640);
}

#[test]
fn file_sink_rotates_by_size_and_keeps_n_files() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("events.jsonl");
    // 10-byte lines, rotate when a file would exceed 25 bytes: 2 lines each.
    let mut sink = FileSink::new(path.clone(), 25, 3).unwrap();
    for i in 0..12 {
        sink.write(format!("line-{i:04}\n").as_bytes()).unwrap();
    }
    sink.flush().unwrap();

    let read = |p: &Path| fs::read_to_string(p).unwrap();
    let n = |i: u32| {
        let mut s = path.clone().into_os_string();
        s.push(format!(".{i}"));
        PathBuf::from(s)
    };
    // Newest data in the base file, older data in .1, .2, .3.
    assert_eq!(read(&path), "line-0010\nline-0011\n");
    assert_eq!(read(&n(1)), "line-0008\nline-0009\n");
    assert_eq!(read(&n(2)), "line-0006\nline-0007\n");
    assert_eq!(read(&n(3)), "line-0004\nline-0005\n");
    // keep = 3: nothing older survives.
    assert!(!n(4).exists());
}

#[test]
fn file_sink_with_keep_one_replaces_the_single_backup() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("e.jsonl");
    let mut sink = FileSink::new(path.clone(), 10, 1).unwrap();
    for i in 0..4 {
        sink.write(format!("{i:08}\n").as_bytes()).unwrap();
    }
    sink.flush().unwrap();
    let mut one = path.clone().into_os_string();
    one.push(".1");
    assert_eq!(fs::read_to_string(&one).unwrap(), "00000002\n");
    assert_eq!(fs::read_to_string(&path).unwrap(), "00000003\n");
}

#[test]
fn file_sink_open_failure_is_an_error_not_a_panic() {
    let dir = tempdir().unwrap();
    // A directory where the file should be.
    assert!(FileSink::new(dir.path().to_path_buf(), 1024, 2).is_err());
}

// ── syslog formatting ──

#[test]
fn syslog_message_is_rfc5424() {
    let e = event(Action::AgentAuth).reason(Reason::InvalidKey);
    let json = serde_json::to_string(&e).unwrap();
    let msg = format_syslog(4, "host1", &e, &json);
    // auth(4)*8 + warning(4) = 36
    assert!(msg.starts_with("<36>1 "), "{msg}");
    let parts: Vec<&str> = msg.splitn(8, ' ').collect();
    assert!(parts[1].ends_with('Z'));
    assert_eq!(parts[2], "host1");
    assert_eq!(parts[3], "ferrowarden");
    assert_eq!(parts[4], std::process::id().to_string());
    assert_eq!(parts[5], "agent_auth"); // MSGID = action
    assert_eq!(parts[6], "-"); // no structured data
    assert_eq!(parts[7], json);
}

#[test]
fn syslog_severity_follows_outcome() {
    let sev = |e: &SecurityEvent| severity(e);
    assert_eq!(sev(&event(Action::Forward)), 6);
    assert_eq!(
        sev(&event(Action::Forward)
            .outcome(Outcome::Failure)
            .reason(Reason::TargetBlocked)),
        4
    );
    assert_eq!(sev(&event(Action::EventsDropped)), 3);
    assert_eq!(
        sev(&event(Action::Forward)
            .outcome(Outcome::Failure)
            .reason(Reason::InternalError)),
        3
    );
}

#[test]
fn octet_counting_counts_bytes_not_chars() {
    let framed = octet_frame("héllo");
    assert_eq!(framed, "6 héllo".as_bytes());
    assert_eq!(octet_frame(""), b"0 ");
}

#[test]
fn syslog_url_parsing() {
    assert_eq!(
        parse_syslog_url("tls://siem.example:6514").unwrap(),
        SyslogTarget {
            transport: SyslogTransport::Tls,
            host: "siem.example".into(),
            port: 6514
        }
    );
    assert_eq!(
        parse_syslog_url("udp://10.0.0.5:514").unwrap().transport,
        SyslogTransport::Udp
    );
    assert_eq!(parse_syslog_url("tcp://[::1]:514").unwrap().host, "[::1]");
    for bad in [
        "http://h:514",
        "udp://h",
        "tcp://:514",
        "siem.example:514",
        "tcp://h:514/path",
        "tcp://u:p@h:514",
        "",
    ] {
        assert!(parse_syslog_url(bad).is_err(), "{bad:?} must be rejected");
    }
}

#[test]
fn facility_parsing() {
    assert_eq!(parse_facility("auth").unwrap(), 4);
    assert_eq!(parse_facility("AUTHPRIV").unwrap(), 10);
    assert_eq!(parse_facility("local7").unwrap(), 23);
    assert_eq!(parse_facility("16").unwrap(), 16);
    for bad in ["", "24", "authh", "-1"] {
        assert!(parse_facility(bad).is_err(), "{bad:?}");
    }
}

// ── syslog transports against local listeners ──

#[tokio::test]
async fn syslog_tcp_uses_octet_counting_and_reconnects() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let target = SyslogTarget {
        transport: SyslogTransport::Tcp,
        host: "127.0.0.1".into(),
        port,
    };
    let mut sink = SyslogSink::new(target, 4, None, crate::tls::Profile::Compatible).unwrap();

    let e = event(Action::Startup);
    let l = line(&e);
    sink.send_event(&e, &l).await.unwrap();

    let (mut conn, _) = listener.accept().await.unwrap();
    let mut buf = vec![0u8; 8192];
    let n = conn.read(&mut buf).await.unwrap();
    let text = String::from_utf8(buf[..n].to_vec()).unwrap();
    let (len, rest) = text.split_once(' ').unwrap();
    assert_eq!(len.parse::<usize>().unwrap(), rest.len(), "octet count");
    assert!(rest.starts_with("<38>1 "), "auth + info: {rest}"); // 4*8+6
    assert!(rest.contains(" ferrowarden "));
    assert!(rest.contains(" startup - {"));

    // The collector closes: the next event goes over a new connection, and
    // none is written to the closed one.
    for _ in 0..3 {
        conn.shutdown().await.unwrap();
        drop(conn);
        tokio::time::sleep(Duration::from_millis(100)).await;
        sink.send_event(&e, &l).await.unwrap();
        (conn, _) = timeout(Duration::from_secs(5), listener.accept())
            .await
            .expect("the event went to the closed connection")
            .unwrap();
        let n = conn.read(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).contains(" startup - {"));
    }

    // What a collector sends is ignored: the connection stays in use.
    conn.write_all(&[b'x'; 3000]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    sink.send_event(&e, &l).await.unwrap();
    let n = timeout(Duration::from_secs(5), conn.read(&mut buf))
        .await
        .expect("the event went elsewhere")
        .unwrap();
    assert!(n > 0);
}

#[tokio::test]
async fn syslog_udp_sends_one_datagram_per_event() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let target = SyslogTarget {
        transport: SyslogTransport::Udp,
        host: "127.0.0.1".into(),
        port,
    };
    let mut sink = SyslogSink::new(target, 10, None, crate::tls::Profile::Compatible).unwrap();
    let e = event(Action::AdminAuth).reason(Reason::InvalidAdminKey);
    sink.send_event(&e, &line(&e)).await.unwrap();

    let mut buf = vec![0u8; 8192];
    let n = timeout(Duration::from_secs(2), socket.recv(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let text = String::from_utf8(buf[..n].to_vec()).unwrap();
    // authpriv(10)*8 + warning(4) = 84; UDP has no octet-count prefix.
    assert!(text.starts_with("<84>1 "), "{text}");
    assert!(text.contains(" admin_auth - {"));
    assert!(text.ends_with('}'), "no trailing newline");
}

#[tokio::test]
async fn syslog_connect_failure_backs_off() {
    // A port nothing listens on.
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);
    let mut sink = SyslogSink::new(
        SyslogTarget {
            transport: SyslogTransport::Tcp,
            host: "127.0.0.1".into(),
            port,
        },
        4,
        None,
        crate::tls::Profile::Compatible,
    )
    .unwrap();
    let e = event(Action::Startup);
    assert!(sink.send_event(&e, &line(&e)).await.is_err());
    let err = sink.send_event(&e, &line(&e)).await.unwrap_err();
    assert!(err.to_string().contains("backoff"), "{err}");
}

#[test]
fn tls_connector_needs_a_valid_ca_file() {
    assert!(tls_connector(None, crate::tls::Profile::Compatible).is_ok());
    let dir = tempdir().unwrap();
    let empty = dir.path().join("ca.pem");
    fs::write(&empty, "not a certificate").unwrap();
    assert!(tls_connector(Some(&empty), crate::tls::Profile::Compatible).is_err());
    assert!(tls_connector(
        Some(&dir.path().join("missing.pem")),
        crate::tls::Profile::Compatible
    )
    .is_err());
}

// ── sink wrapper ──

#[tokio::test]
async fn failing_sink_warns_at_most_once_per_interval() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("e.jsonl");
    let mut file = FileSink::new(path.clone(), 1 << 20, 2).unwrap();
    // Break the handle: point the sink at a path that cannot be opened.
    file.file = None;
    file.path = dir.path().to_path_buf();
    let mut sink = Sink::new("file", SinkKind::File(file));
    let e = event(Action::Startup);
    sink.write(&e, &line(&e)).await;
    let first = sink.last_warn.expect("first failure is reported");
    sink.write(&e, &line(&e)).await;
    assert_eq!(sink.last_warn, Some(first), "second failure is suppressed");
}

#[test]
fn failed_pre_rotation_flush_keeps_the_buffered_lines() {
    use super::test_util::FlakyFile;
    use std::sync::atomic::Ordering;
    let dir = tempdir().unwrap();
    let path = dir.path().join("events.jsonl");
    let file = FlakyFile::default();
    let mut sink = FileSink::over(file.clone(), path.clone(), 1 << 20);
    sink.write(
        b"one
",
    )
    .unwrap();
    sink.write(
        b"two
",
    )
    .unwrap();

    file.fail.store(true, Ordering::SeqCst);
    assert!(sink.rotate_now().is_err(), "must report, not rotate");
    assert!(sink.has_open_file(), "the handle and its buffer are kept");
    assert!(!path.exists(), "nothing was renamed away");

    file.fail.store(false, Ordering::SeqCst);
    sink.flush().unwrap();
    assert_eq!(
        &*file.data.lock().unwrap(),
        b"one
two
"
    );
}

#[test]
fn failed_flush_keeps_lines_for_a_retry() {
    use super::test_util::FlakyFile;
    use std::sync::atomic::Ordering;
    let file = FlakyFile::default();
    let mut sink = FileSink::over(file.clone(), PathBuf::from("unused"), 1 << 20);
    sink.write(
        b"one
",
    )
    .unwrap();
    file.fail.store(true, Ordering::SeqCst);
    assert!(sink.flush().is_err());
    assert!(sink.has_open_file());
    file.fail.store(false, Ordering::SeqCst);
    sink.flush().unwrap();
    assert_eq!(
        &*file.data.lock().unwrap(),
        b"one
"
    );
}

#[test]
fn every_named_syslog_facility_has_its_rfc_5424_code() {
    let table = [
        ("kern", 0),
        ("user", 1),
        ("mail", 2),
        ("daemon", 3),
        ("auth", 4),
        ("security", 4),
        ("syslog", 5),
        ("lpr", 6),
        ("news", 7),
        ("uucp", 8),
        ("cron", 9),
        ("authpriv", 10),
        ("ftp", 11),
        ("local0", 16),
        ("local1", 17),
        ("local2", 18),
        ("local3", 19),
        ("local4", 20),
        ("local5", 21),
        ("local6", 22),
        ("local7", 23),
    ];
    for (name, code) in table {
        assert_eq!(parse_facility(name).unwrap(), code, "{name}");
        assert_eq!(
            parse_facility(&format!(" {} ", name.to_uppercase())).unwrap(),
            code
        );
    }
}

#[tokio::test]
async fn a_failed_tls_handshake_names_the_crypto_profile() {
    // A collector offering only P-384 (`cnsa1`) cannot meet a `cnsa2` sink:
    // the handshake fails, and the error says under which profile.
    let server = crate::test_tls::serve_with_profile(crate::tls::Profile::Cnsa1).await;
    let dir = tempfile::tempdir().unwrap();
    let ca = dir.path().join("ca.pem");
    std::fs::write(&ca, &server.ca_pem).unwrap();
    let target = SyslogTarget {
        transport: SyslogTransport::Tls,
        host: "localhost".into(),
        port: server.addr.port(),
    };
    let mut sink = SyslogSink::new(target, 4, Some(&ca), crate::tls::Profile::Cnsa2).unwrap();
    let e = event(Action::Startup);
    let error = sink
        .send_event(&e, &line(&e))
        .await
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("TLS handshake with the syslog server failed under crypto profile cnsa2"),
        "{error}"
    );
    // The next write falls in the reconnect backoff and does not try again,
    // but its error still names the cause: the sink's warning is rate
    // limited, and may show this one instead of the handshake's.
    let error = sink
        .send_event(&e, &line(&e))
        .await
        .unwrap_err()
        .to_string();
    assert!(
        error.starts_with("reconnect backoff in progress"),
        "{error}"
    );
    assert!(
        error.contains("TLS handshake with the syslog server failed under crypto profile cnsa2"),
        "{error}"
    );

    // The same collector is reached under `compatible`.
    let target = SyslogTarget {
        transport: SyslogTransport::Tls,
        host: "localhost".into(),
        port: server.addr.port(),
    };
    let mut sink = SyslogSink::new(target, 4, Some(&ca), crate::tls::Profile::Compatible).unwrap();
    sink.send_event(&e, &line(&e)).await.unwrap();
}

/// An event too large for one datagram is lost to the UDP sink alone: the
/// socket and its backoff are untouched, so the next event is sent at once.
#[tokio::test]
async fn syslog_udp_refuses_an_oversized_event_without_backing_off() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let target = SyslogTarget {
        transport: SyslogTransport::Udp,
        host: "127.0.0.1".into(),
        port,
    };
    let mut sink = SyslogSink::new(target, 10, None, crate::tls::Profile::Compatible).unwrap();
    let big = event(Action::AdminAuth)
        .reason(Reason::InvalidAdminKey)
        .detail("pad", "x".repeat(MAX_UDP_DATAGRAM));
    let e = sink.send_event(&big, &line(&big)).await.unwrap_err();
    assert!(e.to_string().contains("more than one UDP datagram"), "{e}");
    assert!(sink.last_failure.is_none(), "not a collector failure");

    let small = event(Action::AdminAuth).reason(Reason::InvalidAdminKey);
    sink.send_event(&small, &line(&small)).await.unwrap();
    let mut buf = vec![0u8; 8192];
    let n = timeout(Duration::from_secs(2), socket.recv(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).contains(" admin_auth - {"));
}

/// The same inside TLS, where the end is a `close_notify` (and a TLS 1.3
/// server sends session tickets first, which are no end).
#[tokio::test]
async fn syslog_tls_leaves_a_connection_the_collector_closed() {
    let profile = crate::tls::Profile::Compatible;
    let (config, ca_pem) = crate::test_tls::server_identity(profile);
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dir = tempdir().unwrap();
    let ca = dir.path().join("ca.pem");
    std::fs::write(&ca, &ca_pem).unwrap();
    let target = SyslogTarget {
        transport: SyslogTransport::Tls,
        host: "localhost".into(),
        port: listener.local_addr().unwrap().port(),
    };
    // Two events on each connection, and then its end, which the collector
    // says it has sent before the next two go.
    let (ended, mut closed) = tokio::sync::mpsc::unbounded_channel();
    let collector = tokio::spawn(async move {
        let mut got = 0;
        for _ in 0..3 {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let mut text = String::new();
            let mut buf = vec![0u8; 8192];
            while text.matches(" startup - {").count() < 2 {
                let n = tls.read(&mut buf).await.unwrap();
                assert!(n > 0);
                text.push_str(&String::from_utf8_lossy(&buf[..n]));
            }
            got += 2;
            tls.shutdown().await.unwrap();
            ended.send(()).unwrap();
        }
        got
    });
    let mut sink = SyslogSink::new(target, 4, Some(&ca), profile).unwrap();
    let e = event(Action::Startup);
    for _ in 0..3 {
        for _ in 0..2 {
            sink.send_event(&e, &line(&e)).await.unwrap();
        }
        timeout(Duration::from_secs(10), closed.recv())
            .await
            .expect("the collector did not end the connection")
            .unwrap();
        // The end was written before it said so; this is for it to arrive.
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let got = timeout(Duration::from_secs(10), collector).await;
    assert_eq!(got.expect("an event was lost").unwrap(), 6);
}

#[test]
fn file_sink_ends_an_unfinished_last_line_first() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("events.jsonl");
    std::fs::write(&path, "{\"whole\":1}\n{\"torn\":").unwrap();
    let e = line(&event(Action::Startup));
    // Only the first start finds it unfinished.
    for _ in 0..2 {
        let mut sink = FileSink::new(path.clone(), 1 << 20, 2).unwrap();
        sink.write(&e).unwrap();
        sink.flush().unwrap();
        assert_eq!(sink.size, std::fs::metadata(&path).unwrap().len());
    }
    let e = String::from_utf8(e).unwrap();
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        format!("{{\"whole\":1}}\n{{\"torn\":\n{e}{e}")
    );
}
