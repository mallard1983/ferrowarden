use super::*;
use crate::config::UnlockMode;

fn cfg(allowed: &str, allow_private: bool) -> Config {
    // Vaultwarden at 127.0.0.1:8087, the endpoint agents may never reach.
    let vault = crate::config::VaultConfig {
        url: "http://127.0.0.1:8087".to_string(),
        ..Default::default()
    };
    Config {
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
        allow_private_targets: allow_private,
        allowed_targets: allowed.to_string(),
        enforce_credential_hosts: true,
        allow_http_credentials: false,
        refresh_interval_secs: 0,
        max_response_bytes: 1024,
        forward_timeout_secs: 30,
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
        vault,
        metrics: Default::default(),
        sessions: Default::default(),
        approval: Default::default(),
        reminders: Default::default(),
        audit: Default::default(),
        crypto: Default::default(),
        ssh: Default::default(),
    }
}

#[test]
fn cidr_parse_and_contains() {
    let c = Cidr::parse("192.168.1.0/24").unwrap();
    assert!(c.contains(&"192.168.1.77".parse().unwrap()));
    assert!(!c.contains(&"192.168.2.1".parse().unwrap()));
    let single = Cidr::parse("10.0.0.5").unwrap();
    assert!(single.contains(&"10.0.0.5".parse().unwrap()));
    assert!(!single.contains(&"10.0.0.6".parse().unwrap()));
    assert!(Cidr::parse("10.0.0.0/33").is_none());
    assert!(Cidr::parse("nas.lan").is_none());
    let v6 = Cidr::parse("fd00::/8").unwrap();
    assert!(v6.contains(&"fd12::1".parse().unwrap()));
}

#[test]
fn mapped_ipv4_is_classified_as_ipv4() {
    let ip: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
    assert_eq!(classify(ip), AddrClass::Internal);
}

#[test]
fn classification() {
    for s in [
        "127.0.0.1",
        "10.1.2.3",
        "172.20.0.2",
        "192.168.0.1",
        "169.254.169.254",
        "100.64.0.1",
        "::1",
        "fd00::1",
        "fe80::1",
    ] {
        assert_eq!(classify(s.parse().unwrap()), AddrClass::Internal, "{s}");
    }
    for s in ["0.0.0.0", "255.255.255.255", "224.0.0.1", "::"] {
        assert_eq!(classify(s.parse().unwrap()), AddrClass::Forbidden, "{s}");
    }
    for s in ["1.1.1.1", "93.184.216.34", "2606:4700::1111"] {
        assert_eq!(classify(s.parse().unwrap()), AddrClass::Public, "{s}");
    }
}

#[tokio::test]
async fn blocks_vault_backend_even_when_private_allowed() {
    let p = TargetPolicy::from_config(&cfg("127.0.0.0/8", true));
    let url = Url::parse("http://127.0.0.1:8087/identity/x").unwrap();
    assert!(matches!(
        p.check_url(&url).await,
        Err(FerroError::TargetBlocked(_))
    ));
    // Same IP, different port is a different service and is allowed here.
    let other = Url::parse("http://127.0.0.1:9000/").unwrap();
    assert!(p.check_url(&other).await.is_ok());
}

#[tokio::test]
async fn blocks_vault_backend_by_host_name() {
    let mut c = cfg("", true);
    c.vault.url = "http://vaultwarden:8087".to_string();
    let p = TargetPolicy::from_config(&c);
    let url = Url::parse("http://VAULTWARDEN:8087/identity/x").unwrap();
    assert!(matches!(
        p.check_url(&url).await,
        Err(FerroError::TargetBlocked(_))
    ));
}

#[tokio::test]
async fn private_ip_blocked_by_default_and_allowed_by_cidr() {
    let p = TargetPolicy::from_config(&cfg("", false));
    let url = Url::parse("http://192.168.1.10/api").unwrap();
    assert!(matches!(
        p.check_url(&url).await,
        Err(FerroError::TargetBlocked(_))
    ));
    let meta = Url::parse("http://169.254.169.254/latest/meta-data").unwrap();
    assert!(matches!(
        p.check_url(&meta).await,
        Err(FerroError::TargetBlocked(_))
    ));

    let p = TargetPolicy::from_config(&cfg("192.168.1.0/24", false));
    assert!(p.check_url(&url).await.is_ok());
}

#[tokio::test]
async fn rejects_non_http_scheme() {
    let p = TargetPolicy::from_config(&cfg("", false));
    let url = Url::parse("file:///etc/passwd").unwrap();
    assert!(matches!(
        p.check_url(&url).await,
        Err(FerroError::InvalidTargetUrl(_))
    ));
}

#[tokio::test]
async fn resolver_blocks_localhost_name() {
    let p = Arc::new(TargetPolicy::from_config(&cfg("", false)));
    let r = p.resolver(80);
    let err = match r.resolve("localhost".parse().unwrap()).await {
        Ok(_) => panic!("localhost must be blocked"),
        Err(e) => e,
    };
    assert!(err.downcast_ref::<BlockedTarget>().is_some());
}

#[tokio::test]
async fn resolver_allows_named_internal_host() {
    let p = Arc::new(TargetPolicy::from_config(&cfg("localhost", false)));
    let r = p.resolver(80);
    assert!(r.resolve("localhost".parse().unwrap()).await.is_ok());
}

// ── Notifier endpoints are off-limits to agents ───────────────────────────

fn notify_cfg(allowed: &str, allow_private: bool, urls: [&str; 3]) -> Config {
    let mut c = cfg(allowed, allow_private);
    c.notify.gotify_url = urls[0].to_string();
    c.notify.ntfy_url = urls[1].to_string();
    c.notify.webhook_url = urls[2].to_string();
    c.notify.allow_http = true;
    c
}

fn blocked_with(err: FerroResult<()>) -> String {
    match err {
        Err(FerroError::TargetBlocked(m)) => m,
        other => panic!("expected TargetBlocked, got {other:?}"),
    }
}

#[tokio::test]
async fn notifier_host_names_are_refused_on_every_port_even_when_listed_as_allowed() {
    let c = notify_cfg(
        "gotify.lan,ntfy.lan,notify-sink,mock-api",
        true,
        [
            "http://gotify.lan:8080",
            "https://ntfy.lan/ferrowarden",
            "http://notify-sink:7777/notify",
        ],
    );
    let p = TargetPolicy::from_config(&c);
    for url in [
        "http://gotify.lan:8080/message",
        "http://gotify.lan:9999/anything",
        "https://GOTIFY.lan/",
        "https://ntfy.lan/ferrowarden",
        "http://ntfy.lan:80/other",
        "http://notify-sink:7777/notify",
        "http://notify-sink:7777/__requests__",
        "http://notify-sink/",
    ] {
        let m = blocked_with(p.check_url(&Url::parse(url).unwrap()).await);
        assert!(m.contains("notification endpoint"), "{url}: {m}");
        assert!(!m.contains("gotify") && !m.contains("notify-sink"), "{m}");
    }
    // The host next to it (same address, other name) is not affected.
    for url in [
        "http://mock-api:7777/api/check",
        "http://other.example.com/",
    ] {
        assert!(
            p.check_url(&Url::parse(url).unwrap()).await.is_ok(),
            "{url}"
        );
    }
}

#[tokio::test]
async fn the_resolver_path_refuses_notifier_names_too() {
    let c = notify_cfg("localhost", true, ["", "", "http://localhost:9999/notify"]);
    let p = Arc::new(TargetPolicy::from_config(&c));
    for port in [9999, 80] {
        let r = p.resolver(port);
        let err = match r.resolve("LocalHost".parse().unwrap()).await {
            Ok(_) => panic!("the notifier host must be refused"),
            Err(e) => e,
        };
        let blocked = err.downcast_ref::<BlockedTarget>().expect("BlockedTarget");
        assert!(blocked.0.contains("notification endpoint"), "{blocked}");
    }
    // Without the notifier, the same allowed name resolves.
    let p = Arc::new(TargetPolicy::from_config(&cfg("localhost", true)));
    assert!(p
        .resolver(9999)
        .resolve("localhost".parse().unwrap())
        .await
        .is_ok());
}

#[tokio::test]
async fn a_notifier_ip_literal_is_refused_on_its_port_only() {
    let c = notify_cfg(
        "",
        true,
        ["", "http://127.0.0.1:9999/topic", "http://[::1]:7777/n"],
    );
    let p = TargetPolicy::from_config(&c);
    for url in ["http://127.0.0.1:9999/message", "http://[::1]:7777/x"] {
        blocked_with(p.check_url(&Url::parse(url).unwrap()).await);
    }
    // Another service on the same address is a different target.
    for url in [
        "http://127.0.0.1:9998/",
        "http://127.0.0.1/",
        "http://[::1]:7778/",
    ] {
        assert!(
            p.check_url(&Url::parse(url).unwrap()).await.is_ok(),
            "{url}"
        );
    }
}

#[tokio::test]
async fn an_ip_literal_that_a_notifier_name_resolves_to_is_refused() {
    // `localhost` resolves to loopback addresses; the notifier is there on 9999.
    let c = notify_cfg("", true, ["", "", "http://localhost:9999/n"]);
    let p = TargetPolicy::from_config(&c);
    let resolved: Vec<IpAddr> = tokio::net::lookup_host(("localhost", 9999))
        .await
        .unwrap()
        .map(|a| a.ip())
        .collect();
    assert!(!resolved.is_empty());
    for ip in resolved {
        let url = match ip {
            IpAddr::V4(v4) => format!("http://{v4}:9999/x"),
            IpAddr::V6(v6) => format!("http://[{v6}]:9999/x"),
        };
        blocked_with(p.check_url(&Url::parse(&url).unwrap()).await);
    }
}

#[test]
fn an_address_shared_with_a_notifier_is_refused_by_whatever_name() {
    // notify-sink and mock-api share 10.0.0.5:7777. The operator listed
    // mock-api, but that entry cannot open a notifier: every way to the
    // notifier's address and port is refused, on its port only.
    let mut c = notify_cfg("mock-api", true, ["", "", "http://notify-sink:7777/n"]);
    c.allow_private_targets = false;
    let p = TargetPolicy::from_config(&c);
    let shared: IpAddr = "10.0.0.5".parse().unwrap();
    let denied = DeniedAddrs {
        vault: Vec::new(),
        notifiers: vec![(shared, 7777)],
    };
    let m = p.check_ip("mock-api", shared, 7777, &denied).unwrap_err();
    assert!(m.contains("notification endpoint"), "{m}");
    assert!(p.check_ip("mock-api", shared, 7778, &denied).is_ok());
    let m = p
        .check_ip("notify-sink", shared, 7777, &denied)
        .unwrap_err();
    assert!(m.contains("notification endpoint"), "{m}");
    let m = p.check_ip("10.0.0.5", shared, 7777, &denied).unwrap_err();
    assert!(m.contains("notification endpoint"), "{m}");
    // A name that is not listed falls to the private-address rule anyway.
    assert!(p.check_ip("evil.example", shared, 7777, &denied).is_err());
    // Even listed, the notifier's own name never passes.
    let c = notify_cfg(
        "mock-api,notify-sink",
        false,
        ["", "", "http://notify-sink:7777/n"],
    );
    let p = TargetPolicy::from_config(&c);
    assert!(p.check_ip("notify-sink", shared, 1234, &denied).is_err());
}

#[tokio::test]
async fn without_a_notifier_nothing_extra_is_denied() {
    let p = TargetPolicy::from_config(&cfg("notify-sink", true));
    assert!(p
        .check_url(&Url::parse("http://notify-sink:7777/").unwrap())
        .await
        .is_ok());
}

#[test]
fn client_ip_ignores_xff_from_untrusted_peer() {
    let peer: IpAddr = "203.0.113.9".parse().unwrap();
    assert_eq!(client_ip(peer, Some("1.2.3.4"), &[]), peer);
}

#[test]
fn client_ip_uses_xff_from_trusted_proxy() {
    let trusted = vec![Cidr::parse("10.0.0.0/8").unwrap()];
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    // Leftmost entry is client-controlled; take the rightmost untrusted.
    let ip = client_ip(peer, Some("6.6.6.6, 198.51.100.7, 10.0.0.3"), &trusted);
    assert_eq!(ip, "198.51.100.7".parse::<IpAddr>().unwrap());
    assert_eq!(client_ip(peer, None, &trusted), peer);
}

#[tokio::test]
async fn a_trailing_dot_does_not_get_past_the_vault_or_notifier_names() {
    let mut c = notify_cfg("", true, ["http://gotify.lan:8080", "", ""]);
    c.vault.url = "http://vaultwarden:8087".to_string();
    let p = TargetPolicy::from_config(&c);
    for url in [
        "http://vaultwarden.:8087/identity",
        "http://VaultWarden.:9999/",
    ] {
        let m = blocked_with(p.check_url(&Url::parse(url).unwrap()).await);
        assert!(m.contains("vault backend"), "{url}: {m}");
    }
    let m = blocked_with(
        p.check_url(&Url::parse("http://gotify.lan.:9999/").unwrap())
            .await,
    );
    assert!(m.contains("notification endpoint"), "{m}");

    // A configured name with the dot is the same host without it.
    let mut c = cfg("", true);
    c.vault.url = "http://vaultwarden.:8087".to_string();
    let p = TargetPolicy::from_config(&c);
    let m = blocked_with(
        p.check_url(&Url::parse("http://vaultwarden/").unwrap())
            .await,
    );
    assert!(m.contains("vault backend"), "{m}");
    assert_eq!(host_key("[::1]"), "::1");
    assert_eq!(host_key("Shop.Example."), "shop.example");
}

#[tokio::test]
async fn more_than_one_trailing_dot_does_not_get_past_the_vault_or_notifier_names() {
    // The URL parser keeps every trailing dot of a name.
    let parsed = Url::parse("http://vaultwarden../").unwrap();
    assert_eq!(parsed.host_str(), Some("vaultwarden.."));
    let mut c = notify_cfg("", true, ["http://gotify.lan:8080", "", ""]);
    c.vault.url = "http://vaultwarden:8087".to_string();
    let p = TargetPolicy::from_config(&c);
    for url in [
        "http://vaultwarden..:8087/identity",
        "http://VAULTWARDEN.:8087/",
        "http://vaultwarden...:9999/",
    ] {
        let m = blocked_with(p.check_url(&Url::parse(url).unwrap()).await);
        assert!(m.contains("vault backend"), "{url}: {m}");
    }
    let m = blocked_with(
        p.check_url(&Url::parse("http://gotify.lan..:9999/").unwrap())
            .await,
    );
    assert!(m.contains("notification endpoint"), "{m}");
    // One form for every comparison: the policy's, a credential's binding
    // and a session's origin.
    assert_eq!(host_key("Shop.Example.."), "shop.example");
    let origin = crate::sessions::Origin::of(&Url::parse("http://Shop.Example../").unwrap());
    let plain = crate::sessions::Origin::of(&Url::parse("http://shop.example/").unwrap());
    assert_eq!(origin, plain);
}

#[tokio::test]
async fn a_protected_name_that_never_resolved_pauses_forwarding() {
    // `.invalid` never resolves (RFC 2606).
    for (vault, notifier) in [
        ("http://vault.invalid:8087", ""),
        ("http://127.0.0.1:8087", "http://notify.invalid:8080/hook"),
    ] {
        let mut c = notify_cfg("", true, ["", "", notifier]);
        c.vault.url = vault.to_string();
        let p = Arc::new(TargetPolicy::from_config(&c));
        // An IP literal needs the deny list to be checked.
        let m = blocked_with(
            p.check_url(&Url::parse("http://203.0.113.5/").unwrap())
                .await,
        );
        assert!(m.contains("paused"), "{vault} {notifier}: {m}");
        // So does every name the resolver is asked for.
        let err = match p.resolver(80).resolve("localhost".parse().unwrap()).await {
            Ok(_) => panic!("forwarding must be paused"),
            Err(e) => e,
        };
        let blocked = err.downcast_ref::<BlockedTarget>().expect("BlockedTarget");
        assert!(blocked.0.contains("paused"), "{blocked}");
    }
}

#[tokio::test]
async fn a_failed_lookup_keeps_the_addresses_a_protected_name_last_had() {
    let mut c = cfg("", true);
    c.vault.url = "http://vault.invalid:8087".to_string();
    let p = TargetPolicy::from_config(&c);
    p.last_resolved.lock().unwrap().insert(
        ("vault.invalid".to_string(), 8087),
        vec!["127.0.0.9".parse().unwrap()],
    );
    let m = blocked_with(
        p.check_url(&Url::parse("http://127.0.0.9:8087/").unwrap())
            .await,
    );
    assert!(m.contains("vault backend"), "{m}");
    // Another port of the same address is not the vault.
    assert!(p
        .check_url(&Url::parse("http://127.0.0.9:8088/").unwrap())
        .await
        .is_ok());
}

#[tokio::test]
async fn the_kv_store_is_never_a_target_and_vaultwardens_default_name_is_not_in_the_way() {
    // With the KV backend the protected endpoint is `vault.kv.address`, not
    // `vault.url` (whose default, `vaultwarden`, resolves nowhere and would
    // pause all forwarding).
    let mut c = cfg("127.0.0.0/8", true);
    c.vault.url = crate::config::DEFAULT_VAULT_URL.to_string();
    c.vault.backend = crate::config::VaultBackend::Kv;
    c.vault.kv.address = "https://127.0.0.1:8200".to_string();
    let p = TargetPolicy::from_config(&c);
    let store = Url::parse("https://127.0.0.1:8200/v1/secret/data/agents/x").unwrap();
    assert!(matches!(
        p.check_url(&store).await,
        Err(FerroError::TargetBlocked(m)) if m.contains("vault backend")
    ));
    // Another port of the same host is another service.
    let other = Url::parse("http://127.0.0.1:9000/").unwrap();
    assert!(p.check_url(&other).await.is_ok());
    // By name, too.
    c.vault.kv.address = "https://openbao.internal:8200".to_string();
    let p = TargetPolicy::from_config(&c);
    assert_eq!(p.vault_host.as_deref(), Some("openbao.internal"));
    assert_eq!(p.vault_port, Some(8200));
}

#[test]
fn documentation_and_benchmarking_ranges_are_not_public() {
    for ip in [
        // TEST-NET-1, -2 and -3, benchmarking, 6to4 relay anycast.
        "192.0.2.1",
        "198.51.100.200",
        "203.0.113.9",
        "198.18.0.1",
        "198.19.255.255",
        "192.88.99.1",
        // Documentation, benchmarking, Teredo, discard-only, 6to4, NAT64.
        "2001:db8::1",
        "2001:db8:ffff::1",
        "3fff::1",
        "3fff:fff::1",
        "2001:2::1",
        "2001::1",
        "100::1",
        "2002:c000:204::1",
        "64:ff9b::c000:201",
        // An IPv4-mapped address is judged as the IPv4 address.
        "::ffff:192.0.2.1",
        // IPv4-compatible (::/96, deprecated) and SIIT-translated
        // (::ffff:0:0:0/96) addresses embed an IPv4 address the same way,
        // whatever it is: all are internal, public IPv4 inside included.
        "::8.8.8.8",
        "::808:808",
        "::c000:201",
        "::7f00:1",
        "::a00:1",
        "::2",
        "::ffff:0:8.8.8.8",
        "::ffff:0:808:808",
        "::ffff:0:a9fe:a9fe",
        "::ffff:0:7f00:1",
        "0:0:0:0:ffff:0:1:2",
    ] {
        assert_eq!(
            classify(ip.parse().unwrap()),
            AddrClass::Internal,
            "{ip} must need an allowed_targets entry"
        );
    }
    // The neighbours of those ranges are public.
    for ip in [
        "192.0.3.1",
        "198.51.101.1",
        "203.0.114.1",
        "198.20.0.1",
        "192.88.98.1",
        "2001:4860:4860::8888",
        "2001:db9::1",
        "2001:1::1",
        "2001:3::1",
        "3ffe::1",
        "4000::1",
        // Just outside ::/96 and ::ffff:0:0:0/96.
        "::1:0:0:1",
        "0:0:0:1:0:0:0:1",
        "0:0:0:0:1:0:0:1",
        "0:0:0:0:ffff:1:0:1",
        "0:0:0:1:ffff:0:0:1",
        "1::ffff:0:0:1",
    ] {
        assert_eq!(classify(ip.parse().unwrap()), AddrClass::Public, "{ip}");
    }
    // The unspecified address is still never a destination, and the loopback
    // address is internal as before.
    assert_eq!(classify("::".parse().unwrap()), AddrClass::Forbidden);
    assert_eq!(classify("::1".parse().unwrap()), AddrClass::Internal);
}

#[tokio::test]
async fn a_documentation_address_is_refused_unless_it_is_allowed() {
    let p = TargetPolicy::from_config(&cfg("", false));
    for url in ["http://192.0.2.7/", "http://[2001:db8::7]/"] {
        blocked_with(p.check_url(&Url::parse(url).unwrap()).await);
    }
    let p = TargetPolicy::from_config(&cfg("192.0.2.0/24", false));
    assert!(p
        .check_url(&Url::parse("http://192.0.2.7/").unwrap())
        .await
        .is_ok());
}

#[tokio::test]
async fn a_name_that_is_allowed_cannot_reach_a_notifier_through_its_address() {
    // `localhost` is allowed by name and resolves to loopback, where the
    // notifier is (on 9999): the name is refused on that port, and still
    // fine on another.
    let p = Arc::new(TargetPolicy::from_config(&notify_cfg(
        "localhost,notifier.invalid",
        false,
        ["", "", "http://127.0.0.1:9999/n"],
    )));
    // The name may resolve to other addresses too (::1): those are not the
    // notifier. What it must never be left with is the notifier's own.
    let notifier: IpAddr = "127.0.0.1".parse().unwrap();
    let on_notifier_port = p.resolver(9999);
    match on_notifier_port.resolve("localhost".parse().unwrap()).await {
        Ok(addrs) => assert!(addrs.into_iter().all(|a| a.ip() != notifier)),
        Err(e) => assert!(e.to_string().contains("notification endpoint"), "{e}"),
    }
    let elsewhere = p.resolver(9998);
    let addrs: Vec<_> = elsewhere
        .resolve("localhost".parse().unwrap())
        .await
        .unwrap()
        .collect();
    assert!(addrs.iter().any(|a| a.ip() == notifier), "{addrs:?}");
}

// ── Ferrowarden's own listeners ──────────────────────────────────────────────

/// A configuration with the three listeners on known ports.
fn own_listeners_cfg(allowed: &str, allow_private: bool) -> Config {
    let mut c = cfg(allowed, allow_private);
    c.bind_addr = "0.0.0.0:3000".to_string();
    c.ui.bind = "127.0.0.1:3001".to_string();
    c.metrics.bind = "[::1]:9095".to_string();
    c
}

/// The address of this machine's primary interface, when it has one.
fn machine_address() -> Option<IpAddr> {
    let probe = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    probe.connect("192.0.2.1:9").ok()?;
    let ip = probe.local_addr().ok()?.ip();
    (!ip.is_loopback() && !ip.is_unspecified()).then_some(ip)
}

#[test]
fn local_addresses_are_told_from_other_hosts() {
    for local in [
        "127.0.0.1",
        "127.0.0.2",
        "::1",
        "0.0.0.0",
        "::",
        "::ffff:127.0.0.1",
    ] {
        assert!(is_local_address(local.parse().unwrap()), "{local}");
    }
    // Documentation addresses are nobody's.
    for other in ["192.0.2.77", "198.51.100.7", "2001:db8::77"] {
        assert!(!is_local_address(other.parse().unwrap()), "{other}");
    }
    if let Some(ip) = machine_address() {
        assert!(is_local_address(ip), "{ip}");
    }
}

#[tokio::test]
async fn the_own_listeners_are_refused_even_when_private_targets_are_allowed() {
    for (allowed, allow_private) in [("", true), ("127.0.0.0/8, ::1, 10.0.0.0/8", false)] {
        let p = TargetPolicy::from_config(&own_listeners_cfg(allowed, allow_private));
        for url in [
            "http://127.0.0.1:3001/ui/approve/x",
            "https://127.0.0.1:3001/",
            "http://[::1]:3000/v1/forward",
            "http://127.0.0.1:3000/",
            "http://[::1]:9095/metrics",
            "http://127.0.0.1:9095/metrics",
            "http://127.0.0.2:3001/",
            "http://[::ffff:127.0.0.1]:3001/",
        ] {
            let err = p.check_url(&Url::parse(url).unwrap()).await.unwrap_err();
            let text = blocked_with(Err(err));
            assert!(text.contains("own listeners"), "{url}: {text}");
        }
    }
}

#[tokio::test]
async fn another_port_on_loopback_is_still_allowed_when_private_targets_are() {
    let p = TargetPolicy::from_config(&own_listeners_cfg("", true));
    for url in [
        "http://127.0.0.1:3002/",
        "http://[::1]:3001/",
        "http://127.0.0.1:80/",
    ] {
        // [::1]:3001 is the UI's port: refused. The others are not.
        let r = p.check_url(&Url::parse(url).unwrap()).await;
        if url.contains("[::1]:3001") {
            assert!(r.is_err(), "{url}");
        } else {
            r.unwrap_or_else(|e| panic!("{url}: {e:?}"));
        }
    }
    // Without the setting, loopback is refused as ever, own port or not.
    let p = TargetPolicy::from_config(&own_listeners_cfg("", false));
    assert!(p
        .check_url(&Url::parse("http://127.0.0.1:3002/").unwrap())
        .await
        .is_err());
}

#[tokio::test]
async fn a_local_address_that_is_not_loopback_is_refused_on_a_listener_port() {
    let Some(ip) = machine_address() else {
        return; // no interface to try
    };
    let p = TargetPolicy::from_config(&own_listeners_cfg("", true));
    let host = match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    };
    let own = p
        .check_url(&Url::parse(&format!("http://{host}:3001/")).unwrap())
        .await
        .unwrap_err();
    assert!(blocked_with(Err(own)).contains("own listeners"));
    // The same address on another port is an ordinary private one (allowed
    // here), and a public one is allowed on any port.
    if classify(ip) == AddrClass::Internal {
        p.check_url(&Url::parse(&format!("http://{host}:3999/")).unwrap())
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn the_resolver_path_refuses_the_own_listeners_too() {
    let p = Arc::new(TargetPolicy::from_config(&own_listeners_cfg("", true)));
    // `localhost` resolves to loopback: allowed with private targets, except
    // on a listener's port.
    let resolver = p.resolver(3001);
    let res = resolver.resolve("localhost".parse().unwrap()).await;
    let err = res.err().expect("refused");
    assert!(err
        .downcast_ref::<BlockedTarget>()
        .is_some_and(|b| b.0.contains("own listeners")));
    let resolver = p.resolver(3999);
    assert!(resolver.resolve("localhost".parse().unwrap()).await.is_ok());
}

#[test]
fn only_enabled_listeners_count() {
    let mut c = cfg("", true);
    c.ui.bind = String::new();
    c.metrics.bind = String::new();
    let p = TargetPolicy::from_config(&c);
    assert_eq!(p.own_ports, vec![3000]);
    let p = TargetPolicy::from_config(&own_listeners_cfg("", true));
    assert_eq!(p.own_ports, vec![3000, 3001, 9095]);
}

#[test]
fn a_failed_locality_probe_counts_as_local_unless_the_address_is_not_ours() {
    use std::io::{Error, ErrorKind};
    assert!(probe_says_local(Ok(())));
    // Only "address not available" proves the address is another machine's.
    assert!(!probe_says_local(Err(Error::from(
        ErrorKind::AddrNotAvailable
    ))));
    // Anything else (no free port, a permission error) proves nothing: refuse.
    for kind in [
        ErrorKind::AddrInUse,
        ErrorKind::PermissionDenied,
        ErrorKind::Other,
    ] {
        assert!(probe_says_local(Err(Error::from(kind))), "{kind:?}");
    }
}

#[tokio::test]
async fn an_own_port_is_refused_when_the_locality_probe_fails() {
    // A public address, which the policy would otherwise allow,
    // and a probe that fails with something other than "address not
    // available" (no free port, say): it proves nothing, so the own port is
    // refused. Another port on the same address is not affected.
    let mut p = TargetPolicy::from_config(&own_listeners_cfg("", false));
    p.local_probe = |_| Err(std::io::Error::from(std::io::ErrorKind::AddrInUse));
    let err = p
        .check_url(&Url::parse("http://8.8.8.8:3001/").unwrap())
        .await
        .unwrap_err();
    assert!(blocked_with(Err(err)).contains("own listeners"));
    // The same probe saying "not this machine's" lets the public address by.
    p.local_probe = |_| Err(std::io::Error::from(std::io::ErrorKind::AddrNotAvailable));
    assert!(p
        .check_url(&Url::parse("http://8.8.8.8:3001/").unwrap())
        .await
        .is_ok());
}

// ── Corners of the policy ────────────────────────────────────────────────────

#[test]
fn a_prefix_of_zero_matches_every_address_of_its_family_and_no_other() {
    let any4 = Cidr::parse("0.0.0.0/0").unwrap();
    assert!(any4.contains(&"8.8.8.8".parse().unwrap()));
    assert!(any4.contains(&"10.1.2.3".parse().unwrap()));
    assert!(!any4.contains(&"::1".parse().unwrap()));
    let any6 = Cidr::parse("::/0").unwrap();
    assert!(any6.contains(&"2606:4700::1".parse().unwrap()));
    assert!(any6.contains(&"fd00::1".parse().unwrap()));
    assert!(!any6.contains(&"8.8.8.8".parse().unwrap()));
}

#[tokio::test]
async fn multicast_and_unspecified_addresses_are_never_a_target_whatever_is_allowed() {
    // Not even `allow_private_targets` or an allowed range opens them.
    let p = TargetPolicy::from_config(&cfg("0.0.0.0/0, ::/0", true));
    for url in [
        "http://224.0.0.1/",
        "http://255.255.255.255/",
        "http://[ff02::1]/",
        "http://[::]:9/",
    ] {
        let m = blocked_with(p.check_url(&Url::parse(url).unwrap()).await);
        assert!(m.contains("not routable"), "{url}: {m}");
    }
}

#[test]
fn a_blocked_target_displays_as_its_reason_alone() {
    assert_eq!(BlockedTarget("no way".to_string()).to_string(), "no way");
}

#[tokio::test]
async fn the_resolver_says_why_when_it_refuses_a_name() {
    let p = Arc::new(TargetPolicy::from_config(&cfg("", false)));
    let err = match p.resolver(80).resolve("localhost".parse().unwrap()).await {
        Ok(_) => panic!("localhost must be blocked"),
        Err(e) => e,
    };
    // reqwest shows the error's own text, so it is the reason, not a summary.
    assert!(err.to_string().contains("private or internal"), "{err}");
}

#[tokio::test]
async fn a_name_that_does_not_resolve_is_an_error_not_an_allowance() {
    // `.invalid` never resolves (RFC 2606).
    let p = Arc::new(TargetPolicy::from_config(&cfg("", true)));
    let err = match p
        .resolver(80)
        .resolve("no-such-host.invalid".parse().unwrap())
        .await
    {
        Ok(_) => panic!("an unresolvable name must not resolve"),
        Err(e) => e,
    };
    assert!(err.downcast_ref::<BlockedTarget>().is_none(), "{err}");
}

#[tokio::test]
async fn a_protected_name_that_resolves_is_remembered_for_when_a_lookup_fails() {
    let mut c = cfg("", true);
    c.vault.url = "http://localhost:8087".to_string();
    let p = TargetPolicy::from_config(&c);
    let addrs = p.vault_addrs().await.unwrap();
    assert!(addrs.iter().any(|a| a.is_loopback()), "{addrs:?}");
    let known = p.last_resolved.lock().unwrap();
    assert_eq!(
        known.get(&("localhost".to_string(), 8087)),
        Some(&addrs),
        "{known:?}"
    );
}

#[tokio::test]
async fn with_no_vault_address_configured_nothing_extra_is_denied_for_it() {
    let mut c = cfg("", true);
    c.vault.url = String::new();
    let p = TargetPolicy::from_config(&c);
    assert!(p.vault_addrs().await.unwrap().is_empty());
    // Any address on any port is then judged by the ordinary rules alone.
    assert!(p
        .check_url(&Url::parse("http://127.0.0.1:8087/").unwrap())
        .await
        .is_ok());
}
