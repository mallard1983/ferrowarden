//! Real handshakes, in memory: each test connects a client and a server built
//! by this module (or, to show a refusal, by a deliberately different one) and
//! reads back what was negotiated.

use super::*;

use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::pki_types::{PrivatePkcs8KeyDer, ServerName};
use rustls::ProtocolVersion;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::{TlsAcceptor, TlsConnector};

/// A CA and a `localhost` certificate it issued.
struct Pki {
    ca: CertificateDer<'static>,
    ca_pem: String,
    chain: Vec<CertificateDer<'static>>,
    key_der: Vec<u8>,
}

impl Pki {
    fn new() -> Self {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca_params, ca_key);
        let leaf_key = KeyPair::generate().unwrap();
        let leaf = CertificateParams::new(vec!["localhost".to_string()])
            .unwrap()
            .signed_by(&leaf_key, &issuer)
            .unwrap();
        Pki {
            ca: ca.der().clone(),
            ca_pem: ca.pem(),
            chain: vec![leaf.der().clone()],
            key_der: leaf_key.serialize_der(),
        }
    }

    fn key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_der.clone()))
    }

    fn roots(&self) -> RootCertStore {
        roots_of(std::slice::from_ref(&self.ca)).unwrap()
    }

    /// The module's server configuration for `profile`.
    fn server(&self, profile: Profile) -> ServerConfig {
        server_config(profile, self.chain.clone(), self.key()).unwrap()
    }

    /// The module's client configuration for `profile`, trusting this CA.
    fn client(&self, profile: Profile) -> ClientConfig {
        client_config(profile, Class::Forward, self.roots()).unwrap()
    }

    /// A TLS 1.3 server that offers only `groups`, whatever the profiles say.
    fn server_with_groups(&self, groups: Vec<&'static dyn SupportedKxGroup>) -> ServerConfig {
        let provider = Arc::new(CryptoProvider {
            kx_groups: groups,
            ..aws_lc_rs::default_provider()
        });
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(self.chain.clone(), self.key())
            .unwrap()
    }
}

/// What one side saw of a finished handshake.
#[derive(Debug)]
struct Seen {
    group: String,
    group_value: NamedGroup,
    version: Option<ProtocolVersion>,
    suite: String,
    suite_value: rustls::CipherSuite,
    alpn: Option<Vec<u8>>,
}

/// Connect `client` to `server` over an in-memory pipe. `Ok` holds what the
/// client negotiated; an error is the failure of either side.
///
/// Each side runs under [`observe`], and what each recorded is checked
/// against what rustls says the connection negotiated (#112), so every
/// handshake test also tests the observation.
async fn handshake(client: ClientConfig, server: ServerConfig) -> Result<Seen, String> {
    let (seen, client_observed, server_observed) = handshake_observed(client, server).await?;
    let expected = Some(Negotiated {
        version: match seen.version {
            Some(ProtocolVersion::TLSv1_3) => "1.3",
            Some(ProtocolVersion::TLSv1_2) => "1.2",
            other => panic!("unexpected version {other:?}"),
        },
        group: group_name(seen.group_value),
        cipher: Some(iana_name(seen.suite_value.as_str().unwrap())),
    });
    assert_eq!(client_observed, expected, "the client's observation");
    // A server built outside this module is not observed.
    if let Some(server_observed) = server_observed {
        assert_eq!(Some(server_observed), expected, "the server's observation");
    }
    Ok(seen)
}

/// [`handshake`], returning what each side observed instead of checking it.
async fn handshake_observed(
    client: ClientConfig,
    server: ServerConfig,
) -> Result<(Seen, Option<Negotiated>, Option<Negotiated>), String> {
    let (c_io, s_io) = tokio::io::duplex(16 * 1024);
    let connector = TlsConnector::from(Arc::new(client));
    let acceptor = TlsAcceptor::from(Arc::new(server));
    let name = ServerName::try_from("localhost").unwrap();
    let server_side = observe(async move {
        let mut stream = acceptor
            .accept(s_io)
            .await
            .map_err(|e| format!("server: {e}"))?;
        let mut byte = [0u8; 1];
        stream
            .read_exact(&mut byte)
            .await
            .map_err(|e| format!("server: {e}"))?;
        stream
            .write_all(&byte)
            .await
            .map_err(|e| format!("server: {e}"))?;
        stream.flush().await.map_err(|e| format!("server: {e}"))
    });
    let client_side = observe(async move {
        let mut stream = connector
            .connect(name, c_io)
            .await
            .map_err(|e| format!("client: {e}"))?;
        // Application data flows both ways.
        stream
            .write_all(b"x")
            .await
            .map_err(|e| format!("client: {e}"))?;
        let mut byte = [0u8; 1];
        stream
            .read_exact(&mut byte)
            .await
            .map_err(|e| format!("client: {e}"))?;
        assert_eq!(&byte, b"x");
        let conn = stream.get_ref().1;
        let group = conn.negotiated_key_exchange_group().unwrap().name();
        let suite = conn.negotiated_cipher_suite().unwrap().suite();
        Ok::<_, String>(Seen {
            group: format!("{group:?}"),
            group_value: group,
            version: conn.protocol_version(),
            suite: format!("{suite:?}"),
            suite_value: suite,
            alpn: conn.alpn_protocol().map(<[u8]>::to_vec),
        })
    });
    let ((client_result, client_observed), (server_result, server_observed)) =
        tokio::join!(client_side, server_side);
    // A refusal shows on both sides; the client's words come first.
    let seen = client_result?;
    server_result?;
    Ok((seen, client_observed, server_observed))
}

#[tokio::test]
async fn compatible_peers_agree_on_the_post_quantum_hybrid() {
    let pki = Pki::new();
    let seen = handshake(
        pki.client(Profile::Compatible),
        pki.server(Profile::Compatible),
    )
    .await
    .unwrap();
    assert_eq!(seen.group, "X25519MLKEM768");
    assert_eq!(seen.version, Some(ProtocolVersion::TLSv1_3));
}

#[tokio::test]
async fn a_compatible_client_falls_back_to_x25519_with_a_classical_server() {
    let pki = Pki::new();
    let server = pki.server_with_groups(vec![kx_group::X25519]);
    let seen = handshake(pki.client(Profile::Compatible), server)
        .await
        .unwrap();
    assert_eq!(seen.group, "X25519");
    assert_eq!(seen.version, Some(ProtocolVersion::TLSv1_3));
}

#[tokio::test]
async fn a_compatible_client_reaches_a_cnsa2_server_with_ml_kem_1024() {
    let pki = Pki::new();
    let seen = handshake(pki.client(Profile::Compatible), pki.server(Profile::Cnsa2))
        .await
        .unwrap();
    assert_eq!(seen.group, "MLKEM1024");
    assert_eq!(seen.version, Some(ProtocolVersion::TLSv1_3));
}

#[tokio::test]
async fn cnsa2_peers_use_ml_kem_1024_and_aes_256_gcm() {
    let pki = Pki::new();
    let seen = handshake(pki.client(Profile::Cnsa2), pki.server(Profile::Cnsa2))
        .await
        .unwrap();
    assert_eq!(seen.group, "MLKEM1024");
    assert_eq!(seen.version, Some(ProtocolVersion::TLSv1_3));
    assert_eq!(seen.suite, "TLS13_AES_256_GCM_SHA384");
}

#[tokio::test]
async fn a_cnsa2_client_refuses_a_classical_only_server() {
    let pki = Pki::new();
    let server = pki.server_with_groups(vec![kx_group::X25519, kx_group::SECP256R1]);
    let err = handshake(pki.client(Profile::Cnsa2), server)
        .await
        .unwrap_err();
    assert!(!err.is_empty());
}

#[tokio::test]
async fn a_cnsa2_server_refuses_a_classical_only_client() {
    let pki = Pki::new();
    let provider = Arc::new(CryptoProvider {
        kx_groups: vec![kx_group::X25519, kx_group::SECP256R1],
        ..aws_lc_rs::default_provider()
    });
    let client = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(TLS13_ONLY)
        .unwrap()
        .with_root_certificates(pki.roots())
        .with_no_client_auth();
    assert!(handshake(client, pki.server(Profile::Cnsa2)).await.is_err());
}

#[tokio::test]
async fn cnsa1_peers_use_p_384_and_aes_256_gcm() {
    let pki = Pki::new();
    let seen = handshake(pki.client(Profile::Cnsa1), pki.server(Profile::Cnsa1))
        .await
        .unwrap();
    assert_eq!(seen.group, "secp384r1");
    assert_eq!(seen.version, Some(ProtocolVersion::TLSv1_3));
    assert_eq!(seen.suite, "TLS13_AES_256_GCM_SHA384");
}

/// #112: a peer that speaks only TLS 1.2 is observed as 1.2, with the ECDHE
/// group and the suite it used, and so is a classical server's X25519 under
/// TLS 1.3 (above, through the hybrid's X25519 component).
#[tokio::test]
async fn a_compatible_client_observes_a_tls_1_2_server() {
    let pki = Pki::new();
    let server = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(pki.chain.clone(), pki.key())
        .unwrap();
    let seen = handshake(pki.client(Profile::Compatible), server)
        .await
        .unwrap();
    assert_eq!(seen.version, Some(ProtocolVersion::TLSv1_2));
}

/// #112: every handshake is counted under its class, version and group. The
/// class is one only this test uses here, so the count is exact.
#[tokio::test]
async fn each_handshake_is_counted_by_class_version_and_group() {
    let pki = Pki::new();
    let count = |group: &str| {
        key_exchange_counts()
            .into_iter()
            .find(|&(c, v, g, _)| c == Class::Healthcheck && v == "1.3" && g == group)
            .map_or(0, |(_, _, _, n)| n)
    };
    let before = count("X25519MLKEM768");
    for _ in 0..2 {
        let client = client_config(Profile::Compatible, Class::Healthcheck, pki.roots()).unwrap();
        handshake(client, pki.server(Profile::Compatible))
            .await
            .unwrap();
    }
    assert_eq!(count("X25519MLKEM768"), before + 2);
    // The server side is counted under the listeners.
    assert!(key_exchange_counts()
        .iter()
        .any(|&(c, v, g, n)| c == Class::Listeners
            && v == "1.3"
            && g == "X25519MLKEM768"
            && n >= 2));
    // Labels come from fixed sets only.
    for (_, version, group, _) in key_exchange_counts() {
        assert!(["1.3", "1.2", "unknown"].contains(&version), "{version}");
        assert!(
            [
                "X25519MLKEM768",
                "MLKEM1024",
                "X25519",
                "secp256r1",
                "secp384r1",
                "other"
            ]
            .contains(&group),
            "{group}"
        );
    }
}

/// #112: every series the service can produce exists from the start, so the
/// first handshake of each is an increase Prometheus can see: 6 groups under
/// TLS 1.3 for each of the five classes, and 4 classical ones under TLS 1.2
/// for the four that may speak it.
#[test]
fn every_series_exists_from_the_start() {
    let base = baseline();
    assert_eq!(base.len(), 5 * 6 + 4 * 4);
    assert!(base.values().all(|&n| n == 0));
    let counts = key_exchange_counts();
    for key in base.keys() {
        assert!(
            counts.iter().any(|&(c, v, g, _)| (c, v, g) == *key),
            "{key:?}"
        );
    }
    assert!(!base.contains_key(&(Class::Listeners, "1.2", "X25519")));
    assert!(!base.contains_key(&(Class::Forward, "1.2", "MLKEM1024")));
    assert!(!base
        .keys()
        .any(|&(c, _, _)| c == Class::Healthcheck || c == Class::Mcp));
}

/// #112: outside [`observe`] nothing is recorded for the caller, and a
/// plain future observes nothing.
#[tokio::test]
async fn a_future_without_a_handshake_observes_nothing() {
    let (out, seen) = observe(async { 7 }).await;
    assert_eq!(out, 7);
    assert_eq!(seen, None);
}

/// #112: under `compatible`, a peer that would not use ML-KEM is warned
/// about, once per class and group; a post-quantum one is not, and the
/// stricter profiles never fall back. The class is one nothing else in this
/// binary uses, so the once is this test's.
#[tokio::test]
async fn a_classical_peer_under_compatible_is_warned_about_once() {
    let pki = Pki::new();
    let client = || client_config(Profile::Compatible, Class::Mcp, pki.roots()).unwrap();
    handshake(client(), pki.server(Profile::Compatible))
        .await
        .unwrap();
    // The post-quantum handshake took no warning.
    assert!(first_classical(
        Profile::Compatible,
        Class::Mcp,
        "secp256r1"
    ));
    handshake(client(), pki.server_with_groups(vec![kx_group::X25519]))
        .await
        .unwrap();
    // The classical one did: a second would not warn again.
    assert!(!first_classical(Profile::Compatible, Class::Mcp, "X25519"));
    assert!(!first_classical(
        Profile::Compatible,
        Class::Mcp,
        "X25519MLKEM768"
    ));
    assert!(!first_classical(
        Profile::Compatible,
        Class::Mcp,
        "MLKEM1024"
    ));
    assert!(!first_classical(Profile::Cnsa1, Class::Mcp, "secp384r1"));
}

#[tokio::test]
async fn the_listeners_refuse_a_tls_1_2_client() {
    let pki = Pki::new();
    for profile in [Profile::Compatible, Profile::Cnsa1, Profile::Cnsa2] {
        let client =
            ClientConfig::builder_with_provider(provider(Profile::Compatible, Class::Forward))
                .with_protocol_versions(&[&rustls::version::TLS12])
                .unwrap()
                .with_root_certificates(pki.roots())
                .with_no_client_auth();
        assert!(
            handshake(client, pki.server(profile)).await.is_err(),
            "{profile:?}"
        );
    }
}

#[tokio::test]
async fn a_client_that_does_not_trust_the_ca_is_refused() {
    let pki = Pki::new();
    let other = Pki::new();
    let client = client_config(Profile::Compatible, Class::Forward, other.roots()).unwrap();
    let err = handshake(client, pki.server(Profile::Compatible))
        .await
        .unwrap_err();
    assert!(err.starts_with("client:"), "{err}");
}

#[tokio::test]
async fn the_configurations_carry_their_alpn_protocols() {
    let pki = Pki::new();
    let server = pki.server(Profile::Compatible);
    assert_eq!(
        server.alpn_protocols,
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    );
    let client = pki.client(Profile::Compatible);
    assert_eq!(client.alpn_protocols, vec![b"http/1.1".to_vec()]);
    // And it is what the two agree on.
    let seen = handshake(client, server).await.unwrap();
    assert_eq!(seen.alpn.as_deref(), Some(&b"http/1.1"[..]));
}

#[test]
fn a_profile_is_read_by_its_exact_name() {
    for profile in [Profile::Compatible, Profile::Cnsa1, Profile::Cnsa2] {
        assert_eq!(Profile::parse(profile.name()), Some(profile));
    }
    for bad in [
        "",
        "Compatible",
        "CNSA2",
        "cnsa 2",
        "cnsa3",
        " cnsa2",
        "cnsa2 ",
        "fips",
    ] {
        assert_eq!(Profile::parse(bad), None, "{bad:?}");
    }
    assert_eq!(Profile::default(), Profile::Compatible);
}

#[test]
fn a_profile_deserializes_from_its_lower_case_name_only() {
    assert_eq!(
        serde_json::from_str::<Profile>("\"cnsa2\"").unwrap(),
        Profile::Cnsa2
    );
    assert_eq!(
        serde_json::from_str::<Profile>("\"compatible\"").unwrap(),
        Profile::Compatible
    );
    assert_eq!(
        serde_json::from_str::<Profile>("\"cnsa1\"").unwrap(),
        Profile::Cnsa1
    );
    for bad in ["\"CNSA2\"", "\"Cnsa2\"", "\"\"", "\"cnsa3\"", "2"] {
        assert!(serde_json::from_str::<Profile>(bad).is_err(), "{bad}");
    }
}

#[test]
fn certificates_are_read_from_a_pem_bundle_or_refused() {
    let one = Pki::new();
    let two = Pki::new();
    let both = format!("{}{}", one.ca_pem, two.ca_pem);
    let certs = parse_pem_certs(both.as_bytes(), "ca_file").unwrap();
    assert_eq!(certs, vec![one.ca.clone(), two.ca.clone()]);
    assert!(roots_of(&certs).is_ok());

    for (bad, why) in [
        (&b""[..], "contains no certificate"),
        (
            &b"this is not a certificate\n"[..],
            "contains no certificate",
        ),
        (
            &b"-----BEGIN CERTIFICATE-----\n!!!not base64!!!\n-----END CERTIFICATE-----\n"[..],
            "is not a PEM certificate",
        ),
    ] {
        let err = parse_pem_certs(bad, "ca_file").unwrap_err();
        assert!(err.starts_with("ca_file ") && err.contains(why), "{err}");
    }
}

#[test]
fn a_ca_file_is_read_from_disk_and_a_missing_one_is_named() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ca.pem");
    let err = load_pem_certs(&path, "forward_ca_file").unwrap_err();
    assert!(err.starts_with("cannot read forward_ca_file"), "{err}");
    std::fs::write(&path, "").unwrap();
    let err = load_pem_certs(&path, "forward_ca_file").unwrap_err();
    assert!(
        err.contains("forward_ca_file contains no certificate"),
        "{err}"
    );
}

#[test]
fn a_certificate_that_is_not_a_certificate_is_refused_as_a_root() {
    let junk = CertificateDer::from(vec![1u8, 2, 3]);
    assert!(roots_of(&[junk]).is_err());
}

#[test]
fn the_public_roots_are_not_empty() {
    assert!(!public_roots().roots.is_empty());
}

/// An HTTPS server for `localhost` that answers every request `200`.
async fn https_server(pki: &Pki) -> u16 {
    let acceptor = TlsAcceptor::from(Arc::new(pki.server(Profile::Compatible)));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut buf = [0u8; 2048];
                let _ = tls.read(&mut buf).await;
                let _ = tls
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
                let _ = tls.shutdown().await;
            });
        }
    });
    port
}

#[tokio::test]
async fn an_http_client_trusts_what_its_configuration_trusts() {
    let pki = Pki::new();
    let port = https_server(&pki).await;
    let url = format!("https://localhost:{port}/");

    let trusting = client_config(Profile::Compatible, Class::Forward, pki.roots()).unwrap();
    let reply = http_client(&trusting)
        .no_proxy()
        .build()
        .unwrap()
        .get(&url)
        .send()
        .await
        .expect("a client that trusts the CA connects");
    assert_eq!(reply.status(), 200);
    assert_eq!(reply.text().await.unwrap(), "ok");

    // The public roots alone do not hold the test CA.
    let public = client_config(Profile::Compatible, Class::Forward, public_roots()).unwrap();
    let result = http_client(&public)
        .no_proxy()
        .build()
        .unwrap()
        .get(&url)
        .send()
        .await;
    assert!(
        result.is_err(),
        "a certificate from an unknown CA is refused"
    );
}

#[test]
fn a_server_configuration_from_files_needs_a_certificate_and_a_key() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("none.pem");
    let err = server_config_from_files(Profile::Compatible, &missing, &missing).unwrap_err();
    assert!(err.contains("tls_cert_file"), "{err}");

    let pki = Pki::new();
    let key_file = dir.path().join("key.pem");
    std::fs::write(&key_file, "not a key").unwrap();
    let cert_file = dir.path().join("cert.pem");
    let pem = rcgen::KeyPair::generate().unwrap().public_key_pem();
    std::fs::write(&cert_file, pem).unwrap();
    // A public key is not a certificate.
    assert!(server_config_from_files(Profile::Compatible, &cert_file, &key_file).is_err());
    drop(pki);
}
