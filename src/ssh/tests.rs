//! Real connections, in process: each test starts a russh server on 127.0.0.1
//! built to offer only what a given peer would (OpenSSH 10's defaults, an
//! older OpenSSH, a classical-only server, a server with the CNSA 2.0
//! hybrids), connects the client to it and reads back what was negotiated.
//! The keys are made at run time.

use super::*;

use std::borrow::Cow;
use std::sync::atomic::{AtomicUsize, Ordering};

use russh::keys::ssh_key::private::RsaKeypair;
use russh::keys::EcdsaCurve;
use russh::server::{self, Auth, PublicKeyOffer, VerifiedPublicKey};
use russh::{cipher, kex, Preferred};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use algorithms::{host_key_offer, rsa_user_hashes};

// ── Keys ──────────────────────────────────────────────────────────────────────

fn generate(algorithm: Algorithm) -> PrivateKey {
    PrivateKey::random(&mut rand::rng(), algorithm).unwrap()
}

fn rsa(bits: usize) -> PrivateKey {
    PrivateKey::from(RsaKeypair::random(&mut rand::rng(), bits).unwrap())
}

fn p384() -> PrivateKey {
    generate(Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP384,
    })
}

fn ed25519() -> PrivateKey {
    generate(Algorithm::Ed25519)
}

fn mldsa87() -> PrivateKey {
    generate(Algorithm::MlDsa87P384)
}

fn public(key: &PrivateKey) -> PublicKey {
    key.public_key().clone()
}

fn fingerprint(key: &PrivateKey) -> String {
    key.public_key().fingerprint(HashAlg::Sha256).to_string()
}

// ── The server ────────────────────────────────────────────────────────────────

/// What a server offers. The defaults are OpenSSH 10's.
#[derive(Clone)]
struct Spec {
    kex: Vec<kex::Name>,
    ciphers: Vec<cipher::Name>,
    /// Whether the server agrees to strict key exchange.
    strict: bool,
    /// Refuse every user-key signature but `ssh-rsa`, as a server that has
    /// not moved on from SHA-1 would.
    only_ssh_rsa: bool,
}

impl Spec {
    fn openssh_10() -> Self {
        Spec {
            kex: vec![
                kex::MLKEM768X25519_SHA256,
                kex::SNTRUP761X25519_SHA512,
                kex::SNTRUP761X25519_SHA512_OPENSSH,
                kex::CURVE25519,
                kex::CURVE25519_PRE_RFC_8731,
                kex::ECDH_SHA2_NISTP256,
                kex::ECDH_SHA2_NISTP384,
                kex::ECDH_SHA2_NISTP521,
            ],
            ciphers: vec![
                cipher::CHACHA20_POLY1305,
                cipher::AES_128_GCM,
                cipher::AES_256_GCM,
            ],
            strict: true,
            only_ssh_rsa: false,
        }
    }

    fn kex(mut self, kex: &[kex::Name]) -> Self {
        self.kex = kex.to_vec();
        self
    }

    fn ciphers(mut self, ciphers: &[cipher::Name]) -> Self {
        self.ciphers = ciphers.to_vec();
        self
    }

    fn without_strict_kex(mut self) -> Self {
        self.strict = false;
        self
    }

    fn only_ssh_rsa(mut self) -> Self {
        self.only_ssh_rsa = true;
        self
    }

    fn config(&self, keys: Vec<PrivateKey>) -> server::Config {
        let mut kex = self.kex.clone();
        kex.push(kex::EXTENSION_SUPPORT_AS_SERVER);
        if self.strict {
            kex.push(kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER);
        }
        server::Config {
            keys,
            preferred: Preferred {
                kex: Cow::Owned(kex),
                cipher: Cow::Owned(self.ciphers.clone()),
                ..Preferred::DEFAULT
            },
            // A refused login should not take a second.
            auth_rejection_time: Duration::ZERO,
            auth_rejection_time_initial: Some(Duration::ZERO),
            ..server::Config::default()
        }
    }
}

/// The signature algorithms the server was asked about and verified.
#[derive(Clone, Default)]
struct Seen {
    offered: Arc<Mutex<Vec<Algorithm>>>,
    signed: Arc<Mutex<Vec<Algorithm>>>,
}

struct Handler {
    seen: Seen,
    only_ssh_rsa: bool,
}

impl Handler {
    fn accepts(&self, algorithm: &Algorithm) -> bool {
        !self.only_ssh_rsa || *algorithm == (Algorithm::Rsa { hash: None })
    }
}

impl server::Handler for Handler {
    type Error = russh::Error;

    async fn auth_publickey_offered(
        &mut self,
        _user: &str,
        offer: PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        self.seen
            .offered
            .lock()
            .unwrap()
            .push(offer.algorithm.clone());
        Ok(if self.accepts(offer.algorithm) {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn auth_publickey(
        &mut self,
        _user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        self.seen.signed.lock().unwrap().push(key.algorithm.clone());
        Ok(if self.accepts(key.algorithm) {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }
}

struct TestServer {
    port: u16,
    seen: Seen,
    connections: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A server on 127.0.0.1 holding `keys`, offering what `spec` says.
async fn serve(spec: Spec, keys: Vec<&PrivateKey>) -> TestServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = Arc::new(spec.config(keys.into_iter().cloned().collect()));
    let seen = Seen::default();
    let connections = Arc::new(AtomicUsize::new(0));
    let task = tokio::spawn({
        let (seen, connections) = (seen.clone(), connections.clone());
        async move {
            while let Ok((stream, _)) = listener.accept().await {
                connections.fetch_add(1, Ordering::SeqCst);
                let handler = Handler {
                    seen: seen.clone(),
                    only_ssh_rsa: spec.only_ssh_rsa,
                };
                if let Ok(session) = server::run_stream(config.clone(), stream, handler).await {
                    tokio::spawn(session);
                }
            }
        }
    });
    TestServer {
        port,
        seen,
        connections,
        task,
    }
}

fn connections(server: &TestServer) -> usize {
    server.connections.load(Ordering::SeqCst)
}

// ── The client ────────────────────────────────────────────────────────────────

async fn connect_to(
    server: &TestServer,
    user_key: &PrivateKey,
    pins: &[PublicKey],
    profile: Profile,
) -> Result<Connected, SshError> {
    connect(&Params {
        host: "127.0.0.1",
        port: server.port,
        user: "agent",
        key: Arc::new(user_key.clone()),
        pins,
        profile,
        class: TargetClass::Read,
        timeout: Duration::from_secs(20),
    })
    .await
}

fn count(class: TargetClass, kex: &str) -> u64 {
    key_exchange_counts()
        .into_iter()
        .find(|&(c, k, _)| c == class && k == kex)
        .map_or(0, |(_, _, n)| n)
}

fn names<T: AsRef<str>>(items: &[T]) -> Vec<&str> {
    items.iter().map(AsRef::as_ref).collect()
}

// ── Compatible, against what a lab runs ───────────────────────────────────────

#[tokio::test]
async fn compatible_agrees_mlkem768_with_an_openssh_10_server() {
    let host = ed25519();
    let server = serve(Spec::openssh_10(), vec![&host]).await;
    let before = count(TargetClass::Read, "mlkem768x25519-sha256");

    let c = connect_to(&server, &ed25519(), &[public(&host)], Profile::Compatible)
        .await
        .unwrap();

    assert_eq!(
        c.negotiated,
        Negotiated {
            kex: "mlkem768x25519-sha256",
            host_key_alg: "ssh-ed25519",
            cipher_c2s: "chacha20-poly1305@openssh.com",
            cipher_s2c: "chacha20-poly1305@openssh.com",
            strict_kex: true,
        }
    );
    assert!(c.negotiated.post_quantum());
    assert!(count(TargetClass::Read, "mlkem768x25519-sha256") > before);
}

#[tokio::test]
async fn compatible_agrees_the_sntrup_hybrid_with_openssh_9_6_to_9_8() {
    let host = ed25519();
    let spec = Spec::openssh_10().kex(&[
        kex::SNTRUP761X25519_SHA512_OPENSSH,
        kex::CURVE25519,
        kex::ECDH_SHA2_NISTP256,
    ]);
    let server = serve(spec, vec![&host]).await;

    let c = connect_to(&server, &ed25519(), &[public(&host)], Profile::Compatible)
        .await
        .unwrap();

    assert_eq!(c.negotiated.kex, "sntrup761x25519-sha512@openssh.com");
    assert!(c.negotiated.post_quantum());
    assert!(c.negotiated.strict_kex);
}

#[tokio::test]
async fn sntrup_only_server_is_reached_under_its_standard_name_too() {
    let host = ed25519();
    let spec = Spec::openssh_10().kex(&[kex::SNTRUP761X25519_SHA512]);
    let server = serve(spec, vec![&host]).await;

    let c = connect_to(&server, &ed25519(), &[public(&host)], Profile::Compatible)
        .await
        .unwrap();

    assert_eq!(c.negotiated.kex, "sntrup761x25519-sha512");
}

#[tokio::test]
async fn a_classical_only_server_with_strict_kex_gets_a_counted_classical_exchange() {
    let host = ed25519();
    let spec = Spec::openssh_10().kex(&[kex::CURVE25519]);
    let server = serve(spec, vec![&host]).await;
    let before = count(TargetClass::Read, "curve25519-sha256");

    let c = connect_to(&server, &ed25519(), &[public(&host)], Profile::Compatible)
        .await
        .unwrap();

    assert_eq!(c.negotiated.kex, "curve25519-sha256");
    assert!(!c.negotiated.post_quantum());
    assert!(count(TargetClass::Read, "curve25519-sha256") > before);
}

/// #112, as for TLS: under `compatible`, the first classical exchange of a
/// class and key exchange is warned about, and no later one is. The stricter
/// profiles offer nothing classical but their own P-384 exchange, which is
/// not a fallback.
#[test]
fn a_classical_exchange_under_compatible_is_warned_about_once() {
    // The post-quantum exchanges took no warning.
    for kex in [
        "mlkem768x25519-sha256",
        "sntrup761x25519-sha512",
        "sntrup761x25519-sha512@openssh.com",
        "mlkem1024nistp384-sha384",
    ] {
        assert!(!first_classical(
            Profile::Compatible,
            TargetClass::Write,
            kex
        ));
    }
    // A classical one did; a second would not warn again.
    assert!(first_classical(
        Profile::Compatible,
        TargetClass::Write,
        "ecdh-sha2-nistp256"
    ));
    assert!(!first_classical(
        Profile::Compatible,
        TargetClass::Write,
        "ecdh-sha2-nistp256"
    ));
    // Another class, or another key exchange, is a new warning.
    assert!(first_classical(
        Profile::Compatible,
        TargetClass::Read,
        "ecdh-sha2-nistp256"
    ));
    assert!(first_classical(
        Profile::Compatible,
        TargetClass::Write,
        "ecdh-sha2-nistp384"
    ));
    assert!(!first_classical(
        Profile::Cnsa1,
        TargetClass::Write,
        "ecdh-sha2-nistp521"
    ));
}

#[tokio::test]
async fn a_server_without_strict_kex_is_refused_under_compatible() {
    let host = ed25519();
    let server = serve(Spec::openssh_10().without_strict_kex(), vec![&host]).await;

    let err = connect_to(&server, &ed25519(), &[public(&host)], Profile::Compatible)
        .await
        .unwrap_err();

    assert!(
        matches!(
            err,
            SshError::StrictKexRequired {
                profile: "compatible"
            }
        ),
        "{err}"
    );
    assert!(err.to_string().contains("compatible"), "{err}");
    // It did not get as far as the user key.
    assert!(server.seen.offered.lock().unwrap().is_empty());
}

// ── CNSA 1.0 and 2.0 ──────────────────────────────────────────────────────────

#[tokio::test]
async fn cnsa2_agrees_the_hybrids_and_asks_for_strict_kex_without_requiring_it() {
    let host = mldsa87();
    let user = mldsa87();
    let spec = Spec::openssh_10()
        .kex(&[kex::MLKEM1024NISTP384_SHA384])
        .ciphers(&[cipher::AES_256_GCM])
        .without_strict_kex();
    let server = serve(spec, vec![&host]).await;
    let before = count(TargetClass::Read, "mlkem1024nistp384-sha384");

    let c = connect_to(&server, &user, &[public(&host)], Profile::Cnsa2)
        .await
        .unwrap();

    assert_eq!(
        c.negotiated,
        Negotiated {
            kex: "mlkem1024nistp384-sha384",
            host_key_alg: "ssh-mldsa87-p384",
            cipher_c2s: "aes256-gcm@openssh.com",
            cipher_s2c: "aes256-gcm@openssh.com",
            strict_kex: false,
        }
    );
    assert!(c.negotiated.post_quantum());
    assert!(count(TargetClass::Read, "mlkem1024nistp384-sha384") > before);
}

#[tokio::test]
async fn cnsa2_strict_kex_is_negotiated_when_the_server_has_it() {
    let host = mldsa87();
    let spec = Spec::openssh_10()
        .kex(&[kex::MLKEM1024NISTP384_SHA384])
        .ciphers(&[cipher::AES_256_GCM]);
    let server = serve(spec, vec![&host]).await;

    let c = connect_to(&server, &mldsa87(), &[public(&host)], Profile::Cnsa2)
        .await
        .unwrap();

    assert!(c.negotiated.strict_kex);
}

#[tokio::test]
async fn cnsa1_agrees_p384_ecdh_and_aes_256_gcm() {
    let host = p384();
    let spec = Spec::openssh_10()
        .kex(&[kex::ECDH_SHA2_NISTP384])
        .ciphers(&[cipher::AES_256_GCM]);
    let server = serve(spec, vec![&host]).await;

    let c = connect_to(&server, &p384(), &[public(&host)], Profile::Cnsa1)
        .await
        .unwrap();

    assert_eq!(c.negotiated.kex, "ecdh-sha2-nistp384");
    assert_eq!(c.negotiated.host_key_alg, "ecdsa-sha2-nistp384");
    assert_eq!(c.negotiated.cipher_c2s, "aes256-gcm@openssh.com");
    assert_eq!(c.negotiated.cipher_s2c, "aes256-gcm@openssh.com");
    // The classical P-384 exchange is the profile's own, not a fallback.
    assert!(!c.negotiated.post_quantum());
}

#[tokio::test]
async fn cnsa1_signs_an_rsa_user_key_with_rsa_sha2_512_only() {
    let host = p384();
    let user = rsa(3072);
    let spec = Spec::openssh_10()
        .kex(&[kex::ECDH_SHA2_NISTP384])
        .ciphers(&[cipher::AES_256_GCM]);
    let server = serve(spec, vec![&host]).await;

    connect_to(&server, &user, &[public(&host)], Profile::Cnsa1)
        .await
        .unwrap();

    let sha512 = Algorithm::Rsa {
        hash: Some(HashAlg::Sha512),
    };
    let only = std::slice::from_ref(&sha512);
    assert_eq!(server.seen.offered.lock().unwrap().as_slice(), only);
    assert_eq!(server.seen.signed.lock().unwrap().as_slice(), only);
}

#[tokio::test]
async fn cnsa1_and_cnsa2_refuse_a_server_without_their_algorithms() {
    // What a current OpenSSH offers: no P-384-only or ML-KEM-1024 exchange.
    let host = ed25519();
    let spec = Spec::openssh_10().kex(&[
        kex::MLKEM768X25519_SHA256,
        kex::CURVE25519,
        kex::ECDH_SHA2_NISTP256,
    ]);
    let server = serve(spec, vec![&host]).await;

    let pin = p384();
    let err = connect_to(&server, &p384(), &[public(&pin)], Profile::Cnsa1)
        .await
        .unwrap_err();
    assert!(
        matches!(err, SshError::Ssh(russh::Error::NoCommonAlgo { .. })),
        "{err}"
    );

    let pin = mldsa87();
    let err = connect_to(&server, &mldsa87(), &[public(&pin)], Profile::Cnsa2)
        .await
        .unwrap_err();
    assert!(
        matches!(err, SshError::Ssh(russh::Error::NoCommonAlgo { .. })),
        "{err}"
    );
}

#[tokio::test]
async fn cnsa1_refuses_a_server_that_offers_only_chacha() {
    let host = p384();
    let spec = Spec::openssh_10()
        .kex(&[kex::ECDH_SHA2_NISTP384])
        .ciphers(&[cipher::CHACHA20_POLY1305]);
    let server = serve(spec, vec![&host]).await;

    let err = connect_to(&server, &p384(), &[public(&host)], Profile::Cnsa1)
        .await
        .unwrap_err();

    assert!(
        matches!(err, SshError::Ssh(russh::Error::NoCommonAlgo { .. })),
        "{err}"
    );
}

// ── Host-key pins ─────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_key_that_is_not_pinned_is_refused_and_named() {
    let host = ed25519();
    let other = ed25519();
    let server = serve(Spec::openssh_10(), vec![&host]).await;

    let err = connect_to(&server, &ed25519(), &[public(&other)], Profile::Compatible)
        .await
        .unwrap_err();

    assert!(matches!(err, SshError::HostKeyNotPinned { .. }), "{err}");
    let message = err.to_string();
    assert!(message.contains(&fingerprint(&host)), "{message}");
    assert!(message.contains("ssh-ed25519"), "{message}");
    assert!(message.contains(&fingerprint(&other)), "pinned: {message}");
    // Refused before the user key was offered.
    assert!(server.seen.offered.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_pin_of_another_type_is_tried_next_and_succeeds() {
    // The server holds Ed25519 key B and ECDSA key R. The target pins another
    // Ed25519 key A and R. Ed25519 is first in the profile's order, so the
    // server presents B, which fails; the second connection offers only
    // ECDSA P-384 and gets R.
    let b = ed25519();
    let r = p384();
    let a = ed25519();
    let server = serve(Spec::openssh_10(), vec![&b, &r]).await;

    let c = connect_to(
        &server,
        &ed25519(),
        &[public(&a), public(&r)],
        Profile::Compatible,
    )
    .await
    .unwrap();

    assert_eq!(c.negotiated.host_key_alg, "ecdsa-sha2-nistp384");
    assert_eq!(connections(&server), 2);
}

#[tokio::test]
async fn it_fails_when_every_pinned_type_was_tried_and_names_each_key_presented() {
    let b = ed25519();
    let r = p384();
    let server = serve(Spec::openssh_10(), vec![&b, &r]).await;
    let (a, r2) = (ed25519(), p384());

    let err = connect_to(
        &server,
        &ed25519(),
        &[public(&a), public(&r2)],
        Profile::Compatible,
    )
    .await
    .unwrap_err();

    assert!(matches!(err, SshError::HostKeyNotPinned { .. }), "{err}");
    let message = err.to_string();
    assert!(message.contains(&fingerprint(&b)), "{message}");
    assert!(message.contains(&fingerprint(&r)), "{message}");
    assert!(message.contains("ssh-ed25519"), "{message}");
    assert!(message.contains("ecdsa-sha2-nistp384"), "{message}");
    assert_eq!(connections(&server), 2);
    assert!(server.seen.offered.lock().unwrap().is_empty());
}

#[tokio::test]
async fn the_host_key_offer_is_the_pinned_types_not_the_profiles_whole_list() {
    // A server with an Ed25519 key and a pinned ECDSA key presents the ECDSA
    // one, because Ed25519 is not offered.
    let ed = ed25519();
    let r = p384();
    let server = serve(Spec::openssh_10(), vec![&ed, &r]).await;

    let c = connect_to(&server, &ed25519(), &[public(&r)], Profile::Compatible)
        .await
        .unwrap();

    assert_eq!(c.negotiated.host_key_alg, "ecdsa-sha2-nistp384");
    assert_eq!(connections(&server), 1);
}

// ── Refusals before connecting ────────────────────────────────────────────────

#[tokio::test]
async fn a_pin_or_user_key_the_profile_does_not_allow_is_refused_before_connecting() {
    let host = ed25519();
    let server = serve(Spec::openssh_10(), vec![&host]).await;
    let p521 = generate(Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP521,
    });

    // (profile, user key, pin) and the key the error should name.
    let weak_rsa = rsa(2048);
    let cases: Vec<(Profile, PrivateKey, PrivateKey)> = vec![
        // The pin: Ed25519 is not in the cnsa1 or cnsa2 row.
        (Profile::Cnsa1, p384(), ed25519()),
        (Profile::Cnsa2, mldsa87(), ed25519()),
        // RSA of 2048 bits is not CNSA 1.0 (RFC 9212, section 7).
        (Profile::Cnsa1, p384(), weak_rsa.clone()),
        // The user key.
        (Profile::Cnsa1, ed25519(), p384()),
        (Profile::Cnsa1, weak_rsa.clone(), p384()),
        (Profile::Cnsa2, p384(), mldsa87()),
        (Profile::Compatible, p521.clone(), ed25519()),
        (Profile::Compatible, ed25519(), p521),
    ];
    for (profile, user, pin) in cases {
        let err = connect_to(&server, &user, &[public(&pin)], profile)
            .await
            .unwrap_err();
        let message = err.to_string();
        assert!(
            matches!(
                err,
                SshError::PinNotAllowed { .. } | SshError::UserKeyNotAllowed { .. }
            ),
            "{message}"
        );
        assert!(message.contains(profile.name()), "{message}");
    }
    assert_eq!(connections(&server), 0);

    // A target that pins nothing has nothing to check the host against.
    let err = connect_to(&server, &ed25519(), &[], Profile::Compatible)
        .await
        .unwrap_err();
    assert!(matches!(err, SshError::NoPins), "{err}");
    assert_eq!(connections(&server), 0);
}

#[tokio::test]
async fn an_error_names_the_key_with_its_fingerprint_and_type() {
    let host = ed25519();
    let server = serve(Spec::openssh_10(), vec![&host]).await;
    let user = ed25519();

    let err = connect_to(&server, &user, &[public(&p384())], Profile::Cnsa2)
        .await
        .unwrap_err();

    assert!(matches!(err, SshError::PinNotAllowed { .. }), "{err}");
    assert!(err.to_string().contains("ecdsa-sha2-nistp384"), "{err}");
    assert!(err.to_string().contains("SHA256:"), "{err}");
}

// ── RSA user keys ─────────────────────────────────────────────────────────────

#[tokio::test]
async fn an_rsa_user_key_signs_with_rsa_sha2_512_first() {
    let host = ed25519();
    let user = rsa(2048);
    let server = serve(Spec::openssh_10(), vec![&host]).await;

    connect_to(&server, &user, &[public(&host)], Profile::Compatible)
        .await
        .unwrap();

    let sha512 = Algorithm::Rsa {
        hash: Some(HashAlg::Sha512),
    };
    assert_eq!(*server.seen.signed.lock().unwrap(), [sha512]);
}

#[tokio::test]
async fn a_server_that_takes_only_ssh_rsa_fails_authentication_and_never_gets_ssh_rsa() {
    let host = ed25519();
    let user = rsa(2048);
    let server = serve(Spec::openssh_10().only_ssh_rsa(), vec![&host]).await;

    let err = connect_to(&server, &user, &[public(&host)], Profile::Compatible)
        .await
        .unwrap_err();

    match &err {
        SshError::AuthFailed { tried } => {
            assert_eq!(tried, &["rsa-sha2-512", "rsa-sha2-256"]);
        }
        other => panic!("expected an authentication failure, got {other}"),
    }
    let ssh_rsa = Algorithm::Rsa { hash: None };
    let offered = server.seen.offered.lock().unwrap();
    assert!(!offered.is_empty(), "the server was never asked");
    assert!(!offered.contains(&ssh_rsa), "{offered:?}");
    assert!(server.seen.signed.lock().unwrap().is_empty());
}

#[test]
fn the_rsa_hashes_follow_the_profile_and_the_servers_list() {
    use HashAlg::{Sha256, Sha512};
    // The server listed 512 (or sent no list): 512 first, then 256.
    assert_eq!(
        rsa_user_hashes(Profile::Compatible, false),
        [Sha512, Sha256]
    );
    // It listed 256 but not 512: 256 first, then the one it left out.
    assert_eq!(rsa_user_hashes(Profile::Compatible, true), [Sha256, Sha512]);
    // cnsa1 allows 512 alone, whatever the server lists.
    assert_eq!(rsa_user_hashes(Profile::Cnsa1, false), [Sha512]);
    assert_eq!(rsa_user_hashes(Profile::Cnsa1, true), [Sha512]);
    assert!(rsa_user_hashes(Profile::Cnsa2, false).is_empty());
}

// ── Timeouts ──────────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_server_that_never_answers_times_out() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accept = tokio::spawn(async move {
        // Accept, say nothing, keep the socket open.
        let held = listener.accept().await;
        std::future::pending::<()>().await;
        drop(held);
    });
    let host = ed25519();

    let err = connect(&Params {
        host: "127.0.0.1",
        port,
        user: "agent",
        key: Arc::new(ed25519()),
        pins: &[public(&host)],
        profile: Profile::Compatible,
        class: TargetClass::Read,
        timeout: Duration::from_millis(300),
    })
    .await
    .unwrap_err();
    accept.abort();

    assert!(matches!(err, SshError::Timeout { .. }), "{err}");
}

// ── The lists ─────────────────────────────────────────────────────────────────

/// The lists are the table in docs/design/ssh-v0.5.0.md, name for name.
#[test]
fn each_profile_offers_exactly_what_the_design_lists() {
    let compatible = algorithms::of(Profile::Compatible);
    assert_eq!(
        names(compatible.kex),
        [
            "mlkem768x25519-sha256",
            "sntrup761x25519-sha512",
            "sntrup761x25519-sha512@openssh.com",
            "curve25519-sha256",
            "ecdh-sha2-nistp384",
            "ecdh-sha2-nistp256",
        ]
    );
    assert_eq!(
        compatible
            .keys
            .iter()
            .map(Algorithm::as_str)
            .collect::<Vec<_>>(),
        [
            "ssh-mldsa87-p384",
            "ssh-mldsa44-ed25519",
            "ssh-ed25519",
            "ecdsa-sha2-nistp384",
            "ecdsa-sha2-nistp256",
            "rsa-sha2-512",
            "rsa-sha2-256",
        ]
    );
    assert_eq!(
        names(compatible.ciphers),
        [
            "chacha20-poly1305@openssh.com",
            "aes256-gcm@openssh.com",
            "aes128-gcm@openssh.com",
        ]
    );

    let cnsa1 = algorithms::of(Profile::Cnsa1);
    assert_eq!(names(cnsa1.kex), ["ecdh-sha2-nistp384"]);
    assert_eq!(
        cnsa1.keys.iter().map(Algorithm::as_str).collect::<Vec<_>>(),
        ["ecdsa-sha2-nistp384", "rsa-sha2-512"]
    );
    assert_eq!(names(cnsa1.ciphers), ["aes256-gcm@openssh.com"]);

    let cnsa2 = algorithms::of(Profile::Cnsa2);
    assert_eq!(names(cnsa2.kex), ["mlkem1024nistp384-sha384"]);
    assert_eq!(
        cnsa2.keys.iter().map(Algorithm::as_str).collect::<Vec<_>>(),
        ["ssh-mldsa87-p384"]
    );
    assert_eq!(names(cnsa2.ciphers), ["aes256-gcm@openssh.com"]);
}

#[test]
fn every_kex_list_ends_with_the_two_markers_and_nothing_weak_is_offered() {
    for profile in [Profile::Compatible, Profile::Cnsa1, Profile::Cnsa2] {
        let all_keys = algorithms::of(profile).keys.to_vec();
        let p = algorithms::preferred(profile, all_keys);
        let kex = names(&p.kex);
        assert_eq!(
            kex[kex.len() - 2..],
            ["ext-info-c", "kex-strict-c-v00@openssh.com"],
            "{profile:?}"
        );
        let all: Vec<String> = kex
            .iter()
            .map(ToString::to_string)
            .chain(p.key.iter().map(ToString::to_string))
            .chain(names(&p.cipher).iter().map(ToString::to_string))
            .chain(names(&p.mac).iter().map(ToString::to_string))
            .collect();
        for name in &all {
            assert_ne!(name, "ssh-rsa", "{profile:?}");
            for weak in ["sha1", "diffie-hellman", "-cbc", "-ctr", "hmac", "3des"] {
                assert!(!name.contains(weak), "{profile:?} offers {name}");
            }
        }
        // Only AEAD ciphers, so no MAC is negotiated, and no compression.
        assert!(p.mac.is_empty());
        assert_eq!(names(&p.compression), ["none"]);
        for c in names(&p.cipher) {
            assert!(c.contains("gcm") || c.starts_with("chacha20"), "{c}");
        }
        assert_eq!(
            names(&p.cipher).contains(&"chacha20-poly1305@openssh.com"),
            profile == Profile::Compatible
        );
    }
}

#[test]
fn the_host_key_offer_follows_the_profiles_order_over_the_pinned_types() {
    let rsa_pin = rsa(2048);
    let pins = [public(&p384()), public(&ed25519()), public(&rsa_pin)];
    let offer = |tried: &[Algorithm]| -> Vec<String> {
        host_key_offer(Profile::Compatible, &pins, tried)
            .iter()
            .map(ToString::to_string)
            .collect()
    };

    assert_eq!(
        offer(&[]),
        [
            "ssh-ed25519",
            "ecdsa-sha2-nistp384",
            "rsa-sha2-512",
            "rsa-sha2-256"
        ]
    );
    assert_eq!(
        offer(&[Algorithm::Ed25519]),
        ["ecdsa-sha2-nistp384", "rsa-sha2-512", "rsa-sha2-256"]
    );
    // RSA is tried as a type: both of its hashes go together.
    assert_eq!(
        offer(&[Algorithm::Ed25519, Algorithm::Rsa { hash: None }]),
        ["ecdsa-sha2-nistp384"]
    );
    assert!(host_key_offer(Profile::Cnsa2, &pins, &[]).is_empty());
}

#[test]
fn the_exchange_counter_has_every_series_from_the_start() {
    let counts = key_exchange_counts();
    for class in [TargetClass::Read, TargetClass::Write] {
        for kex in algorithms::ALL_KEX {
            assert!(
                counts
                    .iter()
                    .any(|&(c, k, _)| c == class && k == kex.as_ref()),
                "{class:?} {}",
                kex.as_ref()
            );
        }
        assert!(counts.iter().any(|&(c, k, _)| c == class && k == "other"));
    }
}

/// Every key exchange a profile offers is one the counter has a series for.
#[test]
fn every_offered_kex_is_a_known_label() {
    for profile in [Profile::Compatible, Profile::Cnsa1, Profile::Cnsa2] {
        for kex in algorithms::of(profile).kex {
            assert!(algorithms::ALL_KEX.contains(kex), "{}", kex.as_ref());
        }
    }
}

#[test]
fn the_compose_names_are_those_of_the_ticket() {
    use super::compose_ticket::{self, Action};
    use super::frame::*;
    assert_eq!(MAX_COMPOSE_TICKET, compose_ticket::MAX_TICKET);
    assert_eq!(MAX_COMPOSE_LIST as u64, compose_ticket::MAX_LIST);
    assert_eq!(MAX_COMPOSE_PROJECT, compose_ticket::MAX_PROJECT);
    for word in COMPOSE_ACTIONS {
        // `status` too: it has a ticket of its own.
        let known = Action::parse(word).map(Action::as_str);
        assert_eq!(known, Some(word));
    }
    for name in ["a", "app-1", "-a", "a-", "", "A", "a_b", "a.b", "0"] {
        assert_eq!(
            valid_compose_project(name),
            compose_ticket::valid_project(name)
        );
    }
}
