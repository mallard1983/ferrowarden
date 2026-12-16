//! Every TLS configuration Ferrowarden uses, client and server, is built here
//! and nowhere else (a test in `docs_tests` fails on a TLS client or server
//! set up outside this module). One place means one crypto backend
//! (`aws-lc-rs`) and one rule for what each crypto profile allows.
//!
//! A **profile** fixes the protocol versions, the key-exchange groups and the
//! cipher suites of a connection:
//!
//! | Profile | Versions | Key exchange | Cipher suites |
//! |---|---|---|---|
//! | `compatible` | TLS 1.3 and 1.2 | X25519MLKEM768 (hybrid, preferred), X25519, P-256, P-384, ML-KEM-1024 | the backend's defaults (AES-GCM, ChaCha20-Poly1305) |
//! | `cnsa1` | TLS 1.3 and 1.2 | P-384 | AES-256-GCM with SHA-384 |
//! | `cnsa2` | TLS 1.3 | ML-KEM-1024 | `TLS13_AES_256_GCM_SHA384` |
//!
//! Ferrowarden's own listeners speak **TLS 1.3 only**, whatever the profile.
//! A peer that does not meet a profile fails the handshake: nothing falls back
//! to a weaker setting quietly.
//!
//! The profile governs the handshake, not which certificates are trusted: a
//! certificate chain is verified with every signature algorithm the backend
//! supports, so the public CAs keep working under `cnsa1` and `cnsa2`.
//! Certificate algorithms are a matter for the CA (docs/cryptography.md).
//!
//! Every key-exchange group and cipher suite a configuration offers is
//! wrapped so that a finished handshake is **observed**: the TLS version, the
//! key-exchange group and the cipher suite it negotiated. Each handshake is
//! counted by connection [`Class`], version and group
//! ([`key_exchange_counts`], the `ferrowarden_tls_key_exchanges_total` metric), and
//! [`observe`] hands the caller what the handshakes inside one future
//! negotiated (the `tls` fields of a `forward` event). Under `compatible`, a
//! classical key exchange is logged once per class and group, so the fallback
//! that profile allows is visible.
//!
//! This file is also compiled into `ferrowarden-mcp` (`#[path]`), so it uses
//! nothing else from the crate.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use rustls::crypto::aws_lc_rs::{self, cipher_suite, kx_group};
use rustls::crypto::cipher::{
    AeadKey, Iv, KeyBlockShape, MessageDecrypter, MessageEncrypter, Tls12AeadAlgorithm,
    Tls13AeadAlgorithm, UnsupportedOperationError,
};
use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup,
};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{
    CipherSuiteCommon, ClientConfig, ConnectionTrafficSecrets, NamedGroup, ProtocolVersion,
    RootCertStore, ServerConfig, SupportedCipherSuite, SupportedProtocolVersion, Tls12CipherSuite,
    Tls13CipherSuite,
};
use serde::{Deserialize, Serialize};

/// A crypto profile: see the module documentation for what each one allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    /// Post-quantum hybrid key exchange preferred, classical accepted.
    #[default]
    Compatible,
    /// CNSA 1.0: P-384 key exchange and AES-256-GCM with SHA-384.
    Cnsa1,
    /// CNSA 2.0: TLS 1.3 with ML-KEM-1024 only.
    Cnsa2,
}

impl Profile {
    /// The name as it is written in the configuration.
    pub fn name(self) -> &'static str {
        match self {
            Profile::Compatible => "compatible",
            Profile::Cnsa1 => "cnsa1",
            Profile::Cnsa2 => "cnsa2",
        }
    }

    /// Parse a configuration value (`FERROWARDEN_TLS_PROFILE` for the MCP
    /// bridge). Exact names only.
    #[allow(dead_code)] // Used by `ferrowarden-mcp`; the service reads serde.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "compatible" => Some(Profile::Compatible),
            "cnsa1" => Some(Profile::Cnsa1),
            "cnsa2" => Some(Profile::Cnsa2),
            _ => None,
        }
    }

    fn kx_groups(self) -> Vec<&'static dyn SupportedKxGroup> {
        match self {
            // The hybrid first, so it is the key share a client sends. Plain
            // ML-KEM-1024 last: offered, so a `cnsa2` peer can pick it.
            Profile::Compatible => vec![
                kx_group::X25519MLKEM768,
                kx_group::X25519,
                kx_group::SECP256R1,
                kx_group::SECP384R1,
                kx_group::MLKEM1024,
            ],
            Profile::Cnsa1 => vec![kx_group::SECP384R1],
            Profile::Cnsa2 => vec![kx_group::MLKEM1024],
        }
    }

    fn cipher_suites(self) -> Vec<SupportedCipherSuite> {
        match self {
            Profile::Compatible => aws_lc_rs::DEFAULT_CIPHER_SUITES.to_vec(),
            Profile::Cnsa1 => vec![
                cipher_suite::TLS13_AES_256_GCM_SHA384,
                cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            ],
            Profile::Cnsa2 => vec![cipher_suite::TLS13_AES_256_GCM_SHA384],
        }
    }

    fn client_versions(self) -> &'static [&'static SupportedProtocolVersion] {
        match self {
            Profile::Compatible | Profile::Cnsa1 => TLS13_AND_12,
            Profile::Cnsa2 => TLS13_ONLY,
        }
    }
}

static TLS13_AND_12: &[&SupportedProtocolVersion] =
    &[&rustls::version::TLS13, &rustls::version::TLS12];
static TLS13_ONLY: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];

/// The crypto provider of a profile for one class of connections: the
/// `aws-lc-rs` backend with the profile's key-exchange groups and cipher
/// suites, each wrapped so that the handshakes are observed.
pub fn provider(profile: Profile, class: Class) -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        cipher_suites: profile
            .cipher_suites()
            .into_iter()
            .map(observed_suite)
            .collect(),
        kx_groups: profile
            .kx_groups()
            .into_iter()
            .map(|group| observed_group(group, profile, class))
            .collect(),
        ..aws_lc_rs::default_provider()
    })
}

/// The public roots compiled into the binary (`webpki-roots`).
pub fn public_roots() -> RootCertStore {
    RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    }
}

/// A root store holding exactly `certs`.
pub fn roots_of(certs: &[CertificateDer<'static>]) -> Result<RootCertStore, String> {
    let mut roots = RootCertStore::empty();
    add_roots(&mut roots, certs)?;
    Ok(roots)
}

/// Add `certs` to `roots`.
pub fn add_roots(
    roots: &mut RootCertStore,
    certs: &[CertificateDer<'static>],
) -> Result<(), String> {
    for cert in certs {
        roots
            .add(cert.clone())
            .map_err(|e| format!("not a usable CA certificate: {e}"))?;
    }
    Ok(())
}

/// Every certificate in the PEM file at `path`. `what` names the setting in
/// the errors (`"forward_ca_file"`). A file without a certificate is an error.
/// No error holds file content: only the setting and what is wrong.
pub fn load_pem_certs(path: &Path, what: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    let pem = std::fs::read(path).map_err(|e| format!("cannot read {what} ({:?})", e.kind()))?;
    parse_pem_certs(&pem, what)
}

/// Every certificate in a PEM bundle. Empty is an error. The parser's own
/// message is not passed on, so no error holds file content.
pub fn parse_pem_certs(pem: &[u8], what: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    use rustls::pki_types::pem::PemObject;
    let certs = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| format!("{what} is not a PEM certificate bundle"))?;
    if certs.is_empty() {
        return Err(format!("{what} contains no certificate"));
    }
    Ok(certs)
}

/// A client configuration for `profile` and the connections of `class`, that
/// trusts `roots`, with ALPN `http/1.1` (the HTTP clients speak HTTP/1.1
/// only).
pub fn client_config(
    profile: Profile,
    class: Class,
    roots: RootCertStore,
) -> Result<ClientConfig, String> {
    let mut config = ClientConfig::builder_with_provider(provider(profile, class))
        .with_protocol_versions(profile.client_versions())
        .map_err(|e| format!("TLS setup failed: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.resumption = every_handshake_observed();
    Ok(config)
}

/// A client configuration for `profile` and `class` whose certificate check
/// is `verifier` (the health check's pinned certificate). No ALPN.
pub fn client_config_with_verifier(
    profile: Profile,
    class: Class,
    verifier: Arc<dyn rustls::client::danger::ServerCertVerifier>,
) -> Result<ClientConfig, String> {
    let mut config = ClientConfig::builder_with_provider(provider(profile, class))
        .with_protocol_versions(profile.client_versions())
        .map_err(|e| format!("TLS setup failed: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.resumption = every_handshake_observed();
    Ok(config)
}

/// Session resumption without TLS 1.2's: a resumed TLS 1.2 session makes no
/// key exchange, so it would negotiate nothing to observe. A resumed TLS 1.3
/// session still makes one (rustls offers only `psk_dhe_ke`).
fn every_handshake_observed() -> rustls::client::Resumption {
    rustls::client::Resumption::default()
        .tls12_resumption(rustls::client::Tls12Resumption::Disabled)
}

/// An HTTP client builder that uses `config` for TLS. Every `reqwest` client
/// starts here: the rest of the builder (timeouts, redirects, proxies) is the
/// caller's.
pub fn http_client(config: &ClientConfig) -> reqwest::ClientBuilder {
    reqwest::Client::builder().use_preconfigured_tls(config.clone())
}

/// The listeners' server configuration: TLS 1.3 only, the profile's groups
/// and suites, ALPN `h2` and `http/1.1`.
pub fn server_config(
    profile: Profile,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<ServerConfig, String> {
    let mut config = ServerConfig::builder_with_provider(provider(profile, Class::Listeners))
        .with_protocol_versions(TLS13_ONLY)
        .map_err(|e| format!("TLS setup failed: {e}"))?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(|e| format!("the TLS certificate and key are not usable: {e}"))?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(config)
}

/// The listeners' server configuration from PEM files: the certificate chain
/// in `cert_file`, the private key in `key_file`.
pub fn server_config_from_files(
    profile: Profile,
    cert_file: &Path,
    key_file: &Path,
) -> Result<ServerConfig, String> {
    use rustls::pki_types::pem::PemObject;
    let chain = load_pem_certs(cert_file, "tls_cert_file")?;
    let key = PrivateKeyDer::from_pem_file(key_file)
        .map_err(|e| format!("tls_key_file is not a usable PEM private key: {e}"))?;
    server_config(profile, chain, key)
}

// ── What each handshake negotiated ────────────────────────────────────────────

/// Which connections a configuration is for: the `class` label of
/// `ferrowarden_tls_key_exchanges_total`. The first five are the `[crypto]`
/// classes; the health check and the MCP bridge run as processes of their own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Class {
    /// Ferrowarden's own listeners (API, admin UI, metrics): inbound.
    Listeners,
    /// Vaultwarden, its sign-in, and the KV store.
    Vault,
    /// The targets agents call.
    Forward,
    /// Gotify, ntfy and webhooks.
    Notify,
    /// Syslog over TLS.
    Syslog,
    /// The audit archive's S3-compatible store.
    Archive,
    /// The container health check.
    Healthcheck,
    /// `ferrowarden-mcp`'s connection to Ferrowarden. Only that binary makes
    /// one; the service compiles this file too and never does.
    #[allow(dead_code)]
    Mcp,
}

impl Class {
    /// The label value.
    pub fn name(self) -> &'static str {
        match self {
            Class::Listeners => "listeners",
            Class::Vault => "vault",
            Class::Forward => "forward",
            Class::Notify => "notify",
            Class::Syslog => "syslog",
            Class::Archive => "archive",
            Class::Healthcheck => "healthcheck",
            Class::Mcp => "mcp",
        }
    }
}

/// What one handshake negotiated. Every value comes from a fixed set, so it
/// can be a metric label: the version is `1.3` or `1.2` (`unknown` if rustls
/// completed a key exchange without saying for which version), the group is
/// one of the groups the profiles offer or `other`, and the cipher suite is
/// one of the profiles' suites or `other`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Negotiated {
    pub version: &'static str,
    pub group: &'static str,
    /// `None` if no record was protected yet when the observation ended.
    pub cipher: Option<&'static str>,
}

impl Negotiated {
    /// Whether the key exchange resists a quantum computer: ML-KEM, alone or
    /// in the hybrid.
    pub fn post_quantum(&self) -> bool {
        is_post_quantum(self.group)
    }
}

/// Whether `group` (a name [`Negotiated::group`] uses) is post-quantum.
pub fn is_post_quantum(group: &str) -> bool {
    matches!(group, "X25519MLKEM768" | "MLKEM1024")
}

/// The key exchanges completed since start, by class, version and group.
/// Under TLS 1.3 the key exchange comes before the peer's certificate is
/// checked, so a connection refused afterwards (an untrusted certificate, a
/// peer that aborts) is counted too (a TLS 1.2 client checks the certificate
/// first): this is what peers agreed to, not how many
/// connections succeeded.
pub fn key_exchange_counts() -> Vec<(Class, &'static str, &'static str, u64)> {
    counts()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .map(|(&(class, version, group), &n)| (class, version, group, n))
        .collect()
}

/// Run `fut` and return what the handshakes made inside it negotiated (the
/// last one, if there were several), or `None` if it made none: a connection
/// that was reused, or a plain-HTTP one. The handshake must be driven by `fut`
/// itself, as a `reqwest` client built for one request does.
pub async fn observe<F: std::future::Future>(fut: F) -> (F::Output, Option<Negotiated>) {
    SEEN.scope(RefCell::new(Seen::default()), async move {
        let out = fut.await;
        let seen = SEEN.with(|seen| seen.borrow().negotiated());
        (out, seen)
    })
    .await
}

tokio::task_local! {
    static SEEN: RefCell<Seen>;
}

/// What [`observe`] has seen so far.
#[derive(Default)]
struct Seen {
    version: Option<&'static str>,
    group: Option<&'static str>,
    cipher: Option<&'static str>,
}

impl Seen {
    fn negotiated(&self) -> Option<Negotiated> {
        Some(Negotiated {
            version: self.version?,
            group: self.group?,
            cipher: self.cipher,
        })
    }
}

type Key = (Class, &'static str, &'static str);

/// Whether a handshake in `group` is the first classical one of `class`
/// under `compatible`, and so is warned about. The stricter profiles offer
/// no classical group to fall back to.
fn first_classical(profile: Profile, class: Class, group: &'static str) -> bool {
    static WARNED: OnceLock<Mutex<BTreeSet<(Class, &'static str)>>> = OnceLock::new();
    profile == Profile::Compatible
        && !is_post_quantum(group)
        && WARNED
            .get_or_init(Mutex::default)
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert((class, group))
}

fn counts() -> &'static Mutex<BTreeMap<Key, u64>> {
    static COUNTS: OnceLock<Mutex<BTreeMap<Key, u64>>> = OnceLock::new();
    COUNTS.get_or_init(|| Mutex::new(baseline()))
}

/// Every series the service can produce, at 0, so that each exists from the
/// start: a counter series that appears at 1 hides its first increment from
/// `increase()`, and the first classical handshake is the one to see. The
/// classes are the service's own (the health check and `ferrowarden-mcp` are
/// processes of their own); TLS 1.2 has no ML-KEM group, and the listeners
/// speak TLS 1.3 only.
fn baseline() -> BTreeMap<Key, u64> {
    const CLASSIC: [&str; 4] = ["X25519", "secp256r1", "secp384r1", "other"];
    const PQ: [&str; 2] = ["X25519MLKEM768", "MLKEM1024"];
    let mut out = BTreeMap::new();
    for class in [
        Class::Listeners,
        Class::Vault,
        Class::Forward,
        Class::Notify,
        Class::Syslog,
        Class::Archive,
    ] {
        for group in PQ.iter().chain(&CLASSIC) {
            out.insert((class, "1.3", *group), 0);
        }
        if class != Class::Listeners {
            for group in CLASSIC {
                out.insert((class, "1.2", group), 0);
            }
        }
    }
    out
}

/// A finished key exchange: count it, warn once about a classical one under
/// `compatible`, and tell [`observe`].
fn completed(profile: Profile, class: Class, version: &'static str, group: NamedGroup) {
    let group = group_name(group);
    *counts()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .entry((class, version, group))
        .or_insert(0) += 1;
    if first_classical(profile, class, group) {
        tracing::warn!(
            class = class.name(),
            group,
            "a TLS peer of this class did not agree to a post-quantum key exchange: the connection used {group}, which a quantum computer could break later. Logged once per class and group; ferrowarden_tls_key_exchanges_total counts every handshake"
        );
    }
    let _ = SEEN.try_with(|seen| {
        let mut seen = seen.borrow_mut();
        seen.version = Some(version);
        seen.group = Some(group);
    });
}

fn version_name(version: &SupportedProtocolVersion) -> &'static str {
    match version.version {
        ProtocolVersion::TLSv1_3 => "1.3",
        ProtocolVersion::TLSv1_2 => "1.2",
        _ => "unknown",
    }
}

fn group_name(group: NamedGroup) -> &'static str {
    match group {
        NamedGroup::X25519MLKEM768 => "X25519MLKEM768",
        NamedGroup::MLKEM1024 => "MLKEM1024",
        NamedGroup::X25519 => "X25519",
        NamedGroup::secp256r1 => "secp256r1",
        NamedGroup::secp384r1 => "secp384r1",
        _ => "other",
    }
}

/// `group`, wrapped for `profile` and `class`. One wrapper per combination is
/// made, once, and kept for the life of the process: the provider takes
/// `&'static` groups, and there are at most a few dozen combinations.
fn observed_group(
    group: &'static dyn SupportedKxGroup,
    profile: Profile,
    class: Class,
) -> &'static dyn SupportedKxGroup {
    type Groups = Mutex<HashMap<(Profile, Class, u16), &'static ObservedGroup>>;
    static GROUPS: OnceLock<Groups> = OnceLock::new();
    *GROUPS
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .entry((profile, class, u16::from(group.name())))
        .or_insert_with(|| {
            Box::leak(Box::new(ObservedGroup {
                inner: group,
                profile,
                class,
            }))
        })
}

#[derive(Debug)]
struct ObservedGroup {
    inner: &'static dyn SupportedKxGroup,
    profile: Profile,
    class: Class,
}

impl SupportedKxGroup for ObservedGroup {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        Ok(Box::new(ObservedKx {
            inner: self.inner.start()?,
            profile: self.profile,
            class: self.class,
        }))
    }

    /// The server's side of a TLS 1.3 handshake (the only caller in rustls
    /// 0.23; the listeners speak TLS 1.3 only).
    fn start_and_complete(
        &self,
        peer_pub_key: &[u8],
    ) -> Result<CompletedKeyExchange, rustls::Error> {
        let done = self.inner.start_and_complete(peer_pub_key)?;
        completed(self.profile, self.class, "1.3", done.group);
        Ok(done)
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        self.inner.ffdhe_group()
    }

    fn name(&self) -> NamedGroup {
        self.inner.name()
    }

    fn fips(&self) -> bool {
        self.inner.fips()
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        self.inner.usable_for_version(version)
    }
}

struct ObservedKx {
    inner: Box<dyn ActiveKeyExchange>,
    profile: Profile,
    class: Class,
}

impl ActiveKeyExchange for ObservedKx {
    /// The client's TLS 1.3 key exchange. rustls 0.23 completes a TLS 1.2
    /// one through [`Self::complete_for_tls_version`] (TLS 1.2 treats a
    /// finite-field secret differently, so it must say the version), and the
    /// client's TLS 1.3 one through this. The handshake tests compare what is
    /// recorded here with what rustls says it negotiated, so a rustls that
    /// changed this would fail them.
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, rustls::Error> {
        let group = self.inner.group();
        let secret = self.inner.complete(peer_pub_key)?;
        completed(self.profile, self.class, "1.3", group);
        Ok(secret)
    }

    fn complete_for_tls_version(
        self: Box<Self>,
        peer_pub_key: &[u8],
        tls_version: &SupportedProtocolVersion,
    ) -> Result<SharedSecret, rustls::Error> {
        let group = self.inner.group();
        let secret = self
            .inner
            .complete_for_tls_version(peer_pub_key, tls_version)?;
        completed(self.profile, self.class, version_name(tls_version), group);
        Ok(secret)
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        self.inner.hybrid_component()
    }

    /// The client offered the hybrid and the server chose its classical part
    /// (X25519): a TLS 1.3 handshake whose group is that part.
    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<SharedSecret, rustls::Error> {
        let group = self.inner.hybrid_component().map(|(group, _)| group);
        let secret = self.inner.complete_hybrid_component(peer_pub_key)?;
        if let Some(group) = group {
            completed(self.profile, self.class, "1.3", group);
        }
        Ok(secret)
    }

    fn pub_key(&self) -> &[u8] {
        self.inner.pub_key()
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        self.inner.ffdhe_group()
    }

    fn group(&self) -> NamedGroup {
        self.inner.group()
    }
}

/// `suite` with its record protection wrapped, so the suite in use is known
/// once a record key is made. One per suite, made once.
fn observed_suite(suite: SupportedCipherSuite) -> SupportedCipherSuite {
    static SUITES: OnceLock<Mutex<HashMap<u16, SupportedCipherSuite>>> = OnceLock::new();
    *SUITES
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .entry(u16::from(suite.suite()))
        .or_insert_with(|| {
            let name = iana_name(suite.suite().as_str().unwrap_or("other"));
            match suite {
                SupportedCipherSuite::Tls13(s) => {
                    SupportedCipherSuite::Tls13(Box::leak(Box::new(Tls13CipherSuite {
                        common: common_of(&s.common),
                        hkdf_provider: s.hkdf_provider,
                        aead_alg: Box::leak(Box::new(ObservedAead13 {
                            inner: s.aead_alg,
                            name,
                        })),
                        quic: s.quic,
                    })))
                }
                SupportedCipherSuite::Tls12(s) => {
                    SupportedCipherSuite::Tls12(Box::leak(Box::new(Tls12CipherSuite {
                        common: common_of(&s.common),
                        prf_provider: s.prf_provider,
                        kx: s.kx,
                        sign: s.sign,
                        aead_alg: Box::leak(Box::new(ObservedAead12 {
                            inner: s.aead_alg,
                            name,
                        })),
                    })))
                }
            }
        })
}

/// The IANA name of a suite rustls names: rustls writes `TLS13_` where the
/// registry, and ECS's `tls.cipher`, write `TLS_` for the TLS 1.3 suites. Made
/// once per suite.
fn iana_name(rustls_name: &'static str) -> &'static str {
    match rustls_name.strip_prefix("TLS13_") {
        Some(rest) => Box::leak(format!("TLS_{rest}").into_boxed_str()),
        None => rustls_name,
    }
}

fn common_of(common: &CipherSuiteCommon) -> CipherSuiteCommon {
    CipherSuiteCommon {
        suite: common.suite,
        hash_provider: common.hash_provider,
        confidentiality_limit: common.confidentiality_limit,
    }
}

fn cipher_in_use(name: &'static str) {
    let _ = SEEN.try_with(|seen| seen.borrow_mut().cipher = Some(name));
}

struct ObservedAead13 {
    inner: &'static dyn Tls13AeadAlgorithm,
    name: &'static str,
}

impl Tls13AeadAlgorithm for ObservedAead13 {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        cipher_in_use(self.name);
        self.inner.encrypter(key, iv)
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        self.inner.decrypter(key, iv)
    }

    fn key_len(&self) -> usize {
        self.inner.key_len()
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        self.inner.extract_keys(key, iv)
    }

    fn fips(&self) -> bool {
        self.inner.fips()
    }
}

struct ObservedAead12 {
    inner: &'static dyn Tls12AeadAlgorithm,
    name: &'static str,
}

impl Tls12AeadAlgorithm for ObservedAead12 {
    fn encrypter(&self, key: AeadKey, iv: &[u8], extra: &[u8]) -> Box<dyn MessageEncrypter> {
        cipher_in_use(self.name);
        self.inner.encrypter(key, iv, extra)
    }

    fn decrypter(&self, key: AeadKey, iv: &[u8]) -> Box<dyn MessageDecrypter> {
        self.inner.decrypter(key, iv)
    }

    fn key_block_shape(&self) -> KeyBlockShape {
        self.inner.key_block_shape()
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: &[u8],
        explicit: &[u8],
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        self.inner.extract_keys(key, iv, explicit)
    }

    fn fips(&self) -> bool {
        self.inner.fips()
    }
}

#[cfg(test)]
#[path = "tls/tests.rs"]
mod tests;
