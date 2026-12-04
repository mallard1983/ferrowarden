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
//! This file is also compiled into `ferrowarden-mcp` (`#[path]`), so it uses
//! nothing else from the crate.

use std::path::Path;
use std::sync::Arc;

use rustls::crypto::aws_lc_rs::{self, cipher_suite, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig, SupportedCipherSuite, SupportedProtocolVersion,
};
use serde::Deserialize;

/// A crypto profile: see the module documentation for what each one allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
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

/// The crypto provider of a profile: the `aws-lc-rs` backend with the
/// profile's key-exchange groups and cipher suites.
pub fn provider(profile: Profile) -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        cipher_suites: profile.cipher_suites(),
        kx_groups: profile.kx_groups(),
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

/// A client configuration for `profile` that trusts `roots`, with ALPN
/// `http/1.1` (the HTTP clients speak HTTP/1.1 only).
pub fn client_config(profile: Profile, roots: RootCertStore) -> Result<ClientConfig, String> {
    let mut config = ClientConfig::builder_with_provider(provider(profile))
        .with_protocol_versions(profile.client_versions())
        .map_err(|e| format!("TLS setup failed: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

/// A client configuration for `profile` whose certificate check is
/// `verifier` (the health check's pinned certificate). No ALPN.
pub fn client_config_with_verifier(
    profile: Profile,
    verifier: Arc<dyn rustls::client::danger::ServerCertVerifier>,
) -> Result<ClientConfig, String> {
    Ok(ClientConfig::builder_with_provider(provider(profile))
        .with_protocol_versions(profile.client_versions())
        .map_err(|e| format!("TLS setup failed: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth())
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
    let mut config = ServerConfig::builder_with_provider(provider(profile))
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

#[cfg(test)]
#[path = "tls/tests.rs"]
mod tests;
