//! `ferrowarden internal-certs`: the private CA and the Vaultwarden certificate
//! for the internal Docker network.
//!
//! Ferrowarden refuses plain-HTTP vault URLs, so Vaultwarden serves HTTPS on
//! the internal network with a certificate from a private CA that Ferrowarden
//! trusts. This one-shot subcommand creates and renews them, so the default
//! deployment needs no Node, no shell and no openssl: it runs the same static
//! binary as the proxy (docs/tls.md, docs/security.md).
//!
//! It reproduces what `docker/gen-internal-certs.sh` did, file for file:
//!
//! - in `PKI_DIR`: `ca.crt`, `ca.key`, `vaultwarden.crt`, `vaultwarden.key`
//!   and `vaultwarden.sans` (the SAN list the certificate was issued for);
//! - in `CA_PUBLIC_DIR`: `ca.crt`, a PEM bundle of certificates and nothing
//!   else, so Ferrowarden can trust Vaultwarden without ever seeing a CA
//!   private key;
//! - in `SERVER_TLS_DIR`, when it is set: `vaultwarden.pem`, the server
//!   certificate followed by its key, and nothing else, so the TLS terminator
//!   that serves the certificate (`traefik`) never sees a CA private key
//!   either.
//!
//! The CA (10 years) is created once and reused, **including a CA an older
//! release made with openssl**: existing installs keep their CA. Its key
//! algorithm is `PKI_ALGORITHM`: ECDSA P-384 with SHA-384 (the default) or
//! ML-DSA-87 (post-quantum). The server certificate uses the same algorithm.
//!
//! The CA is renewed in two phases, with an overlap (docs/tls.md):
//!
//! 1. **Prepare**, when the CA has a year or less left: a next CA is created
//!    (`ca-next.crt`, `ca-next.key`) and published beside the current one, so
//!    everything that trusts the published bundle trusts both before anything
//!    changes.
//! 2. **Switch**, when the CA has 90 days or less left and the next CA has
//!    been in the published bundle for 30 days (the overlap, below): it becomes
//!    `ca.crt`/`ca.key`, the old certificate is added to `ca-previous.crt` (its
//!    key is deleted) so leaves signed before the switch still verify, and the
//!    Vaultwarden certificate is issued again under the new CA.
//!
//! `ca-previous.crt` is a PEM bundle of every replaced CA that has not expired
//! (a second switch inside the first one's lifetime, say P-256 to P-384 to
//! ML-DSA-87, keeps both); each leaves the file, and the published bundle, when
//! it expires. An older release wrote one certificate: the same format.
//!
//! A CA whose key algorithm is not the configured one (an install from before
//! P-384, or a changed `PKI_ALGORITHM`) is replaced through the same two
//! phases, without waiting for its expiry: a next CA with the configured
//! algorithm is prepared and published at once, and the switch happens once it
//! has been in the published bundle for 30 days, so clients have time to
//! import it. That overlap applies to every switch, an expiry renewal
//! included: a switch never happens before the next CA has been published
//! for 30 days, nor on the run that first published it. It is cut short only
//! so that the current CA is not left closer than 14 days to its expiry (a
//! switch needs a run, and the server certificate ends with its CA), and an
//! expired CA is replaced at once: it is never kept to wait out the overlap. The 30 days count from the first run that found that exact next
//! CA in the published bundle, recorded in `ca-next.published` (the time and
//! the SHA-384 of its certificate, tagged), not from when it was made: a run that wrote
//! the next CA and died before publishing it has given clients nothing. The
//! file is written once (republishing does not reset the clock) and removed
//! with the next CA. A next CA with the wrong algorithm has signed nothing, so
//! it is removed; a new one is made in the same run only when one is due by the
//! rules above (the renewal window, or the current CA's algorithm differs), so
//! an interrupted run and an uninterrupted one end the same. The server
//! certificate is issued again with the configured algorithm at once, under the
//! current CA; the old and the new CA are both in the bundle, so clients accept
//! it either way.
//!
//! Going back from ML-DSA-87 to ECDSA P-384 is the exception: clients that
//! cannot verify ML-DSA-87 never trusted the current CA, and restoring them is
//! the reason to go back, so there is nothing to wait for. A P-384 next CA is
//! prepared and switched to in the same run, as for an expired CA; the
//! ML-DSA-87 CA goes to `ca-previous.crt` and stays in the bundle until it
//! expires, for clients that can verify it.
//!
//! Every CA made here, from this release on, carries a critical
//! NameConstraints extension (`constraints.rs`): it permits the names
//! configured when it is made and the domains of `PKI_PERMITTED_DOMAINS`. A
//! device that trusts a CA of this release trusts it for nothing else, if the
//! device enforces name constraints on trust anchors (not every client does).
//! The published `ca.crt` can still hold a CA from an earlier release, current
//! or previous, that permits every name, until it is gone from the bundle. A
//! CA whose constraints do not permit every configured name is replaced like a
//! CA with the wrong algorithm (a next CA that permits them, published at
//! once, switched to on the first run on or after the date the run logs: 30
//! days after its first publication, or 14 days before the current CA expires
//! if that is earlier); until then the server certificate carries only the
//! names the current CA permits, and the run says which wait and until when.
//! A next CA that does not permit them (the names changed again) has signed
//! nothing and is removed, like one with the wrong algorithm, unless a
//! replacement could not get its 30 days before the latest switch: then a
//! published next CA that permits every configured name the current CA
//! permits is kept and switched to as planned, so devices that imported it
//! keep working, and the new names wait for the CA prepared after it. A CA without
//! the extension (every CA earlier releases made) permits every name; it gets
//! constraints when it is next replaced. A certificate is never signed with a
//! name its CA does not permit, and a primary host name the CA does not permit
//! is an error, after the next CA is published.
//!
//! A CA that has already expired is replaced in one run (nothing trusts an
//! expired CA anyway). A certificate is never signed under an expired CA, and
//! a leaf never outlives the CA that signed it.
//! The server certificate (825 days) is issued again when it is
//! missing, when it is not valid now or would not verify against the CA 30 days
//! from now (not yet valid, expiring, expired, or signed by another CA; a leaf
//! whose CA ends sooner is judged at its CA's end), when
//! its key file is not the certificate's key, when its key algorithm is not the
//! configured one, or when the requested names
//! changed. A CA with only one of its two files, or whose key is not the
//! certificate's key, is an error with recovery instructions: it is never
//! replaced silently.
//!
//! Nothing here prints or logs key material. Files are written atomically
//! (a temporary file in the same directory, synced, renamed), and a private
//! key is created with mode 0600 from the first byte.

mod constraints;
mod der;

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use rcgen::string::{Ia5String, PrintableString};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, DnValue,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose, PublicKeyData,
    SanType, SerialNumber, SignatureAlgorithm, SigningKey, PKCS_ECDSA_P256_SHA256,
    PKCS_ECDSA_P384_SHA384, PKCS_ML_DSA_87,
};
use rustls::pki_types::{
    pem::PemObject, CertificateDer, IpAddr as PkiIpAddr, PrivatePkcs8KeyDer, ServerName, UnixTime,
};
use time::OffsetDateTime;
use webpki::{anchor_from_trusted_cert, EndEntityCert, KeyUsage, ALL_VERIFICATION_ALGS};

use crate::digest::{Algorithm, Tagged};
use der::{CertParts, StringKind};

/// The CA lives 10 years.
const CA_VALIDITY: Duration = Duration::from_secs(3650 * 24 * 60 * 60);
/// The Vaultwarden certificate lives 825 days (the longest browsers and
/// platform verifiers used to accept).
const SERVER_VALIDITY: Duration = Duration::from_secs(825 * 24 * 60 * 60);
/// A certificate that would not verify this far ahead is issued again.
const RENEW_WITHIN: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// A next CA is created when the current one has this much time left or less.
pub(crate) const CA_RENEW_WITHIN: Duration = Duration::from_secs(365 * 24 * 60 * 60);
/// The next CA replaces the current one when it has this much time left or less.
const CA_SWITCH_WITHIN: Duration = Duration::from_secs(90 * 24 * 60 * 60);
/// The overlap: a next CA replaces the current one only once it has been
/// published this long (counted from the first run that found it in the
/// published bundle, `ca-next.published`), whatever the reason for the switch:
/// time for clients to import the bundle that holds it. The exceptions switch
/// at once: a current CA that has expired (nothing trusts it; it is never kept
/// to wait out the overlap) and going back from ML-DSA-87 to ECDSA P-384.
const SWITCH_AFTER_PUBLISHED: Duration = Duration::from_secs(30 * 24 * 60 * 60);
/// The overlap is cut short rather than let the current CA come this close to
/// its expiry: a switch happens only on a run (`docker compose up`), and a
/// current CA that expires before one comes takes the server certificate with
/// it, for every client. A next CA first published later than
/// `SWITCH_AFTER_PUBLISHED + SWITCH_BEFORE_EXPIRY` before the current CA
/// expires is switched to on the first run on or after this point (and never
/// on the run that first published it).
const SWITCH_BEFORE_EXPIRY: Duration = Duration::from_secs(14 * 24 * 60 * 60);

/// A CA made by this code is named `ferrowarden-internal-ca-YYYY` (its
/// creation year), so two CAs in one bundle never share a subject (path
/// builders and OpenSSL confuse certificates with one name). Older releases
/// used the name without the year; such a CA is still loaded and used.
const CA_CN_PREFIX: &str = "ferrowarden-internal-ca";

const CA_CRT: &str = "ca.crt";
const CA_KEY: &str = "ca.key";
const CA_NEXT_CRT: &str = "ca-next.crt";
const CA_NEXT_KEY: &str = "ca-next.key";
const CA_PREVIOUS_CRT: &str = "ca-previous.crt";
/// When the current next CA was first published:
/// `<unix seconds> <tagged SHA-384 of its certificate DER, `sha384:<hex>`>`, followed by
/// ` unknown` when a run found it in the published bundle without a record
/// (the time is then when it was found, not its first publication), and by
/// ` pending` from just before the bundle is written until just after.
const CA_NEXT_PUBLISHED: &str = "ca-next.published";
/// Held by a run for its whole length, so two runs never interleave.
const PKI_LOCK: &str = "internal-certs.lock";
const SERVER_CRT: &str = "vaultwarden.crt";
const SERVER_KEY: &str = "vaultwarden.key";
/// The certificate and its key in one file, in `SERVER_TLS_DIR`.
const SERVER_PEM: &str = "vaultwarden.pem";
const SERVER_SANS: &str = "vaultwarden.sans";

// ── Configuration ────────────────────────────────────────────────────────────

/// One name the certificate covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum San {
    Dns(String),
    Ip(IpAddr),
}

/// A SAN as written by the operator, so the SAN string stays what the shell
/// script produced (an IP is kept as typed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanEntry {
    pub san: San,
    text: String,
}

impl SanEntry {
    /// The `DNS:name` / `IP:address` form used in `vaultwarden.sans`.
    fn label(&self) -> String {
        match self.san {
            San::Dns(_) => format!("DNS:{}", self.text),
            San::Ip(_) => format!("IP:{}", self.text),
        }
    }
}

/// What the subcommand does, from the environment variables the old script read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PkiConfig {
    pub pki_dir: PathBuf,
    pub ca_public_dir: PathBuf,
    /// Where the server certificate and its key are copied for the process
    /// that serves them (`SERVER_TLS_DIR`); `None` when unset or empty.
    pub server_tls_dir: Option<PathBuf>,
    pub hostname: String,
    /// The primary name first, then `VW_EXTRA_SANS` in order.
    pub sans: Vec<SanEntry>,
    /// The key algorithm of new CAs and certificates (`PKI_ALGORITHM`).
    pub algorithm: CertAlgorithm,
    /// Domains a new CA permits besides the names in `sans`
    /// (`PKI_PERMITTED_DOMAINS`), lowercase.
    pub permitted_domains: Vec<String>,
}

/// The key algorithm `PKI_ALGORITHM` selects. P-256 is not offered: a CA made
/// with it by an older release is still loaded, and is replaced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertAlgorithm {
    /// ECDSA over P-384 with SHA-384 (the default).
    EcdsaP384,
    /// ML-DSA-87 (FIPS 204, post-quantum).
    MlDsa87,
}

impl CertAlgorithm {
    /// The value `PKI_ALGORITHM` takes.
    pub fn name(self) -> &'static str {
        match self {
            Self::EcdsaP384 => "ecdsa-p384",
            Self::MlDsa87 => "ml-dsa-87",
        }
    }

    /// The algorithm as a message names it.
    pub fn label(self) -> &'static str {
        self.key_algorithm().label()
    }

    fn from_name(value: &str) -> Result<Self> {
        match value {
            "ecdsa-p384" => Ok(Self::EcdsaP384),
            "ml-dsa-87" => Ok(Self::MlDsa87),
            other => bail!("PKI_ALGORITHM: {other:?} is not a supported algorithm; use ecdsa-p384 or ml-dsa-87"),
        }
    }

    fn rcgen(self) -> &'static SignatureAlgorithm {
        match self {
            Self::EcdsaP384 => &PKCS_ECDSA_P384_SHA384,
            Self::MlDsa87 => &PKCS_ML_DSA_87,
        }
    }

    fn key_algorithm(self) -> KeyAlgorithm {
        match self {
            Self::EcdsaP384 => KeyAlgorithm::EcdsaP384,
            Self::MlDsa87 => KeyAlgorithm::MlDsa87,
        }
    }
}

/// The algorithm of a key found on disk: the configured ones, P-256 (what
/// older releases made), or something else (a CA the operator brought).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyAlgorithm {
    EcdsaP256,
    EcdsaP384,
    MlDsa87,
    Other,
}

impl KeyAlgorithm {
    fn label(self) -> &'static str {
        match self {
            Self::EcdsaP256 => "ECDSA P-256 with SHA-256",
            Self::EcdsaP384 => "ECDSA P-384 with SHA-384",
            Self::MlDsa87 => "ML-DSA-87",
            Self::Other => "an algorithm this tool does not issue",
        }
    }
}

/// A private key read back from disk. rcgen loads and signs with the ECDSA
/// keys itself but cannot load an ML-DSA key (`KeyPair::from_pem` does not
/// recognise one), so those are loaded through aws-lc-rs and given to rcgen
/// through its signing traits.
enum PkiKey {
    Rcgen(KeyPair),
    MlDsa(aws_lc_rs::signature::PqdsaKeyPair),
}

impl PkiKey {
    /// Load a PKCS#8 PEM private key of any algorithm this tool knows.
    fn from_pem(pem: &str) -> Result<Self> {
        match KeyPair::from_pem(pem) {
            Ok(key) => Ok(Self::Rcgen(key)),
            Err(rcgen_error) => {
                // The DER copy rustls-pki-types decodes is its own buffer and
                // is not wiped on drop (outside our control), as is aws-lc's
                // parsed key.
                let der = PrivatePkcs8KeyDer::from_pem_slice(pem.as_bytes())
                    .map_err(|_| anyhow!("{rcgen_error}"))?;
                aws_lc_rs::signature::PqdsaKeyPair::from_pkcs8(
                    &aws_lc_rs::signature::ML_DSA_87_SIGNING,
                    der.secret_pkcs8_der(),
                )
                .map(Self::MlDsa)
                .map_err(|_| anyhow!("{rcgen_error}"))
            }
        }
    }

    /// The public key as it sits in the certificate's SubjectPublicKeyInfo.
    fn public_key_raw(&self) -> &[u8] {
        self.der_bytes()
    }

    fn algorithm(&self) -> KeyAlgorithm {
        match self {
            Self::MlDsa(_) => KeyAlgorithm::MlDsa87,
            Self::Rcgen(key) => {
                let alg = key.algorithm();
                if alg == &PKCS_ECDSA_P256_SHA256 {
                    KeyAlgorithm::EcdsaP256
                } else if alg == &PKCS_ECDSA_P384_SHA384 {
                    KeyAlgorithm::EcdsaP384
                } else {
                    KeyAlgorithm::Other
                }
            }
        }
    }
}

impl PublicKeyData for PkiKey {
    fn der_bytes(&self) -> &[u8] {
        match self {
            Self::Rcgen(key) => key.der_bytes(),
            Self::MlDsa(key) => aws_lc_rs::signature::KeyPair::public_key(key).as_ref(),
        }
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        match self {
            Self::Rcgen(key) => PublicKeyData::algorithm(key),
            Self::MlDsa(_) => &PKCS_ML_DSA_87,
        }
    }
}

impl SigningKey for PkiKey {
    fn sign(&self, msg: &[u8]) -> std::result::Result<Vec<u8>, rcgen::Error> {
        match self {
            Self::Rcgen(key) => key.sign(msg),
            Self::MlDsa(key) => {
                let mut signature = vec![0; key.algorithm().signature_len()];
                key.sign(msg, &mut signature)
                    .map_err(|_| rcgen::Error::RingUnspecified)?;
                Ok(signature)
            }
        }
    }
}

/// Whether `name` is a DNS name a certificate can carry: dot-separated labels
/// of letters, digits, `-` and `_`, none empty, none over 63 characters, none
/// starting or ending with `-`; a leading `*.` wildcard label is allowed.
pub fn is_valid_dns_name(name: &str) -> bool {
    let body = name.strip_prefix("*.").unwrap_or(name);
    if body.is_empty() || name.len() > 253 {
        return false;
    }
    body.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

/// Refuse a DNS name that becomes a permitted subtree of the CA, or that a
/// leaf carries, when the verifier (rustls-webpki, `is_valid_dns_id`) would
/// refuse it: a final label of only digits (`lab.123`; it would read as an IPv4
/// address). The CA would be written with the constraint and every leaf check
/// would then fail, and the next run would reuse that CA. `name` has any
/// leading `*.` removed. The other rules (label characters and lengths, no
/// leading or trailing hyphen, 253 bytes) are those of `is_valid_dns_name`.
fn check_verifiable_dns(variable: &str, entry: &str, name: &str) -> Result<()> {
    let last = name.rsplit('.').next().unwrap_or(name);
    if !last.is_empty() && last.bytes().all(|b| b.is_ascii_digit()) {
        bail!(
            "{variable}: {entry:?}: the last label ({last:?}) is all digits, which certificate verifiers refuse in a DNS name; end the name with a label that has a letter (for example `.lan`)"
        );
    }
    if name.len() > 253 {
        bail!("{variable}: {entry:?} is longer than 253 bytes, which certificate verifiers refuse in a DNS name");
    }
    Ok(())
}

/// Classify and validate one SAN entry the way the script classified it
/// (`:` means IPv6, only digits and dots means IPv4, anything else a DNS
/// name), but reject what does not parse instead of passing it to openssl.
fn parse_san(entry: &str) -> Result<SanEntry> {
    let san = if entry.contains(':') {
        San::Ip(IpAddr::V6(entry.parse::<Ipv6Addr>().map_err(|_| {
            anyhow!("VW_EXTRA_SANS: {entry:?} is not a valid IPv6 address")
        })?))
    } else if entry.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        San::Ip(IpAddr::V4(entry.parse::<Ipv4Addr>().map_err(|_| {
            anyhow!("VW_EXTRA_SANS: {entry:?} is not a valid IPv4 address")
        })?))
    } else if is_valid_dns_name(entry) {
        // A client matches `*.` only over at least two more labels (`*.test`
        // matches nothing: certificate verifiers refuse wildcards that cover
        // a whole top-level domain), so such an entry would be carried by a
        // certificate no client accepts for it.
        if let Some(rest) = entry.strip_prefix("*.") {
            if !rest.contains('.') {
                bail!(
                    "VW_EXTRA_SANS: {entry:?}: a wildcard needs at least two labels after `*.` (for example `*.vault.lan`); clients do not match `*.{rest}`"
                );
            }
        }
        check_verifiable_dns(
            "VW_EXTRA_SANS",
            entry,
            entry.strip_prefix("*.").unwrap_or(entry),
        )?;
        San::Dns(entry.to_string())
    } else {
        bail!("VW_EXTRA_SANS: {entry:?} is not a valid DNS name");
    };
    Ok(SanEntry {
        san,
        text: entry.to_string(),
    })
}

/// Parse `VW_EXTRA_SANS`: comma-separated, spaces removed, empty entries skipped.
pub fn parse_extra_sans(value: &str) -> Result<Vec<SanEntry>> {
    value
        .split(',')
        .map(|entry| entry.chars().filter(|c| *c != ' ').collect::<String>())
        .filter(|entry| !entry.is_empty())
        .map(|entry| parse_san(&entry))
        .collect()
}

/// Parse `PKI_PERMITTED_DOMAINS`: comma-separated DNS domains, spaces removed,
/// empty entries skipped, each validated like a DNS name in `VW_EXTRA_SANS`.
/// A wildcard or an IP address is refused: a domain already stands for every
/// name below it, and IP addresses are permitted by listing them in
/// `VW_EXTRA_SANS`.
pub fn parse_permitted_domains(value: &str) -> Result<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for entry in value
        .split(',')
        .map(|entry| entry.chars().filter(|c| *c != ' ').collect::<String>())
        .filter(|entry| !entry.is_empty())
    {
        if entry.contains(':') || entry.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
            bail!("PKI_PERMITTED_DOMAINS: {entry:?} is not a DNS domain; an IP address is permitted by adding it to VW_EXTRA_SANS (VAULTWARDEN_CERT_SANS)");
        }
        if let Some(rest) = entry.strip_prefix("*.") {
            bail!("PKI_PERMITTED_DOMAINS: {entry:?}: write the domain without `*.` ({rest:?}); a domain already permits every name below it");
        }
        if !is_valid_dns_name(&entry) {
            bail!("PKI_PERMITTED_DOMAINS: {entry:?} is not a valid DNS name");
        }
        check_verifiable_dns("PKI_PERMITTED_DOMAINS", &entry, &entry)?;
        let entry = entry.to_ascii_lowercase();
        if !out.contains(&entry) {
            out.push(entry);
        }
    }
    Ok(out)
}

/// The variables [`PkiConfig`] reads.
const ENV_KEYS: [&str; 7] = [
    "VW_HOSTNAME",
    "VW_EXTRA_SANS",
    "PKI_PERMITTED_DOMAINS",
    "PKI_ALGORITHM",
    "PKI_DIR",
    "CA_PUBLIC_DIR",
    "SERVER_TLS_DIR",
];

/// One environment variable as read: unset is `None`; a value that is not
/// valid Unicode is an error that names the variable.
fn env_value(
    key: &str,
    value: std::result::Result<String, std::env::VarError>,
) -> Result<Option<String>> {
    match value {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            bail!("{key} is not valid UTF-8; set it to plain text, or unset it to use the default")
        }
    }
}

impl PkiConfig {
    /// Read the configuration from the process environment.
    ///
    /// A value that is not valid Unicode is an error that names the variable:
    /// reading it as unset would silently run with the default (another
    /// algorithm, another directory) instead of what the operator wrote.
    pub fn from_env() -> Result<Self> {
        let mut values = std::collections::HashMap::new();
        for key in ENV_KEYS {
            if let Some(value) = env_value(key, std::env::var(key))? {
                values.insert(key, value);
            }
        }
        Self::from_lookup(|key| values.get(key).cloned())
    }

    /// Read the configuration through `lookup`. An unset or empty variable
    /// takes its default, as `${VAR:-default}` did in the script.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let get = |key: &str, default: &str| {
            lookup(key)
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| default.to_string())
        };
        let hostname = get("VW_HOSTNAME", "vaultwarden");
        if !is_valid_dns_name(&hostname) {
            bail!("VW_HOSTNAME: {hostname:?} is not a valid DNS name");
        }
        check_verifiable_dns("VW_HOSTNAME", &hostname, &hostname)?;
        let mut sans = vec![SanEntry {
            san: San::Dns(hostname.clone()),
            text: hostname.clone(),
        }];
        sans.extend(parse_extra_sans(&get("VW_EXTRA_SANS", ""))?);
        let algorithm = CertAlgorithm::from_name(&get("PKI_ALGORITHM", "ecdsa-p384"))?;
        let permitted_domains = parse_permitted_domains(&get("PKI_PERMITTED_DOMAINS", ""))?;
        Ok(Self {
            pki_dir: PathBuf::from(get("PKI_DIR", "/pki")),
            ca_public_dir: PathBuf::from(get("CA_PUBLIC_DIR", "/ca-public")),
            server_tls_dir: lookup("SERVER_TLS_DIR")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from),
            hostname,
            sans,
            algorithm,
            permitted_domains,
        })
    }

    /// The SAN string of every configured name, as `vaultwarden.sans` records
    /// it when the CA permits them all, e.g.
    /// `DNS:vaultwarden,DNS:localhost,IP:127.0.0.1`.
    #[cfg(test)]
    pub fn san_string(&self) -> String {
        san_string(&self.sans)
    }

    /// The name constraints a new CA gets for this configuration.
    fn new_ca_constraints(&self) -> rcgen::NameConstraints {
        let sans: Vec<San> = self.sans.iter().map(|s| s.san.clone()).collect();
        constraints::for_new_ca(&sans, &self.permitted_domains)
    }

    /// What of this configuration a CA's name constraints do not permit, as
    /// a message names it: SANs as `DNS:name` / `IP:address`, domains of
    /// `PKI_PERMITTED_DOMAINS` as `domain name`. Empty when it permits all
    /// (always, for a CA without name constraints).
    fn not_permitted_by(&self, ca: &CertParts) -> Vec<String> {
        let nc = ca.name_constraints.as_ref();
        self.sans
            .iter()
            .filter(|s| !constraints::permits(nc, &s.san))
            .map(SanEntry::label)
            .chain(
                self.permitted_domains
                    .iter()
                    .filter(|d| !constraints::permits_domain(nc, d))
                    .map(|d| format!("domain {d}")),
            )
            .collect()
    }
}

/// The SAN string of `vaultwarden.sans` for these entries.
fn san_string(sans: &[SanEntry]) -> String {
    sans.iter()
        .map(SanEntry::label)
        .collect::<Vec<_>>()
        .join(",")
}

// ── Entry point ──────────────────────────────────────────────────────────────

/// `ferrowarden internal-certs`: returns the process exit code.
pub fn run_from_env() -> i32 {
    let outcome = PkiConfig::from_env().and_then(|config| {
        let mut out = std::io::stdout().lock();
        run(&config, &SystemTime::now, &mut out)
    });
    match outcome {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("ferrowarden internal-certs: {e:#}");
            1
        }
    }
}

/// The files in `PKI_DIR`.
struct Paths {
    ca_crt: PathBuf,
    ca_key: PathBuf,
    next_crt: PathBuf,
    next_key: PathBuf,
    previous_crt: PathBuf,
    next_published: PathBuf,
    server_crt: PathBuf,
    server_key: PathBuf,
    sans: PathBuf,
}

impl Paths {
    fn new(pki: &Path) -> Self {
        Self {
            ca_crt: pki.join(CA_CRT),
            ca_key: pki.join(CA_KEY),
            next_crt: pki.join(CA_NEXT_CRT),
            next_key: pki.join(CA_NEXT_KEY),
            previous_crt: pki.join(CA_PREVIOUS_CRT),
            next_published: pki.join(CA_NEXT_PUBLISHED),
            server_crt: pki.join(SERVER_CRT),
            server_key: pki.join(SERVER_KEY),
            sans: pki.join(SERVER_SANS),
        }
    }
}

// Test hook: a run stops (as if the process died) after this many more
// checkpoints. Always `None` outside tests, and `checkpoint` is empty there.
#[cfg(test)]
thread_local! {
    static STOP_AFTER: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

/// Called after each write or removal of the CA switch and of the certificate
/// issue, so a test can end a run between any two of them.
fn checkpoint() -> Result<()> {
    #[cfg(test)]
    STOP_AFTER.with(|stop| match stop.get() {
        Some(0) => Err(anyhow!("simulated crash")),
        Some(n) => {
            stop.set(Some(n - 1));
            Ok(())
        }
        None => Ok(()),
    })?;
    Ok(())
}

/// Create or renew the CA and the Vaultwarden certificate, and publish the CA
/// certificates. Progress lines go to `log`; key material never does. `clock`
/// is read once, after the lock on `PKI_DIR` is held, so time spent waiting for
/// another run does not count toward any interval this run records.
pub fn run(config: &PkiConfig, clock: &dyn Fn() -> SystemTime, log: &mut dyn Write) -> Result<()> {
    let pki = &config.pki_dir;
    // data-inventory: pki-dir
    fs::create_dir_all(pki).with_context(|| format!("creating {}", pki.display()))?;
    // One run at a time: a run by hand and the one at stack start can share
    // the volume, and the steps below are a sequence of file writes, not one
    // transaction (a run that replaced the next CA under another that was
    // switching to it could install a key that is not its certificate's).
    // Held until `run` returns; the operating system releases it if the
    // process dies.
    let _lock = lock_pki_dir(pki, log)?;
    let now = clock();
    let paths = Paths::new(pki);
    let now_s = unix_secs(now)?;

    // A switch that was cut short is finished before anything else looks at
    // the files (see `switch_ca` for the order and why it is safe).
    finish_interrupted_switch(&paths, log)?;

    // The CA: reuse what is there (even an openssl-made one), else create it.
    // Exactly one of the two files is a broken pair a person may need: stop
    // and say how to recover instead of making a new CA beside the old file.
    let mut new_ca = false;
    let crt_present = paths
        .ca_crt
        .try_exists()
        .with_context(|| format!("checking {}", paths.ca_crt.display()))?;
    let key_present = paths
        .ca_key
        .try_exists()
        .with_context(|| format!("checking {}", paths.ca_key.display()))?;
    match (crt_present, key_present) {
        (false, false) => {
            say(log, "[certs] Creating internal CA")?;
            let (cert_pem, key_pem) = create_ca_avoiding(
                now,
                &bundle_ca_names(&paths),
                config.algorithm,
                Some(config.new_ca_constraints()),
            )?;
            // data-inventory: pki-ca
            write_ca_pair(&paths.ca_key, &paths.ca_crt, &cert_pem, &key_pem)?;
            new_ca = true;
        }
        (true, true) => say(log, "[certs] Internal CA exists")?,
        (true, false) | (false, true) => {
            let (present, missing) = if crt_present {
                (&paths.ca_crt, &paths.ca_key)
            } else {
                (&paths.ca_key, &paths.ca_crt)
            };
            bail!(
                "{} exists but {} is missing, so the CA is incomplete and nothing was changed. Restore {} from a backup; or, to start over with a new CA (every certificate the old one signed stops being trusted), remove {} too and run again",
                present.display(),
                missing.display(),
                missing.display(),
                present.display()
            );
        }
    }

    let mut ca = load_ca(&paths.ca_crt, &paths.ca_key)?;
    discard_interrupted_prepare(&paths, log)?;
    let mut next = load_next_ca(&paths, now_s, config, &ca)?;

    // A next CA that cannot replace the current one as configured has signed
    // nothing: it is removed. That is one with another algorithm than the
    // configured one (an older release made it, or the setting changed), one
    // whose name constraints do not permit every configured name (the names
    // changed again since it was made), or one that does not outlive the
    // current CA by more than `CA_RENEW_WITHIN` (`outlives_current`: one left
    // from before the current CA was made again). A new one is made below
    // only when one is due, by the same rule as for any CA, so a run that
    // died after the removals and the next run end in the same state as one
    // that did not.
    //
    // Except when replacing it would leave clients too little time: a next CA
    // whose only fault is its names, that is in the published bundle and that
    // permits the host name (`VW_HOSTNAME`: without it the switch would leave
    // no certificate to serve) and every configured name the current CA
    // permits, is kept when a
    // new one could not be in the bundle for `SWITCH_AFTER_PUBLISHED` before
    // the latest switch (`SWITCH_BEFORE_EXPIRY` before the current CA
    // expires), or the current CA has expired. Switching to a new one would
    // cut off every client that imported this one, for names that did not
    // change too. This one is
    // switched to as usual; the names it does not permit wait for the CA
    // prepared after the switch.
    let mut kept_without: Vec<String> = Vec::new();
    let unfit = next.as_ref().and_then(|n| {
        if n.key.algorithm() != config.algorithm.key_algorithm() {
            return Some(format!(
                "uses {}, but the configured algorithm (PKI_ALGORITHM) is {} ({})",
                n.key.algorithm().label(),
                config.algorithm.name(),
                config.algorithm.label()
            ));
        }
        let missing = config.not_permitted_by(&n.parts);
        if !missing.is_empty() {
            let current_missing = config.not_permitted_by(&ca.parts);
            if !(now_s + secs_i64(SWITCH_AFTER_PUBLISHED) > latest_switch(&ca)
                && is_published(&config.ca_public_dir, &n.der)
                && missing.iter().all(|m| current_missing.contains(m))
                && constraints::permits(
                    n.parts.name_constraints.as_ref(),
                    &San::Dns(config.hostname.clone()),
                ))
            {
                return Some(format!(
                    "does not permit {} (its name constraints were set from the names configured when it was made)",
                    missing.join(", ")
                ));
            }
        }
        if !outlives_current(config, &ca, n) {
            return Some(format!(
                "ends on {}, not more than {} days after the current CA {}, which ends on {}, so it is not worth switching to (it was made before the current CA, as when ca.crt and ca.key are removed to make a new CA, or for an algorithm or names that are no longer configured)",
                date(n.parts.not_after),
                CA_RENEW_WITHIN.as_secs() / 86_400,
                ca_name(&ca.parts),
                date(ca.parts.not_after)
            ));
        }
        kept_without = missing;
        None
    });
    if let Some(n) = next.as_ref().filter(|_| !kept_without.is_empty()) {
        say(
            log,
            &format!(
                "[certs] The next CA {} does not permit {} (its name constraints were set from the names configured when it was made), but it is kept: the internal CA {} {}, too soon for a replacement to be in the published ca.crt bundle for {} days before the switch, which happens no later than {} days before that, and clients that imported this one would lose access. It replaces the current CA as planned; {} are added by the CA prepared after that",
                ca_name(&n.parts),
                kept_without.join(", "),
                ca_name(&ca.parts),
                if ca.parts.not_after <= now_s {
                    format!("expired on {}", date(ca.parts.not_after))
                } else {
                    format!("expires on {}", date(ca.parts.not_after))
                },
                SWITCH_AFTER_PUBLISHED.as_secs() / 86_400,
                SWITCH_BEFORE_EXPIRY.as_secs() / 86_400,
                kept_without.join(", "),
            ),
        )?;
    }
    if let Some((why, n)) = unfit.and_then(|why| next.take().map(|n| (why, n))) {
        say(
            log,
            &format!(
                "[certs] The next CA {} {why}. It has not signed anything, so it is removed. A new next CA is made in this run when one is due (the current CA ends within a year, its own algorithm is not the configured one, or it does not permit every configured name); otherwise none is needed. If it was in the published ca.crt bundle, clients that imported it do not need it any more",
                ca_name(&n.parts),
            ),
        )?;
        // Certificate first: a run that dies between the two leaves a key
        // without a certificate, which `discard_interrupted_prepare` clears
        // whatever the configured algorithm is by then.
        // data-inventory: pki-ca-next
        remove_if_exists(&paths.next_crt)?;
        checkpoint()?;
        // data-inventory: pki-ca-next
        remove_if_exists(&paths.next_key)?;
        checkpoint()?;
        // Its publication time is of no use to any other next CA. (A run that
        // dies before this leaves a file that names another certificate: the
        // end of a run removes it.)
        // data-inventory: pki-ca-next
        remove_if_exists(&paths.next_published)?;
        checkpoint()?;
    }

    // Phase 1, prepare: the CA ends within a year, or its key algorithm is not
    // the configured one, or its name constraints do not permit every
    // configured name, and no next CA exists. (A CA without name constraints,
    // as earlier releases made them, permits every name: it gets them at its
    // next renewal, since every new CA has them.)
    let remaining = ca.parts.not_after - now_s;
    let expired = remaining <= 0;
    let algorithm_differs = ca.key.algorithm() != config.algorithm.key_algorithm();
    let not_permitted = config.not_permitted_by(&ca.parts);
    let names_differ = !not_permitted.is_empty();
    // Going back from ML-DSA-87 to ECDSA P-384: a client that cannot verify
    // ML-DSA-87 never trusted the current CA, and restoring such clients is
    // the reason to go back, so there is no overlap to wait for.
    let rollback = algorithm_differs
        && ca.key.algorithm() == KeyAlgorithm::MlDsa87
        && config.algorithm == CertAlgorithm::EcdsaP384;
    let mut next_created_now = false;
    if next.is_none()
        && (remaining <= secs_i64(CA_RENEW_WITHIN) || algorithm_differs || names_differ)
    {
        let (cert_pem, key_pem) = create_ca_avoiding(
            now,
            &bundle_ca_names(&paths),
            config.algorithm,
            Some(config.new_ca_constraints()),
        )?;
        // data-inventory: pki-ca-next
        write_ca_pair(&paths.next_key, &paths.next_crt, &cert_pem, &key_pem)?;
        let created = load_ca_with(&paths.next_crt, &paths.next_key, NEXT_CA_RESTART)?;
        if expired {
            say(
                log,
                &format!(
                    "[certs] WARNING: the internal CA {} expired on {}. Created a new CA ({}) and switching to it now. Every client that imported the old ca.crt (a browser, an operating system trust store, another service) must import the new ca.crt: nothing trusts an expired CA anyway",
                    ca_name(&ca.parts),
                    date(ca.parts.not_after),
                    ca_name(&created.parts)
                ),
            )?;
        } else if rollback {
            say(
                log,
                &format!(
                    "[certs] The internal CA {} uses {}, but the configured algorithm (PKI_ALGORITHM) is {} ({}). Created the next CA ({}) with that algorithm and added it to the published ca.crt bundle",
                    ca_name(&ca.parts),
                    ca.key.algorithm().label(),
                    config.algorithm.name(),
                    config.algorithm.label(),
                    ca_name(&created.parts)
                ),
            )?;
        } else if algorithm_differs {
            // The switch date is said once the bundle is published, at the end
            // of this run: a run that dies before that has given clients no
            // time, so a date said here could be too early.
            say(
                log,
                &format!(
                    "[certs] The internal CA {} uses {}, but the configured algorithm (PKI_ALGORITHM) is {} ({}). Created the next CA ({}) with that algorithm; it is added to the published ca.crt bundle at the end of this run, which then says when the switch happens",
                    ca_name(&ca.parts),
                    ca.key.algorithm().label(),
                    config.algorithm.name(),
                    config.algorithm.label(),
                    ca_name(&created.parts)
                ),
            )?;
        } else if names_differ {
            // As for the algorithm: the switch date is said once the bundle
            // is published.
            say(
                log,
                &format!(
                    "[certs] The internal CA {} does not permit {} (its name constraints were set from the names configured when it was made). Created the next CA ({}), whose name constraints permit them; it is added to the published ca.crt bundle at the end of this run, which then says when the switch happens",
                    ca_name(&ca.parts),
                    not_permitted.join(", "),
                    ca_name(&created.parts)
                ),
            )?;
        } else {
            say(
                log,
                &format!(
                    "[certs] The internal CA {} expires on {} ({} days left). Created the next CA ({}) and added it to the published ca.crt bundle. Anyone who imported ca.crt (a browser, an operating system trust store, another service) must import the published bundle now; the switch to the new CA happens when the current one has {} days left, and no sooner than {} days after the bundle is published",
                    ca_name(&ca.parts),
                    date(ca.parts.not_after),
                    remaining / 86_400,
                    ca_name(&created.parts),
                    CA_SWITCH_WITHIN.as_secs() / 86_400,
                    SWITCH_AFTER_PUBLISHED.as_secs() / 86_400
                ),
            )?;
        }
        next = Some(created);
        next_created_now = true;
    }

    // Phase 2, switch: the CA ends within 90 days (or has ended), or its
    // algorithm is not the configured one, or its name constraints do not
    // permit every configured name (and the next CA has the configured
    // algorithm and permits them all). Whatever the reason, the switch waits
    // until the next CA has been in the published bundle for
    // `SWITCH_AFTER_PUBLISHED`, counted from the run that first found it
    // there (`ca-next.published`), not from when it was made: a next CA
    // written by a run that died before publishing it has not given clients
    // any time, and one made in this very run has given them none. An expired
    // CA, and an ML-DSA-87 CA that is given up for ECDSA P-384, are replaced
    // at once (nothing waits to be published): an expired CA is never kept to
    // wait out the overlap.
    let mut renewed = false;
    let at_once = expired || rollback;
    let expiry_due = remaining <= secs_i64(CA_SWITCH_WITHIN);
    let early_reason = early_switch_reason(config, &ca);
    let early = replaces_early(config, &ca, next.as_ref());
    // A next CA made in this run waits for the next run (unless the switch is
    // at once): it says when the switch happens once the bundle is published.
    if (expiry_due || early) && (at_once || !next_created_now) {
        if let Some(n) = next.take() {
            // When this next CA was first published. Without a record for it
            // (lost, or written for another certificate) while it is in the
            // bundle an earlier run published, the time is unknown: a renewal
            // gets the latest switch, never a new overlap counted from this
            // run (see `Published::Unknown`).
            let published = next_published(&paths, &n.der).unwrap_or(Published::Unknown(now_s));
            if n.parts.not_before > now_s {
                // A CA that is not valid yet cannot sign anything now.
                say(
                    log,
                    &format!(
                        "[certs] Not switching yet: the next CA {} is not valid until {} (is the system clock behind?). It stays in the published bundle",
                        ca_name(&n.parts),
                        date(n.parts.not_before)
                    ),
                )?;
                next = Some(n);
            } else if !at_once && !is_published(&config.ca_public_dir, &n.der) {
                // Nobody can trust a CA they were never offered: publish the
                // bundle (at the end of this run) and switch on a later run.
                say(
                    log,
                    &format!(
                        "[certs] Not switching yet: the next CA {} was not in the published ca.crt. Publishing the bundle now; the switch happens on a later run, so clients can take the bundle first",
                        ca_name(&n.parts)
                    ),
                )?;
                next = Some(n);
            } else if !at_once && switch_at(published, &ca, early) > now_s {
                let why = early_reason.clone().unwrap_or_else(|| {
                    format!(
                        "the internal CA {} expires on {}",
                        ca_name(&ca.parts),
                        date(ca.parts.not_after)
                    )
                });
                say(
                    log,
                    &format!(
                        "[certs] Not switching to the next CA {} yet: {why}. The switch happens on the first run on or after {}",
                        ca_name(&n.parts),
                        switch_when(published, &ca, early),
                    ),
                )?;
                next = Some(n);
            } else {
                if rollback && !expired {
                    say(
                        log,
                        &format!(
                            "[certs] Switching at once, without waiting for the next CA to be published: the configured algorithm (PKI_ALGORITHM) is {} ({}), so clients that cannot verify {} never trusted the current CA {}. Anyone who imported the published ca.crt bundle (a browser, an operating system trust store, another service) must import it again now",
                            config.algorithm.name(),
                            config.algorithm.label(),
                            ca.key.algorithm().label(),
                            ca_name(&ca.parts)
                        ),
                    )?;
                }
                switch_ca(&paths, &ca, &n, now_s, log)?;
                ca = load_ca(&paths.ca_crt, &paths.ca_key)?;
                renewed = true;
            }
        }
    }

    // A previous CA is kept only while it can still verify something.
    let previous = load_previous_ca(&paths, now_s, log)?;

    // The certificate carries only the names the current CA permits: one it
    // does not permit would make every client refuse the certificate. The
    // others are left out until the next CA, which permits them, replaces it
    // (said once the bundle is published, below). Without the primary host
    // name there is no certificate worth issuing.
    let ca_constraints = ca.parts.name_constraints.as_ref();
    let (issue_sans, left_out): (Vec<SanEntry>, Vec<SanEntry>) = config
        .sans
        .iter()
        .cloned()
        .partition(|s| constraints::permits(ca_constraints, &s.san));
    let hostname_refused = left_out
        .iter()
        .any(|s| s.san == San::Dns(config.hostname.clone()));
    let sans = san_string(&issue_sans);

    let reason = if hostname_refused {
        None
    } else if new_ca {
        Some("the CA is new".to_string())
    } else if renewed {
        Some("the CA was renewed".to_string())
    } else {
        server_cert_problem(
            config,
            &issue_sans,
            &ca,
            now,
            &paths.server_crt,
            &paths.server_key,
            &paths.sans,
        )
    };

    match reason {
        Some(reason) => {
            if !new_ca && !renewed {
                say(log, &format!("[certs] {reason}"))?;
            }
            say(
                log,
                &format!(
                    "[certs] Issuing Vaultwarden certificate for {sans}{}",
                    if left_out.is_empty() {
                        String::new()
                    } else {
                        format!(" (not yet {}: see below)", san_string(&left_out))
                    }
                ),
            )?;
            let (cert_pem, key_pem) = issue_server_cert(config, &issue_sans, &ca, now)?;
            // `vaultwarden.sans` is the commit marker: remove it first and write
            // it last, so a run that dies half-way is redone by the next one
            // instead of leaving a certificate and key that do not match.
            // data-inventory: pki-server-cert
            remove_if_exists(&paths.sans)?;
            checkpoint()?;
            write_atomic(&paths.server_key, key_pem.as_bytes(), true)?;
            checkpoint()?;
            // data-inventory: pki-server-cert
            write_atomic(&paths.server_crt, cert_pem.as_bytes(), false)?;
            checkpoint()?;
            // data-inventory: pki-server-cert
            write_atomic(&paths.sans, sans.as_bytes(), false)?;
            checkpoint()?;
        }
        None if hostname_refused => {}
        None => say(log, "[certs] Vaultwarden certificate is valid")?,
    }

    // The CA certificates are public; other containers run as non-root users.
    // Private keys stay owner-only. Re-applied on every run, as the script did.
    // data-inventory: pki-modes
    set_modes(
        &[
            &paths.ca_crt,
            &paths.next_crt,
            &paths.previous_crt,
            &paths.next_published,
            &paths.server_crt,
            &paths.sans,
        ],
        false,
    )?;
    // data-inventory: pki-modes
    set_modes(&[&paths.ca_key, &paths.next_key, &paths.server_key], true)?;

    // The bundle: the current CA, then the next, then the previous ones.
    let mut bundle = vec![ca.der.clone()];
    bundle.extend(next.as_ref().map(|n| n.der.clone()));
    for previous in previous {
        if !bundle.contains(&previous) {
            bundle.push(previous);
        }
    }
    // When the next CA is first published: marked pending before the bundle
    // is written and confirmed after (see `stage_next_published`).
    let first_published =
        stage_next_published(&paths, &config.ca_public_dir, next.as_ref(), now_s)?;
    // data-inventory: pki-ca-public
    publish_ca(&config.ca_public_dir, &bundle)?;
    checkpoint()?;
    // Confirmed with the time the bundle was written, read now: time this run
    // spent before publishing gave clients nothing. A pending record of an
    // earlier run that died after publishing keeps that run's time.
    let first_published = match (first_published, next.as_ref()) {
        (Some(staged), Some(n)) => {
            // The record as staged, confirmed (`New` with the time read now).
            let (at, published) = match staged {
                Staged::New(at) => {
                    let at = unix_secs(clock())?.max(at);
                    (at, Published::At(at))
                }
                Staged::Recovered(at, published) => (at, published),
                Staged::Found(at) => (at, Published::Unknown(at)),
            };
            let unknown = matches!(published, Published::Unknown(_));
            write_next_published(&paths, at, n, unknown, false)?;
            Some((staged, published))
        }
        _ => None,
    };
    say(
        log,
        &format!(
            "[certs] CA certificate{} published to {}",
            if bundle.len() > 1 { "s" } else { "" },
            config.ca_public_dir.join(CA_CRT).display()
        ),
    )?;
    // The deadline for clients, said on the run that published the next CA,
    // from the time it recorded.
    let early = replaces_early(config, &ca, next.as_ref());
    if let (Some((staged, published)), Some(n)) = (first_published, next.as_ref()) {
        let found = if matches!(staged, Staged::Found(_)) {
            format!(
                " (it was there already, but {} had no record of when it was first published)",
                CA_NEXT_PUBLISHED
            )
        } else {
            String::new()
        };
        say(
            log,
            &format!(
                "[certs] The next CA {} ({}) is now in the published ca.crt bundle{found}. Anyone who imported ca.crt (a browser, an operating system trust store, another service) must import the published bundle now; the switch to the new CA happens on the first run on or after {}",
                ca_name(&n.parts),
                n.key.algorithm().label(),
                switch_when(published, &ca, early)
            ),
        )?;
    }
    // Whether the next CA permits what the current one does not (it does not
    // when it was kept for the overlap, above).
    let next_permits = |san: &San| {
        next.as_ref()
            .is_some_and(|n| constraints::permits(n.parts.name_constraints.as_ref(), san))
    };
    if !left_out.is_empty() {
        let (them, they_are) = if left_out.len() == 1 {
            ("it", "it is")
        } else {
            ("them", "they are")
        };
        let after = if left_out.iter().all(|s| next_permits(&s.san)) {
            // When the next CA replaces the current one: from its publication
            // record (written by this run or an earlier one).
            let next_name = next.as_ref().map_or_else(
                || "The next CA".to_string(),
                |n| format!("The next CA {}", ca_name(&n.parts)),
            );
            let when = next
                .as_ref()
                .and_then(|n| {
                    first_published
                        .map(|(_, p)| p)
                        .or_else(|| next_published(&paths, &n.der))
                })
                .map_or_else(
                    || "when it replaces the current CA".to_string(),
                    |published| {
                        format!(
                            "when it replaces the current CA, on the first run on or after {}",
                            switch_when(published, &ca, early)
                        )
                    },
                );
            format!("{next_name}, in the published ca.crt bundle, permits {them}; {they_are} added {when}")
        } else if next.is_none() {
            // The run that switched to a next CA kept for the overlap.
            format!(
                "A next CA that permits {them} is made on the next run; {they_are} added when it replaces the current CA, {} days after it is first published",
                SWITCH_AFTER_PUBLISHED.as_secs() / 86_400
            )
        } else {
            format!(
                "The next CA does not permit {them} either (it was kept, see above); {they_are} added by the CA prepared after it replaces the current one, {} days after that CA is first published",
                SWITCH_AFTER_PUBLISHED.as_secs() / 86_400
            )
        };
        say(
            log,
            &format!(
                "[certs] Left {} out of the Vaultwarden certificate for now: the internal CA {} does not permit {them} (its name constraints were set from the names configured when it was made, and a certificate with a name its CA does not permit is refused by every client). {after}",
                san_string(&left_out),
                ca_name(&ca.parts),
            ),
        )?;
    }
    if hostname_refused {
        let after = if next_permits(&San::Dns(config.hostname.clone())) {
            "The next CA, which permits it, is in the published ca.crt bundle; the certificate is issued when it replaces the current CA (see the lines above)"
        } else if next.is_none() {
            "A next CA that permits it is made on the next run; the certificate is issued when it replaces the current CA"
        } else {
            "The next CA does not permit it either (it was kept, see above); the certificate is issued under the CA prepared after it replaces the current one"
        };
        bail!(
            "the internal CA {} does not permit the host name {} (VW_HOSTNAME), so no Vaultwarden certificate was issued: one without it would not serve Vaultwarden. {after}. To use the new host name sooner, start over with a new CA: remove ca.crt and ca.key and run again (every client that imported the old ca.crt must import the new one)",
            ca_name(&ca.parts),
            config.hostname
        );
    }
    if let Some(dir) = &config.server_tls_dir {
        // data-inventory: pki-server-tls
        publish_server_pair(dir, &paths)?;
        say(
            log,
            &format!(
                "[certs] Server certificate and key copied to {}",
                dir.join(SERVER_PEM).display()
            ),
        )?;
    }
    say(log, "[certs] Done")?;
    Ok(())
}

/// Take the exclusive lock on `PKI_DIR/internal-certs.lock`, waiting (and
/// saying so) while another run holds it.
fn lock_pki_dir(pki: &Path, log: &mut dyn Write) -> Result<fs::File> {
    let path = pki.join(PKI_LOCK);
    // data-inventory: pki-lock
    let mut opts = fs::OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts
        .open(&path)
        .with_context(|| format!("opening {}", path.display()))?;
    match file.try_lock() {
        Ok(()) => {}
        Err(fs::TryLockError::WouldBlock) => {
            say(
                log,
                &format!(
                    "[certs] Another internal-certs run holds {}; waiting for it to finish",
                    path.display()
                ),
            )?;
            file.lock()
                .with_context(|| format!("locking {}", path.display()))?;
        }
        Err(fs::TryLockError::Error(e)) => {
            return Err(e).with_context(|| format!("locking {}", path.display()));
        }
    }
    Ok(file)
}

fn say(log: &mut dyn Write, line: &str) -> Result<()> {
    writeln!(log, "{line}").context("writing the log")
}

fn remove_if_exists(path: &Path) -> Result<()> {
    // data-inventory: helper-pki-remove
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("removing {}", path.display())),
    }
}

/// Write a CA key and certificate as one unit: key first, then certificate.
/// If either write fails (even after its rename, when the directory is
/// synced), both new files are removed again, so a failure leaves no half
/// pair. The caller has checked that neither existed, so nothing a person may
/// need is removed.
fn write_ca_pair(key_path: &Path, crt_path: &Path, cert_pem: &str, key_pem: &str) -> Result<()> {
    // data-inventory: helper-pki-ca-pair
    let written = write_atomic(key_path, key_pem.as_bytes(), true)
        .and_then(|()| write_atomic(crt_path, cert_pem.as_bytes(), false));
    if let Err(e) = written {
        // data-inventory: helper-pki-ca-pair
        let _ = fs::remove_file(crt_path);
        let _ = fs::remove_file(key_path);
        return Err(e);
    }
    Ok(())
}

// ── Renewing the CA ──────────────────────────────────────────────────────────

const NEXT_CA_RESTART: &str = "to make a new next CA, remove ca-next.crt and ca-next.key and run again (the current CA keeps working and nothing that trusts it breaks)";

/// `ca-next.key` without `ca-next.crt` is left by a preparation that stopped
/// between its two writes (the key is written first), or by a removal of a
/// next CA with the wrong algorithm that stopped between its two removals (the
/// certificate is removed first). Nothing else leaves it: the switch removes
/// `ca-next.key` before `ca-next.crt`. Either way the key has signed nothing
/// and is not needed, so it is removed. Whether a new next CA is made is then
/// decided by the same rule as for any run (a next CA is made when one is
/// due), so a run that died and the run after it end as one that did not. A
/// lone `ca-next.crt` is a broken pair a person may need: `load_next_ca` stops.
fn discard_interrupted_prepare(paths: &Paths, log: &mut dyn Write) -> Result<()> {
    let key_present = paths
        .next_key
        .try_exists()
        .with_context(|| format!("checking {}", paths.next_key.display()))?;
    let crt_present = paths
        .next_crt
        .try_exists()
        .with_context(|| format!("checking {}", paths.next_crt.display()))?;
    if key_present && !crt_present {
        // data-inventory: pki-ca-next
        remove_if_exists(&paths.next_key)?;
        checkpoint()?;
        say(
            log,
            "[certs] Removed ca-next.key left without its certificate by an interrupted preparation or removal; a new next CA is made when one is due",
        )?;
    }
    Ok(())
}

/// The next CA, if there is one. One file of the pair missing, a key that is
/// not the certificate's key, or a next CA with the configured algorithm that
/// has expired is an error that says how to recover: it is never replaced
/// silently. An expired next CA with another algorithm, or one that does not
/// outlive the current CA `ca` (`outlives_current`), is returned, so that
/// `run` removes it like any other next CA unfit to replace `ca`.
fn load_next_ca(paths: &Paths, now_s: i64, config: &PkiConfig, ca: &Ca) -> Result<Option<Ca>> {
    let crt_present = paths
        .next_crt
        .try_exists()
        .with_context(|| format!("checking {}", paths.next_crt.display()))?;
    let key_present = paths
        .next_key
        .try_exists()
        .with_context(|| format!("checking {}", paths.next_key.display()))?;
    match (crt_present, key_present) {
        (false, false) => Ok(None),
        (true, true) => {
            let next = load_ca_with(&paths.next_crt, &paths.next_key, NEXT_CA_RESTART)?;
            if next.parts.not_after <= now_s
                && next.key.algorithm() == config.algorithm.key_algorithm()
                && outlives_current(config, ca, &next)
            {
                bail!(
                    "the next CA {} expired on {}, so it cannot replace the current CA and nothing was changed; {}",
                    ca_name(&next.parts),
                    date(next.parts.not_after),
                    NEXT_CA_RESTART
                );
            }
            Ok(Some(next))
        }
        (true, false) | (false, true) => {
            let (present, missing) = if crt_present {
                (&paths.next_crt, &paths.next_key)
            } else {
                (&paths.next_key, &paths.next_crt)
            };
            bail!(
                "{} exists but {} is missing, so the next CA is incomplete and nothing was changed; {}",
                present.display(),
                missing.display(),
                NEXT_CA_RESTART
            );
        }
    }
}

/// The names of the CAs a new CA will share a bundle with: the current one (if
/// it exists) and the previous ones (if there are any). Unreadable files are
/// skipped here; the checks that need them report them.
fn bundle_ca_names(paths: &Paths) -> Vec<String> {
    // The next CA too: a CA made by hand while a next one exists must not
    // take its name.
    [&paths.ca_crt, &paths.next_crt, &paths.previous_crt]
        .iter()
        .filter_map(|p| fs::read(p).ok())
        .flat_map(|pem| {
            CertificateDer::pem_slice_iter(&pem)
                .filter_map(std::result::Result::ok)
                .collect::<Vec<_>>()
        })
        .filter_map(|der| der::parse_cert(&der).ok())
        .map(|parts| ca_name(&parts))
        .collect()
}

/// Whether the published `ca.crt` already holds `cert`.
fn is_published(public_dir: &Path, cert: &CertificateDer<'_>) -> bool {
    fs::read(public_dir.join(CA_CRT)).is_ok_and(|pem| {
        CertificateDer::pem_slice_iter(&pem)
            .filter_map(std::result::Result::ok)
            .any(|c| c.as_ref() == cert.as_ref())
    })
}

/// Every certificate in `ca-previous.crt`, a PEM bundle of the CAs that were
/// replaced (an older release wrote one certificate: the same format). An
/// unreadable file is an error: it only keeps older certificates verifying, so
/// removing it is safe.
fn read_previous(paths: &Paths) -> Result<Vec<(CertificateDer<'static>, CertParts)>> {
    if !paths
        .previous_crt
        .try_exists()
        .with_context(|| format!("checking {}", paths.previous_crt.display()))?
    {
        return Ok(Vec::new());
    }
    let name = paths.previous_crt.display().to_string();
    let pem = fs::read(&paths.previous_crt).with_context(|| format!("reading {name}"))?;
    let not_pem = |e: &dyn fmt::Display| {
        anyhow!("{name} is not a PEM certificate: {e}; it only keeps older certificates verifying, so remove it and run again")
    };
    let ders = CertificateDer::pem_slice_iter(&pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| not_pem(&e))?;
    if ders.is_empty() {
        return Err(not_pem(&"no certificate found"));
    }
    ders.into_iter()
        .map(|der| {
            let parts = der::parse_cert(&der).map_err(|e| anyhow!("{name}: {e}"))?;
            Ok((der, parts))
        })
        .collect()
}

/// `ca-previous.crt` as written: the certificates as PEM, in order.
fn previous_pem(certs: &[CertificateDer<'_>]) -> String {
    certs.iter().map(|c| der_to_pem(c)).collect()
}

/// The previous CAs' certificates while they have not expired. Each one that
/// has is removed from `ca-previous.crt` (the file is removed when none is
/// left) and said so.
fn load_previous_ca(
    paths: &Paths,
    now_s: i64,
    log: &mut dyn Write,
) -> Result<Vec<CertificateDer<'static>>> {
    let (kept, expired): (Vec<_>, Vec<_>) = read_previous(paths)?
        .into_iter()
        .partition(|(_, parts)| parts.not_after > now_s);
    if expired.is_empty() {
        return Ok(kept.into_iter().map(|(der, _)| der).collect());
    }
    let kept: Vec<_> = kept.into_iter().map(|(der, _)| der).collect();
    if kept.is_empty() {
        // data-inventory: pki-ca-previous
        remove_if_exists(&paths.previous_crt)?;
    } else {
        // data-inventory: pki-ca-previous
        write_atomic(&paths.previous_crt, previous_pem(&kept).as_bytes(), false)?;
    }
    checkpoint()?;
    for (_, parts) in &expired {
        say(
            log,
            &format!(
                "[certs] The previous CA {} expired on {} and was removed from the bundle",
                ca_name(parts),
                date(parts.not_after)
            ),
        )?;
    }
    Ok(kept)
}

/// `ca-next.published`: when the next CA was first published (or, when
/// `unknown`, when a run found it in the published bundle without a record),
/// and whether that is still pending (written just before the bundle, by a run
/// that may have died before writing the bundle).
struct NextPublished {
    at: i64,
    unknown: bool,
    pending: bool,
}

/// When a next CA was first published, as the switch date is counted from it.
#[derive(Debug, Clone, Copy)]
enum Published {
    /// First published at this time.
    At(i64),
    /// In the bundle an earlier run published, but when it was first
    /// published is not known (`ca-next.published` was lost, or names another
    /// certificate); the time is when a run found it so. A renewal gets the
    /// latest switch, not a new overlap from that run. A switch before the
    /// renewal window (algorithm or names) has no such date to wait for: its
    /// overlap counts from that run, which is no earlier than the first
    /// publication.
    Unknown(i64),
}

/// The record for `next_der` in `ca-next.published`: `None` when the file is
/// missing, unreadable, or names another certificate (a stale file is harmless
/// and is overwritten).
fn read_next_published(paths: &Paths, next_der: &CertificateDer<'_>) -> Option<NextPublished> {
    let text = fs::read_to_string(&paths.next_published).ok()?;
    let mut fields = text.split_whitespace();
    let at = fields.next()?.parse().ok()?;
    // A bare hex digest is the SHA-256 the record had before it was tagged.
    let recorded = Tagged::parse(fields.next()?, Some(Algorithm::Sha256))?;
    if recorded != Tagged::of(recorded.algorithm(), next_der.as_ref()) {
        return None;
    }
    let mut flag = fields.next();
    let unknown = flag == Some("unknown");
    if unknown {
        flag = fields.next();
    }
    let pending = match flag {
        None => false,
        Some("pending") => true,
        Some(_) => return None,
    };
    fields.next().is_none().then_some(NextPublished {
        at,
        unknown,
        pending,
    })
}

/// When `next_der` was first published. A pending record counts too: the
/// switch also needs the next CA to be in the published bundle, and a pending
/// record of a next CA that is there is of a run that died after writing it.
fn next_published(paths: &Paths, next_der: &CertificateDer<'_>) -> Option<Published> {
    read_next_published(paths, next_der).map(|r| {
        if r.unknown {
            Published::Unknown(r.at)
        } else {
            Published::At(r.at)
        }
    })
}

/// The hash `ca-next.published` records of a certificate: `sha384:<hex>` of
/// its DER. A record is compared under the algorithm it names; an untagged
/// one, written before records were tagged, is SHA-256.
fn cert_digest(der: &CertificateDer<'_>) -> Tagged {
    Tagged::new(der.as_ref())
}

/// Why the current CA is replaced before its renewal window, or `None`: its
/// algorithm is not the configured one, or its name constraints do not permit
/// every configured name.
fn early_switch_reason(config: &PkiConfig, ca: &Ca) -> Option<String> {
    if ca.key.algorithm() != config.algorithm.key_algorithm() {
        return Some(format!(
            "the internal CA {} uses {}, but the configured algorithm (PKI_ALGORITHM) is {} ({})",
            ca_name(&ca.parts),
            ca.key.algorithm().label(),
            config.algorithm.name(),
            config.algorithm.label()
        ));
    }
    let missing = config.not_permitted_by(&ca.parts);
    (!missing.is_empty()).then(|| {
        format!(
            "the internal CA {} does not permit {}",
            ca_name(&ca.parts),
            missing.join(", ")
        )
    })
}

/// Whether `ca` is replaced before its renewal window, by `next`: the current
/// CA's algorithm is not the configured one or it does not permit every
/// configured name, and `next` has the configured algorithm and permits them
/// all.
fn replaces_early(config: &PkiConfig, ca: &Ca, next: Option<&Ca>) -> bool {
    early_switch_reason(config, ca).is_some()
        && next.is_some_and(|n| {
            n.key.algorithm() == config.algorithm.key_algorithm()
                && config.not_permitted_by(&n.parts).is_empty()
        })
}

/// Whether the next CA `next` is worth switching to for its lifetime: it ends
/// more than `CA_RENEW_WITHIN` after the current CA `ca`, so it is not due for
/// renewal itself when it takes over. A next CA made for `ca` always is (it is
/// made when `ca` has a year or less left, and lasts `CA_VALIDITY`); one left
/// from before `ca` was made (`ca.crt` and `ca.key` removed to make a new CA,
/// with `ca-next.*` still there) is not, and would otherwise sit in the bundle
/// until it expired before the switch window (every run then stops) or took
/// over with little time left. A next CA that replaces `ca` early, for its
/// algorithm or names (`replaces_early`), is switched to for those, whatever
/// it outlives: one made soon after `ca` ends little later than `ca` does.
fn outlives_current(config: &PkiConfig, ca: &Ca, next: &Ca) -> bool {
    replaces_early(config, ca, Some(next))
        || next.parts.not_after > ca.parts.not_after.saturating_add(secs_i64(CA_RENEW_WITHIN))
}

/// The first run on or after which the current CA is switched out for a next
/// CA first published at `published`: `SWITCH_AFTER_PUBLISHED` after that
/// (the overlap), and for a renewal (`early` false: the CA is replaced only
/// because it is ending) not before the CA reaches its switch window. Never
/// later than `SWITCH_BEFORE_EXPIRY` before the current CA expires: a next CA
/// published too late for the whole overlap gets the time that is left. A
/// next CA whose first publication is not known gets that latest switch for a
/// renewal, and for an early switch the overlap from the run that found it
/// (`Published::Unknown`).
fn switch_at(published: Published, ca: &Ca, early: bool) -> i64 {
    let published_at = match published {
        Published::At(at) => at,
        Published::Unknown(_) if !early => return latest_switch(ca),
        Published::Unknown(found) => found,
    };
    let after_overlap = published_at + secs_i64(SWITCH_AFTER_PUBLISHED);
    let at = if early {
        after_overlap
    } else {
        after_overlap.max(ca.parts.not_after - secs_i64(CA_SWITCH_WITHIN))
    };
    at.min(latest_switch(ca))
}

/// The latest a switch is put off to: `SWITCH_BEFORE_EXPIRY` before the
/// current CA expires.
fn latest_switch(ca: &Ca) -> i64 {
    ca.parts.not_after - secs_i64(SWITCH_BEFORE_EXPIRY)
}

/// The day a switch happens, as a message says it: the date and why that
/// date (the overlap, the switch window, or the current CA's expiry when that
/// cuts the overlap short).
fn switch_when(published: Published, ca: &Ca, early: bool) -> String {
    let at = switch_at(published, ca, early);
    let overlap_days = SWITCH_AFTER_PUBLISHED.as_secs() / 86_400;
    let published_at = match published {
        Published::At(at) => at,
        Published::Unknown(_) if !early => {
            return format!(
                "{} ({} days before the current CA {} expires on {}: when the next CA was first published is not known, so it is not given a new {overlap_days} days, and the switch is put off as late as it goes)",
                date(at),
                SWITCH_BEFORE_EXPIRY.as_secs() / 86_400,
                ca_name(&ca.parts),
                date(ca.parts.not_after)
            );
        }
        Published::Unknown(found) => {
            let after = found + secs_i64(SWITCH_AFTER_PUBLISHED);
            if after <= latest_switch(ca) {
                return format!(
                    "{}, {overlap_days} days after the run that found the next CA in the published bundle without a record of when it was first published",
                    date(at)
                );
            }
            found
        }
    };
    if published_at + secs_i64(SWITCH_AFTER_PUBLISHED) > latest_switch(ca) {
        // Past already: the next run, never the one that published it.
        let day = if at < published_at {
            format!(
                "{} (on a later run than the one that published it)",
                date(published_at)
            )
        } else {
            date(at)
        };
        format!(
            "{day} ({} days before the current CA {} expires on {}: the switch is not put off closer to its expiry, so clients have until then to import the published ca.crt bundle, not the usual {overlap_days} days)",
            SWITCH_BEFORE_EXPIRY.as_secs() / 86_400,
            ca_name(&ca.parts),
            date(ca.parts.not_after)
        )
    } else if at == published_at + secs_i64(SWITCH_AFTER_PUBLISHED) {
        format!(
            "{}, {overlap_days} days after the next CA was first published",
            date(at)
        )
    } else {
        format!(
            "{}, when the current CA has {} days left",
            date(at),
            CA_SWITCH_WITHIN.as_secs() / 86_400
        )
    }
}

/// A first publication that `stage_next_published` marked pending.
#[derive(Debug, Clone, Copy)]
enum Staged {
    /// This run publishes the next CA first; `run` confirms the record with
    /// the time the bundle was written, read again then.
    New(i64),
    /// An earlier run published it and died before confirming: the time it
    /// recorded, and what that time is.
    Recovered(i64, Published),
    /// No record for it, but the published bundle already holds it (the
    /// record was lost, or names another certificate): recorded as `unknown`,
    /// with the time it was found.
    Found(i64),
}

/// Just before the bundle is published: the time this run records as the first
/// publication of the next CA, marked pending in `ca-next.published` (`run`
/// confirms it once the bundle is written), or `None` when the record stands.
///
/// - No record (none yet, or it was lost) and the published bundle does not
///   hold the next CA: now.
/// - No record and the bundle holds it: its first publication is not known,
///   so it is recorded as `unknown` (with now, when it was found). It gets the
///   latest switch, never a new overlap counted from now.
/// - A pending record and the published bundle holds the next CA: the run that
///   wrote the record died after publishing, so its time stands.
/// - A pending record and the bundle does not hold the next CA: that run died
///   before publishing and gave clients no time, so now.
/// - A confirmed record stands, even when the published bundle was lost since:
///   clients that took it still have it, and republishing does not reset the
///   clock.
///
/// Without a next CA the file is dropped (a run that died after the switch or
/// the removal of a next CA left it).
fn stage_next_published(
    paths: &Paths,
    public_dir: &Path,
    next: Option<&Ca>,
    now_s: i64,
) -> Result<Option<Staged>> {
    let Some(n) = next else {
        let present = paths
            .next_published
            .try_exists()
            .with_context(|| format!("checking {}", paths.next_published.display()))?;
        if present {
            // data-inventory: pki-ca-next
            remove_if_exists(&paths.next_published)?;
            checkpoint()?;
        }
        return Ok(None);
    };
    let in_bundle = is_published(public_dir, &n.der);
    let (staged, at, unknown) = match read_next_published(paths, &n.der) {
        None if in_bundle => (Staged::Found(now_s), now_s, true),
        None => (Staged::New(now_s), now_s, false),
        Some(r) if r.pending && in_bundle => {
            let published = if r.unknown {
                Published::Unknown(r.at)
            } else {
                Published::At(r.at)
            };
            (Staged::Recovered(r.at, published), r.at, r.unknown)
        }
        Some(r) if r.pending => (Staged::New(now_s), now_s, false),
        Some(_) => return Ok(None),
    };
    write_next_published(paths, at, n, unknown, true)?;
    Ok(Some(staged))
}

/// Write `ca-next.published` for `next`: `at`, the certificate's digest,
/// `unknown` when `at` is when it was found in the bundle rather than its
/// first publication, and `pending` until the bundle holding it is written.
fn write_next_published(
    paths: &Paths,
    at: i64,
    next: &Ca,
    unknown: bool,
    pending: bool,
) -> Result<()> {
    let line = format!(
        "{at} {}{}{}\n",
        cert_digest(&next.der),
        if unknown { " unknown" } else { "" },
        if pending { " pending" } else { "" }
    );
    // data-inventory: pki-ca-next
    write_atomic(&paths.next_published, line.as_bytes(), false)?;
    checkpoint()
}

/// Make the next CA the current one.
///
/// The steps, each atomic, in the order that never loses a key that is still
/// needed and that any run can pick up where a dead one stopped:
///
/// 1. `ca-previous.crt` = the old certificate followed by the previous CAs
///    that have not expired (a bundle: a second switch must not drop a CA that
///    still verifies leaves). (The old key is still there.)
/// 2. `ca.key` = the next key. This is the commit point: the old key is not
///    needed from here (nothing is signed under the old CA again) and the next
///    key now lives in two files. `ca.crt` and `ca.key` disagree until step 3.
/// 3. `ca.crt` = the next certificate.
/// 4. `ca-next.key` removed, then `ca-next.crt`, then `ca-next.published`. The
///    key goes first so that a run that dies between the two leaves
///    `ca-next.crt` equal to `ca.crt`, which is a finished switch, never a
///    lone key. (A `ca-next.published` left behind names a certificate that is
///    no longer a next CA; the end of the next run removes it.)
///
/// After step 2 the next run sees `ca.key` matching `ca-next.crt` and
/// completes steps 3 and 4 (`finish_interrupted_switch`); before step 2 the
/// files are exactly those of a CA that has not switched yet. The Vaultwarden
/// certificate is issued again afterwards; until it is, it fails to verify
/// against the new CA, so the next run does that too (`vaultwarden.sans` is its
/// own commit marker).
fn switch_ca(paths: &Paths, ca: &Ca, next: &Ca, now_s: i64, log: &mut dyn Write) -> Result<()> {
    say(
        log,
        &format!(
            "[certs] Switching to the next CA {}. The previous CA {} {}; its certificate stays in the published bundle until then, so certificates it signed keep verifying for clients that trust the bundle",
            ca_name(&next.parts),
            ca_name(&ca.parts),
            if ca.parts.not_after <= now_s {
                format!("expired on {}", date(ca.parts.not_after))
            } else {
                format!("expires on {}", date(ca.parts.not_after))
            }
        ),
    )?;
    let next_key = zeroize::Zeroizing::new(
        fs::read(&paths.next_key)
            .with_context(|| format!("reading {}", paths.next_key.display()))?,
    );
    let mut replaced = vec![ca.der.clone()];
    for (der, parts) in read_previous(paths)? {
        if parts.not_after > now_s && !replaced.contains(&der) {
            replaced.push(der);
        }
    }
    // data-inventory: pki-ca-previous
    write_atomic(
        &paths.previous_crt,
        previous_pem(&replaced).as_bytes(),
        false,
    )?;
    checkpoint()?;
    // data-inventory: pki-ca
    write_atomic(&paths.ca_key, &next_key, true)?;
    checkpoint()?;
    finish_switch(paths, &next.der)
}

/// Steps 3 and 4 of [`switch_ca`].
fn finish_switch(paths: &Paths, next_der: &CertificateDer<'_>) -> Result<()> {
    // data-inventory: pki-ca
    write_atomic(&paths.ca_crt, der_to_pem(next_der).as_bytes(), false)?;
    checkpoint()?;
    // data-inventory: pki-ca-next
    remove_if_exists(&paths.next_key)?;
    checkpoint()?;
    // data-inventory: pki-ca-next
    remove_if_exists(&paths.next_crt)?;
    checkpoint()?;
    // The time is of this next CA only.
    // data-inventory: pki-ca-next
    remove_if_exists(&paths.next_published)?;
    checkpoint()
}

/// A run that died during the switch left `ca.key` equal to the next CA's key
/// (step 2 done): finish steps 3 and 4. Anything else is left to the normal
/// checks, which report a broken pair.
fn finish_interrupted_switch(paths: &Paths, log: &mut dyn Write) -> Result<()> {
    let Ok(next_pem) = fs::read(&paths.next_crt) else {
        return Ok(());
    };
    let Ok(key_pem) = fs::read_to_string(&paths.ca_key).map(zeroize::Zeroizing::new) else {
        return Ok(());
    };
    let Ok(ca_key) = PkiKey::from_pem(&key_pem) else {
        return Ok(());
    };
    let Ok(next_der) = pem_to_der(&next_pem, CA_NEXT_CRT) else {
        return Ok(());
    };
    let Ok(next) = der::parse_cert(&next_der) else {
        return Ok(());
    };
    if ca_key.public_key_raw() != next.public_key.as_slice() {
        return Ok(());
    }
    say(
        log,
        "[certs] Finishing an interrupted switch to the next CA",
    )?;
    finish_switch(paths, &next_der)
}

// ── The CA ───────────────────────────────────────────────────────────────────

/// The CA as loaded from disk: its certificate and what is needed to sign with it.
struct Ca {
    der: CertificateDer<'static>,
    parts: CertParts,
    key: PkiKey,
}

fn offset_time(t: SystemTime) -> Result<OffsetDateTime> {
    let secs = t
        .duration_since(UNIX_EPOCH)
        .map_err(|_| anyhow!("the system clock is before 1970"))?
        .as_secs();
    OffsetDateTime::from_unix_timestamp(i64::try_from(secs)?)
        .context("the system clock is out of range")
}

/// Whole seconds since the Unix epoch.
fn unix_secs(t: SystemTime) -> Result<i64> {
    let secs = t
        .duration_since(UNIX_EPOCH)
        .map_err(|_| anyhow!("the system clock is before 1970"))?
        .as_secs();
    Ok(i64::try_from(secs)?)
}

fn secs_i64(d: Duration) -> i64 {
    i64::try_from(d.as_secs()).unwrap_or(i64::MAX)
}

/// A date for a message: `2036-01-31`.
fn date(unix: i64) -> String {
    chrono::DateTime::from_timestamp(unix, 0).map_or_else(
        || "an unknown date".to_string(),
        |d| d.format("%Y-%m-%d").to_string(),
    )
}

/// The CA's common name, for messages.
fn ca_name(parts: &CertParts) -> String {
    parts
        .subject
        .iter()
        .find(|e| e.oid == [2, 5, 4, 3])
        .map_or_else(|| "(unnamed)".to_string(), |e| e.value.clone())
}

/// A certificate as PEM: the header, the DER in base64 lines of 64
/// characters, the footer. Nothing else.
fn der_to_pem(der: &[u8]) -> String {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(&String::from_utf8_lossy(line));
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

fn unix_time(t: SystemTime) -> Result<UnixTime> {
    Ok(UnixTime::since_unix_epoch(
        t.duration_since(UNIX_EPOCH)
            .map_err(|_| anyhow!("the system clock is before 1970"))?,
    ))
}

/// A random positive serial number (16 bytes, top bit clear, never zero).
fn random_serial() -> Result<SerialNumber> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|e| anyhow!("no random numbers from the operating system: {e}"))?;
    bytes[0] = (bytes[0] & 0x7f) | 0x40;
    Ok(SerialNumber::from_slice(&bytes))
}

/// Create a CA without name constraints, as earlier releases made them:
/// returns the certificate PEM and the key PEM (PKCS#8).
#[cfg(test)]
fn create_ca(
    now: SystemTime,
    algorithm: CertAlgorithm,
) -> Result<(String, zeroize::Zeroizing<String>)> {
    create_ca_avoiding(now, &[], algorithm, None)
}

/// The name for a new CA: `ferrowarden-internal-ca-YYYY`, with `-2`, `-3`, ...
/// appended until it differs from every name in `taken` (the CAs that will
/// share its bundle: two certificates with one subject confuse path builders).
fn unique_ca_name(year: i32, taken: &[String]) -> String {
    let base = format!("{CA_CN_PREFIX}-{year}");
    let mut name = base.clone();
    let mut n = 2;
    while taken.contains(&name) {
        name = format!("{base}-{n}");
        n += 1;
    }
    name
}

/// Create a CA with a name that differs from every name in `taken`, and the
/// name constraints given (a CA this tool makes always has them:
/// [`PkiConfig::new_ca_constraints`]; rcgen marks the extension critical).
fn create_ca_avoiding(
    now: SystemTime,
    taken: &[String],
    algorithm: CertAlgorithm,
    name_constraints: Option<rcgen::NameConstraints>,
) -> Result<(String, zeroize::Zeroizing<String>)> {
    let key = KeyPair::generate_for(algorithm.rcgen()).context("generating the CA key")?;
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(
        DnType::CommonName,
        unique_ca_name(offset_time(now)?.year(), taken),
    );
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.not_before = offset_time(now)?;
    params.not_after = offset_time(now + CA_VALIDITY)?;
    params.serial_number = Some(random_serial()?);
    params.name_constraints = name_constraints;
    let cert = params
        .self_signed(&key)
        .context("signing the CA certificate")?;
    // PEM with LF line ends, like every other CA certificate this code writes.
    // rcgen returns the key PEM as a plain String; wrap it at once. rcgen's own
    // `KeyPair` copy of the key is outside our control.
    Ok((
        der_to_pem(cert.der()),
        zeroize::Zeroizing::new(key.serialize_pem()),
    ))
}

fn pem_to_der(pem: &[u8], what: &str) -> Result<CertificateDer<'static>> {
    CertificateDer::from_pem_slice(pem).map_err(|e| anyhow!("{what} is not a PEM certificate: {e}"))
}

fn load_ca(crt_path: &Path, key_path: &Path) -> Result<Ca> {
    load_ca_with(
        crt_path,
        key_path,
        "to start over, remove ca.crt and ca.key (every certificate they signed stops being trusted)",
    )
}

/// Load a CA pair. `restart` finishes the error messages: what a person does
/// to start over with that pair.
fn load_ca_with(crt_path: &Path, key_path: &Path, restart: &str) -> Result<Ca> {
    let crt = fs::read(crt_path).with_context(|| format!("reading {}", crt_path.display()))?;
    let key_pem = zeroize::Zeroizing::new(
        fs::read_to_string(key_path).with_context(|| format!("reading {}", key_path.display()))?,
    );
    let der = pem_to_der(&crt, &crt_path.display().to_string())?;
    let parts = der::parse_cert(&der).map_err(|e| anyhow!("{}: {e}", crt_path.display()))?;
    let key = PkiKey::from_pem(&key_pem).map_err(|e| {
        anyhow!(
            "{} is not a usable PKCS#8 private key ({e}); {restart}",
            key_path.display()
        )
    })?;
    if key.public_key_raw() != parts.public_key.as_slice() {
        bail!(
            "{} is not the key of {}; restore the matching pair from a backup; {restart}",
            key_path.display(),
            crt_path.display()
        );
    }
    Ok(Ca { der, parts, key })
}

/// The signing identity of an existing CA: its key, a subject name that
/// encodes byte for byte like the certificate's subject, and its subject key
/// identifier (which becomes the authority key identifier of what it signs).
fn ca_issuer(ca: &Ca) -> Result<Issuer<'_, &PkiKey>> {
    let mut dn = DistinguishedName::new();
    for entry in &ca.parts.subject {
        let value = match entry.kind {
            StringKind::Utf8 => DnValue::Utf8String(entry.value.clone()),
            StringKind::Printable => DnValue::PrintableString(
                PrintableString::try_from(entry.value.as_str())
                    .map_err(|e| anyhow!("the CA subject cannot be re-encoded: {e}"))?,
            ),
            StringKind::Ia5 => DnValue::Ia5String(
                Ia5String::try_from(entry.value.as_str())
                    .map_err(|e| anyhow!("the CA subject cannot be re-encoded: {e}"))?,
            ),
        };
        dn.push(DnType::from_oid(&entry.oid), value);
    }
    let mut params = CertificateParams::default();
    params.distinguished_name = dn;
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    if let Some(ski) = &ca.parts.ski {
        params.key_identifier_method = KeyIdMethod::PreSpecified(ski.clone());
    }
    Ok(Issuer::new(params, &ca.key))
}

// ── The Vaultwarden certificate ──────────────────────────────────────────────

fn to_server_name(san: &San) -> Result<ServerName<'static>> {
    Ok(match san {
        San::Dns(name) => ServerName::try_from(name.clone())
            .map_err(|_| anyhow!("{name:?} is not a name a certificate can carry"))?,
        San::Ip(ip) => ServerName::IpAddress(PkiIpAddr::from(*ip)),
    })
}

/// Check `cert_der` against the CA at `at`, for server authentication and for
/// every name in `sans`.
fn verify_server_cert(
    ca: &Ca,
    cert_der: &CertificateDer<'_>,
    sans: &[SanEntry],
    at: SystemTime,
) -> std::result::Result<(), VerifyFailure> {
    // A trust anchor's own dates are not checked by the path verifier, so the
    // CA's expiry is checked here: a leaf is never good under an expired CA.
    if unix_secs(at).map_err(|e| VerifyFailure::Other(e.to_string()))? > ca.parts.not_after {
        return Err(VerifyFailure::CaExpired);
    }
    let anchor = anchor_from_trusted_cert(&ca.der)
        .map_err(|e| VerifyFailure::Other(format!("the CA certificate is unusable: {e}")))?;
    let time = unix_time(at).map_err(|e| VerifyFailure::Other(e.to_string()))?;
    let end_entity = EndEntityCert::try_from(cert_der)
        .map_err(|e| VerifyFailure::Other(format!("the certificate cannot be read: {e}")))?;
    end_entity
        .verify_for_usage(
            ALL_VERIFICATION_ALGS,
            &[anchor],
            &[],
            time,
            KeyUsage::server_auth(),
            None,
            None,
        )
        .map_err(|e| match e {
            webpki::Error::CertNotValidYet { .. } => VerifyFailure::NotYetValid,
            webpki::Error::CertExpired { .. } => VerifyFailure::Expiry,
            other => VerifyFailure::Chain(other.to_string()),
        })?;
    let leaf = der::parse_cert(cert_der)
        .map_err(|e| VerifyFailure::Other(format!("the certificate cannot be read: {e}")))?;
    for entry in sans {
        // A wildcard is a certificate entry, not a name a client connects to:
        // it cannot go through the client-name check, so check that the
        // certificate carries exactly that entry.
        if let San::Dns(name) = &entry.san {
            if name.starts_with("*.") {
                if leaf.dns_sans.iter().any(|s| s.eq_ignore_ascii_case(name)) {
                    continue;
                }
                return Err(VerifyFailure::Names(entry.label()));
            }
        }
        let name = to_server_name(&entry.san).map_err(|e| VerifyFailure::Other(e.to_string()))?;
        end_entity
            .verify_is_valid_for_subject_name(&name)
            .map_err(|_| VerifyFailure::Names(entry.label()))?;
    }
    Ok(())
}

enum VerifyFailure {
    CaExpired,
    NotYetValid,
    Expiry,
    Chain(String),
    Names(String),
    Other(String),
}

impl fmt::Display for VerifyFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CaExpired => write!(f, "the CA has expired"),
            Self::NotYetValid => write!(f, "Vaultwarden certificate is not valid yet"),
            Self::Expiry => write!(f, "Vaultwarden certificate expires within 30 days"),
            Self::Chain(why) => write!(
                f,
                "Vaultwarden certificate not signed by the current CA ({why})"
            ),
            Self::Names(name) => write!(
                f,
                "Vaultwarden certificate names changed ({name} is not covered)"
            ),
            Self::Other(why) => write!(f, "Vaultwarden certificate cannot be checked ({why})"),
        }
    }
}

/// Why the certificate must be issued again, or `None` if it is good.
fn server_cert_problem(
    config: &PkiConfig,
    sans: &[SanEntry],
    ca: &Ca,
    now: SystemTime,
    crt_path: &Path,
    key_path: &Path,
    sans_path: &Path,
) -> Option<String> {
    if !crt_path.is_file() || !key_path.is_file() {
        return Some("Vaultwarden certificate or key is missing".into());
    }
    let cert_der = match fs::read(crt_path)
        .map_err(|e| e.to_string())
        .and_then(|pem| pem_to_der(&pem, "vaultwarden.crt").map_err(|e| e.to_string()))
    {
        Ok(der) => der,
        Err(why) => return Some(format!("Vaultwarden certificate cannot be read ({why})")),
    };
    // Valid now (a clock that was ahead when it was issued leaves a start date
    // in the future) and still valid when the renewal window ends, or when its
    // CA ends if that is sooner: a leaf that lasts as long as its CA is as good
    // as it can be made, and reissuing it every run would change nothing.
    let ca_end = UNIX_EPOCH + Duration::from_secs(u64::try_from(ca.parts.not_after).unwrap_or(0));
    for at in [now, (now + RENEW_WITHIN).min(ca_end.max(now))] {
        if let Err(failure) = verify_server_cert(ca, &cert_der, sans, at) {
            return Some(failure.to_string());
        }
    }
    // The key file must be this certificate's key (a restored one may not be).
    let leaf = match der::parse_cert(&cert_der) {
        Ok(leaf) => leaf,
        Err(why) => return Some(format!("Vaultwarden certificate cannot be read ({why})")),
    };
    // A certificate from before the CA could be renewed may outlive its CA;
    // one that ends with it is fine.
    if leaf.not_after > ca.parts.not_after {
        return Some("Vaultwarden certificate outlives its CA".into());
    }
    match fs::read_to_string(key_path)
        .map_err(|e| e.to_string())
        .map(zeroize::Zeroizing::new)
        .and_then(|pem| PkiKey::from_pem(&pem).map_err(|e| e.to_string()))
    {
        Ok(key) if key.public_key_raw() == leaf.public_key.as_slice() => {
            if key.algorithm() != config.algorithm.key_algorithm() {
                return Some(format!(
                    "Vaultwarden certificate uses {}; the configured algorithm is {}",
                    key.algorithm().label(),
                    config.algorithm.label()
                ));
            }
        }
        Ok(_) => return Some("Vaultwarden key does not match its certificate".into()),
        Err(_) => return Some("Vaultwarden key cannot be read".into()),
    }
    match fs::read_to_string(sans_path) {
        Ok(recorded) if recorded == san_string(sans) => None,
        _ => Some("Vaultwarden certificate names changed".into()),
    }
}

/// Issue the Vaultwarden certificate for `sans`: returns the certificate PEM
/// and the key PEM. Every name must be one the CA permits (`run` leaves out
/// the others); the result is verified against the CA, name constraints
/// included, before it is returned.
fn issue_server_cert(
    config: &PkiConfig,
    sans: &[SanEntry],
    ca: &Ca,
    now: SystemTime,
) -> Result<(String, zeroize::Zeroizing<String>)> {
    // Never sign under an expired CA. The renewal above makes this unreachable;
    // the check stays so a mistake there cannot produce a certificate.
    if ca.parts.not_after <= unix_secs(now)? {
        bail!(
            "the CA {} expired on {}: refusing to sign a certificate under it",
            ca_name(&ca.parts),
            date(ca.parts.not_after)
        );
    }
    if ca.parts.not_before > unix_secs(now)? {
        bail!(
            "the CA {} is not valid until {}: refusing to sign a certificate under it (is the system clock behind?)",
            ca_name(&ca.parts),
            date(ca.parts.not_before)
        );
    }
    let key = KeyPair::generate_for(config.algorithm.rcgen())
        .context("generating the Vaultwarden key")?;
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, config.hostname.as_str());
    params.distinguished_name = dn;
    if let Some(entry) = sans
        .iter()
        .find(|s| !constraints::permits(ca.parts.name_constraints.as_ref(), &s.san))
    {
        bail!(
            "the CA {} does not permit {}: refusing to sign a certificate with it",
            ca_name(&ca.parts),
            entry.label()
        );
    }
    params.subject_alt_names = sans
        .iter()
        .map(|entry| match &entry.san {
            San::Dns(name) => Ok(SanType::DnsName(
                Ia5String::try_from(name.as_str())
                    .map_err(|e| anyhow!("{name:?} cannot be a certificate name: {e}"))?,
            )),
            San::Ip(ip) => Ok(SanType::IpAddress(*ip)),
        })
        .collect::<Result<_>>()?;
    // ExplicitNoCa writes basicConstraints (critical, CA:FALSE) and a subject key identifier.
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.use_authority_key_identifier_extension = true;
    params.not_before = offset_time(now)?;
    // A leaf never outlives the CA that signed it.
    let leaf_end = (unix_secs(now)? + secs_i64(SERVER_VALIDITY)).min(ca.parts.not_after);
    params.not_after = OffsetDateTime::from_unix_timestamp(leaf_end)
        .context("the certificate end date is out of range")?;
    params.serial_number = Some(random_serial()?);

    let issuer = ca_issuer(ca)?;
    let cert = params
        .signed_by(&key, &issuer)
        .context("signing the Vaultwarden certificate")?;

    // Never write something that would not work: the issuer name must match the
    // CA's subject byte for byte, and the result must verify against the CA.
    let issued = der::parse_cert(cert.der())
        .map_err(|e| anyhow!("the issued certificate cannot be read back: {e}"))?;
    if issued.issuer_raw != ca.parts.subject_raw {
        bail!("the issued certificate's issuer name does not match the CA certificate's subject name (the CA's name uses an encoding internal-certs cannot reproduce)");
    }
    verify_server_cert(ca, cert.der(), sans, now)
        .map_err(|e| anyhow!("the issued certificate does not verify against the CA: {e}"))?;

    // rcgen returns the key PEM as a plain String; wrap it at once. rcgen's own
    // `KeyPair` copy of the key is outside our control.
    Ok((cert.pem(), zeroize::Zeroizing::new(key.serialize_pem())))
}

// ── Files ────────────────────────────────────────────────────────────────────

/// Write `data` to `path` atomically: a temporary file in the same directory,
/// synced, then renamed over the target. A private file is created with mode
/// 0600 from the start (Unix), never written world-readable and then changed.
fn write_atomic(path: &Path, data: &[u8], private: bool) -> Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| anyhow!("{} has no parent directory", path.display()))?;
    let name = path
        .file_name()
        .ok_or_else(|| anyhow!("{} has no file name", path.display()))?
        .to_string_lossy();
    let tmp = dir.join(format!(".{name}.tmp"));
    // A leftover from a run that was killed.
    // data-inventory: helper-pki-write-atomic
    let _ = fs::remove_file(&tmp);

    let result = (|| -> std::io::Result<()> {
        // data-inventory: helper-pki-write-atomic
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(if private { 0o600 } else { 0o644 });
        }
        let mut file = options.open(&tmp)?;
        #[cfg(unix)]
        {
            // The process umask can only have removed bits; make the mode exact.
            use std::os::unix::fs::PermissionsExt;
            // data-inventory: helper-pki-write-atomic
            file.set_permissions(fs::Permissions::from_mode(if private {
                0o600
            } else {
                0o644
            }))?;
        }
        let _ = private;
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        // data-inventory: helper-pki-write-atomic
        fs::rename(&tmp, path)?;
        #[cfg(unix)]
        fs::File::open(dir)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        // data-inventory: helper-pki-write-atomic
        let _ = fs::remove_file(&tmp);
    }
    result.with_context(|| format!("writing {}", path.display()))
}

/// Set the mode of each file that exists (Unix only; elsewhere there is nothing to set).
#[cfg(unix)]
fn set_modes(paths: &[&Path], private: bool) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = if private { 0o600 } else { 0o644 };
    for path in paths.iter().filter(|p| p.is_file()) {
        // data-inventory: helper-pki-set-modes
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .with_context(|| format!("setting the mode of {}", path.display()))?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn set_modes(_paths: &[&Path], _private: bool) -> Result<()> {
    Ok(())
}

/// Write the CA bundle (certificates only, never a key) to the public
/// directory: each certificate as PEM, in the order given.
fn publish_ca(public_dir: &Path, certs: &[CertificateDer<'_>]) -> Result<()> {
    // data-inventory: pki-ca-public
    fs::create_dir_all(public_dir).with_context(|| format!("creating {}", public_dir.display()))?;
    let bundle: String = certs.iter().map(|c| der_to_pem(c)).collect();
    write_atomic(&public_dir.join(CA_CRT), bundle.as_bytes(), false)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // data-inventory: pki-ca-public
        fs::set_permissions(public_dir, fs::Permissions::from_mode(0o755))
            .with_context(|| format!("setting the mode of {}", public_dir.display()))?;
    }
    Ok(())
}

/// Copy the server certificate and its key, and nothing else of `PKI_DIR`, to
/// `dir/vaultwarden.pem`: the directory the TLS terminator mounts, so the
/// process that serves the certificate cannot read a CA key. One file, the
/// certificate then the key, written atomically (mode 0600): the pair is
/// replaced in one rename, so a run that stops part-way never leaves a
/// certificate beside the wrong key. Written on every run, so an install made
/// before the directory existed gets it, and a certificate issued again
/// replaces it.
fn publish_server_pair(dir: &Path, paths: &Paths) -> Result<()> {
    // data-inventory: pki-server-tls
    fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let crt = fs::read(&paths.server_crt)
        .with_context(|| format!("reading {}", paths.server_crt.display()))?;
    let key = zeroize::Zeroizing::new(
        fs::read(&paths.server_key)
            .with_context(|| format!("reading {}", paths.server_key.display()))?,
    );
    let mut pem = zeroize::Zeroizing::new(Vec::with_capacity(crt.len() + key.len() + 1));
    pem.extend_from_slice(&crt);
    if !crt.ends_with(b"\n") {
        pem.push(b'\n');
    }
    pem.extend_from_slice(&key);
    // data-inventory: pki-server-tls
    write_atomic(&dir.join(SERVER_PEM), &pem, true)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // data-inventory: pki-server-tls
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("setting the mode of {}", dir.display()))?;
    }
    Ok(())
}

// ── What Ferrowarden reads of the bundle it trusts ──────────────────────────

/// What `vault.ca_file` holds, for the startup event and the status page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaBundleStatus {
    /// How many certificates the file holds.
    pub certs: usize,
    /// The latest `notAfter` among them, in Unix seconds: the newest CA, the
    /// one that matters.
    pub latest_not_after: Option<i64>,
    /// The newest CA ends within [`CA_RENEW_WITHIN`]: `internal-certs` has not
    /// renewed (it is not running, or the CA is the operator's own).
    pub renewal_due: bool,
}

impl CaBundleStatus {
    /// The latest `notAfter` as RFC 3339 (UTC).
    pub fn latest_not_after_rfc3339(&self) -> Option<String> {
        let secs = self.latest_not_after?;
        chrono::DateTime::from_timestamp(secs, 0)
            .map(|d| d.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
    }
}

/// Read the certificates of a PEM bundle. `None` when it cannot be read as
/// certificates (the caller has already refused such a file where it matters).
pub fn ca_bundle_status(pem: &[u8], now: SystemTime) -> Option<CaBundleStatus> {
    let mut certs = 0usize;
    let mut latest: Option<i64> = None;
    for item in CertificateDer::pem_slice_iter(pem) {
        let der = item.ok()?;
        // Only the dates: any root whose validity can be read is reported.
        let (_, not_after) = der::parse_validity(&der).ok()?;
        certs += 1;
        latest = Some(latest.map_or(not_after, |l| l.max(not_after)));
    }
    let now_s = unix_secs(now).ok()?;
    Some(CaBundleStatus {
        certs,
        latest_not_after: latest,
        renewal_due: latest.is_some_and(|l| l - now_s <= secs_i64(CA_RENEW_WITHIN)),
    })
}

/// What `vault.ca_file` held when Ferrowarden started (see
/// [`record_startup_ca_status`]).
static STARTUP_CA_STATUS: std::sync::OnceLock<Option<CaBundleStatus>> = std::sync::OnceLock::new();

/// Record what `vault.ca_file` held when Ferrowarden started: the bundle it
/// trusts until it restarts. Only the first call counts.
pub fn record_startup_ca_status(status: Option<CaBundleStatus>) {
    let _ = STARTUP_CA_STATUS.set(status);
}

/// What [`record_startup_ca_status`] recorded. The status page shows this, not
/// the file as it is now: Ferrowarden reads the bundle only when it starts, so
/// a bundle renewed since does not count until a restart.
pub fn startup_ca_status() -> Option<CaBundleStatus> {
    STARTUP_CA_STATUS.get().cloned().flatten()
}

/// [`ca_bundle_status`] of the file at `path`; `None` when `path` is empty or
/// the file cannot be read.
pub fn ca_file_status(path: &str, now: SystemTime) -> Option<CaBundleStatus> {
    let path = path.trim();
    if path.is_empty() {
        return None;
    }
    ca_bundle_status(&fs::read(path).ok()?, now)
}

#[cfg(test)]
mod tests;
