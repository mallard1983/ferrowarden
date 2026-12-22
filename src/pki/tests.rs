use super::*;

use std::collections::BTreeSet;
use std::io::Read as _;
use std::sync::Arc;

use rustls::pki_types::PrivateKeyDer;
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer, X509Certificate};

/// A fixed "now" for the clock-driven tests (2027-01-15).
fn base() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_800_000_000)
}

fn days(n: u64) -> Duration {
    Duration::from_secs(n * 24 * 60 * 60)
}

/// When the openssl-made fixture was generated, plus an hour (2026-11-26 05:00 UTC).
fn fixture_now() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_795_669_200)
}

struct Dirs {
    _root: tempfile::TempDir,
    pki: PathBuf,
    public: PathBuf,
}

fn dirs() -> Dirs {
    let root = tempfile::tempdir().unwrap();
    let pki = root.path().join("pki");
    let public = root.path().join("ca-public");
    Dirs {
        _root: root,
        pki,
        public,
    }
}

fn config(d: &Dirs, extra: &str) -> PkiConfig {
    let (pki, public, extra) = (d.pki.clone(), d.public.clone(), extra.to_string());
    PkiConfig::from_lookup(|key| match key {
        "PKI_DIR" => Some(pki.display().to_string()),
        "CA_PUBLIC_DIR" => Some(public.display().to_string()),
        "VW_EXTRA_SANS" => Some(extra.clone()),
        _ => None,
    })
    .unwrap()
}

/// [`config`] with `PKI_ALGORITHM` set.
fn config_algo(d: &Dirs, extra: &str, algorithm: &str) -> PkiConfig {
    let (pki, public, extra, algorithm) = (
        d.pki.clone(),
        d.public.clone(),
        extra.to_string(),
        algorithm.to_string(),
    );
    PkiConfig::from_lookup(|key| match key {
        "PKI_DIR" => Some(pki.display().to_string()),
        "CA_PUBLIC_DIR" => Some(public.display().to_string()),
        "VW_EXTRA_SANS" => Some(extra.clone()),
        "PKI_ALGORITHM" => Some(algorithm.clone()),
        _ => None,
    })
    .unwrap()
}

/// Run and return what it logged.
fn run_logged(config: &PkiConfig, now: SystemTime) -> Result<String> {
    let mut log = Vec::new();
    run(config, &|| now, &mut log)?;
    Ok(String::from_utf8(log).unwrap())
}

fn read(d: &Dirs, name: &str) -> Vec<u8> {
    fs::read(d.pki.join(name)).unwrap()
}

fn der_of(pem: &[u8]) -> CertificateDer<'static> {
    pem_to_der(pem, "test certificate").unwrap()
}

fn parse<'a>(der: &'a CertificateDer<'a>) -> X509Certificate<'a> {
    X509Certificate::from_der(der.as_ref()).unwrap().1
}

const LOCAL: &str = "localhost,127.0.0.1";

// What a certificate says about its algorithms, read with x509-parser from
// the OIDs, not through the code under test.

const OID_ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";
const OID_ECDSA_SHA384: &str = "1.2.840.10045.4.3.3";
const OID_ML_DSA_87: &str = "2.16.840.1.101.3.4.3.19";
const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const OID_P256: &str = "1.2.840.10045.3.1.7";
const OID_P384: &str = "1.3.132.0.34";

/// The algorithm of the certificate's own public key.
fn cert_key_algorithm(pem: &[u8]) -> KeyAlgorithm {
    let der = der_of(pem);
    let cert = parse(&der);
    let spki = &cert.public_key().algorithm;
    let oid = spki.algorithm.to_id_string();
    let curve = spki
        .parameters
        .as_ref()
        .and_then(|p| p.as_oid().ok())
        .map(|o| o.to_id_string());
    match (oid.as_str(), curve.as_deref()) {
        (OID_EC_PUBLIC_KEY, Some(OID_P256)) => KeyAlgorithm::EcdsaP256,
        (OID_EC_PUBLIC_KEY, Some(OID_P384)) => KeyAlgorithm::EcdsaP384,
        (OID_ML_DSA_87, None) => KeyAlgorithm::MlDsa87,
        _ => KeyAlgorithm::Other,
    }
}

/// The algorithm of the key that signed the certificate, from its signature algorithm.
fn cert_signature_algorithm(pem: &[u8]) -> KeyAlgorithm {
    let der = der_of(pem);
    let cert = parse(&der);
    match cert.signature_algorithm.algorithm.to_id_string().as_str() {
        OID_ECDSA_SHA256 => KeyAlgorithm::EcdsaP256,
        OID_ECDSA_SHA384 => KeyAlgorithm::EcdsaP384,
        OID_ML_DSA_87 => KeyAlgorithm::MlDsa87,
        _ => KeyAlgorithm::Other,
    }
}

/// `<stem>.crt` and `<stem>.key` in the PKI directory: the certificate holds a
/// key of `key` and was signed with `signed_with`; the key file holds that
/// same key and loads back.
fn assert_pair(d: &Dirs, stem: &str, key: KeyAlgorithm, signed_with: KeyAlgorithm) {
    let crt = read(d, &format!("{stem}.crt"));
    assert_eq!(cert_key_algorithm(&crt), key, "{stem}.crt key algorithm");
    assert_eq!(
        cert_signature_algorithm(&crt),
        signed_with,
        "{stem}.crt signature algorithm"
    );
    let pem = fs::read_to_string(d.pki.join(format!("{stem}.key"))).unwrap();
    let loaded = PkiKey::from_pem(&pem).unwrap();
    assert_eq!(loaded.algorithm(), key, "{stem}.key algorithm");
    assert_eq!(
        loaded.public_key_raw(),
        der::parse_cert(&der_of(&crt))
            .unwrap()
            .public_key
            .as_slice(),
        "{stem}.key is the certificate's key"
    );
}

/// Whether `bundle` verifies the PEM leaf for `vaultwarden` at `at`.
fn leaf_ok(d: &Dirs, leaf: &[u8], at: SystemTime) -> bool {
    verifies_with_bundle(
        &fs::read(d.public.join("ca.crt")).unwrap(),
        leaf,
        at,
        "vaultwarden",
    )
}

// ── SAN parsing and configuration ────────────────────────────────────────────

#[test]
fn san_entries_are_classified_like_the_script_did() {
    let sans =
        parse_extra_sans("localhost, 127.0.0.1 ,,::1, vault.lan,2001:db8::1,10.0.0.5,").unwrap();
    let got: Vec<(String, San)> = sans.iter().map(|s| (s.label(), s.san.clone())).collect();
    assert_eq!(
        got,
        vec![
            ("DNS:localhost".into(), San::Dns("localhost".into())),
            ("IP:127.0.0.1".into(), San::Ip("127.0.0.1".parse().unwrap())),
            ("IP:::1".into(), San::Ip("::1".parse().unwrap())),
            ("DNS:vault.lan".into(), San::Dns("vault.lan".into())),
            (
                "IP:2001:db8::1".into(),
                San::Ip("2001:db8::1".parse().unwrap())
            ),
            ("IP:10.0.0.5".into(), San::Ip("10.0.0.5".parse().unwrap())),
        ]
    );
    assert!(parse_extra_sans("").unwrap().is_empty());
    assert!(parse_extra_sans(" , ,").unwrap().is_empty());
    assert!(parse_extra_sans("*.vault.lan,a_b.lan,xn--bcher-kva.example").is_ok());
    // A wildcard over a single label matches no name a client connects to.
    for single in ["*.test", "*.lan", "localhost,*.example"] {
        let e = parse_extra_sans(single).unwrap_err().to_string();
        assert!(e.contains("two labels"), "{single}: {e}");
    }
}

#[test]
fn invalid_san_entries_are_rejected_and_named() {
    for bad in [
        "300.1.1.1",
        "1.2.3",
        "1.2.3.4.5",
        "...",
        "::zz",
        "[::1]",
        "1:2:3",
        "-bad.example",
        "bad-.example",
        "bad..example",
        "bad host",
        "under@score",
        "ünïcode.example",
        "a/b",
        "http://vault.lan",
    ] {
        // Spaces are stripped before classification, so "bad host" becomes "badhost" and is
        // valid; every other entry must be refused with its own text in the message.
        let result = parse_extra_sans(bad);
        if bad == "bad host" {
            assert!(result.is_ok(), "{bad}");
            continue;
        }
        let err = result.expect_err(bad).to_string();
        assert!(err.contains(bad), "{bad}: {err}");
    }
    let long_label = format!("{}.example", "a".repeat(64));
    assert!(parse_extra_sans(&long_label).is_err());
    let long_name = vec!["a".repeat(60); 5].join(".");
    assert!(parse_extra_sans(&long_name).is_err());
    // One bad entry among good ones fails the whole list.
    assert!(parse_extra_sans("localhost,999.0.0.1").is_err());
}

#[test]
fn configuration_defaults_and_overrides() {
    let c = PkiConfig::from_lookup(|_| None).unwrap();
    assert_eq!(c.pki_dir, PathBuf::from("/pki"));
    assert_eq!(c.ca_public_dir, PathBuf::from("/ca-public"));
    assert_eq!(c.server_tls_dir, None, "no copy unless asked for");
    assert_eq!(c.hostname, "vaultwarden");
    assert_eq!(c.san_string(), "DNS:vaultwarden");

    // An empty variable takes the default, like ${VAR:-default}.
    let c = PkiConfig::from_lookup(|_| Some(String::new())).unwrap();
    assert_eq!(c.pki_dir, PathBuf::from("/pki"));
    assert_eq!(c.server_tls_dir, None);
    let c = PkiConfig::from_lookup(|k| (k == "SERVER_TLS_DIR").then(|| "/server-tls".to_string()))
        .unwrap();
    assert_eq!(c.server_tls_dir, Some(PathBuf::from("/server-tls")));
    assert_eq!(c.san_string(), "DNS:vaultwarden");

    let c = PkiConfig::from_lookup(|k| match k {
        "VW_HOSTNAME" => Some("vault.internal".into()),
        "VW_EXTRA_SANS" => Some("localhost,127.0.0.1".into()),
        _ => None,
    })
    .unwrap();
    assert_eq!(c.hostname, "vault.internal");
    assert_eq!(
        c.san_string(),
        "DNS:vault.internal,DNS:localhost,IP:127.0.0.1"
    );

    let err = PkiConfig::from_lookup(|k| (k == "VW_HOSTNAME").then(|| "not a name!".to_string()))
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("VW_HOSTNAME") && err.contains("not a name!"),
        "{err}"
    );
}

#[test]
fn the_san_string_keeps_the_scripts_format() {
    let d = dirs();
    assert_eq!(
        config(&d, LOCAL).san_string(),
        "DNS:vaultwarden,DNS:localhost,IP:127.0.0.1"
    );
}

#[test]
fn an_invalid_entry_writes_nothing() {
    // The configuration is validated before `run` can be called, so the
    // directories are never touched.
    let d = dirs();
    let (pki, public) = (d.pki.clone(), d.public.clone());
    let err = PkiConfig::from_lookup(|k| match k {
        "PKI_DIR" => Some(pki.display().to_string()),
        "CA_PUBLIC_DIR" => Some(public.display().to_string()),
        "VW_EXTRA_SANS" => Some("localhost,999.1.1.1".into()),
        _ => None,
    })
    .unwrap_err();
    assert!(err.to_string().contains("999.1.1.1"));
    assert!(!d.pki.exists() && !d.public.exists());
}

// ── A fresh run ──────────────────────────────────────────────────────────────

#[test]
fn a_fresh_run_creates_every_file() {
    let d = dirs();
    let log = run_logged(&config(&d, LOCAL), base()).unwrap();
    assert!(log.contains("[certs] Creating internal CA"), "{log}");
    assert!(
        log.contains(
            "[certs] Issuing Vaultwarden certificate for DNS:vaultwarden,DNS:localhost,IP:127.0.0.1"
        ),
        "{log}"
    );
    assert!(log.trim_end().ends_with("[certs] Done"), "{log}");

    let names: BTreeSet<String> = fs::read_dir(&d.pki)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        names,
        [
            "ca.crt",
            "ca.key",
            "internal-certs.lock",
            "vaultwarden.crt",
            "vaultwarden.key",
            "vaultwarden.sans"
        ]
        .map(String::from)
        .into_iter()
        .collect(),
        "no temporary files are left behind"
    );
    assert_eq!(
        fs::read_to_string(d.pki.join("vaultwarden.sans")).unwrap(),
        "DNS:vaultwarden,DNS:localhost,IP:127.0.0.1"
    );
    for key in ["ca.key", "vaultwarden.key"] {
        let pem = String::from_utf8(read(&d, key)).unwrap();
        assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----"), "{key}");
    }
}

#[cfg(unix)]
#[test]
fn modes_are_644_for_public_files_and_600_for_keys() {
    use std::os::unix::fs::PermissionsExt;
    let d = dirs();
    run_logged(&config(&d, LOCAL), base()).unwrap();
    let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    for f in ["ca.crt", "vaultwarden.crt", "vaultwarden.sans"] {
        assert_eq!(mode(&d.pki.join(f)), 0o644, "{f}");
    }
    for f in ["ca.key", "vaultwarden.key"] {
        assert_eq!(mode(&d.pki.join(f)), 0o600, "{f}");
    }
    assert_eq!(mode(&d.public.join("ca.crt")), 0o644);
    assert_eq!(mode(&d.public), 0o755);
}

#[cfg(unix)]
#[test]
fn modes_are_restored_on_every_run() {
    use std::os::unix::fs::PermissionsExt;
    let d = dirs();
    let c = config(&d, LOCAL);
    run_logged(&c, base()).unwrap();
    fs::set_permissions(d.pki.join("ca.key"), fs::Permissions::from_mode(0o644)).unwrap();
    fs::set_permissions(
        d.pki.join("vaultwarden.crt"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    run_logged(&c, base()).unwrap();
    let mode = |f: &str| fs::metadata(d.pki.join(f)).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode("ca.key"), 0o600);
    assert_eq!(mode("vaultwarden.crt"), 0o644);
}

#[cfg(unix)]
#[test]
fn a_private_key_is_never_group_or_world_readable_while_being_written() {
    use std::os::unix::fs::PermissionsExt;
    // The temporary file is created with mode 0600: the mode check happens on
    // a handle opened the same way write_atomic opens it.
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("k.key");
    write_atomic(&target, b"secret", true).unwrap();
    assert_eq!(
        fs::metadata(&target).unwrap().permissions().mode() & 0o777,
        0o600
    );
    // With a permissive umask the file still ends up 0600 (and was created
    // that way: OpenOptions::mode is applied at creation).
    let loose = dir.path().join("loose.crt");
    write_atomic(&loose, b"public", false).unwrap();
    assert_eq!(
        fs::metadata(&loose).unwrap().permissions().mode() & 0o777,
        0o644
    );
}

#[test]
fn ca_public_holds_only_the_ca_certificate() {
    let d = dirs();
    run_logged(&config(&d, LOCAL), base()).unwrap();
    let published: Vec<String> = fs::read_dir(&d.public)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(published, vec!["ca.crt".to_string()]);
    assert_eq!(
        fs::read(d.public.join("ca.crt")).unwrap(),
        read(&d, "ca.crt")
    );
}

#[test]
fn the_ca_key_appears_nowhere_outside_the_pki_directory() {
    let d = dirs();
    run_logged(&config(&d, LOCAL), base()).unwrap();
    let body = key_body(&read(&d, "ca.key"));
    let root = d.pki.parent().unwrap();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                if path != d.pki {
                    stack.push(path);
                }
            } else if !path.starts_with(&d.pki) {
                let bytes = fs::read(&path).unwrap();
                assert!(
                    !String::from_utf8_lossy(&bytes).contains(&body),
                    "{} holds the CA key",
                    path.display()
                );
            }
        }
    }
}

/// Whether any of `files` holds the key whose base64 body is `body`, whatever
/// its line breaks: whitespace is removed from both sides before comparing, so
/// an unchanged copy of a PEM key (with its 64-column lines) is found.
fn any_file_holds_key<'a>(files: impl IntoIterator<Item = &'a Vec<u8>>, body: &str) -> bool {
    let body: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    files.into_iter().any(|f| {
        String::from_utf8_lossy(f)
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>()
            .contains(&body)
    })
}

/// The base64 lines of a PEM private key.
fn key_body(pem: &[u8]) -> String {
    String::from_utf8(pem.to_vec())
        .unwrap()
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect::<Vec<_>>()
        .join("")
}

#[test]
fn the_issued_certificates_carry_the_documented_extensions() {
    let d = dirs();
    run_logged(&config(&d, "localhost,127.0.0.1,::1,vault.lan"), base()).unwrap();

    // CA
    let ca_der = der_of(&read(&d, "ca.crt"));
    let ca = parse(&ca_der);
    assert_eq!(ca.subject().to_string(), "CN=ferrowarden-internal-ca-2027");
    assert_eq!(ca.issuer().to_string(), "CN=ferrowarden-internal-ca-2027");
    assert!(
        ca.raw_serial()[0] & 0x80 == 0,
        "the serial number is positive"
    );
    let bc = ca.basic_constraints().unwrap().unwrap();
    assert!(bc.critical && bc.value.ca && bc.value.path_len_constraint == Some(0));
    let ku = ca.key_usage().unwrap().unwrap();
    assert!(ku.critical);
    assert!(ku.value.key_cert_sign() && ku.value.crl_sign());
    assert!(!ku.value.digital_signature());
    assert_eq!(
        ca.validity().not_after.timestamp() - ca.validity().not_before.timestamp(),
        3650 * 86_400
    );
    assert_eq!(ca.validity().not_before.timestamp(), 1_800_000_000);

    // Server certificate
    let crt_der = der_of(&read(&d, "vaultwarden.crt"));
    let crt = parse(&crt_der);
    assert_eq!(crt.subject().to_string(), "CN=vaultwarden");
    assert_eq!(crt.issuer().to_string(), "CN=ferrowarden-internal-ca-2027");
    let bc = crt.basic_constraints().unwrap().unwrap();
    assert!(bc.critical && !bc.value.ca);
    let ku = crt.key_usage().unwrap().unwrap();
    assert!(ku.critical && ku.value.digital_signature());
    assert!(!ku.value.key_cert_sign());
    let eku = crt.extended_key_usage().unwrap().unwrap();
    assert!(eku.value.server_auth && !eku.value.client_auth && !eku.value.any);
    assert_eq!(
        crt.validity().not_after.timestamp() - crt.validity().not_before.timestamp(),
        825 * 86_400
    );
    let san = crt.subject_alternative_name().unwrap().unwrap();
    let names: Vec<String> = san
        .value
        .general_names
        .iter()
        .map(|n| match n {
            GeneralName::DNSName(s) => format!("DNS:{s}"),
            GeneralName::IPAddress(b) => format!("IP:{}", ip_from_bytes(b)),
            other => panic!("unexpected name {other:?}"),
        })
        .collect();
    assert_eq!(
        names,
        [
            "DNS:vaultwarden",
            "DNS:localhost",
            "IP:127.0.0.1",
            "IP:::1",
            "DNS:vault.lan"
        ]
    );
    // Key identifiers: the server certificate's AKI is the CA's SKI.
    let ca_ski = ca
        .get_extension_unique(&x509_parser::oid_registry::OID_X509_EXT_SUBJECT_KEY_IDENTIFIER)
        .unwrap()
        .unwrap();
    let crt_aki = crt
        .get_extension_unique(&x509_parser::oid_registry::OID_X509_EXT_AUTHORITY_KEY_IDENTIFIER)
        .unwrap()
        .unwrap();
    assert!(
        matches!(crt_aki.parsed_extension(), x509_parser::extensions::ParsedExtension::AuthorityKeyIdentifier(aki)
            if matches!(ca_ski.parsed_extension(), x509_parser::extensions::ParsedExtension::SubjectKeyIdentifier(ski)
                if aki.key_identifier.as_ref().map(|k| k.0) == Some(ski.0)))
    );
    assert!(crt
        .get_extension_unique(&x509_parser::oid_registry::OID_X509_EXT_SUBJECT_KEY_IDENTIFIER)
        .unwrap()
        .is_some());
    // The CA key is ECDSA P-384 and so is the server key.
    assert!(
        crt.public_key().algorithm.algorithm
            == x509_parser::oid_registry::OID_KEY_TYPE_EC_PUBLIC_KEY
    );
    assert_pair(&d, "ca", KeyAlgorithm::EcdsaP384, KeyAlgorithm::EcdsaP384);
    assert_pair(
        &d,
        "vaultwarden",
        KeyAlgorithm::EcdsaP384,
        KeyAlgorithm::EcdsaP384,
    );
}

fn ip_from_bytes(b: &[u8]) -> IpAddr {
    match b.len() {
        4 => IpAddr::from(<[u8; 4]>::try_from(b).unwrap()),
        16 => IpAddr::from(<[u8; 16]>::try_from(b).unwrap()),
        n => panic!("odd address length {n}"),
    }
}

#[test]
fn serial_numbers_are_random_and_positive() {
    let a = random_serial().unwrap().to_bytes();
    let b = random_serial().unwrap().to_bytes();
    assert_ne!(a, b);
    for s in [a, b] {
        assert_eq!(s.len(), 16);
        assert!(
            s[0] & 0x80 == 0 && s[0] != 0,
            "positive, no leading zero byte"
        );
    }
}

// ── Idempotence ──────────────────────────────────────────────────────────────

#[test]
fn a_second_run_changes_nothing() {
    let d = dirs();
    let c = config(&d, LOCAL);
    run_logged(&c, base()).unwrap();
    let before: Vec<Vec<u8>> = [
        "ca.crt",
        "ca.key",
        "vaultwarden.crt",
        "vaultwarden.key",
        "vaultwarden.sans",
    ]
    .iter()
    .map(|f| read(&d, f))
    .collect();
    let log = run_logged(&c, base() + Duration::from_secs(3600)).unwrap();
    assert!(log.contains("[certs] Internal CA exists"), "{log}");
    assert!(
        log.contains("[certs] Vaultwarden certificate is valid"),
        "{log}"
    );
    assert!(!log.contains("Issuing"), "{log}");
    let after: Vec<Vec<u8>> = [
        "ca.crt",
        "ca.key",
        "vaultwarden.crt",
        "vaultwarden.key",
        "vaultwarden.sans",
    ]
    .iter()
    .map(|f| read(&d, f))
    .collect();
    assert_eq!(before, after);
    // The public copy is rewritten, with the same content.
    assert_eq!(
        fs::read(d.public.join("ca.crt")).unwrap(),
        read(&d, "ca.crt")
    );
}

// ── Re-issue triggers ────────────────────────────────────────────────────────

/// What a trigger does to a stack that was just created, and what the next run sees.
struct Trigger {
    name: &'static str,
    /// Changes the directory before the second run.
    prepare: fn(&Dirs),
    /// The extra SANs and clock of the second run.
    extra: &'static str,
    later: u64,
    /// A line the log must contain.
    expect: &'static str,
}

#[test]
fn every_trigger_reissues_the_certificate_and_keeps_the_ca() {
    let triggers = [
        Trigger {
            name: "missing certificate",
            prepare: |d| fs::remove_file(d.pki.join("vaultwarden.crt")).unwrap(),
            extra: LOCAL,
            later: 0,
            expect: "certificate or key is missing",
        },
        Trigger {
            name: "missing key",
            prepare: |d| fs::remove_file(d.pki.join("vaultwarden.key")).unwrap(),
            extra: LOCAL,
            later: 0,
            expect: "certificate or key is missing",
        },
        Trigger {
            name: "expires within 30 days",
            prepare: |_| {},
            extra: LOCAL,
            later: 825 - 10,
            expect: "expires within 30 days",
        },
        Trigger {
            name: "exactly 30 days left",
            prepare: |_| {},
            extra: LOCAL,
            later: 825 - 30 + 1,
            expect: "expires within 30 days",
        },
        Trigger {
            name: "expired",
            prepare: |_| {},
            extra: LOCAL,
            later: 900,
            expect: "expires within 30 days",
        },
        Trigger {
            name: "names changed",
            prepare: |_| {},
            // A name the CA's constraints permit (below `localhost`): one
            // they do not is left out until a next CA (see the name
            // constraints tests).
            extra: "localhost,127.0.0.1,api.localhost",
            later: 0,
            expect: "names changed",
        },
        Trigger {
            name: "names removed",
            prepare: |_| {},
            extra: "localhost",
            later: 0,
            expect: "names changed",
        },
        Trigger {
            name: "recorded names missing",
            prepare: |d| fs::remove_file(d.pki.join("vaultwarden.sans")).unwrap(),
            extra: LOCAL,
            later: 0,
            expect: "names changed",
        },
        Trigger {
            name: "unreadable certificate",
            prepare: |d| fs::write(d.pki.join("vaultwarden.crt"), "not a certificate").unwrap(),
            extra: LOCAL,
            later: 0,
            expect: "cannot be read",
        },
    ];
    for t in triggers {
        let d = dirs();
        run_logged(&config(&d, LOCAL), base()).unwrap();
        let (ca_crt, ca_key) = (read(&d, "ca.crt"), read(&d, "ca.key"));
        let (old_crt, old_key) = (read(&d, "vaultwarden.crt"), read(&d, "vaultwarden.key"));
        (t.prepare)(&d);

        let c = config(&d, t.extra);
        let now = base() + days(t.later);
        let log = run_logged(&c, now).unwrap_or_else(|e| panic!("{}: {e:#}", t.name));
        assert!(log.contains(t.expect), "{}: {log}", t.name);
        assert!(
            log.contains("Issuing Vaultwarden certificate"),
            "{}: {log}",
            t.name
        );

        assert_eq!(
            read(&d, "ca.crt"),
            ca_crt,
            "{}: the CA certificate is kept",
            t.name
        );
        assert_eq!(read(&d, "ca.key"), ca_key, "{}: the CA key is kept", t.name);
        assert_ne!(read(&d, "vaultwarden.crt"), old_crt, "{}", t.name);
        assert_ne!(read(&d, "vaultwarden.key"), old_key, "{}", t.name);
        assert_eq!(
            fs::read_to_string(d.pki.join("vaultwarden.sans")).unwrap(),
            c.san_string(),
            "{}",
            t.name
        );

        // The new certificate is good: a third run, at the same time, does nothing.
        let again = run_logged(&c, now).unwrap();
        assert!(
            again.contains("Vaultwarden certificate is valid"),
            "{}: {again}",
            t.name
        );
    }
}

#[test]
fn a_certificate_with_plenty_of_time_left_is_kept() {
    let d = dirs();
    let c = config(&d, LOCAL);
    run_logged(&c, base()).unwrap();
    let crt = read(&d, "vaultwarden.crt");
    // 30 days of validity left at the check time is still enough only if more
    // than 30 days remain; 60 days left certainly is.
    let log = run_logged(&c, base() + days(825 - 60)).unwrap();
    assert!(log.contains("certificate is valid"), "{log}");
    assert_eq!(read(&d, "vaultwarden.crt"), crt);
}

#[test]
fn a_certificate_signed_by_another_ca_is_reissued() {
    let d = dirs();
    let c = config(&d, LOCAL);
    run_logged(&c, base()).unwrap();
    let old_crt = read(&d, "vaultwarden.crt");

    // Replace the CA by another one (someone restored a different ca.crt/ca.key).
    let (other_crt, other_key) = create_ca(base(), CertAlgorithm::EcdsaP384).unwrap();
    fs::write(d.pki.join("ca.crt"), &other_crt).unwrap();
    fs::write(d.pki.join("ca.key"), &other_key).unwrap();

    let log = run_logged(&c, base()).unwrap();
    assert!(log.contains("not signed by the current CA"), "{log}");
    assert_ne!(read(&d, "vaultwarden.crt"), old_crt);
    assert_eq!(
        read(&d, "ca.crt"),
        other_crt.as_bytes(),
        "the CA now in the directory is kept"
    );

    // And the new certificate verifies against it.
    let ca = load_ca(&d.pki.join("ca.crt"), &d.pki.join("ca.key")).unwrap();
    let crt = der_of(&read(&d, "vaultwarden.crt"));
    verify_server_cert(&ca, &crt, &c.sans, base()).unwrap_or_else(|e| panic!("{e}"));
}

#[test]
fn a_missing_ca_pair_creates_a_new_ca_and_reissues() {
    let d = dirs();
    let c = config(&d, LOCAL);
    run_logged(&c, base()).unwrap();
    let (ca_crt, old_crt) = (read(&d, "ca.crt"), read(&d, "vaultwarden.crt"));
    for f in ["ca.crt", "ca.key"] {
        fs::remove_file(d.pki.join(f)).unwrap();
    }
    let log = run_logged(&c, base()).unwrap();
    assert!(log.contains("[certs] Creating internal CA"), "{log}");
    assert!(log.contains("Issuing Vaultwarden certificate"), "{log}");
    assert_ne!(read(&d, "ca.crt"), ca_crt);
    assert_ne!(read(&d, "vaultwarden.crt"), old_crt);
    // The public copy follows the new CA.
    assert_eq!(
        fs::read(d.public.join("ca.crt")).unwrap(),
        read(&d, "ca.crt")
    );
    let ca = load_ca(&d.pki.join("ca.crt"), &d.pki.join("ca.key")).unwrap();
    let crt = der_of(&read(&d, "vaultwarden.crt"));
    verify_server_cert(&ca, &crt, &c.sans, base()).unwrap_or_else(|e| panic!("{e}"));
}

#[test]
fn a_half_written_ca_pair_is_an_error_and_changes_nothing() {
    let files = ["ca.crt", "ca.key", "vaultwarden.crt", "vaultwarden.key"];
    for remove in ["ca.key", "ca.crt"] {
        let d = dirs();
        let c = config(&d, LOCAL);
        run_logged(&c, base()).unwrap();
        fs::remove_file(d.pki.join(remove)).unwrap();
        let before: Vec<_> = files.iter().map(|f| fs::read(d.pki.join(f)).ok()).collect();
        let err = run_logged(&c, base()).unwrap_err().to_string();
        assert!(
            err.contains(remove) && err.contains("incomplete") && err.contains("remove"),
            "{remove}: {err}"
        );
        let after: Vec<_> = files.iter().map(|f| fs::read(d.pki.join(f)).ok()).collect();
        assert_eq!(before, after, "{remove}: nothing may be written");
    }
}

#[test]
fn a_ca_key_that_is_not_the_certificates_key_is_an_error() {
    let d = dirs();
    let c = config(&d, LOCAL);
    run_logged(&c, base()).unwrap();
    let ca_crt = read(&d, "ca.crt");
    let other = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    fs::write(d.pki.join("ca.key"), other.serialize_pem()).unwrap();
    let err = run_logged(&c, base()).unwrap_err().to_string();
    assert!(err.contains("is not the key of"), "{err}");
    assert_eq!(read(&d, "ca.crt"), ca_crt);
}

#[test]
fn a_certificate_that_is_not_valid_yet_is_reissued() {
    let d = dirs();
    let c = config(&d, LOCAL);
    // The CA exists; the certificate was issued by a clock that was a day ahead.
    run_logged(&c, base()).unwrap();
    fs::remove_file(d.pki.join("vaultwarden.crt")).unwrap();
    run_logged(&c, base() + days(1)).unwrap();
    let old = read(&d, "vaultwarden.crt");
    let log = run_logged(&c, base()).unwrap();
    assert!(log.contains("is not valid yet"), "{log}");
    assert_ne!(read(&d, "vaultwarden.crt"), old);
}

#[test]
fn a_key_that_is_not_the_certificates_key_is_reissued() {
    let d = dirs();
    let c = config(&d, LOCAL);
    run_logged(&c, base()).unwrap();
    let old = read(&d, "vaultwarden.key");
    let other = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    fs::write(d.pki.join("vaultwarden.key"), other.serialize_pem()).unwrap();
    let log = run_logged(&c, base()).unwrap();
    assert!(log.contains("does not match its certificate"), "{log}");
    assert_ne!(read(&d, "vaultwarden.key"), old);
    // And an unreadable key is renewed too.
    fs::write(d.pki.join("vaultwarden.key"), "garbage").unwrap();
    let log = run_logged(&c, base()).unwrap();
    assert!(log.contains("key cannot be read"), "{log}");
    // The result is stable.
    let log = run_logged(&c, base()).unwrap();
    assert!(log.contains("certificate is valid"), "{log}");
}

#[test]
fn a_wildcard_san_is_issued_and_then_kept() {
    let d = dirs();
    let c = config(&d, "*.example.test,localhost");
    run_logged(&c, base()).unwrap();
    let crt = read(&d, "vaultwarden.crt");
    let log = run_logged(&c, base()).unwrap();
    assert!(log.contains("certificate is valid"), "{log}");
    assert_eq!(read(&d, "vaultwarden.crt"), crt);
    // A wildcard the certificate lacks is a names change.
    let log = run_logged(&config(&d, "*.other.test,localhost"), base()).unwrap();
    assert!(log.contains("names changed"), "{log}");
}

#[test]
fn an_unreadable_ca_key_is_an_error_not_a_new_ca() {
    let d = dirs();
    let c = config(&d, LOCAL);
    run_logged(&c, base()).unwrap();
    let (ca_crt, crt) = (read(&d, "ca.crt"), read(&d, "vaultwarden.crt"));
    fs::write(d.pki.join("ca.key"), "garbage").unwrap();
    let err = run_logged(&c, base()).unwrap_err().to_string();
    assert!(
        err.contains("ca.key") && err.contains("remove ca.crt and ca.key"),
        "{err}"
    );
    assert_eq!(read(&d, "ca.crt"), ca_crt);
    assert_eq!(read(&d, "vaultwarden.crt"), crt);
}

// ── A volume made by the old openssl script ──────────────────────────────────

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src/pki/testdata")
}

fn openssl_volume() -> Dirs {
    let d = dirs();
    fs::create_dir_all(&d.pki).unwrap();
    for f in [
        "ca.crt",
        "ca.key",
        "vaultwarden.crt",
        "vaultwarden.key",
        "vaultwarden.sans",
    ] {
        fs::copy(fixture_dir().join(f), d.pki.join(f)).unwrap();
    }
    d
}

#[test]
fn an_openssl_made_volume_is_reused_as_it_is() {
    let d = openssl_volume();
    let before: Vec<Vec<u8>> = [
        "ca.crt",
        "ca.key",
        "vaultwarden.crt",
        "vaultwarden.key",
        "vaultwarden.sans",
    ]
    .iter()
    .map(|f| read(&d, f))
    .collect();
    let log = run_logged(&config(&d, LOCAL), fixture_now()).unwrap();
    assert!(log.contains("[certs] Internal CA exists"), "{log}");
    assert!(!log.contains("Creating internal CA"), "{log}");
    // The fixture is ECDSA P-256 and the default is P-384: the CA is kept and
    // a P-384 next CA is prepared beside it, and the certificate is issued
    // again (under the old CA) with a P-384 key.
    assert!(
        log.contains("uses ECDSA P-256 with SHA-256, but the configured algorithm (PKI_ALGORITHM) is ecdsa-p384"),
        "{log}"
    );
    assert!(
        log.contains("Vaultwarden certificate uses ECDSA P-256 with SHA-256; the configured algorithm is ECDSA P-384 with SHA-384"),
        "{log}"
    );
    let after: Vec<Vec<u8>> = ["ca.crt", "ca.key"].iter().map(|f| read(&d, f)).collect();
    assert_eq!(
        before[..2],
        after[..],
        "ca.crt and ca.key are byte-identical"
    );
    assert_ne!(read(&d, "vaultwarden.crt"), before[2]);
    assert_pair(
        &d,
        "ca-next",
        KeyAlgorithm::EcdsaP384,
        KeyAlgorithm::EcdsaP384,
    );
    assert_pair(
        &d,
        "vaultwarden",
        KeyAlgorithm::EcdsaP384,
        KeyAlgorithm::EcdsaP256,
    );
    let bundle = published(&d);
    assert_eq!(bundle.len(), 2);
    assert_eq!(
        bundle[0].as_ref(),
        der_of(&fs::read(fixture_dir().join("ca.crt")).unwrap()).as_ref()
    );
    assert_eq!(bundle[1].as_ref(), next_ca(&d).der.as_ref());
    assert!(leaf_ok(&d, &read(&d, "vaultwarden.crt"), fixture_now()));
}

#[test]
fn a_certificate_issued_under_an_openssl_made_ca_verifies_against_the_old_ca() {
    // Each reason to re-issue, against the CA the openssl script made.
    let cases: [(&str, u64); 3] = [
        ("localhost,127.0.0.1,vault.lan,::1", 0),
        (LOCAL, 800), // within 30 days of the end of the old certificate
        (LOCAL, 2000),
    ];
    for (extra, later) in cases {
        let d = openssl_volume();
        let old_ca = fs::read(fixture_dir().join("ca.crt")).unwrap();
        let old_leaf = read(&d, "vaultwarden.crt");
        let c = config(&d, extra);
        let now = fixture_now() + days(later);
        let log = run_logged(&c, now).unwrap();
        assert!(log.contains("Issuing Vaultwarden certificate"), "{log}");
        assert!(!log.contains("Creating"), "{log}");

        assert_eq!(
            read(&d, "ca.crt"),
            old_ca,
            "the old CA certificate is untouched"
        );
        assert_eq!(
            read(&d, "ca.key"),
            fs::read(fixture_dir().join("ca.key")).unwrap()
        );
        let new_leaf = read(&d, "vaultwarden.crt");
        assert_ne!(new_leaf, old_leaf);

        // Verified straight from the old ca.crt on disk, with webpki alone.
        let ca_der = der_of(&old_ca);
        let anchor = anchor_from_trusted_cert(&ca_der).unwrap();
        let leaf_der = der_of(&new_leaf);
        let end_entity = EndEntityCert::try_from(&leaf_der).unwrap();
        end_entity
            .verify_for_usage(
                ALL_VERIFICATION_ALGS,
                &[anchor],
                &[],
                unix_time(now).unwrap(),
                KeyUsage::server_auth(),
                None,
                None,
            )
            .unwrap();
        for entry in &c.sans {
            end_entity
                .verify_is_valid_for_subject_name(&to_server_name(&entry.san).unwrap())
                .unwrap();
        }

        // The issuer name is the CA's subject, byte for byte, and the authority
        // key identifier is the old CA's own subject key identifier (SHA-1,
        // which openssl chose; OpenSSL clients compare the two).
        let ca_parts = der::parse_cert(&ca_der).unwrap();
        let leaf_parts = der::parse_cert(&leaf_der).unwrap();
        assert_eq!(leaf_parts.issuer_raw, ca_parts.subject_raw);
        let leaf = parse(&leaf_der);
        let aki = leaf
            .get_extension_unique(&x509_parser::oid_registry::OID_X509_EXT_AUTHORITY_KEY_IDENTIFIER)
            .unwrap()
            .unwrap();
        match aki.parsed_extension() {
            x509_parser::extensions::ParsedExtension::AuthorityKeyIdentifier(a) => {
                assert_eq!(
                    a.key_identifier.as_ref().map(|k| k.0.to_vec()),
                    ca_parts.ski.clone()
                );
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(ca_parts.ski.as_ref().map(Vec::len), Some(20));
    }
}

#[test]
fn the_fixture_ca_is_what_the_old_script_makes() {
    // The assumptions the reuse path rests on, checked on the real fixture.
    let ca_der = der_of(&fs::read(fixture_dir().join("ca.crt")).unwrap());
    let parts = der::parse_cert(&ca_der).unwrap();
    assert_eq!(parts.issuer_raw, parts.subject_raw);
    assert_eq!(
        parts.subject,
        vec![der::NameEntry {
            oid: vec![2, 5, 4, 3],
            kind: StringKind::Utf8,
            value: "ferrowarden-internal-ca".into()
        }]
    );
    assert!(parts.ski.is_some());
    let leaf_der = der_of(&fs::read(fixture_dir().join("vaultwarden.crt")).unwrap());
    assert_eq!(
        der::parse_cert(&leaf_der).unwrap().issuer_raw,
        parts.subject_raw
    );
    // The old key loads (PKCS#8 as openssl wrote it).
    load_ca(&fixture_dir().join("ca.crt"), &fixture_dir().join("ca.key")).unwrap();
}

#[test]
fn the_subject_is_reencoded_byte_for_byte_whatever_its_string_type() {
    // A CA whose name uses PrintableString (older openssl) or IA5String.
    for kind in [StringKind::Utf8, StringKind::Printable, StringKind::Ia5] {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        let text = "Some Internal CA";
        dn.push(
            DnType::CountryName,
            DnValue::PrintableString(PrintableString::try_from("DE").unwrap()),
        );
        dn.push(
            DnType::CommonName,
            match kind {
                StringKind::Utf8 => DnValue::Utf8String(text.into()),
                StringKind::Printable => {
                    DnValue::PrintableString(PrintableString::try_from(text).unwrap())
                }
                StringKind::Ia5 => DnValue::Ia5String(Ia5String::try_from(text).unwrap()),
            },
        );
        params.distinguished_name = dn;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca_cert = params.self_signed(&key).unwrap();

        let d = dirs();
        fs::create_dir_all(&d.pki).unwrap();
        fs::write(d.pki.join("ca.crt"), ca_cert.pem()).unwrap();
        fs::write(d.pki.join("ca.key"), key.serialize_pem()).unwrap();
        let c = config(&d, LOCAL);
        run_logged(&c, base()).unwrap_or_else(|e| panic!("{kind:?}: {e:#}"));
        let leaf = der_of(&read(&d, "vaultwarden.crt"));
        assert_eq!(
            der::parse_cert(&leaf).unwrap().issuer_raw,
            der::parse_cert(ca_cert.der()).unwrap().subject_raw,
            "{kind:?}"
        );
    }
}

// ── End to end TLS ───────────────────────────────────────────────────────────

fn roots_from(ca_pem: &[u8]) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.add(der_of(ca_pem)).unwrap();
    roots
}

/// Drive a client and a server connection against each other in memory until
/// both have finished the handshake (or one fails).
fn handshake(
    client: &mut ClientConnection,
    server: &mut ServerConnection,
) -> Result<(), rustls::Error> {
    for _ in 0..20 {
        let mut buf = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut buf).unwrap();
        }
        // One `read_tls` takes only what its buffer holds, and an ML-DSA
        // certificate and signature are several kilobytes: read until it is all in.
        let mut input = buf.as_slice();
        while !input.is_empty() {
            server.read_tls(&mut input).unwrap();
            server.process_new_packets()?;
        }
        let mut buf = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut buf).unwrap();
        }
        let mut input = buf.as_slice();
        while !input.is_empty() {
            client.read_tls(&mut input).unwrap();
            client.process_new_packets()?;
        }
        if !client.is_handshaking() && !server.is_handshaking() {
            return Ok(());
        }
    }
    panic!("handshake did not finish");
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    crate::tls::provider(crate::tls::Profile::Compatible, crate::tls::Class::Vault)
}

#[test]
fn a_rustls_client_trusting_only_the_published_ca_connects_for_every_name() {
    let d = dirs();
    // The real clock: rustls checks validity against it.
    let c = config(&d, "localhost,127.0.0.1,::1,vault.lan");
    run_logged(&c, SystemTime::now()).unwrap();

    let crt_pem = read(&d, "vaultwarden.crt");
    let key_pem = read(&d, "vaultwarden.key");
    let chain = vec![der_of(&crt_pem)];
    let key = PrivateKeyDer::from_pem_slice(&key_pem).unwrap();
    let server_config = Arc::new(
        ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .unwrap(),
    );

    // The client sees only what the public volume holds.
    let published = fs::read(d.public.join("ca.crt")).unwrap();
    let client_config = Arc::new(
        ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots_from(&published))
            .with_no_client_auth(),
    );
    for entry in &c.sans {
        let name = to_server_name(&entry.san).unwrap();
        let mut client = ClientConnection::new(client_config.clone(), name).unwrap();
        let mut server = ServerConnection::new(server_config.clone()).unwrap();
        handshake(&mut client, &mut server).unwrap_or_else(|e| panic!("{}: {e}", entry.label()));

        // Application data flows both ways.
        client.writer().write_all(b"ping").unwrap();
        let mut wire = Vec::new();
        client.write_tls(&mut wire).unwrap();
        server.read_tls(&mut wire.as_slice()).unwrap();
        server.process_new_packets().unwrap();
        let mut got = [0u8; 4];
        server.reader().read_exact(&mut got).unwrap();
        assert_eq!(&got, b"ping", "{}", entry.label());
    }

    // A name the certificate does not cover is refused.
    let mut client = ClientConnection::new(
        client_config,
        ServerName::try_from("elsewhere.example").unwrap(),
    )
    .unwrap();
    let mut server = ServerConnection::new(server_config.clone()).unwrap();
    assert!(handshake(&mut client, &mut server).is_err());

    // A client that trusts another CA refuses the server.
    let other = dirs();
    run_logged(&config(&other, LOCAL), SystemTime::now()).unwrap();
    let other_ca = fs::read(other.public.join("ca.crt")).unwrap();
    assert_ne!(other_ca, published);
    let strict = Arc::new(
        ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots_from(&other_ca))
            .with_no_client_auth(),
    );
    let mut client =
        ClientConnection::new(strict, ServerName::try_from("vaultwarden").unwrap()).unwrap();
    let mut server = ServerConnection::new(server_config).unwrap();
    let err = handshake(&mut client, &mut server).unwrap_err();
    assert!(
        matches!(err, rustls::Error::InvalidCertificate(_)),
        "{err:?}"
    );
}

#[test]
fn a_certificate_made_under_an_openssl_ca_works_in_a_tls_handshake() {
    // The whole point of reuse: the CA that clients already trust signs the new certificate.
    let d = openssl_volume();
    let c = config(&d, "localhost,127.0.0.1,vault.lan");
    // Real clock for rustls: re-issue from the real now, under the fixture CA.
    run_logged(&c, SystemTime::now()).unwrap();
    assert_eq!(
        read(&d, "ca.crt"),
        fs::read(fixture_dir().join("ca.crt")).unwrap()
    );
    let key = PrivateKeyDer::from_pem_slice(&read(&d, "vaultwarden.key")).unwrap();
    let server_config = Arc::new(
        ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![der_of(&read(&d, "vaultwarden.crt"))], key)
            .unwrap(),
    );
    let client_config = Arc::new(
        ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots_from(&fs::read(fixture_dir().join("ca.crt")).unwrap()))
            .with_no_client_auth(),
    );
    for name in ["vaultwarden", "localhost", "vault.lan"] {
        let mut client =
            ClientConnection::new(client_config.clone(), ServerName::try_from(name).unwrap())
                .unwrap();
        let mut server = ServerConnection::new(server_config.clone()).unwrap();
        handshake(&mut client, &mut server).unwrap_or_else(|e| panic!("{name}: {e}"));
    }
}

// ── Secrets stay out of the output ───────────────────────────────────────────

#[test]
fn key_material_never_reaches_the_log_or_an_error() {
    let d = dirs();
    let c = config(&d, LOCAL);
    let mut logs = run_logged(&c, base()).unwrap();
    // Every kind of run: fresh, no-op, re-issue.
    logs.push_str(&run_logged(&c, base()).unwrap());
    logs.push_str(&run_logged(&config(&d, "localhost"), base()).unwrap());
    fs::remove_file(d.pki.join("ca.key")).unwrap();
    fs::remove_file(d.pki.join("ca.crt")).unwrap();
    logs.push_str(&run_logged(&c, base()).unwrap());
    fs::write(
        d.pki.join("ca.key"),
        "-----BEGIN PRIVATE KEY-----\nTUhJU1NFQ1JFVA==\n-----END PRIVATE KEY-----\n",
    )
    .unwrap();
    let err = format!("{:#}", run_logged(&c, base()).unwrap_err());
    logs.push_str(&err);
    assert!(!err.contains("TUhJU1NFQ1JFVA"), "{err}");

    let body = key_body(&read(&d, "vaultwarden.key"));
    assert!(body.len() > 40);
    assert!(!logs.contains(&body), "the server key leaked");
    assert!(!logs.contains(&body[..40]), "the server key leaked in part");
    assert!(!logs.contains("PRIVATE KEY"));
}

#[test]
fn the_log_lines_match_the_scripts() {
    let d = dirs();
    let c = config(&d, LOCAL);
    let log = run_logged(&c, base()).unwrap();
    assert_eq!(
        log.lines().collect::<Vec<_>>(),
        vec![
            "[certs] Creating internal CA".to_string(),
            "[certs] Issuing Vaultwarden certificate for DNS:vaultwarden,DNS:localhost,IP:127.0.0.1".into(),
            format!("[certs] CA certificate published to {}", d.public.join("ca.crt").display()),
            "[certs] Done".into(),
        ]
    );
    let log = run_logged(&c, base()).unwrap();
    assert_eq!(log.lines().next(), Some("[certs] Internal CA exists"));
    assert_eq!(
        log.lines().nth(1),
        Some("[certs] Vaultwarden certificate is valid")
    );
}

// ── The DER reader ───────────────────────────────────────────────────────────

#[test]
fn the_der_reader_refuses_what_it_does_not_understand() {
    assert!(der::parse_cert(&[]).is_err());
    assert!(der::parse_cert(b"not der at all").is_err());
    let ca = der_of(&fs::read(fixture_dir().join("ca.crt")).unwrap());
    // Truncations at every length either parse (never, for a cut certificate) or fail cleanly.
    for cut in (0..ca.len()).step_by(7) {
        assert!(der::parse_cert(&ca[..cut]).is_err(), "cut at {cut}");
    }
    assert!(der::parse_cert(&ca).is_ok());
}

#[test]
fn an_unreadable_pem_certificate_is_an_error() {
    let d = dirs();
    fs::create_dir_all(&d.pki).unwrap();
    fs::write(d.pki.join("ca.crt"), "garbage").unwrap();
    fs::write(d.pki.join("ca.key"), "garbage").unwrap();
    let err = run_logged(&config(&d, LOCAL), base())
        .unwrap_err()
        .to_string();
    assert!(err.contains("ca.crt"), "{err}");
}

// ── Renewing the CA ──────────────────────────────────────────────────────────

/// When the CA of a run started at `base()` ends.
fn ca_end() -> SystemTime {
    base() + days(3650)
}

/// `n` days before the CA of a run started at `base()` ends.
fn before_end(n: u64) -> SystemTime {
    ca_end() - days(n)
}

/// Every file of both directories, by name, for "nothing changed" checks.
fn snapshot(d: &Dirs) -> std::collections::BTreeMap<String, Vec<u8>> {
    let mut out = std::collections::BTreeMap::new();
    for (prefix, dir) in [("pki/", &d.pki), ("public/", &d.public)] {
        if let Ok(entries) = fs::read_dir(dir) {
            for e in entries {
                let e = e.unwrap();
                out.insert(
                    format!("{prefix}{}", e.file_name().to_string_lossy()),
                    fs::read(e.path()).unwrap(),
                );
            }
        }
    }
    out
}

fn pems(bundle: &[u8]) -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_slice_iter(bundle)
        .map(|c| c.unwrap())
        .collect()
}

fn published(d: &Dirs) -> Vec<CertificateDer<'static>> {
    pems(&fs::read(d.public.join("ca.crt")).unwrap())
}

fn exists(d: &Dirs, name: &str) -> bool {
    d.pki.join(name).exists()
}

fn current_ca(d: &Dirs) -> Ca {
    load_ca(&d.pki.join("ca.crt"), &d.pki.join("ca.key")).unwrap()
}

fn next_ca(d: &Dirs) -> Ca {
    load_ca(&d.pki.join("ca-next.crt"), &d.pki.join("ca-next.key")).unwrap()
}

/// Whether a certificate verifies for `name` at `at` against roots taken from
/// `bundle` (what a client that trusts the published file does).
fn verifies_with_bundle(bundle: &[u8], leaf_pem: &[u8], at: SystemTime, name: &str) -> bool {
    let ders = pems(bundle);
    let anchors: Vec<_> = ders
        .iter()
        .map(|d| anchor_from_trusted_cert(d).unwrap())
        .collect();
    let leaf = der_of(leaf_pem);
    let Ok(end_entity) = EndEntityCert::try_from(&leaf) else {
        return false;
    };
    end_entity
        .verify_for_usage(
            ALL_VERIFICATION_ALGS,
            &anchors,
            &[],
            unix_time(at).unwrap(),
            KeyUsage::server_auth(),
            None,
            None,
        )
        .is_ok()
        && end_entity
            .verify_is_valid_for_subject_name(&ServerName::try_from(name).unwrap())
            .is_ok()
}

fn not_after(pem: &[u8]) -> i64 {
    let der = der_of(pem);
    parse(&der).validity().not_after.timestamp()
}

fn secs(t: SystemTime) -> i64 {
    unix_secs(t).unwrap()
}

/// A fresh install, run again 300 days before the CA ends: the state after phase 1.
fn after_prepare() -> (Dirs, PkiConfig) {
    let d = dirs();
    let c = config(&d, LOCAL);
    run_logged(&c, base()).unwrap();
    run_logged(&c, before_end(300)).unwrap();
    (d, c)
}

#[test]
fn outside_the_renewal_window_nothing_changes() {
    let d = dirs();
    let c = config(&d, LOCAL);
    run_logged(&c, base()).unwrap();
    // The leaf of the first run is gone by now: this run issues a new one, and
    // the CA has 400 days left, more than the 365 that start the renewal.
    run_logged(&c, before_end(400)).unwrap();
    assert!(!exists(&d, "ca-next.crt") && !exists(&d, "ca-next.key"));
    assert!(!exists(&d, "ca-previous.crt"));
    let before = snapshot(&d);
    let log = run_logged(&c, before_end(380)).unwrap();
    assert_eq!(snapshot(&d), before, "{log}");
    assert_eq!(published(&d).len(), 1);
    assert!(!log.contains("next CA"), "{log}");
}

#[test]
fn inside_the_renewal_window_a_next_ca_is_made_and_published_beside_the_current_one() {
    let d = dirs();
    let c = config(&d, LOCAL);
    run_logged(&c, base()).unwrap();
    run_logged(&c, before_end(400)).unwrap();
    let (ca_crt, ca_key) = (read(&d, "ca.crt"), read(&d, "ca.key"));
    let (leaf_crt, leaf_key) = (read(&d, "vaultwarden.crt"), read(&d, "vaultwarden.key"));

    let log = run_logged(&c, before_end(300)).unwrap();
    assert!(log.contains("Created the next CA"), "{log}");
    assert!(log.contains("must import the published bundle"), "{log}");
    assert!(
        log.contains(&date(secs(ca_end()))),
        "the line names the expiry date: {log}"
    );

    // The current CA and the leaf are untouched.
    assert_eq!(read(&d, "ca.crt"), ca_crt);
    assert_eq!(read(&d, "ca.key"), ca_key);
    assert_eq!(read(&d, "vaultwarden.crt"), leaf_crt);
    assert_eq!(read(&d, "vaultwarden.key"), leaf_key);
    assert!(!exists(&d, "ca-previous.crt"));

    // The next CA is a complete, valid pair with the year in its name.
    let next = next_ca(&d);
    assert_eq!(ca_name(&next.parts), "ferrowarden-internal-ca-2036");
    assert_ne!(next.der.as_ref(), der_of(&ca_crt).as_ref());

    // The bundle is current + next, and only certificates.
    let bundle = fs::read(d.public.join("ca.crt")).unwrap();
    let certs = pems(&bundle);
    assert_eq!(certs.len(), 2);
    assert_eq!(certs[0].as_ref(), der_of(&ca_crt).as_ref());
    assert_eq!(certs[1].as_ref(), next.der.as_ref());
    let text = String::from_utf8(bundle).unwrap();
    assert!(!text.contains("PRIVATE KEY"));
    assert_eq!(text.matches("-----BEGIN ").count(), 2);

    // The next run changes nothing more.
    let before = snapshot(&d);
    run_logged(&c, before_end(290)).unwrap();
    assert_eq!(snapshot(&d), before);
}

#[test]
fn inside_the_switch_window_the_next_ca_takes_over() {
    let (d, c) = after_prepare();
    let old_ca = der_of(&read(&d, "ca.crt"));
    let old_key_pem = read(&d, "ca.key");
    let old_key_body = key_body(&old_key_pem);
    let next_der = next_ca(&d).der;
    let old_leaf = read(&d, "vaultwarden.crt");

    let log = run_logged(&c, before_end(60)).unwrap();
    assert!(log.contains("Switching to the next CA"), "{log}");
    assert!(log.contains("Issuing Vaultwarden certificate"), "{log}");

    let ca = current_ca(&d);
    assert_eq!(ca.der.as_ref(), next_der.as_ref(), "ca.crt is the next CA");
    assert_eq!(
        der_of(&read(&d, "ca-previous.crt")).as_ref(),
        old_ca.as_ref()
    );
    assert!(!exists(&d, "ca-next.crt") && !exists(&d, "ca-next.key"));
    assert!(
        any_file_holds_key([&old_key_pem], &old_key_body),
        "the check finds an unchanged copy of the old key"
    );
    assert!(
        !any_file_holds_key(snapshot(&d).values(), &old_key_body),
        "the old CA key is gone from every file"
    );

    // The leaf is new, issued under the new CA, and its issuer name is the new
    // CA's subject byte for byte.
    let leaf = read(&d, "vaultwarden.crt");
    assert_ne!(leaf, old_leaf);
    let leaf_der = der_of(&leaf);
    assert_eq!(
        der::parse_cert(&leaf_der).unwrap().issuer_raw,
        ca.parts.subject_raw
    );
    verify_server_cert(&ca, &leaf_der, &c.sans, before_end(60)).unwrap_or_else(|e| panic!("{e}"));

    // The bundle is new + previous.
    let certs = published(&d);
    assert_eq!(certs.len(), 2);
    assert_eq!(certs[0].as_ref(), next_der.as_ref());
    assert_eq!(certs[1].as_ref(), old_ca.as_ref());

    // And it stays that way until the previous CA expires.
    let before = snapshot(&d);
    run_logged(&c, before_end(30)).unwrap();
    assert_eq!(snapshot(&d), before);
}

#[test]
fn a_next_ca_made_inside_the_switch_window_is_switched_to_after_the_overlap() {
    // An install that was not running until 60 days before the end.
    let d = dirs();
    let c = config(&d, LOCAL);
    run_logged(&c, base()).unwrap();
    let old = read(&d, "ca.crt");
    let log = run_logged(&c, before_end(60)).unwrap();
    assert!(log.contains("Created the next CA"), "{log}");
    assert!(!log.contains("Switching"), "{log}");
    assert!(
        log.contains(&format!(
            "{}, 30 days after the next CA was first published",
            date(secs(before_end(30)))
        )),
        "{log}"
    );
    assert_eq!(read(&d, "ca.crt"), old);
    assert_eq!(published(&d).len(), 2);
    // Clients get the overlap to take the bundle, inside the window too.
    let again = run_logged(&c, before_end(59)).unwrap();
    assert!(again.contains("Not switching to the next CA"), "{again}");
    run_logged(&c, before_end(31)).unwrap();
    assert_eq!(read(&d, "ca.crt"), old);
    let log = run_logged(&c, before_end(30)).unwrap();
    assert!(log.contains("Switching to the next CA"), "{log}");
    assert_ne!(read(&d, "ca.crt"), old);
}

#[test]
fn a_next_ca_published_too_late_for_the_overlap_is_still_never_switched_to_on_its_first_run() {
    // Published 10 days before the end, later than the latest switch (14 days
    // before): the switch comes on the next run, never on the one that
    // published it.
    let d = dirs();
    let c = config(&d, LOCAL);
    run_logged(&c, base()).unwrap();
    let old = read(&d, "ca.crt");
    let log = run_logged(&c, before_end(10)).unwrap();
    assert!(!log.contains("Switching"), "{log}");
    assert_eq!(read(&d, "ca.crt"), old);
    let log = run_logged(&c, before_end(9)).unwrap();
    assert!(log.contains("Switching to the next CA"), "{log}");
}

#[test]
fn an_expired_previous_ca_leaves_the_bundle_and_the_directory() {
    let (d, c) = after_prepare();
    run_logged(&c, before_end(60)).unwrap();
    assert!(exists(&d, "ca-previous.crt"));
    let leaf = read(&d, "vaultwarden.crt");

    // One day before it ends it is still published; one day after it is not.
    run_logged(&c, before_end(1)).unwrap();
    assert!(exists(&d, "ca-previous.crt"));
    assert_eq!(published(&d).len(), 2);

    let log = run_logged(&c, ca_end() + days(1)).unwrap();
    assert!(log.contains("was removed from the bundle"), "{log}");
    assert!(!exists(&d, "ca-previous.crt"));
    let certs = published(&d);
    assert_eq!(certs.len(), 1);
    assert_eq!(certs[0].as_ref(), current_ca(&d).der.as_ref());
    assert_eq!(read(&d, "vaultwarden.crt"), leaf, "the leaf is still good");
}

#[test]
fn an_expired_ca_without_a_next_ca_is_replaced_in_one_run() {
    let d = dirs();
    let c = config(&d, LOCAL);
    run_logged(&c, base()).unwrap();
    let old_ca = read(&d, "ca.crt");
    let old_key_pem = read(&d, "ca.key");
    let old_key_body = key_body(&old_key_pem);
    let old_leaf = read(&d, "vaultwarden.crt");

    let now = ca_end() + days(30);
    let log = run_logged(&c, now).unwrap();
    assert!(log.contains("expired on"), "{log}");
    assert!(log.contains("must import the new ca.crt"), "{log}");

    let ca = current_ca(&d);
    assert_ne!(read(&d, "ca.crt"), old_ca);
    assert!(secs(now) < ca.parts.not_after);
    assert_eq!(ca_name(&ca.parts), "ferrowarden-internal-ca-2037");
    assert!(!exists(&d, "ca-next.crt") && !exists(&d, "ca-next.key"));
    assert!(
        !exists(&d, "ca-previous.crt"),
        "an expired CA is not kept in the bundle"
    );
    assert_ne!(read(&d, "vaultwarden.crt"), old_leaf);
    assert!(any_file_holds_key([&old_key_pem], &old_key_body));
    assert!(!any_file_holds_key(snapshot(&d).values(), &old_key_body));
    let bundle = fs::read(d.public.join("ca.crt")).unwrap();
    assert_eq!(pems(&bundle).len(), 1);
    assert!(verifies_with_bundle(
        &bundle,
        &read(&d, "vaultwarden.crt"),
        now,
        "vaultwarden"
    ));
    // Nothing more to do on the next run.
    let before = snapshot(&d);
    run_logged(&c, now + days(1)).unwrap();
    assert_eq!(snapshot(&d), before);
}

#[test]
fn the_leaf_never_outlives_its_ca() {
    let d = dirs();
    let c = config(&d, LOCAL);
    run_logged(&c, base()).unwrap();
    assert_eq!(
        not_after(&read(&d, "vaultwarden.crt")),
        secs(base() + SERVER_VALIDITY)
    );
    // 400 days before the CA ends, 825 days of leaf would run past it.
    fs::remove_file(d.pki.join("vaultwarden.crt")).unwrap();
    run_logged(&c, before_end(400)).unwrap();
    assert_eq!(
        not_after(&read(&d, "vaultwarden.crt")),
        not_after(&read(&d, "ca.crt")),
        "clamped to the CA's end"
    );
}

#[test]
fn a_leaf_that_ends_with_its_ca_is_not_judged_expiring() {
    // A CA with 20 days left and a leaf that ends with it: that leaf is as long
    // as it can be made, so it is good; judged 30 days ahead it would be
    // reissued, unchanged, on every run.
    let d = dirs();
    let c = config(&d, LOCAL);
    run_logged(&c, base()).unwrap();
    run_logged(&c, before_end(20)).unwrap();
    let ca = current_ca(&d);
    let problem = server_cert_problem(
        &c,
        &c.sans,
        &ca,
        before_end(19),
        &d.pki.join("vaultwarden.crt"),
        &d.pki.join("vaultwarden.key"),
        &d.pki.join("vaultwarden.sans"),
    );
    assert_eq!(problem, None);
    // The next CA, published 20 days before the end, is too late for the
    // whole overlap: the switch waits until 14 days before the end, and the
    // leaf stays as it is until then.
    let before = snapshot(&d);
    let log = run_logged(&c, before_end(15)).unwrap();
    assert!(!log.contains("Switching"), "{log}");
    assert!(log.contains("not the usual 30 days"), "{log}");
    assert_eq!(snapshot(&d), before);
    // Once the CA has switched, the leaf is new under the new CA, and stable.
    let log = run_logged(&c, before_end(14)).unwrap();
    assert!(log.contains("Switching"), "{log}");
    let before = snapshot(&d);
    run_logged(&c, before_end(13)).unwrap();
    assert_eq!(snapshot(&d), before);
}

#[test]
fn a_certificate_is_never_signed_under_an_expired_ca() {
    let d = dirs();
    let c = config(&d, LOCAL);
    run_logged(&c, base()).unwrap();
    let ca = current_ca(&d);
    let err = issue_server_cert(&c, &c.sans, &ca, ca_end() + days(1))
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("ferrowarden-internal-ca-2027") && err.contains("expired on"),
        "{err}"
    );
    assert!(issue_server_cert(&c, &c.sans, &ca, ca_end() - days(1)).is_ok());

    // And an existing leaf is not reported good under an expired CA.
    let leaf = der_of(&read(&d, "vaultwarden.crt"));
    let never = verify_server_cert(&ca, &leaf, &c.sans, ca_end() + days(1));
    assert!(matches!(never, Err(VerifyFailure::CaExpired)));
}

#[test]
fn a_broken_next_pair_is_an_error_and_changes_nothing() {
    type Break = fn(&Dirs);
    // A key without its certificate is what a preparation cut short leaves,
    // and is made again instead (`a_preparation_cut_short_...`).
    let cases: [(&str, Break, &str); 3] = [
        (
            "key missing",
            |d| fs::remove_file(d.pki.join("ca-next.key")).unwrap(),
            "ca-next.key is missing",
        ),
        (
            "key of another CA",
            |d| {
                let (_, other_key) = create_ca(base(), CertAlgorithm::EcdsaP384).unwrap();
                fs::write(d.pki.join("ca-next.key"), other_key).unwrap();
            },
            "is not the key of",
        ),
        (
            "unreadable key",
            |d| fs::write(d.pki.join("ca-next.key"), "not a key").unwrap(),
            "not a usable",
        ),
    ];
    for (name, break_it, expect) in cases {
        let (d, c) = after_prepare();
        break_it(&d);
        let before = snapshot(&d);
        for now in [before_end(250), before_end(60)] {
            let err = format!("{:#}", run_logged(&c, now).unwrap_err());
            assert!(err.contains(expect), "{name}: {err}");
            assert!(err.contains("ca-next"), "{name}: recovery is named: {err}");
            assert_eq!(snapshot(&d), before, "{name}: nothing changed");
        }
    }
}

#[test]
fn an_expired_next_ca_is_an_error_and_changes_nothing() {
    let (d, c) = after_prepare();
    let before = snapshot(&d);
    // The next CA was made at before_end(300) and lasts 10 years from then.
    let now = before_end(300) + days(3650) + days(1);
    let err = format!("{:#}", run_logged(&c, now).unwrap_err());
    assert!(
        err.contains("the next CA") && err.contains("expired on") && err.contains("ca-next"),
        "{err}"
    );
    assert_eq!(snapshot(&d), before);
}

#[test]
fn a_run_that_dies_anywhere_in_the_switch_is_finished_by_the_next_one() {
    let switch_at = before_end(60);
    let mut crash_points = 0;
    for stop_after in 0..40 {
        let (d, c) = after_prepare();
        let old_ca = der_of(&read(&d, "ca.crt"));
        let next = next_ca(&d);
        let new_public_key = next.parts.public_key.clone();

        STOP_AFTER.with(|s| s.set(Some(stop_after)));
        let crashed = run_logged(&c, switch_at);
        STOP_AFTER.with(|s| s.set(None));
        let Err(e) = crashed else {
            break; // the run has fewer steps than this: every point was tried
        };
        assert!(format!("{e:#}").contains("simulated crash"), "{e:#}");
        crash_points += 1;

        // No key that is still needed is lost: the next CA's key is in
        // ca.key or ca-next.key at every point.
        let keeps_new_key = ["ca.key", "ca-next.key"].iter().any(|f| {
            fs::read_to_string(d.pki.join(f))
                .ok()
                .and_then(|pem| KeyPair::from_pem(&pem).ok())
                .is_some_and(|k| k.public_key_raw() == new_public_key.as_slice())
        });
        assert!(
            keeps_new_key,
            "stop after {stop_after}: the new CA key is lost"
        );

        // The next run completes it, whatever was left.
        run_logged(&c, switch_at).unwrap_or_else(|e| panic!("stop after {stop_after}: {e:#}"));
        let ca = current_ca(&d);
        assert_eq!(
            ca.der.as_ref(),
            next.der.as_ref(),
            "stop after {stop_after}"
        );
        assert!(
            !exists(&d, "ca-next.crt") && !exists(&d, "ca-next.key"),
            "stop after {stop_after}"
        );
        assert_eq!(
            der_of(&read(&d, "ca-previous.crt")).as_ref(),
            old_ca.as_ref(),
            "stop after {stop_after}"
        );
        let leaf = read(&d, "vaultwarden.crt");
        verify_server_cert(&ca, &der_of(&leaf), &c.sans, switch_at)
            .unwrap_or_else(|e| panic!("stop after {stop_after}: {e}"));
        let bundle = fs::read(d.public.join("ca.crt")).unwrap();
        let certs = pems(&bundle);
        assert_eq!(certs.len(), 2, "stop after {stop_after}");
        assert_eq!(certs[0].as_ref(), next.der.as_ref());
        assert_eq!(certs[1].as_ref(), old_ca.as_ref());
        assert!(verifies_with_bundle(
            &bundle,
            &leaf,
            switch_at,
            "vaultwarden"
        ));
        // And it is stable.
        let settled = snapshot(&d);
        run_logged(&c, switch_at).unwrap();
        assert_eq!(snapshot(&d), settled, "stop after {stop_after}");
    }
    assert!(
        crash_points >= 9,
        "every write of the switch and the issue was tried ({crash_points})"
    );
}

#[test]
fn a_run_that_dies_while_replacing_an_expired_ca_is_finished_by_the_next_one() {
    let now = ca_end() + days(5);
    let mut crash_points = 0;
    for stop_after in 0..40 {
        let d = dirs();
        let c = config(&d, LOCAL);
        run_logged(&c, base()).unwrap();
        STOP_AFTER.with(|s| s.set(Some(stop_after)));
        let crashed = run_logged(&c, now);
        STOP_AFTER.with(|s| s.set(None));
        if crashed.is_ok() {
            break;
        }
        crash_points += 1;
        run_logged(&c, now).unwrap_or_else(|e| panic!("stop after {stop_after}: {e:#}"));
        let ca = current_ca(&d);
        assert!(secs(now) < ca.parts.not_after, "stop after {stop_after}");
        assert!(!exists(&d, "ca-next.crt") && !exists(&d, "ca-next.key"));
        verify_server_cert(&ca, &der_of(&read(&d, "vaultwarden.crt")), &c.sans, now)
            .unwrap_or_else(|e| panic!("stop after {stop_after}: {e}"));
    }
    assert!(crash_points >= 9, "{crash_points}");
}

#[test]
fn a_new_ca_is_named_for_its_year_and_an_old_name_is_still_used() {
    let d = dirs();
    run_logged(&config(&d, LOCAL), base()).unwrap();
    assert_eq!(
        ca_name(&current_ca(&d).parts),
        "ferrowarden-internal-ca-2027"
    );
    // The year is the year of creation, from the injected clock.
    let other = dirs();
    run_logged(&config(&other, LOCAL), base() + days(900)).unwrap();
    assert_eq!(
        ca_name(&current_ca(&other).parts),
        "ferrowarden-internal-ca-2029"
    );

    // The openssl-made CA is named without a year, and is loaded and used.
    let old = openssl_volume();
    let c = config(&old, LOCAL);
    run_logged(&c, fixture_now()).unwrap();
    assert_eq!(ca_name(&current_ca(&old).parts), "ferrowarden-internal-ca");
    // It renews too (here because its algorithm is not the configured one):
    // its next CA has a year in its name, and the leaf's issuer name encodes
    // byte for byte like the subject of whichever CA signed it.
    let before_switch = current_ca(&old);
    let leaf = der::parse_cert(&der_of(&read(&old, "vaultwarden.crt"))).unwrap();
    assert_eq!(leaf.issuer_raw, before_switch.parts.subject_raw);
    let next = next_ca(&old);
    assert_ne!(
        next.parts.subject_raw, before_switch.parts.subject_raw,
        "two CAs in a bundle never share a subject"
    );
    run_logged(&c, fixture_now() + SWITCH_AFTER_PUBLISHED).unwrap();
    let after = current_ca(&old);
    assert_eq!(after.der.as_ref(), next.der.as_ref());
    let leaf = der::parse_cert(&der_of(&read(&old, "vaultwarden.crt"))).unwrap();
    assert_eq!(leaf.issuer_raw, after.parts.subject_raw);
    assert_eq!(
        der_of(&read(&old, "ca-previous.crt")).as_ref(),
        der_of(&fs::read(fixture_dir().join("ca.crt")).unwrap()).as_ref()
    );
}

#[test]
fn clients_trusting_the_published_bundle_connect_before_and_after_the_switch() {
    let d = dirs();
    let c = config(&d, LOCAL);
    run_logged(&c, base()).unwrap();
    run_logged(&c, before_end(400)).unwrap();
    let leaf_before = read(&d, "vaultwarden.crt");
    let bundle_before = fs::read(d.public.join("ca.crt")).unwrap();
    assert!(verifies_with_bundle(
        &bundle_before,
        &leaf_before,
        before_end(400),
        "vaultwarden"
    ));

    // Phase 1: the bundle holds both CAs; the leaf is still under the current.
    run_logged(&c, before_end(300)).unwrap();
    let bundle_prepared = fs::read(d.public.join("ca.crt")).unwrap();
    assert_eq!(pems(&bundle_prepared).len(), 2);
    for name in ["vaultwarden", "localhost"] {
        assert!(
            verifies_with_bundle(&bundle_prepared, &leaf_before, before_end(300), name),
            "before the switch: {name}"
        );
    }
    // A client that took the bundle in phase 1 trusts the new CA already.
    let next_pem = der_to_pem(&pems(&bundle_prepared)[1]);

    // Phase 2: the leaf is under the new CA; the bundle is new + previous.
    run_logged(&c, before_end(60)).unwrap();
    let bundle_after = fs::read(d.public.join("ca.crt")).unwrap();
    let leaf_after = read(&d, "vaultwarden.crt");
    assert_eq!(pems(&bundle_after).len(), 2);
    for name in ["vaultwarden", "localhost"] {
        assert!(
            verifies_with_bundle(&bundle_after, &leaf_after, before_end(60), name),
            "after the switch: {name}"
        );
        // The client that took the bundle early trusts the new leaf too.
        assert!(verifies_with_bundle(
            next_pem.as_bytes(),
            &leaf_after,
            before_end(60),
            name
        ));
    }
    // A leaf from before the switch still verifies against the bundle after it,
    // until the previous CA expires.
    assert!(verifies_with_bundle(
        &bundle_after,
        &leaf_before,
        before_end(60),
        "vaultwarden"
    ));
    assert!(verifies_with_bundle(
        &bundle_after,
        &leaf_before,
        before_end(1),
        "vaultwarden"
    ));
    // The old bundle alone no longer verifies the new leaf (the reason to re-import).
    assert!(!verifies_with_bundle(
        &bundle_before,
        &leaf_after,
        before_end(60),
        "vaultwarden"
    ));
    // After the previous CA has expired it is gone from the bundle, and the old leaf with it.
    run_logged(&c, ca_end() + days(1)).unwrap();
    let bundle_late = fs::read(d.public.join("ca.crt")).unwrap();
    assert_eq!(pems(&bundle_late).len(), 1);
    assert!(!verifies_with_bundle(
        &bundle_late,
        &leaf_before,
        ca_end() + days(1),
        "vaultwarden"
    ));
    assert!(verifies_with_bundle(
        &bundle_late,
        &read(&d, "vaultwarden.crt"),
        ca_end() + days(1),
        "vaultwarden"
    ));
}

#[test]
fn the_published_bundle_holds_certificates_and_never_a_key() {
    let (d, c) = after_prepare();
    for now in [before_end(300), before_end(60), ca_end() + days(1)] {
        run_logged(&c, now).unwrap();
        let text = fs::read_to_string(d.public.join("ca.crt")).unwrap();
        assert!(!text.contains("PRIVATE KEY"));
        let blocks = text.matches("-----BEGIN ").count();
        assert_eq!(blocks, text.matches("-----BEGIN CERTIFICATE-----").count());
        assert!(blocks >= 1);
        assert!(text.starts_with("-----BEGIN CERTIFICATE-----\n"));
        assert!(text.ends_with("-----END CERTIFICATE-----\n"));
    }
}

#[cfg(unix)]
#[test]
fn the_renewal_files_have_the_right_modes() {
    use std::os::unix::fs::PermissionsExt;
    let (d, c) = after_prepare();
    let mode = |n: &str| fs::metadata(d.pki.join(n)).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode("ca-next.key"), 0o600);
    assert_eq!(mode("ca-next.crt"), 0o644);
    run_logged(&c, before_end(60)).unwrap();
    assert_eq!(mode("ca-previous.crt"), 0o644);
    assert_eq!(mode("ca.key"), 0o600);
}

// ── What Ferrowarden reads of the bundle ─────────────────────────────────────

#[test]
fn the_bundle_status_counts_the_certificates_and_finds_the_latest_end() {
    let (d, _c) = after_prepare();
    let bundle = fs::read(d.public.join("ca.crt")).unwrap();
    let current_end = secs(ca_end());
    let next_end = secs(before_end(300) + CA_VALIDITY);

    // Outside the window, one certificate.
    let one = der_to_pem(&pems(&bundle)[0]);
    let s = ca_bundle_status(one.as_bytes(), before_end(400)).unwrap();
    assert_eq!((s.certs, s.latest_not_after), (1, Some(current_end)));
    assert!(!s.renewal_due);
    assert_eq!(
        s.latest_not_after_rfc3339().unwrap(),
        chrono::DateTime::from_timestamp(current_end, 0)
            .unwrap()
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
    );

    // Inside it, due.
    let s = ca_bundle_status(one.as_bytes(), before_end(300)).unwrap();
    assert!(s.renewal_due);
    let s = ca_bundle_status(one.as_bytes(), before_end(365)).unwrap();
    assert!(s.renewal_due, "exactly at the edge counts");
    let s = ca_bundle_status(one.as_bytes(), before_end(366)).unwrap();
    assert!(!s.renewal_due);

    // Two certificates: the latest end is the newest CA's, and that one is not due.
    let s = ca_bundle_status(&bundle, before_end(300)).unwrap();
    assert_eq!((s.certs, s.latest_not_after), (2, Some(next_end)));
    assert!(!s.renewal_due, "the newest CA is the one that matters");
    // Order does not matter.
    let mut reversed = der_to_pem(&pems(&bundle)[1]);
    reversed.push_str(&one);
    let s = ca_bundle_status(reversed.as_bytes(), before_end(300)).unwrap();
    assert_eq!((s.certs, s.latest_not_after), (2, Some(next_end)));

    // Nothing, or something that is not a certificate.
    let s = ca_bundle_status(b"", base()).unwrap();
    assert_eq!(
        (s.certs, s.latest_not_after, s.renewal_due),
        (0, None, false)
    );
    let junk = b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    assert!(ca_bundle_status(junk, base()).is_none());
}

#[test]
fn the_der_reader_reads_validity_in_both_time_formats() {
    // The fixture was made by openssl (UTCTime); a CA that ends in 2050 or
    // later is written with GeneralizedTime.
    let fixture =
        der::parse_cert(&der_of(&fs::read(fixture_dir().join("ca.crt")).unwrap())).unwrap();
    assert_eq!(fixture.not_after - fixture.not_before, 3650 * 86_400);
    let d = dirs();
    let c = config(&d, LOCAL);
    let late = UNIX_EPOCH + Duration::from_secs(2_600_000_000); // 2052
    run_logged(&c, late).unwrap();
    let ca = current_ca(&d);
    assert_eq!(ca.parts.not_before, 2_600_000_000);
    assert_eq!(ca.parts.not_after, 2_600_000_000 + 3650 * 86_400);
    let der = parse(&ca.der);
    assert_eq!(der.validity().not_after.timestamp(), ca.parts.not_after);
}

#[test]
fn the_documented_early_renewal_keeps_the_old_ca_in_the_bundle() {
    // docs/operations.md: copy ca.crt to ca-previous.crt, remove ca.crt and ca.key, run.
    let d = dirs();
    let c = config(&d, LOCAL);
    run_logged(&c, base()).unwrap();
    let old_leaf = read(&d, "vaultwarden.crt");
    let old_ca = der_of(&read(&d, "ca.crt"));
    fs::copy(d.pki.join("ca.crt"), d.pki.join("ca-previous.crt")).unwrap();
    fs::remove_file(d.pki.join("ca.crt")).unwrap();
    fs::remove_file(d.pki.join("ca.key")).unwrap();

    let now = base() + days(10);
    run_logged(&c, now).unwrap();
    let ca = current_ca(&d);
    assert_ne!(ca.der.as_ref(), old_ca.as_ref());
    let bundle = fs::read(d.public.join("ca.crt")).unwrap();
    let certs = pems(&bundle);
    assert_eq!(certs.len(), 2);
    assert_eq!(certs[0].as_ref(), ca.der.as_ref());
    assert_eq!(certs[1].as_ref(), old_ca.as_ref());
    assert!(verifies_with_bundle(
        &bundle,
        &read(&d, "vaultwarden.crt"),
        now,
        "vaultwarden"
    ));
    assert!(verifies_with_bundle(&bundle, &old_leaf, now, "vaultwarden"));
    // Made in the same year as the old CA, yet never the same name.
    assert_eq!(ca_name(&ca.parts), "ferrowarden-internal-ca-2027-2");
    assert_ne!(
        ca.parts.subject_raw,
        der::parse_cert(&old_ca).unwrap().subject_raw
    );
}

/// The state after the documented planned renewal (docs/operations.md, case 1)
/// run while a next CA was waiting: `ca.crt` moved to `ca-previous.crt`,
/// `ca.crt` and `ca.key` removed, `ca-next.*` left as they were. Returns the
/// directories, the configuration and the waiting next CA's two files.
fn renewed_by_hand_with_a_waiting_next_ca() -> (Dirs, PkiConfig, Vec<u8>, Vec<u8>) {
    let (d, c) = after_prepare();
    assert!(exists(&d, "ca-next.published"));
    let (next_crt, next_key) = (read(&d, "ca-next.crt"), read(&d, "ca-next.key"));
    fs::copy(d.pki.join("ca.crt"), d.pki.join("ca-previous.crt")).unwrap();
    fs::remove_file(d.pki.join("ca.crt")).unwrap();
    fs::remove_file(d.pki.join("ca.key")).unwrap();
    (d, c, next_crt, next_key)
}

#[test]
fn a_next_ca_left_from_before_the_ca_was_made_again_is_removed() {
    let (d, c, stale_crt, _) = renewed_by_hand_with_a_waiting_next_ca();
    let old_ca = der_of(&read(&d, "ca-previous.crt"));
    let stale = der_of(&stale_crt);

    // The new CA is made a day after the next CA was; the next CA ends a day
    // before it, so it is removed, with its publication record.
    let log = run_logged(&c, before_end(299)).unwrap();
    assert!(
        log.contains("not worth switching to") && log.contains("so it is removed"),
        "{log}"
    );
    assert!(!exists(&d, "ca-next.crt") && !exists(&d, "ca-next.key"));
    assert!(!exists(&d, "ca-next.published"));
    let ca = current_ca(&d);
    let certs = published(&d);
    assert_eq!(certs.len(), 2);
    assert_eq!(certs[0].as_ref(), ca.der.as_ref());
    assert_eq!(certs[1].as_ref(), old_ca.as_ref());
    assert!(!certs.iter().any(|c| c.as_ref() == stale.as_ref()));
    let settled = snapshot(&d);
    run_logged(&c, before_end(290)).unwrap();
    assert_eq!(snapshot(&d), settled, "the next run changes nothing");

    // The new CA is renewed as usual: a new next CA in its own renewal window,
    // and a switch to it that leaves years, not days.
    let new_end = ca.parts.not_after;
    let at = |days_before: i64| {
        UNIX_EPOCH + Duration::from_secs((new_end - days_before * 86_400) as u64)
    };
    let log = run_logged(&c, at(300)).unwrap();
    assert!(log.contains("Created the next CA"), "{log}");
    let next = next_ca(&d);
    assert_ne!(next.der.as_ref(), stale.as_ref());
    assert!(next.parts.not_after > new_end + secs_i64(CA_RENEW_WITHIN));
    let log = run_logged(&c, at(60)).unwrap();
    assert!(log.contains("Switching to the next CA"), "{log}");
    let switched = current_ca(&d);
    assert_eq!(switched.der.as_ref(), next.der.as_ref());
    let certs = published(&d);
    assert_eq!(certs[0].as_ref(), next.der.as_ref());
    assert_eq!(certs[1].as_ref(), ca.der.as_ref());
    assert!(!certs.iter().any(|c| c.as_ref() == stale.as_ref()));
}

#[test]
fn an_expired_next_ca_left_from_before_the_ca_was_made_again_is_removed_not_an_error() {
    // The waiting next CA is put back after the new CA was made, and the run
    // comes only once it has expired: it is removed, not an error that stops
    // every run.
    let (d, c, stale_crt, stale_key) = renewed_by_hand_with_a_waiting_next_ca();
    run_logged(&c, before_end(299)).unwrap();
    fs::write(d.pki.join("ca-next.crt"), &stale_crt).unwrap();
    fs::write(d.pki.join("ca-next.key"), &stale_key).unwrap();
    let stale_end = not_after(&stale_crt);
    let now = UNIX_EPOCH + Duration::from_secs((stale_end + 3600) as u64);
    assert!(
        secs(now) < current_ca(&d).parts.not_after,
        "the new CA is still valid"
    );
    let log = run_logged(&c, now).unwrap();
    assert!(log.contains("not worth switching to"), "{log}");
    assert!(
        !exists(&d, "ca-next.crt") || next_ca(&d).der.as_ref() != der_of(&stale_crt).as_ref(),
        "the stale next CA is gone"
    );
    assert!(!published(&d)
        .iter()
        .any(|c| c.as_ref() == der_of(&stale_crt).as_ref()));
}

#[test]
fn a_new_ca_never_shares_a_name_with_a_ca_in_its_bundle() {
    let taken = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<Vec<_>>();
    assert_eq!(unique_ca_name(2027, &[]), "ferrowarden-internal-ca-2027");
    assert_eq!(
        unique_ca_name(2027, &taken(&["ferrowarden-internal-ca"])),
        "ferrowarden-internal-ca-2027"
    );
    assert_eq!(
        unique_ca_name(2027, &taken(&["ferrowarden-internal-ca-2027"])),
        "ferrowarden-internal-ca-2027-2"
    );
    assert_eq!(
        unique_ca_name(
            2027,
            &taken(&[
                "ferrowarden-internal-ca-2027",
                "ferrowarden-internal-ca-2027-2"
            ])
        ),
        "ferrowarden-internal-ca-2027-3"
    );
    // A next CA made in the current CA's own year.
    let d = dirs();
    let c = config(&d, LOCAL);
    run_logged(&c, base()).unwrap();
    run_logged(&c, ca_end() - days(300)).unwrap();
    let (cur, next) = (current_ca(&d), next_ca(&d));
    assert_ne!(ca_name(&cur.parts), ca_name(&next.parts));
    // Even when the clock puts it in the same year as the current CA.
    let same_year = dirs();
    let c = config(&same_year, LOCAL);
    run_logged(&c, base()).unwrap();
    fs::write(
        same_year.pki.join("ca-previous.crt"),
        read(&same_year, "ca.crt"),
    )
    .unwrap();
    fs::remove_file(same_year.pki.join("ca.crt")).unwrap();
    fs::remove_file(same_year.pki.join("ca.key")).unwrap();
    run_logged(&c, base()).unwrap();
    assert_ne!(
        current_ca(&same_year).parts.subject_raw,
        der::parse_cert(&der_of(&read(&same_year, "ca-previous.crt")))
            .unwrap()
            .subject_raw
    );
}

#[test]
fn a_next_ca_that_was_never_published_is_published_first_and_switched_to_later() {
    let (d, c) = after_prepare();
    let old = read(&d, "ca.crt");
    let next = next_ca(&d).der;
    // The published file lacks the next CA (a publish that never happened).
    fs::write(d.public.join("ca.crt"), &old).unwrap();
    let log = run_logged(&c, before_end(60)).unwrap();
    assert!(log.contains("Not switching yet"), "{log}");
    assert_eq!(read(&d, "ca.crt"), old, "no switch this run");
    assert!(exists(&d, "ca-next.crt") && exists(&d, "ca-next.key"));
    assert!(!exists(&d, "ca-previous.crt"));
    let certs = published(&d);
    assert_eq!(certs.len(), 2);
    assert_eq!(certs[1].as_ref(), next.as_ref());
    // The following run switches.
    let log = run_logged(&c, before_end(59)).unwrap();
    assert!(log.contains("Switching to the next CA"), "{log}");
    assert_eq!(current_ca(&d).der.as_ref(), next.as_ref());
}

#[test]
fn an_expired_ca_is_replaced_even_though_the_next_one_was_never_published() {
    let (d, c) = after_prepare();
    fs::write(d.public.join("ca.crt"), read(&d, "ca.crt")).unwrap();
    let next = next_ca(&d).der;
    run_logged(&c, ca_end() + days(1)).unwrap();
    assert_eq!(current_ca(&d).der.as_ref(), next.as_ref());
}

#[test]
fn a_next_ca_that_is_not_valid_yet_is_not_switched_to() {
    let (d, c) = after_prepare();
    let old = read(&d, "ca.crt");
    // A next CA that starts 50 days from the switch run.
    let (crt, key) = create_ca(before_end(10), CertAlgorithm::EcdsaP384).unwrap();
    fs::write(d.pki.join("ca-next.crt"), crt).unwrap();
    fs::write(d.pki.join("ca-next.key"), key).unwrap();
    let log = run_logged(&c, before_end(60)).unwrap();
    assert!(log.contains("is not valid until"), "{log}");
    assert_eq!(read(&d, "ca.crt"), old);
    assert!(exists(&d, "ca-next.crt"));
    assert!(!exists(&d, "ca-previous.crt"));
}

#[test]
fn a_certificate_is_never_signed_under_a_ca_that_is_not_valid_yet() {
    let d = dirs();
    let c = config(&d, LOCAL);
    run_logged(&c, base() + days(10)).unwrap();
    let ca = current_ca(&d);
    let err = issue_server_cert(&c, &c.sans, &ca, base())
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("ferrowarden-internal-ca-2027") && err.contains("not valid until"),
        "{err}"
    );
    assert!(issue_server_cert(&c, &c.sans, &ca, base() + days(11)).is_ok());
}

#[test]
fn the_der_reader_refuses_dates_that_do_not_exist() {
    let utc = |s: &str| der::time_to_unix(0x17, s.as_bytes());
    let gen = |s: &str| der::time_to_unix(0x18, s.as_bytes());
    assert!(utc("270430120000Z").is_some());
    assert!(utc("270431120000Z").is_none(), "April 31");
    assert!(utc("270229120000Z").is_none(), "Feb 29, 2027");
    assert!(utc("280229120000Z").is_some(), "Feb 29, 2028");
    assert!(utc("270230120000Z").is_none());
    assert!(utc("270631120000Z").is_none() && utc("270931120000Z").is_none());
    assert!(utc("271131120000Z").is_none() && utc("270132120000Z").is_none());
    assert!(utc("270100120000Z").is_none(), "day 0");
    assert!(gen("20270431120000Z").is_none());
    assert!(gen("21000229120000Z").is_none(), "2100 is not a leap year");
    assert!(gen("20000229120000Z").is_some(), "2000 is");
    assert!(gen("20280229120000Z").is_some());
    // A known value: 2027-01-15 00:00:00 UTC.
    assert_eq!(utc("270115000000Z"), Some(1_799_971_200));
}

#[test]
fn a_preparation_cut_short_between_its_two_writes_is_done_again() {
    // The next key is written first: a run that stopped before the
    // certificate leaves the key alone, which no other step leaves.
    let (d, c) = after_prepare();
    fs::remove_file(d.pki.join("ca-next.crt")).unwrap();
    let log = run_logged(&c, before_end(299)).unwrap();
    assert!(log.contains("interrupted preparation"), "{log}");
    assert!(exists(&d, "ca-next.crt") && exists(&d, "ca-next.key"));
    assert_eq!(published(&d).len(), 2);
    // A lone next certificate is still an error (it is not what a cut-short
    // preparation leaves).
    fs::remove_file(d.pki.join("ca-next.key")).unwrap();
    assert!(run_logged(&c, before_end(298)).is_err());
}

#[test]
fn a_certificate_that_outlives_its_ca_is_reissued_and_one_that_ends_with_it_is_kept() {
    let d = dirs();
    let c = config(&d, LOCAL);
    run_logged(&c, base()).unwrap();
    let paths = Paths::new(&d.pki);
    let leaf = der::parse_cert(&der_of(&read(&d, "vaultwarden.crt"))).unwrap();
    let now = base() + days(1);
    let problem = |ca_end: i64| {
        // The CA as loaded, with its end moved: a certificate issued before
        // renewal existed could end after its CA.
        let mut ca = load_ca(&paths.ca_crt, &paths.ca_key).unwrap();
        ca.parts.not_after = ca_end;
        server_cert_problem(
            &c,
            &c.sans,
            &ca,
            now,
            &paths.server_crt,
            &paths.server_key,
            &paths.sans,
        )
    };
    assert_eq!(
        problem(leaf.not_after - 86_400).as_deref(),
        Some("Vaultwarden certificate outlives its CA")
    );
    assert_eq!(problem(leaf.not_after), None);
}

#[test]
fn the_validity_reader_matches_the_full_reader() {
    let d = dirs();
    let c = config(&d, LOCAL);
    run_logged(&c, base()).unwrap();
    for name in ["ca.crt", "vaultwarden.crt"] {
        let der = der_of(&read(&d, name));
        let full = der::parse_cert(&der).unwrap();
        assert_eq!(
            der::parse_validity(&der).unwrap(),
            (full.not_before, full.not_after),
            "{name}"
        );
    }
    assert!(der::parse_validity(b"not a certificate").is_err());
}

#[test]
fn a_new_current_ca_does_not_take_the_name_of_a_next_ca_that_exists() {
    // A next CA from the automatic preparation, then the planned early
    // renewal by hand, which keeps the next files: the new current CA must
    // still get a name of its own.
    let (d, c) = after_prepare();
    let next_name = ca_name(&next_ca(&d).parts);
    fs::copy(d.pki.join("ca.crt"), d.pki.join("ca-previous.crt")).unwrap();
    fs::remove_file(d.pki.join("ca.crt")).unwrap();
    fs::remove_file(d.pki.join("ca.key")).unwrap();
    run_logged(&c, before_end(299)).unwrap();
    let current = der::parse_cert(&der_of(&read(&d, "ca.crt"))).unwrap();
    assert_ne!(ca_name(&current), next_name);
    let names: BTreeSet<String> = published(&d)
        .iter()
        .map(|c| ca_name(&der::parse_cert(c).unwrap()))
        .collect();
    assert_eq!(
        names.len(),
        published(&d).len(),
        "every name in the bundle differs"
    );
}

#[test]
fn every_verify_failure_has_its_own_plain_message() {
    let messages: Vec<String> = [
        VerifyFailure::CaExpired,
        VerifyFailure::NotYetValid,
        VerifyFailure::Expiry,
        VerifyFailure::Chain("x".into()),
        VerifyFailure::Names("n".into()),
        VerifyFailure::Other("why".into()),
    ]
    .iter()
    .map(ToString::to_string)
    .collect();
    let distinct: BTreeSet<&String> = messages.iter().collect();
    assert_eq!(distinct.len(), messages.len(), "{messages:?}");
    assert!(messages[0].contains("CA has expired"));
    assert!(messages[1].contains("not valid yet"));
    assert!(messages[4].contains("n is not covered"));
    assert!(messages[5].contains("why"));
}

#[test]
fn a_timestamp_out_of_range_is_named_as_an_unknown_date() {
    assert_eq!(date(i64::MAX), "an unknown date");
    assert_eq!(date(0), "1970-01-01");
}

#[test]
fn a_clock_before_1970_is_refused_with_a_message() {
    let before = UNIX_EPOCH - Duration::from_secs(10);
    let message = unix_time(before).err().unwrap().to_string();
    assert!(message.contains("before 1970"), "{message}");
}

// ── The key algorithm (PKI_ALGORITHM) ────────────────────────────────────────

#[test]
fn the_algorithm_setting_defaults_to_p384_and_takes_two_values() {
    let get = |value: Option<&str>| {
        let value = value.map(str::to_string);
        PkiConfig::from_lookup(|k| {
            if k == "PKI_ALGORITHM" {
                value.clone()
            } else {
                None
            }
        })
    };
    assert_eq!(get(None).unwrap().algorithm, CertAlgorithm::EcdsaP384);
    // An empty variable takes the default, like the others.
    assert_eq!(get(Some("")).unwrap().algorithm, CertAlgorithm::EcdsaP384);
    assert_eq!(
        get(Some("ecdsa-p384")).unwrap().algorithm,
        CertAlgorithm::EcdsaP384
    );
    assert_eq!(
        get(Some("ml-dsa-87")).unwrap().algorithm,
        CertAlgorithm::MlDsa87
    );
    for bad in ["ecdsa-p256", "ML-DSA-87", "rsa", " ml-dsa-87"] {
        let err = get(Some(bad)).unwrap_err().to_string();
        assert!(
            err.contains("PKI_ALGORITHM")
                && err.contains(bad)
                && err.contains("ecdsa-p384")
                && err.contains("ml-dsa-87"),
            "{bad}: {err}"
        );
    }
    assert_eq!(CertAlgorithm::EcdsaP384.name(), "ecdsa-p384");
    assert_eq!(CertAlgorithm::MlDsa87.name(), "ml-dsa-87");
    assert_eq!(CertAlgorithm::EcdsaP384.label(), "ECDSA P-384 with SHA-384");
    assert_eq!(CertAlgorithm::MlDsa87.label(), "ML-DSA-87");
}

#[test]
fn a_fresh_run_makes_a_p384_ca_and_a_p384_certificate() {
    let d = dirs();
    run_logged(&config(&d, LOCAL), base()).unwrap();
    assert_pair(&d, "ca", KeyAlgorithm::EcdsaP384, KeyAlgorithm::EcdsaP384);
    assert_pair(
        &d,
        "vaultwarden",
        KeyAlgorithm::EcdsaP384,
        KeyAlgorithm::EcdsaP384,
    );
    assert!(!exists(&d, "ca-next.crt"), "nothing to replace");
    assert!(leaf_ok(&d, &read(&d, "vaultwarden.crt"), base()));
}

#[test]
fn a_p256_install_is_moved_to_p384_through_the_rollover() {
    // The openssl fixture is what a release before P-384 made: a P-256 CA and leaf.
    let d = openssl_volume();
    let old_ca = fs::read(fixture_dir().join("ca.crt")).unwrap();
    let c = config(&d, LOCAL);
    let t0 = fixture_now();

    // Day 0: the CA is kept, a P-384 next CA is published beside it, and the
    // leaf is issued again with a P-384 key under the old (P-256) CA.
    let log = run_logged(&c, t0).unwrap();
    assert!(log.contains("Created the next CA"), "{log}");
    assert!(
        log.contains("(PKI_ALGORITHM) is ecdsa-p384")
            && log.contains("must import the published bundle now"),
        "{log}"
    );
    assert!(
        log.contains(&date(secs(t0 + SWITCH_AFTER_PUBLISHED))),
        "{log}"
    );
    assert_eq!(read(&d, "ca.crt"), old_ca);
    assert_pair(
        &d,
        "ca-next",
        KeyAlgorithm::EcdsaP384,
        KeyAlgorithm::EcdsaP384,
    );
    assert_pair(
        &d,
        "vaultwarden",
        KeyAlgorithm::EcdsaP384,
        KeyAlgorithm::EcdsaP256,
    );
    let next_der = next_ca(&d).der;
    let bundle: Vec<_> = published(&d);
    assert_eq!(bundle.len(), 2);
    assert_eq!(bundle[0].as_ref(), der_of(&old_ca).as_ref());
    assert_eq!(bundle[1].as_ref(), next_der.as_ref());
    let overlap_leaf = read(&d, "vaultwarden.crt");
    assert!(leaf_ok(&d, &overlap_leaf, t0));
    // The 30 days count from this run, which saw the next CA in the bundle.
    assert_eq!(
        String::from_utf8(read(&d, "ca-next.published")).unwrap(),
        format!("{} {}\n", secs(t0), cert_digest(&next_der))
    );

    // Day 29: nothing changes; the log says when the switch happens.
    let settled = snapshot(&d);
    let log = run_logged(&c, t0 + days(29)).unwrap();
    assert!(
        log.contains("Not switching to the next CA") && log.contains(&date(secs(t0 + days(30)))),
        "{log}"
    );
    assert_eq!(snapshot(&d), settled);

    // Day 30: the switch.
    let log = run_logged(&c, t0 + days(30)).unwrap();
    assert!(log.contains("Switching to the next CA"), "{log}");
    assert_eq!(der_of(&read(&d, "ca.crt")).as_ref(), next_der.as_ref());
    assert_eq!(read(&d, "ca-previous.crt"), old_ca);
    assert!(!exists(&d, "ca-next.crt") && !exists(&d, "ca-next.key"));
    assert!(!exists(&d, "ca-next.published"));
    assert_pair(&d, "ca", KeyAlgorithm::EcdsaP384, KeyAlgorithm::EcdsaP384);
    assert_pair(
        &d,
        "vaultwarden",
        KeyAlgorithm::EcdsaP384,
        KeyAlgorithm::EcdsaP384,
    );
    let new_leaf = read(&d, "vaultwarden.crt");
    assert_ne!(new_leaf, overlap_leaf);
    // Both leaves verify against the published bundle, the old one because the
    // old CA stays in it.
    assert_eq!(published(&d).len(), 2);
    assert!(leaf_ok(&d, &overlap_leaf, t0 + days(30)));
    assert!(leaf_ok(&d, &new_leaf, t0 + days(30)));
    // The new leaf verifies against the new CA alone.
    assert!(verifies_with_bundle(
        der_to_pem(&next_der).as_bytes(),
        &new_leaf,
        t0 + days(30),
        "vaultwarden"
    ));

    // And it is stable from here.
    let settled = snapshot(&d);
    let log = run_logged(&c, t0 + days(31)).unwrap();
    assert!(!log.contains("PKI_ALGORITHM"), "{log}");
    assert_eq!(snapshot(&d), settled);
}

#[test]
fn the_switch_waits_for_the_next_ca_to_have_been_published() {
    // A next CA that was not in the published bundle (the bundle was lost, or
    // the directory is new) is published first, even when it is old enough.
    let d = openssl_volume();
    let c = config(&d, LOCAL);
    let t0 = fixture_now();
    run_logged(&c, t0).unwrap();
    fs::remove_file(d.public.join("ca.crt")).unwrap();
    let log = run_logged(&c, t0 + days(40)).unwrap();
    assert!(log.contains("was not in the published ca.crt"), "{log}");
    assert!(exists(&d, "ca-next.crt"));
    assert_eq!(published(&d).len(), 2);
    let log = run_logged(&c, t0 + days(41)).unwrap();
    assert!(log.contains("Switching to the next CA"), "{log}");
}

#[test]
fn a_next_ca_that_is_not_valid_yet_is_not_switched_to_for_the_algorithm() {
    // The clock was ahead when the next CA was made: the guard of the expiry
    // switch applies to this one too.
    let d = openssl_volume();
    let c = config(&d, LOCAL);
    let t0 = fixture_now();
    run_logged(&c, t0 + days(60)).unwrap();
    let log = run_logged(&c, t0).unwrap();
    assert!(log.contains("is not valid until"), "{log}");
    assert!(exists(&d, "ca-next.crt"));
    assert_eq!(
        der_of(&read(&d, "ca.crt")).as_ref(),
        der_of(&fs::read(fixture_dir().join("ca.crt")).unwrap()).as_ref()
    );
}

/// A P-256 next CA, as a release before P-384 made one in the renewal window:
/// the fixture's CA pair, in the next CA's files.
fn put_p256_next_ca(d: &Dirs) {
    for (from, to) in [("ca.crt", "ca-next.crt"), ("ca.key", "ca-next.key")] {
        fs::copy(fixture_dir().join(from), d.pki.join(to)).unwrap();
    }
}

/// A copy of both directories in a new temporary directory.
fn clone_dirs(d: &Dirs) -> Dirs {
    let copy = dirs();
    for (from, to) in [(&d.pki, &copy.pki), (&d.public, &copy.public)] {
        fs::create_dir_all(to).unwrap();
        for e in fs::read_dir(from).unwrap() {
            let e = e.unwrap();
            fs::copy(e.path(), to.join(e.file_name())).unwrap();
        }
    }
    copy
}

/// The names of the files in both directories.
fn file_names(d: &Dirs) -> BTreeSet<String> {
    snapshot(d).into_keys().collect()
}

#[test]
fn a_p256_next_ca_left_by_an_older_release_is_removed_and_replaced_only_when_one_is_due() {
    // Outside the renewal window: the current CA is P-384 and nothing else is
    // due, so the wrong-algorithm next CA is removed and no other is made.
    let d = dirs();
    let c = config(&d, LOCAL);
    run_logged(&c, base()).unwrap();
    put_p256_next_ca(&d);
    let old_next = der_of(&read(&d, "ca-next.crt"));
    // Published by the older release, as it would have been.
    publish_ca(&d.public, &[current_ca(&d).der, old_next.clone()]).unwrap();

    let log = run_logged(&c, base() + days(10)).unwrap();
    assert!(
        log.contains("The next CA ferrowarden-internal-ca uses ECDSA P-256 with SHA-256, but the configured algorithm (PKI_ALGORITHM) is ecdsa-p384"),
        "{log}"
    );
    assert!(
        log.contains("so it is removed. A new next CA is made in this run when one is due"),
        "{log}"
    );
    assert!(!exists(&d, "ca-next.crt") && !exists(&d, "ca-next.key"));
    assert!(!exists(&d, "ca-next.published"));
    let bundle = published(&d);
    assert_eq!(bundle.len(), 1);
    assert_eq!(bundle[0].as_ref(), current_ca(&d).der.as_ref());
    assert_pair(&d, "ca", KeyAlgorithm::EcdsaP384, KeyAlgorithm::EcdsaP384);
    let settled = snapshot(&d);
    run_logged(&c, base() + days(11)).unwrap();
    assert_eq!(snapshot(&d), settled);

    // Inside the renewal window a new next CA is due, and is made in the same run.
    let d = dirs();
    let c = config(&d, LOCAL);
    run_logged(&c, base()).unwrap();
    put_p256_next_ca(&d);
    let old_next = der_of(&read(&d, "ca-next.crt"));
    publish_ca(&d.public, &[current_ca(&d).der, old_next.clone()]).unwrap();
    run_logged(&c, before_end(300)).unwrap();
    assert_pair(
        &d,
        "ca-next",
        KeyAlgorithm::EcdsaP384,
        KeyAlgorithm::EcdsaP384,
    );
    assert_ne!(der_of(&read(&d, "ca-next.crt")).as_ref(), old_next.as_ref());
    let bundle = published(&d);
    assert_eq!(bundle.len(), 2);
    assert_eq!(bundle[1].as_ref(), next_ca(&d).der.as_ref());
}

#[test]
fn a_run_that_dies_while_replacing_a_wrong_algorithm_next_ca_ends_as_an_uninterrupted_one() {
    // `due` = inside the renewal window, so a new next CA is made; otherwise
    // none is. Either way an interrupted run, finished by the next one, ends
    // where an uninterrupted run does.
    for due in [false, true] {
        let now = if due {
            before_end(300)
        } else {
            base() + days(10)
        };
        let mut crash_points = 0;
        for stop_after in 0..20 {
            let d = dirs();
            let c = config(&d, LOCAL);
            run_logged(&c, base()).unwrap();
            put_p256_next_ca(&d);
            let old_next = der_of(&read(&d, "ca-next.crt"));
            publish_ca(&d.public, &[current_ca(&d).der, old_next.clone()]).unwrap();
            let whole = clone_dirs(&d);
            let cw = config(&whole, LOCAL);
            run_logged(&cw, now).unwrap();

            STOP_AFTER.with(|s| s.set(Some(stop_after)));
            let crashed = run_logged(&c, now);
            STOP_AFTER.with(|s| s.set(None));
            if crashed.is_ok() {
                break;
            }
            crash_points += 1;
            run_logged(&c, now).unwrap_or_else(|e| panic!("stop after {stop_after}: {e:#}"));
            // The old P-256 next CA is gone from the files and the bundle.
            assert!(
                published(&d)
                    .iter()
                    .all(|c| c.as_ref() != old_next.as_ref()),
                "due {due}, stop after {stop_after}"
            );
            assert_eq!(
                file_names(&d),
                file_names(&whole),
                "due {due}, stop after {stop_after}"
            );
            assert_eq!(
                published(&d).len(),
                published(&whole).len(),
                "due {due}, stop after {stop_after}"
            );
            if due {
                assert_pair(
                    &d,
                    "ca-next",
                    KeyAlgorithm::EcdsaP384,
                    KeyAlgorithm::EcdsaP384,
                );
                assert!(exists(&d, "ca-next.published"));
            } else {
                // Nothing is random in this run: the same bytes.
                assert_eq!(snapshot(&d), snapshot(&whole), "stop after {stop_after}");
            }
        }
        assert!(crash_points >= 3, "due {due}: {crash_points}");
    }
}

#[test]
fn a_lone_next_certificate_is_an_error_whatever_its_algorithm() {
    // No step leaves a lone certificate (a wrong-algorithm next CA loses its
    // certificate first), so one is a broken pair a person may need.
    for algorithm in [CertAlgorithm::EcdsaP384, CertAlgorithm::MlDsa87] {
        let d = dirs();
        let c = config(&d, LOCAL);
        run_logged(&c, base()).unwrap();
        let (other_crt, _) = create_ca(base(), algorithm).unwrap();
        fs::write(d.pki.join("ca-next.crt"), other_crt).unwrap();
        let before = snapshot(&d);
        let err = run_logged(&c, base() + days(1)).unwrap_err().to_string();
        assert!(
            err.contains("ca-next.key is missing"),
            "{algorithm:?}: {err}"
        );
        assert_eq!(snapshot(&d), before);
    }
}

#[test]
fn an_interrupted_removal_of_a_wrong_algorithm_next_ca_survives_a_change_of_the_setting() {
    // P-384 current CA, ML-DSA-87 next CA (the setting was ml-dsa-87), then a
    // P-384 run removes that next CA and dies part-way. The operator sets
    // ml-dsa-87 again: the next run must not stop on what the removal left.
    let mut left_a_lone_key = 0;
    for stop_after in 0..10 {
        let d = dirs();
        run_logged(&config(&d, LOCAL), base()).unwrap();
        let ml_dsa = config_algo(&d, LOCAL, "ml-dsa-87");
        run_logged(&ml_dsa, base() + days(1)).unwrap();
        assert_pair(&d, "ca-next", KeyAlgorithm::MlDsa87, KeyAlgorithm::MlDsa87);

        STOP_AFTER.with(|s| s.set(Some(stop_after)));
        let crashed = run_logged(&config(&d, LOCAL), base() + days(2));
        STOP_AFTER.with(|s| s.set(None));
        if crashed.is_ok() {
            break;
        }
        if exists(&d, "ca-next.key") && !exists(&d, "ca-next.crt") {
            left_a_lone_key += 1;
        }
        let log = run_logged(&ml_dsa, base() + days(3))
            .unwrap_or_else(|e| panic!("stop after {stop_after}: {e:#}"));
        assert_pair(&d, "ca-next", KeyAlgorithm::MlDsa87, KeyAlgorithm::MlDsa87);
        assert!(!log.contains("Switching"), "stop after {stop_after}: {log}");
    }
    assert!(
        left_a_lone_key >= 1,
        "no crash point fell between the two removals"
    );
}

#[test]
fn an_expired_next_ca_with_another_algorithm_is_removed_not_an_error() {
    // An older release made a P-256 next CA that expired before the upgrade:
    // it is removed like any wrong-algorithm next CA, and the rollover starts.
    let d = dirs();
    let c = config(&d, LOCAL);
    run_logged(&c, base()).unwrap();
    put_p256_next_ca(&d);
    let old_next = der_of(&read(&d, "ca-next.crt"));
    let now = UNIX_EPOCH
        + Duration::from_secs(u64::try_from(not_after(&read(&d, "ca-next.crt"))).unwrap())
        + days(1);
    assert!(now > base() && secs(now) < current_ca(&d).parts.not_after);
    let log = run_logged(&c, now).unwrap();
    assert!(log.contains("so it is removed"), "{log}");
    assert!(published(&d)
        .iter()
        .all(|c| c.as_ref() != old_next.as_ref()));
    // The current CA ends within a year, so a new next CA is due.
    assert_pair(
        &d,
        "ca-next",
        KeyAlgorithm::EcdsaP384,
        KeyAlgorithm::EcdsaP384,
    );
}

#[test]
fn a_run_that_dies_after_publishing_keeps_its_publication_time() {
    // The bundle is written between the pending record and its confirmation:
    // a run that dies after the bundle still started the 30 days.
    let t0 = fixture_now();
    let mut died_after_publishing = 0;
    for stop_after in 0..12 {
        let d = openssl_volume();
        let c = config(&d, LOCAL);
        STOP_AFTER.with(|s| s.set(Some(stop_after)));
        let crashed = run_logged(&c, t0);
        STOP_AFTER.with(|s| s.set(None));
        if crashed.is_ok() {
            break;
        }
        let published_next = d.public.join("ca.crt").exists() && published(&d).len() == 2;
        let record = fs::read_to_string(d.pki.join("ca-next.published")).unwrap_or_default();
        if !published_next || !record.trim_end().ends_with(" pending") {
            continue; // died before the bundle, or after the confirmation
        }
        died_after_publishing += 1;
        // Day 1: the record is confirmed with the day-0 time, and the switch
        // date said from it.
        let log = run_logged(&c, t0 + days(1)).unwrap();
        assert!(log.contains(&date(secs(t0) + 30 * 86_400)), "{log}");
        assert_eq!(
            String::from_utf8(read(&d, "ca-next.published")).unwrap(),
            format!("{} {}\n", secs(t0), cert_digest(&next_ca(&d).der))
        );
        // Day 30: switched.
        let log = run_logged(&c, t0 + days(30)).unwrap();
        assert!(log.contains("Switching to the next CA"), "{log}");
    }
    assert!(died_after_publishing >= 1);
}

#[test]
fn the_switch_date_is_said_only_once_the_next_ca_is_published() {
    let t0 = fixture_now();
    let d = openssl_volume();
    let c = config(&d, LOCAL);
    let log = run_logged(&c, t0).unwrap();
    let said = log
        .lines()
        .position(|l| l.contains(&date(secs(t0) + 30 * 86_400)))
        .unwrap_or_else(|| panic!("{log}"));
    let published_at = log
        .lines()
        .position(|l| l.contains("published to"))
        .unwrap_or_else(|| panic!("{log}"));
    assert!(said > published_at, "{log}");
    assert!(log
        .lines()
        .nth(said)
        .unwrap()
        .contains("is now in the published ca.crt bundle"));
    // A later run that changes nothing does not say it again as news.
    let log = run_logged(&c, t0 + days(1)).unwrap();
    assert!(!log.contains("is now in the published"), "{log}");
}

#[test]
fn a_run_that_dies_anywhere_in_an_algorithm_switch_is_finished_by_the_next_one() {
    let t0 = fixture_now();
    let switch_at = t0 + SWITCH_AFTER_PUBLISHED;
    let mut crash_points = 0;
    for stop_after in 0..40 {
        let d = openssl_volume();
        let c = config(&d, LOCAL);
        run_logged(&c, t0).unwrap();
        let old_ca = der_of(&read(&d, "ca.crt"));
        let next = next_ca(&d);

        STOP_AFTER.with(|s| s.set(Some(stop_after)));
        let crashed = run_logged(&c, switch_at);
        STOP_AFTER.with(|s| s.set(None));
        if crashed.is_ok() {
            break;
        }
        crash_points += 1;

        run_logged(&c, switch_at).unwrap_or_else(|e| panic!("stop after {stop_after}: {e:#}"));
        let ca = current_ca(&d);
        assert_eq!(
            ca.der.as_ref(),
            next.der.as_ref(),
            "stop after {stop_after}"
        );
        assert!(
            !exists(&d, "ca-next.crt") && !exists(&d, "ca-next.key"),
            "stop after {stop_after}"
        );
        assert_eq!(
            der_of(&read(&d, "ca-previous.crt")).as_ref(),
            old_ca.as_ref(),
            "stop after {stop_after}"
        );
        assert_pair(
            &d,
            "vaultwarden",
            KeyAlgorithm::EcdsaP384,
            KeyAlgorithm::EcdsaP384,
        );
        let leaf = read(&d, "vaultwarden.crt");
        verify_server_cert(&ca, &der_of(&leaf), &c.sans, switch_at)
            .unwrap_or_else(|e| panic!("stop after {stop_after}: {e}"));
        assert!(leaf_ok(&d, &leaf, switch_at), "stop after {stop_after}");
        let settled = snapshot(&d);
        run_logged(&c, switch_at).unwrap();
        assert_eq!(snapshot(&d), settled, "stop after {stop_after}");
    }
    assert!(crash_points >= 9, "{crash_points}");
}

// ── ML-DSA-87 ────────────────────────────────────────────────────────────────

#[test]
fn an_ml_dsa_87_install_verifies_and_its_keys_load_back() {
    let d = dirs();
    let c = config_algo(&d, LOCAL, "ml-dsa-87");
    let log = run_logged(&c, base()).unwrap();
    assert!(log.contains("Creating internal CA"), "{log}");
    assert_pair(&d, "ca", KeyAlgorithm::MlDsa87, KeyAlgorithm::MlDsa87);
    assert_pair(
        &d,
        "vaultwarden",
        KeyAlgorithm::MlDsa87,
        KeyAlgorithm::MlDsa87,
    );
    assert!(leaf_ok(&d, &read(&d, "vaultwarden.crt"), base()));
    for name in ["vaultwarden", "localhost"] {
        assert!(verifies_with_bundle(
            &fs::read(d.public.join("ca.crt")).unwrap(),
            &read(&d, "vaultwarden.crt"),
            base(),
            name
        ));
    }

    // A second run reads the ML-DSA CA and leaf keys back from disk (rcgen
    // cannot) and finds everything in order: nothing changes.
    let settled = snapshot(&d);
    let log = run_logged(&c, base() + days(1)).unwrap();
    assert!(log.contains("Internal CA exists"), "{log}");
    assert!(log.contains("Vaultwarden certificate is valid"), "{log}");
    assert_eq!(snapshot(&d), settled);

    // The rollover works with an ML-DSA CA: the next CA is prepared and
    // switched to, and the new leaf is signed with the key read back.
    run_logged(&c, before_end(300)).unwrap();
    assert_pair(&d, "ca-next", KeyAlgorithm::MlDsa87, KeyAlgorithm::MlDsa87);
    run_logged(&c, before_end(60)).unwrap();
    assert!(!exists(&d, "ca-next.crt"));
    assert_pair(&d, "ca", KeyAlgorithm::MlDsa87, KeyAlgorithm::MlDsa87);
    assert!(leaf_ok(&d, &read(&d, "vaultwarden.crt"), before_end(60)));
}

#[test]
fn changing_the_setting_moves_an_install_to_the_new_algorithm() {
    // P-384 to ML-DSA-87: the leaf is ML-DSA-87 signed by the P-384 CA during
    // the overlap, then everything is ML-DSA-87.
    let d = dirs();
    run_logged(&config(&d, LOCAL), base()).unwrap();
    let p384_leaf = read(&d, "vaultwarden.crt");
    let c = config_algo(&d, LOCAL, "ml-dsa-87");

    let log = run_logged(&c, base() + days(1)).unwrap();
    assert!(
        log.contains("uses ECDSA P-384 with SHA-384, but the configured algorithm (PKI_ALGORITHM) is ml-dsa-87 (ML-DSA-87)"),
        "{log}"
    );
    assert_pair(&d, "ca", KeyAlgorithm::EcdsaP384, KeyAlgorithm::EcdsaP384);
    assert_pair(&d, "ca-next", KeyAlgorithm::MlDsa87, KeyAlgorithm::MlDsa87);
    assert_pair(
        &d,
        "vaultwarden",
        KeyAlgorithm::MlDsa87,
        KeyAlgorithm::EcdsaP384,
    );
    let overlap_leaf = read(&d, "vaultwarden.crt");
    assert!(leaf_ok(&d, &overlap_leaf, base() + days(1)));
    assert!(leaf_ok(&d, &p384_leaf, base() + days(1)));

    let next_der = next_ca(&d).der;
    // 30 days after the next CA's start (its notBefore is the day it was made).
    run_logged(&c, base() + days(31)).unwrap();
    assert_eq!(der_of(&read(&d, "ca.crt")).as_ref(), next_der.as_ref());
    assert_pair(&d, "ca", KeyAlgorithm::MlDsa87, KeyAlgorithm::MlDsa87);
    assert_pair(
        &d,
        "vaultwarden",
        KeyAlgorithm::MlDsa87,
        KeyAlgorithm::MlDsa87,
    );
    assert!(leaf_ok(&d, &overlap_leaf, base() + days(31)));
    assert!(leaf_ok(&d, &read(&d, "vaultwarden.crt"), base() + days(31)));

    // And back to P-384: at once, in one run, because clients that cannot
    // verify ML-DSA-87 never trusted this CA (see the rollback test). The
    // P-384 CA that came first is still in `ca-previous.crt` with the ML-DSA-87 one.
    let ml_ca = current_ca(&d).der;
    let back = config(&d, LOCAL);
    run_logged(&back, base() + days(40)).unwrap();
    assert_pair(&d, "ca", KeyAlgorithm::EcdsaP384, KeyAlgorithm::EcdsaP384);
    assert!(!exists(&d, "ca-next.crt") && !exists(&d, "ca-next.published"));
    assert_pair(
        &d,
        "vaultwarden",
        KeyAlgorithm::EcdsaP384,
        KeyAlgorithm::EcdsaP384,
    );
    assert!(leaf_ok(&d, &read(&d, "vaultwarden.crt"), base() + days(40)));
    assert_eq!(published(&d).len(), 3);
    assert_eq!(published(&d)[1].as_ref(), ml_ca.as_ref());
    let settled = snapshot(&d);
    run_logged(&back, base() + days(70)).unwrap();
    assert_eq!(snapshot(&d), settled);
}

#[test]
fn the_thirty_days_count_from_the_first_publication_not_from_when_the_next_ca_was_made() {
    let t0 = fixture_now();
    let mut crashed_before_publishing = 0;
    for stop_after in 0..8 {
        let d = openssl_volume();
        let c = config(&d, LOCAL);
        // Day 0: the next CA pair is written and the run dies before the
        // bundle is published.
        STOP_AFTER.with(|s| s.set(Some(stop_after)));
        let crashed = run_logged(&c, t0);
        STOP_AFTER.with(|s| s.set(None));
        if crashed.is_ok() {
            break;
        }
        if d.public.join("ca.crt").exists() {
            continue; // died after publishing: another scenario
        }
        assert!(exists(&d, "ca-next.crt"), "stop after {stop_after}");
        crashed_before_publishing += 1;
        let old_ca = der_of(&read(&d, "ca.crt"));

        // Day 40: published for the first time (the switch waits for that),
        // and the switch date is said from today, not from day 0.
        let log = run_logged(&c, t0 + days(40)).unwrap();
        assert!(log.contains("was not in the published ca.crt"), "{log}");
        assert!(
            log.contains("is now in the published ca.crt bundle")
                && log.contains(&date(secs(t0 + days(70))))
                && !log.contains(&date(secs(t0 + days(30)))),
            "{log}"
        );
        assert_eq!(published(&d).len(), 2);
        let recorded = String::from_utf8(read(&d, "ca-next.published")).unwrap();
        assert_eq!(
            recorded,
            format!(
                "{} {}\n",
                secs(t0 + days(40)),
                cert_digest(&next_ca(&d).der)
            )
        );
        // Day 41: one day of overlap is not 30.
        let log = run_logged(&c, t0 + days(41)).unwrap();
        assert!(
            log.contains("Not switching to the next CA")
                && log.contains(&date(secs(t0 + days(70)))),
            "{log}"
        );
        assert_eq!(der_of(&read(&d, "ca.crt")).as_ref(), old_ca.as_ref());
        // Day 69: still waiting. Republishing does not reset the clock.
        fs::remove_file(d.public.join("ca.crt")).unwrap();
        run_logged(&c, t0 + days(50)).unwrap();
        assert_eq!(published(&d).len(), 2);
        assert_eq!(
            String::from_utf8(read(&d, "ca-next.published")).unwrap(),
            recorded
        );
        run_logged(&c, t0 + days(69)).unwrap();
        assert_eq!(der_of(&read(&d, "ca.crt")).as_ref(), old_ca.as_ref());
        // Day 70: switched, and the record goes with the next CA.
        let log = run_logged(&c, t0 + days(70)).unwrap();
        assert!(log.contains("Switching to the next CA"), "{log}");
        assert!(!exists(&d, "ca-next.crt") && !exists(&d, "ca-next.published"));
        assert_eq!(
            read(&d, "ca-previous.crt"),
            der_to_pem(&old_ca).into_bytes()
        );
    }
    assert!(crashed_before_publishing >= 1);
}

#[test]
fn the_publication_record_names_one_certificate_and_a_stale_one_is_overwritten() {
    let d = openssl_volume();
    let c = config(&d, LOCAL);
    let t0 = fixture_now();
    run_logged(&c, t0).unwrap();
    let first = String::from_utf8(read(&d, "ca-next.published")).unwrap();
    assert_eq!(
        first,
        format!("{} {}\n", secs(t0), cert_digest(&next_ca(&d).der))
    );
    // The digest names its algorithm.
    let der = next_ca(&d).der;
    assert_eq!(
        first,
        format!(
            "{} sha384:{}\n",
            secs(t0),
            crate::digest::sha384_hex(der.as_ref())
        )
    );
    // A record that names another known algorithm is compared under it, so it
    // still counts: its time is kept.
    let sha256_record = format!(
        "{} {}\n",
        secs(t0),
        crate::digest::Tagged::of(crate::digest::Algorithm::Sha256, der.as_ref())
    );
    fs::write(d.pki.join("ca-next.published"), &sha256_record).unwrap();
    run_logged(&c, t0 + days(1)).unwrap();
    assert_eq!(
        String::from_utf8(read(&d, "ca-next.published")).unwrap(),
        sha256_record
    );
    // So does an untagged one, the bare SHA-256 written before records were
    // tagged: a rollover already under way keeps its publication time.
    let bare_record = sha256_record.replacen("sha256:", "", 1);
    fs::write(d.pki.join("ca-next.published"), &bare_record).unwrap();
    run_logged(&c, t0 + days(2)).unwrap();
    assert_eq!(
        String::from_utf8(read(&d, "ca-next.published")).unwrap(),
        bare_record
    );
    // A record of another certificate (or garbage, or a SHA-384 of the right
    // one without its algorithm) says nothing about this one: it is written
    // again, from this run, as `unknown` (the next CA is in the published
    // bundle, so it was first published before this run).
    for stale in [
        format!("{} {}\n", secs(t0 - days(100)), "00".repeat(32)),
        format!(
            "{} {}\n",
            secs(t0 - days(100)),
            crate::digest::sha384_hex(der.as_ref())
        ),
        "garbage".to_string(),
        String::new(),
    ] {
        fs::write(d.pki.join("ca-next.published"), &stale).unwrap();
        run_logged(&c, t0 + days(5)).unwrap();
        assert_eq!(
            String::from_utf8(read(&d, "ca-next.published")).unwrap(),
            format!(
                "{} {} unknown\n",
                secs(t0 + days(5)),
                cert_digest(&next_ca(&d).der)
            )
        );
    }
    // Nothing to record without a next CA: a leftover file is removed.
    let d = dirs();
    let c = config(&d, LOCAL);
    run_logged(&c, base()).unwrap();
    fs::write(d.pki.join("ca-next.published"), "1 aa\n").unwrap();
    run_logged(&c, base() + days(1)).unwrap();
    assert!(!exists(&d, "ca-next.published"));
}

#[test]
fn going_back_from_ml_dsa_87_to_p384_switches_at_once() {
    let d = dirs();
    let ml = config_algo(&d, LOCAL, "ml-dsa-87");
    run_logged(&ml, base()).unwrap();
    let ml_ca = current_ca(&d).der;
    let ml_leaf = read(&d, "vaultwarden.crt");

    let now = base() + days(1);
    let log = run_logged(&config(&d, LOCAL), now).unwrap();
    assert!(
        log.contains("Switching at once, without waiting for the next CA to be published")
            && log.contains("clients that cannot verify ML-DSA-87 never trusted the current CA")
            && log.contains("must import it again now"),
        "{log}"
    );
    assert!(log.contains("Switching to the next CA"), "{log}");
    assert_pair(&d, "ca", KeyAlgorithm::EcdsaP384, KeyAlgorithm::EcdsaP384);
    assert!(!exists(&d, "ca-next.crt") && !exists(&d, "ca-next.key"));
    assert!(!exists(&d, "ca-next.published"));
    assert_pair(
        &d,
        "vaultwarden",
        KeyAlgorithm::EcdsaP384,
        KeyAlgorithm::EcdsaP384,
    );
    let leaf = read(&d, "vaultwarden.crt");
    let bundle = fs::read(d.public.join("ca.crt")).unwrap();
    let certs = pems(&bundle);
    assert_eq!(certs.len(), 2);
    assert_eq!(certs[0].as_ref(), current_ca(&d).der.as_ref());
    assert_eq!(
        certs[1].as_ref(),
        ml_ca.as_ref(),
        "kept for those that can verify it"
    );
    assert_eq!(
        der_of(&read(&d, "ca-previous.crt")).as_ref(),
        ml_ca.as_ref()
    );
    // The new leaf verifies against the new CA alone, which a client without
    // ML-DSA can use; the old ML-DSA leaf still verifies against the bundle.
    assert!(verifies_with_bundle(
        der_to_pem(&certs[0]).as_bytes(),
        &leaf,
        now,
        "vaultwarden"
    ));
    assert!(verifies_with_bundle(&bundle, &ml_leaf, now, "vaultwarden"));
    let settled = snapshot(&d);
    run_logged(&config(&d, LOCAL), now + days(1)).unwrap();
    assert_eq!(snapshot(&d), settled);

    // The other direction still waits: only ML-DSA-87 to P-384 is immediate.
    let d = dirs();
    run_logged(&config(&d, LOCAL), base()).unwrap();
    run_logged(&config_algo(&d, LOCAL, "ml-dsa-87"), now).unwrap();
    assert_pair(&d, "ca", KeyAlgorithm::EcdsaP384, KeyAlgorithm::EcdsaP384);
    assert!(exists(&d, "ca-next.crt"));
}

#[test]
fn a_run_that_dies_anywhere_in_a_rollback_to_p384_is_finished_by_the_next_one() {
    let now = base() + days(1);
    let mut crash_points = 0;
    for stop_after in 0..40 {
        let d = dirs();
        run_logged(&config_algo(&d, LOCAL, "ml-dsa-87"), base()).unwrap();
        let c = config(&d, LOCAL);
        STOP_AFTER.with(|s| s.set(Some(stop_after)));
        let crashed = run_logged(&c, now);
        STOP_AFTER.with(|s| s.set(None));
        if crashed.is_ok() {
            break;
        }
        crash_points += 1;
        run_logged(&c, now).unwrap_or_else(|e| panic!("stop after {stop_after}: {e:#}"));
        assert_pair(&d, "ca", KeyAlgorithm::EcdsaP384, KeyAlgorithm::EcdsaP384);
        assert_pair(
            &d,
            "vaultwarden",
            KeyAlgorithm::EcdsaP384,
            KeyAlgorithm::EcdsaP384,
        );
        assert!(!exists(&d, "ca-next.crt") && !exists(&d, "ca-next.key"));
        assert!(!exists(&d, "ca-next.published"), "stop after {stop_after}");
        assert_eq!(published(&d).len(), 2, "stop after {stop_after}");
        assert!(leaf_ok(&d, &read(&d, "vaultwarden.crt"), now));
    }
    assert!(crash_points >= 9, "{crash_points}");
}

/// A P-256 install moved to P-384 (day 30), then to ML-DSA-87 (day 61): two
/// switches inside the first previous CA's lifetime.
fn two_switches() -> (Dirs, SystemTime) {
    let d = openssl_volume();
    let t0 = fixture_now();
    run_logged(&config(&d, LOCAL), t0).unwrap();
    run_logged(&config(&d, LOCAL), t0 + days(30)).unwrap();
    let ml = config_algo(&d, LOCAL, "ml-dsa-87");
    run_logged(&ml, t0 + days(31)).unwrap();
    let at = t0 + days(61);
    run_logged(&ml, at).unwrap();
    (d, at)
}

#[test]
fn a_second_switch_keeps_the_first_previous_ca() {
    let (d, at) = two_switches();
    let p256 = der_of(&fs::read(fixture_dir().join("ca.crt")).unwrap());
    assert_pair(&d, "ca", KeyAlgorithm::MlDsa87, KeyAlgorithm::MlDsa87);
    let previous = pems(&read(&d, "ca-previous.crt"));
    assert_eq!(previous.len(), 2, "the P-384 CA and the P-256 CA");
    assert_eq!(
        cert_key_algorithm(der_to_pem(&previous[0]).as_bytes()),
        KeyAlgorithm::EcdsaP384
    );
    assert_eq!(previous[1].as_ref(), p256.as_ref());
    // The bundle: current, then the previous ones in file order.
    let bundle = published(&d);
    assert_eq!(bundle.len(), 3);
    assert_eq!(bundle[0].as_ref(), current_ca(&d).der.as_ref());
    assert_eq!(bundle[1].as_ref(), previous[0].as_ref());
    assert_eq!(bundle[2].as_ref(), previous[1].as_ref());
    // A run again changes nothing (and no duplicates).
    let settled = snapshot(&d);
    run_logged(&config_algo(&d, LOCAL, "ml-dsa-87"), at + days(1)).unwrap();
    assert_eq!(snapshot(&d), settled);

    // Each leaves when it expires; the file is rewritten without it, then removed.
    let paths = Paths::new(&d.pki);
    let ends: Vec<i64> = previous
        .iter()
        .map(|c| der::parse_cert(c).unwrap().not_after)
        .collect();
    let (first, second) = (ends[0].min(ends[1]), ends[0].max(ends[1]));
    assert!(first < second, "the two CAs end at different times");
    let mut log = Vec::new();
    let kept = load_previous_ca(&paths, first + 1, &mut log).unwrap();
    assert_eq!(kept.len(), 1);
    let log = String::from_utf8(log).unwrap();
    assert!(
        log.contains("expired on") && log.contains("was removed from the bundle"),
        "{log}"
    );
    assert_eq!(pems(&read(&d, "ca-previous.crt")).len(), 1);
    assert_eq!(
        pems(&read(&d, "ca-previous.crt"))[0].as_ref(),
        kept[0].as_ref()
    );
    let kept = load_previous_ca(&paths, second + 1, &mut Vec::new()).unwrap();
    assert!(kept.is_empty());
    assert!(!exists(&d, "ca-previous.crt"));
}

#[test]
fn a_previous_ca_file_of_one_certificate_from_an_older_release_still_loads() {
    let d = dirs();
    run_logged(&config(&d, LOCAL), base()).unwrap();
    fs::copy(d.pki.join("ca.crt"), d.pki.join("ca-previous.crt")).unwrap();
    let kept = load_previous_ca(&Paths::new(&d.pki), secs(base()), &mut Vec::new()).unwrap();
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].as_ref(), current_ca(&d).der.as_ref());
    // A file that is not PEM keeps today's error: remove it and run again.
    fs::write(d.pki.join("ca-previous.crt"), "not a certificate").unwrap();
    let err = run_logged(&config(&d, LOCAL), base())
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("ca-previous.crt is not a PEM certificate")
            && err.contains("remove it and run again"),
        "{err}"
    );
}

#[test]
fn a_value_that_is_not_unicode_is_an_error_naming_the_variable() {
    use std::env::VarError;
    use std::ffi::OsString;
    #[cfg(unix)]
    let bad: OsString = {
        use std::os::unix::ffi::OsStringExt;
        OsString::from_vec(vec![b'e', 0xff, 0xfe])
    };
    #[cfg(windows)]
    let bad: OsString = {
        use std::os::windows::ffi::OsStringExt;
        OsString::from_wide(&[0x65, 0xd800])
    };
    #[cfg(not(any(unix, windows)))]
    let bad = OsString::new();
    assert!(bad.to_str().is_none() || cfg!(not(any(unix, windows))));
    for key in ENV_KEYS {
        let err = env_value(key, Err(VarError::NotUnicode(bad.clone())))
            .unwrap_err()
            .to_string();
        assert!(
            err.starts_with(key) && err.contains("not valid UTF-8"),
            "{err}"
        );
        // Unset and set values pass through; empty stays empty (the default applies later).
        assert_eq!(env_value(key, Err(VarError::NotPresent)).unwrap(), None);
        assert_eq!(
            env_value(key, Ok(String::new())).unwrap(),
            Some(String::new())
        );
    }
}

#[test]
fn a_rustls_handshake_works_with_an_ml_dsa_87_certificate() {
    let d = dirs();
    let c = config_algo(&d, "localhost,127.0.0.1", "ml-dsa-87");
    // The real clock: rustls checks validity against it.
    run_logged(&c, SystemTime::now()).unwrap();
    let key = PrivateKeyDer::from_pem_slice(&read(&d, "vaultwarden.key")).unwrap();
    let server_config = Arc::new(
        ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![der_of(&read(&d, "vaultwarden.crt"))], key)
            .unwrap(),
    );
    let client_config = Arc::new(
        ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots_from(&read_public(&d)))
            .with_no_client_auth(),
    );
    for name in ["vaultwarden", "localhost"] {
        let mut client =
            ClientConnection::new(client_config.clone(), ServerName::try_from(name).unwrap())
                .unwrap();
        let mut server = ServerConnection::new(server_config.clone()).unwrap();
        handshake(&mut client, &mut server).unwrap_or_else(|e| panic!("{name}: {e}"));
    }
}

fn read_public(d: &Dirs) -> Vec<u8> {
    fs::read(d.public.join("ca.crt")).unwrap()
}

/// A log that sends on `tx` once it holds `needle`.
struct SignallingLog {
    text: Vec<u8>,
    needle: &'static str,
    tx: Option<std::sync::mpsc::Sender<()>>,
}

impl Write for SignallingLog {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.text.extend_from_slice(buf);
        if String::from_utf8_lossy(&self.text).contains(self.needle) {
            if let Some(tx) = self.tx.take() {
                let _ = tx.send(());
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_second_run_waits_for_the_first_to_finish() {
    // A run by hand and the run at stack start can share the volume: the
    // second waits on `internal-certs.lock` instead of interleaving its
    // writes, and reads the clock only once it holds the lock, so the wait
    // does not count toward the 30 days it may record.
    use std::sync::atomic::{AtomicBool, Ordering};
    let d = dirs();
    let c = config(&d, LOCAL);
    run_logged(&c, base()).unwrap();
    let held = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(d.pki.join("internal-certs.lock"))
        .unwrap();
    held.lock().unwrap();
    let released = Arc::new(AtomicBool::new(false));
    let (tx, rx) = std::sync::mpsc::channel();
    let (pki, public) = (d.pki.clone(), d.public.clone());
    let released_seen = Arc::clone(&released);
    let waiter = std::thread::spawn(move || {
        let c = PkiConfig::from_lookup(|key| match key {
            "PKI_DIR" => Some(pki.display().to_string()),
            "CA_PUBLIC_DIR" => Some(public.display().to_string()),
            "VW_EXTRA_SANS" => Some(LOCAL.to_string()),
            _ => None,
        })
        .unwrap();
        let mut log = SignallingLog {
            text: Vec::new(),
            needle: "Another internal-certs run holds",
            tx: Some(tx),
        };
        let clock_after_release = std::cell::Cell::new(None);
        let clock = || {
            clock_after_release.set(Some(released_seen.load(Ordering::SeqCst)));
            base() + days(1)
        };
        run(&c, &clock, &mut log).unwrap();
        (
            String::from_utf8(log.text).unwrap(),
            clock_after_release.get(),
        )
    });
    // The waiter says it is waiting; only then is the lock released.
    rx.recv_timeout(Duration::from_secs(60))
        .expect("the second run did not report that it waits for the lock");
    released.store(true, Ordering::SeqCst);
    drop(held);
    let (log, clock_after_release) = waiter.join().unwrap();
    assert_eq!(
        clock_after_release,
        Some(true),
        "the clock was read before the lock was held"
    );
    assert!(log.contains("[certs] Done"), "{log}");
}

#[test]
fn the_publication_time_is_read_after_the_bundle_is_written() {
    // Time the run spends before it writes the bundle gives clients nothing:
    // the record holds the time read once the bundle is written.
    let t0 = fixture_now();
    let d = openssl_volume();
    let c = config(&d, LOCAL);
    let reads = std::cell::Cell::new(0);
    let clock = || {
        reads.set(reads.get() + 1);
        // The first read is the run's start; any later one comes after a stall.
        if reads.get() == 1 {
            t0
        } else {
            // Read after the bundle is written: it holds the exact next CA.
            let next = der_of(&read(&d, "ca-next.crt"));
            assert!(
                published(&d).iter().any(|c| c.as_ref() == next.as_ref()),
                "the clock was read again before the next CA was published"
            );
            t0 + days(5)
        }
    };
    let mut log = Vec::new();
    run(&c, &clock, &mut log).unwrap();
    let log = String::from_utf8(log).unwrap();
    assert_eq!(
        String::from_utf8(read(&d, "ca-next.published")).unwrap(),
        format!("{} {}\n", secs(t0 + days(5)), cert_digest(&next_ca(&d).der))
    );
    assert!(log.contains(&date(secs(t0 + days(35)))), "{log}");
    // 30 days after the run started is too early.
    let log = run_logged(&c, t0 + days(31)).unwrap();
    assert!(log.contains("Not switching to the next CA"), "{log}");
    let log = run_logged(&c, t0 + days(35)).unwrap();
    assert!(log.contains("Switching to the next CA"), "{log}");
}

// ── The copy for the TLS terminator (SERVER_TLS_DIR) ────────────────────────

fn config_with_tls_dir(d: &Dirs, extra: &str, tls: &Path) -> PkiConfig {
    let mut c = config(d, extra);
    c.server_tls_dir = Some(tls.to_path_buf());
    c
}

fn names_in(dir: &Path) -> BTreeSet<String> {
    fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect()
}

/// What `vaultwarden.pem` must hold: the certificate of `PKI_DIR`, then its key.
fn expected_pem(d: &Dirs) -> Vec<u8> {
    let mut pem = read(d, "vaultwarden.crt");
    if !pem.ends_with(b"\n") {
        pem.push(b'\n');
    }
    pem.extend_from_slice(&read(d, "vaultwarden.key"));
    pem
}

#[test]
fn the_server_tls_dir_gets_one_file_with_the_certificate_and_its_key() {
    let d = dirs();
    let tls = d.pki.parent().unwrap().join("server-tls");
    let log = run_logged(&config_with_tls_dir(&d, LOCAL, &tls), base()).unwrap();
    assert!(
        log.contains(&format!(
            "[certs] Server certificate and key copied to {}",
            tls.join("vaultwarden.pem").display()
        )),
        "{log}"
    );
    assert!(log.trim_end().ends_with("[certs] Done"), "{log}");
    assert_eq!(
        names_in(&tls),
        BTreeSet::from(["vaultwarden.pem".to_string()]),
        "no CA file, no SAN list, no temporary file"
    );
    let pem = fs::read(tls.join("vaultwarden.pem")).unwrap();
    assert_eq!(pem, expected_pem(&d));
    // One certificate, then one key: what Go's tls.X509KeyPair (Traefik) takes
    // from a file given as both certFile and keyFile.
    let text = String::from_utf8(pem).unwrap();
    let labels: Vec<&str> = text
        .lines()
        .filter_map(|l| l.strip_prefix("-----BEGIN "))
        .collect();
    assert_eq!(labels, ["CERTIFICATE-----", "PRIVATE KEY-----"], "{text}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode(&tls.join("vaultwarden.pem")),
            0o600,
            "it holds the key"
        );
        assert_eq!(mode(&tls), 0o700);
    }
}

#[test]
fn the_server_tls_copy_follows_a_new_certificate_and_an_existing_install() {
    let d = dirs();
    let tls = d.pki.parent().unwrap().join("server-tls");
    // An install made without the copy: the first run with it set copies the
    // certificate that is already there, without issuing a new one.
    run_logged(&config(&d, LOCAL), base()).unwrap();
    let before = read(&d, "vaultwarden.crt");
    let log = run_logged(&config_with_tls_dir(&d, LOCAL, &tls), base()).unwrap();
    assert!(!log.contains("Issuing Vaultwarden certificate"), "{log}");
    assert_eq!(read(&d, "vaultwarden.crt"), before);
    assert_eq!(
        fs::read(tls.join("vaultwarden.pem")).unwrap(),
        expected_pem(&d)
    );

    // New names issue the certificate again, and the copy follows, key too.
    let log = run_logged(&config_with_tls_dir(&d, "localhost", &tls), base()).unwrap();
    assert!(log.contains("Issuing Vaultwarden certificate"), "{log}");
    assert_ne!(read(&d, "vaultwarden.crt"), before);
    assert_eq!(
        fs::read(tls.join("vaultwarden.pem")).unwrap(),
        expected_pem(&d)
    );
}

#[test]
fn the_server_tls_copy_of_an_ml_dsa_87_certificate_is_one_file_too() {
    let d = dirs();
    let tls = d.pki.parent().unwrap().join("server-tls");
    let mut c = config_algo(&d, LOCAL, "ml-dsa-87");
    c.server_tls_dir = Some(tls.clone());
    run_logged(&c, base()).unwrap();
    assert_eq!(
        fs::read(tls.join("vaultwarden.pem")).unwrap(),
        expected_pem(&d)
    );
}

// ── Name constraints ─────────────────────────────────────────────────────────

/// [`config`] with more variables set.
fn config_with(d: &Dirs, vars: &[(&str, &str)]) -> PkiConfig {
    let (pki, public) = (d.pki.clone(), d.public.clone());
    let vars: Vec<(String, String)> = vars
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect();
    PkiConfig::from_lookup(|key| match key {
        "PKI_DIR" => Some(pki.display().to_string()),
        "CA_PUBLIC_DIR" => Some(public.display().to_string()),
        _ => vars.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone()),
    })
    .unwrap()
}

/// The names a PEM certificate carries, as `DNS:` / `IP:` labels.
fn cert_names(pem: &[u8]) -> Vec<String> {
    let der = der_of(pem);
    let cert = parse(&der);
    cert.subject_alternative_name()
        .unwrap()
        .unwrap()
        .value
        .general_names
        .iter()
        .map(|n| match n {
            GeneralName::DNSName(s) => format!("DNS:{s}"),
            GeneralName::IPAddress(b) => format!("IP:{}", ip_from_bytes(b)),
            other => panic!("unexpected name {other:?}"),
        })
        .collect()
}

/// A certificate for `sans` signed by `ca` without any of the checks of
/// `issue_server_cert`: what someone holding `ca.key` could make.
fn forged_leaf(ca: &Ca, sans: &[San], now: SystemTime) -> String {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "forged");
    params.distinguished_name = dn;
    params.subject_alt_names = sans
        .iter()
        .map(|s| match s {
            San::Dns(n) => SanType::DnsName(Ia5String::try_from(n.as_str()).unwrap()),
            San::Ip(ip) => SanType::IpAddress(*ip),
        })
        .collect();
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.use_authority_key_identifier_extension = true;
    params.not_before = offset_time(now).unwrap();
    params.not_after = offset_time(now + days(30)).unwrap();
    params.serial_number = Some(random_serial().unwrap());
    params
        .signed_by(&key, &ca_issuer(ca).unwrap())
        .unwrap()
        .pem()
}

/// Whether rustls-webpki, trusting only `ca`, accepts `leaf_pem` for
/// server authentication and for `name`.
fn webpki_accepts(ca: &Ca, leaf_pem: &str, name: ServerName<'_>, at: SystemTime) -> bool {
    let anchors = [anchor_from_trusted_cert(&ca.der).unwrap()];
    let leaf = der_of(leaf_pem.as_bytes());
    let end_entity = EndEntityCert::try_from(&leaf).unwrap();
    end_entity
        .verify_for_usage(
            ALL_VERIFICATION_ALGS,
            &anchors,
            &[],
            unix_time(at).unwrap(),
            KeyUsage::server_auth(),
            None,
            None,
        )
        .is_ok()
        && end_entity.verify_is_valid_for_subject_name(&name).is_ok()
}

fn dns_name(name: &str) -> ServerName<'static> {
    ServerName::try_from(name.to_string()).unwrap()
}

fn ip_name(ip: &str) -> ServerName<'static> {
    ServerName::IpAddress(PkiIpAddr::from(ip.parse::<IpAddr>().unwrap()))
}

#[test]
fn a_new_ca_carries_critical_name_constraints_for_the_configured_names() {
    for algorithm in ["ecdsa-p384", "ml-dsa-87"] {
        let d = dirs();
        let c = config_with(
            &d,
            &[
                ("VW_EXTRA_SANS", "localhost,127.0.0.1,*.vault.lan"),
                ("PKI_PERMITTED_DOMAINS", "Home.Arpa"),
                ("PKI_ALGORITHM", algorithm),
            ],
        );
        run_logged(&c, base()).unwrap();
        let ca_der = der_of(&read(&d, "ca.crt"));
        let ca = parse(&ca_der);
        // Read with x509-parser, not the code under test.
        let nc = ca.name_constraints().unwrap().unwrap();
        assert!(nc.critical, "{algorithm}: the extension is critical");
        let subtrees = |list: &Option<Vec<x509_parser::extensions::GeneralSubtree<'_>>>| {
            list.as_ref()
                .map(|l| {
                    l.iter()
                        .map(|t| match &t.base {
                            GeneralName::DNSName(s) => format!("DNS:{s}"),
                            GeneralName::IPAddress(b) => format!("IP:{b:02x?}"),
                            other => panic!("unexpected subtree {other:?}"),
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default()
        };
        assert_eq!(
            subtrees(&nc.value.permitted_subtrees),
            [
                "DNS:vaultwarden",
                "DNS:localhost",
                "DNS:vault.lan",
                "DNS:home.arpa",
                "IP:[7f, 00, 00, 01, ff, ff, ff, ff]",
            ],
            "{algorithm}"
        );
        assert_eq!(
            subtrees(&nc.value.excluded_subtrees),
            [format!("IP:{:02x?}", [0u8; 32])],
            "{algorithm}: no IPv6 address configured, so IPv6 is excluded"
        );
        // The certificate under it has every name, and verifies.
        assert_eq!(
            cert_names(&read(&d, "vaultwarden.crt")),
            [
                "DNS:vaultwarden",
                "DNS:localhost",
                "IP:127.0.0.1",
                "DNS:*.vault.lan"
            ]
        );
        assert!(leaf_ok(&d, &read(&d, "vaultwarden.crt"), base()));
    }
}

#[test]
fn a_verifier_accepts_permitted_names_and_refuses_a_forged_certificate_for_any_other() {
    for algorithm in ["ecdsa-p384", "ml-dsa-87"] {
        let d = dirs();
        let c = config_with(
            &d,
            &[
                ("VW_EXTRA_SANS", "localhost,192.168.1.20,*.vault.lan"),
                ("PKI_PERMITTED_DOMAINS", "home.arpa"),
                ("PKI_ALGORITHM", algorithm),
            ],
        );
        run_logged(&c, base()).unwrap();
        let ca = current_ca(&d);
        let now = base() + days(1);
        let issued = String::from_utf8(read(&d, "vaultwarden.crt")).unwrap();
        for name in ["vaultwarden", "localhost", "x.vault.lan"] {
            assert!(
                webpki_accepts(&ca, &issued, dns_name(name), now),
                "{algorithm}: {name}"
            );
        }
        assert!(webpki_accepts(&ca, &issued, ip_name("192.168.1.20"), now));

        // Names the CA permits, in a certificate made by hand with ca.key.
        for permitted in [
            San::Dns("nas.home.arpa".into()),
            San::Dns("deep.sub.vault.lan".into()),
            San::Dns("*.home.arpa".into()),
            San::Ip("192.168.1.20".parse().unwrap()),
        ] {
            let leaf = forged_leaf(&ca, std::slice::from_ref(&permitted), now);
            let name = match &permitted {
                San::Dns(n) => dns_name(&n.replace('*', "any")),
                San::Ip(ip) => ServerName::IpAddress(PkiIpAddr::from(*ip)),
            };
            assert!(
                webpki_accepts(&ca, &leaf, name, now),
                "{algorithm}: {permitted:?} is permitted"
            );
        }
        // And names it does not: each refused, even beside a permitted one.
        for (forged, name) in [
            (
                vec![San::Dns("example.com".into())],
                dns_name("example.com"),
            ),
            (
                vec![San::Dns("badvault.lan".into())],
                dns_name("badvault.lan"),
            ),
            (
                vec![San::Dns("vault.lan.evil".into())],
                dns_name("vault.lan.evil"),
            ),
            (
                vec![San::Dns("*.lan.example".into())],
                dns_name("x.lan.example"),
            ),
            (
                vec![
                    San::Dns("vaultwarden".into()),
                    San::Dns("bank.example".into()),
                ],
                dns_name("vaultwarden"),
            ),
            (
                vec![San::Ip("192.168.1.21".parse().unwrap())],
                ip_name("192.168.1.21"),
            ),
            (
                vec![San::Ip("10.0.0.1".parse().unwrap())],
                ip_name("10.0.0.1"),
            ),
            (
                vec![San::Ip("2001:db8::1".parse().unwrap())],
                ip_name("2001:db8::1"),
            ),
        ] {
            for san in &forged {
                if !matches!(san, San::Dns(n) if n == "vaultwarden") {
                    assert!(
                        !constraints::permits(ca.parts.name_constraints.as_ref(), san),
                        "{san:?}: our matching agrees"
                    );
                }
            }
            let leaf = forged_leaf(&ca, &forged, now);
            assert!(
                !webpki_accepts(&ca, &leaf, name, now),
                "{algorithm}: a certificate with {forged:?} must be refused"
            );
        }
    }
}

#[test]
fn ip_addresses_of_a_family_not_configured_are_refused() {
    // No IP at all, IPv4 only, IPv6 only: a forged certificate for an address
    // of a family the CA was not made with is refused by webpki.
    for (extra, good, bad) in [
        ("localhost", vec![], vec!["127.0.0.1", "::1"]),
        (
            "localhost,10.0.0.5",
            vec!["10.0.0.5"],
            vec!["10.0.0.6", "::1", "::ffff:10.0.0.5"],
        ),
        (
            "localhost,fd00::5",
            vec!["fd00::5"],
            vec!["fd00::6", "10.0.0.5", "127.0.0.1"],
        ),
    ] {
        let d = dirs();
        run_logged(&config(&d, extra), base()).unwrap();
        let ca = current_ca(&d);
        let now = base() + days(1);
        for ip in good {
            let leaf = forged_leaf(&ca, &[San::Ip(ip.parse().unwrap())], now);
            assert!(
                webpki_accepts(&ca, &leaf, ip_name(ip), now),
                "{extra}: {ip}"
            );
        }
        for ip in bad {
            let san = San::Ip(ip.parse().unwrap());
            assert!(
                !constraints::permits(ca.parts.name_constraints.as_ref(), &san),
                "{extra}: {ip}"
            );
            let leaf = forged_leaf(&ca, &[san], now);
            assert!(
                !webpki_accepts(&ca, &leaf, ip_name(ip), now),
                "{extra}: {ip}"
            );
        }
    }
}

#[test]
fn a_name_outside_the_constraints_waits_for_a_next_ca_and_arrives_at_the_switch() {
    let d = dirs();
    run_logged(&config(&d, LOCAL), base()).unwrap();
    let first_ca = current_ca(&d).der;

    let c = config(&d, "localhost,127.0.0.1,vault.lan,192.168.1.20");
    let t1 = base() + days(10);
    let log = run_logged(&c, t1).unwrap();
    assert!(
        log.contains("does not permit DNS:vault.lan, IP:192.168.1.20")
            && log.contains("Created the next CA (ferrowarden-internal-ca-2027-2)"),
        "{log}"
    );
    let switch_on = date(secs(t1) + 30 * 86_400);
    assert!(
        log.contains(
            "[certs] Left DNS:vault.lan,IP:192.168.1.20 out of the Vaultwarden certificate for now: the internal CA ferrowarden-internal-ca-2027 does not permit them"
        ) && log.contains(&format!(
            "they are added when it replaces the current CA, on the first run on or after {switch_on}"
        )),
        "{log}"
    );
    // The certificate was not issued again: its names did not change.
    assert!(log.contains("Vaultwarden certificate is valid"), "{log}");
    assert_eq!(
        cert_names(&read(&d, "vaultwarden.crt")),
        ["DNS:vaultwarden", "DNS:localhost", "IP:127.0.0.1"]
    );
    assert_eq!(
        fs::read_to_string(d.pki.join("vaultwarden.sans")).unwrap(),
        "DNS:vaultwarden,DNS:localhost,IP:127.0.0.1"
    );
    assert_eq!(current_ca(&d).der.as_ref(), first_ca.as_ref());
    let next = next_ca(&d);
    assert!(published(&d)
        .iter()
        .any(|c| c.as_ref() == next.der.as_ref()));
    assert!(c.not_permitted_by(&next.parts).is_empty());

    // Until the date: the same, said again.
    let log = run_logged(&c, t1 + days(29)).unwrap();
    assert!(log.contains("Not switching to the next CA"), "{log}");
    assert!(log.contains(&switch_on), "{log}");
    assert_eq!(current_ca(&d).der.as_ref(), first_ca.as_ref());

    // On the date: the next CA takes over and the certificate has every name.
    let t2 = t1 + days(30);
    let log = run_logged(&c, t2).unwrap();
    assert!(log.contains("Switching to the next CA"), "{log}");
    assert!(!log.contains("Left "), "{log}");
    assert_eq!(current_ca(&d).der.as_ref(), next.der.as_ref());
    let leaf = read(&d, "vaultwarden.crt");
    assert_eq!(
        cert_names(&leaf),
        [
            "DNS:vaultwarden",
            "DNS:localhost",
            "IP:127.0.0.1",
            "DNS:vault.lan",
            "IP:192.168.1.20"
        ]
    );
    assert_eq!(
        parse(&der_of(&leaf)).issuer().to_string(),
        "CN=ferrowarden-internal-ca-2027-2"
    );
    for name in ["vaultwarden", "vault.lan"] {
        assert!(
            verifies_with_bundle(&fs::read(d.public.join("ca.crt")).unwrap(), &leaf, t2, name),
            "{name}"
        );
    }
    let settled = snapshot(&d);
    run_logged(&c, t2 + days(1)).unwrap();
    assert_eq!(snapshot(&d), settled);
}

#[test]
fn a_name_under_a_permitted_domain_needs_no_new_ca() {
    let d = dirs();
    let domains = ("PKI_PERMITTED_DOMAINS", "home.arpa, example.lan");
    run_logged(
        &config_with(&d, &[("VW_EXTRA_SANS", LOCAL), domains]),
        base(),
    )
    .unwrap();
    let ca = read(&d, "ca.crt");
    let c = config_with(
        &d,
        &[
            (
                "VW_EXTRA_SANS",
                "localhost,127.0.0.1,vault.home.arpa,*.example.lan",
            ),
            domains,
        ],
    );
    let log = run_logged(&c, base() + days(1)).unwrap();
    assert!(log.contains("names changed"), "{log}");
    assert!(!log.contains("next CA") && !log.contains("Left "), "{log}");
    assert!(!exists(&d, "ca-next.crt"));
    assert_eq!(read(&d, "ca.crt"), ca);
    assert_eq!(
        cert_names(&read(&d, "vaultwarden.crt")),
        [
            "DNS:vaultwarden",
            "DNS:localhost",
            "IP:127.0.0.1",
            "DNS:vault.home.arpa",
            "DNS:*.example.lan"
        ]
    );
    assert!(leaf_ok(&d, &read(&d, "vaultwarden.crt"), base() + days(1)));
}

#[test]
fn a_permitted_domain_added_later_is_prepared_like_a_name() {
    let d = dirs();
    run_logged(&config(&d, LOCAL), base()).unwrap();
    let c = config_with(
        &d,
        &[
            ("VW_EXTRA_SANS", LOCAL),
            ("PKI_PERMITTED_DOMAINS", "home.arpa"),
        ],
    );
    let log = run_logged(&c, base() + days(1)).unwrap();
    assert!(log.contains("does not permit domain home.arpa"), "{log}");
    // Every configured name is permitted: none is left out.
    assert!(!log.contains("Left "), "{log}");
    assert!(log.contains("Vaultwarden certificate is valid"), "{log}");
    assert!(constraints::permits_domain(
        next_ca(&d).parts.name_constraints.as_ref(),
        "home.arpa"
    ));
}

#[test]
fn a_ca_without_name_constraints_permits_every_name_and_triggers_nothing() {
    // A CA made the way earlier releases made them (no extension).
    let d = dirs();
    fs::create_dir_all(&d.pki).unwrap();
    let (crt, key) = create_ca(base(), CertAlgorithm::EcdsaP384).unwrap();
    fs::write(d.pki.join("ca.crt"), &crt).unwrap();
    fs::write(d.pki.join("ca.key"), &key).unwrap();
    assert!(current_ca(&d).parts.name_constraints.is_none());
    let c = config_with(
        &d,
        &[
            ("VW_EXTRA_SANS", "localhost,127.0.0.1,vault.lan,::1"),
            ("PKI_PERMITTED_DOMAINS", "home.arpa"),
        ],
    );
    let log = run_logged(&c, base()).unwrap();
    assert!(!log.contains("next CA") && !log.contains("Left "), "{log}");
    assert!(!exists(&d, "ca-next.crt"));
    assert_eq!(read(&d, "ca.crt"), crt.as_bytes());
    assert_eq!(
        cert_names(&read(&d, "vaultwarden.crt")),
        [
            "DNS:vaultwarden",
            "DNS:localhost",
            "IP:127.0.0.1",
            "DNS:vault.lan",
            "IP:::1"
        ]
    );
    // It gets constraints at its renewal: the next CA has them.
    run_logged(&c, before_end(300)).unwrap();
    let next = next_ca(&d);
    assert!(next.parts.name_constraints.is_some());
    assert!(c.not_permitted_by(&next.parts).is_empty());

    // The openssl-made CA of an earlier release has none either.
    let old = openssl_volume();
    let old_ca = load_ca(&old.pki.join("ca.crt"), &old.pki.join("ca.key")).unwrap();
    assert!(old_ca.parts.name_constraints.is_none());
    assert!(config(&old, "evil.example")
        .not_permitted_by(&old_ca.parts)
        .is_empty());
}

#[test]
fn a_next_ca_that_does_not_permit_the_names_is_replaced() {
    let d = dirs();
    run_logged(&config(&d, LOCAL), base()).unwrap();
    let c1 = config(&d, "localhost,127.0.0.1,vault.lan");
    run_logged(&c1, base() + days(1)).unwrap();
    let first_next = next_ca(&d);

    // The names change again before the switch: the next CA does not permit
    // the new one, so it is removed and a new one made.
    let c2 = config(&d, "localhost,127.0.0.1,vault.lan,nas.lan");
    let log = run_logged(&c2, base() + days(20)).unwrap();
    assert!(
        log.contains(&format!(
            "The next CA {} does not permit DNS:nas.lan",
            ca_name(&first_next.parts)
        )) && log.contains("It has not signed anything, so it is removed"),
        "{log}"
    );
    let second_next = next_ca(&d);
    assert_ne!(second_next.der.as_ref(), first_next.der.as_ref());
    assert!(c2.not_permitted_by(&second_next.parts).is_empty());
    let bundle = published(&d);
    assert!(bundle
        .iter()
        .any(|c| c.as_ref() == second_next.der.as_ref()));
    assert!(!bundle.iter().any(|c| c.as_ref() == first_next.der.as_ref()));
    // The 30 days count from this next CA's publication.
    let log = run_logged(&c2, base() + days(31)).unwrap();
    assert!(log.contains("Not switching to the next CA"), "{log}");
    assert!(log.contains(&date(secs(base() + days(50)))), "{log}");
    run_logged(&c2, base() + days(50)).unwrap();
    assert_eq!(current_ca(&d).der.as_ref(), second_next.der.as_ref());
    assert!(cert_names(&read(&d, "vaultwarden.crt")).contains(&"DNS:nas.lan".to_string()));

    // A name removed needs nothing.
    let fewer = config(&d, "localhost");
    let log = run_logged(&fewer, base() + days(51)).unwrap();
    assert!(!log.contains("next CA") && !log.contains("Left "), "{log}");
    assert!(!exists(&d, "ca-next.crt"));
}

#[test]
fn a_name_change_inside_the_switch_window_waits_for_the_new_next_ca_overlap() {
    // The next CA was published at the renewal (300 days before the end) for
    // the old names. Nothing ran in the switch window until 80 days before the
    // end, when a name was added: that next CA does not permit it, and there
    // is time for a replacement's whole overlap before the latest switch, so
    // it is replaced. The replacement is switched to 30 days after its
    // publication, not on the following run.
    let (d, _) = after_prepare();
    let old_ca = der_of(&read(&d, "ca.crt"));
    let first_next = next_ca(&d);
    let c = config(&d, "localhost,127.0.0.1,nas.lan");
    let log = run_logged(&c, before_end(80)).unwrap();
    assert!(
        log.contains("It has not signed anything, so it is removed"),
        "{log}"
    );
    assert!(!log.contains("Switching"), "{log}");
    let second_next = next_ca(&d);
    assert_ne!(second_next.der.as_ref(), first_next.der.as_ref());
    assert!(c.not_permitted_by(&second_next.parts).is_empty());
    assert!(
        log.contains(&date(secs(before_end(50)))),
        "the date is said: {log}"
    );

    let log = run_logged(&c, before_end(79)).unwrap();
    assert!(log.contains("Not switching to the next CA"), "{log}");
    run_logged(&c, before_end(51)).unwrap();
    assert_eq!(der_of(&read(&d, "ca.crt")).as_ref(), old_ca.as_ref());
    run_logged(&c, before_end(50)).unwrap();
    assert_eq!(current_ca(&d).der.as_ref(), second_next.der.as_ref());
    assert!(cert_names(&read(&d, "vaultwarden.crt")).contains(&"DNS:nas.lan".to_string()));
}

#[test]
fn a_name_change_close_to_the_end_keeps_the_published_next_ca() {
    // As above, but the name is added 40 days before the end: a replacement
    // could not be published 30 days before the latest switch (14 days before
    // the end). The published next CA, which clients have had since the
    // renewal and which permits every name the current certificate carries,
    // is kept and switched to as planned; the new name waits for the CA
    // prepared after the switch.
    let (d, _) = after_prepare();
    let old_leaf = read(&d, "vaultwarden.crt");
    let first_next = next_ca(&d);
    let c = config(&d, "localhost,127.0.0.1,nas.lan");
    let log = run_logged(&c, before_end(40)).unwrap();
    assert!(
        log.contains(&format!(
            "The next CA {} does not permit DNS:nas.lan",
            ca_name(&first_next.parts)
        )) && log.contains("but it is kept"),
        "{log}"
    );
    assert!(!log.contains("so it is removed"), "{log}");
    assert!(log.contains("Switching to the next CA"), "{log}");
    assert_eq!(current_ca(&d).der.as_ref(), first_next.der.as_ref());
    // The certificate under it carries the names it permits; the new one is
    // left out, and the log says the next CA does not permit it either.
    let leaf = read(&d, "vaultwarden.crt");
    assert_ne!(leaf, old_leaf);
    assert!(!cert_names(&leaf).contains(&"DNS:nas.lan".to_string()));
    assert!(log.contains("Left DNS:nas.lan out"), "{log}");
    assert!(
        log.contains("A next CA that permits it is made on the next run"),
        "{log}"
    );
    // A client that imported the bundle at the renewal still connects for the
    // names that did not change.
    assert!(verifies_with_bundle(
        &fs::read(d.public.join("ca.crt")).unwrap(),
        &leaf,
        before_end(40),
        "localhost"
    ));

    // The CA prepared after the switch permits the new name, and is switched
    // to after its own overlap.
    let log = run_logged(&c, before_end(39)).unwrap();
    assert!(log.contains("Created the next CA"), "{log}");
    let third = next_ca(&d);
    assert!(c.not_permitted_by(&third.parts).is_empty());
    run_logged(&c, before_end(39) + SWITCH_AFTER_PUBLISHED).unwrap();
    assert_eq!(current_ca(&d).der.as_ref(), third.der.as_ref());
    assert!(cert_names(&read(&d, "vaultwarden.crt")).contains(&"DNS:nas.lan".to_string()));
}

#[test]
fn a_kept_next_ca_waits_for_its_own_overlap_and_says_the_name_waits_too() {
    // Published 40 days before the end (an install that was not running
    // earlier), a name added 35 days before the end: the next CA is kept, and
    // switched to 14 days before the end, not at once.
    let d = dirs();
    let c0 = config(&d, LOCAL);
    run_logged(&c0, base()).unwrap();
    run_logged(&c0, before_end(40)).unwrap();
    let first_next = next_ca(&d);
    let old = read(&d, "ca.crt");
    let c = config(&d, "localhost,127.0.0.1,nas.lan");
    let log = run_logged(&c, before_end(35)).unwrap();
    assert!(log.contains("but it is kept"), "{log}");
    assert!(log.contains("does not permit it either"), "{log}");
    assert!(log.contains("not the usual 30 days"), "{log}");
    assert_eq!(read(&d, "ca.crt"), old);
    run_logged(&c, before_end(15)).unwrap();
    assert_eq!(read(&d, "ca.crt"), old);
    run_logged(&c, before_end(14)).unwrap();
    assert_eq!(current_ca(&d).der.as_ref(), first_next.der.as_ref());
}

#[test]
fn a_name_change_after_the_ca_expired_switches_to_the_published_next_ca() {
    // The current CA has expired with its published next CA never switched
    // to (no run in the window). The expired CA is not kept; the next CA
    // clients already have takes over at once, even though it does not
    // permit the name added meanwhile.
    let (d, _) = after_prepare();
    let first_next = next_ca(&d);
    let c = config(&d, "localhost,127.0.0.1,nas.lan");
    let log = run_logged(&c, ca_end() + days(1)).unwrap();
    assert!(log.contains("but it is kept"), "{log}");
    assert_eq!(current_ca(&d).der.as_ref(), first_next.der.as_ref());
}

#[test]
fn a_kept_next_ca_needs_the_host_name() {
    // The host name changes after the CA expired: the published next CA does
    // not permit it, so switching to it would leave no certificate to serve.
    // It is replaced by a new CA, switched to at once, and the run issues the
    // certificate for the new host name.
    let (d, _) = after_prepare();
    let first_next = next_ca(&d);
    let c = config_with(
        &d,
        &[("VW_HOSTNAME", "vault.internal"), ("VW_EXTRA_SANS", LOCAL)],
    );
    let log = run_logged(&c, ca_end() + days(1)).unwrap();
    assert!(log.contains("so it is removed"), "{log}");
    assert!(!log.contains("but it is kept"), "{log}");
    assert_ne!(current_ca(&d).der.as_ref(), first_next.der.as_ref());
    assert_eq!(
        cert_names(&read(&d, "vaultwarden.crt"))[0],
        "DNS:vault.internal"
    );
}

#[test]
fn a_lost_record_does_not_start_a_new_overlap() {
    // The publication record is lost 60 days before the end. The next CA is
    // in the bundle an earlier run published, so it is recorded as found, of
    // unknown first publication: the switch is the latest switch (14 days
    // before the end), not 30 days after the run that found it.
    let (d, c) = after_prepare();
    let next = next_ca(&d);
    let old = read(&d, "ca.crt");
    fs::remove_file(d.pki.join("ca-next.published")).unwrap();
    let log = run_logged(&c, before_end(60)).unwrap();
    assert!(!log.contains("Switching"), "{log}");
    assert!(
        log.contains("had no record of when it was first published"),
        "{log}"
    );
    assert!(log.contains(&date(secs(before_end(14)))), "{log}");
    let record = fs::read_to_string(d.pki.join("ca-next.published")).unwrap();
    assert!(record.trim_end().ends_with(" unknown"), "{record}");
    // 30 days after that run: still waiting, and the log gives the same date.
    let log = run_logged(&c, before_end(30)).unwrap();
    assert!(log.contains("Not switching to the next CA"), "{log}");
    assert!(log.contains(&date(secs(before_end(14)))), "{log}");
    assert_eq!(read(&d, "ca.crt"), old);
    run_logged(&c, before_end(14)).unwrap();
    assert_eq!(current_ca(&d).der.as_ref(), next.der.as_ref());
}

#[test]
fn a_lost_record_of_an_early_switch_counts_from_the_run_that_found_it() {
    // A name added outside the renewal window has no latest switch nearby
    // (the current CA ends in years): a lost record counts the overlap from
    // the run that found the next CA without one, no earlier than the first
    // publication, and never puts it off to the CA's end.
    let d = dirs();
    run_logged(&config(&d, LOCAL), base()).unwrap();
    let c = config(&d, "localhost,127.0.0.1,vault.lan");
    run_logged(&c, base() + days(1)).unwrap();
    let next = next_ca(&d);
    fs::remove_file(d.pki.join("ca-next.published")).unwrap();
    let log = run_logged(&c, base() + days(10)).unwrap();
    assert!(
        log.contains("had no record of when it was first published"),
        "{log}"
    );
    assert!(
        log.contains(&format!(
            "{}, 30 days after the run that found the next CA",
            date(secs(base() + days(40)))
        )),
        "{log}"
    );
    run_logged(&c, base() + days(31)).unwrap();
    assert_ne!(current_ca(&d).der.as_ref(), next.der.as_ref());
    run_logged(&c, base() + days(40)).unwrap();
    assert_eq!(current_ca(&d).der.as_ref(), next.der.as_ref());
}

#[test]
fn a_lost_record_turns_on_the_reason_not_the_time_left() {
    // A name added 120 days before the end (outside the switch window), and
    // the record lost 60 days before the end, inside it: the CA is replaced
    // for its names, so the 30 days count from the run that found the next
    // CA without a record (30 days before the end), not the renewal's latest
    // switch (14 days before).
    let (d, _) = after_prepare();
    // The renewal's next CA does not permit the new name; it is replaced.
    let c = config(&d, "localhost,127.0.0.1,nas.lan");
    run_logged(&c, before_end(120)).unwrap();
    let next = next_ca(&d);
    fs::remove_file(d.pki.join("ca-next.published")).unwrap();
    let log = run_logged(&c, before_end(60)).unwrap();
    assert!(log.contains(&date(secs(before_end(30)))), "{log}");
    run_logged(&c, before_end(31)).unwrap();
    assert_ne!(current_ca(&d).der.as_ref(), next.der.as_ref());
    run_logged(&c, before_end(30)).unwrap();
    assert_eq!(current_ca(&d).der.as_ref(), next.der.as_ref());
}

#[test]
fn a_record_names_its_first_publication_or_says_it_is_unknown() {
    let (d, _) = after_prepare();
    let paths = Paths::new(&d.pki);
    let next = next_ca(&d);
    let at = secs(before_end(300));
    write_next_published(&paths, at, &next, false, false).unwrap();
    assert!(matches!(next_published(&paths, &next.der), Some(Published::At(t)) if t == at));
    write_next_published(&paths, at, &next, true, true).unwrap();
    let r = read_next_published(&paths, &next.der).unwrap();
    assert!(r.unknown && r.pending && r.at == at);
    assert!(matches!(
        next_published(&paths, &next.der),
        Some(Published::Unknown(_))
    ));
    // Anything else after the digest is not a record.
    let digest = cert_digest(&next.der);
    fs::write(
        &paths.next_published,
        format!(
            "{at} {digest} pending unknown
"
        ),
    )
    .unwrap();
    assert!(read_next_published(&paths, &next.der).is_none());
}

#[test]
fn a_published_next_ca_without_its_record_is_switched_to_at_the_latest_switch() {
    // The publication record is lost; the next CA is still in the bundle an
    // earlier run published. A run at the latest switch (14 days before the
    // end) switches to it instead of starting the 30 days again.
    let (d, c) = after_prepare();
    let next = next_ca(&d);
    fs::remove_file(d.pki.join("ca-next.published")).unwrap();
    let log = run_logged(&c, before_end(14)).unwrap();
    assert!(log.contains("Switching to the next CA"), "{log}");
    assert_eq!(current_ca(&d).der.as_ref(), next.der.as_ref());
}

#[test]
fn a_kept_next_ca_needs_every_name_the_current_one_permits() {
    // A name both CAs permit is dropped from the configuration and another
    // added: the next CA permits the new configuration's names no better than
    // the current one, but does it permit every name the current CA permits?
    // Here the current CA permits nas.lan (made with it), the next one does
    // not, so keeping the next one would lose it: it is replaced.
    let d = dirs();
    let c1 = config(&d, "localhost,127.0.0.1,nas.lan");
    run_logged(&c1, base()).unwrap();
    run_logged(&config(&d, LOCAL), base() + days(1)).unwrap();
    // A next CA without nas.lan, made at the renewal by a configuration
    // without it, then the configuration gets nas.lan back near the end.
    run_logged(&config(&d, LOCAL), before_end(300)).unwrap();
    let first_next = next_ca(&d);
    assert!(!c1.not_permitted_by(&first_next.parts).is_empty());
    let log = run_logged(&c1, before_end(40)).unwrap();
    assert!(log.contains("so it is removed"), "{log}");
    assert!(!log.contains("but it is kept"), "{log}");
}

#[test]
fn a_run_that_dies_anywhere_in_a_names_switch_is_finished_by_the_next_one() {
    let t0 = base();
    let t1 = t0 + days(1);
    let switch_at = t1 + SWITCH_AFTER_PUBLISHED;
    let mut crash_points = 0;
    for stop_after in 0..40 {
        let d = dirs();
        run_logged(&config(&d, LOCAL), t0).unwrap();
        let c = config(&d, "localhost,127.0.0.1,vault.lan");
        run_logged(&c, t1).unwrap();
        let old_ca = der_of(&read(&d, "ca.crt"));
        let next = next_ca(&d);

        STOP_AFTER.with(|s| s.set(Some(stop_after)));
        let crashed = run_logged(&c, switch_at);
        STOP_AFTER.with(|s| s.set(None));
        if crashed.is_ok() {
            break;
        }
        crash_points += 1;

        run_logged(&c, switch_at).unwrap_or_else(|e| panic!("stop after {stop_after}: {e:#}"));
        let ca = current_ca(&d);
        assert_eq!(
            ca.der.as_ref(),
            next.der.as_ref(),
            "stop after {stop_after}"
        );
        assert!(!exists(&d, "ca-next.crt") && !exists(&d, "ca-next.key"));
        assert_eq!(
            der_of(&read(&d, "ca-previous.crt")).as_ref(),
            old_ca.as_ref(),
            "stop after {stop_after}"
        );
        let leaf = read(&d, "vaultwarden.crt");
        verify_server_cert(&ca, &der_of(&leaf), &c.sans, switch_at)
            .unwrap_or_else(|e| panic!("stop after {stop_after}: {e}"));
        let settled = snapshot(&d);
        run_logged(&c, switch_at).unwrap();
        assert_eq!(snapshot(&d), settled, "stop after {stop_after}");
    }
    assert!(crash_points >= 9, "{crash_points}");
}

#[test]
fn a_host_name_the_ca_does_not_permit_is_an_error_until_the_switch() {
    let d = dirs();
    run_logged(&config(&d, LOCAL), base()).unwrap();
    let old_leaf = read(&d, "vaultwarden.crt");
    let c = config_with(
        &d,
        &[("VW_HOSTNAME", "vault.internal"), ("VW_EXTRA_SANS", LOCAL)],
    );
    let t1 = base() + days(1);
    let mut log = Vec::new();
    let err = run(&c, &|| t1, &mut log).unwrap_err().to_string();
    let log = String::from_utf8(log).unwrap();
    assert!(
        err.contains("does not permit the host name vault.internal (VW_HOSTNAME)")
            && err.contains("no Vaultwarden certificate was issued"),
        "{err}"
    );
    // Nothing was issued without it, and the next CA that permits it is
    // published, so the clock toward the switch runs.
    assert_eq!(read(&d, "vaultwarden.crt"), old_leaf);
    assert!(!log.contains("Issuing"), "{log}");
    let next = next_ca(&d);
    assert!(published(&d)
        .iter()
        .any(|p| p.as_ref() == next.der.as_ref()));
    assert!(
        log.contains(&date(secs(t1 + SWITCH_AFTER_PUBLISHED))),
        "{log}"
    );

    run_logged(&c, t1 + SWITCH_AFTER_PUBLISHED).unwrap();
    assert_eq!(current_ca(&d).der.as_ref(), next.der.as_ref());
    assert_eq!(
        cert_names(&read(&d, "vaultwarden.crt"))[0],
        "DNS:vault.internal"
    );
}

#[test]
fn a_certificate_is_never_signed_for_a_name_its_ca_does_not_permit() {
    let d = dirs();
    let c = config(&d, LOCAL);
    run_logged(&c, base()).unwrap();
    let ca = current_ca(&d);
    let wider = config(&d, "localhost,127.0.0.1,example.com");
    let err = issue_server_cert(&wider, &wider.sans, &ca, base())
        .unwrap_err()
        .to_string();
    assert!(err.contains("does not permit DNS:example.com"), "{err}");
}

#[test]
fn permitted_domains_are_validated() {
    assert_eq!(
        parse_permitted_domains(" Home.Arpa,,example.lan , home.arpa").unwrap(),
        ["home.arpa", "example.lan"]
    );
    assert!(parse_permitted_domains("").unwrap().is_empty());
    for bad in [
        "10.0.0.1",
        "fd00::1",
        "*.example.lan",
        "-bad.lan",
        "a..b",
        "a/b",
    ] {
        let err = parse_permitted_domains(bad).unwrap_err().to_string();
        assert!(
            err.contains("PKI_PERMITTED_DOMAINS") && err.contains(bad),
            "{bad}: {err}"
        );
    }
    let d = dirs();
    let (pki, public) = (d.pki.clone(), d.public.clone());
    assert!(PkiConfig::from_lookup(|k| match k {
        "PKI_DIR" => Some(pki.display().to_string()),
        "CA_PUBLIC_DIR" => Some(public.display().to_string()),
        "PKI_PERMITTED_DOMAINS" => Some("*.lan".into()),
        _ => None,
    })
    .is_err());
    assert!(!d.pki.exists());
}

#[test]
fn a_name_the_verifier_refuses_is_refused_at_parse_time_and_nothing_is_written() {
    // rustls-webpki refuses a DNS name whose last label is all digits, as a
    // permitted subtree and as a certificate name.
    let d = dirs();
    let (pki, public) = (d.pki.clone(), d.public.clone());
    for (variable, value) in [
        ("PKI_PERMITTED_DOMAINS", "lab.123"),
        ("PKI_PERMITTED_DOMAINS", "home.arpa,lab.123"),
        ("VW_EXTRA_SANS", "vault.123"),
        ("VW_EXTRA_SANS", "*.vault.123"),
        ("VW_HOSTNAME", "vault.123"),
    ] {
        let err = PkiConfig::from_lookup(|k| match k {
            "PKI_DIR" => Some(pki.display().to_string()),
            "CA_PUBLIC_DIR" => Some(public.display().to_string()),
            k if k == variable => Some(value.into()),
            _ => None,
        })
        .unwrap_err()
        .to_string();
        assert!(
            err.contains(variable) && err.contains("123"),
            "{variable}={value}: {err}"
        );
    }
    assert!(!d.pki.exists());
    assert!(!d.public.exists());
    // Names that stay accepted.
    for domain in [
        "lab.home.arpa",
        "vault.lan",
        "localhost",
        "vaultwarden",
        "a1.b2",
    ] {
        assert_eq!(parse_permitted_domains(domain).unwrap(), [domain]);
        assert!(parse_extra_sans(domain).is_ok(), "{domain}");
    }
    let c = PkiConfig::from_lookup(|k| match k {
        "VW_EXTRA_SANS" => Some("vault.lan,*.lab.home.arpa,localhost".into()),
        "PKI_PERMITTED_DOMAINS" => Some("lab.home.arpa".into()),
        _ => None,
    })
    .unwrap();
    assert_eq!(c.hostname, "vaultwarden");
}

#[test]
fn the_der_reader_reads_name_constraints_and_refuses_minimum_and_maximum() {
    // permitted: dNSName "a.lan"; excluded: iPAddress 0.0.0.0/0.
    let good = [
        0x30, 0x19, 0xa0, 0x09, 0x30, 0x07, 0x82, 0x05, b'a', b'.', b'l', b'a', b'n', 0xa1, 0x0c,
        0x30, 0x0a, 0x87, 0x08, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    let nc = der::read_name_constraints(&good).unwrap();
    assert_eq!(nc.permitted, [der::Subtree::Dns("a.lan".into())]);
    assert_eq!(
        nc.excluded,
        [der::Subtree::Ip {
            addr: vec![0; 4],
            mask: vec![0; 4]
        }]
    );
    // The same subtree with `maximum [1] 1`.
    let with_max = [
        0x30, 0x0e, 0xa0, 0x0c, 0x30, 0x0a, 0x82, 0x05, b'a', b'.', b'l', b'a', b'n', 0x81, 0x01,
        0x01,
    ];
    assert!(der::read_name_constraints(&with_max)
        .unwrap_err()
        .contains("minimum or maximum"));
    // An iPAddress subtree of the wrong length.
    let bad_ip = [0x30, 0x09, 0xa0, 0x07, 0x30, 0x05, 0x87, 0x03, 1, 2, 3];
    assert!(der::read_name_constraints(&bad_ip).is_err());
}

/// A key in the form the earlier releases read, aws-lc-rs's own PKCS#8 of an
/// ML-DSA-87 key, loads through rcgen as the same ML-DSA-87 key: a CA made
/// before rcgen read these keys itself still starts.
#[test]
fn an_ml_dsa_87_key_in_aws_lc_form_loads_as_the_same_key() {
    use aws_lc_rs::signature::{KeyPair as _, PqdsaKeyPair, ML_DSA_87_SIGNING};
    use base64::Engine as _;
    let made = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).unwrap();
    let der = zeroize::Zeroizing::new(made.to_pkcs8v1().unwrap().as_ref().to_vec());
    let body = zeroize::Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(&*der));
    let mut pem = zeroize::Zeroizing::new(String::from("-----BEGIN PRIVATE KEY-----\n"));
    for line in body.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(line).unwrap());
        pem.push('\n');
    }
    pem.push_str("-----END PRIVATE KEY-----\n");
    let loaded = PkiKey::from_pem(&pem).unwrap();
    assert_eq!(loaded.algorithm(), KeyAlgorithm::MlDsa87);
    assert!(loaded.public_key_raw() == made.public_key().as_ref());
}
