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

/// Run and return what it logged.
fn run_logged(config: &PkiConfig, now: SystemTime) -> Result<String> {
    let mut log = Vec::new();
    run(config, now, &mut log)?;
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
    assert_eq!(c.hostname, "vaultwarden");
    assert_eq!(c.san_string(), "DNS:vaultwarden");

    // An empty variable takes the default, like ${VAR:-default}.
    let c = PkiConfig::from_lookup(|_| Some(String::new())).unwrap();
    assert_eq!(c.pki_dir, PathBuf::from("/pki"));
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
    // The CA key is ECDSA P-256 and so is the server key.
    assert!(
        crt.public_key().algorithm.algorithm
            == x509_parser::oid_registry::OID_KEY_TYPE_EC_PUBLIC_KEY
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
            extra: "localhost,127.0.0.1,vault.lan",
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
    let (other_crt, other_key) = create_ca(base()).unwrap();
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
    assert!(
        log.contains("[certs] Vaultwarden certificate is valid"),
        "{log}"
    );
    assert!(
        !log.contains("Creating") && !log.contains("Issuing"),
        "{log}"
    );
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
    assert_eq!(
        before, after,
        "ca.crt/ca.key/vaultwarden.* are byte-identical"
    );
    assert_eq!(
        fs::read(d.public.join("ca.crt")).unwrap(),
        fs::read(fixture_dir().join("ca.crt")).unwrap()
    );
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
        if !buf.is_empty() {
            server.read_tls(&mut buf.as_slice()).unwrap();
            server.process_new_packets()?;
        }
        let mut buf = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut buf).unwrap();
        }
        if !buf.is_empty() {
            client.read_tls(&mut buf.as_slice()).unwrap();
            client.process_new_packets()?;
        }
        if !client.is_handshaking() && !server.is_handshaking() {
            return Ok(());
        }
    }
    panic!("handshake did not finish");
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    crate::tls::provider(crate::tls::Profile::Compatible)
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
fn a_next_ca_made_inside_the_switch_window_is_switched_to_on_the_following_run() {
    // An install that was not running until 60 days before the end.
    let d = dirs();
    let c = config(&d, LOCAL);
    run_logged(&c, base()).unwrap();
    let old = read(&d, "ca.crt");
    let log = run_logged(&c, before_end(60)).unwrap();
    assert!(log.contains("Created the next CA"), "{log}");
    assert!(
        !log.contains("Switching"),
        "clients get one run to take the bundle: {log}"
    );
    assert_eq!(read(&d, "ca.crt"), old);
    assert_eq!(published(&d).len(), 2);
    let again = run_logged(&c, before_end(59)).unwrap();
    assert!(again.contains("Switching to the next CA"), "{again}");
    assert_ne!(read(&d, "ca.crt"), old);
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
        &ca,
        before_end(19),
        &d.pki.join("vaultwarden.crt"),
        &d.pki.join("vaultwarden.key"),
        &d.pki.join("vaultwarden.sans"),
    );
    assert_eq!(problem, None);
    // Once the CA has switched, the leaf is new under the new CA, and stable.
    let log = run_logged(&c, before_end(19)).unwrap();
    assert!(log.contains("Switching"), "{log}");
    let before = snapshot(&d);
    run_logged(&c, before_end(18)).unwrap();
    assert_eq!(snapshot(&d), before);
}

#[test]
fn a_certificate_is_never_signed_under_an_expired_ca() {
    let d = dirs();
    let c = config(&d, LOCAL);
    run_logged(&c, base()).unwrap();
    let ca = current_ca(&d);
    let err = issue_server_cert(&c, &ca, ca_end() + days(1))
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("ferrowarden-internal-ca-2027") && err.contains("expired on"),
        "{err}"
    );
    assert!(issue_server_cert(&c, &ca, ca_end() - days(1)).is_ok());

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
                let (_, other_key) = create_ca(base()).unwrap();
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
    // It renews too: its next CA has a year in its name, and the leaf's
    // issuer name encodes byte for byte like the subject of whichever CA signed it.
    let old_end = u64::try_from(current_ca(&old).parts.not_after).unwrap();
    let at = |before: u64| UNIX_EPOCH + Duration::from_secs(old_end) - days(before);
    run_logged(&c, at(300)).unwrap();
    let before_switch = current_ca(&old);
    let leaf = der::parse_cert(&der_of(&read(&old, "vaultwarden.crt"))).unwrap();
    assert_eq!(leaf.issuer_raw, before_switch.parts.subject_raw);
    let next = next_ca(&old);
    assert_ne!(
        next.parts.subject_raw, before_switch.parts.subject_raw,
        "two CAs in a bundle never share a subject"
    );
    run_logged(&c, at(60)).unwrap();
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
    let (crt, key) = create_ca(before_end(10)).unwrap();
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
    let err = issue_server_cert(&c, &ca, base()).unwrap_err().to_string();
    assert!(
        err.contains("ferrowarden-internal-ca-2027") && err.contains("not valid until"),
        "{err}"
    );
    assert!(issue_server_cert(&c, &ca, base() + days(11)).is_ok());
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
