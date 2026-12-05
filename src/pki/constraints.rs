//! Name constraints (RFC 5280 4.2.1.10) of the internal CA: which names a new
//! CA permits, and whether a CA on disk permits a name.
//!
//! Every CA `internal-certs` makes carries a critical NameConstraints
//! extension, so a copy of `ca.key` cannot mint a certificate that a device
//! trusting the published `ca.crt` accepts for an arbitrary domain:
//!
//! - permitted dNSName subtrees: every DNS name configured when the CA is made
//!   (`*.example.lan` gives `example.lan`), and every domain in
//!   `PKI_PERMITTED_DOMAINS`. A dNSName subtree permits the name and every
//!   name below it, label by label.
//! - permitted iPAddress subtrees: each configured IP address on its own (/32
//!   or /128).
//! - excluded iPAddress subtrees: `0.0.0.0/0` when no IPv4 address is
//!   configured, `::/0` when no IPv6 address is. Without a permitted iPAddress
//!   subtree, IP addresses would not be constrained at all. With permitted
//!   addresses of one family only, the verifiers checked (rustls-webpki,
//!   OpenSSL, Go) already refuse the other family, since an address of one
//!   family never matches a subtree of the other; the exclusion says the same
//!   in so many words, for any verifier that treats the two families apart.
//!
//! The matching here is the one RFC 5280 describes and those verifiers apply:
//! dNSName subtrees label-wise and case-insensitively (`example.lan` permits
//! `vault.example.lan`, not `badexample.lan`); a name must match a permitted
//! subtree of its own form when there is any, and must not match an excluded
//! one; an iPAddress matches a subtree of its own length under its mask. A CA
//! with no NameConstraints extension (every CA earlier releases made)
//! permits every name.

use std::net::IpAddr;

use rcgen::{CidrSubnet, GeneralSubtree, NameConstraints as RcgenConstraints};

use super::der::{NameConstraints, Subtree};
use super::San;

/// The name constraints of a new CA for these names (the configured SANs)
/// and permitted domains (`PKI_PERMITTED_DOMAINS`, already validated).
pub(super) fn for_new_ca(sans: &[San], domains: &[String]) -> RcgenConstraints {
    let mut dns: Vec<String> = Vec::new();
    let candidates = sans
        .iter()
        .filter_map(|san| match san {
            San::Dns(name) => Some(name.strip_prefix("*.").unwrap_or(name)),
            San::Ip(_) => None,
        })
        .chain(domains.iter().map(String::as_str))
        .map(str::to_ascii_lowercase);
    for name in candidates {
        // A subtree inside another adds nothing: keep the widest.
        if dns.iter().any(|base| dns_within(&name, base)) {
            continue;
        }
        dns.retain(|base| !dns_within(base, &name));
        dns.push(name);
    }
    let mut ips: Vec<IpAddr> = Vec::new();
    for san in sans {
        if let San::Ip(ip) = san {
            if !ips.contains(ip) {
                ips.push(*ip);
            }
        }
    }
    let mut permitted: Vec<GeneralSubtree> = dns.into_iter().map(GeneralSubtree::DnsName).collect();
    permitted.extend(ips.iter().map(|ip| {
        let prefix = if ip.is_ipv4() { 32 } else { 128 };
        GeneralSubtree::IpAddress(CidrSubnet::from_addr_prefix(*ip, prefix))
    }));
    let mut excluded = Vec::new();
    if !ips.iter().any(IpAddr::is_ipv4) {
        excluded.push(GeneralSubtree::IpAddress(CidrSubnet::from_v4_prefix(
            [0; 4], 0,
        )));
    }
    if !ips.iter().any(IpAddr::is_ipv6) {
        excluded.push(GeneralSubtree::IpAddress(CidrSubnet::from_v6_prefix(
            [0; 16], 0,
        )));
    }
    RcgenConstraints {
        permitted_subtrees: permitted,
        excluded_subtrees: excluded,
    }
}

/// Whether a CA with these constraints (`None`: no extension) permits `san`.
pub(super) fn permits(constraints: Option<&NameConstraints>, san: &San) -> bool {
    permits_with(constraints, san, false)
}

/// [`permits`]; `whole_domain` makes a wildcard stand for every name below
/// its domain, at any depth (an exclusion anywhere below refuses it), instead
/// of the one-label names a certificate wildcard matches.
fn permits_with(constraints: Option<&NameConstraints>, san: &San, whole_domain: bool) -> bool {
    let Some(nc) = constraints else {
        return true;
    };
    match san {
        San::Dns(name) => {
            let name = name.to_ascii_lowercase();
            let mut permitted = nc.permitted.iter().filter_map(dns_subtree).peekable();
            if permitted.peek().is_some() && !permitted.any(|base| dns_permitted(&name, base)) {
                return false;
            }
            !nc.excluded
                .iter()
                .filter_map(dns_subtree)
                .any(|base| dns_may_match(&name, base, whole_domain))
        }
        San::Ip(ip) => {
            let bytes = match ip {
                IpAddr::V4(v4) => v4.octets().to_vec(),
                IpAddr::V6(v6) => v6.octets().to_vec(),
            };
            let mut permitted = nc.permitted.iter().filter_map(ip_subtree).peekable();
            if permitted.peek().is_some()
                && !permitted.any(|(addr, mask)| ip_matches(&bytes, addr, mask))
            {
                return false;
            }
            !nc.excluded
                .iter()
                .filter_map(ip_subtree)
                .any(|(addr, mask)| ip_matches(&bytes, addr, mask))
        }
    }
}

/// Whether a CA with these constraints permits every name below `domain`
/// (and `domain` itself): what a domain in `PKI_PERMITTED_DOMAINS` asks for.
pub(super) fn permits_domain(constraints: Option<&NameConstraints>, domain: &str) -> bool {
    // `*.domain` stands for the names below it; `domain` for itself.
    permits_with(constraints, &San::Dns(domain.to_string()), true)
        && permits_with(constraints, &San::Dns(format!("*.{domain}")), true)
}

fn dns_subtree(subtree: &Subtree) -> Option<&str> {
    match subtree {
        Subtree::Dns(base) => Some(base),
        _ => None,
    }
}

fn ip_subtree(subtree: &Subtree) -> Option<(&[u8], &[u8])> {
    match subtree {
        Subtree::Ip { addr, mask } => Some((addr, mask)),
        _ => None,
    }
}

/// Whether the (lowercase, non-wildcard) DNS name `name` is in the subtree
/// `base`: equal to it or below it, label-wise and case-insensitively. A base
/// with a leading dot (`.example.lan`, an OpenSSL convention) holds only the
/// names below it; an empty base holds every name.
fn dns_within(name: &str, base: &str) -> bool {
    let base = base.to_ascii_lowercase();
    if base.is_empty() {
        return true;
    }
    if let Some(below) = base.strip_prefix('.') {
        return name.len() > below.len() + 1 && name.ends_with(&base);
    }
    name == base || (name.len() > base.len() && name.ends_with(&format!(".{base}")))
}

/// Whether every name the SAN `name` stands for is in the subtree `base`. A
/// wildcard `*.rest` stands for one label followed by `rest`, so it is in the
/// subtree when `rest` is the base or below it.
fn dns_permitted(name: &str, base: &str) -> bool {
    match name.strip_prefix("*.") {
        Some(rest) => {
            let base = base.trim_start_matches('.');
            dns_within(rest, base)
        }
        None => dns_within(name, base),
    }
}

/// Whether some name the SAN `name` stands for may be in the subtree `base`
/// (for excluded subtrees: a wildcard is refused when any name it covers is
/// excluded). A wildcard `*.rest` matches one label above `rest`, so a base
/// more than one label below `rest` cannot hold any of its names; with
/// `whole_domain` the wildcard stands for every name below `rest`, so any
/// base below it counts.
fn dns_may_match(name: &str, base: &str, whole_domain: bool) -> bool {
    match name.strip_prefix("*.") {
        Some(rest) => {
            let trimmed = base.trim_start_matches('.').to_ascii_lowercase();
            if dns_permitted(name, base) {
                return true;
            }
            if !dns_within(&trimmed, rest) {
                return false;
            }
            // `trimmed` is `rest` or below it: only one label below `rest`
            // (`x.rest`) can be a name the wildcard matches.
            whole_domain
                || trimmed == rest
                || !trimmed[..trimmed.len() - rest.len() - 1].contains('.')
        }
        None => dns_within(name, base),
    }
}

/// Whether the address `ip` is in the subnet `addr`/`mask` (an address of one
/// family never matches a subnet of the other).
fn ip_matches(ip: &[u8], addr: &[u8], mask: &[u8]) -> bool {
    ip.len() == addr.len()
        && addr.len() == mask.len()
        && ip
            .iter()
            .zip(addr)
            .zip(mask)
            .all(|((i, a), m)| i & m == a & m)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dns(names: &[&str]) -> NameConstraints {
        NameConstraints {
            permitted: names.iter().map(|n| Subtree::Dns((*n).into())).collect(),
            excluded: Vec::new(),
        }
    }

    fn d(name: &str) -> San {
        San::Dns(name.into())
    }

    fn ip(text: &str) -> San {
        San::Ip(text.parse().unwrap())
    }

    #[test]
    fn dns_subtrees_match_label_wise_and_ignore_case() {
        let nc = dns(&["example.lan"]);
        for good in [
            "example.lan",
            "vault.example.lan",
            "a.b.example.lan",
            "VAULT.Example.LAN",
            "*.example.lan",
            "*.sub.example.lan",
        ] {
            assert!(permits(Some(&nc), &d(good)), "{good}");
        }
        for bad in [
            "badexample.lan",
            "example.lan.evil",
            "lan",
            "other.lan",
            "*.lan.example",
        ] {
            assert!(!permits(Some(&nc), &d(bad)), "{bad}");
        }
        // A wildcard needs its whole range inside: `*.example.lan` is not in
        // `vault.example.lan`.
        assert!(!permits(
            Some(&dns(&["vault.example.lan"])),
            &d("*.example.lan")
        ));
        // A subtree in upper case matches the same names.
        assert!(permits(
            Some(&dns(&["Example.LAN"])),
            &d("vault.example.lan")
        ));
        // A leading dot holds only the names below.
        let below = dns(&[".example.lan"]);
        assert!(permits(Some(&below), &d("vault.example.lan")));
        assert!(permits(Some(&below), &d("*.example.lan")));
        assert!(!permits(Some(&below), &d("example.lan")));
        // An empty subtree holds every name.
        assert!(permits(Some(&dns(&[""])), &d("anything.test")));
    }

    #[test]
    fn no_extension_permits_everything_and_other_forms_do_not_constrain_names() {
        assert!(permits(None, &d("anything.example")));
        assert!(permits(None, &ip("10.0.0.1")));
        // Only subtrees of the name's own form apply.
        let nc = NameConstraints {
            permitted: vec![Subtree::Other(0x81), Subtree::Dns("example.lan".into())],
            excluded: vec![Subtree::Other(0xa4)],
        };
        assert!(
            permits(Some(&nc), &ip("10.0.0.1")),
            "no IP subtree: unconstrained"
        );
        assert!(permits(Some(&nc), &d("a.example.lan")));
        let ip_only = NameConstraints {
            permitted: vec![Subtree::Ip {
                addr: vec![10, 0, 0, 1],
                mask: vec![255; 4],
            }],
            excluded: Vec::new(),
        };
        assert!(
            permits(Some(&ip_only), &d("any.name")),
            "no DNS subtree: unconstrained"
        );
    }

    #[test]
    fn excluded_dns_subtrees_win_and_catch_wildcards() {
        let nc = NameConstraints {
            permitted: vec![Subtree::Dns("example.lan".into())],
            excluded: vec![Subtree::Dns("bad.example.lan".into())],
        };
        assert!(permits(Some(&nc), &d("good.example.lan")));
        assert!(!permits(Some(&nc), &d("bad.example.lan")));
        assert!(!permits(Some(&nc), &d("x.bad.example.lan")));
        assert!(!permits(Some(&nc), &d("*.bad.example.lan")));
        // `*.example.lan` covers `bad.example.lan`.
        assert!(!permits(Some(&nc), &d("*.example.lan")));
        assert!(permits(Some(&nc), &d("*.good.example.lan")));
    }

    #[test]
    fn a_deeper_exclusion_does_not_refuse_a_wildcard_but_a_domain_is_still_checked_in_full() {
        let excluding = |base: &str| NameConstraints {
            permitted: vec![Subtree::Dns("example.lan".into())],
            excluded: vec![Subtree::Dns(base.into())],
        };
        // `*.example.lan` matches one label: `a.b.example.lan` is out of reach.
        assert!(permits(
            Some(&excluding("a.b.example.lan")),
            &d("*.example.lan")
        ));
        // `b.example.lan` is one label down: a name the wildcard matches.
        assert!(!permits(
            Some(&excluding("b.example.lan")),
            &d("*.example.lan")
        ));
        // The domain itself, or a parent, excludes every name of it.
        assert!(!permits(
            Some(&excluding("example.lan")),
            &d("*.example.lan")
        ));
        assert!(!permits(Some(&excluding("lan")), &d("*.example.lan")));
        // A whole domain (`PKI_PERMITTED_DOMAINS`) is still refused by an
        // exclusion at any depth.
        assert!(!permits_domain(
            Some(&excluding("a.b.example.lan")),
            "example.lan"
        ));
        assert!(permits_domain(Some(&dns(&["example.lan"])), "example.lan"));
    }

    #[test]
    fn ip_subtrees_match_by_address_and_mask() {
        let nc = NameConstraints {
            permitted: vec![
                Subtree::Ip {
                    addr: vec![192, 168, 1, 0],
                    mask: vec![255, 255, 255, 0],
                },
                Subtree::Ip {
                    addr: "2001:db8::1"
                        .parse::<std::net::Ipv6Addr>()
                        .unwrap()
                        .octets()
                        .to_vec(),
                    mask: vec![255; 16],
                },
            ],
            excluded: vec![Subtree::Ip {
                addr: vec![192, 168, 1, 13],
                mask: vec![255; 4],
            }],
        };
        assert!(permits(Some(&nc), &ip("192.168.1.20")));
        assert!(!permits(Some(&nc), &ip("192.168.2.20")));
        assert!(!permits(Some(&nc), &ip("192.168.1.13")), "excluded");
        assert!(permits(Some(&nc), &ip("2001:db8::1")));
        assert!(!permits(Some(&nc), &ip("2001:db8::2")));
        // An IPv4-mapped IPv6 address is an IPv6 address.
        assert!(!permits(Some(&nc), &ip("::ffff:192.168.1.20")));
    }

    /// The constraints rcgen writes, read back the way a CA on disk is.
    fn round_trip(sans: &[San], domains: &[&str]) -> NameConstraints {
        let domains: Vec<String> = domains.iter().map(|s| (*s).to_string()).collect();
        let nc = for_new_ca(sans, &domains);
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let mut params = rcgen::CertificateParams::default();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.name_constraints = Some(nc);
        let cert = params.self_signed(&key).unwrap();
        super::super::der::parse_cert(cert.der())
            .unwrap()
            .name_constraints
            .unwrap()
    }

    #[test]
    fn a_new_ca_permits_the_configured_names_and_nothing_else() {
        let nc = round_trip(
            &[
                d("vaultwarden"),
                d("localhost"),
                ip("127.0.0.1"),
                d("*.Example.lan"),
                d("vault.example.lan"),
            ],
            &["home.arpa"],
        );
        assert_eq!(
            nc.permitted,
            vec![
                Subtree::Dns("vaultwarden".into()),
                Subtree::Dns("localhost".into()),
                Subtree::Dns("example.lan".into()),
                Subtree::Dns("home.arpa".into()),
                Subtree::Ip {
                    addr: vec![127, 0, 0, 1],
                    mask: vec![255; 4]
                },
            ]
        );
        assert_eq!(
            nc.excluded,
            vec![Subtree::Ip {
                addr: vec![0; 16],
                mask: vec![0; 16]
            }],
            "no IPv6 address configured: all of IPv6 is excluded"
        );
        for good in ["vaultwarden", "localhost", "x.example.lan", "nas.home.arpa"] {
            assert!(permits(Some(&nc), &d(good)), "{good}");
        }
        assert!(permits(Some(&nc), &ip("127.0.0.1")));
        for bad in ["google.com", "example.lan.evil", "arpa"] {
            assert!(!permits(Some(&nc), &d(bad)), "{bad}");
        }
        assert!(!permits(Some(&nc), &ip("127.0.0.2")));
        assert!(!permits(Some(&nc), &ip("::1")));
        assert!(permits_domain(Some(&nc), "home.arpa"));
        assert!(permits_domain(Some(&nc), "sub.home.arpa"));
        assert!(!permits_domain(Some(&nc), "other.arpa"));

        // No IP address at all: both families excluded.
        let nc = round_trip(&[d("vaultwarden")], &[]);
        assert_eq!(nc.excluded.len(), 2);
        assert!(!permits(Some(&nc), &ip("10.0.0.1")));
        assert!(!permits(Some(&nc), &ip("::1")));
        // IPv6 only: IPv4 excluded.
        let nc = round_trip(&[d("vaultwarden"), ip("::1")], &[]);
        assert_eq!(
            nc.excluded,
            vec![Subtree::Ip {
                addr: vec![0; 4],
                mask: vec![0; 4]
            }]
        );
        assert!(permits(Some(&nc), &ip("::1")));
        assert!(!permits(Some(&nc), &ip("127.0.0.1")));
        // Both families: nothing excluded.
        assert!(round_trip(&[d("v"), ip("::1"), ip("10.0.0.1")], &[])
            .excluded
            .is_empty());
    }
}
