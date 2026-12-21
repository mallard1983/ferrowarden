//! Outbound target policy (SSRF protection) and IP helpers.
//!
//! The agent chooses the URL of every forwarded request, so without a policy
//! it could point ferrowarden at anything ferrowarden can reach — most
//! importantly Vaultwarden itself (which holds the whole encrypted vault) or a
//! cloud metadata endpoint.
//!
//! Rules, applied to every address a target resolves to:
//!   * unspecified, multicast and broadcast addresses are never allowed;
//!   * the Vaultwarden endpoint (host name, and resolved IP + port) is never
//!     allowed, whatever else is configured;
//!   * neither are the notifier endpoints (Gotify, ntfy, webhook URLs): an
//!     agent must not be able to post fake notifications or flood the
//!     operator's phone. A notifier host name is refused on every port, and
//!     so is any address on the notifier's port that the notifier's host
//!     resolves to, however it was reached: an IP literal, another host name,
//!     or one the operator listed in `allowed_targets` (that entry cannot
//!     open a notifier, so a service that shares the notifier's address and
//!     port cannot be allowed by name);
//!   * Ferrowarden's own listeners (the API, the admin UI, the metrics port)
//!     are never allowed: any address of this machine on one of their ports
//!     is refused, whatever `allow_private_targets` and `allowed_targets`
//!     say. A forward must not be a way round the listener each of them is
//!     kept apart on;
//!   * non-public addresses (loopback, RFC 1918, CGNAT, link-local, ULA, the
//!     documentation and benchmarking ranges, …; see [`classify_v4`] and
//!     [`classify_v6`] for the list) are allowed only when `allow_private_targets = true` or when they match
//!     an `allowed_targets` entry (CIDR, IP, or the request's host name);
//!   * public addresses are allowed.
//!
//! The check runs inside reqwest's DNS resolver, so the addresses checked are
//! exactly the addresses connected to (no DNS-rebinding gap). IP-literal
//! hosts skip the resolver and are checked by [`TargetPolicy::check_url`].

use std::error::Error as StdError;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::Url;

use crate::config::{split_list, Config};
use crate::error::{FerroError, FerroResult};

// ── CIDR ──────────────────────────────────────────────────────────────────────

/// An IP network in CIDR notation. A bare IP parses as a /32 or /128.
#[derive(Debug, Clone, PartialEq)]
pub struct Cidr {
    net: IpAddr,
    prefix: u8,
}

impl Cidr {
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        let (addr, prefix) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p.parse::<u8>().ok()?)),
            None => (s, None),
        };
        let net: IpAddr = addr
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse()
            .ok()?;
        let net = net.to_canonical();
        let max = if net.is_ipv4() { 32 } else { 128 };
        let prefix = prefix.unwrap_or(max);
        if prefix > max {
            return None;
        }
        Some(Self { net, prefix })
    }

    pub fn contains(&self, ip: &IpAddr) -> bool {
        match (self.net, ip.to_canonical()) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - self.prefix)
                };
                (u32::from(net) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - self.prefix)
                };
                (u128::from(net) & mask) == (u128::from(ip) & mask)
            }
            _ => false,
        }
    }
}

// ── Address classification ───────────────────────────────────────────────────

#[derive(Debug, PartialEq)]
enum AddrClass {
    /// Never a valid destination.
    Forbidden,
    /// Loopback, private, link-local, etc. — needs explicit permission.
    Internal,
    Public,
}

fn classify(ip: IpAddr) -> AddrClass {
    match ip.to_canonical() {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => classify_v6(v6),
    }
}

fn classify_v4(ip: Ipv4Addr) -> AddrClass {
    if ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() {
        return AddrClass::Forbidden;
    }
    let o = ip.octets();
    let internal = ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || o[0] == 0                                   // 0.0.0.0/8 "this network"
        || (o[0] == 100 && (o[1] & 0xc0) == 64)        // 100.64.0.0/10 CGNAT
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)     // 192.0.0.0/24 IETF
        || (o[0] == 198 && (o[1] & 0xfe) == 18)        // 198.18.0.0/15 benchmarking
        || (o[0] == 192 && o[1] == 0 && o[2] == 2)     // 192.0.2.0/24 TEST-NET-1
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)  // 198.51.100.0/24 TEST-NET-2
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)   // 203.0.113.0/24 TEST-NET-3
        || (o[0] == 192 && o[1] == 88 && o[2] == 99)   // 192.88.99.0/24 6to4 relay (deprecated)
        || o[0] >= 240; // 240.0.0.0/4 reserved
    if internal {
        AddrClass::Internal
    } else {
        AddrClass::Public
    }
}

fn classify_v6(ip: Ipv6Addr) -> AddrClass {
    if ip.is_unspecified() || ip.is_multicast() {
        return AddrClass::Forbidden;
    }
    let seg = ip.segments();
    let seg0 = seg[0];
    let internal = ip.is_loopback()
        || seg[..6] == [0; 6]          // ::/96 IPv4-compatible (deprecated): ::a.b.c.d
        || (seg[..4] == [0; 4] && seg[4] == 0xffff && seg[5] == 0) // ::ffff:0:0:0/96 SIIT: ::ffff:0:a.b.c.d
        || (seg0 & 0xfe00) == 0xfc00   // fc00::/7 unique local
        || (seg0 & 0xffc0) == 0xfe80   // fe80::/10 link-local
        || (seg0 & 0xffc0) == 0xfec0   // fec0::/10 site-local (deprecated)
        || seg0 == 0x0064              // 64:ff9b::/96 NAT64 can reach internal v4
        || seg0 == 0x2002              // 2002::/16 6to4 embeds arbitrary v4
        || (seg0 == 0x2001 && ip.segments()[1] == 0x0db8) // 2001:db8::/32 documentation
        || (seg0 == 0x2001 && ip.segments()[1] == 0)      // 2001::/32 Teredo embeds arbitrary v4
        || (seg0 == 0x2001 && ip.segments()[1] == 2 && ip.segments()[2] == 0) // 2001:2::/48 benchmarking
        || (seg0 == 0x3fff && (ip.segments()[1] & 0xf000) == 0) // 3fff::/20 documentation
        || (seg0 == 0x0100 && ip.segments()[1..4] == [0, 0, 0]); // 100::/64 discard-only
    if internal {
        AddrClass::Internal
    } else {
        AddrClass::Public
    }
}

// ── Policy ────────────────────────────────────────────────────────────────────

/// Error carried through reqwest's resolver when every resolved address of a
/// target is disallowed. `forward_request` looks for it in the error chain to
/// return a 403 instead of a generic connection failure.
#[derive(Debug)]
pub struct BlockedTarget(pub String);

impl fmt::Display for BlockedTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl StdError for BlockedTarget {}

/// Shown to the agent when a request names a notifier. It says no more than
/// the vault message does.
const NOTIFIER_BLOCKED: &str = "Target is a notification endpoint, which agents may not call";

/// Shown when a request names one of Ferrowarden's own listeners.
const OWN_LISTENER_BLOCKED: &str =
    "Target is one of Ferrowarden's own listeners, which agents may not call";

/// Whether `ip` is an address of this machine: loopback, unspecified, or one
/// that a socket can be bound to (the kernel refuses to bind an address that
/// no interface has). A bound UDP socket sends nothing. Docker's published
/// ports on another host's address cannot be told from any other address: see
/// docs/security.md, section 16.
#[cfg(test)]
fn is_local_address(ip: IpAddr) -> bool {
    is_local_with(ip, bind_probe)
}

/// [`is_local_address`] with the bind probe given, so a test can make it fail.
fn is_local_with(ip: IpAddr, probe: LocalProbe) -> bool {
    let ip = ip.to_canonical();
    if ip.is_loopback() || ip.is_unspecified() {
        return true;
    }
    probe_says_local(probe(ip))
}

/// Try to bind a UDP socket to `ip` (any port), and let it go.
type LocalProbe = fn(IpAddr) -> std::io::Result<()>;

fn bind_probe(ip: IpAddr) -> std::io::Result<()> {
    std::net::UdpSocket::bind((ip, 0)).map(drop)
}

/// Read the bind probe. Only "address not available" shows that an address
/// is not this machine's; any other failure (no free port, for one) proves
/// nothing, so the address is treated as local and a listener port on it is
/// refused: the check fails closed.
fn probe_says_local(bound: std::io::Result<()>) -> bool {
    match bound {
        Ok(()) => true,
        Err(e) => e.kind() != std::io::ErrorKind::AddrNotAvailable,
    }
}

/// Shown when the vault's or a notifier's host name can't be resolved and
/// never has been: without its addresses the deny list can't keep agents
/// from reaching it by another name, so nothing is forwarded until it can.
const PROTECTED_UNRESOLVED: &str = "Forwarding is paused: the vault or notifier host name could not be resolved, so it could not be kept out of reach";

/// The addresses the denied endpoints currently resolve to.
#[derive(Default)]
struct DeniedAddrs {
    vault: Vec<IpAddr>,
    /// `(address, port)` of each notifier endpoint.
    notifiers: Vec<(IpAddr, u16)>,
}

#[derive(Debug)]
pub struct TargetPolicy {
    allow_private: bool,
    allowed_cidrs: Vec<Cidr>,
    allowed_hosts: Vec<String>,
    /// Vaultwarden host name (lower-cased) and port — never a valid target.
    vault_host: Option<String>,
    vault_port: Option<u16>,
    /// The ports Ferrowarden itself listens on (`bind_addr`, `ui.bind`,
    /// `metrics.bind`): an address of this machine on one of them is never a
    /// valid target.
    own_ports: Vec<u16>,
    /// How an address is found to be this machine's ([`bind_probe`]; a test
    /// replaces it to make the probe fail).
    local_probe: LocalProbe,
    /// Host (lower-cased) and port of every notifier URL — never a valid
    /// target either.
    notifiers: Vec<(String, u16)>,
    /// The vault's and the notifiers' host names as configured (brackets
    /// removed, a trailing dot kept), for looking them up: `vaultwarden.` is
    /// an absolute name, and stripping the dot could let a resolver's search
    /// list answer with other addresses. The fields above are for comparing.
    vault_lookup: Option<String>,
    notifier_lookups: Vec<(String, u16)>,
    /// The addresses each protected name (the vault's and the notifiers')
    /// last resolved to. Used when a lookup fails, so a DNS failure never
    /// opens the deny list.
    last_resolved: std::sync::Mutex<std::collections::HashMap<(String, u16), Vec<IpAddr>>>,
}

/// The form every host name is compared in, the one function for it
/// everywhere (the target policy, credential host bindings, session origins,
/// SSH targets): no IPv6 brackets, no trailing dots (`vault.example.com.` and
/// `vault.example.com..` name the same host as `vault.example.com`, so a name
/// that differs only in trailing dots meets every block the plain name
/// meets), lower case.
pub fn host_key(host: &str) -> String {
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

impl TargetPolicy {
    pub fn from_config(cfg: &Config) -> Self {
        let mut allowed_cidrs = Vec::new();
        let mut allowed_hosts = Vec::new();
        for entry in split_list(&cfg.allowed_targets) {
            match Cidr::parse(&entry) {
                Some(c) => allowed_cidrs.push(c),
                None => allowed_hosts.push(host_key(&entry)),
            }
        }
        // The vault endpoint agents may never reach: Vaultwarden itself, which
        // holds the whole encrypted vault, or the KV store (`vault.kv.address`),
        // which holds the secrets and would take Ferrowarden's own token.
        let vault = Url::parse(cfg.vault.protected_url()).ok();
        let mut own_ports: Vec<u16> = [
            Some(cfg.bind_addr.as_str()),
            cfg.ui.enabled().then_some(cfg.ui.bind.as_str()),
            cfg.metrics.enabled().then_some(cfg.metrics.bind.as_str()),
        ]
        .into_iter()
        .flatten()
        .filter_map(|a| a.trim().parse::<SocketAddr>().ok())
        .map(|a| a.port())
        .collect();
        own_ports.sort_unstable();
        own_ports.dedup();
        Self {
            allow_private: cfg.allow_private_targets,
            allowed_cidrs,
            allowed_hosts,
            own_ports,
            local_probe: bind_probe,
            vault_host: vault.as_ref().and_then(|u| u.host_str()).map(host_key),
            vault_port: vault.as_ref().and_then(|u| u.port_or_known_default()),
            notifiers: cfg
                .notify
                .endpoints()
                .into_iter()
                .map(|(h, p)| (host_key(&h), p))
                .collect(),
            vault_lookup: vault
                .as_ref()
                .and_then(|u| u.host_str())
                .map(|h| h.trim_start_matches('[').trim_end_matches(']').to_string()),
            notifier_lookups: cfg.notify.endpoints(),
            last_resolved: Default::default(),
        }
    }

    /// The addresses a protected name (`host` as configured) is reachable
    /// on. An IP literal is itself. A name is looked up; when the
    /// lookup fails, the addresses it last resolved to are used, and a name
    /// that has never resolved is an error: the request is refused rather
    /// than let through to an address the deny list can't name.
    async fn protected_addrs(&self, host: &str, port: u16) -> Result<Vec<IpAddr>, String> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![ip.to_canonical()]);
        }
        let key = (host.to_string(), port);
        match tokio::net::lookup_host((host, port)).await {
            Ok(addrs) => {
                let addrs: Vec<IpAddr> = addrs.map(|a| a.ip().to_canonical()).collect();
                if let Ok(mut known) = self.last_resolved.lock() {
                    known.insert(key, addrs.clone());
                }
                Ok(addrs)
            }
            Err(_) => self
                .last_resolved
                .lock()
                .ok()
                .and_then(|known| known.get(&key).cloned())
                .ok_or_else(|| PROTECTED_UNRESOLVED.to_string()),
        }
    }

    /// Whether `host` (lower-cased, no brackets) is a notifier's host name.
    fn is_notifier_name(&self, host: &str) -> bool {
        host.parse::<IpAddr>().is_err() && self.notifiers.iter().any(|(h, _)| h == host)
    }

    /// Resolve the Vaultwarden host and the notifier hosts. Fails, so the
    /// request is refused, when one of them can't be resolved and never has
    /// been.
    async fn denied_addrs(&self) -> Result<DeniedAddrs, String> {
        let mut out = DeniedAddrs {
            vault: self.vault_addrs().await?,
            notifiers: Vec::new(),
        };
        for (host, port) in &self.notifier_lookups {
            let addrs = self.protected_addrs(host, *port).await?;
            out.notifiers
                .extend(addrs.into_iter().map(|ip| (ip, *port)));
        }
        Ok(out)
    }

    fn host_allowed_by_name(&self, host: &str) -> bool {
        self.allowed_hosts.iter().any(|h| h == host)
    }

    /// Resolve the Vaultwarden host to the addresses it is reachable on.
    async fn vault_addrs(&self) -> Result<Vec<IpAddr>, String> {
        let (Some(host), Some(port)) = (&self.vault_lookup, self.vault_port) else {
            return Ok(Vec::new());
        };
        self.protected_addrs(host, port).await
    }

    /// Decide whether `ip:port`, reached via host name `host`, is allowed.
    fn check_ip(
        &self,
        host: &str,
        ip: IpAddr,
        port: u16,
        denied: &DeniedAddrs,
    ) -> Result<(), String> {
        let ip = ip.to_canonical();
        if Some(port) == self.vault_port && denied.vault.contains(&ip) {
            return Err("Target is the vault backend, which agents may not call".to_string());
        }
        // A notifier's address on its port, whatever name or literal it was
        // reached by, a host name listed in `allowed_targets` included: that
        // entry opens a host name to private addresses, it cannot open a
        // notification endpoint.
        if denied.notifiers.contains(&(ip, port)) {
            return Err(NOTIFIER_BLOCKED.to_string());
        }
        if self.is_notifier_name(host) {
            return Err(NOTIFIER_BLOCKED.to_string());
        }
        // Ferrowarden's own listeners, on this machine's loopback, unspecified
        // or any other local address: the admin UI and metrics listeners are
        // kept off the agents' network, and a forward must not bring an agent
        // to them. Like the vault, no setting opens this.
        if self.own_ports.contains(&port) && is_local_with(ip, self.local_probe) {
            return Err(OWN_LISTENER_BLOCKED.to_string());
        }
        match classify(ip) {
            AddrClass::Forbidden => Err(format!("Target address {ip} is not routable")),
            AddrClass::Public => Ok(()),
            AddrClass::Internal => {
                if self.allow_private
                    || self.host_allowed_by_name(host)
                    || self.allowed_cidrs.iter().any(|c| c.contains(&ip))
                {
                    Ok(())
                } else {
                    Err(format!(
                        "Target address {ip} is on a private or internal network; \
                         add it to allowed_targets to permit it"
                    ))
                }
            }
        }
    }

    /// Pre-flight check of a parsed target URL. Checks the scheme, refuses the
    /// vault host by name, and fully checks IP-literal hosts (which bypass the
    /// DNS resolver). Name-based hosts are checked again at resolution time.
    pub async fn check_url(&self, url: &Url) -> FerroResult<()> {
        if url.scheme() != "http" && url.scheme() != "https" {
            return Err(FerroError::InvalidTargetUrl(
                "Only http and https targets are allowed".to_string(),
            ));
        }
        let host =
            host_key(url.host_str().ok_or_else(|| {
                FerroError::InvalidTargetUrl("Target URL has no host".to_string())
            })?);
        let port = url
            .port_or_known_default()
            .ok_or_else(|| FerroError::InvalidTargetUrl("Target URL has no port".to_string()))?;

        // A named Vaultwarden host is blocked on every port. An IP-literal one is
        // handled by the IP + port check below, since other services may
        // legitimately share that IP (e.g. 127.0.0.1).
        if self.vault_host.as_deref() == Some(host.as_str()) && host.parse::<IpAddr>().is_err() {
            return Err(FerroError::TargetBlocked(
                "Target is the vault backend, which agents may not call".to_string(),
            ));
        }

        // A notifier host name is blocked on every port.
        if self.is_notifier_name(&host) {
            return Err(FerroError::TargetBlocked(NOTIFIER_BLOCKED.to_string()));
        }

        if let Ok(ip) = host.parse::<IpAddr>() {
            let denied = self
                .denied_addrs()
                .await
                .map_err(FerroError::TargetBlocked)?;
            self.check_ip(&host, ip, port, &denied)
                .map_err(FerroError::TargetBlocked)?;
        }
        Ok(())
    }

    /// A reqwest DNS resolver enforcing this policy for one request.
    pub fn resolver(self: &Arc<Self>, port: u16) -> Arc<PolicyResolver> {
        Arc::new(PolicyResolver {
            policy: self.clone(),
            port,
        })
    }
}

/// reqwest resolver that drops disallowed addresses after resolution.
pub struct PolicyResolver {
    policy: Arc<TargetPolicy>,
    port: u16,
}

impl Resolve for PolicyResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let policy = self.policy.clone();
        let port = self.port;
        let lookup = name.as_str().to_string();
        let host = host_key(&lookup);
        Box::pin(async move {
            let resolved: Vec<SocketAddr> = tokio::net::lookup_host((lookup.as_str(), port))
                .await
                .map_err(|e| -> Box<dyn StdError + Send + Sync> { Box::new(e) })?
                .collect();
            let denied = policy.denied_addrs().await.map_err(|reason| {
                Box::new(BlockedTarget(reason)) as Box<dyn StdError + Send + Sync>
            })?;

            let mut allowed = Vec::new();
            let mut last_reason = None;
            for addr in resolved {
                match policy.check_ip(&host, addr.ip(), port, &denied) {
                    Ok(()) => allowed.push(addr),
                    Err(reason) => last_reason = Some(reason),
                }
            }
            if allowed.is_empty() {
                let reason =
                    last_reason.unwrap_or_else(|| "Target host did not resolve".to_string());
                return Err(Box::new(BlockedTarget(reason)) as Box<dyn StdError + Send + Sync>);
            }
            Ok(Box::new(allowed.into_iter()) as Addrs)
        })
    }
}

// ── Client IP for rate limiting ──────────────────────────────────────────────

/// Determine the client IP for rate limiting. When the TCP peer is a trusted
/// proxy, walk `X-Forwarded-For` from the right and return the first address
/// that is not itself a trusted proxy.
pub fn client_ip(peer: IpAddr, forwarded_for: Option<&str>, trusted: &[Cidr]) -> IpAddr {
    let peer = peer.to_canonical();
    if !trusted.iter().any(|c| c.contains(&peer)) {
        return peer;
    }
    let Some(xff) = forwarded_for else {
        return peer;
    };
    let mut candidate = peer;
    for part in xff.rsplit(',') {
        match part.trim().parse::<IpAddr>() {
            Ok(ip) => {
                let ip = ip.to_canonical();
                candidate = ip;
                if !trusted.iter().any(|c| c.contains(&ip)) {
                    return ip;
                }
            }
            Err(_) => break,
        }
    }
    candidate
}

#[cfg(test)]
mod tests;
