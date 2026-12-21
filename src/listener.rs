//! The HTTP listeners (the API, the admin UI, the metrics): how long a
//! connection may take to say what it wants, and how many there may be.
//!
//! A connection costs a file descriptor and memory before anything it sends
//! has been checked, so a client with no key could use both up by opening
//! connections and sending nothing, or a header a byte at a time. So:
//!
//! - the headers of a connection's first request have to be there within
//!   [`FIRST_REQUEST_TIMEOUT`] of the accept (with TLS, of the end of the
//!   handshake, which has a limit of its own);
//! - on HTTP/1 the headers of each later one have [`IDLE_TIMEOUT`] from the
//!   end of the request before, which is also how long a kept-alive
//!   connection may be idle;
//! - an HTTP/2 connection is pinged when nothing arrives, and closed when the
//!   ping isn't answered;
//! - each listener takes a limited number of connections, in all and from one
//!   address ([`ConnectionsConfig`]). One over a limit is closed unread.
//!
//! Nothing here limits how long a request takes once its headers are read: a
//! request held for an approval and a slow upload go on as long as their own
//! limits let them.

use std::collections::HashMap;
use std::future::{ready, Ready};
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum_server::accept::Accept;
use axum_server::tls_rustls::{RustlsAcceptor, RustlsConfig};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

use crate::config::{split_list, Config, ConnectionsConfig};
use crate::net::Cidr;

/// How long the headers of a connection's first request may take to arrive.
const FIRST_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
/// How long an HTTP/1 connection that has had a request may be idle, with the
/// headers of the next request in that time. Above the 120 s for which the
/// common reverse proxies keep an idle connection at most (nginx 60 s,
/// Traefik 90 s, Caddy 120 s by default), so that the proxy closes it first:
/// one that sends a request on a connection that is being closed here answers
/// its client with a 502. How many there are is limited either way.
const IDLE_TIMEOUT: Duration = Duration::from_secs(150);
/// An HTTP/2 connection on which nothing arrived for this long is pinged.
const HTTP2_PING_INTERVAL: Duration = Duration::from_secs(30);
/// How long it has to answer.
const HTTP2_PING_TIMEOUT: Duration = Duration::from_secs(15);
/// How long in-flight requests get to finish after a shutdown signal.
pub const SHUTDOWN_GRACE: Duration = Duration::from_secs(10);
/// At most one warning a minute about refused connections.
const WARN_INTERVAL: Duration = Duration::from_secs(60);

/// The limits of every listener.
#[derive(Debug, Clone)]
pub struct Limits {
    connections: ConnectionsConfig,
    /// The addresses with no limit of their own: the configured proxies.
    proxies: Arc<Vec<Cidr>>,
    first_request_timeout: Duration,
    idle_timeout: Duration,
}

impl Limits {
    pub fn from_config(config: &Config) -> Self {
        Self::new(&config.connections, &config.trusted_proxies)
    }

    pub fn new(connections: &ConnectionsConfig, trusted_proxies: &str) -> Self {
        Self {
            connections: connections.clone(),
            proxies: Arc::new(
                split_list(trusted_proxies)
                    .iter()
                    .filter_map(|p| Cidr::parse(p))
                    .collect(),
            ),
            first_request_timeout: FIRST_REQUEST_TIMEOUT,
            idle_timeout: IDLE_TIMEOUT,
        }
    }
}

/// The connections one listener has open.
struct Gate {
    name: &'static str,
    limits: Limits,
    open: Mutex<Open>,
}

#[derive(Default)]
struct Open {
    total: usize,
    by_address: HashMap<IpAddr, usize>,
    refused: u64,
    warned: Option<Instant>,
}

/// What one client's connections are counted under: its address, or for
/// IPv6 its /64, which is what one client is given and can pick from freely.
fn counted_as(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let mut s = v6.segments();
            s[4..].fill(0);
            IpAddr::V6(Ipv6Addr::from(s))
        }
        v4 => v4,
    }
}

impl Gate {
    fn lock(&self) -> std::sync::MutexGuard<'_, Open> {
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A place for a connection from `ip`, if there is one.
    fn enter(self: &Arc<Self>, ip: IpAddr) -> Option<Place> {
        let proxy = self.limits.proxies.iter().any(|p| p.contains(&ip));
        let address = (!proxy).then(|| counted_as(ip));
        let mut open = self.lock();
        let from_it = address.map_or(0, |a| open.by_address.get(&a).copied().unwrap_or(0));
        if open.total >= self.limits.connections.max
            || from_it >= self.limits.connections.max_per_address
        {
            open.refused += 1;
            if open.warned.is_none_or(|t| t.elapsed() >= WARN_INTERVAL) {
                open.warned = Some(Instant::now());
                let refused = std::mem::take(&mut open.refused);
                let total = open.total;
                drop(open);
                tracing::warn!(
                    refused,
                    open = total,
                    from_address = from_it,
                    address = %ip,
                    "{}: too many open connections, a new one was closed unread (connections.max, connections.max_per_address; docs/operations.md)",
                    self.name
                );
            }
            return None;
        }
        open.total += 1;
        if let Some(a) = address {
            *open.by_address.entry(a).or_default() += 1;
        }
        drop(open);
        Some(Place {
            gate: self.clone(),
            address,
        })
    }
}

/// One open connection; its place is free again when this is dropped.
struct Place {
    gate: Arc<Gate>,
    address: Option<IpAddr>,
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut open = self.gate.lock();
        open.total -= 1;
        if let Some(a) = self.address {
            if let Some(n) = open.by_address.get_mut(&a) {
                *n -= 1;
                if *n == 0 {
                    open.by_address.remove(&a);
                }
            }
        }
    }
}

/// Takes a connection only when there is a place for it, before anything is
/// read from it (with TLS, before the handshake).
#[derive(Clone)]
struct Limited(Arc<Gate>);

impl<S> Accept<TcpStream, S> for Limited {
    type Stream = Counted;
    type Service = S;
    type Future = Ready<io::Result<(Counted, S)>>;

    fn accept(&self, stream: TcpStream, service: S) -> Self::Future {
        ready(stream.peer_addr().and_then(|peer| {
            let place = self
                .0
                .enter(peer.ip())
                .ok_or_else(|| io::Error::other("too many open connections"))?;
            Ok((
                Counted {
                    stream,
                    _place: place,
                },
                service,
            ))
        }))
    }
}

/// A connection that holds its place until it is closed.
struct Counted {
    stream: TcpStream,
    _place: Place,
}

impl AsyncRead for Counted {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Counted {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
}

/// Serve `router` on `addr` (with TLS when a config is given) until the stop
/// signal fires, then let in-flight requests finish.
pub async fn serve(
    name: &'static str,
    router: axum::Router,
    addr: SocketAddr,
    tls: Option<RustlsConfig>,
    limits: Limits,
    stop: tokio::sync::watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    if tls.is_some() {
        tracing::info!("{name} on https://{addr} (TLS)");
    } else {
        tracing::info!("{name} on http://{addr} (plaintext)");
    }
    serve_on(name, router, listener, tls, limits, stop).await?;
    Ok(())
}

/// [`serve`] on a listener that is already bound.
async fn serve_on(
    name: &'static str,
    router: axum::Router,
    listener: TcpListener,
    tls: Option<RustlsConfig>,
    limits: Limits,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> io::Result<()> {
    let make_service = router.into_make_service_with_connect_info::<SocketAddr>();
    let handle = axum_server::Handle::new();
    let stopped_at: Arc<OnceLock<Instant>> = Arc::default();
    tokio::spawn({
        let (handle, stopped_at) = (handle.clone(), stopped_at.clone());
        async move {
            let _ = stop.wait_for(|stopped| *stopped).await;
            let _ = stopped_at.set(Instant::now());
            handle.graceful_shutdown(Some(SHUTDOWN_GRACE));
        }
    });

    let (first_request_timeout, idle_timeout) = (limits.first_request_timeout, limits.idle_timeout);
    let limited = Limited(Arc::new(Gate {
        name,
        limits,
        open: Mutex::default(),
    }));
    let mut server = axum_server::Server::<SocketAddr>::from_listener(listener)
        .handle(handle)
        // Ends when the first request reaches the router, so it covers a part
        // of its headers, and the time in which it isn't known yet whether
        // the client speaks HTTP/1 or HTTP/2, which hyper doesn't limit.
        .first_request_timeout(first_request_timeout);
    server
        .http_builder()
        .http1()
        .header_read_timeout(idle_timeout);
    server
        .http_builder()
        .http2()
        .keep_alive_interval(HTTP2_PING_INTERVAL)
        .keep_alive_timeout(HTTP2_PING_TIMEOUT);
    match tls {
        Some(tls) => {
            server
                .acceptor(RustlsAcceptor::new(tls).acceptor(limited))
                .serve(make_service)
                .await?;
        }
        None => server.acceptor(limited).serve(make_service).await?,
    }
    if stopped_at
        .get()
        .is_some_and(|t| t.elapsed() >= SHUTDOWN_GRACE)
    {
        tracing::warn!("{name}: open connections cut after the shutdown grace period");
    }
    Ok(())
}

#[cfg(test)]
mod tests;
