//! The SSH client every target connection goes through (docs/design/
//! ssh-v0.5.0.md, "Cryptography: algorithms and the crypto profile"). It is a
//! client only: Ferrowarden never runs an SSH server.
//!
//! A connection is made for one **crypto profile** (`[crypto] ssh`, which
//! follows `profile`; src/tls.rs and docs/tls.md). The client offers only
//! what the profile allows ([`algorithms`]), so a server with nothing in
//! common fails the key exchange, and nothing falls back to a weaker setting
//! quietly. Before anything is sent, a pinned host key or a user key whose
//! type the profile does not allow is refused.
//!
//! **The host key is pinned, never learned.** A target pins one or more
//! public keys. The host-key algorithms a connection offers are the pinned
//! keys' algorithms, in the profile's order. A server that holds another key
//! of a pinned key's type presents that one, and it fails the pin: the client
//! closes that connection before authenticating (nothing has been sent but
//! the key exchange) and connects again offering only the pinned algorithms
//! not yet tried. It fails only when every one was tried, and then the error
//! names every key the server presented.
//!
//! **Strict key exchange** (OpenSSH's `kex-strict-*-v00@openssh.com`, the fix
//! for the Terrapin attack, CVE-2023-48795) is asked for under every profile.
//! Under `compatible`, which offers ChaCha20-Poly1305, a server that does not
//! agree to it is refused; `cnsa1` and `cnsa2` offer only AES-GCM, which the
//! attack does not apply to.
//!
//! Every completed key exchange is counted by [`TargetClass`] and key
//! exchange ([`key_exchange_counts`], the `ferrowarden_ssh_key_exchanges_total`
//! metric). Under `compatible`, a classical one is logged once per class and
//! key exchange, so the fallback that profile allows is visible.

mod algorithms;
pub mod approval;
pub mod compose;
pub mod compose_ticket;
pub mod exec;
pub mod frame;
pub mod install_key;
pub mod plans;
pub mod profiles;
pub mod read_ticket;
pub mod root_read;
pub mod rules;
pub mod run_request;
pub mod targets;
pub mod ticket;
pub mod written;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use russh::client::{self, AuthResult, Handle};
use russh::keys::{Algorithm, HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKey};
use russh::{Disconnect, Names};

use crate::tls::Profile;

/// How long the TCP connection, the key exchange and the authentication may
/// each take, unless the caller says otherwise.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(15);

/// Which targets a connection is for: the `target_class` label of
/// `ferrowarden_ssh_key_exchanges_total`. A fixed set, never a host or a
/// target name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TargetClass {
    /// Targets whose runs only read.
    Read,
    /// Targets whose runs may change things.
    Write,
}

impl TargetClass {
    /// The label value.
    pub fn name(self) -> &'static str {
        match self {
            TargetClass::Read => "read",
            TargetClass::Write => "write",
        }
    }
}

/// Why a connection was refused or failed. No message holds key material:
/// only fingerprints, algorithm names and the profile.
#[derive(Debug, thiserror::Error)]
pub enum SshError {
    #[error("the target pins no host key")]
    NoPins,
    #[error("the pinned host key is {key}, which the {profile} crypto profile does not allow")]
    PinNotAllowed { profile: &'static str, key: String },
    #[error("the user key is {key}, which the {profile} crypto profile does not allow")]
    UserKeyNotAllowed { profile: &'static str, key: String },
    #[error(
        "the host presented no key that is pinned (it presented {}); pinned: {}",
        list(presented),
        list(pinned)
    )]
    HostKeyNotPinned {
        presented: Vec<String>,
        pinned: Vec<String>,
    },
    #[error(
        "the server did not agree to strict key exchange (OpenSSH before 9.6 does not offer it), which the {profile} crypto profile requires"
    )]
    StrictKexRequired { profile: &'static str },
    #[error("the server refused the user key (tried {})", list(tried))]
    AuthFailed { tried: Vec<&'static str> },
    #[error("{what} timed out")]
    Timeout { what: &'static str },
    #[error("SSH failed: {0}")]
    Ssh(#[from] russh::Error),
}

fn list<T: fmt::Display>(items: &[T]) -> String {
    items
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// What one key exchange negotiated. Every value comes from the profiles'
/// fixed lists, so it can be a metric label or an event field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Negotiated {
    pub kex: &'static str,
    pub host_key_alg: &'static str,
    /// SSH negotiates each direction's cipher separately.
    pub cipher_c2s: &'static str,
    pub cipher_s2c: &'static str,
    /// Whether strict key exchange was agreed.
    pub strict_kex: bool,
}

impl Negotiated {
    /// Whether the key exchange resists a quantum computer.
    pub fn post_quantum(&self) -> bool {
        algorithms::is_post_quantum(self.kex)
    }
}

/// What to connect to and as whom.
pub struct Params<'a> {
    pub host: &'a str,
    pub port: u16,
    pub user: &'a str,
    /// The user key: the vault item's key.
    pub key: Arc<PrivateKey>,
    /// The pinned host keys, one or more.
    pub pins: &'a [PublicKey],
    /// The effective profile: `[crypto] ssh`, or a stricter one the target
    /// asks for.
    pub profile: Profile,
    pub class: TargetClass,
    /// For the connection, the key exchange and the authentication, each.
    pub timeout: Duration,
}

/// A connected, authenticated session and what its key exchange negotiated.
pub struct Connected {
    pub handle: Handle<Client>,
    pub negotiated: Negotiated,
    /// A way to close the TCP connection from here. The library's session
    /// task owns the socket, and a disconnect only queues a message for it: a
    /// peer that stopped reading can keep that task, and so the socket, open
    /// after the caller has given up on it. Dropping this shuts the socket
    /// down as well.
    closer: SocketCloser,
}

impl Connected {
    /// Shut the TCP connection down now, whether or not the session task has
    /// finished: the task's read then ends, and it closes its own copy of the
    /// socket. The peer sees the end of the stream.
    pub fn shutdown_socket(&mut self) {
        self.closer.shutdown();
    }
}

impl fmt::Debug for Connected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connected")
            .field("negotiated", &self.negotiated)
            .finish_non_exhaustive()
    }
}

/// Connect to the target, check its host key against the pins, make the key
/// exchange for the profile and authenticate with the user key. Every refusal
/// that can be decided from the parameters is made before connecting.
pub async fn connect(p: &Params<'_>) -> Result<Connected, SshError> {
    let profile = p.profile.name();
    if p.pins.is_empty() {
        return Err(SshError::NoPins);
    }
    for pin in p.pins {
        if !algorithms::allows_key(p.profile, pin) {
            return Err(SshError::PinNotAllowed {
                profile,
                key: describe(pin),
            });
        }
    }
    if !algorithms::allows_key(p.profile, p.key.public_key()) {
        return Err(SshError::UserKeyNotAllowed {
            profile,
            key: describe(p.key.public_key()),
        });
    }

    let mut tried: Vec<Algorithm> = Vec::new();
    let mut presented: Vec<String> = Vec::new();
    loop {
        let offer = algorithms::host_key_offer(p.profile, p.pins, &tried);
        if offer.is_empty() {
            return Err(SshError::HostKeyNotPinned {
                presented,
                pinned: p.pins.iter().map(describe).collect(),
            });
        }
        let state = Arc::new(Mutex::new(State::default()));
        let client = Client {
            pins: p.pins.to_vec(),
            profile: p.profile,
            class: p.class,
            state: state.clone(),
        };
        let config = Arc::new(client::Config {
            preferred: algorithms::preferred(p.profile, offer),
            ..client::Config::default()
        });
        // The socket is made here and not by `client::connect`, so that this
        // function keeps a way to close it: the library starts the session
        // task before the key exchange is done, and that task does not end
        // when the future waiting for it is dropped.
        let attempt = tokio::time::timeout(p.timeout, async {
            let io = |e: std::io::Error| SshError::Ssh(russh::Error::from(e));
            let tcp = tokio::net::TcpStream::connect((p.host, p.port))
                .await
                .map_err(io)?;
            let std = tcp.into_std().map_err(io)?;
            let closer = SocketCloser(Some(std.try_clone().map_err(io)?));
            let tcp = tokio::net::TcpStream::from_std(std).map_err(io)?;
            let connected = client::connect_stream(config, tcp, client).await;
            Ok::<_, SshError>((connected, closer))
        })
        .await;
        let attempt = match attempt {
            // A session that lives on keeps its closer (it goes on to the
            // `Connected`); a failed key exchange ends the task by itself,
            // and dropping the closer here closes the socket as well, to make
            // sure.
            Ok(Ok((connected, closer))) => Ok(connected.map(|handle| (handle, closer))),
            // The socket could not be made.
            Ok(Err(e)) => Ok(Err(e)),
            // Dropping the `closer` with the future shut the socket down.
            Err(elapsed) => Err(elapsed),
        };
        let (mut handle, closer) = match attempt {
            Ok(Ok(pair)) => pair,
            Ok(Err(e)) => {
                let state = state.lock().unwrap_or_else(PoisonError::into_inner);
                if state.strict_refused {
                    return Err(SshError::StrictKexRequired { profile });
                }
                if let Some(key) = &state.rejected {
                    // The server's key of this type is not a pinned one. Try
                    // the pinned types not yet tried; a server that presented
                    // a type already tried cannot be helped by trying again.
                    let family = algorithms::family(&key.algorithm());
                    presented.push(describe(key));
                    if tried.contains(&family) {
                        return Err(SshError::HostKeyNotPinned {
                            presented,
                            pinned: p.pins.iter().map(describe).collect(),
                        });
                    }
                    tried.push(family);
                    continue;
                }
                return Err(e);
            }
            Err(_) => {
                return Err(SshError::Timeout {
                    what: "the connection and key exchange",
                });
            }
        };
        let negotiated = state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .negotiated
            // `kex_done` runs before `connect` returns, and it sets this.
            .ok_or(russh::Error::Inconsistent)?;
        let authenticated = tokio::time::timeout(
            p.timeout,
            authenticate(&mut handle, p.user, &p.key, p.profile),
        )
        .await;
        match authenticated {
            Ok(Ok(())) => {
                return Ok(Connected {
                    handle,
                    negotiated,
                    closer,
                })
            }
            // Where authentication fails the disconnect only queues a
            // message, and the session task may not get to send it: the
            // socket is shut down as well, so that it does not stay open.
            Ok(Err(e)) => {
                close(&handle).await;
                drop(closer);
                return Err(e);
            }
            Err(_) => {
                close(&handle).await;
                drop(closer);
                return Err(SshError::Timeout {
                    what: "authentication",
                });
            }
        }
    }
}

/// Shuts the socket down when dropped, or when asked to. The session task of
/// the SSH library reads from its own copy of the socket; a shutdown ends that
/// read, and the task then ends and closes its copy. This is what stops a
/// peer that sends its identification and then says nothing from keeping
/// both the task and the socket after the handshake timed out.
struct SocketCloser(Option<std::net::TcpStream>);

impl SocketCloser {
    fn shutdown(&mut self) {
        if let Some(socket) = self.0.take() {
            let _ = socket.shutdown(std::net::Shutdown::Both);
        }
    }
}

impl Drop for SocketCloser {
    fn drop(&mut self) {
        self.shutdown();
    }
}

async fn close(handle: &Handle<Client>) {
    let _ = handle.disconnect(Disconnect::ByApplication, "", "en").await;
}

/// Authenticate with the user key. An RSA key signs with `rsa-sha2-512` or
/// `rsa-sha2-256` only, as far as the profile allows (see
/// [`algorithms::rsa_user_hashes`]), and never with `ssh-rsa`.
async fn authenticate(
    handle: &mut Handle<Client>,
    user: &str,
    key: &Arc<PrivateKey>,
    profile: Profile,
) -> Result<(), SshError> {
    if !key.algorithm().is_rsa() {
        let signing = PrivateKeyWithHashAlg::new(key.clone(), None);
        return match handle.authenticate_publickey(user, signing).await? {
            AuthResult::Success => Ok(()),
            AuthResult::Failure { .. } => Err(SshError::AuthFailed {
                tried: vec![key_name(key.algorithm())],
            }),
        };
    }
    // `server-sig-algs` only orders the hashes. `best_supported_rsa_hash`
    // names the best one the server listed: when that is 256, 512 was not
    // listed. If the server listed neither, or sent no list, it is `None` or
    // `ssh-rsa`, and the order is 512 then 256.
    let prefers_256 = matches!(
        handle.best_supported_rsa_hash().await?,
        Some(Some(HashAlg::Sha256))
    );
    let mut tried = Vec::new();
    for hash in algorithms::rsa_user_hashes(profile, prefers_256) {
        let signing = PrivateKeyWithHashAlg::new(key.clone(), Some(hash));
        tried.push(key_name(Algorithm::Rsa { hash: Some(hash) }));
        if let AuthResult::Success = handle.authenticate_publickey(user, signing).await? {
            return Ok(());
        }
    }
    Err(SshError::AuthFailed { tried })
}

/// The name of an algorithm from the profiles' fixed lists, or `other`.
fn key_name(algorithm: Algorithm) -> &'static str {
    for profile in [Profile::Compatible, Profile::Cnsa1, Profile::Cnsa2] {
        if let Some(a) = algorithms::of(profile)
            .keys
            .iter()
            .find(|a| **a == algorithm)
        {
            return a.as_str();
        }
    }
    "other"
}

/// A key as an error names it: its SHA-256 fingerprint and its type.
fn describe(key: &PublicKey) -> String {
    let kind = match key.key_data().rsa() {
        Some(rsa) => format!("rsa, {} bits", rsa.key_size()),
        None => key.algorithm().to_string(),
    };
    format!("{} ({kind})", key.fingerprint(HashAlg::Sha256))
}

// ── The client handler ────────────────────────────────────────────────────────

/// What one attempt saw, for `connect` to read once the attempt is over.
#[derive(Default)]
struct State {
    /// The server's key, if it matched no pin.
    rejected: Option<PublicKey>,
    negotiated: Option<Negotiated>,
    /// The server did not agree to strict key exchange and the profile
    /// requires it.
    strict_refused: bool,
}

/// russh's callbacks for one connection attempt.
pub struct Client {
    pins: Vec<PublicKey>,
    profile: Profile,
    class: TargetClass,
    state: Arc<Mutex<State>>,
}

impl client::Handler for Client {
    type Error = SshError;

    /// Accept the key only if it is one of the pins. russh has already
    /// checked the server's signature over the exchange with it.
    async fn check_server_key(
        &mut self,
        key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        // No certificate algorithm is offered, so none is expected; one that
        // arrives anyway is not a pinned key.
        let russh::keys::PublicKeyOrCertificate::PublicKey { key, .. } = key else {
            return Ok(false);
        };
        if self.pins.iter().any(|pin| pin.key_data() == key.key_data()) {
            return Ok(true);
        }
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .rejected = Some(key.clone());
        Ok(false)
    }

    /// Runs after the pin check. Record what was negotiated, count it, warn
    /// about a classical exchange, and refuse a server without strict key
    /// exchange where the profile requires it. Nothing but the key exchange
    /// has been sent by then.
    async fn kex_done(
        &mut self,
        _shared_secret: Option<&[u8]>,
        names: &Names,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        let negotiated = negotiated(self.profile, names);
        completed(self.profile, self.class, &negotiated);
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.negotiated = Some(negotiated);
        if self.profile == Profile::Compatible && !names.strict_kex() {
            state.strict_refused = true;
            return Err(SshError::StrictKexRequired {
                profile: self.profile.name(),
            });
        }
        Ok(())
    }
}

/// What `names` says, as values from the profiles' fixed lists.
fn negotiated(profile: Profile, names: &Names) -> Negotiated {
    let a = algorithms::of(profile);
    let cipher = |name: &russh::cipher::Name| {
        a.ciphers
            .iter()
            .find(|c| *c == name)
            .map_or("other", |c| c.as_ref())
    };
    Negotiated {
        kex: kex_label(&names.kex),
        host_key_alg: key_name(names.key.clone()),
        cipher_c2s: cipher(&names.client_cipher),
        cipher_s2c: cipher(&names.server_cipher),
        strict_kex: names.strict_kex(),
    }
}

fn kex_label(kex: &russh::kex::Name) -> &'static str {
    algorithms::ALL_KEX
        .iter()
        .find(|k| *k == kex)
        .map_or("other", |k| k.as_ref())
}

// ── What each key exchange negotiated ─────────────────────────────────────────

type Key = (TargetClass, &'static str);

/// The key exchanges completed since start, by target class and key
/// exchange. Counted once the host key is accepted, so a connection refused
/// afterwards (no strict key exchange, a user key the server declines) is
/// counted too: this is what peers agreed to, not how many connections
/// succeeded.
pub fn key_exchange_counts() -> Vec<(TargetClass, &'static str, u64)> {
    counts()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .map(|(&(class, kex), &n)| (class, kex, n))
        .collect()
}

fn counts() -> &'static Mutex<BTreeMap<Key, u64>> {
    static COUNTS: OnceLock<Mutex<BTreeMap<Key, u64>>> = OnceLock::new();
    COUNTS.get_or_init(|| Mutex::new(baseline()))
}

/// Every series, at 0, so that each exists from the start: a counter series
/// that appears at 1 hides its first increment from `increase()`, and the
/// first classical exchange is the one to see.
fn baseline() -> BTreeMap<Key, u64> {
    let mut out = BTreeMap::new();
    for class in [TargetClass::Read, TargetClass::Write] {
        for kex in algorithms::ALL_KEX {
            out.insert((class, kex.as_ref()), 0);
        }
        out.insert((class, "other"), 0);
    }
    out
}

/// Whether an exchange in `kex` is the first classical one of `class` under
/// `compatible`, and so is warned about. The stricter profiles offer no
/// classical exchange to fall back to.
fn first_classical(profile: Profile, class: TargetClass, kex: &'static str) -> bool {
    static WARNED: OnceLock<Mutex<BTreeSet<Key>>> = OnceLock::new();
    profile == Profile::Compatible
        && !algorithms::is_post_quantum(kex)
        && WARNED
            .get_or_init(Mutex::default)
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert((class, kex))
}

/// A finished key exchange: count it and warn once about a classical one
/// under `compatible`.
fn completed(profile: Profile, class: TargetClass, negotiated: &Negotiated) {
    let kex = negotiated.kex;
    *counts()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .entry((class, kex))
        .or_insert(0) += 1;
    if first_classical(profile, class, kex) {
        tracing::warn!(
            class = class.name(),
            kex,
            "an SSH target of this class did not agree to a post-quantum key exchange: the connection used {kex}, which a quantum computer could break later. Logged once per class and key exchange; ferrowarden_ssh_key_exchanges_total counts every exchange"
        );
    }
}

#[cfg(test)]
pub(crate) mod test_wrapper;
#[cfg(test)]
mod tests;
