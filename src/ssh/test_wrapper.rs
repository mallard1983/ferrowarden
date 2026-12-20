//! An in-process SSH server that plays the `ferrowarden-exec` wrapper, for the
//! tests of the run path ([`super::exec`]) and of `POST /v1/ssh/exec`
//! ([`crate::api::ssh_exec`]): it reads the request message from the channel
//! and answers with frames. The keys and every secret are made when a test
//! runs.

use std::borrow::Cow;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use russh::keys::{Algorithm, PrivateKey};
use russh::server::{self, Auth, Msg, Session, VerifiedPublicKey};
use russh::{cipher, kex, Channel, ChannelId, Preferred};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use super::frame::{ExitStatus, Request, RequestLimits, ResponseFrame, ResponseWriter};

/// What happens on the channel once the server has read the whole request.
pub enum Tail {
    /// Send EOF and close, as a wrapper that has finished does.
    Finish,
    /// Close without a word more.
    Close,
    /// Say nothing more and keep the channel open: a run that does not end.
    Hang,
}

pub struct Reply {
    pub bytes: Vec<u8>,
    /// Send the bytes in pieces of this size (the whole of them if 0).
    pub piece: usize,
    pub tail: Tail,
}

impl Reply {
    pub fn frames(frames: &[ResponseFrame]) -> Self {
        Reply {
            bytes: stream(frames),
            piece: 0,
            tail: Tail::Finish,
        }
    }

    pub fn pieces(mut self, piece: usize) -> Self {
        self.piece = piece;
        self
    }

    pub fn then(mut self, tail: Tail) -> Self {
        self.tail = tail;
        self
    }
}

/// The bytes of a response stream: the header and the frames.
pub fn stream(frames: &[ResponseFrame]) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut writer = ResponseWriter::new(&mut bytes);
    for f in frames {
        writer.send(f).unwrap();
    }
    bytes
}

pub fn end(exit: ExitStatus) -> ResponseFrame {
    ResponseFrame::End {
        exit,
        timed_out: false,
        ended_cleanly: true,
        bind_file_sha384: None,
        definition_sha384: None,
        failed_prepare: None,
    }
}

type Script = Arc<dyn Fn(&Request) -> Reply + Send + Sync>;

#[derive(Default)]
pub struct Seen {
    /// The requests the wrapper read, decoded.
    pub requests: Mutex<Vec<Request>>,
    /// The command of each exec request: it must be empty.
    pub commands: Mutex<Vec<Vec<u8>>>,
    /// Connections accepted, and channels the client closed.
    pub connections: AtomicUsize,
    pub closes: AtomicUsize,
    /// Connections that have ended, however they ended.
    pub ended: AtomicUsize,
    /// When the first session channel was opened.
    pub channel_opened: Mutex<Option<Instant>>,
}

struct Handler {
    script: Script,
    seen: Arc<Seen>,
    accept_exec: bool,
    /// When set, the exec request is not answered until this is released.
    hold_exec: Option<Arc<tokio::sync::Notify>>,
    buffer: Vec<u8>,
}

impl server::Handler for Handler {
    type Error = russh::Error;

    async fn auth_publickey_offered(
        &mut self,
        _user: &str,
        _offer: server::PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    async fn auth_publickey(
        &mut self,
        _user: &str,
        _key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.seen
            .channel_opened
            .lock()
            .unwrap()
            .get_or_insert_with(Instant::now);
        reply.accept().await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.seen.commands.lock().unwrap().push(data.to_vec());
        if let Some(hold) = &self.hold_exec {
            hold.notified().await;
        }
        if self.accept_exec {
            session.channel_success(channel)?;
        } else {
            session.channel_failure(channel)?;
        }
        Ok(())
    }

    async fn data(
        &mut self,
        _channel: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.buffer.extend_from_slice(data);
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let request = Request::decode(&self.buffer, &RequestLimits::default())
            .expect("the client sent a request the wrapper can read");
        let reply = (self.script)(&request);
        self.seen.requests.lock().unwrap().push(request);
        let piece = if reply.piece == 0 {
            reply.bytes.len().max(1)
        } else {
            reply.piece
        };
        for chunk in reply.bytes.chunks(piece) {
            session.data(channel, chunk.to_vec())?;
        }
        match reply.tail {
            Tail::Finish => {
                session.eof(channel)?;
                session.close(channel)?;
            }
            Tail::Close => session.close(channel)?,
            Tail::Hang => {}
        }
        Ok(())
    }

    async fn channel_close(
        &mut self,
        _channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.seen.closes.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

pub struct TestServer {
    pub port: u16,
    pub host_key: PrivateKey,
    pub seen: Arc<Seen>,
    task: JoinHandle<()>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub fn ed25519() -> PrivateKey {
    PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap()
}

/// A server on 127.0.0.1 that accepts any user key and runs `script`.
pub async fn serve(
    accept_exec: bool,
    script: impl Fn(&Request) -> Reply + Send + Sync + 'static,
) -> TestServer {
    serve_holding(accept_exec, None, script).await
}

/// [`serve`], answering the exec request only when `hold_exec` is notified.
pub async fn serve_holding(
    accept_exec: bool,
    hold_exec: Option<Arc<tokio::sync::Notify>>,
    script: impl Fn(&Request) -> Reply + Send + Sync + 'static,
) -> TestServer {
    let host_key = ed25519();
    let mut kex = vec![
        kex::MLKEM768X25519_SHA256,
        kex::CURVE25519,
        kex::ECDH_SHA2_NISTP256,
    ];
    kex.push(kex::EXTENSION_SUPPORT_AS_SERVER);
    kex.push(kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER);
    let config = Arc::new(server::Config {
        keys: vec![host_key.clone()],
        preferred: Preferred {
            kex: Cow::Owned(kex),
            cipher: Cow::Owned(vec![
                cipher::CHACHA20_POLY1305,
                cipher::AES_128_GCM,
                cipher::AES_256_GCM,
            ]),
            ..Preferred::DEFAULT
        },
        auth_rejection_time: Duration::ZERO,
        auth_rejection_time_initial: Some(Duration::ZERO),
        ..server::Config::default()
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Seen::default());
    let script: Script = Arc::new(script);
    let task = tokio::spawn({
        let seen = seen.clone();
        async move {
            while let Ok((stream, _)) = listener.accept().await {
                seen.connections.fetch_add(1, Ordering::SeqCst);
                let handler = Handler {
                    script: script.clone(),
                    seen: seen.clone(),
                    accept_exec,
                    hold_exec: hold_exec.clone(),
                    buffer: Vec::new(),
                };
                if let Ok(session) = server::run_stream(config.clone(), stream, handler).await {
                    let seen = seen.clone();
                    tokio::spawn(async move {
                        let _ = session.await;
                        seen.ended.fetch_add(1, Ordering::SeqCst);
                    });
                }
            }
        }
    });
    TestServer {
        port,
        host_key,
        seen,
        task,
    }
}

/// Wait (a few seconds at most) for the server to have seen a channel close.
pub async fn closed(server: &TestServer) -> bool {
    for _ in 0..100 {
        if server.seen.closes.load(Ordering::SeqCst) > 0 {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

/// Wait (a few seconds at most) for `count` connections to have ended.
pub async fn ended(server: &TestServer, count: usize) -> bool {
    for _ in 0..100 {
        if server.seen.ended.load(Ordering::SeqCst) >= count {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}
