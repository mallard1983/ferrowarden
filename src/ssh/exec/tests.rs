//! The run path against an in-process SSH server that plays the wrapper: it
//! reads the request message from the channel and answers with frames. The
//! keys and every secret are made when a test runs.

use super::*;

use std::borrow::Cow;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use russh::keys::{Algorithm, PrivateKey};
use russh::server::{self, Auth, Msg, Session, VerifiedPublicKey};
use russh::{cipher, kex, Channel, ChannelId, Preferred};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use crate::proxy::placeholder::{self, Collected};
use crate::proxy::scrub::Secret;
use crate::proxy::substitute::{Resolved, ResolvedValues};
use crate::ssh::frame::{Prepare, ReasonCode, RequestLimits, ResponseWriter};
use crate::ssh::targets::{Source, TargetSpec};
use crate::test_values::random_secret;
use crate::vault::fake::FakeVault;
use crate::vault::model::{CredentialEntry, CredentialMap};
use crate::vault::ssh_key::{ssh_key, test_support};

// ── What the fake wrapper does ────────────────────────────────────────────────

/// What happens on the channel once the server has read the whole request.
enum Tail {
    /// Send EOF and close, as a wrapper that has finished does.
    Finish,
    /// Close without a word more.
    Close,
    /// Say nothing more and keep the channel open: a run that does not end.
    Hang,
}

struct Reply {
    bytes: Vec<u8>,
    /// Send the bytes in pieces of this size (the whole of them if 0).
    piece: usize,
    tail: Tail,
}

impl Reply {
    fn frames(frames: &[ResponseFrame]) -> Self {
        Reply {
            bytes: stream(frames),
            piece: 0,
            tail: Tail::Finish,
        }
    }

    fn pieces(mut self, piece: usize) -> Self {
        self.piece = piece;
        self
    }

    fn then(mut self, tail: Tail) -> Self {
        self.tail = tail;
        self
    }
}

/// The bytes of a response stream: the header and the frames.
fn stream(frames: &[ResponseFrame]) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut writer = ResponseWriter::new(&mut bytes);
    for f in frames {
        writer.send(f).unwrap();
    }
    bytes
}

fn end(exit: ExitStatus) -> ResponseFrame {
    ResponseFrame::End {
        exit,
        timed_out: false,
        ended_cleanly: true,
        bind_file_sha384: None,
        failed_prepare: None,
    }
}

type Script = Arc<dyn Fn(&Request) -> Reply + Send + Sync>;

#[derive(Default)]
struct Seen {
    /// The requests the wrapper read, decoded.
    requests: Mutex<Vec<Request>>,
    /// The command of each exec request: it must be empty.
    commands: Mutex<Vec<Vec<u8>>>,
    /// Connections accepted, and channels the client closed.
    connections: AtomicUsize,
    closes: AtomicUsize,
    /// Connections that have ended, however they ended.
    ended: AtomicUsize,
    /// When the first session channel was opened.
    channel_opened: Mutex<Option<Instant>>,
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

struct TestServer {
    port: u16,
    host_key: PrivateKey,
    seen: Arc<Seen>,
    task: JoinHandle<()>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn ed25519() -> PrivateKey {
    PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap()
}

/// A server on 127.0.0.1 that accepts any user key and runs `script`.
async fn serve(
    accept_exec: bool,
    script: impl Fn(&Request) -> Reply + Send + Sync + 'static,
) -> TestServer {
    serve_holding(accept_exec, None, script).await
}

/// [`serve`], answering the exec request only when `hold_exec` is notified.
async fn serve_holding(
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
async fn closed(server: &TestServer) -> bool {
    for _ in 0..100 {
        if server.seen.closes.load(Ordering::SeqCst) > 0 {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

/// Wait (a few seconds at most) for `count` connections to have ended.
async fn ended(server: &TestServer, count: usize) -> bool {
    for _ in 0..100 {
        if server.seen.ended.load(Ordering::SeqCst) >= count {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

// ── The client side ───────────────────────────────────────────────────────────

fn target_for(server: &TestServer, pin: &PrivateKey) -> Target {
    let spec = TargetSpec {
        name: "lab".into(),
        host: "127.0.0.1".into(),
        port: server.port,
        user: "agent".into(),
        key: "lab_ssh".into(),
        host_keys: vec![pin.public_key().to_openssh().unwrap()],
        profile: None,
        rules: vec![],
        protected_paths: vec![],
        profiles: Default::default(),
    };
    Target::from_spec(&spec, Profile::Compatible, Source::Api, None).unwrap()
}

/// The vault's key for the target, read the way a run reads it.
async fn user_key() -> SshKeyMaterial {
    let vault = FakeVault::default();
    let key = ed25519();
    vault.set_ssh_key("k1", &test_support::openssh(&key), None);
    let mut map = CredentialMap::new();
    map.insert("lab_ssh".into(), vec![CredentialEntry::ssh_key("k1")]);
    ssh_key(&vault, &map, "lab_ssh").await.unwrap()
}

fn opts(cap: usize) -> Options {
    Options {
        class_profile: Profile::Compatible,
        timeout: Duration::from_secs(20),
        connect_timeout: Duration::from_secs(20),
        ceiling: 1 << 20,
        cap,
    }
}

fn command(args: &[&str], stdin: &[u8]) -> ExecRequest {
    ExecRequest {
        argv: args.iter().map(|a| a.as_bytes().to_vec()).collect(),
        stdin: Zeroizing::new(stdin.to_vec()),
        // The test key is a read target's, whose request must list its reads.
        reads: vec![b"/srv/app".to_vec()],
        prepare: Vec::new(),
        bind_file: None,
        makes_bind_file: None,
        git_key: None,
    }
}

async fn run_on(
    server: &TestServer,
    request: ExecRequest,
    secrets: &[Secret<'_>],
    options: &Options,
) -> Result<ExecOutcome, ExecError> {
    let target = target_for(server, &server.host_key);
    run(&target, &user_key().await, request, secrets, options).await
}

// ── The request arrives as sent ───────────────────────────────────────────────

#[tokio::test]
async fn the_wrapper_is_told_the_targets_kind_and_protected_paths() {
    let server = serve(true, |_req| Reply::frames(&[end(ExitStatus::Code(0))])).await;
    let mut target_spec = target_for(&server, &server.host_key).to_spec();
    target_spec.protected_paths = vec!["/opt/stacks/*/.env".into(), "/srv/**/secrets".into()];
    let target = Target::from_spec(&target_spec, Profile::Compatible, Source::Api, None).unwrap();
    let mut key = user_key().await;
    // The key item of a write target carries `ferrowarden_approval`.
    key.access.approval_required = true;
    let mut write_command = command(&["/bin/true"], b"");
    // A write target's request lists no reads.
    write_command.reads.clear();
    run(&target, &key, write_command, &[], &opts(1 << 16))
        .await
        .unwrap();
    let seen = server.seen.requests.lock().unwrap();
    assert_eq!(seen[0].kind, TargetKind::Write);
    assert_eq!(
        seen[0].protected,
        vec![b"/opt/stacks/*/.env".to_vec(), b"/srv/**/secrets".to_vec()]
    );
}

#[tokio::test]
async fn the_bind_fields_and_the_git_key_reach_the_wrapper_and_the_hash_comes_back() {
    let hash = [0x5a; crate::ssh::frame::SHA384_LEN];
    let server = serve(true, move |_req| {
        Reply::frames(&[ResponseFrame::End {
            exit: ExitStatus::Code(0),
            timed_out: false,
            ended_cleanly: true,
            bind_file_sha384: Some(hash),
            failed_prepare: None,
        }])
    })
    .await;
    let key_text = random_secret();
    let mut request = command(&["terraform", "plan", "-out=/srv/app/plan.bin"], b"");
    request.makes_bind_file = Some(b"/srv/app/plan.bin".to_vec());
    request.git_key = Some(Zeroizing::new(key_text.clone().into_bytes()));
    let outcome = run_on(&server, request, &[], &opts(1 << 16)).await.unwrap();
    assert_eq!(outcome.bind_file_sha384, Some(hash));
    {
        let seen = server.seen.requests.lock().unwrap();
        assert_eq!(
            seen[0].makes_bind_file.as_deref(),
            Some(&b"/srv/app/plan.bin"[..])
        );
        assert_eq!(
            seen[0].git_key.as_ref().map(|k| k.to_vec()),
            Some(key_text.into_bytes())
        );
        assert!(seen[0].bind_file.is_none());
    }

    let mut request = command(&["terraform", "apply", "/srv/app/plan.bin"], b"");
    request.bind_file = Some(crate::ssh::frame::BindFile {
        path: b"/srv/app/plan.bin".to_vec(),
        sha384: hash,
    });
    run_on(&server, request, &[], &opts(1 << 16)).await.unwrap();
    let seen = server.seen.requests.lock().unwrap();
    assert_eq!(seen[1].bind_file.as_ref().unwrap().sha384, hash);
}

#[tokio::test]
async fn the_reads_and_the_prepare_commands_of_the_request_reach_the_wrapper() {
    let server = serve(true, |_req| Reply::frames(&[end(ExitStatus::Code(0))])).await;
    let mut request = command(&["terraform", "plan"], b"");
    request.reads = vec![b"/srv/app".to_vec(), b"/srv/modules".to_vec()];
    request.prepare = vec![
        Prepare {
            argv: vec![b"terraform".to_vec(), b"init".to_vec()],
            may_connect: true,
        },
        Prepare {
            argv: vec![b"make".to_vec(), b"gen".to_vec()],
            may_connect: false,
        },
    ];
    let expected_reads = request.reads.clone();
    let expected_prepare = request.prepare.clone();
    run_on(&server, request, &[], &opts(1 << 16)).await.unwrap();
    let seen = server.seen.requests.lock().unwrap();
    assert_eq!(seen[0].reads, expected_reads);
    assert_eq!(seen[0].prepare, expected_prepare);
}

#[tokio::test]
async fn a_read_request_without_reads_is_refused_before_any_connection() {
    let server = serve(true, |_| Reply::frames(&[end(ExitStatus::Code(0))])).await;
    let mut request = command(&["ls"], b"");
    request.reads.clear();
    let err = run_on(&server, request, &[], &opts(100)).await.unwrap_err();
    assert!(matches!(err, ExecError::Request(_)), "{err:?}");
    assert_eq!(server.seen.connections.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn argv_and_stdin_arrive_intact_and_the_answer_is_read_in_small_pieces() {
    let server = serve(true, |req| {
        // Echo what the wrapper was given, so the answer proves the request.
        let mut out = Vec::new();
        for a in &req.argv {
            out.extend_from_slice(a);
            out.push(b'|');
        }
        Reply::frames(&[
            ResponseFrame::stdout(&out),
            ResponseFrame::stdout(&req.stdin),
            ResponseFrame::stderr(b"warn"),
            end(ExitStatus::Code(3)),
        ])
        // Three bytes at a time: no frame boundary lines up with a packet.
        .pieces(3)
    })
    .await;
    let stdin = "line one\nline \u{e9} two\n";
    let outcome = run_on(
        &server,
        command(
            &["/usr/bin/tool", "--flag", "a b", "caf\u{e9}"],
            stdin.as_bytes(),
        ),
        &[],
        &opts(1 << 16),
    )
    .await
    .unwrap();

    let seen = server.seen.requests.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(
        seen[0].argv,
        vec![
            b"/usr/bin/tool".to_vec(),
            b"--flag".to_vec(),
            b"a b".to_vec(),
            "caf\u{e9}".as_bytes().to_vec()
        ]
    );
    assert_eq!(&*seen[0].stdin, stdin.as_bytes());
    assert!(seen[0].cwd.is_none());
    assert!(seen[0].env.is_empty());
    // The run's limit travels to the wrapper, which bounds the run itself.
    assert_eq!(seen[0].timeout_ms, 20_000);
    // A key item without `ferrowarden_approval` is a read target's, and the
    // wrapper is told so; this target protects nothing.
    assert_eq!(seen[0].kind, TargetKind::Read);
    assert!(seen[0].protected.is_empty());
    assert_eq!(seen[0].reads, vec![b"/srv/app".to_vec()]);
    assert!(seen[0].prepare.is_empty());
    // The command of the exec request is empty: the forced command is what
    // runs, and nothing the agent sent is on its command line.
    assert_eq!(
        *server.seen.commands.lock().unwrap(),
        vec![Vec::<u8>::new()]
    );

    assert_eq!(outcome.exit, Some(ExitStatus::Code(3)));
    assert_eq!(
        outcome.stdout.body,
        format!("/usr/bin/tool|--flag|a b|caf\u{e9}|{stdin}")
    );
    assert_eq!(outcome.stderr.body, "warn");
    assert!(!outcome.stdout.base64 && !outcome.truncated && !outcome.timed_out);
    assert!(outcome.ended_cleanly);
    assert_eq!(outcome.bytes_out, outcome.stdout.body.len() as u64 + 4);
    // Everything of the request was sent, and that is what is counted.
    let expected = Request {
        argv: seen[0].argv.clone(),
        cwd: None,
        env: Vec::new(),
        stdin: Zeroizing::new(stdin.as_bytes().to_vec()),
        timeout_ms: wrapper_timeout_ms(opts(1 << 16).timeout),
        kind: TargetKind::Read,
        protected: Vec::new(),
        reads: seen[0].reads.clone(),
        prepare: seen[0].prepare.clone(),
        bind_file: None,
        makes_bind_file: None,
        git_key: None,
    }
    .encode()
    .unwrap()
    .len() as u64;
    assert_eq!(outcome.bytes_in, expected);
    assert!(outcome.negotiated.strict_kex);
}

#[tokio::test]
async fn a_signal_is_reported_as_a_signal_and_the_target_class_follows_the_key() {
    let server = serve(true, |_| {
        Reply::frames(&[ResponseFrame::End {
            exit: ExitStatus::Signal(9),
            timed_out: false,
            ended_cleanly: false,
            bind_file_sha384: None,
            failed_prepare: None,
        }])
    })
    .await;
    let outcome = run_on(&server, command(&["sleep", "9"], b""), &[], &opts(100))
        .await
        .unwrap();
    assert_eq!(outcome.exit, Some(ExitStatus::Signal(9)));
    assert!(!outcome.ended_cleanly, "the wrapper's word is passed on");
    assert!(outcome.stdout.body.is_empty() && !outcome.truncated);
}

// ── Secrets in stdin, and scrubbing ───────────────────────────────────────────

fn resolved(value: &str, scrub: bool) -> Resolved {
    Resolved {
        value: Zeroizing::new(value.to_string()),
        scrub,
        card_number: false,
    }
}

#[test]
fn placeholders_in_stdin_are_replaced_and_their_values_listed_for_scrubbing() {
    let (token, user) = (random_secret(), random_secret());
    let text = "user={{vault:svc:username}} token={{vault:svc_token}}\n";
    let mut used = Collected::default();
    placeholder::collect(text, &mut used).unwrap();
    let mut values = ResolvedValues::new();
    for p in &used.vault {
        let r = if p.label().ends_with("username") {
            // A user name is not secret, as for a forward.
            resolved(&user, false)
        } else {
            resolved(&token, true)
        };
        values.insert(p.clone(), r);
    }
    let (bytes, scrub) = substitute_stdin(text, &values);
    assert_eq!(
        String::from_utf8(bytes.to_vec()).unwrap(),
        format!("user={user} token={token}\n")
    );
    assert_eq!(scrub.len(), 1);
    assert_eq!(scrub[0].as_str(), token);
    assert_eq!(secrets_of(&scrub).len(), 1);
}

#[tokio::test]
async fn a_secret_reaches_the_program_and_is_scrubbed_from_what_it_prints_back() {
    let secret = random_secret();
    let server = serve(true, |req| {
        // The program gets the secret on stdin and prints it every way it
        // can: raw, in base64 and in URL-safe base64.
        let text = String::from_utf8(req.stdin.to_vec()).unwrap();
        let value = text.trim().strip_prefix("token=").unwrap().to_string();
        Reply::frames(&[
            ResponseFrame::stdout(format!("got {value}\n").as_bytes()),
            ResponseFrame::stdout(STANDARD.encode(&value).as_bytes()),
            ResponseFrame::stderr(
                format!("bad token {value} / {}", URL_SAFE_NO_PAD.encode(&value)).as_bytes(),
            ),
            end(ExitStatus::Code(1)),
        ])
    })
    .await;

    let text = "token={{vault:svc_token}}\n";
    let mut used = Collected::default();
    placeholder::collect(text, &mut used).unwrap();
    let mut values = ResolvedValues::new();
    for p in &used.vault {
        values.insert(p.clone(), resolved(&secret, true));
    }
    let (stdin, scrub) = substitute_stdin(text, &values);
    let secrets = secrets_of(&scrub);
    let outcome = run_on(
        &server,
        ExecRequest {
            argv: vec![b"login".to_vec()],
            stdin,
            reads: vec![b"/srv/app".to_vec()],
            prepare: Vec::new(),
            bind_file: None,
            makes_bind_file: None,
            git_key: None,
        },
        &secrets,
        &opts(1 << 16),
    )
    .await
    .unwrap();

    // It arrived, whole.
    let seen = server.seen.requests.lock().unwrap();
    assert_eq!(&*seen[0].stdin, format!("token={secret}\n").as_bytes());
    // And none of its forms comes back.
    for body in [&outcome.stdout.body, &outcome.stderr.body] {
        assert!(!body.contains(&secret), "{body}");
        assert!(!body.contains(&STANDARD.encode(&secret)), "{body}");
        assert!(!body.contains(&URL_SAFE_NO_PAD.encode(&secret)), "{body}");
    }
    assert!(outcome.stdout.body.contains("[REDACTED]"));
    assert!(outcome.stderr.body.contains("bad token [REDACTED]"));
}

#[tokio::test]
async fn output_is_scrubbed_before_it_is_cut_so_a_secret_at_the_cap_is_not_half_shown() {
    let secret = random_secret();
    let pad = "p".repeat(40);
    let (out, echoed) = (format!("{pad}{secret}{pad}"), secret.clone());
    let server = serve(true, move |_| {
        Reply::frames(&[
            ResponseFrame::stdout(out.as_bytes()),
            ResponseFrame::stderr(out.as_bytes()),
            end(ExitStatus::Code(0)),
        ])
    })
    .await;
    // The cap falls five characters into the secret.
    let cap = pad.len() + 5;
    let secrets = [Secret::redacted(&echoed)];
    let outcome = run_on(&server, command(&["cat"], b""), &secrets, &opts(cap))
        .await
        .unwrap();
    assert!(outcome.truncated);
    for body in [&outcome.stdout.body, &outcome.stderr.body] {
        assert!(body.len() <= cap, "{} > {cap}", body.len());
        assert!(body.starts_with(&pad));
        // Cut first, then scrubbed, this would end in the first five
        // characters of the secret.
        assert!(!body.contains(&echoed[..5]), "{body}");
    }
}

#[tokio::test]
async fn output_that_is_not_text_comes_back_as_scrubbed_base64() {
    let secret = random_secret();
    let mut raw = vec![0xff, 0xfe, 0x00];
    raw.extend_from_slice(secret.as_bytes());
    raw.extend_from_slice(&[0x80, 0x81]);
    let server = serve(true, move |_| {
        Reply::frames(&[ResponseFrame::stdout(&raw), end(ExitStatus::Code(0))])
    })
    .await;
    let secrets = [Secret::redacted(&secret)];
    let outcome = run_on(&server, command(&["dd"], b""), &secrets, &opts(1 << 16))
        .await
        .unwrap();
    assert!(outcome.stdout.base64);
    assert_eq!(outcome.stdout.encoding(), "base64");
    let bytes = STANDARD.decode(&outcome.stdout.body).unwrap();
    assert!(!bytes.windows(secret.len()).any(|w| w == secret.as_bytes()));
    assert_eq!(&bytes[..3], &[0xff, 0xfe, 0x00]);
    assert!(bytes.ends_with(&[0x80, 0x81]));
    assert!(!outcome.stderr.base64, "an empty stream is text");
}

// ── The ceiling, a refusal, the timeout, a broken answer ──────────────────────

#[tokio::test]
async fn output_over_the_ceiling_is_withheld_whole_and_the_channel_is_closed() {
    let server = serve(true, |_| {
        Reply::frames(&[
            ResponseFrame::stdout(&[b'a'; 80]),
            ResponseFrame::stderr(&[b'b'; 80]),
        ])
        // The wrapper goes on running: only the client can end the channel.
        .then(Tail::Hang)
    })
    .await;
    let mut options = opts(1 << 16);
    options.ceiling = 100;
    let outcome = run_on(&server, command(&["yes"], b""), &[], &options)
        .await
        .unwrap();
    assert!(outcome.withheld && outcome.truncated);
    assert_eq!(outcome.stdout.body, OUTPUT_WITHHELD);
    assert_eq!(outcome.stderr.body, OUTPUT_WITHHELD);
    assert!(outcome.stdout.body.starts_with("[WITHHELD: "));
    assert_eq!(outcome.exit, None, "the wrapper did not finish");
    assert!(!outcome.ended_cleanly);
    assert!(closed(&server).await, "the run's channel was closed");
}

#[tokio::test]
async fn a_refused_frame_is_an_error_with_its_reason_and_scrubbed_text() {
    let secret = random_secret();
    let message = format!("target busy, try later ({secret})");
    let server = serve(true, move |_| {
        Reply::frames(&[ResponseFrame::Refused {
            reason: ReasonCode::TargetBusy,
            message: message.clone(),
        }])
    })
    .await;
    let secrets = [Secret::redacted(&secret)];
    let err = run_on(&server, command(&["ls"], b""), &secrets, &opts(100))
        .await
        .unwrap_err();
    let ExecError::Refused { reason, message } = &err else {
        panic!("{err:?}");
    };
    assert_eq!(reason, "target_busy");
    assert!(message.contains("[REDACTED]") && !message.contains(&secret));

    let ferro = FerroError::from(err);
    assert_eq!(ferro.status_code(), axum::http::StatusCode::CONFLICT);
    assert_eq!(ferro.create_code(), Some("ssh_refused"));
}

#[tokio::test]
async fn a_timeout_closes_the_channel_and_says_so() {
    let server = serve(true, |_| {
        Reply::frames(&[ResponseFrame::stdout(b"started\n")]).then(Tail::Hang)
    })
    .await;
    // Nothing here depends on what the server managed to send before the
    // limit: the output is checked in the test below, with a limit far past
    // the time the server needs. This one is about the limit.
    let mut options = opts(1 << 16);
    options.timeout = Duration::from_millis(300);
    // The guard is separate from the run's own limit: a run that hangs in
    // its clean-up fails here and not by waiting for ever.
    let outcome = tokio::time::timeout(
        Duration::from_secs(30),
        run_on(&server, command(&["sleep", "1000"], b""), &[], &options),
    )
    .await
    .expect("the run did not return after its time limit")
    .unwrap();
    assert!(outcome.timed_out);
    assert_eq!(outcome.exit, None);
    assert!(!outcome.ended_cleanly, "the wrapper never said so");
    // Closing the channel is what makes the wrapper end the run.
    assert!(closed(&server).await);
}

#[tokio::test]
async fn what_a_timed_out_run_printed_is_returned_but_not_the_start_of_a_secret() {
    let secret = random_secret();
    let started = format!("started\nkey=ok {}", &secret[..6]);
    let server = serve(true, move |_| {
        Reply::frames(&[ResponseFrame::stdout(started.as_bytes())]).then(Tail::Hang)
    })
    .await;
    let mut options = opts(1 << 16);
    // Far longer than the server needs to send its few bytes, so that the
    // limit ends the run after the output has arrived and not before.
    options.timeout = Duration::from_secs(4);
    let secrets = [Secret::redacted(&secret)];
    let outcome = run_on(
        &server,
        command(&["sleep", "1000"], b""),
        &secrets,
        &options,
    )
    .await
    .unwrap();
    assert!(outcome.timed_out);
    // What came before the partial secret is the agent's; the partial secret
    // is not, and the output says it was held back.
    assert_eq!(outcome.stdout.body, "started\nkey=ok ");
    assert!(outcome.truncated);
    assert!(!outcome.stdout.body.contains(&secret[..6]));
}

#[tokio::test]
async fn a_partial_secret_is_held_back_when_the_wrapper_reports_the_timeout() {
    let secret = random_secret();
    let started = format!("started\nkey=ok {}", &secret[..6]);
    let server = serve(true, move |_| {
        // The wrapper stopped the command inside the secret and says so.
        Reply::frames(&[
            ResponseFrame::stdout(started.as_bytes()),
            ResponseFrame::End {
                exit: ExitStatus::Signal(9),
                timed_out: true,
                ended_cleanly: true,
                bind_file_sha384: None,
                failed_prepare: None,
            },
        ])
    })
    .await;
    let secrets = [Secret::redacted(&secret)];
    let outcome = run_on(
        &server,
        command(&["sleep", "1000"], b""),
        &secrets,
        &opts(1 << 16),
    )
    .await
    .unwrap();
    assert!(outcome.timed_out);
    assert_eq!(outcome.stdout.body, "started\nkey=ok ");
    assert!(outcome.truncated);
}

#[test]
fn a_secret_that_starts_with_itself_is_not_given_out_by_halves() {
    let secrets = [Secret::redacted("abcdabcd")];
    // The stream ends in all of it, and in its first half: the half is not
    // given out, and neither is the whole.
    let stream = b"out abcdabcd";
    assert_eq!(partial_secret_tail(stream, &secrets), 4);
    assert_eq!(releasable_len(stream, &secrets), Some(4));
    // A secret that was written out before more output is not in the way.
    let later = b"abcdabcd and more";
    assert_eq!(releasable_len(later, &secrets), Some(later.len()));
    // The tail on its own, with no whole secret before it.
    assert_eq!(releasable_len(b"out abcd", &secrets), Some(4));
    // Overlapping secrets: leaving out the first moves the cut into the
    // second, which is left out too.
    let two = [Secret::redacted("xxabcd"), Secret::redacted("cdefgh")];
    assert_eq!(releasable_len(b"ok xxabcdefg", &two), Some(3));
    assert_eq!(releasable_len(b"nothing here", &secrets), Some(12));
}

#[test]
fn a_cut_that_breaks_a_json_body_withholds_the_stream() {
    // The secret's JSON-escaped form is not what the text scrubber looks for,
    // and the cut takes the closing brace that made the body JSON.
    let secret = "}abcde";
    let secrets = [Secret::redacted(secret)];
    let body = br#"{"v":"\u007dabcde"}"#;
    let (stream, cut) = render_cut_short(body, true, &secrets, 1 << 16);
    assert!(cut);
    assert_eq!(stream.body, CUT_OUTPUT_WITHHELD);
    // The same body, not cut short, is scrubbed as JSON and keeps no secret.
    let (stream, cut) = render_cut_short(body, false, &secrets, 1 << 16);
    assert!(!cut && !stream.body.contains("abcde"), "{}", stream.body);
    // A run that timed out with nothing to hold back takes the usual path.
    let plain = b"{\"v\":1}
";
    let (stream, cut) = render_cut_short(plain, true, &secrets, 1 << 16);
    assert!(!cut);
    assert_eq!(
        stream.body,
        "{\"v\":1}
"
    );
}

#[test]
fn a_secret_that_repeats_through_the_whole_output_is_withheld_quickly() {
    let secrets = [Secret::redacted("aaaaaaaa")];
    // 16 MiB of the secret's own text: the cut would step back seven bytes at
    // a time for the length of it.
    let bytes = vec![b'a'; 16 << 20];
    let began = Instant::now();
    assert_eq!(releasable_len(&bytes, &secrets), None);
    let (stream, cut) = render_cut_short(&bytes, true, &secrets, 1 << 16);
    assert!(cut);
    assert_eq!(stream.body, CUT_OUTPUT_WITHHELD);
    assert!(
        began.elapsed() < Duration::from_secs(5),
        "{:?}",
        began.elapsed()
    );
}

#[tokio::test]
async fn a_timed_out_run_that_ends_in_a_whole_self_overlapping_secret_gives_none_of_it() {
    let secret = "abcdabcd".to_string();
    let server = serve(true, |_| {
        Reply::frames(&[ResponseFrame::stdout(b"started abcdabcd")]).then(Tail::Hang)
    })
    .await;
    let mut options = opts(1 << 16);
    options.timeout = Duration::from_secs(4);
    let secrets = [Secret::redacted(&secret)];
    let outcome = run_on(
        &server,
        command(&["sleep", "1000"], b""),
        &secrets,
        &options,
    )
    .await
    .unwrap();
    assert!(outcome.timed_out);
    assert_eq!(outcome.stdout.body, "started ");
    assert!(!outcome.stdout.body.contains("abcd"));
}

#[tokio::test]
async fn the_connection_is_closed_when_the_run_returns_and_when_the_socket_is_shut() {
    let server = serve(true, |_| Reply::frames(&[end(ExitStatus::Code(0))])).await;
    run_on(&server, command(&["ls"], b""), &[], &opts(100))
        .await
        .unwrap();
    assert!(ended(&server, 1).await, "the server never saw the end");

    // With no disconnect sent at all, the shutdown alone ends the connection
    // for the server: the case of a teardown that cannot complete.
    let o = opts(100);
    let target = target_for(&server, &server.host_key);
    let key = user_key().await;
    let mut connected = connect(&Params {
        host: &target.host,
        port: target.port,
        user: &target.user,
        key: key.key.clone(),
        pins: &target.pins,
        profile: o.class_profile,
        class: class_of(&key),
        timeout: o.connect_timeout,
    })
    .await
    .unwrap();
    connected.shutdown_socket();
    assert!(ended(&server, 2).await, "the server never saw the EOF");
    drop(connected);
}

#[tokio::test]
async fn bytes_after_a_refusal_are_refused_in_the_same_message_or_the_next() {
    let refused = || ResponseFrame::Refused {
        reason: ReasonCode::TargetBusy,
        message: "busy".into(),
    };
    let whole = stream(&[refused()]).len();
    for piece in [0, whole] {
        let server = serve(true, move |_| {
            let mut bytes = stream(&[refused()]);
            bytes.extend_from_slice(b"more output");
            Reply {
                bytes,
                piece,
                tail: Tail::Finish,
            }
        })
        .await;
        let err = run_on(&server, command(&["ls"], b""), &[], &opts(100))
            .await
            .unwrap_err();
        assert!(
            matches!(err, ExecError::Protocol(FrameError::DataAfterFinal)),
            "piece {piece}: {err:?}"
        );
    }
}

#[tokio::test]
async fn a_refusal_is_not_trusted_until_the_stream_has_ended() {
    let server = serve(true, |_| {
        Reply::frames(&[ResponseFrame::Refused {
            reason: ReasonCode::TargetBusy,
            message: "busy".into(),
        }])
        .then(Tail::Hang)
    })
    .await;
    let mut options = opts(100);
    options.timeout = Duration::from_millis(500);
    let err = run_on(&server, command(&["ls"], b""), &[], &options)
        .await
        .unwrap_err();
    assert!(matches!(err, ExecError::Timeout { .. }), "{err:?}");
}

#[test]
fn the_tail_that_could_begin_a_secret_is_found() {
    let secret = "abcdefghij".to_string();
    let secrets = [Secret::redacted(&secret)];
    // One byte, several, and all but the last of the secret.
    assert_eq!(partial_secret_tail(b"out a", &secrets), 1);
    assert_eq!(partial_secret_tail(b"out abc", &secrets), 3);
    assert_eq!(partial_secret_tail(b"out abcdefghi", &secrets), 9);
    // Nothing of it: no tail. The whole secret is the scrubber's, not this.
    assert_eq!(partial_secret_tail(b"out", &secrets), 0);
    assert_eq!(partial_secret_tail(b"out abcdefghij", &secrets), 0);
    assert_eq!(partial_secret_tail(b"", &secrets), 0);
    // A start that repeats itself is found at its longest.
    let repeating = [Secret::redacted("aaaaaaaaaaab")];
    assert_eq!(partial_secret_tail(b"xaaaa", &repeating), 4);
    assert_eq!(partial_secret_tail(b"aaaaaaaaaaaaa", &repeating), 11);
    // The base64 form is held back as well.
    let encoded = STANDARD.encode(&secret);
    let held = format!("x {}", &encoded[..5]);
    assert_eq!(partial_secret_tail(held.as_bytes(), &secrets), 5);
}

#[tokio::test]
async fn the_run_limit_starts_when_the_channel_opens_and_covers_the_acknowledgement() {
    // The wrapper never acknowledges (until the test lets it): the run limit
    // is what ends the wait, and the connection limit is far past it.
    let hold = Arc::new(tokio::sync::Notify::new());
    let server = serve_holding(true, Some(hold.clone()), |_| {
        Reply::frames(&[end(ExitStatus::Code(0))])
    })
    .await;
    let mut options = opts(100);
    options.timeout = Duration::from_millis(600);
    // The hang guard is separate from the limit under test: the time the key
    // setup, the connection and the authentication take is not measured, and
    // a run that ignores its limit fails here and not by waiting for ever.
    let err = tokio::time::timeout(
        Duration::from_secs(30),
        run_on(&server, command(&["ls"], b""), &[], &options),
    )
    .await
    .expect("the run did not return after its time limit")
    .unwrap_err();
    let returned = Instant::now();
    assert!(
        matches!(
            err,
            ExecError::Timeout {
                what: "starting the wrapper"
            }
        ),
        "{err:?}"
    );
    // Counted from the channel opening, as the limit is. It ended by the run
    // limit and not by the (20 s) connection limit.
    let opened = server.seen.channel_opened.lock().unwrap().unwrap();
    let waited = returned - opened;
    assert!(waited >= Duration::from_millis(500), "{waited:?}");
    assert!(waited < Duration::from_secs(10), "{waited:?}");
    assert!(server.seen.requests.lock().unwrap().is_empty());
    hold.notify_one();
}

#[tokio::test]
async fn bytes_after_the_final_frame_are_refused_in_the_same_message_or_the_next() {
    for piece in [0, stream(&[end(ExitStatus::Code(0))]).len()] {
        let server = serve(true, move |_| {
            let mut bytes = stream(&[end(ExitStatus::Code(0))]);
            bytes.extend_from_slice(b"more output");
            Reply {
                bytes,
                piece,
                tail: Tail::Finish,
            }
        })
        .await;
        let err = run_on(&server, command(&["ls"], b""), &[], &opts(100))
            .await
            .unwrap_err();
        assert!(
            matches!(err, ExecError::Protocol(FrameError::DataAfterFinal)),
            "piece {piece}: {err:?}"
        );
    }
}

#[tokio::test]
async fn a_final_frame_is_not_trusted_until_the_stream_has_ended() {
    // The wrapper sends its end and then neither closes nor says more.
    let server = serve(true, |_| {
        Reply::frames(&[end(ExitStatus::Code(0))]).then(Tail::Hang)
    })
    .await;
    let mut options = opts(100);
    options.timeout = Duration::from_millis(500);
    let err = run_on(&server, command(&["ls"], b""), &[], &options)
        .await
        .unwrap_err();
    assert!(matches!(err, ExecError::Timeout { .. }), "{err:?}");
    assert!(closed(&server).await);
}

#[tokio::test]
async fn binary_output_that_looks_like_a_credential_is_withheld() {
    let mut raw = vec![0xff, 0xfe, 0x00];
    raw.extend_from_slice(b"Authorization: Bearer abcdefghijklmnop0123456789");
    raw.extend_from_slice(&[0x80, 0x81]);
    let server = serve(true, move |_| {
        Reply::frames(&[ResponseFrame::stdout(&raw), end(ExitStatus::Code(0))])
    })
    .await;
    let outcome = run_on(&server, command(&["dd"], b""), &[], &opts(1 << 16))
        .await
        .unwrap();
    assert_eq!(outcome.stdout.body, BINARY_OUTPUT_WITHHELD);
    assert!(!outcome.stdout.base64 && outcome.truncated);
}

#[tokio::test]
async fn an_answer_that_ends_without_its_final_frame_is_an_error() {
    for tail in [Tail::Finish, Tail::Close] {
        let server = serve(true, move |_| {
            let tail = match tail {
                Tail::Finish => Tail::Finish,
                _ => Tail::Close,
            };
            Reply::frames(&[ResponseFrame::stdout(b"partial")]).then(tail)
        })
        .await;
        let err = run_on(&server, command(&["ls"], b""), &[], &opts(100))
            .await
            .unwrap_err();
        assert!(
            matches!(err, ExecError::Protocol(FrameError::MissingFinal)),
            "{err:?}"
        );
        assert_eq!(
            FerroError::from(err).status_code(),
            axum::http::StatusCode::BAD_GATEWAY
        );
    }
}

#[tokio::test]
async fn an_answer_that_is_not_the_protocol_is_an_error() {
    let server = serve(true, |_| Reply {
        bytes: b"Welcome to a shell, not to the wrapper\n".to_vec(),
        piece: 0,
        tail: Tail::Finish,
    })
    .await;
    let err = run_on(&server, command(&["ls"], b""), &[], &opts(100))
        .await
        .unwrap_err();
    assert!(
        matches!(err, ExecError::Protocol(FrameError::BadMagic)),
        "{err:?}"
    );
    // The bytes the target wrote are in no part of the error.
    assert!(!err.to_string().contains("Welcome"), "{err}");
    assert!(!FerroError::from(err).to_string().contains("Welcome"));
}

#[tokio::test]
async fn a_target_that_refuses_the_exec_request_is_not_started() {
    let server = serve(false, |_| Reply::frames(&[end(ExitStatus::Code(0))])).await;
    let err = run_on(&server, command(&["ls"], b""), &[], &opts(100))
        .await
        .unwrap_err();
    assert!(matches!(err, ExecError::NotStarted), "{err:?}");
    assert!(server.seen.requests.lock().unwrap().is_empty());
}

// ── Nothing is sent when the connection cannot be trusted ─────────────────────

#[tokio::test]
async fn a_host_key_that_is_not_pinned_fails_before_anything_is_sent() {
    let server = serve(true, |_| Reply::frames(&[end(ExitStatus::Code(0))])).await;
    // The target pins some other key than the one the server holds.
    let target = target_for(&server, &ed25519());
    let err = run(
        &target,
        &user_key().await,
        command(&["ls"], b"stdin that must not leave"),
        &[],
        &opts(100),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, ExecError::Connect(SshError::HostKeyNotPinned { .. })),
        "{err:?}"
    );
    assert!(server.seen.requests.lock().unwrap().is_empty());
    assert!(
        server.seen.commands.lock().unwrap().is_empty(),
        "no channel was used"
    );
    assert_eq!(
        FerroError::from(err).status_code(),
        axum::http::StatusCode::BAD_GATEWAY
    );
}

#[tokio::test]
async fn a_target_that_asks_for_a_stricter_profile_is_never_connected_more_weakly() {
    let server = serve(true, |_| Reply::frames(&[end(ExitStatus::Code(0))])).await;
    // The class is `compatible` and the target asks for `cnsa2`: the run
    // connects under the stricter, which does not allow this host key, so it
    // is refused before a connection is made.
    let mut target = target_for(&server, &server.host_key);
    target.profile = Some(Profile::Cnsa2);
    let err = run(
        &target,
        &user_key().await,
        command(&["ls"], b"stdin that must not leave"),
        &[],
        &opts(100),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            err,
            ExecError::Connect(SshError::PinNotAllowed {
                profile: "cnsa2",
                ..
            })
        ),
        "{err:?}"
    );
    assert_eq!(server.seen.connections.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_request_the_wire_cannot_carry_is_refused_before_any_connection() {
    let server = serve(true, |_| Reply::frames(&[end(ExitStatus::Code(0))])).await;
    for request in [
        command(&["ls", "a\0b"], b""),
        ExecRequest {
            argv: Vec::new(),
            stdin: Zeroizing::new(Vec::new()),
            reads: Vec::new(),
            prepare: Vec::new(),
            bind_file: None,
            makes_bind_file: None,
            git_key: None,
        },
    ] {
        let err = run_on(&server, request, &[], &opts(100)).await.unwrap_err();
        assert!(matches!(err, ExecError::Request(_)), "{err:?}");
        assert_eq!(
            FerroError::from(err).status_code(),
            axum::http::StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(server.seen.connections.load(Ordering::SeqCst), 0);
}

// ── Cutting ───────────────────────────────────────────────────────────────────

#[test]
fn text_is_cut_on_a_character_boundary() {
    assert_eq!(cut_text("abc", 3), ("abc", false));
    assert_eq!(cut_text("abcd", 3), ("abc", true));
    // `e` with an acute accent is two bytes: a cut in the middle backs up.
    assert_eq!(cut_text("a\u{e9}b", 2), ("a", true));
    assert_eq!(cut_text("a\u{e9}b", 3), ("a\u{e9}", true));
    assert_eq!(cut_text("", 0), ("", false));
}

#[test]
fn the_limit_sent_to_the_wrapper_stays_within_the_protocol() {
    assert_eq!(wrapper_timeout_ms(Duration::from_secs(120)), 120_000);
    assert_eq!(wrapper_timeout_ms(Duration::ZERO), 1);
    assert_eq!(wrapper_timeout_ms(Duration::from_micros(10)), 1);
    assert_eq!(
        wrapper_timeout_ms(Duration::from_secs(86_400)),
        crate::ssh::frame::MAX_TIMEOUT_MS
    );
}

#[tokio::test]
async fn a_git_key_the_program_prints_is_scrubbed_whole_and_line_by_line() {
    // A key-shaped text: armour and two body lines, made in the test.
    let (a, b) = (random_secret(), random_secret());
    let key = format!(
        "-----BEGIN OPENSSH PRIVATE KEY-----\n{a}\n{b}\n-----END OPENSSH PRIVATE KEY-----\n"
    );
    let server = serve(true, |req| {
        // The program prints the key it was given, whole and a line apart.
        let text = String::from_utf8(req.git_key.as_ref().unwrap().to_vec()).unwrap();
        let second = text.lines().nth(2).unwrap().to_string();
        Reply::frames(&[
            ResponseFrame::stdout(text.as_bytes()),
            ResponseFrame::stderr(format!("line: {second}\n").as_bytes()),
            end(ExitStatus::Code(0)),
        ])
    })
    .await;
    let mut request = command(&["git", "fetch"], b"");
    request.git_key = Some(Zeroizing::new(key.into_bytes()));
    let outcome = run_on(&server, request, &[], &opts(1 << 16)).await.unwrap();
    for body in [&outcome.stdout.body, &outcome.stderr.body] {
        assert!(!body.contains(&a), "{body}");
        assert!(!body.contains(&b), "{body}");
    }
    assert!(outcome.stderr.body.contains("[REDACTED]"));
}
