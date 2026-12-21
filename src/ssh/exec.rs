//! Running one command on a target through the SSH client and the
//! `ferrowarden-exec` wrapper (docs/design/ssh-v0.5.0.md, "Getting secrets to
//! the far side" and "Output"; the wire protocol is [`super::frame`]).
//!
//! `POST /v1/ssh/exec` calls [`run`] once the rules, the key's policy and the
//! approval gate have let a request through ([`crate::api::ssh_exec`]), with
//! the request that [`super::run_request::build`] makes. It is tested against
//! an in-process SSH server that plays the wrapper.
//!
//! # What a run does
//!
//! 1. The request is encoded first. One that does not fit the wire format is
//!    refused before any connection is made.
//! 2. [`super::connect`] pins the host key, makes the key exchange for the
//!    effective profile and authenticates with the vault's key. A host key
//!    that is not pinned fails here, before anything of the request is sent.
//! 3. A session channel is opened and `exec` is asked with an empty command:
//!    the target's forced command (the wrapper) runs whatever is asked, so
//!    nothing the agent could influence is in the command line.
//! 4. The request is written as one message and stdin is closed. Writing and
//!    reading go on together, so a wrapper that answers while the request is
//!    still being sent cannot stall the channel.
//! 5. The answer is read through [`ResponseDecoder`] until its final frame.
//!    The whole run is bounded by a wall-clock timeout; on a timeout the
//!    channel is closed, which is what makes the wrapper end the run's
//!    processes, and the outcome says `timed_out`.
//!
//! # Output
//!
//! Output is **scrubbed whole and cut afterwards**, never the other way
//! round: every value substituted into the request, in every form the HTTP
//! scrubber knows, and the general credential patterns, are removed from all
//! of stdout and all of stderr, and only then is each cut to the cap the
//! caller gave. A cut can therefore not leave the front half of a secret
//! that the full-value match would have caught. A run that passes the hard
//! ceiling is withheld whole (both streams), because a cut there could split
//! a secret too. Output that is not UTF-8 comes back as base64, as a
//! non-text HTTP body does.
//!
//! Secrets are held in [`Zeroizing`] buffers while Ferrowarden has them. The
//! SSH library copies what it sends into its own buffers, which this code
//! cannot wipe: that is a limit of the library, not something to promise.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use russh::{ChannelMsg, Disconnect};
use tokio::io::AsyncWriteExt;
use zeroize::Zeroizing;

use super::frame::{
    ExitStatus, FrameError, ReasonCode, Request, ResponseDecoder, ResponseFrame, TargetKind,
};
use super::targets::Target;
use super::{connect, Negotiated, Params, SshError, TargetClass};
use crate::error::FerroError;
use crate::proxy::scrub::{
    cards, cut_off_at, scrub_bytes_with, scrub_json_body, scrub_response_with, whole_shapes,
    ScrubSet, Secret,
};
use crate::proxy::substitute::{substitute_str, Budget, ResolvedValues, SessionValues};
use crate::redact::RedactSet;
use crate::tls::Profile;
use crate::vault::ssh_key::{KeyClass, SshKeyMaterial};

/// How long a run may take unless the request says otherwise.
pub const DEFAULT_TIMEOUT_SECS: u64 = 120;
/// The longest `timeout_secs` a request may ask for: an hour.
pub const MAX_TIMEOUT_SECS: u64 = 3600;
/// Most arguments in a command.
pub const MAX_ARGV: usize = super::frame::DEFAULT_MAX_ARGV;
/// Most bytes in all the arguments together.
pub const MAX_ARGV_BYTES: usize = 256 * 1024;
/// Most bytes of stdin, before placeholders are replaced. (A request body is
/// at most 2 MiB, so this is what fits it with room for the rest.)
pub const MAX_STDIN_BYTES: usize = 1024 * 1024;

/// Returned in place of both streams when a run produced more output than the
/// ceiling allows.
pub const OUTPUT_WITHHELD: &str =
    "[WITHHELD: the command produced more output than Ferrowarden holds, and output that is cut cannot be checked for secrets]";

/// Returned in place of a binary stream that held something shaped like a
/// credential: the generic patterns read text, so the stream cannot be
/// scrubbed in place without being changed, and it is withheld instead.
pub const BINARY_OUTPUT_WITHHELD: &str =
    "[WITHHELD: the command produced binary output that held something shaped like a credential]";

/// Returned in place of a text stream that holds the name of a `json_fields`
/// redaction rule and cannot be read as JSON, so that the rule cannot be applied.
pub const UNREADABLE_OUTPUT_WITHHELD: &str =
    "[WITHHELD: the command produced output that holds the name of a field a redaction rule names, and cannot be read as JSON to redact it]";

/// Returned in place of a stream of a run that its time limit cut off, when
/// the part that is safe to give out could not be settled: the cut would
/// change how the stream is scrubbed (a JSON body made invalid by it), or the
/// search for a cut that splits no secret ran past its budget.
pub const CUT_OUTPUT_WITHHELD: &str =
    "[WITHHELD: the run was cut off by its time limit, and what it had printed could not be checked for secrets after the cut]";

/// Returned in place of both streams when they could not be checked in time
/// ([`crate::proxy::scrub::pool`]).
pub const UNCHECKED_OUTPUT_WITHHELD: &str =
    "[WITHHELD: what the command printed could not be checked for secrets in time]";

/// What to run: the command and what to feed it.
pub struct ExecRequest {
    pub argv: Vec<Vec<u8>>,
    /// The working directory ([`super::frame::Request::cwd`]): the profile's.
    pub cwd: Option<Vec<u8>>,
    /// The environment the program gets, placeholders already replaced
    /// ([`super::frame::Request::env`]). Values may be secrets.
    pub env: Vec<super::frame::EnvVar>,
    /// Stdin as it will be sent: placeholders already replaced
    /// ([`substitute_stdin`]).
    pub stdin: Zeroizing<Vec<u8>>,
    /// The paths the run reads ([`super::frame::Request::reads`]): 1 or more
    /// for a read target's key, none for a write target's.
    pub reads: Vec<Vec<u8>>,
    /// Commands to run before `argv`, in order, in the same run.
    pub prepare: Vec<super::frame::Prepare>,
    /// A file the approval covered and the SHA-384 it was approved with
    /// ([`super::frame::Request::bind_file`]).
    pub bind_file: Option<super::frame::BindFile>,
    /// A path the main command writes, whose hash the wrapper returns
    /// ([`super::frame::Request::makes_bind_file`]).
    pub makes_bind_file: Option<Vec<u8>>,
    /// The private key of the profile's git key item, for the main command's
    /// own `ssh-agent`. A secret: wiped when dropped.
    pub git_key: Option<Zeroizing<Vec<u8>>>,
    /// A file to install instead of a program to run (`POST
    /// /v1/ssh/write-file`): with this set the request has no `argv`, `cwd`,
    /// `env`, `stdin`, `prepare`, `reads`, bind file or git key.
    pub install: Option<InstallRun>,
    /// A call of the host's `ferrowarden-compose` instead of a program to
    /// run: as for `install`, nothing else goes with it.
    pub compose: Option<super::frame::Compose>,
    /// A call of the host's `ferrowarden-read` instead of a program to run:
    /// as for `install`, nothing else goes with it.
    pub root_read: Option<super::frame::RootRead>,
}

impl ExecRequest {
    /// The request for one call of the host's `ferrowarden-compose`.
    pub fn compose(call: super::frame::Compose) -> Self {
        Self {
            compose: Some(call),
            ..Self::no_program()
        }
    }

    /// The request for one call of the host's `ferrowarden-read`.
    pub fn root_read(call: super::frame::RootRead) -> Self {
        Self {
            root_read: Some(call),
            ..Self::no_program()
        }
    }

    /// A request with nothing in it, for a call of a root helper.
    fn no_program() -> Self {
        Self {
            argv: Vec::new(),
            cwd: None,
            env: Vec::new(),
            stdin: Zeroizing::new(Vec::new()),
            reads: Vec::new(),
            prepare: Vec::new(),
            bind_file: None,
            makes_bind_file: None,
            git_key: None,
            install: None,
            compose: None,
            root_read: None,
        }
    }
}

/// A file to install, and where it goes.
pub struct InstallRun {
    /// The path the ticket names. It is the one path left out of the protected
    /// list the request carries ([`Target::frame_protected_lines`]).
    pub path: String,
    /// The signed ticket and the content.
    pub install: super::frame::Install,
}

/// How a run is bounded.
#[derive(Debug, Clone)]
pub struct Options {
    /// The configured crypto profile of the `ssh` class (`[crypto] ssh`).
    /// Not the profile of the connection: `run` makes that from this and the
    /// target's own ([`Target::effective_profile`], the stricter of the two),
    /// so a caller cannot connect a target more weakly than it asks to be.
    pub class_profile: Profile,
    /// The wall-clock limit of the run, from the moment the channel is open.
    pub timeout: Duration,
    /// For the connection, the key exchange, the authentication and the
    /// opening of the channel, each.
    pub connect_timeout: Duration,
    /// Stdout and stderr together, in bytes, before the run is withheld whole
    /// ([`super::frame::DEFAULT_OUTPUT_CEILING`]).
    pub ceiling: u64,
    /// The most bytes of each stream returned, after scrubbing.
    pub cap: usize,
    /// The request used a payment card. Its security code and expiry are too
    /// short to scrub by value, so the output is also scrubbed of the shapes
    /// they come back in, as a card forward's response is
    /// ([`crate::proxy::scrub::cards`]); a stream cut short by the time limit
    /// is withheld whole, since a cut can leave a shape unrecognisable.
    pub card: bool,
    /// Extra redaction rules ([`crate::redact`]) of the items the run used
    /// and of its profile: they run after the exact-value scrubbing and the
    /// general patterns, and before the output is cut to `cap`. A stream that
    /// is not text is withheld when one would change it, and so is one cut
    /// short by the time limit (a cut can split what a rule matches).
    pub redact: RedactSet,
}

impl Options {
    /// The defaults of a run: the connection limits of the SSH client and
    /// the design's output ceiling (16 MiB), with the configured `ssh` class
    /// profile, the run time limit and the response cap.
    pub fn new(class_profile: Profile, timeout: Duration, cap: usize) -> Self {
        Options {
            class_profile,
            timeout,
            connect_timeout: super::DEFAULT_TIMEOUT,
            ceiling: super::frame::DEFAULT_OUTPUT_CEILING,
            cap,
            card: false,
            redact: RedactSet::default(),
        }
    }
}

/// One stream of the output as returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stream {
    /// The text, or its base64 when it was not UTF-8.
    pub body: String,
    pub base64: bool,
}

impl Stream {
    pub fn encoding(&self) -> &'static str {
        if self.base64 {
            "base64"
        } else {
            "utf8"
        }
    }
}

/// What a finished run reports. Holds scrubbed output only.
#[derive(Debug)]
pub struct ExecOutcome {
    /// How the program ended; `None` when no word came from the wrapper (a
    /// timeout, or output past the ceiling).
    pub exit: Option<ExitStatus>,
    pub stdout: Stream,
    pub stderr: Stream,
    /// Either stream was cut to the cap, or the run was withheld.
    pub truncated: bool,
    /// The run produced more than the ceiling, and both streams are the
    /// withheld marker.
    pub withheld: bool,
    pub timed_out: bool,
    /// The wrapper's word that nothing of the run was left. `false` when it
    /// gave none: a run ended by the timeout or the ceiling had its channel
    /// closed, and Ferrowarden did not see the wrapper finish.
    pub ended_cleanly: bool,
    /// The SHA-384 of the file the main command wrote, when the request had a
    /// `makes_bind_file` and the wrapper hashed it.
    pub bind_file_sha384: Option<[u8; super::frame::SHA384_LEN]>,
    /// The SHA-384 of the definition a root read ran, as the host's helper
    /// gave it.
    pub definition_sha384: Option<[u8; super::frame::SHA384_LEN]>,
    /// The index, from 0, of the rule's `prepare` command that ended the run
    /// before the main command started: `exit` is then that command's.
    pub failed_prepare: Option<u8>,
    pub duration: Duration,
    /// Bytes of the request sent to the wrapper.
    pub bytes_in: u64,
    /// Bytes of output (stdout and stderr) received, before scrubbing.
    pub bytes_out: u64,
    pub negotiated: Negotiated,
}

/// Why a run could not be made or finished.
#[derive(Debug, thiserror::Error)]
pub enum ExecError {
    #[error("the request does not fit the wire format: {0}")]
    Request(FrameError),
    #[error(transparent)]
    Connect(#[from] SshError),
    #[error("SSH failed: {0}")]
    Channel(#[from] russh::Error),
    #[error("the target did not start the exec wrapper (the exec request was refused)")]
    NotStarted,
    #[error("the answer of the exec wrapper is not valid: {0}")]
    Protocol(FrameError),
    /// The wrapper ran nothing. Both texts are scrubbed.
    #[error("the wrapper refused to run the command ({reason}): {message}")]
    Refused { reason: String, message: String },
    #[error("{what} timed out")]
    Timeout { what: &'static str },
    /// The caller's last check before anything is sent refused the run (a
    /// time window closed during the connection). Nothing was sent.
    #[error("{0}")]
    Guard(Box<FerroError>),
}

impl From<ExecError> for FerroError {
    fn from(e: ExecError) -> Self {
        match e {
            // A request that is too big or malformed is the agent's.
            ExecError::Request(e) => FerroError::InvalidRequest(e.to_string()),
            ExecError::Refused { reason, message } => FerroError::SshRefused { reason, message },
            ExecError::Guard(e) => *e,
            other => FerroError::SshFailed(other.to_string()),
        }
    }
}

/// The values of a run, as the scrubber takes them.
pub fn secrets_of(values: &[Zeroizing<String>]) -> Vec<Secret<'_>> {
    values.iter().map(|v| Secret::redacted(v)).collect()
}

/// Stdin as it is sent, and every value that went into it (what the output is
/// scrubbed of). Both are wiped when dropped.
pub type Stdin = (Zeroizing<Vec<u8>>, Vec<Zeroizing<String>>);

/// Replace the `{{vault:...}}` placeholders of `stdin` with their values.
/// Returns the bytes to send and every value that went into them (what the
/// output is scrubbed of: [`secrets_of`]).
///
/// Every value that is exact-scrubbed for an HTTP forward is scrubbed here
/// too (usernames, TOTP codes and boolean fields are not, as there), and a
/// card number in each of its written forms. There are no sessions on SSH, so
/// a `{{session:...}}` is left as it is.
///
/// The bytes are taken from `budget`, the request's (see
/// [`run_budget`]): stdin that would expand past it is refused before the
/// memory is asked for.
pub fn substitute_stdin(
    stdin: &str,
    values: &ResolvedValues,
    budget: &mut Budget,
) -> crate::error::FerroResult<Stdin> {
    let mut text = substitute_str(stdin, values, &SessionValues::new(), budget)?;
    // Moved, not copied: the bytes stay in the one buffer that is wiped.
    let bytes = Zeroizing::new(std::mem::take(&mut *text).into_bytes());
    let mut scrub = Vec::new();
    for r in values.values() {
        scrub_forms(r, &mut scrub);
    }
    Ok((bytes, scrub))
}

/// The budget of one run's substitutions (stdin, then the profile's `env`):
/// the most a request to the wrapper may be ([`frame::DEFAULT_MAX_REQUEST`]),
/// which the encoder would refuse anyway, but only after the memory had been
/// taken.
pub fn run_budget() -> Budget {
    Budget::new(crate::ssh::frame::DEFAULT_MAX_REQUEST)
}

/// Add to `out` what the output is scrubbed of for one resolved value: the
/// value itself when it is exact-scrubbed, and a card number in each of its
/// written forms.
pub fn scrub_forms(r: &crate::proxy::substitute::Resolved, out: &mut Vec<Zeroizing<String>>) {
    if r.scrub {
        out.push(r.value.clone());
    }
    if r.card_number {
        out.extend(cards::card_number_forms(r.value.as_str()));
    }
}

fn class_of(key: &SshKeyMaterial) -> TargetClass {
    match key.access.class() {
        KeyClass::Read => TargetClass::Read,
        KeyClass::Write => TargetClass::Write,
    }
}

/// What came back from the channel, before it is scrubbed.
#[derive(Default)]
struct Raw {
    stdout: Zeroizing<Vec<u8>>,
    stderr: Zeroizing<Vec<u8>>,
    end: Option<End>,
    over_ceiling: bool,
    /// The run's time limit passed before the answer was complete.
    timed_out: bool,
    /// The wrapper's refusal, scrubbed. It is kept, and not returned at
    /// once, until the stream has been seen to end: bytes after it are a
    /// broken answer, not a refusal.
    refused: Option<ExecError>,
    /// Bytes of the request the channel accepted.
    bytes_sent: u64,
}

struct End {
    exit: ExitStatus,
    timed_out: bool,
    ended_cleanly: bool,
    bind_file_sha384: Option<[u8; super::frame::SHA384_LEN]>,
    definition_sha384: Option<[u8; super::frame::SHA384_LEN]>,
    failed_prepare: Option<u8>,
}

/// The run's limit as the wrapper takes it: milliseconds, within what the
/// protocol allows. The wrapper waits that long for the run user's lock and
/// ends the program at that limit on its own, whether or not this side is
/// still there to close the channel.
fn wrapper_timeout_ms(timeout: Duration) -> u64 {
    u64::try_from(timeout.as_millis())
        .unwrap_or(u64::MAX)
        .clamp(1, super::frame::MAX_TIMEOUT_MS)
}

/// The texts of a git key the output is scrubbed of: the key whole, and each
/// line of its body (the armour lines are not secret, and lines this short
/// would match too much).
fn git_key_texts(key: Option<&[u8]>) -> Vec<Zeroizing<String>> {
    let Some(text) = key.and_then(|k| std::str::from_utf8(k).ok()) else {
        return Vec::new();
    };
    let mut out = vec![Zeroizing::new(text.trim().to_string())];
    out.extend(
        text.lines()
            .map(str::trim)
            .filter(|l| l.len() >= 16 && !l.starts_with("-----"))
            .map(|l| Zeroizing::new(l.to_string())),
    );
    out
}

/// Run `request` on `target` as the user of `key`.
///
/// `secrets` is every value that was substituted into the request: it is
/// removed from the output in every form the HTTP scrubber knows, together
/// with the general credential patterns, before the output is cut to
/// `opts.cap`.
pub async fn run(
    target: &Target,
    key: &SshKeyMaterial,
    request: ExecRequest,
    secrets: &[Secret<'_>],
    opts: &Options,
) -> Result<ExecOutcome, ExecError> {
    run_guarded(target, key, request, secrets, opts, &|| {
        Box::pin(async { Ok(()) })
    })
    .await
}

/// What a caller checks once the connection is made and the wrapper has
/// started, and before the first byte of the request (its credentials) is
/// sent. An error ends the run: [`ExecError::Guard`].
pub type Guard<'a> = &'a (dyn Fn() -> GuardFuture<'a> + Sync);

/// What a [`Guard`] gives: asynchronous, so that it can read live state (the
/// credential map) at that moment.
pub type GuardFuture<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), FerroError>> + Send + 'a>>;

/// [`run`], with `guard` called at the last moment before the request is
/// sent: after the connection, the channel and the wrapper's acknowledgement,
/// which are the steps that can take time.
pub async fn run_guarded(
    target: &Target,
    key: &SshKeyMaterial,
    request: ExecRequest,
    secrets: &[Secret<'_>],
    opts: &Options,
    guard: Guard<'_>,
) -> Result<ExecOutcome, ExecError> {
    let started = Instant::now();
    // The git key is a value the run was given, so the output is scrubbed of
    // it as of every other: whole, and each line of its body, since a program
    // that prints it may print it a line at a time.
    let key_texts = git_key_texts(request.git_key.as_deref().map(|k| &k[..]));
    let mut all: Vec<Secret<'_>> = secrets.to_vec();
    all.extend(key_texts.iter().map(|t| Secret::redacted(t)));
    let secrets = ScrubSet::new(&all);
    let except = request.install.as_ref().map(|i| i.path.clone());
    let encoded = Request {
        argv: request.argv,
        cwd: request.cwd,
        env: request.env,
        stdin: request.stdin,
        timeout_ms: wrapper_timeout_ms(opts.timeout),
        kind: match key.access.class() {
            KeyClass::Read => TargetKind::Read,
            KeyClass::Write => TargetKind::Write,
        },
        // The operator's patterns and the paths write-file has put secrets in
        // (a write-file request leaves out the one it writes).
        protected: target
            .frame_protected_lines(except.as_deref())
            .into_iter()
            .map(String::into_bytes)
            .collect(),
        reads: request.reads,
        prepare: request.prepare,
        bind_file: request.bind_file,
        makes_bind_file: request.makes_bind_file,
        git_key: request.git_key,
        install: request.install.map(|i| i.install),
        compose: request.compose,
        root_read: request.root_read,
    }
    .encode()
    .map_err(ExecError::Request)?;

    let mut connected = connect(&Params {
        host: &target.host,
        port: target.port,
        user: &target.user,
        key: key.key.clone(),
        pins: &target.pins,
        profile: target.effective_profile(opts.class_profile),
        class: class_of(key),
        timeout: opts.connect_timeout,
    })
    .await?;

    let raw = exchange(&connected.handle, &encoded, opts, &secrets, guard).await;
    // Bounded on its own: the library's disconnect waits for room in its
    // send queue, and a peer that stopped reading must not keep the caller
    // past the run's time limit. When the bound passes, the handle is dropped
    // and what the run produced is returned all the same.
    let grace_end = tokio::time::Instant::now() + opts.connect_timeout.min(SHUTDOWN_GRACE);
    let _ = tokio::time::timeout_at(
        grace_end,
        connected
            .handle
            .disconnect(Disconnect::ByApplication, "", "en"),
    )
    .await;
    // The disconnect and the channel close are only queued. The session task
    // gets a moment to write them and end; the socket is shut down after that
    // in every case, so that a task held up by a peer that stopped reading
    // cannot keep the connection open once this function has returned.
    while !connected.handle.is_closed() && tokio::time::Instant::now() < grace_end {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    connected.shutdown_socket();
    let mut raw = raw?;

    let bytes_out = (raw.stdout.len() + raw.stderr.len()) as u64;
    // One status for the whole run, whichever side noticed the limit: the
    // client's deadline, or the wrapper stopping the command and saying so.
    // Both cut the output at an arbitrary byte, and both are reported.
    let timed_out = raw.timed_out || raw.end.as_ref().is_some_and(|end| end.timed_out);
    // Both streams withheld, for the reason `why`.
    let withheld = |why: &str| {
        let marker = || Stream {
            body: why.to_string(),
            base64: false,
        };
        (marker(), marker(), true, true)
    };
    let (stdout, stderr, truncated, withheld) = if raw.over_ceiling {
        withheld(OUTPUT_WITHHELD)
    } else {
        // When the time limit cut the run off, the last bytes read may be the
        // beginning of a secret whose rest never came; it would not match, so
        // those bytes are held back. Everything before them is returned.
        let (out, err) = (
            std::mem::take(&mut raw.stdout),
            std::mem::take(&mut raw.stderr),
        );
        let opts = opts.clone();
        let rendered = crate::proxy::scrub::pool::run(move || {
            (
                render_cut_short(&out, timed_out, &secrets, &opts),
                render_cut_short(&err, timed_out, &secrets, &opts),
            )
        })
        .await;
        match rendered {
            Some(((stdout, cut_out), (stderr, cut_err))) => {
                (stdout, stderr, cut_out || cut_err, false)
            }
            None => withheld(UNCHECKED_OUTPUT_WITHHELD),
        }
    };
    let (exit, ended_cleanly, bind_file_sha384) = match &raw.end {
        Some(end) => (Some(end.exit), end.ended_cleanly, end.bind_file_sha384),
        None => (None, false, None),
    };
    Ok(ExecOutcome {
        exit,
        stdout,
        stderr,
        truncated,
        withheld,
        timed_out,
        ended_cleanly,
        bind_file_sha384,
        definition_sha384: raw.end.as_ref().and_then(|end| end.definition_sha384),
        failed_prepare: raw.end.as_ref().and_then(|end| end.failed_prepare),
        duration: started.elapsed(),
        bytes_in: raw.bytes_sent,
        bytes_out,
        negotiated: connected.negotiated,
    })
}

// The run is awaited inside request handlers, which the server spawns on its
// multi-threaded runtime: its future has to be `Send`. A type that is not
// (a `Cell` held across an await, an `Rc`) would fail here, in this file,
// and not in the handler that first calls it.
#[allow(dead_code)] // Never called: the assertion is that it compiles.
fn run_is_send(
    target: &Target,
    key: &SshKeyMaterial,
    request: ExecRequest,
    secrets: &[Secret<'_>],
    opts: &Options,
) {
    fn assert_send<T: Send>(_: T) {}
    assert_send(run(target, key, request, secrets, opts));
}

/// Open the channel, send the request and read the answer, within the
/// timeout. Closes the channel before it returns, whatever happened.
///
/// The run's time limit is one deadline, set when the channel is open: asking
/// for the wrapper, waiting for its acknowledgement, sending the request and
/// reading the answer all draw on what is left of it, and the connection
/// limit applies to the first two as well, whichever ends first.
async fn exchange(
    handle: &russh::client::Handle<super::Client>,
    encoded: &[u8],
    opts: &Options,
    secrets: &ScrubSet,
    guard: Guard<'_>,
) -> Result<Raw, ExecError> {
    let channel = tokio::time::timeout(opts.connect_timeout, handle.channel_open_session())
        .await
        .map_err(|_| ExecError::Timeout {
            what: "opening the channel",
        })??;
    let deadline_at = tokio::time::Instant::now() + opts.timeout;
    // The limit of a step before the answer starts.
    let step_limit = || deadline_at.min(tokio::time::Instant::now() + opts.connect_timeout);
    // The command is empty on purpose: the forced command on the target is
    // what runs, and it takes its instructions from the message below.
    tokio::time::timeout_at(step_limit(), channel.exec(true, ""))
        .await
        .map_err(|_| ExecError::Timeout {
            what: "asking for the wrapper",
        })??;
    let (mut reader, writer) = channel.split();

    // The target answers the exec request before anything else.
    let accepted = tokio::time::timeout_at(step_limit(), async {
        loop {
            match reader.wait().await {
                Some(ChannelMsg::Success) => return Ok(()),
                Some(ChannelMsg::Failure) | None => return Err(ExecError::NotStarted),
                Some(_) => {}
            }
        }
    })
    .await
    .map_err(|_| ExecError::Timeout {
        what: "starting the wrapper",
    })?;
    if let Err(e) = accepted {
        close_bounded(&writer, opts).await;
        return Err(e);
    }
    // The last look before the request, which holds the credentials, goes out.
    if let Err(e) = guard().await {
        close_bounded(&writer, opts).await;
        return Err(ExecError::Guard(Box::new(e)));
    }

    let mut decoder = ResponseDecoder::new(opts.ceiling);
    let mut raw = Raw {
        stdout: Zeroizing::new(Vec::new()),
        stderr: Zeroizing::new(Vec::new()),
        end: None,
        over_ceiling: false,
        timed_out: false,
        refused: None,
        bytes_sent: 0,
    };
    // Writing and reading go together: a wrapper that starts answering while
    // a large request is still being written must not find nobody reading.
    // What the channel accepted is counted as it goes, so that a deadline
    // that ends the upload midway reports what was sent and not the whole.
    let sent = AtomicU64::new(0);
    let write = async {
        let mut tx = writer.make_writer();
        let mut rest = encoded;
        while !rest.is_empty() {
            let n = tx.write(rest).await.map_err(russh::Error::from)?;
            if n == 0 {
                return Err(russh::Error::from(std::io::Error::from(
                    std::io::ErrorKind::WriteZero,
                )));
            }
            sent.fetch_add(n as u64, Ordering::Relaxed);
            rest = &rest[n..];
        }
        writer.eof().await
    };
    tokio::pin!(write);
    let deadline = tokio::time::sleep_until(deadline_at);
    tokio::pin!(deadline);
    let mut writing = true;

    let outcome: Result<(), ExecError> = loop {
        tokio::select! {
            written = &mut write, if writing => {
                writing = false;
                if let Err(e) = written {
                    break Err(ExecError::Channel(e));
                }
            }
            () = &mut deadline => {
                raw.timed_out = true;
                break Ok(());
            }
            message = reader.wait() => match message {
                // The target ended its side, or the channel is closed: what
                // was read is all there is, and it is judged below.
                None | Some(ChannelMsg::Eof | ChannelMsg::Close) => break Ok(()),
                Some(ChannelMsg::Data { data }) => match decoder.push(&data) {
                    Ok(frames) => {
                        for frame in frames {
                            take(frame, &mut raw, secrets);
                        }
                        // The final frame does not end the read: the stream
                        // is checked through the target's end of it, so
                        // bytes after the final frame, in this message or
                        // the next, are refused alike.
                    }
                    Err(e) if e.is_over_ceiling() => {
                        raw.over_ceiling = true;
                        break Ok(());
                    }
                    Err(e) => break Err(ExecError::Protocol(e)),
                },
                // What the target's own shell or sshd wrote to stderr, or its
                // exit status: not the wrapper's answer, and not repeated.
                Some(_) => {}
            },
        }
    };
    raw.bytes_sent = sent.load(Ordering::Relaxed);
    // Close the channel on every way out: on a timeout or past the ceiling it
    // is what makes the wrapper end the run's processes.
    close_bounded(&writer, opts).await;
    outcome?;
    if let Some(refusal) = raw.refused.take() {
        // Like the end frame, a refusal is final, and the stream must end
        // after it. The same deadline applies.
        return Err(if raw.timed_out {
            ExecError::Timeout {
                what: "the wrapper ending the stream",
            }
        } else if raw.over_ceiling {
            // More came after it than the ceiling allows.
            ExecError::Protocol(FrameError::DataAfterFinal)
        } else {
            refusal
        });
    }
    if raw.timed_out && raw.end.is_some() {
        // The answer was complete but the target did not end the stream
        // before the limit, so it was not checked to its end.
        return Err(ExecError::Timeout {
            what: "the wrapper ending the stream",
        });
    }
    if !raw.timed_out && !raw.over_ceiling && raw.end.is_none() {
        // The stream ended without a final frame.
        return Err(match decoder.finish() {
            Err(e) => ExecError::Protocol(e),
            Ok(()) => ExecError::Protocol(FrameError::MissingFinal),
        });
    }
    Ok(raw)
}

/// Close the channel, waiting no longer than the connection limit for room
/// to send the message. A peer that stopped reading would otherwise hold the
/// caller past the run's time limit; the handle is dropped afterwards and
/// that closes the connection.
async fn close_bounded(writer: &russh::ChannelWriteHalf<russh::client::Msg>, opts: &Options) {
    let _ = tokio::time::timeout(opts.connect_timeout, writer.close()).await;
}

/// One stream as the agent gets it. When the run was cut short, the end of
/// the stream is held back as [`releasable_len`] says, and the rest is
/// scrubbed whole and then cut to `cap` as usual.
///
/// The stream is withheld whole instead when the holdback cannot be trusted:
/// the search for the cut ran past its budget, or the cut changes how the
/// scrubber reads the stream. A JSON body that loses its closing brace is
/// scrubbed as text, which does not find a secret in its JSON-escaped form
/// (`\u007d` for `}`), so the text that is left could hold one.
fn render_cut_short(
    bytes: &[u8],
    timed_out: bool,
    secrets: &ScrubSet,
    opts: &Options,
) -> (Stream, bool) {
    let (cap, card) = (opts.cap, opts.card);
    if !timed_out {
        return render(bytes, secrets, cap, card, &opts.redact);
    }
    let withheld = || {
        (
            Stream {
                body: CUT_OUTPUT_WITHHELD.to_string(),
                base64: false,
            },
            true,
        )
    };
    // The shapes of a card's code and expiry are not something a held-back
    // tail can be measured against: a run that used a card and was cut off
    // returns none of what it printed.
    if card && !bytes.is_empty() {
        return withheld();
    }
    // The same for redaction rules: a pattern can match across the cut, and a
    // body cut in the middle is not JSON, so what a rule would have removed
    // cannot be told from what is left.
    if !opts.redact.is_empty() && !bytes.is_empty() {
        return withheld();
    }
    let Some(len) = releasable_len(bytes, secrets) else {
        return withheld();
    };
    if len == bytes.len() {
        return render(bytes, secrets, cap, card, &opts.redact);
    }
    // The patterns do not read across bytes that are not text, so a whole
    // shape with such bytes in it is not known to end before the cut. Half a
    // character at the very end is only the cut's doing.
    let not_text = std::str::from_utf8(bytes).is_err_and(|e| e.error_len().is_some());
    if not_text || scrub_path(bytes) != scrub_path(&bytes[..len]) {
        return withheld();
    }
    let (stream, _) = render(&bytes[..len], secrets, cap, card, &opts.redact);
    (stream, true)
}

/// Which way the scrubber reads a stream: `None` for bytes that are not text,
/// else whether the text is JSON.
fn scrub_path(bytes: &[u8]) -> Option<bool> {
    let text = std::str::from_utf8(bytes).ok()?;
    Some(serde_json::from_str::<serde::de::IgnoredAny>(text).is_ok())
}

/// How long the session task has to write what is queued and end by itself
/// before the socket is shut down under it (never more than the connection
/// limit).
const SHUTDOWN_GRACE: Duration = Duration::from_secs(2);

/// The most start positions [`releasable_len`] looks at, over all its passes
/// (a megabyte's worth: far more than any real output needs, and quick).
const ROLLBACK_BUDGET: usize = 1 << 20;

/// How much of a stream that the time limit cut off can be given out: all of
/// it but what might be the beginning of a secret or of a credential shape
/// ([`cut_off_at`]), and but any secret or shape that runs across the end of
/// what would be given out.
///
/// The first and the last are decided on the same uncut stream. Taken apart they leak: for the
/// secret `abcdabcd`, a stream that ends with all of it also ends with its own
/// first half, the tail is cut there, and what is left ends in half a secret
/// that the scrubber cannot match. So where a whole secret starts before the
/// cut and ends after it, the cut moves back to where that secret starts.
///
/// `None` when the search ran past [`ROLLBACK_BUDGET`]: output that is one
/// long run of a secret's own repeating text can make the cut step back a few
/// bytes at a time for the length of the stream, and a cut that was not fully
/// checked is not given out.
fn releasable_len(bytes: &[u8], secrets: &ScrubSet) -> Option<usize> {
    let mut budget = ROLLBACK_BUDGET;
    let mut cut = bytes.len() - partial_secret_tail(bytes, secrets);
    if let Some(start) = cut_off_at(bytes) {
        cut = cut.min(start);
    }
    // Nothing is left out: nothing can run across the end.
    if cut == bytes.len() {
        return Some(cut);
    }
    let shapes = whole_shapes(bytes);
    loop {
        let mut earliest = cut;
        for form in secrets.forms() {
            let needle = form.as_bytes();
            if needle.is_empty() {
                continue;
            }
            // A match that crosses the cut starts after `cut - len` and
            // before `cut`.
            let first = cut.saturating_sub(needle.len() - 1);
            budget = budget.checked_sub((cut - first).max(1))?;
            if let Some(start) = (first..cut).find(|&s| bytes[s..].starts_with(needle)) {
                earliest = earliest.min(start);
            }
        }
        budget = budget.checked_sub(shapes.len())?;
        for shape in &shapes {
            if shape.start < cut && cut < shape.end {
                earliest = earliest.min(shape.start);
            }
        }
        if earliest == cut {
            return Some(cut);
        }
        // The new cut can itself be crossed by another secret that overlaps
        // the one just left out.
        cut = earliest;
    }
}

/// The length of the longest run of bytes at the end of `bytes` that is the
/// beginning, but not the whole, of one of the forms of a substituted value.
/// A run that was cut off while a value was being written ends like this, and
/// its front half would not match the value.
fn partial_secret_tail(bytes: &[u8], secrets: &ScrubSet) -> usize {
    let mut longest = 0;
    for form in secrets.forms() {
        let needle = form.as_bytes();
        if needle.len() < 2 {
            continue;
        }
        // Only the last `len - 1` bytes can start a partial match.
        let tail = &bytes[bytes.len().saturating_sub(needle.len() - 1)..];
        // Knuth-Morris-Pratt: after the tail, `state` is the longest
        // prefix of the needle that the tail ends with.
        let mut fail = vec![0usize; needle.len()];
        let mut k = 0;
        for i in 1..needle.len() {
            while k > 0 && needle[i] != needle[k] {
                k = fail[k - 1];
            }
            if needle[i] == needle[k] {
                k += 1;
            }
            fail[i] = k;
        }
        let mut state = 0;
        for &b in tail {
            while state > 0 && needle[state] != b {
                state = fail[state - 1];
            }
            if needle[state] == b {
                state += 1;
            }
        }
        longest = longest.max(state);
    }
    longest
}

/// One frame of the answer into `raw`. A refusal is kept as the error it
/// stands for, with its texts scrubbed: they come from the target.
fn take(frame: ResponseFrame, raw: &mut Raw, secrets: &ScrubSet) {
    match frame {
        ResponseFrame::Stdout(bytes) => raw.stdout.extend_from_slice(&bytes),
        ResponseFrame::Stderr(bytes) => raw.stderr.extend_from_slice(&bytes),
        ResponseFrame::End {
            exit,
            timed_out,
            ended_cleanly,
            bind_file_sha384,
            definition_sha384,
            failed_prepare,
        } => {
            raw.end = Some(End {
                exit,
                timed_out,
                ended_cleanly,
                bind_file_sha384,
                definition_sha384,
                failed_prepare,
            })
        }
        ResponseFrame::Refused { reason, message } => {
            raw.refused = Some(ExecError::Refused {
                // A word of the protocol says nothing of the target, and what
                // happens next goes by it: a value that is a part of the word
                // must not change it.
                message: if reason == ReasonCode::ReadRefused
                    && super::root_read::REASONS.contains(&message.as_str())
                {
                    message
                } else {
                    scrub_response_with(&message, secrets)
                },
                reason: match &reason {
                    ReasonCode::Other(word) => scrub_response_with(word, secrets),
                    known => known.as_str().to_string(),
                },
            })
        }
    }
}

/// One stream as the agent gets it: scrubbed whole, then cut to `cap` bytes.
/// The flag says whether it was cut.
fn render(
    raw: &[u8],
    secrets: &ScrubSet,
    cap: usize,
    card: bool,
    redact: &RedactSet,
) -> (Stream, bool) {
    match std::str::from_utf8(raw) {
        Ok(text) => {
            // The rules of the items and the profile come before the cut. The
            // members they name are found in the text as the host printed it
            // (scrubbing a value can rename a member), the patterns after
            // the exact values and the general patterns.
            let withheld = || {
                (
                    Stream {
                        body: UNREADABLE_OUTPUT_WITHHELD.to_string(),
                        base64: false,
                    },
                    true,
                )
            };
            // Holds the output as the host printed it: wiped like the rest.
            let masked = Zeroizing::new(if redact.is_empty() {
                text.to_string()
            } else {
                // Holds the name of a `json_fields` rule and cannot be read
                // as JSON: withheld, like binary output.
                let Some(masked) = redact.redact_json(text) else {
                    return withheld();
                };
                masked
            });
            let mut scrubbed = scrub_json_body(&masked, secrets);
            if !redact.is_empty() {
                // Or the patterns took too long to read it.
                let Some(redacted) = redact.redact_patterns(&scrubbed) else {
                    return withheld();
                };
                scrubbed = redacted;
            }
            if card {
                scrubbed = crate::proxy::scrub::cards::scrub_card_run_text(
                    &crate::proxy::scrub::cards::scrub_body(&scrubbed),
                );
            }
            let (kept, cut) = cut_text(&scrubbed, cap);
            (
                Stream {
                    body: kept.to_string(),
                    base64: false,
                },
                cut,
            )
        }
        Err(_) => {
            let scrubbed = Zeroizing::new(scrub_bytes_with(raw, secrets));
            // The generic credential patterns read text. They are run on the
            // text the bytes make (a byte that is not UTF-8 becomes a
            // replacement character, and a credential written in ASCII is
            // not touched by that); a stream that matches one is withheld,
            // since it cannot be edited in place and stay what it was.
            let text = Zeroizing::new(String::from_utf8_lossy(&scrubbed).into_owned());
            let generic = Zeroizing::new(scrub_response_with(&text, &ScrubSet::new(&[])));
            // A run that used a card: its code and expiry are scrubbed by
            // the shapes they come back in, which the text detector only
            // sees in text (a JSON member named `code` is not one it knows).
            // Bytes that are not text cannot be checked for them, so they are
            // withheld whatever they hold.
            // The redaction rules are tried on that text too, with the same
            // result: a stream one of them would change is withheld.
            // The text of the bytes as they were printed is tried too:
            // scrubbing can rename a member there.
            let redacted = !redact.is_empty()
                && (redact.would_change(&text)
                    || redact
                        .would_change(&Zeroizing::new(String::from_utf8_lossy(raw).into_owned())));
            if *generic != *text || card || redacted {
                return (
                    Stream {
                        body: BINARY_OUTPUT_WITHHELD.to_string(),
                        base64: false,
                    },
                    true,
                );
            }
            let cut = scrubbed.len() > cap;
            let kept = &scrubbed[..scrubbed.len().min(cap)];
            (
                Stream {
                    body: STANDARD.encode(kept),
                    base64: true,
                },
                cut,
            )
        }
    }
}

/// `text` cut to at most `cap` bytes, on a character boundary.
fn cut_text(text: &str, cap: usize) -> (&str, bool) {
    if text.len() <= cap {
        return (text, false);
    }
    let mut end = cap;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    (&text[..end], true)
}

#[cfg(test)]
mod tests;
