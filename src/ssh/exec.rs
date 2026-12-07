//! Running one command on a target through the SSH client and the
//! `ferrowarden-exec` wrapper (docs/design/ssh-v0.5.0.md, "Getting secrets to
//! the far side" and "Output"; the wire protocol is [`super::frame`]).
//!
//! **Nothing calls [`run`] outside the tests yet.** `POST /v1/ssh/exec`
//! refuses every request before it gets this far ([`super::rules`]): the rule
//! engine (#19), the hard gate (#97) and the wrapper (#98) must exist before a
//! command may reach a host. The run path is built and tested now, against an
//! in-process SSH server that plays the wrapper, so that #19 only has to
//! decide *whether* to call it.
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

use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use russh::{ChannelMsg, Disconnect};
use zeroize::Zeroizing;

use super::frame::{ExitStatus, FrameError, Request, ResponseDecoder, ResponseFrame};
use super::targets::Target;
use super::{connect, Negotiated, Params, SshError, TargetClass};
use crate::error::FerroError;
use crate::proxy::scrub::{cards, scrub_bytes_with, scrub_json_body, scrub_response_with, Secret};
use crate::proxy::substitute::{substitute_str, ResolvedValues, SessionValues};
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

/// What to run: the command and what to feed it.
pub struct ExecRequest {
    pub argv: Vec<Vec<u8>>,
    /// Stdin as it will be sent: placeholders already replaced
    /// ([`substitute_stdin`]).
    pub stdin: Zeroizing<Vec<u8>>,
}

/// How a run is bounded.
#[derive(Debug, Clone, Copy)]
pub struct Options {
    /// The crypto profile of the connection ([`Target::effective_profile`]).
    pub profile: Profile,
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
}

impl Options {
    /// The defaults of a run: the connection limits of the SSH client and
    /// the design's output ceiling (16 MiB), with the caller's profile, run
    /// time limit and response cap.
    // Called with `run` once #19 wires it.
    #[allow(dead_code)]
    pub fn new(profile: Profile, timeout: Duration, cap: usize) -> Self {
        Options {
            profile,
            timeout,
            connect_timeout: super::DEFAULT_TIMEOUT,
            ceiling: super::frame::DEFAULT_OUTPUT_CEILING,
            cap,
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
}

impl From<ExecError> for FerroError {
    fn from(e: ExecError) -> Self {
        match e {
            // A request that is too big or malformed is the agent's.
            ExecError::Request(e) => FerroError::InvalidRequest(e.to_string()),
            ExecError::Refused { reason, message } => FerroError::SshRefused { reason, message },
            other => FerroError::SshFailed(other.to_string()),
        }
    }
}

/// The values of a run, as the scrubber takes them.
// Called with `run` once #19 wires it.
#[allow(dead_code)]
pub fn secrets_of(values: &[Zeroizing<String>]) -> Vec<Secret<'_>> {
    values.iter().map(|v| Secret::redacted(v)).collect()
}

/// Replace the `{{vault:...}}` placeholders of `stdin` with their values.
/// Returns the bytes to send and every value that went into them (what the
/// output is scrubbed of: [`secrets_of`]).
///
/// Every value that is exact-scrubbed for an HTTP forward is scrubbed here
/// too (usernames, TOTP codes and boolean fields are not, as there), and a
/// card number in each of its written forms. There are no sessions on SSH, so
/// a `{{session:...}}` is left as it is.
// Called with `run` once #19 wires it.
#[allow(dead_code)]
pub fn substitute_stdin(
    stdin: &str,
    values: &ResolvedValues,
) -> (Zeroizing<Vec<u8>>, Vec<Zeroizing<String>>) {
    let mut text = substitute_str(stdin, values, &SessionValues::new());
    // Moved, not copied: the bytes stay in the one buffer that is wiped.
    let bytes = Zeroizing::new(std::mem::take(&mut *text).into_bytes());
    let mut scrub = Vec::new();
    for r in values.values() {
        if r.scrub {
            scrub.push(r.value.clone());
        }
        if r.card_number {
            scrub.extend(cards::card_number_forms(r.value.as_str()));
        }
    }
    (bytes, scrub)
}

fn class_of(key: &SshKeyMaterial) -> TargetClass {
    match key.access.class() {
        KeyClass::Read => TargetClass::Read,
        KeyClass::Write => TargetClass::Write,
    }
}

/// What came back from the channel, before it is scrubbed.
struct Raw {
    stdout: Zeroizing<Vec<u8>>,
    stderr: Zeroizing<Vec<u8>>,
    end: Option<End>,
    over_ceiling: bool,
    timed_out: bool,
}

struct End {
    exit: ExitStatus,
    timed_out: bool,
    ended_cleanly: bool,
}

/// Run `request` on `target` as the user of `key`.
///
/// `secrets` is every value that was substituted into the request: it is
/// removed from the output in every form the HTTP scrubber knows, together
/// with the general credential patterns, before the output is cut to
/// `opts.cap`.
///
/// Nothing but the tests calls this today (see the module comment).
// Reachable from tests only until the rule engine (#19) calls it after
// `rules::match_rule`.
#[allow(dead_code)]
pub async fn run(
    target: &Target,
    key: &SshKeyMaterial,
    request: ExecRequest,
    secrets: &[Secret<'_>],
    opts: &Options,
) -> Result<ExecOutcome, ExecError> {
    let started = Instant::now();
    let encoded = Request {
        argv: request.argv,
        cwd: None,
        env: Vec::new(),
        stdin: request.stdin,
    }
    .encode()
    .map_err(ExecError::Request)?;

    let connected = connect(&Params {
        host: &target.host,
        port: target.port,
        user: &target.user,
        key: key.key.clone(),
        pins: &target.pins,
        profile: opts.profile,
        class: class_of(key),
        timeout: opts.connect_timeout,
    })
    .await?;

    let raw = exchange(&connected.handle, &encoded, opts, secrets).await;
    let _ = connected
        .handle
        .disconnect(Disconnect::ByApplication, "", "en")
        .await;
    let raw = raw?;

    let bytes_out = (raw.stdout.len() + raw.stderr.len()) as u64;
    let (stdout, stderr, truncated, withheld) = if raw.over_ceiling {
        let marker = || Stream {
            body: OUTPUT_WITHHELD.to_string(),
            base64: false,
        };
        (marker(), marker(), true, true)
    } else {
        // Scrub the whole of each stream, then cut it. In that order.
        let (stdout, cut_out) = render(&raw.stdout, secrets, opts.cap);
        let (stderr, cut_err) = render(&raw.stderr, secrets, opts.cap);
        (stdout, stderr, cut_out || cut_err, false)
    };
    let (exit, timed_out, ended_cleanly) = match &raw.end {
        Some(end) => (Some(end.exit), end.timed_out, end.ended_cleanly),
        None => (None, raw.timed_out, false),
    };
    Ok(ExecOutcome {
        exit,
        stdout,
        stderr,
        truncated,
        withheld,
        timed_out,
        ended_cleanly,
        duration: started.elapsed(),
        bytes_in: encoded.len() as u64,
        bytes_out,
        negotiated: connected.negotiated,
    })
}

/// Open the channel, send the request and read the answer, within the
/// timeout. Closes the channel before it returns, whatever happened.
async fn exchange(
    handle: &russh::client::Handle<super::Client>,
    encoded: &[u8],
    opts: &Options,
    secrets: &[Secret<'_>],
) -> Result<Raw, ExecError> {
    let channel = tokio::time::timeout(opts.connect_timeout, handle.channel_open_session())
        .await
        .map_err(|_| ExecError::Timeout {
            what: "opening the channel",
        })??;
    // The command is empty on purpose: the forced command on the target is
    // what runs, and it takes its instructions from the message below.
    channel.exec(true, "").await?;
    let (mut reader, writer) = channel.split();

    // The target answers the exec request before anything else.
    let accepted = tokio::time::timeout(opts.connect_timeout, async {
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
        let _ = writer.close().await;
        return Err(e);
    }

    let mut decoder = ResponseDecoder::new(opts.ceiling);
    let mut raw = Raw {
        stdout: Zeroizing::new(Vec::new()),
        stderr: Zeroizing::new(Vec::new()),
        end: None,
        over_ceiling: false,
        timed_out: false,
    };
    // Writing and reading go together: a wrapper that starts answering while
    // a large request is still being written must not find nobody reading.
    let write = async {
        writer.data(encoded).await?;
        writer.eof().await
    };
    tokio::pin!(write);
    let deadline = tokio::time::sleep(opts.timeout);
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
                // The channel is closed: what was read is all there is.
                None | Some(ChannelMsg::Close) => break Ok(()),
                Some(ChannelMsg::Data { data }) => match decoder.push(&data) {
                    Ok(frames) => {
                        for frame in frames {
                            if let Err(e) = take(frame, &mut raw, secrets) {
                                let _ = writer.close().await;
                                return Err(e);
                            }
                        }
                        // The final frame is the end of the run. Anything
                        // after it is not read.
                        if decoder.is_done() {
                            break Ok(());
                        }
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
    // Close the channel on every way out: on a timeout or past the ceiling it
    // is what makes the wrapper end the run's processes.
    let _ = writer.close().await;
    outcome?;
    if !raw.timed_out && !raw.over_ceiling && raw.end.is_none() {
        // The stream ended without a final frame.
        return Err(match decoder.finish() {
            Err(e) => ExecError::Protocol(e),
            Ok(()) => ExecError::Protocol(FrameError::MissingFinal),
        });
    }
    Ok(raw)
}

/// One frame of the answer into `raw`. A refusal is the error it stands for,
/// with its texts scrubbed: they come from the target.
fn take(frame: ResponseFrame, raw: &mut Raw, secrets: &[Secret<'_>]) -> Result<(), ExecError> {
    match frame {
        ResponseFrame::Stdout(bytes) => raw.stdout.extend_from_slice(&bytes),
        ResponseFrame::Stderr(bytes) => raw.stderr.extend_from_slice(&bytes),
        ResponseFrame::End {
            exit,
            timed_out,
            ended_cleanly,
            ..
        } => {
            raw.end = Some(End {
                exit,
                timed_out,
                ended_cleanly,
            })
        }
        ResponseFrame::Refused { reason, message } => {
            return Err(ExecError::Refused {
                reason: scrub_response_with(reason.as_str(), secrets),
                message: scrub_response_with(&message, secrets),
            })
        }
    }
    Ok(())
}

/// One stream as the agent gets it: scrubbed whole, then cut to `cap` bytes.
/// The flag says whether it was cut.
fn render(raw: &[u8], secrets: &[Secret<'_>], cap: usize) -> (Stream, bool) {
    match std::str::from_utf8(raw) {
        Ok(text) => {
            let scrubbed = scrub_json_body(text, secrets);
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
            let scrubbed = scrub_bytes_with(raw, secrets);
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
