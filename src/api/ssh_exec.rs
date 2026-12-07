//! `POST /v1/ssh/exec`: run one command on an SSH target
//! (docs/design/ssh-v0.5.0.md, issue #17).
//!
//! **Today it refuses every request** with `ssh_not_available` (HTTP 501).
//! The endpoint, its request and its audit event are in place so that agents
//! and tools can be written against them, but nothing on `main` may reach a
//! host through it until the rule engine (#19), the hard gate (#97) and the
//! `ferrowarden-exec` wrapper (#98) exist. The refusal is not a setting: it is
//! [`rules::match_rule`], which has no matching rule to give, and this handler
//! has no code that calls the run path ([`crate::ssh::exec::run`]) at all.
//!
//! What it does check, in this order, so that the answer for a request is the
//! first thing wrong with it, and what is wrong never depends on what the
//! vault holds:
//!
//! 1. the agent key (before the body is looked at, like every agent route);
//! 2. the body: strict JSON, no unknown members;
//! 3. the command: a program, no NUL, within the size limits; the timeout;
//! 4. no `{{vault:...}}` or `{{session:...}}` in argv (arguments are visible
//!    to `ps`, to process auditing and to logs on the target: a secret goes in
//!    stdin), and every placeholder in stdin is well formed;
//! 5. the target exists;
//! 6. the agent key's policy allows the target's key item, and every
//!    credential in stdin;
//! 7. the rules ([`rules::match_rule`]): refused, today, always.
//!
//! No value is fetched and the vault is not asked for the target's SSH key
//! before the last step, which is why a request that has none of the first
//! six problems still never touches either.
//!
//! One `ssh_exec` event is written for every request that got past
//! authentication and had a body to read, refused ones included: the target,
//! the command, the credential names (the key item and those in stdin) and
//! the outcome. Never stdin, environment values or output. A body that
//! cannot be parsed gets a `request_rejected` event instead, exactly as for
//! `POST /v1/forward`: there is no command to describe.
//!
//! The event's `argv` is the command **as sent**, with credential-shaped
//! values redacted by the general patterns the HTTP path uses on responses
//! ([`crate::proxy::scrub::scrub_response_with`]). That is a net, not a
//! guarantee: a secret that matches no pattern is recorded as it was sent,
//! which is why agents must pass secrets as `{{vault:...}}` placeholders in
//! stdin. Placeholders in argv are refused, but a literal secret is not
//! something Ferrowarden can recognise.

use axum::{extract::State, http::HeaderMap, Json};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeSet, HashSet};
use std::convert::Infallible;
use std::sync::Arc;
use zeroize::Zeroizing;

use crate::api::credentials::authenticate_agent;
use crate::api::strict_json::StrictJson;
use crate::error::{FerroError, FerroResult};
use crate::events::{emit_rejected, truncate, Action, SecurityEvent};
use crate::middleware::request_context::RequestContext;
use crate::proxy::placeholder::{self, Collected, Placeholder};
use crate::proxy::scrub::scrub_response_with;
use crate::ssh::exec::{
    ExecOutcome, DEFAULT_TIMEOUT_SECS, MAX_ARGV, MAX_ARGV_BYTES, MAX_STDIN_BYTES, MAX_TIMEOUT_SECS,
};
use crate::ssh::frame::ExitStatus;
use crate::ssh::rules;
use crate::ssh::targets::{self, name_for_event, Target};
use crate::state::{AgentKey, AppState};

const ENDPOINT: &str = "/v1/ssh/exec";

/// Most arguments an event records, and the longest of them, in characters.
const EVENT_ARGV_ITEMS: usize = 64;
const EVENT_ARG_CHARS: usize = 256;

/// The request.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecPayload {
    /// The name of an SSH target.
    pub target: String,
    /// The command: the program, then its arguments. No shell is involved.
    pub argv: Vec<String>,
    /// Text for the program's stdin. May hold `{{vault:NAME}}` placeholders,
    /// which are replaced just before it is sent. `null` is an error.
    #[serde(default, deserialize_with = "crate::policy::some_not_null")]
    pub stdin: Option<String>,
    /// How long the run may take, in seconds: 1 to 3600, 120 when left out.
    #[serde(default, deserialize_with = "crate::policy::some_not_null")]
    pub timeout_secs: Option<u64>,
}

/// The answer to a run. Output is scrubbed of every credential value that
/// went into the run, and then cut to the response limit.
#[derive(Debug, Serialize)]
pub struct ExecResponse {
    /// The program's exit code; `null` when a signal ended it, or when
    /// nothing is known (a timeout).
    pub exit_code: Option<u8>,
    /// The signal that ended the program, if one did.
    pub signal: Option<u8>,
    pub stdout: String,
    pub stderr: String,
    /// `utf8`, or `base64` for output that is not text.
    pub stdout_encoding: &'static str,
    pub stderr_encoding: &'static str,
    /// Output was cut to the response limit, or withheld whole.
    pub truncated: bool,
    pub duration_ms: u64,
    pub timed_out: bool,
    /// Every process of the run is gone and nothing was left to sweep. False
    /// when the target did not say so.
    pub ended_cleanly: bool,
}

impl From<ExecOutcome> for ExecResponse {
    fn from(o: ExecOutcome) -> Self {
        let (exit_code, signal) = match o.exit {
            Some(ExitStatus::Code(c)) => (Some(c), None),
            Some(ExitStatus::Signal(s)) => (None, Some(s)),
            None => (None, None),
        };
        ExecResponse {
            exit_code,
            signal,
            stdout_encoding: o.stdout.encoding(),
            stderr_encoding: o.stderr.encoding(),
            stdout: o.stdout.body,
            stderr: o.stderr.body,
            truncated: o.truncated,
            duration_ms: u64::try_from(o.duration.as_millis()).unwrap_or(u64::MAX),
            timed_out: o.timed_out,
            ended_cleanly: o.ended_cleanly,
        }
    }
}

/// What the event of a request says, filled in as the request is checked.
#[derive(Default)]
struct Audit {
    /// The target as sent (written out through [`name_for_event`]).
    target: String,
    argv: Vec<String>,
    timeout_secs: Option<u64>,
    /// The target's key item, then the credentials of stdin: names only.
    credentials: Vec<String>,
}

/// POST /v1/ssh/exec
///
/// See the module comment: every request is refused today.
pub async fn exec(
    State(state): State<Arc<AppState>>,
    ctx: RequestContext,
    headers: HeaderMap,
    body: Result<StrictJson<ExecPayload>, FerroError>,
) -> FerroResult<Json<ExecResponse>> {
    let agent = authenticate_agent(&state, &ctx, &headers, ENDPOINT).await?;
    let payload = match body {
        Ok(StrictJson(payload)) => payload,
        Err(e) => {
            emit_rejected(&state.events, &ctx, Some(&agent), ENDPOINT, &e);
            return Err(e);
        }
    };

    let mut audit = Audit {
        target: payload.target.clone(),
        argv: payload.argv.clone(),
        ..Audit::default()
    };
    let refused = match admit(&state, &agent, payload, &mut audit).await {
        Err(e) => e,
        // `admit` cannot succeed yet: #19 gives it something to return, and
        // the run path with it.
        Ok(never) => match never {},
    };
    state.events.emit(
        event(&ctx, &agent, &audit)
            .failed_with(&refused)
            .status(refused.status_code().as_u16()),
    );
    Err(refused)
}

/// Every check of a request, in order. The error is why it may not run.
///
/// `Infallible` is the type's way of saying that no request is admitted
/// today. When the rule engine (#19) lands, this returns what the run needs
/// (the target, the key item, the rule, the placeholders to fetch) and the
/// handler calls the run path with it.
async fn admit(
    state: &Arc<AppState>,
    agent: &AgentKey,
    payload: ExecPayload,
    audit: &mut Audit,
) -> FerroResult<Infallible> {
    check_command(&payload.argv, payload.stdin.as_deref())?;
    let timeout = payload.timeout_secs.unwrap_or(DEFAULT_TIMEOUT_SECS);
    if !(1..=MAX_TIMEOUT_SECS).contains(&timeout) {
        return Err(FerroError::InvalidRequest(format!(
            "timeout_secs must be from 1 to {MAX_TIMEOUT_SECS}"
        )));
    }
    audit.timeout_secs = Some(timeout);

    // A secret in an argument would be visible to `ps` and to process
    // auditing on the target, and to its logs: refuse it, whatever else the
    // request holds. A malformed placeholder in stdin is refused here too,
    // as it is for a forward.
    if payload
        .argv
        .iter()
        .any(|a| a.contains("{{vault:") || a.contains("{{session:"))
    {
        return Err(FerroError::SshPlaceholderInArgv);
    }
    let stdin_placeholders = stdin_placeholders(payload.stdin.as_deref())?;

    let target = find_target(state, &payload.target).await?;

    // The key's policy decides whether this agent key may use the target's
    // SSH key, as it decides every credential. The refusal names the target
    // and not the key item, which the agent did not send.
    audit.credentials.push(target.key.clone());
    if !agent.policy.allows_credential(&target.key) {
        return Err(FerroError::CredentialOutOfScope(format!(
            "the key of SSH target {}",
            target.name
        )));
    }
    // The set answers "already recorded?" in constant time; the vector keeps
    // the order the event lists them in. Every placeholder is still checked
    // against the policy, recorded or not.
    let mut recorded: HashSet<String> = HashSet::from([target.key.clone()]);
    for p in &stdin_placeholders {
        let label = p.label();
        if recorded.insert(label.clone()) {
            audit.credentials.push(label.clone());
        }
        if !agent.policy.allows_credential(&p.item) {
            return Err(FerroError::CredentialOutOfScope(label));
        }
    }

    // Nothing has been fetched, and the vault has not been asked for the SSH
    // key. The rules decide next, and today they refuse every command.
    match rules::match_rule(&target, &payload.argv) {
        Err(refusal) => Err(refusal.into()),
        // Reached once the rule engine exists (#19). Until then a rule that
        // matched would still not run anything: the run path is not wired.
        Ok(_rule) => Err(FerroError::SshNotAvailable),
    }
}

/// The command as a program could be started with it: a program, no NUL,
/// within the limits the wire format and the request body allow.
fn check_command(argv: &[String], stdin: Option<&str>) -> FerroResult<()> {
    let refuse = |what: &str| Err(FerroError::InvalidRequest(what.to_string()));
    let Some(program) = argv.first() else {
        return refuse("argv must hold at least the program to run");
    };
    if program.is_empty() {
        return refuse("argv[0], the program, must not be empty");
    }
    if argv.len() > MAX_ARGV {
        return refuse(&format!("argv holds more than {MAX_ARGV} elements"));
    }
    if argv.iter().map(String::len).sum::<usize>() > MAX_ARGV_BYTES {
        return refuse(&format!("argv holds more than {MAX_ARGV_BYTES} bytes"));
    }
    if argv.iter().any(|a| a.contains('\0')) {
        return refuse("an argument holds a NUL byte, which a program cannot receive");
    }
    if stdin.is_some_and(|s| s.len() > MAX_STDIN_BYTES) {
        return refuse(&format!("stdin holds more than {MAX_STDIN_BYTES} bytes"));
    }
    Ok(())
}

/// The vault placeholders of stdin, checked for form. A `{{session:...}}` is
/// refused: sessions belong to HTTP origins and there is none here.
fn stdin_placeholders(stdin: Option<&str>) -> FerroResult<BTreeSet<Placeholder>> {
    let mut used = Collected::default();
    if let Some(text) = stdin {
        // Parsed on a copy that is wiped: it may hold what a caller pasted.
        let text = Zeroizing::new(text.to_string());
        placeholder::collect(&text, &mut used)?;
    }
    if !used.sessions.is_empty() {
        return Err(FerroError::InvalidRequest(
            "{{session:...}} placeholders are for HTTP forwards; stdin takes {{vault:...}} placeholders only"
                .to_string(),
        ));
    }
    Ok(used.vault)
}

async fn find_target(state: &Arc<AppState>, name: &str) -> FerroResult<Target> {
    let name = name.to_string();
    targets::blocking(&state.ssh_targets, move |s| s.get(&name))
        .await
        .map_err(crate::api::ssh_targets::api_error)
}

/// The event of a request, before its outcome. Never stdin, never
/// environment values, never output.
fn event(ctx: &RequestContext, agent: &AgentKey, audit: &Audit) -> SecurityEvent {
    // Each argument is scrubbed whole and then cut, so a token is never cut
    // in two with its first half left in the event. No credential value is
    // held for this request before it is admitted (nothing is fetched until
    // then), so only the patterns apply; once a run holds values, they join
    // the exact-match list here.
    let mut cut = audit.argv.len() > EVENT_ARGV_ITEMS;
    let argv: Vec<String> = audit
        .argv
        .iter()
        .take(EVENT_ARGV_ITEMS)
        .map(|a| {
            let scrubbed = scrub_response_with(a, &[]);
            // An argument cut short is as incomplete as one left out.
            cut |= scrubbed.chars().count() > EVENT_ARG_CHARS;
            truncate(&scrubbed, EVENT_ARG_CHARS)
        })
        .collect();
    let mut event = SecurityEvent::new(Action::SshExec)
        .request(ctx)
        .key(agent)
        .credentials(&audit.credentials)
        .duration(ctx.started.elapsed())
        .detail_str("target", name_for_event(&audit.target))
        .detail("argv", argv);
    if cut {
        event = event.detail("argv_truncated", true);
    }
    if let Some(timeout) = audit.timeout_secs {
        event = event.detail("timeout_secs", timeout);
    }
    event
}

/// What a run adds to its event: how it ended and how much moved. Counts and
/// flags only. The run path is not reachable yet (#19 calls this).
#[allow(dead_code)]
fn with_outcome(event: SecurityEvent, o: &ExecOutcome) -> SecurityEvent {
    let event = match o.exit {
        Some(ExitStatus::Code(c)) => event.detail("exit_code", Value::from(c)),
        Some(ExitStatus::Signal(s)) => event.detail("signal", Value::from(s)),
        None => event,
    };
    event
        .detail("timed_out", o.timed_out)
        .detail("ended_cleanly", o.ended_cleanly)
        .detail("truncated", o.truncated)
        .detail("withheld", o.withheld)
        .detail("bytes_in", o.bytes_in)
        .detail("bytes_out", o.bytes_out)
        .detail("ssh_kex", o.negotiated.kex)
        .detail("ssh_post_quantum", o.negotiated.post_quantum())
}

#[cfg(test)]
mod tests;
