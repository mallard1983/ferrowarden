//! `POST /v1/ssh/exec`: run one command on an SSH target
//! (docs/design/ssh-v0.5.0.md, issue #17).
//!
//! **Nothing runs yet.** A command the rules refuse gets its own answer (a
//! hard-coded refusal, a protected path, or no rule, all 403), and a command a
//! rule allows still gets `ssh_not_available` (HTTP 501): the endpoint, its
//! request and its audit event are in place so that agents and tools can be
//! written against them, but nothing on `main` may reach a host through it
//! until the hard gate (#97) and the `ferrowarden-exec` wrapper (#98) exist.
//! The refusal is not a setting: this handler has no code that calls the run
//! path ([`crate::ssh::exec::run`]) at all.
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
//! 7. the rules ([`rules::match_rule`]), in this order: the hard-coded
//!    refusals (`ssh_command_forbidden`), the target's protected paths
//!    (`ssh_path_protected`), then the target's rules, first match wins (no
//!    match is `ssh_no_rule`). A command a rule allows is refused with
//!    `ssh_not_available` until the run path exists (#97, #98).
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
//! The event holds **no text of argv at all**, the program included. A
//! literal secret in argv (a bare password, a token split across two
//! arguments, or a program name that is one) is not something Ferrowarden can
//! recognise, so no scrubbing could keep it out of the audit log: that is why
//! none of argv is recorded (if it were, a refused request would put such a
//! secret in the log too). The event records only `args`, how
//! many arguments followed the program (a number); when a rule matched it
//! also records which one: its place in the target's list, the program as
//! the rule names it, and its kind (not the rest of the rule's text, which
//! may hold a literal argument the operator wrote). Agents pass
//! secrets as `{{vault:...}}` placeholders in stdin, never in argv.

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
use crate::events::{emit_rejected, Action, SecurityEvent};
use crate::middleware::request_context::RequestContext;
use crate::proxy::placeholder::{self, Collected, Placeholder};
use crate::ssh::exec::{
    ExecOutcome, DEFAULT_TIMEOUT_SECS, MAX_ARGV, MAX_ARGV_BYTES, MAX_STDIN_BYTES, MAX_TIMEOUT_SECS,
};
use crate::ssh::frame::ExitStatus;
use crate::ssh::rules;
use crate::ssh::targets::{self, name_for_event, Target};
use crate::state::{AgentKey, AppState};

const ENDPOINT: &str = "/v1/ssh/exec";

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
    /// How many arguments followed the program.
    args: usize,
    timeout_secs: Option<u64>,
    /// The target's key item, then the credentials of stdin: names only.
    credentials: Vec<String>,
    /// The rule that allowed the command, once one did.
    rule: Option<rules::RuleMatch>,
    /// The version of the target the request was checked against, once it
    /// was found: which policy decided, even if the target changes before
    /// the event is read.
    target_version: Option<String>,
}

/// POST /v1/ssh/exec
///
/// See the module comment: no request runs anything yet.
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
        args: payload.argv.len().saturating_sub(1),
        ..Audit::default()
    };
    let refused = match admit(&state, &agent, payload, &mut audit).await {
        Err(e) => e,
        // `admit` cannot succeed yet: the run path (#97, #98) gives it
        // something to return.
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
/// today. When the hard gate (#97) and the wrapper (#98) land, this returns
/// what the run needs (the target, the key item, the rule, the placeholders
/// to fetch) and the handler calls the run path with it.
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
    audit.target_version = Some(target.version());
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
    // key. The rules decide next.
    match rules::match_rule(&target, &payload.argv, payload.stdin.is_some()) {
        Err(refusal) => Err(refusal.into_error(&target)),
        // A rule allows the command, and it is recorded, but nothing runs
        // until the hard gate (#97) and the wrapper (#98) exist: the run path
        // is not wired, on purpose, and there is no setting that wires it.
        Ok(rule) => {
            audit.rule = Some(rule);
            Err(FerroError::SshNotAvailable)
        }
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
    // No text of argv: the arguments are counted, and the program is not
    // recorded either (see the module comment).
    let mut event = SecurityEvent::new(Action::SshExec)
        .request(ctx)
        .key(agent)
        .credentials(&audit.credentials)
        .duration(ctx.started.elapsed())
        .detail_str("target", name_for_event(&audit.target))
        .detail("args", audit.args);
    if let Some(timeout) = audit.timeout_secs {
        event = event.detail("timeout_secs", timeout);
    }
    if let Some(version) = &audit.target_version {
        event = event.detail_str("target_version", version);
    }
    // What the operator wrote, never what the agent sent.
    if let Some(rule) = &audit.rule {
        event = event
            .detail("rule_index", rule.index)
            // The program as the rule names it, not the rule's whole text:
            // a configured rule may hold a literal argument the operator
            // would not want in every sink of every run's event.
            .detail_str("rule_program", &rule.program)
            .detail_str("rule_kind", rule.kind.as_str());
    }
    event
}

/// What a run adds to its event: how it ended and how much moved. Counts and
/// flags only. The run path is not reachable yet (#97 and #98 call this).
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
