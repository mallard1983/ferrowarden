//! `POST /v1/ssh/exec`: run one command on an SSH target
//! (docs/design/ssh-v0.5.0.md, issue #17).
//!
//! A command a rule allows is run on the target, through the SSH client and
//! the `ferrowarden-exec` wrapper ([`crate::ssh::exec::run_guarded`]), once every check
//! below has passed. A command the rules refuse gets its own answer (a
//! hard-coded refusal, a protected path, or no rule, all 403) and nothing is
//! fetched or connected.
//!
//! What it checks, in this order, so that the answer for a request is the
//! first thing wrong with it, and what is wrong never depends on what the
//! vault holds:
//!
//! 1. the agent key (before the body is looked at, like every agent route);
//! 2. the body: strict JSON, no unknown members;
//! 3. the command: a program, no NUL, within the size limits; the timeout;
//! 4. no `{{vault:...}}` or `{{session:...}}` in argv (arguments are visible
//!    to `ps`, to process auditing and to logs on the target: a secret goes in
//!    stdin), and every placeholder in stdin is well formed;
//! 5. the target exists, and is not disabled (`ssh_target_disabled`, 409: its
//!    policy holds a rule or a profile that this build's fixed lists refuse,
//!    so it was loaded disabled; nothing else of the request is looked at);
//! 6. the agent key's policy allows the target's key item, and every
//!    credential in stdin;
//! 7. the rules ([`rules::match_rule`]), in this order: the container gate
//!    (`protected_container`, #97 layer 1: a command that would reach inside
//!    Ferrowarden, the vault or their containers, before any rule is looked
//!    at, never held for approval), the hard-coded
//!    refusals (`ssh_command_forbidden`), the target's protected paths
//!    (`ssh_path_protected`), then the target's rules, first match wins (no
//!    match is `ssh_no_rule`);
//! 8. for a match, the credentials of the profile the rule names (the items
//!    of its `env`) against the agent key's policy: they depend on the rule,
//!    so they are checked after it. The refusal names the profile and the
//!    target, not the item, which the agent did not send;
//! 9. for a match whose rule has `bind_file` (issue #99), the **plan** it is
//!    bound to: the latest recorded plan of that file on the target's host
//!    and port ([`crate::ssh::plans`]), made by a target that still exists as
//!    it was. With none the request is refused (`ssh_no_plan`, 409, naming
//!    the target and never the path); it is not held, and nobody is asked.
//!    The agent sends no hash: the plan's SHA-384 goes into the fingerprint
//!    of the one-shot approval (a rule with `bind_file` is always a write),
//!    and the plan's hash and output are shown to the approver, so an
//!    approval covers exactly that plan, and a newer plan asks again;
//!    A write rule on a target whose key is a read key is refused here
//!    (`ssh_rule_needs_write_key`, 409, naming the target), before the
//!    decision: nobody is asked about a run that cannot be confined;
//! 10. for a match, the **approval decision** ([`approval`]): the credential
//!     map (no value) says which of the request's credentials (the target's
//!     key item, those of stdin and of the profile) exist and which carry
//!     `ferrowarden_approval`, and with the rule's kind and the key's policy
//!     that decides whether the request is held for a person's approval. A
//!     card item (stdin or the profile) needs approval on every use, as for
//!     a forward: it has a cap of `0`, so the request is a one-shot. An
//!     item the map does not hold is refused as a forward refuses it. Each
//!     item of stdin must hold `ssh://<target name>` among its URIs (403, no
//!     code, reason `credential_host_not_allowed`), as a `write-file`
//!     template's must: the agent chose it, so it goes only where the
//!     operator bound it. The decision is recorded in the event;
//! 11. when the decision says so, the **approval gate**
//!     ([`approvals::gate_ssh`], kind `ssh_exec`): the request is held, and
//!     answered `approval_pending`, `approval_denied` or
//!     `approval_limit_reached` exactly as a forward is. A write rule, or a
//!     credential that needs approval for every use, is approved for exactly
//!     this request (the person sees its argv, and the plan of a rule with
//!     `bind_file`) and the approval is used up by it; any other request gets a grant for this key, these credentials,
//!     this target (at this version) and this profile, which covers any read
//!     rule that runs with that profile and needs only those credentials. The
//!     gate runs after every other check and before anything is fetched or any
//!     connection is made. A target that changed while the request was being
//!     checked or held answers `ssh_target_changed` (409).
//!
//! 12. what runs, once the gate is passed or was not needed. The request is
//!     checked against the target and the credential map again (a target
//!     changed or deleted meanwhile is `ssh_target_changed`; an item that was
//!     replaced, or came to need approval or got another cap, is refused as a
//!     forward refuses it: send the request again), whether or not it waited.
//!     Only then is anything fetched, in this order: the target's SSH key, the
//!     values of the placeholders of stdin and of the profile's `env`, and the
//!     profile's git key. [`run_request::build`] makes the request the wrapper
//!     reads from them and from the rule that matched, and the run goes ahead
//!     under the `ssh` crypto profile, the effective timeout and
//!     `max_response_bytes`. The output is scrubbed of every value that was
//!     substituted and of the git key. When the run made the file of a rule's
//!     `makes_bind_file`, the plan is recorded ([`crate::ssh::plans`]) for the
//!     next request that applies it. A one-shot approval is used up by the
//!     request that passed the gate with it, whatever the run then does.
//!
//! Written values (#18, part c). Every value Ferrowarden wrote into a file on
//! the target's host through `write-file` is scrubbed from the output of every
//! run on that host, whether or not the run used it: after the gate, with the
//! values of stdin and the environment, the credentials recorded for the host's
//! written paths ([`crate::ssh::written::WrittenStore::labels_of`]) are read
//! from the vault (their **current** values: nothing old is kept, so an item
//! changed after the write is not scrubbed by its old value until the file is
//! written again) and added to what the output is scrubbed of. They are never
//! sent to the host, so the agent key's policy and the approval gate do not
//! apply to them. A vault that is locked, or an item that cannot be read or
//! resolved, refuses the run (`ssh_failed`, naming the host); an item that is
//! gone from the credential map is skipped with a warning. The event has
//! `written_scrubbed` (how many) and `written_skipped`, never a value.
//!
//! **Redaction rules** (#101, [`crate::redact`]): the `ferrowarden_redact` of
//! every item the run uses (the target's key, the profile's git key, the
//! placeholders of stdin and of the profile's `env`) and the profile's own
//! `redact` all apply to the output, after the exact-value scrubbing and the
//! general patterns and before the cut to the response limit. An item whose
//! field cannot be used is refused (`403` `credential_redact_invalid`) with the
//! windows, before the approval decision; the event has `redact_rules` (how
//! many), never a rule.
//!
//! Until the gate no value is fetched and the vault is not asked for the
//! target's SSH key at any step, which is why a request refused before it
//! never touches either: step 10 reads the credential map, the metadata
//! Ferrowarden already holds.
//!
//! One `ssh_exec` event is written for every request that got past
//! authentication and had a body to read, refused ones included: the target,
//! the command, the credential names (the key item, those in stdin and those
//! of the rule's profile) and the outcome. Never stdin, environment values or
//! output. The event of a request that went through the gate also names
//! the decision it got through on (`approval_id`, `grant_id` for a grant,
//! `approver`, `via`, as a forward's does) and how (`approval_result`). A request that ran also has what the run did:
//! how it ended, how much moved and the key exchange ([`with_outcome`]). A body
//! that cannot be parsed gets a `request_rejected` event instead, exactly as for `POST /v1/forward`: there is no command to
//! describe.
//!
//! The event holds **no text of argv at all**, the program included. A
//! literal secret in argv (a bare password, a token split across two
//! arguments, or a program name that is one) is not something Ferrowarden can
//! recognise, so no scrubbing could keep it out of the audit log: that is why
//! none of argv is recorded (if it were, a refused request would put such a
//! secret in the log too). The event records only `args`, how
//! many arguments followed the program (a number); when a rule matched it
//! also records which one: its place in the target's list, the program as
//! the rule names it, its kind and the name of its profile (not the rest of
//! the rule's text, which may hold a literal argument the operator wrote),
//! and the approval decision. Never the profile's variables or their values.
//! When the request was bound to a recorded plan, the event also holds the
//! plan's SHA-384 (`bind_file_sha384`, hex): the file that was approved. Never
//! the plan's output or its path.
//! Agents pass secrets as `{{vault:...}}` placeholders in stdin, never in argv.

use axum::{extract::State, http::HeaderMap, Json};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

use crate::api::credentials::authenticate_agent;
use crate::api::strict_json::StrictJson;
use crate::api::{ssh_compose, ssh_read};
use crate::approvals::{self, GateResult, GateTrace};
use crate::error::{FerroError, FerroResult};
use crate::events::sinks::{EVENT_RESERVE, MAX_UDP_DATAGRAM};
use crate::events::{emit_rejected, Action, SecurityEvent};
use crate::journal::Effect;
use crate::middleware::request_context::RequestContext;
use crate::proxy::placeholder::{self, Collected, Placeholder};
use crate::proxy::substitute::{
    check_credentials_for_ssh, fetch_credentials, ResolvedValues, SSH_KEY_NOT_A_PLACEHOLDER,
};
use crate::proxy::CredentialPlan;
use crate::redact::{ItemRedact, RedactSet};
use crate::ssh::approval::{self, Decision};
use crate::ssh::exec::{
    run_budget, run_guarded, secrets_of, substitute_stdin, ExecOutcome, ExecRequest, Options,
    DEFAULT_TIMEOUT_SECS, MAX_ARGV, MAX_ARGV_BYTES, MAX_STDIN_BYTES, MAX_TIMEOUT_SECS,
};
use crate::ssh::frame::ExitStatus;
use crate::ssh::plans::PlanRecord;
use crate::ssh::rules;
use crate::ssh::run_request::{self, RunInputs};
use crate::ssh::targets::{self, name_for_event, Target};
use crate::state::{AgentKey, AppState};
use crate::vault::model::ItemKind;
use crate::vault::ssh_key::{git_key, ssh_key, ssh_key_access, KeyClass, SshKeyError};
use crate::vault::CredentialMap;
use crate::windows::ItemWindows;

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
    /// The SHA-384 of the file the command wrote, in lower-case hex, when the
    /// rule has `makes_bind_file` and the wrapper hashed the file: the plan
    /// that a later `bind_file` request is bound to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bind_file_sha384: Option<String>,
    /// The index, from 0, of the rule's `prepare` command that ended the run:
    /// `exit_code` or `signal` is that command's, and the command of the
    /// request was never started.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failed_prepare: Option<u8>,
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
            bind_file_sha384: o.bind_file_sha384.map(|h| crate::digest::hex(&h)),
            failed_prepare: o.failed_prepare,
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
    /// The target's key item, then the credentials of stdin, then those of
    /// the rule's profile: names only.
    credentials: Vec<String>,
    /// The rule that allowed the command, once one did.
    rule: Option<rules::RuleMatch>,
    /// The hash (hex) of the recorded plan the request was bound to, once a
    /// rule with `bind_file` found one.
    bind_file_sha384: Option<String>,
    /// Whether the request would be held for approval, and why, once a rule
    /// allowed it and the credentials were looked up.
    decision: Option<Decision>,
    /// The version of the target the request was checked against, once it
    /// was found: which policy decided, even if the target changes before
    /// the event is read.
    target_version: Option<String>,
    /// What the approval gate did, once the request got to it: how it got
    /// through, and on whose decision.
    gate: GateTrace,
    /// Which shape the approval is (`one_shot` or `grant`), once the gate
    /// ran.
    shape: Option<&'static str>,
    /// How many credentials of files written on the host had their values
    /// scrubbed from the output, and how many recorded ones were skipped
    /// because the item is gone from the credential map: numbers only.
    written_scrubbed: Option<usize>,
    written_skipped: Option<usize>,
    /// How many redaction rules (items and profile) applied to the output: a
    /// number, never a rule.
    redact_rules: Option<usize>,
    /// What the host's `ferrowarden-compose` answered, for a rule that calls
    /// it.
    compose: Option<crate::ssh::compose::Answer>,
    /// What the host's `ferrowarden-read` said, for a rule that calls it.
    root_read: ssh_read::Said,
    /// The journal's record of the run, once its intent was written: the
    /// request's end writes its outcome.
    op: Option<crate::journal::Op>,
}

/// POST /v1/ssh/exec
///
/// See the module comment.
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
    let result = admit(&state, &agent, &ctx, payload, &mut audit).await;
    // A value or a key was refused because the item's approval setting (or,
    // in KV, its binding) is no longer what the credential map says: refresh
    // the map now, as a forward does, so the request sent again is checked
    // against the vault as it is. This request stays refused.
    if let Err(FerroError::CredentialChanged(_)) = &result {
        let state = state.clone();
        tokio::spawn(async move {
            let _ = crate::vault::refresh::refresh_credentials(&state).await;
        });
    }
    // How the request ended at the gate: stopped by it (`pending`, `denied`,
    // `limit_reached`), or through it (`granted_by_grant`,
    // `approved_while_waiting`, `one_shot`). Not `approval`, which is this
    // event's list of credentials that need approval.
    let result_of_gate = match &result {
        Ok(_) => audit.gate.passed.map(GateResult::as_str),
        Err(e) => approvals::refusal_result(e).or(audit.gate.passed.map(GateResult::as_str)),
    };
    // The decisions it got through on are empty unless it got through.
    let mut event = event(&ctx, &agent, &audit, &audit.gate.by);
    if let Some(result) = result_of_gate {
        event = event.detail("approval_result", result);
    }
    if let Some(shape) = audit.shape {
        event = event.detail("approval_shape", shape);
    }
    match result {
        Ok(outcome) => {
            let event = with_outcome(event, &outcome).status(200);
            state.journal.finish(audit.op.take(), &event).await;
            state.events.emit(event);
            Ok(Json(ExecResponse::from(outcome)))
        }
        Err(refused) => {
            let event = event
                .failed_with(&refused)
                .status(refused.status_code().as_u16());
            state.journal.finish(audit.op.take(), &event).await;
            state.events.emit(event);
            Err(refused)
        }
    }
}

/// Every check of a request, in order, and then the run. The error is why it
/// did not run or did not finish.
async fn admit(
    state: &Arc<AppState>,
    agent: &AgentKey,
    ctx: &RequestContext,
    payload: ExecPayload,
    audit: &mut Audit,
) -> FerroResult<ExecOutcome> {
    check_command(&payload.argv, payload.stdin.as_deref())?;
    let mut timeout = payload.timeout_secs.unwrap_or(DEFAULT_TIMEOUT_SECS);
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
    // A target whose policy this build refuses (a rule or a profile that a
    // fixed list now forbids, loaded disabled) is refused before anything
    // else is looked at: before the key's policy, the container gate and the
    // rules, so that no approval is opened or used, no credential is read and
    // nothing of the request is recorded. The request is not notified: it is
    // the operator's to fix, and was logged at startup.
    if target.disabled.is_some() {
        return Err(FerroError::SshTargetDisabled);
    }

    // The key's policy decides whether this agent key may use the target's
    // SSH key, as it decides every credential. The refusal names the target
    // and not the key item, which the agent did not send.
    audit.credentials.push(target.key.clone());
    // Each credential as the event names it (its label, `item:selector`) and
    // as the vault knows it (the item's name): the approval gate looks up
    // reasons and caps by the item.
    let mut named: Vec<(String, String)> = vec![(target.key.clone(), target.key.clone())];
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
        list_credential(
            &mut audit.credentials,
            &mut named,
            &mut recorded,
            &target.key,
            p,
        );
        if !agent.policy.allows_credential(&p.item) {
            return Err(FerroError::CredentialOutOfScope(label));
        }
    }

    // Nothing has been fetched, and the vault has not been asked for the SSH
    // key. The rules decide next.
    // The container gate knows the vault endpoint's host from the
    // configuration, besides the fixed names.
    let names = rules::ProtectedNames::from_urls([
        state.config.vault.url.as_str(),
        state.config.vault.kv.address.as_str(),
    ]);
    let rule = match rules::match_rule(&target, &payload.argv, payload.stdin.is_some(), &names) {
        Err(refusal) => return Err(refusal.into_error(&target)),
        Ok(rule) => rule,
    };
    let (kind, profile_name) = (rule.kind, rule.profile.clone());
    let compose = rule.compose.clone();
    let root_read = rule.root_read.is_some();
    audit.rule = Some(rule);
    if root_read {
        // What the ticket needs, before anybody is asked.
        ssh_read::ready(state, &target).await?;
    }
    // A change to a Compose project may have images to pull, and one that is
    // cut off half way leaves the project half way: with no limit asked for,
    // it has the helper's own.
    if compose.as_ref().is_some_and(|c| c.change.is_some()) {
        if payload.timeout_secs.is_none() {
            timeout = ssh_compose::CHANGE_TIMEOUT_SECS;
            audit.timeout_secs = Some(timeout);
        }
        // What the ticket needs, before anybody is asked.
        ssh_compose::ready(state, &target).await?;
    }

    // The credentials of the rule's profile depend on the rule, so they are
    // checked against the key's policy now, as those of stdin were. The
    // refusal names the profile: the agent never sent these items.
    let mut profile_items: Vec<Placeholder> = Vec::new();
    let mut git_key_item: Option<String> = None;
    if let Some(name) = &profile_name {
        // `from_spec` checked that every profile a rule names exists.
        if let Some(profile) = target.profiles.get(name) {
            for p in profile.placeholders() {
                list_credential(
                    &mut audit.credentials,
                    &mut named,
                    &mut recorded,
                    &target.key,
                    p,
                );
                if !agent.policy.allows_credential(&p.item) {
                    return Err(FerroError::CredentialOutOfScope(format!(
                        "a credential of profile {name} of SSH target {}",
                        target.name
                    )));
                }
                profile_items.push(p.clone());
            }
            // The profile's git key is a credential of the request as the
            // target's own key is: listed after the profile's placeholders,
            // checked against the key's policy, and counted for the approval
            // decision. The refusal names the profile.
            if let Some(item) = profile.git_key() {
                if recorded.insert(item.to_string()) {
                    audit.credentials.push(item.to_string());
                    named.push((item.to_string(), item.to_string()));
                }
                if !agent.policy.allows_credential(item) {
                    return Err(FerroError::CredentialOutOfScope(format!(
                        "the git key of profile {name} of SSH target {}",
                        target.name
                    )));
                }
                git_key_item = Some(item.to_string());
            }
        }
    }

    // A rule with `bind_file` applies a plan: the request is bound to the
    // latest plan recorded for that file, and refused when there is none.
    // This is looked up before the credential map is read, so that what is
    // wrong with the request never depends on what the vault holds.
    let plan = match audit.rule.as_ref().and_then(|r| r.bind_file.clone()) {
        None => None,
        Some(path) => {
            let record = latest_plan(state, &target, path).await?;
            let record = record.ok_or_else(|| FerroError::SshNoPlan(target.name.clone()))?;
            audit.bind_file_sha384 = Some(crate::digest::hex(&record.sha384));
            Some(record)
        }
    };

    // Which of the request's credentials exist and carry the approval field,
    // from the credential map alone: no value is fetched and the vault is not
    // asked for the key. With the rule's kind and the key's policy that is
    // the approval decision.
    let fields = approval_fields(
        state,
        &target,
        &stdin_placeholders,
        profile_name.as_deref(),
        &profile_items,
        git_key_item.as_deref(),
    )
    .await?;
    // A write rule needs a write key: the wrapper confines a run by the
    // key's side of the split, and a write rule has nothing to confine a read
    // key by. Refused here, before anybody is asked, naming the target.
    if kind == rules::Kind::Write && fields.key_class == Some(KeyClass::Read) {
        return Err(FerroError::SshRuleNeedsWriteKey(target.name.clone()));
    }
    // Time windows of the items, the rule and the profile: outside one the
    // request is refused here, before anybody is asked.
    if let Some(rule) = &audit.rule {
        check_windows(
            state,
            &target,
            Some(rule.index),
            profile_name.as_deref(),
            git_key_item.as_deref(),
            &fields,
        )?;
    }
    let decision = approval::decide(kind, &agent.policy, &fields.approval, &fields.cards);
    audit.decision = Some(decision.clone());

    // The approval gate: the last check, after every other one (so nobody is
    // asked about a request that would be refused anyway) and before
    // anything is fetched or any connection is made. A request that needs
    // approval is held here, or refused with `approval_pending` /
    // `approval_denied` / `approval_limit_reached`.
    if decision.required() {
        let rule = audit
            .rule
            .as_ref()
            .ok_or_else(|| FerroError::Internal("a matched request has a rule".to_string()))?;
        let required: approvals::Required = decision
            .needs
            .iter()
            .map(|n| (n.item.clone(), n.reasons))
            .collect();
        let limits = approvals::Limits {
            caps: fields.caps.clone(),
            via: Vec::new(),
            ids: fields.ids.clone(),
        };
        // The shape of the approval, as the gate will decide it.
        let one_shot = approvals::ssh_one_shot(
            decision.write_rule,
            &required,
            &limits,
            state.config.approval.max_grant_minutes,
        );
        // The argv is part of the prompt of a one-shot only.
        let detail = approval::detail(
            &target,
            rule,
            &payload.argv,
            payload.stdin.as_deref(),
            one_shot,
            plan.as_ref(),
        );
        let fingerprint = approval::fingerprint(&approval::FingerprintOf {
            key: &agent.id,
            target: &target.name,
            target_version: &target.version(),
            rule: rule.index,
            profile: rule.profile.as_deref(),
            argv: &payload.argv,
            stdin: payload.stdin.as_deref(),
            timeout_secs: timeout,
            credentials: &audit.credentials,
            items: &fields.ids,
            bind_file_sha384: audit.bind_file_sha384.as_deref(),
        })?;
        audit.shape = Some(if one_shot { "one_shot" } else { "grant" });
        let passed = approvals::gate_ssh(
            state,
            agent,
            ctx,
            &approvals::SshGateRequest {
                detail: &detail,
                fingerprint: &fingerprint,
                required: &required,
                credentials: &named,
                limits: &limits,
            },
        )
        .await?;
        audit.gate.passed = Some(passed.result);
        audit.gate.by = passed.by;
    }

    // The run is attempted from here: the intent, before the checks below
    // and before anything is fetched or sent (a key revoked while the intent
    // is written is still seen by them). A command on a host is access, so
    // with no journal to say so it does not run.
    let intent = event(ctx, agent, audit, &audit.gate.by);
    audit.op = Some(state.journal.intent(Effect::Widens, &intent).await?);

    // What a person approved is what runs. The wait can be long, and the
    // target, the vault and the items may have changed meanwhile: a target
    // that is not the one the request was checked against (changed, or
    // deleted and made again) is refused before anything is fetched or any
    // connection is made, and so is an item that was replaced under its name or
    // came to need approval, or got another cap, since the gate was passed. A
    // request that did not wait is checked the same way: nothing about it is
    // trusted from before.
    let current = match find_target(state, &payload.target).await {
        Err(FerroError::SshTargetNotFound) => return Err(FerroError::SshTargetChanged),
        other => other?,
    };
    if current.version() != target.version() {
        return Err(FerroError::SshTargetChanged);
    }
    // The same version of the policy, with the written paths of now: a file
    // `write-file` put on the host while this request was held is protected
    // from it too. The run is made with this target, and the command is
    // checked against its paths once more.
    if rules::names_protected_or_written(&current, &payload.argv) {
        return Err(rules::Refusal::Protected.into_error(&current));
    }
    let target = current;
    // The agent key as it is now: a key revoked, or whose policy changed,
    // while the request was checked or held runs nothing (a forward that
    // waited is refused the same way).
    match state.live_key(&agent.id).await {
        None => return Err(FerroError::Unauthorized),
        Some(live) if live.policy != agent.policy => return Err(FerroError::AgentKeyChanged),
        Some(_) => {}
    }
    let now = approval_fields(
        state,
        &target,
        &stdin_placeholders,
        profile_name.as_deref(),
        &profile_items,
        git_key_item.as_deref(),
    )
    .await?;
    if !now.same_credentials(&fields) {
        return Err(FerroError::InvalidRequest(
            "a credential changed while the request was checked: send it again".to_string(),
        ));
    }
    let fields = now;
    // The windows again, now that the wait is over: a request whose approval
    // waited past the end of a window is refused before anything is fetched.
    if let Some(rule) = &audit.rule {
        check_windows(
            state,
            &target,
            Some(rule.index),
            profile_name.as_deref(),
            git_key_item.as_deref(),
            &fields,
        )?;
    }

    // Everything the run needs, fetched in one place and in a fixed order:
    // the key of the target, the values of stdin and of the profile, the git
    // key. Nothing is held across an await but what is wiped when dropped.
    let key_label = format!("the key of SSH target {}", target.name);
    let key = ssh_key(&*state.vault, &fields.keys, &target.key)
        .await
        .map_err(|e| fetch_key_error(e, &key_label))?;
    let mut values = ResolvedValues::new();
    for planned in [&fields.stdin_plan, &fields.profile_plan]
        .into_iter()
        .flatten()
    {
        values.extend(fetch_credentials(planned, &*state.vault).await?);
    }
    let git_key = match (&git_key_item, &profile_name) {
        (Some(item), Some(name)) => Some(
            git_key(&*state.vault, &fields.keys, item)
                .await
                .map_err(|e| {
                    fetch_key_error(
                        e,
                        &format!(
                            "the git key of profile {name} of SSH target {}",
                            target.name
                        ),
                    )
                })?,
        ),
        _ => None,
    };

    // Every value Ferrowarden wrote into a protected file of this host is
    // scrubbed from the output, whether or not this run used it.
    let written = written_scrub(state, &target.host).await?;
    audit.written_scrubbed = Some(written.scrubbed);
    audit.written_skipped = Some(written.skipped);

    let matched = audit
        .rule
        .as_ref()
        .ok_or_else(|| FerroError::Internal("a matched request has a rule".to_string()))?;
    let rule = target
        .rules
        .get(matched.index)
        .ok_or_else(|| FerroError::Internal("a matched rule is in the target".to_string()))?;
    // Replaced here, and nowhere before: the placeholders of stdin become the
    // bytes that are sent, and what the output is scrubbed of is every value
    // that went in.
    // One budget for every substitution of the run, the most a request to
    // the wrapper may be: stdin that repeats a long value is refused before
    // the memory for it is taken.
    let mut budget = run_budget();
    let stdin = substitute_stdin(payload.stdin.as_deref().unwrap_or(""), &values, &mut budget)?;
    let mut sent: Option<ssh_compose::Sent> = None;
    let (request, scrub) = if let Some(call) = &matched.compose {
        // The host's helper answers: there is no program to run. The ticket
        // is made now, after every wait, with the protected paths of now.
        let approval_id = audit.gate.by.first().map(|b| b.approval_id.clone());
        let (compose, list) = ssh_compose::call(state, &target, call, approval_id).await?;
        sent = list;
        (ExecRequest::compose(compose), Vec::new())
    } else if let Some(name) = &matched.root_read {
        // As for a Compose project: made now, with the paths of now.
        let approval_id = audit.gate.by.first().map(|b| b.approval_id.clone());
        let read = ssh_read::call(state, &target, name, &payload.argv, approval_id).await?;
        (ExecRequest::root_read(read), Vec::new())
    } else {
        run_request::build(RunInputs {
            argv: payload.argv.into_iter().map(String::into_bytes).collect(),
            stdin,
            rule,
            profile: profile_name
                .as_deref()
                .and_then(|name| target.profiles.get(name)),
            class: key.access.class(),
            values: &values,
            // The plan the request was bound to before the gate: never looked up
            // again, so a plan recorded while it waited cannot take its place.
            plan_sha384: plan.as_ref().map(|record| record.sha384),
            git_key,
            budget: &mut budget,
        })?
    };
    // The values are in the request now (and in `scrub`, for the output).
    drop(values);
    let mut scrub = scrub;
    scrub.extend(written.values);

    // The rules of every item the run used (the key, the git key, stdin and
    // the profile's values) and of the profile.
    let redact = fields.redact_set(
        profile_name
            .as_deref()
            .and_then(|name| target.profiles.get(name)),
    );
    // The helper's answer is fixed words and the operator's names, which the
    // wrapper has checked line by line: a redaction rule could only make it
    // unreadable, after the project has changed.
    let redact = if matched.compose.is_some() {
        RedactSet::default()
    } else {
        redact
    };
    audit.redact_rules = Some(redact.rule_count());
    let options = Options {
        card: !fields.cards.is_empty() || written.card,
        redact,
        ..Options::new(
            state.config.crypto.ssh(),
            Duration::from_secs(timeout),
            // The helper's whole answer, whatever the limit of other output:
            // a cut one could name a service that is not there.
            if matched.compose.is_some() {
                ssh_compose::max_answer(state)
            } else {
                state.config.max_response_bytes
            },
        )
    };
    // The last look at the time, after every wait and fetch (the target's key,
    // the values, the git key) and immediately before the command is sent.
    check_windows(
        state,
        &target,
        Some(matched.index),
        profile_name.as_deref(),
        git_key_item.as_deref(),
        &fields,
    )?;
    // And once more after the connection, the channel and the wrapper's
    // acknowledgement, which take time, just before the request is sent. The
    // gap that is left is the few instants between that look and the write.
    let result = run_guarded(
        &target,
        &key,
        request,
        &secrets_of(&scrub),
        &options,
        &|| {
            Box::pin(check_windows_live(
                state,
                &target,
                Some(matched.index),
                profile_name.as_deref(),
                git_key_item.as_deref(),
                &fields,
            ))
        },
    )
    .await;
    if matched.compose.is_some() {
        let (outcome, answer) = ssh_compose::answer(state, &target, sent, result)?;
        audit.compose = Some(answer);
        return Ok(outcome);
    }
    if matched.root_read.is_some() {
        return ssh_read::answer(state, &target, &mut audit.root_read, result);
    }
    let outcome = result?;
    // A run that made the plan file leaves the plan for the next request that
    // applies it. Nothing is recorded for a run that returned no hash.
    state.plans.record(
        &target,
        matched,
        &outcome,
        &crate::ssh::plans::MadeWith::of(agent),
        Utc::now(),
    );
    Ok(outcome)
}

/// What a run's output is also scrubbed of: the current values of the
/// credentials of every file `write-file` has written on the host.
pub(super) struct WrittenScrub {
    pub(super) values: Vec<Zeroizing<String>>,
    /// Credentials whose values are in `values`.
    pub(super) scrubbed: usize,
    /// Recorded credentials whose item is no longer in the credential map.
    pub(super) skipped: usize,
    /// One of them is a payment card: the run's output gets the card filter.
    pub(super) card: bool,
}

/// The values behind the credential labels recorded for files written on
/// `host`, in every form an exec value is scrubbed in. They are never sent
/// anywhere: they only scrub output, so neither the agent key's policy nor
/// the approval gate applies to them. Fail closed: a vault that is locked, a
/// store that cannot be read, or an item that cannot be resolved or read
/// refuses the run (naming the host, never a value). An item that is gone from
/// the credential map is skipped, with a warning naming it, so that a deleted
/// item cannot block the host for ever. The values are the vault's current
/// ones: an item changed after the write is not scrubbed by its old value.
pub(super) async fn written_scrub(state: &Arc<AppState>, host: &str) -> FerroResult<WrittenScrub> {
    let host = host.to_ascii_lowercase();
    let refuse = |why: &str| {
        FerroError::SshFailed(format!(
            "the values written to files on host {host} could not be read ({why}), so the output could not be scrubbed of them. Nothing ran"
        ))
    };
    let labels = {
        let host = host.clone();
        state
            .ssh_written
            .blocking(move |s| s.labels_of(&host))
            .await
            .map_err(|_| refuse("the list of written paths cannot be used"))?
    };
    if labels.is_empty() {
        return Ok(WrittenScrub {
            values: Vec::new(),
            scrubbed: 0,
            skipped: 0,
            card: false,
        });
    }
    if state.is_locked().await {
        return Err(FerroError::VaultLocked);
    }
    let mut wanted: BTreeSet<Placeholder> = BTreeSet::new();
    for label in &labels {
        let mut used = Collected::default();
        placeholder::collect(&format!("{{{{vault:{label}}}}}"), &mut used)
            .map_err(|_| refuse("a recorded credential name is not valid"))?;
        wanted.extend(used.vault);
    }
    let mut skipped_items: BTreeSet<String> = BTreeSet::new();
    let plan = {
        let credentials = state.credentials.read().await;
        let mut present = BTreeSet::new();
        for p in wanted {
            if credentials.get(&p.item).is_none_or(Vec::is_empty) {
                skipped_items.insert(p.item.clone());
            } else {
                present.insert(p);
            }
        }
        check_credentials_for_ssh(&present, &credentials, &host)
            .map_err(|_| refuse("an item cannot be resolved"))?
    };
    for item in &skipped_items {
        tracing::warn!(
            item = %item,
            "a credential written to a file on host {host} is no longer in the vault: its value is not scrubbed"
        );
    }
    let values = match fetch_credentials(&plan, &*state.vault).await {
        Ok(v) => v,
        Err(e @ FerroError::VaultLocked) => return Err(e),
        // The agent did not name these credentials, and may not be allowed
        // them: the refusal names the host, never the item. The map is
        // refreshed, as for any changed credential, so the next run reads
        // the vault as it is.
        Err(FerroError::CredentialChanged(_)) => {
            let state = state.clone();
            tokio::spawn(async move {
                let _ = crate::vault::refresh::refresh_credentials(&state).await;
            });
            return Err(refuse(
                "an item changed in the vault: send the request again",
            ));
        }
        Err(_) => return Err(refuse("an item could not be fetched")),
    };
    let mut scrub = Vec::new();
    for r in values.values() {
        crate::ssh::exec::scrub_forms(r, &mut scrub);
    }
    // A card's security code and expiry are kept out of output by their
    // shape, not only by value: a card written to the host turns that filter
    // on for every run there, as a card the run uses does.
    let card = !plan.card_uses().is_empty();
    Ok(WrittenScrub {
        values: scrub,
        scrubbed: values.len(),
        skipped: skipped_items.len(),
        card,
    })
}

/// The latest plan recorded for `path` on the target's host and port, if the
/// target that made it still exists as it was.
async fn latest_plan(
    state: &Arc<AppState>,
    target: &Target,
    path: String,
) -> FerroResult<Option<PlanRecord>> {
    let plans = state.plans.clone();
    let (host, port) = (target.host.clone(), target.port);
    targets::blocking(&state.ssh_targets, move |store| {
        Ok(plans.latest(&host, port, &path, |name| {
            store.get(name).ok().map(|t| t.version())
        }))
    })
    .await
    .map_err(crate::api::ssh_targets::api_error)
}

/// How a credential of the request that is not the target's key is listed:
/// once by its label, **by identity and not by label alone**. A placeholder
/// whose label is the key item's name (`registry:username` is both the item of
/// that name and the item `registry`'s field `username`) is another credential
/// than the key, and both must be listed and checked: the key is then shown as
/// `NAME (target key)` and the placeholder keeps the label it was written with.
pub(super) fn list_credential(
    credentials: &mut Vec<String>,
    named: &mut Vec<(String, String)>,
    recorded: &mut HashSet<String>,
    key: &str,
    p: &Placeholder,
) {
    let label = p.label();
    // The key was relabelled already when it is not listed by its name.
    let key_relabelled = named.first().is_some_and(|(shown, _)| shown != key);
    if label == key && !key_relabelled {
        let shown = format!("{key}{TARGET_KEY_SUFFIX}");
        if let Some(first) = credentials.first_mut() {
            first.clone_from(&shown);
        }
        if let Some(first) = named.first_mut() {
            first.0 = shown;
        }
        // `recorded` holds the label, which is now the placeholder's.
    } else if !recorded.insert(label.clone()) {
        return;
    }
    credentials.push(label.clone());
    named.push((label, p.item.clone()));
}

/// Added to the target's key item in the list of credentials when a
/// placeholder of the request has the same label.
const TARGET_KEY_SUFFIX: &str = " (target key)";

/// For every credential of a matched request, whether its vault item carries
/// `ferrowarden_approval`, read from the credential map, and what to fetch
/// for the placeholders. An item the map does not hold is refused as a
/// forward refuses it (unknown, ambiguous, re-prompt on, an SSH key used as a
/// placeholder, or a value the item does not hold), and the refusal names what
/// the agent knows: a placeholder it sent, else the target or the profile.
///
/// Every entry of each item of `stdin` (the placeholders the agent sent: an
/// exec's stdin, a `write-file`'s content) must also hold `ssh://<target
/// name>` among its URIs: a credential goes only to the target the operator
/// bound it to, as a forward's goes only to its host. Without it a key that
/// may use a token bound to some API could pipe it into a read command and
/// read it back encoded. The items of a profile's `env`, the target's key and
/// the git key are chosen by the operator and are not checked. The binding
/// is read under the same guard as the rest, so what is checked and what the
/// plan fetches are one snapshot of the map. The value itself is read later,
/// after any approval: [`fetch_credentials`] uses it only if the same read
/// finds the item's URIs as the plan has them, so an item unbound in the
/// vault meanwhile (a sync not yet published) sends nothing
/// (`credential_changed`).
pub(super) async fn approval_fields(
    state: &Arc<AppState>,
    target: &Target,
    stdin: &BTreeSet<Placeholder>,
    profile: Option<&str>,
    profile_items: &[Placeholder],
    git_key: Option<&str>,
) -> FerroResult<Fields> {
    // The map is cleared when the vault locks: nothing can be said then.
    if state.is_locked().await {
        return Err(FerroError::VaultLocked);
    }
    let credentials = state.credentials.read().await;
    let global = state.config.approval.max_grant_minutes;
    let mut fields = Fields::default();
    let key_label = format!("the key of SSH target {}", target.name);
    let key = ssh_key_access(&credentials, &target.key).map_err(|e| key_error(&e, &key_label))?;
    fields.key_class = Some(key.class());
    fields.add(
        &target.key,
        key.approval_required,
        key.max_grant_minutes(global),
        key.id,
        (key.windows, key.redact.clone()),
    );
    fields.keep_key(&credentials, &target.key);
    for p in stdin {
        if let Some(entries) = credentials.get(&p.item) {
            if entries
                .iter()
                .any(|e| !super::ssh_write_file::bound_to(&e.uris, &target.name))
            {
                return Err(FerroError::CredentialHostNotAllowed {
                    name: p.label(),
                    host: target.host.clone(),
                    reason: format!(
                        "the item is not bound to SSH target {}: its URIs must hold ssh://{}",
                        target.name, target.name
                    ),
                });
            }
        }
        let item = item_field(&credentials, target, p, &p.label())?;
        fields.add_item(&p.item, item, global);
    }
    fields.stdin_plan = Some(check_credentials_for_ssh(
        stdin,
        &credentials,
        &target.host,
    )?);
    if let Some(name) = profile {
        let shown = format!(
            "a credential of profile {name} of SSH target {}",
            target.name
        );
        for p in profile_items {
            let item = item_field(&credentials, target, p, &shown)?;
            fields.add_item(&p.item, item, global);
        }
        // Which value each placeholder selects is checked now, before anyone
        // is asked. A refusal names the profile: the agent never sent them.
        let placeholders: BTreeSet<Placeholder> = profile_items.iter().cloned().collect();
        fields.profile_plan = Some(
            check_credentials_for_ssh(&placeholders, &credentials, &target.host).map_err(|e| {
                match e {
                    FerroError::AmbiguousField { .. } => FerroError::AmbiguousCredential(shown),
                    _ => FerroError::UnknownPlaceholder(shown),
                }
            })?,
        );
    }
    if let (Some(name), Some(item)) = (profile, git_key) {
        let shown = format!(
            "the git key of profile {name} of SSH target {}",
            target.name
        );
        let key = ssh_key_access(&credentials, item).map_err(|e| key_error(&e, &shown))?;
        fields.add(
            item,
            key.approval_required,
            key.max_grant_minutes(global),
            key.id,
            (key.windows, key.redact.clone()),
        );
        fields.keep_key(&credentials, item);
    }
    Ok(fields)
}

/// What the credential map says about the credentials of a matched request,
/// and what to fetch for the placeholders: all from the map, no value.
#[derive(Default)]
pub(super) struct Fields {
    /// Item name -> the vault item carries `ferrowarden_approval`.
    pub(super) approval: BTreeMap<String, bool>,
    /// Item name -> the longest grant its item allows under the global
    /// maximum, in minutes (`0`: every use needs its own approval), as
    /// `CredentialPlan::approval_caps` says it for a forward.
    pub(super) caps: BTreeMap<String, u32>,
    /// Item name -> vault item id.
    pub(super) ids: BTreeMap<String, String>,
    /// Item name -> its `ferrowarden_windows` (the stricter reading of a name
    /// used twice: an unreadable one wins).
    pub(super) windows: BTreeMap<String, ItemWindows>,
    /// Item name -> its `ferrowarden_redact` (a name used twice keeps the
    /// first reading; the ids are the same item).
    pub(super) redact: BTreeMap<String, ItemRedact>,
    /// The card items of stdin and of the profile: each needs approval on
    /// every use, and has a cap of `0` here, so the request is a one-shot.
    pub(super) cards: BTreeSet<String>,
    /// The class of the target's SSH key, from the map.
    pub(super) key_class: Option<KeyClass>,
    /// The map's entries of the SSH key items the run reads (the target's
    /// key and the profile's git key), copied so that no lock is held while
    /// the vault is asked: the key is read under exactly this.
    pub(super) keys: CredentialMap,
    /// What to fetch for the placeholders of stdin.
    pub(super) stdin_plan: Option<CredentialPlan>,
    /// What to fetch for the placeholders of the profile's `env`.
    pub(super) profile_plan: Option<CredentialPlan>,
}

impl Fields {
    /// Whether `other` says the same of every credential: which ones need
    /// approval, how long a grant may be, and which vault item each name is.
    pub(super) fn same_credentials(&self, other: &Fields) -> bool {
        self.approval == other.approval
            && self.caps == other.caps
            && self.ids == other.ids
            && self.windows == other.windows
            && self.redact == other.redact
            && self.cards == other.cards
    }

    /// Keep the map's entry of the SSH key item `name`.
    fn keep_key(&mut self, credentials: &CredentialMap, name: &str) {
        if let Some(entries) = credentials.get(name) {
            self.keys.insert(name.to_string(), entries.clone());
        }
    }

    /// One use of the item of a placeholder: a card is recorded as one that
    /// needs approval on every use, with a cap of `0`.
    fn add_item(&mut self, item: &str, entry: &crate::vault::model::CredentialEntry, global: u32) {
        let card = entry.kind == ItemKind::Card;
        if card {
            self.cards.insert(item.to_string());
        }
        let cap = if card {
            0
        } else {
            entry.approval_cap.effective(global)
        };
        self.add(
            item,
            entry.approval_required,
            cap,
            entry.id.clone(),
            (entry.windows, entry.redact.clone()),
        );
    }

    /// One use of `item`; a name used twice keeps the stricter of each.
    fn add(
        &mut self,
        item: &str,
        approval_required: bool,
        cap: u32,
        id: String,
        (windows, redact): (ItemWindows, ItemRedact),
    ) {
        self.windows.entry(item.to_string()).or_insert(windows);
        self.redact.entry(item.to_string()).or_insert(redact);
        *self.approval.entry(item.to_string()).or_insert(false) |= approval_required;
        self.caps
            .entry(item.to_string())
            .and_modify(|c| *c = (*c).min(cap))
            .or_insert(cap);
        self.ids.entry(item.to_string()).or_insert(id);
    }
}

/// The windows of everything a matched request is under: the items it uses
/// (the target's key, the profile's git key and the placeholders), the rule
/// and the profile. The request may run only when all of them allow the time;
/// otherwise it is refused (`outside_window`, with the next time it may run),
/// and an item whose windows cannot be read is refused. `rule` is the matched
/// rule's index (`None` for a `write-file`, which has none). Names only.
pub(super) fn check_windows(
    state: &AppState,
    target: &Target,
    rule: Option<usize>,
    profile: Option<&str>,
    git_key: Option<&str>,
    fields: &Fields,
) -> FerroResult<()> {
    check_windows_of(
        state,
        target,
        rule,
        profile,
        git_key,
        (&fields.windows, &fields.redact),
    )
}

impl Fields {
    /// The redaction rules of everything a matched request is under: every
    /// item it uses and the profile. All of them apply to the output.
    pub(super) fn redact_set(
        &self,
        profile: Option<&crate::ssh::profiles::ExecProfile>,
    ) -> RedactSet {
        RedactSet::union(
            self.redact
                .values()
                .filter_map(ItemRedact::rules)
                .chain(profile.map(|p| p.redact())),
        )
    }
}

/// [`check_windows`] with the windows of the items as the credential map has
/// them **now** (the items the request was checked with, by their ids), for
/// the last look before the request is sent: a change made in the vault since
/// the request was admitted counts. An item that is no longer in the map keeps
/// the windows it was checked with (the fetch refuses it anyway). The rule's
/// and profile's windows are those of the target as it was checked.
pub(super) async fn check_windows_live(
    state: &AppState,
    target: &Target,
    rule: Option<usize>,
    profile: Option<&str>,
    git_key: Option<&str>,
    fields: &Fields,
) -> FerroResult<()> {
    let mut windows = fields.windows.clone();
    let mut redact = fields.redact.clone();
    {
        let creds = state.credentials.read().await;
        for (name, id) in &fields.ids {
            let live = creds
                .get(name)
                .and_then(|entries| entries.iter().find(|e| &e.id == id));
            if let Some(live) = live {
                // Rules changed since the run was set up are not the rules
                // its output is being redacted with: nothing is sent, and
                // the request sent again picks the new ones up.
                if fields.redact.get(name).is_some_and(|r| *r != live.redact) {
                    return Err(FerroError::CredentialChanged(match name {
                        n if *n == target.key => format!("the key of SSH target {}", target.name),
                        n if Some(n.as_str()) == git_key => {
                            format!("the git key of SSH target {}", target.name)
                        }
                        n => n.clone(),
                    }));
                }
                windows.insert(name.clone(), live.windows);
                redact.insert(name.clone(), live.redact.clone());
            }
        }
    }
    check_windows_of(state, target, rule, profile, git_key, (&windows, &redact))
}

fn check_windows_of(
    state: &AppState,
    target: &Target,
    rule: Option<usize>,
    profile: Option<&str>,
    git_key: Option<&str>,
    (item_windows, item_redact): (
        &BTreeMap<String, ItemWindows>,
        &BTreeMap<String, ItemRedact>,
    ),
) -> FerroResult<()> {
    // The keys are named by what they are the key of, never by item.
    let named = |item: &String| {
        if *item == target.key {
            format!("the key of SSH target {}", target.name)
        } else if Some(item.as_str()) == git_key {
            format!(
                "the git key of profile {} of SSH target {}",
                profile.unwrap_or_default(),
                target.name
            )
        } else {
            format!("credential {item}")
        }
    };
    // An item whose redaction rules cannot be used is refused: the output
    // could not be redacted as the operator asked.
    for (item, redact) in item_redact {
        crate::redact::check_item(&named(item), redact)?;
    }
    let mut restrictions = Vec::new();
    for (item, windows) in item_windows {
        restrictions.extend(crate::windows::item_restriction(&named(item), *windows)?);
    }
    if let Some(rule) = rule.and_then(|i| target.rules.get(i).map(|r| (i, r))) {
        restrictions.push(crate::windows::Restriction {
            by: format!("rule {} of SSH target {}", rule.0, target.name),
            windows: rule.1.window_set,
        });
    }
    if let Some((name, profile)) = profile.and_then(|n| target.profiles.get(n).map(|p| (n, p))) {
        restrictions.push(crate::windows::Restriction {
            by: format!("profile {name} of SSH target {}", target.name),
            windows: profile.windows(),
        });
    }
    restrictions.retain(|r| !r.windows.is_empty());
    crate::windows::check(&restrictions, state.config.approval.zone(), Utc::now())
}

/// The error for a key item the vault cannot give, naming the target and
/// never the item.
fn key_error(e: &SshKeyError, shown: &str) -> FerroError {
    match e {
        SshKeyError::NotFound(_) => FerroError::CredentialNotFound(shown.to_string()),
        SshKeyError::Ambiguous(_) => FerroError::AmbiguousCredential(shown.to_string()),
        SshKeyError::Reprompt(_) => FerroError::RepromptRequired(shown.to_string()),
        SshKeyError::RedactInvalid(_) => FerroError::CredentialRedactInvalid(shown.to_string()),
        _ => FerroError::SshFailed(format!(
            "{shown} is not an SSH key Ferrowarden can use: ask the operator to check the item"
        )),
    }
}

/// The error for a key item the vault could not give when it was read (after
/// the map said it could): the cases of [`key_error`], and what the vault
/// itself said (a locked vault, an unreachable one). An approval setting that
/// changed since the request was checked is not a failure of the item: the
/// request is sent again.
pub(super) fn fetch_key_error(e: SshKeyError, shown: &str) -> FerroError {
    match e {
        SshKeyError::Vault(e) => e,
        // The backend's copy is newer than the credential map: the handler
        // refreshes the map, so the request sent again is checked against it.
        SshKeyError::AccessChanged(_) => FerroError::CredentialChanged(shown.to_string()),
        other => key_error(&other, shown),
    }
}

/// The item of placeholder `p` (it has `ferrowarden_approval` or not, and its
/// cap), or the reason it cannot be used (as `check_credentials` of a forward
/// says it). `shown` is how the refusal names it.
fn item_field<'a>(
    credentials: &'a CredentialMap,
    target: &Target,
    p: &Placeholder,
    shown: &str,
) -> FerroResult<&'a crate::vault::model::CredentialEntry> {
    let entry = match credentials.get(&p.item).map(Vec::as_slice) {
        None | Some([]) => return Err(FerroError::UnknownPlaceholder(shown.to_string())),
        Some([one]) => one,
        Some(_) => return Err(FerroError::AmbiguousCredential(shown.to_string())),
    };
    if entry.reprompt {
        return Err(FerroError::RepromptRequired(shown.to_string()));
    }
    if entry.kind == ItemKind::SshKey {
        return Err(FerroError::CredentialHostNotAllowed {
            name: shown.to_string(),
            host: target.host.clone(),
            reason: SSH_KEY_NOT_A_PLACEHOLDER.to_string(),
        });
    }
    Ok(entry)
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

/// The target by name, with the paths write-file has put secrets in on its
/// host ([`Target::written`]) as protected paths besides the operator's. The
/// written paths are read for every lookup, so that a path recorded by a
/// request that has since ended is protected for the very next one. A store
/// that cannot be read refuses the request (500): a list of protected paths
/// that came up empty would hand secrets back.
pub(super) async fn find_target(state: &Arc<AppState>, name: &str) -> FerroResult<Target> {
    let name = name.to_string();
    let target = targets::blocking(&state.ssh_targets, move |s| s.get(&name))
        .await
        .map_err(crate::api::ssh_targets::api_error)?;
    let host = target.host.to_ascii_lowercase();
    let paths = state
        .ssh_written
        .blocking(move |s| s.paths_of(&host))
        .await
        .map_err(|e| FerroError::Internal(format!("the written paths could not be read: {e:?}")))?;
    target
        .with_written(&paths)
        .map_err(|e| FerroError::Internal(format!("a written path is not a protected path: {e}")))
}

/// The event of a request, before its outcome. Never stdin, never
/// environment values, never output.
///
/// `by` is the decisions the request got through the gate on (none if it did
/// not). They are written **before** the approval list is sized, so that the
/// list is cut to what is really left of one UDP datagram: the attribution
/// takes at most half of what is left once the rest of the event is counted
/// (when many grants cover many credentials it lists the first decisions that
/// fit and says how many it left out, `approvals_omitted`), and the approval
/// list gets what remains.
fn event(
    ctx: &RequestContext,
    agent: &AgentKey,
    audit: &Audit,
    by: &[approvals::ApprovedBy],
) -> SecurityEvent {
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
        // The profile's name, a name the operator chose: never its variables
        // or their values.
        if let Some(profile) = &rule.profile {
            event = event.detail_str("profile", profile);
        }
        // The call of the host's compose helper: the operator's words.
        if let Some(call) = &rule.compose {
            event = event
                .detail_str("compose_project", &call.project)
                .detail_str("compose_action", call.action());
        }
        // The name of the root read, as the rule has it. The choices are the
        // agent's words, and are counted in `args` like any argument.
        if let Some(name) = &rule.root_read {
            event = event.detail_str("read_name", name);
        }
    }
    if let Some(result) = &audit.root_read.result {
        event = event.detail_str("read_result", result);
    }
    if let Some(hash) = &audit.root_read.definition {
        event = event.detail_str("read_definition_sha384", hash);
    }
    if let Some(answer) = &audit.compose {
        event = ssh_compose::with_answer(event, answer);
    }
    // The plan the request was bound to: its hash, never its output or path.
    if let Some(hash) = &audit.bind_file_sha384 {
        event = event.detail_str("bind_file_sha384", hash);
    }
    // How many written credentials the output was scrubbed of (numbers only).
    if let Some(n) = audit.written_scrubbed {
        event = event.detail("written_scrubbed", n);
    }
    if let Some(n) = audit.written_skipped.filter(|n| *n > 0) {
        event = event.detail("written_skipped", n);
    }
    // How many redaction rules applied to the output (items and profile): a
    // number, never a rule or what one matched.
    if let Some(n) = audit.redact_rules.filter(|n| *n > 0) {
        event = event.detail("redact_rules", n);
    }
    // The decisions it got through on, within half of what is left.
    if !by.is_empty() {
        let so_far = serde_json::to_string(&event).map_or(usize::MAX, |s| s.len());
        let left = MAX_UDP_DATAGRAM.saturating_sub(so_far.saturating_add(EVENT_RESERVE));
        event = approvals::name_approvals_within(event, by, left / 2);
    }
    // Whether the request is held for a person's approval: the rule is a
    // write, or credentials need approval, each with its reasons
    // (`vault_field`, `key_policy`). Item names and fixed codes only, bounded
    // like the credential list; `approval_omitted` says how many were left
    // out.
    if let Some(decision) = &audit.decision {
        // What is left of one UDP datagram once the rest of the event (the
        // credentials, the attribution just written), the syslog header and
        // the fields still to come (the outcome, the decision's flags,
        // `approval_omitted`) are counted.
        let so_far = serde_json::to_string(&event).map_or(usize::MAX, |s| s.len());
        let budget = MAX_UDP_DATAGRAM.saturating_sub(so_far.saturating_add(EVENT_RESERVE));
        let (needs, omitted) = decision.needs_json(budget);
        event = event
            .detail("approval_required", decision.required())
            .detail("write_rule", decision.write_rule)
            .detail("approval", Value::Array(needs));
        if omitted > 0 {
            event = event.detail("approval_omitted", omitted);
        }
    }
    event
}

/// What a run adds to its event: how it ended and how much moved. Counts and
/// flags only.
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
