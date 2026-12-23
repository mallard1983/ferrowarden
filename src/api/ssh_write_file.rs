//! `POST /v1/ssh/write-file`: write one file on an SSH target, with
//! credentials put into its content (docs/design/ssh-v0.5.0.md, issue #18,
//! part b), and `GET /v1/admin/ssh/install-key`: the public half of the key
//! that signs the tickets.
//!
//! The agent sends a path and a template. Ferrowarden checks them against the
//! target, asks a person, puts the credentials' values into the template and
//! signs a ticket for the result. The ticket and the content go to the host
//! through `ferrowarden-exec` to the root-owned installer
//! ([`crate::ssh::ticket`], `src/install/`): the host checks the ticket
//! against its own configuration, and writes the file as `root:root` 0600 (or
//! `root:<group>` 0640) in place of anything that was there. The run user, and
//! so every command an agent can run, cannot read the file.
//!
//! What it checks, in this order, so that the answer for a request is the
//! first thing wrong with it, and what is wrong never depends on what the
//! vault holds:
//!
//! 1. the agent key (before the body is looked at, like every agent route);
//! 2. the body: strict JSON, no unknown members;
//! 3. the path (absolute, no `.` or `..`, no `*`, no control character) and
//!    the template (at most [`ticket::MAX_CONTENT`] bytes, not empty, its
//!    `{{vault:...}}` placeholders well formed, no `{{session:...}}`);
//! 4. the target exists, and is not disabled; the install key is there
//!    (`ssh_write_unavailable`, 503) and the target's host name fits a ticket;
//! 5. the agent key's policy allows the target's key item and every
//!    credential of the template;
//! 6. the target's `write_paths` allow the path (`ssh_write_not_allowed`,
//!    403): the entry that covers it by whole path components, the longest
//!    one, decides the group;
//! 7. every credential of the template is **bound to this target**: its item's
//!    URIs hold `ssh://<target name>`. A credential not bound to an SSH
//!    target is never written to one: the operator binds what each target may
//!    receive (a `403` with no `code`, as a forward's; the event's reason is
//!    `credential_host_not_allowed`);
//! 8. the credential map holds each item as a forward needs it, and the
//!    target's key is a **write** key (`ssh_write_needs_write_key`, 409);
//! 9. the host has room for one more written path (`ssh_write_limit`, 409);
//! 10. the approval gate, which is **always a one-shot**: a person sees the
//!     path, the group and the template as sent, and approves this one write.
//!     Writing a file is a write whatever the credentials are, and nothing a
//!     person approved before covers another file;
//! 11. what runs: the target, the agent key and the credential map are
//!     checked again, the path is **recorded as written** (before anything is
//!     fetched or sent: from here on every command naming the path is
//!     refused, and a refused, failed or unanswered write leaves it recorded),
//!     the SSH key and the values are fetched, put into the template, and the
//!     ticket is signed and sent.
//!
//! One `ssh_write_file` event is written for every request that got past
//! authentication and had a body to read, refused ones included. It holds the
//! target, the path, the group, the template's size, the mode, the
//! credential names and the outcome; **never the content, a value, or the hash
//! of the content** (a hash of a short secret would let anyone with the log
//! guess it).

use axum::{extract::State, http::HeaderMap, Json};
use chrono::Utc;
use rand::RngExt;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

use crate::api::admin::authenticate_admin;
use crate::api::credentials::authenticate_agent;
use crate::api::ssh_exec::{approval_fields, fetch_key_error, find_target, list_credential};
use crate::api::strict_json::StrictJson;
use crate::approvals::{self, GateResult, GateTrace};
use crate::error::{FerroError, FerroResult};
use crate::events::schema::MAX_FIELD_CHARS;
use crate::events::sinks::{EVENT_RESERVE, MAX_UDP_DATAGRAM};
use crate::events::{emit_rejected, truncate, Action, SecurityEvent};
use crate::journal::Effect;
use crate::middleware::request_context::RequestContext;
use crate::proxy::placeholder::{self, Collected, Placeholder};
use crate::proxy::substitute::{fetch_credentials, ResolvedValues};
use crate::ssh::approval::{self, Decision, FileFingerprintOf};
use crate::ssh::exec::{
    run_budget, run_guarded, secrets_of, substitute_stdin, ExecError, ExecOutcome, ExecRequest,
    InstallRun, Options,
};
use crate::ssh::frame::{ExitStatus, Install};
use crate::ssh::rules::Kind;
use crate::ssh::targets::{name_for_event, Target};
use crate::ssh::ticket::{self, Ticket};
use crate::ssh::written::{WrittenError, WrittenRecord};
use crate::state::{AgentKey, AppState};
use crate::vault::ssh_key::{ssh_key, KeyClass};

const ENDPOINT: &str = "/v1/ssh/write-file";
const KEY_ENDPOINT: &str = "/v1/admin/ssh/install-key";

/// How long the run may take: above the installer's own 120 seconds, and the
/// 125 the wrapper waits for it to end, so that the answer comes from the
/// host and not from this limit.
const RUN_TIMEOUT: Duration = Duration::from_secs(150);
/// How long a ticket is valid, from the moment it is made. The host refuses
/// one that is not yet valid or is past its end, and one already used.
const TICKET_SECS: u64 = 300;

/// The reason codes the installer can print: its own (`src/install/mod.rs`,
/// `reason`) and the ticket's (`TicketError::reason`). A refusal is passed on
/// with its code only when it is one of these; any other text is `unknown`.
/// A test keeps this list and the installer's together.
pub(crate) const INSTALLER_REASONS: [&str; 23] = [
    "usage",
    "not_root",
    "host_not_prepared",
    "bad_input",
    "content_size",
    "wrong_target",
    "content_mismatch",
    "path_not_allowed",
    "group_refused",
    "lock_busy",
    "ticket_spent",
    "path_in_container_mount",
    "mounts_unknown",
    "no_parent",
    "parent_unsafe",
    "destination_unsafe",
    "ticket_expired",
    "write_failed",
    "write_unsynced",
    "internal",
    "bad_ticket",
    "bad_signature",
    "ticket_not_yet_valid",
];

/// The request.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WritePayload {
    /// The name of an SSH target.
    pub target: String,
    /// Where the file goes: an absolute path, under one of the target's
    /// `write_paths`.
    pub path: String,
    /// The file's content. May hold `{{vault:NAME}}` placeholders, which are
    /// replaced just before it is sent.
    pub content: String,
}

/// The answer to a write that the host confirmed.
#[derive(Debug, Serialize)]
pub struct WriteResponse {
    pub written: bool,
    pub path: String,
    /// The size of the file written, in bytes.
    pub bytes: u64,
}

/// What the event of a request says, filled in as the request is checked.
#[derive(Default)]
struct Audit {
    /// The target as sent (written out through [`name_for_event`]).
    target: String,
    /// Set once the path passed its checks.
    path: Option<String>,
    group: Option<String>,
    template_bytes: Option<usize>,
    /// The target's key item, then those of the template: names only.
    credentials: Vec<String>,
    decision: Option<Decision>,
    target_version: Option<String>,
    gate: GateTrace,
    shape: Option<&'static str>,
    /// The installer's reason for a refusal.
    reason: Option<String>,
    /// The journal's record of the write, once its intent was written: the
    /// request's end writes its outcome.
    op: Option<crate::journal::Op>,
}

/// What a write that was confirmed is.
struct Done {
    bytes: u64,
    outcome: ExecOutcome,
}

/// POST /v1/ssh/write-file
///
/// See the module comment.
pub async fn write_file(
    State(state): State<Arc<AppState>>,
    ctx: RequestContext,
    headers: HeaderMap,
    body: Result<StrictJson<WritePayload>, FerroError>,
) -> FerroResult<Json<WriteResponse>> {
    let agent = authenticate_agent(&state, &ctx, &headers, ENDPOINT).await?;
    let payload = match body {
        Ok(StrictJson(payload)) => payload,
        Err(e) => {
            emit_rejected(&state.events, &ctx, Some(&agent), ENDPOINT, &e);
            return Err(e);
        }
    };
    // The request is run, and its event written, by a task of its own that
    // this handler waits for. A client that goes away drops this future, and a
    // dropped future stops where it is: after the approval and before the
    // host's answer that would leave a file on the host (and its path
    // recorded) with no event. The task runs to its end whatever the client
    // does.
    let (task_state, task_ctx) = (state.clone(), ctx.clone());
    // A plain spawn on purpose: the task does not see the client going away
    // (middleware::run_to_end::client_gone), so a write held for its
    // approval is run once approved, whoever is still listening. Every write
    // is approved one at a time, for exactly this file (#18).
    let task = tokio::spawn(async move { handle(&task_state, &task_ctx, &agent, payload).await });
    match task.await {
        Ok(result) => result,
        Err(_) => Err(FerroError::Internal(
            "the write-file task ended abnormally".to_string(),
        )),
    }
}

/// The request, its answer and its event.
async fn handle(
    state: &Arc<AppState>,
    ctx: &RequestContext,
    agent: &AgentKey,
    payload: WritePayload,
) -> FerroResult<Json<WriteResponse>> {
    let mut audit = Audit {
        target: payload.target.clone(),
        ..Audit::default()
    };
    let path = payload.path.clone();
    let result = admit(state, agent, ctx, payload, &mut audit).await;
    // As for `ssh/exec`: an item whose approval setting changed is refreshed
    // so that the request sent again is checked against the vault as it is.
    if let Err(FerroError::CredentialChanged(_)) = &result {
        let state = state.clone();
        tokio::spawn(async move {
            let _ = crate::vault::refresh::refresh_credentials(&state).await;
        });
    }
    let result_of_gate = match &result {
        Ok(_) => audit.gate.passed.map(GateResult::as_str),
        Err(e) => approvals::refusal_result(e).or(audit.gate.passed.map(GateResult::as_str)),
    };
    let mut event = event(ctx, agent, &audit, &audit.gate.by);
    if let Some(result) = result_of_gate {
        event = event.detail("approval_result", result);
    }
    if let Some(shape) = audit.shape {
        event = event.detail("approval_shape", shape);
    }
    match result {
        Ok(done) => {
            let event = event
                .detail("size", done.bytes)
                .detail("ssh_kex", done.outcome.negotiated.kex)
                .detail("ssh_post_quantum", done.outcome.negotiated.post_quantum())
                .status(200);
            state.journal.finish(audit.op.take(), &event).await;
            state.events.emit(event);
            Ok(Json(WriteResponse {
                written: true,
                path,
                bytes: done.bytes,
            }))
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

/// Every check of a request, in order, and then the write.
async fn admit(
    state: &Arc<AppState>,
    agent: &AgentKey,
    ctx: &RequestContext,
    payload: WritePayload,
    audit: &mut Audit,
) -> FerroResult<Done> {
    // The template is the agent's text and may hold a secret it pasted: it is
    // held in a buffer that is wiped, and nothing of it is logged.
    let template = Zeroizing::new(payload.content);
    check_path(&payload.path)?;
    audit.path = Some(payload.path.clone());
    check_template(&template)?;
    audit.template_bytes = Some(template.len());
    let template_sha384 = crate::digest::sha384_hex(template.as_bytes());
    let placeholders = template_placeholders(&template)?;

    let target = find_target(state, &payload.target).await?;
    if target.disabled.is_some() {
        return Err(FerroError::SshTargetDisabled);
    }
    audit.target_version = Some(target.version());
    let Some(install_key) = state.install_key() else {
        return Err(FerroError::SshWriteUnavailable(
            "Ferrowarden has no install key".to_string(),
        ));
    };
    // A path is protected only as long as its record lasts: with the store
    // in memory a restart would forget it, so nothing is written.
    if !state.ssh_written.is_durable() {
        return Err(FerroError::SshWriteUnavailable(
            "the list of written paths is kept in memory only: set keys_file or ssh.written_file"
                .to_string(),
        ));
    }
    if target.host.len() > ticket::MAX_HOST {
        return Err(FerroError::SshWriteUnavailable(format!(
            "the host name of SSH target {} is too long for an install ticket",
            target.name
        )));
    }

    // The key's policy, as for exec: the target's key item, then every
    // credential of the template.
    audit.credentials.push(target.key.clone());
    let mut named: Vec<(String, String)> = vec![(target.key.clone(), target.key.clone())];
    if !agent.policy.allows_credential(&target.key) {
        return Err(FerroError::CredentialOutOfScope(format!(
            "the key of SSH target {}",
            target.name
        )));
    }
    let mut recorded: std::collections::HashSet<String> =
        std::collections::HashSet::from([target.key.clone()]);
    for p in &placeholders {
        list_credential(
            &mut audit.credentials,
            &mut named,
            &mut recorded,
            &target.key,
            p,
        );
        if !agent.policy.allows_credential(&p.item) {
            return Err(FerroError::CredentialOutOfScope(p.label()));
        }
    }

    // The target's `write_paths` decide where, and with which group.
    let Some(entry) = target.write_entry_for(&payload.path) else {
        return Err(FerroError::SshWriteNotAllowed(target.name.clone()));
    };
    let group = entry.group.clone();
    audit.group.clone_from(&group);

    // Only credentials the operator bound to this target may be written to
    // it: checked in the same read of the credential map as the plan.
    let fields = approval_fields(state, &target, &placeholders, None, &[], None).await?;
    if fields.key_class != Some(KeyClass::Write) {
        return Err(FerroError::SshWriteNeedsWriteKey(target.name.clone()));
    }

    // Time windows of the target's key and of every credential of the
    // template: outside one the request is refused before anybody is asked.
    crate::api::ssh_exec::check_windows(state, &target, None, None, None, &fields)?;

    // Room for one more path on the host, before anybody is asked.
    let (host, path) = (target.host.to_ascii_lowercase(), payload.path.clone());
    let labels: Vec<String> = placeholders.iter().map(Placeholder::label).collect();
    state
        .ssh_written
        .blocking(move |s| s.check_room(&host, &path, &labels))
        .await
        .map_err(|e| written_error(&e, &target))?;

    // The decision: a write, so always held, always a one-shot.
    let decision = approval::decide(Kind::Write, &agent.policy, &fields.approval, &fields.cards);
    audit.decision = Some(decision.clone());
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
    let labels: Vec<String> = audit.credentials.iter().skip(1).cloned().collect();
    let detail =
        approval::file_detail(&target, &payload.path, group.as_deref(), &template, &labels);
    let fingerprint = approval::file_fingerprint(&FileFingerprintOf {
        key: &agent.id,
        target: &target.name,
        target_version: &target.version(),
        path: &payload.path,
        group: group.as_deref(),
        template_sha384: &template_sha384,
        credentials: &audit.credentials,
        items: &fields.ids,
    })?;
    audit.shape = Some("one_shot");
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
    let approval_id = passed
        .by
        .first()
        .map(|b| b.approval_id.clone())
        .ok_or_else(|| {
            FerroError::Internal("a one-shot approval names its decision".to_string())
        })?;
    audit.gate.passed = Some(passed.result);
    audit.gate.by = passed.by;

    // The write is attempted from here: the intent, before the checks below,
    // before the path is recorded and before anything is fetched or sent. A
    // file on a host is access, so with no journal to say so it is not
    // written.
    let intent = event(ctx, agent, audit, &audit.gate.by);
    audit.op = Some(state.journal.intent(Effect::Widens, &intent).await?);

    // What a person approved is what runs: nothing about the request is
    // trusted from before the wait.
    let current = match find_target(state, &payload.target).await {
        Err(FerroError::SshTargetNotFound) => return Err(FerroError::SshTargetChanged),
        other => other?,
    };
    if current.version() != target.version() {
        return Err(FerroError::SshTargetChanged);
    }
    let approved_version = target.version();
    match state.live_key(&agent.id).await {
        None => return Err(FerroError::Unauthorized),
        Some(live) if live.policy != agent.policy => return Err(FerroError::AgentKeyChanged),
        Some(_) => {}
    }
    let now = approval_fields(state, &target, &placeholders, None, &[], None).await?;
    if !now.same_credentials(&fields) {
        return Err(FerroError::InvalidRequest(
            "a credential changed while the request was checked: send it again".to_string(),
        ));
    }
    let fields = now;
    // The windows again after the wait, before anything is fetched or sent.
    crate::api::ssh_exec::check_windows(state, &target, None, None, None, &fields)?;

    // Written down before anything is fetched or sent: from here on the path
    // is protected, whatever the write then does. A request that cannot be
    // recorded does not go on.
    let record = WrittenRecord {
        path: payload.path.clone(),
        target: target.name.clone(),
        credentials: placeholders.iter().map(Placeholder::label).collect(),
        at: Utc::now(),
    };
    let host = target.host.to_ascii_lowercase();
    state
        .ssh_written
        .blocking(move |s| s.record(&host, &record))
        .await
        .map_err(|e| written_error(&e, &target))?;
    // The target as the next lookup sees it, with the new path protected:
    // still the version that was approved, or nothing is sent.
    let target = match find_target(state, &payload.target).await {
        Err(FerroError::SshTargetNotFound) => return Err(FerroError::SshTargetChanged),
        other => other?,
    };
    if target.version() != approved_version {
        return Err(FerroError::SshTargetChanged);
    }

    let key_label = format!("the key of SSH target {}", target.name);
    let key = ssh_key(&*state.vault, &fields.keys, &target.key)
        .await
        .map_err(|e| fetch_key_error(e, &key_label))?;
    let mut values = ResolvedValues::new();
    if let Some(plan) = &fields.stdin_plan {
        values.extend(fetch_credentials(plan, &*state.vault).await?);
    }
    let mut budget = run_budget();
    let (content, scrub) = substitute_stdin(&template, &values, &mut budget)?;
    drop(values);
    drop(template);
    if content.is_empty() {
        return Err(FerroError::InvalidRequest(
            "the file would be empty once the credentials were put in".to_string(),
        ));
    }
    if content.len() as u64 > ticket::MAX_CONTENT {
        return Err(FerroError::InvalidRequest(format!(
            "the file is more than {} bytes once the credentials were put in",
            ticket::MAX_CONTENT
        )));
    }

    let size = content.len() as u64;
    let now_unix = u64::try_from(Utc::now().timestamp()).unwrap_or(0);
    let signed = Ticket {
        target: target.host.clone(),
        port: target.port,
        path: payload.path.clone(),
        group: group.clone(),
        sha384: crate::digest::sha384(&content),
        size,
        ticket_id: rand::rng().random(),
        not_before: now_unix,
        expires: now_unix + TICKET_SECS,
        approval_id,
    }
    .encode_signed(install_key.pair());

    let request = ExecRequest {
        argv: Vec::new(),
        cwd: None,
        env: Vec::new(),
        stdin: Zeroizing::new(Vec::new()),
        reads: Vec::new(),
        prepare: Vec::new(),
        bind_file: None,
        makes_bind_file: None,
        git_key: None,
        install: Some(InstallRun {
            path: payload.path.clone(),
            install: Install {
                ticket: signed,
                content,
            },
        }),
        compose: None,
        root_read: None,
    };
    let options = Options::new(
        state.config.crypto.ssh(),
        RUN_TIMEOUT,
        state.config.max_response_bytes,
    );
    // The last look at the time, after every wait and fetch and immediately
    // before the ticket is sent.
    crate::api::ssh_exec::check_windows(state, &target, None, None, None, &fields)?;
    // And again after the connection and the wrapper's acknowledgement, just
    // before the ticket goes out; a refusal there sends nothing.
    let result = run_guarded(
        &target,
        &key,
        request,
        &secrets_of(&scrub),
        &options,
        &|| {
            Box::pin(crate::api::ssh_exec::check_windows_live(
                state, &target, None, None, None, &fields,
            ))
        },
    )
    .await;
    let outcome = answer(result, &target, audit)?;
    Ok(Done {
        bytes: size,
        outcome,
    })
}

/// What the run said, as an answer. The host's refusals and an answer that
/// does not come are told apart: a refusal means nothing was written, and no
/// answer means it is not known.
fn answer(
    result: Result<ExecOutcome, ExecError>,
    target: &Target,
    audit: &mut Audit,
) -> FerroResult<ExecOutcome> {
    let unknown =
        |why: &str| FerroError::SshWriteUnknown(format!("{why}, SSH target {}", target.name));
    match result {
        Ok(o) if o.exit == Some(ExitStatus::Code(0)) && !o.timed_out => Ok(o),
        Ok(_) => Err(unknown("the host did not confirm the write")),
        Err(ExecError::Refused { reason, message }) if reason == "install_refused" => {
            let token = if INSTALLER_REASONS.contains(&message.as_str()) {
                message
            } else {
                "unknown".to_string()
            };
            audit.reason = Some(token.clone());
            if token == "write_unsynced" {
                return Err(unknown("the installer could not sync the file"));
            }
            Err(FerroError::SshWriteRefused(token))
        }
        Err(ExecError::Refused { reason, .. }) if reason == "install_unavailable" => {
            audit.reason = Some("install_unavailable".to_string());
            // The installer may have replaced the file and died before its
            // answer line: this is not "nothing happened", and the path
            // stays recorded.
            Err(unknown(
                "the installer is missing, sudo refused it, or it ended without an answer, so the file may have been written",
            ))
        }
        Err(ExecError::Timeout { .. }) => Err(unknown("the write timed out")),
        Err(ExecError::Channel(_)) => Err(unknown("the connection was lost")),
        Err(ExecError::Protocol(_)) => Err(unknown("the answer of the host was not valid")),
        Err(other) => Err(FerroError::from(other)),
    }
}

/// The path of the file: absolute, with no `.` or `..` component, no `*` and
/// no control character, and one a protected-path pattern can say as it is
/// (so that after the write every command that names it is refused). Its
/// name may not start with `.fwinst-`, the name of the installer's temporary
/// files, which a later install removes when it finds one left behind (the
/// installer refuses such a destination too).
fn check_path(path: &str) -> FerroResult<()> {
    let refuse = || {
        Err(FerroError::InvalidRequest(
            "path must be an absolute path with no empty, '.' or '..' component, no '*' and no control character, and not '/', and its name may not start with '.fwinst-'"
                .to_string(),
        ))
    };
    if !ticket::valid_path(path) || path.contains('*') || path.chars().any(char::is_control) {
        return refuse();
    }
    if path
        .rsplit('/')
        .next()
        .is_some_and(|name| name.starts_with(".fwinst-"))
    {
        return refuse();
    }
    if crate::ssh::targets::check_literal_path(path).is_err() {
        return refuse();
    }
    Ok(())
}

/// The template's size: not empty, and at most what a ticket covers.
fn check_template(template: &str) -> FerroResult<()> {
    if template.is_empty() {
        return Err(FerroError::InvalidRequest(
            "content must not be empty".to_string(),
        ));
    }
    if template.len() as u64 > ticket::MAX_CONTENT {
        return Err(FerroError::InvalidRequest(format!(
            "content holds more than {} bytes",
            ticket::MAX_CONTENT
        )));
    }
    Ok(())
}

/// The vault placeholders of the template, checked for form. A
/// `{{session:...}}` is refused: sessions belong to HTTP origins.
pub(super) fn template_placeholders(template: &str) -> FerroResult<BTreeSet<Placeholder>> {
    let mut used = Collected::default();
    placeholder::collect(template, &mut used)?;
    if !used.sessions.is_empty() {
        return Err(FerroError::InvalidRequest(
            "{{session:...}} placeholders are for HTTP forwards; content takes {{vault:...}} placeholders only"
                .to_string(),
        ));
    }
    Ok(used.vault)
}

/// Whether `uris` hold `ssh://<name>` (the name compared without regard to
/// case, a trailing `/` ignored).
pub(super) fn bound_to(uris: &[String], name: &str) -> bool {
    let want = format!("ssh://{name}").to_ascii_lowercase();
    uris.iter()
        .any(|u| u.trim().trim_end_matches('/').to_ascii_lowercase() == want)
}

/// The refusal for a store that said no.
fn written_error(e: &WrittenError, target: &Target) -> FerroError {
    match e {
        WrittenError::Full => FerroError::SshWriteLimit(format!(
            "The host of SSH target {} has as many written paths as it may ({})",
            target.name,
            crate::ssh::written::MAX_WRITTEN_PER_HOST
        )),
        WrittenError::TooManyCredentials => FerroError::SshWriteLimit(format!(
            "The path would be recorded with more than {} credentials on the host of SSH target {}: every one is kept, to be scrubbed from later output",
            crate::ssh::written::MAX_CREDENTIALS,
            target.name
        )),
        WrittenError::StoreFull => FerroError::SshWriteLimit(
            "Ferrowarden has as many written paths, over all hosts, as it may".to_string(),
        ),
        WrittenError::Unavailable(_) => {
            FerroError::SshWriteUnavailable("the list of written paths cannot be used".to_string())
        }
    }
}

/// The event of a request, before its outcome. Never the content, a value or
/// the hash of the content.
fn event(
    ctx: &RequestContext,
    agent: &AgentKey,
    audit: &Audit,
    by: &[approvals::ApprovedBy],
) -> SecurityEvent {
    let mut event = SecurityEvent::new(Action::SshWriteFile)
        .request(ctx)
        .key(agent)
        .credentials(&audit.credentials)
        .duration(ctx.started.elapsed())
        .detail_str("target", name_for_event(&audit.target));
    if let Some(version) = &audit.target_version {
        event = event.detail_str("target_version", version);
    }
    if let Some(path) = &audit.path {
        event = event.detail_str("path", &truncate(path, MAX_FIELD_CHARS));
        event = event.detail_str("mode", approval::file_mode(audit.group.as_deref()));
        if let Some(group) = &audit.group {
            event = event.detail_str("group", group);
        }
    }
    if let Some(bytes) = audit.template_bytes {
        event = event.detail("template_bytes", bytes);
    }
    if let Some(reason) = &audit.reason {
        event = event.detail_str("installer_reason", reason);
    }
    if !by.is_empty() {
        let so_far = serde_json::to_string(&event).map_or(usize::MAX, |s| s.len());
        let left = MAX_UDP_DATAGRAM.saturating_sub(so_far.saturating_add(EVENT_RESERVE));
        event = approvals::name_approvals_within(event, by, left / 2);
    }
    if let Some(decision) = &audit.decision {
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

/// GET /v1/admin/ssh/install-key
///
/// The public half of the key that signs install tickets, for the operator to
/// put in `/etc/ferrowarden-exec/install.pub` on each host: the 2592 raw bytes
/// of the ML-DSA-87 key in base64, and the SHA-256 of those bytes in hex.
/// Admin auth required. Never the private half.
pub async fn install_key(
    State(state): State<Arc<AppState>>,
    ctx: RequestContext,
    headers: HeaderMap,
) -> FerroResult<Json<Value>> {
    authenticate_admin(&state, &ctx, &headers, KEY_ENDPOINT)?;
    let key = state.install_key().ok_or_else(|| {
        FerroError::SshWriteUnavailable(
            "no install key: set keys_file or ssh.install_key_file".to_string(),
        )
    })?;
    Ok(Json(json!({
        "algorithm": "ML-DSA-87",
        "public_key": key.public_base64(),
        "sha256": key.public_sha256_hex(),
    })))
}

#[cfg(test)]
mod tests;
