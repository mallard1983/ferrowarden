use axum::{extract::State, http::HeaderMap, Json};
use chrono::Utc;
use reqwest::Url;
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

use crate::api::credentials::authenticate_agent;
use crate::api::strict_json::StrictJson;
use crate::approvals::{self, ApprovalNeed, CardDetail, GateResult, GateTrace};
use crate::error::{FerroError, FerroResult};
use crate::events::{emit_rejected, Action, SecurityEvent};
use crate::middleware::request_context::RequestContext;
use crate::policy::KeyPolicy;
use crate::proxy::forward::{ProxyRequest, ProxyResponse, ZeroizingHeaders};
use crate::proxy::placeholder::{self, Collected, Placeholder};
use crate::proxy::scrub::{cards, ScrubSet, Secret};
use crate::proxy::substitute::HostRules as SessionHostRules;
use crate::proxy::{
    check_credentials, fetch_credentials, render_response_bounded, send_request, substitute_json,
    substitute_str, zeroize_json, Budget, CredentialPlan, ForwardLimits, HostRules,
    FORWARD_SUBSTITUTED_MAX,
};
use crate::redact::RedactSet;
use crate::sessions::{self, Capture, CaptureSpec, Inherited, Origin, Owner, SessionSource};
use crate::state::{AgentKey, AppState};
use crate::vault::refresh::reunlock_if_possible;
use crate::vault::Vault;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForwardPayload {
    pub request: ProxyRequest,
    /// Values to keep inside Ferrowarden instead of showing them to the agent
    /// (docs/sessions.md). May be left out; `null` and `[]` are errors.
    #[serde(default, deserialize_with = "crate::policy::some_not_null")]
    pub capture: Option<Vec<CaptureSpec>>,
}

/// POST /v1/forward
///
/// The agent sends a fully-formed API request with {{vault:name}} placeholders.
/// Ferrowarden checks the target against the outbound policy and each
/// credential's host binding, substitutes real credentials, forwards to the
/// target, scrubs the response, and returns it. The agent never sees
/// credential values.
///
/// With `capture`, values of the response (a login token) are kept in
/// Ferrowarden under a name, hidden from the agent, and later requests use
/// them as `{{session:name}}`.
///
/// A credential that needs a human's approval (its vault item says so, or the
/// key's policy does) is not fetched, and nothing is sent, until a human has
/// decided: the request is held for up to `approval.wait_secs`, then answered
/// `approval_pending` for the agent to retry (docs/approvals.md).
///
/// A request that uses a **payment card** (only when `vault.allow_cards` is
/// on) needs a human's approval of that exact request every single time: see
/// [`approvals::gate_card_use`]. No grant covers it and none is made.
pub async fn forward(
    State(state): State<Arc<AppState>>,
    ctx: RequestContext,
    headers: HeaderMap,
    body: Result<StrictJson<ForwardPayload>, FerroError>,
) -> FerroResult<Json<ProxyResponse>> {
    const ENDPOINT: &str = "/v1/forward";
    // Authenticate the agent first — before looking at the body (so a caller
    // without a valid key learns nothing from parse errors), touching the
    // vault or making any outbound connections.
    let agent = authenticate_agent(&state, &ctx, &headers, ENDPOINT).await?;
    let payload = match body {
        Ok(StrictJson(payload)) => payload,
        Err(e) => {
            emit_rejected(&state.events, &ctx, Some(&agent), ENDPOINT, &e);
            return Err(e);
        }
    };
    let req = payload.request;

    // Parse every placeholder (URL, header values, body) and every `capture`
    // entry before anything else. A malformed one is rejected here rather than
    // forwarded literally, and nothing has been sent.
    let agent_token = headers.get("x-agent-key").and_then(|v| v.to_str().ok());
    let (checked, captures, used) =
        match check_request(&state, &req, payload.capture.as_deref(), agent_token) {
            Ok((captures, used)) => (Ok(()), captures, used),
            Err(e) => (Err(e), Vec::new(), Collected::default()),
        };
    // Audit labels: the canonical placeholder text, e.g. `grafana_token` or
    // `'Proxmox (prod)':username` — never values. Sessions are listed apart.
    let placeholder_names: Vec<String> = used.vault.iter().map(Placeholder::label).collect();
    let session_names: Vec<String> = used.sessions.iter().cloned().collect();

    // The key's policy is enforced here, before run_forward: so before any
    // vault access, target check or DNS lookup. The checks see only the
    // method and the placeholder names the agent sent, never the vault, which
    // is what keeps an out-of-scope name from revealing whether it exists.
    // Session names are not credential names and are not matched against the
    // credential patterns: a session can only ever be sent back to the origin
    // it came from, and the method policy applies as it does to any request.
    // What the approval gate did, if it ran: set by `run_forward` when the
    // request got through it; a refusal is read from the error.
    let mut gate = GateTrace::default();
    let mut result = match checked.and_then(|()| {
        agent
            .policy
            .check_request(&req.normalized_method(), &used.vault)
    }) {
        Ok(()) => {
            run_forward(
                &state,
                &agent,
                &ctx,
                &req,
                &used,
                (&captures, payload.capture.as_deref()),
                &mut gate,
            )
            .await
        }
        Err(e) => Err(e),
    };

    // A value was refused because the store's binding or approval setting no
    // longer matches what the request was checked against: refresh the cache
    // now, so that the next request is checked against the store as it is.
    if let Err(FerroError::CredentialChanged(_)) = &result {
        let state = state.clone();
        tokio::spawn(async move {
            let _ = crate::vault::refresh::refresh_credentials(&state).await;
        });
    }

    if matches!(&result, Err(FerroError::VaultLocked)) && !gate.vault_changed {
        // The vault is locked (the account's key changed, or it was locked
        // behind our back). Reflect that so
        // /v1/admin/status is honest, and in file mode unlock it again now and
        // retry once rather than failing until the next refresh. The retry
        // cannot duplicate an outbound call: VaultLocked only ever occurs
        // before anything is sent to the target.
        // A backend that knows why it locked (a KV token that expired or was
        // revoked) says so; the generic cause is the request's.
        let cause = match state.vault.lock_cause() {
            "vault_locked" => "forward_vault_locked",
            specific => specific,
        };
        state.set_locked(cause).await;
        if reunlock_if_possible(&state).await {
            gate = GateTrace::default();
            // The unlock took time: the key may have been revoked or its
            // policy changed meanwhile. The retry acts as the key is now.
            result = match state.live_key(&agent.id).await {
                None => Err(FerroError::Unauthorized),
                Some(live) => match live
                    .policy
                    .check_request(&req.normalized_method(), &used.vault)
                {
                    Err(e) => Err(e),
                    Ok(()) => {
                        run_forward(
                            &state,
                            &live,
                            &ctx,
                            &req,
                            &used,
                            (&captures, payload.capture.as_deref()),
                            &mut gate,
                        )
                        .await
                    }
                },
            };
        }
    }

    // One event per capture entry, and one for the use of sessions: names and
    // outcomes, never values.
    if let Ok(resp) = &result {
        for r in resp.captures.iter().flatten() {
            let event = sessions::capture_event(r, &gate.capture_items)
                .request(&ctx)
                .key(&agent)
                .url(&req.url);
            // A session was stored: journaled. A failed capture stored
            // nothing, and the forward it was part of has its own record.
            if r.status == sessions::CaptureStatus::Captured {
                state.emit_noted(event);
            } else {
                state.events.emit(event);
            }
        }
    }
    if !session_names.is_empty() {
        let event = SecurityEvent::new(Action::SessionUse)
            .request(&ctx)
            .key(&agent)
            .url(&req.url)
            .sessions(&session_names);
        // The items the sessions inherit approval from (names, never values).
        let event = if gate.session_items.is_empty() {
            event
        } else {
            event.detail("source_items", gate.session_items.clone())
        };
        match &result {
            Ok(_) => state.events.emit(event),
            // The session was refused: say which way. Other failures say
            // nothing about the session, so they leave no `session_use`.
            Err(e @ (FerroError::UnknownSession(_) | FerroError::SessionHostNotAllowed { .. })) => {
                state.events.emit(event.failed_with(e));
            }
            Err(_) => {}
        }
    }

    // One event per forward, whatever happened. `url` is the agent's URL
    // before substitution, so it holds placeholders, never values.
    let event = SecurityEvent::new(Action::Forward)
        .request(&ctx)
        .key(&agent)
        .method(&req.method)
        .url(&req.url)
        .credentials(&placeholder_names)
        .sessions(&session_names)
        .items(used.vault.iter().map(|p| p.item.as_str()))
        .duration(ctx.started.elapsed());
    // Whether the approval gate ran, and how it ended. A request that got
    // through the gate and failed later (the target could not be reached)
    // still records how it got through.
    let approval = match &result {
        Ok(_) => gate.passed.map(GateResult::as_str),
        Err(e) => approvals::refusal_result(e).or(gate.passed.map(GateResult::as_str)),
    };
    let event = match approval {
        Some(result) => event.detail("approval", result),
        None => event,
    };
    // A request that got through the gate names the human decisions it got
    // through on (never a code or a link token: the store holds none).
    let event = if gate.passed.is_some() {
        approvals::name_approvals(event, &gate.by)
    } else {
        event
    };
    // A card was used: the gate was a card's, whatever its outcome.
    let event = if gate.card {
        event.detail("card_use", true)
    } else {
        event
    };
    // How many redaction rules applied to the answer: a number only.
    let event = if gate.redact_rules > 0 {
        event.detail("redact_rules", gate.redact_rules)
    } else {
        event
    };
    let event = match &result {
        Ok(resp) => event
            .response_bytes(resp.upstream_bytes)
            .status(resp.status)
            .tls(resp.tls),
        Err(e) => event.failed_with(e).status(e.status_code().as_u16()),
    };
    // A credential went out: its use is in the audit journal before the
    // answer. The journal never refuses a forward.
    if gate.credential_sent {
        state.journal.note_forward(&event).await;
    }
    state.events.emit(event);

    result.map(Json)
}

/// Everything about the body that can be checked on its own: the method and
/// headers, the `capture` entries, every placeholder (and that sessions are
/// switched on when they are used).
fn check_request(
    state: &AppState,
    req: &ProxyRequest,
    capture: Option<&[CaptureSpec]>,
    agent_token: Option<&str>,
) -> FerroResult<(Vec<Capture>, Collected)> {
    req.validate()?;
    // The host is the URL's, never a header's.
    req.check_no_routing_headers()?;
    // No header of the forwarded request may be, or carry, a Ferrowarden
    // credential: the calling key's token or the admin key.
    let mut own = vec![state.config.admin_key.as_str()];
    own.extend(agent_token);
    req.check_no_ferrowarden_credentials(&own)?;
    let captures = sessions::parse_captures(capture, &state.config.sessions)?;
    let used = collect_placeholders(req)?;
    sessions::check_enabled(&state.config.sessions, &used.sessions)?;
    Ok((captures, used))
}

/// About how long the JSON text of `value` is: the length of its strings and
/// object names, plus a little for each. Only a size guess for a buffer.
fn json_size_hint(value: &Value) -> usize {
    match value {
        Value::String(s) => s.len() + 2,
        Value::Array(items) => items.iter().map(|v| json_size_hint(v) + 1).sum::<usize>() + 2,
        Value::Object(map) => {
            map.iter()
                .map(|(k, v)| k.len() + 4 + json_size_hint(v))
                .sum::<usize>()
                + 2
        }
        _ => 24,
    }
}

/// Every distinct placeholder in the request's URL, header values and body.
pub(crate) fn collect_placeholders(req: &ProxyRequest) -> FerroResult<Collected> {
    let mut out = Collected::default();
    placeholder::collect(&req.url, &mut out)?;
    for v in req.headers.values() {
        placeholder::collect(v, &mut out)?;
    }
    if let Some(body) = &req.body {
        placeholder::collect_json(body, &mut out)?;
    }
    Ok(out)
}

/// Everything `/v1/forward` checks without touching the vault or the network
/// beyond the policy's own IP-literal test: the vault state, the target URL
/// against the outbound policy, and every placeholder against the cached item
/// metadata. Returns the parsed target and the plan of what to fetch.
///
/// With `preview` set, a locked vault is tolerated when a credential cache
/// exists (the policy preview answers from the cache); a real forward needs
/// the vault unlocked.
async fn prepare(
    state: &Arc<AppState>,
    req: &ProxyRequest,
    names: &BTreeSet<Placeholder>,
    preview: bool,
) -> FerroResult<(Url, CredentialPlan)> {
    if state.is_locked().await && !(preview && !state.credentials.read().await.is_empty()) {
        return Err(FerroError::VaultLocked);
    }

    // A tab or line break is dropped by the parser wherever it stands, so the
    // text around it joins up in ways the approver and the shape check could
    // not follow. No URL needs one: it is refused before anything else.
    if req.url.contains(['\t', '\n', '\r']) {
        return Err(FerroError::InvalidTargetUrl(
            "the URL may not contain a tab or a line break".to_string(),
        ));
    }
    // Parse the URL *before* substitution. Placeholders are not valid in a
    // host, so this also pins the scheme/host/port the credentials are bound to.
    let target = Url::parse(&req.url)
        .map_err(|_| FerroError::InvalidTargetUrl("URL could not be parsed (placeholders are only allowed in the path, query, or user info)".to_string()))?;
    state.target_policy.check_url(&target).await?;

    // Validate every placeholder (item exists and is unambiguous, no re-prompt,
    // selected value/field exists, bound to this host) before fetching any value.
    let plan = {
        let credentials = state.credentials.read().await;
        check_credentials(names, &credentials, &target, HostRules::of(&state.config))?
    };
    Ok((target, plan))
}

/// Run every check `/v1/forward` would run for `req` under `policy`, in the
/// same order, without fetching a value or opening a connection. Used by the
/// policy preview. (Name-based hosts are additionally checked at DNS
/// resolution time, which only happens when a request is really forwarded.)
///
/// Session placeholders are checked for syntax, and for sessions being
/// switched on, but not against the session store: sessions are runtime state
/// of an agent key, not something a policy decides.
///
/// The items' time windows and redaction rules are checked as for a forward
/// (`outside_window`, `credential_redact_invalid`), with the time of the
/// preview.
///
/// Returns the credentials of the request that would need approval under
/// `policy`, and why: `every_use` for a card, and for an item whose
/// approval cap is 0 (a forward would ask for this exact request, once). A
/// preview never creates an approval request.
pub(crate) async fn check_only(
    state: &Arc<AppState>,
    policy: &KeyPolicy,
    req: &ProxyRequest,
) -> FerroResult<Vec<ApprovalNeed>> {
    let (_, used) = check_request(state, req, None, None)?;
    policy.check_request(&req.normalized_method(), &used.vault)?;
    let (_, plan) = prepare(state, req, &used.vault, true).await?;
    // No session is looked up, so none adds items.
    let inherited = Inherited::default();
    check_item_windows(state, &plan, &inherited, &[]).await?;
    check_item_redact(state, &plan, &inherited, &[]).await?;
    let global = state.config.approval.max_grant_minutes;
    let (mut required, limits) = approvals::requirements(policy, &plan, &inherited, global);
    for (item, reasons) in &mut required {
        reasons.every_use |= limits.cap_of(item, global) == 0;
    }
    let card_uses = plan.card_uses();
    // A card needs approval on every use, whatever the policy says.
    Ok(if card_uses.is_empty() {
        approvals::needs(&required)
    } else {
        approvals::needs_with_cards(&required, &CardDetail::new(&card_uses, &plan.other_items()))
    })
}

/// The time windows of every item the request uses, the items of its sessions'
/// sources included ([`crate::windows`]): outside any of them the request is
/// refused with `outside_window`, and an item whose windows cannot be read is
/// refused. Names only; no value is read.
async fn check_item_windows(
    state: &AppState,
    plan: &CredentialPlan,
    inherited: &Inherited,
    bound: &[sessions::BoundItem],
) -> FerroResult<()> {
    let mut all = plan.item_windows();
    for (name, item) in &inherited.items {
        all.entry(name.clone()).or_insert(item.windows);
    }
    // Every item a session the request uses was captured with, approval or
    // not: its windows as the credential map has them now, in place of any
    // read earlier (a window added while the values were fetched counts).
    if !bound.is_empty() {
        let creds = state.credentials.read().await;
        for b in bound {
            let now = creds
                .get(&b.item)
                .and_then(|entries| entries.iter().find(|e| e.id == b.item_id))
                .map(|e| e.windows);
            // An item that is gone (or is another item under the name now)
            // is not skipped: what applies to it is no longer known.
            let Some(windows) = now else {
                return Err(FerroError::CredentialChanged(format!(
                    "credential {}",
                    b.item
                )));
            };
            all.insert(b.item.clone(), windows);
        }
    }
    let mut restrictions = Vec::new();
    for (name, windows) in all {
        if let Some(r) = crate::windows::item_restriction(&format!("credential {name}"), windows)? {
            restrictions.push(r);
        }
    }
    crate::windows::check(&restrictions, state.config.approval.zone(), Utc::now())
}

/// The redaction rules ([`crate::redact`]) of every item the request uses,
/// the items of its sessions' sources and of the credentials its sessions
/// were captured with included (as the credential map has them now): all of
/// them apply to the answer. An item whose rules cannot be used is refused
/// (`credential_redact_invalid`), before anything is fetched or sent. Names
/// only; no value is read.
async fn check_item_redact(
    state: &AppState,
    plan: &CredentialPlan,
    inherited: &Inherited,
    bound: &[sessions::BoundItem],
) -> FerroResult<RedactSet> {
    let mut all: Vec<(String, crate::redact::ItemRedact)> =
        plan.item_redact().into_iter().collect();
    {
        let creds = state.credentials.read().await;
        let live = |name: &str, id: &str| {
            creds
                .get(name)
                .and_then(|entries| entries.iter().find(|e| e.id == id))
                .map(|e| e.redact.clone())
        };
        // The items the request names: by the identity the plan saw, as the
        // credential map has them now. A rule added while the values were
        // fetched applies next to the ones the plan saw; an item that is
        // gone or replaced is not skipped.
        for (name, id) in plan.item_ids() {
            let Some(redact) = live(&name, &id) else {
                return Err(FerroError::CredentialChanged(format!("credential {name}")));
            };
            all.push((name, redact));
        }
        let named = inherited
            .items
            .iter()
            .map(|(name, item)| (name.as_str(), item.id.as_str()))
            .chain(bound.iter().map(|b| (b.item.as_str(), b.item_id.as_str())));
        for (name, id) in named {
            // An item that is gone (or is another item under the name now)
            // is not skipped: its rules are no longer known, and the answer
            // could leave what only they would remove.
            let Some(redact) = live(name, id) else {
                return Err(FerroError::CredentialChanged(format!("credential {name}")));
            };
            all.push((name.to_string(), redact));
        }
    }
    for (name, redact) in &all {
        crate::redact::check_item(&format!("credential {name}"), redact)?;
    }
    Ok(RedactSet::union(
        all.iter().filter_map(|(_, redact)| redact.rules()),
    ))
}

/// What the approval gate let through: the card-use fingerprint a human
/// approved, or the items an ordinary approval (or grant) covered.
#[derive(Default)]
struct Approved {
    card_use: Option<String>,
    /// The fingerprint of a request approved for this one time because an item
    /// needs approval for every use.
    once: Option<String>,
    /// Item name -> the vault item it was approved as.
    items: BTreeMap<String, String>,
}

/// What the approval of a request is bound to besides the request's text: the
/// cards it uses (and the other items, sessions' sources included), the vault
/// item id behind every name, and which session came from which item.
type Parts = (CardDetail, BTreeMap<String, String>, Vec<(String, String)>);

fn approval_parts(plan: &CredentialPlan, inherited: &Inherited) -> Parts {
    let mut others = plan.other_items();
    others.extend(inherited.items.keys().cloned());
    let detail = CardDetail::new(&plan.card_uses(), &others);
    let mut ids = plan.item_ids();
    for (item, inh) in &inherited.items {
        ids.entry(item.clone()).or_insert_with(|| inh.id.clone());
    }
    let pairs = inherited
        .via
        .iter()
        .map(|v| (v.session.clone(), v.item.clone()))
        .collect();
    (detail, ids, pairs)
}

/// The sessions' source items as they stand now (the vault, and the key's
/// policy). A session whose source can no longer be used is dropped and the
/// request is refused as for an unknown session.
pub(super) async fn inherit_sessions(
    state: &AppState,
    agent: &AgentKey,
    target: &Url,
    sources: &[SessionSource],
) -> FerroResult<Inherited> {
    if sources.is_empty() {
        return Ok(Inherited::default());
    }
    let result = {
        let credentials = state.credentials.read().await;
        sessions::sources::inherit(
            &credentials,
            &agent.policy,
            SessionHostRules::of(&state.config),
            state.config.approval.max_grant_minutes,
            target,
            sources,
        )
    };
    match result {
        Ok(inherited) => Ok(inherited),
        Err(dropped) => {
            // A session must never outlive its source being allowed.
            // Only the capture whose sources were judged: one that replaced it
            // since (a fresh login) is left alone.
            for name in &dropped {
                let Some(revision) = sessions::revision_of(sources, name) else {
                    continue;
                };
                if let Some(removed) =
                    state
                        .sessions
                        .remove_if_revision(&agent.id, name, revision, Utc::now())
                {
                    sessions::emit_deleted(state, &removed, sessions::DeleteCause::SourceChange);
                }
            }
            Err(FerroError::UnknownSession(dropped[0].clone()))
        }
    }
}

/// [`prepare`] once more after the approval gate let a request through, as
/// the key is now.
///
/// The key must still exist and its policy must still allow the request. A
/// card use was approved for exactly the cards (and vault items) it named
/// when it was held: the plan now must give the same fingerprint. A request
/// that was not a card use must still not be one: an item that became a card
/// while the request waited was never approved as a card. And every item that
/// now needs approval must be one the gate covered: an item that came to need
/// approval while the request waited was never approved.
async fn recheck_after_approval(
    state: &Arc<AppState>,
    agent: &AgentKey,
    req: &ProxyRequest,
    used: &Collected,
    capture_specs: Option<&[CaptureSpec]>,
    approved: &Approved,
    (session_sources, session_bound): (&[SessionSource], &[sessions::BoundItem]),
) -> FerroResult<(CredentialPlan, BTreeMap<String, String>, Inherited)> {
    let live = state
        .live_key(&agent.id)
        .await
        .ok_or(FerroError::Unauthorized)?;
    live.policy
        .check_request(&req.normalized_method(), &used.vault)?;
    let (target, plan) = prepare(state, req, &used.vault, false).await?;
    // The sessions' sources as they are now, under the policy as it is now:
    // a source that is gone or not allowed any more drops the session.
    let inherited = inherit_sessions(state, &live, &target, session_sources).await?;
    // The windows again, at the time the wait ended: a request whose approval
    // waited past the end of a window is refused.
    check_item_windows(state, &plan, &inherited, session_bound).await?;
    check_item_redact(state, &plan, &inherited, session_bound).await?;
    let (detail, ids, pairs) = approval_parts(&plan, &inherited);
    let now = if plan.card_uses().is_empty() {
        None
    } else {
        Some(crate::card_use::fingerprint(
            &agent.id,
            req,
            capture_specs,
            &detail,
            &ids,
            &pairs,
        )?)
    };
    let approved_card_use = approved.card_use.as_deref();
    if now.as_deref() != approved_card_use {
        return Err(FerroError::InvalidRequest(
            "the request's payment cards changed while it waited for approval: send it again"
                .to_string(),
        ));
    }
    // A card approval decides the whole request; otherwise every item that
    // needs approval now must have been covered.
    if approved_card_use.is_none() {
        let global = state.config.approval.max_grant_minutes;
        let (required, approval_limits) =
            approvals::requirements(&live.policy, &plan, &inherited, global);
        // By the vault item too: an item that took the name while the request
        // waited was never approved.
        if required.keys().any(|n| {
            approved
                .items
                .get(n)
                .is_none_or(|id| approval_limits.ids.get(n) != Some(id))
        }) {
            return Err(FerroError::InvalidRequest(
                "a credential came to need approval, or is another vault item, while the request \
                 waited: send it again"
                    .to_string(),
            ));
        }
        // What was approved (a grant, or this one request) must still be what
        // the items' caps ask for: a cap that came down to 0 while the request
        // waited means a grant is not enough.
        let once_now = if required.is_empty() || !approval_limits.every_use(&required, global) {
            None
        } else {
            Some(crate::card_use::once_fingerprint(
                &agent.id,
                req,
                capture_specs,
                &detail,
                &ids,
                &pairs,
            )?)
        };
        if once_now != approved.once {
            return Err(FerroError::InvalidRequest(
                "the approval limits of a credential changed while the request waited: send it again"
                    .to_string(),
            ));
        }
    }
    // The sources as they are now: the final look at the windows uses these,
    // not what was read before the wait.
    Ok((plan, ids, inherited))
}

async fn run_forward(
    state: &Arc<AppState>,
    agent: &AgentKey,
    ctx: &RequestContext,
    req: &ProxyRequest,
    used: &Collected,
    captures: (&[Capture], Option<&[CaptureSpec]>),
    gate: &mut GateTrace,
) -> FerroResult<ProxyResponse> {
    // The parsed `capture` entries, and the entries as the agent sent them
    // (the card approval is bound to those).
    let (captures, capture_specs) = captures;
    // The session generation this request runs in, read before the vault's
    // lock state is checked: a capture from its answer is not stored if the
    // vault is locked at any point after this.
    let generation = state.sessions.generation();
    let (target, plan) = prepare(state, req, &used.vault, false).await?;

    // Sessions: every name must be this key's own, live, and captured from the
    // origin this request goes to. Checked before a value is fetched and
    // before any connection is made.
    let origin = Origin::of(&target)
        .ok_or_else(|| FerroError::InvalidTargetUrl("URL has no host or port".to_string()))?;
    // The sessions' bindings are read with their values: a session made by
    // this request inherits those of the captures it is sent with.
    let (session_values, session_sources, session_bound) =
        state
            .sessions
            .resolve_full(&agent.id, &used.sessions, &origin, Utc::now())?;
    // What the sessions' sources need approval for: the items the sessions
    // were captured from, as they stand now (docs/sessions.md).
    let inherited = inherit_sessions(state, agent, &target, &session_sources).await?;
    let global = state.config.approval.max_grant_minutes;
    gate.session_items = inherited.items.keys().cloned().collect();

    // Time windows of the items it uses: outside one the request is refused
    // here, before anybody is asked and before anything is fetched.
    check_item_windows(state, &plan, &inherited, &session_bound).await?;

    // The same for the redaction rules: an item whose `ferrowarden_redact`
    // cannot be used is refused here.
    check_item_redact(state, &plan, &inherited, &session_bound).await?;

    // Approval: the last check, after every other one (so nobody is asked
    // about a request that would be refused anyway) and before any value is
    // fetched or any connection is opened. A request that needs approval is
    // held here, or refused with `approval_pending` / `approval_denied`.
    //
    // A request that uses a payment card needs a human's approval of this
    // exact request, whatever the key's policy or the item's fields say. That
    // one approval decides the whole request (it makes no grant, for the card
    // or for any other item it uses), and is used up by it.
    let card_forward = !plan.card_uses().is_empty();
    let (parts_detail, parts_ids, parts_pairs) = approval_parts(&plan, &inherited);
    let (required, approval_limits) =
        approvals::requirements(&agent.policy, &plan, &inherited, global);
    // A session value is sent later without any approval, so a request that
    // uses a card may not create one.
    if card_forward && !captures.is_empty() {
        return Err(FerroError::InvalidRequest(
            "a request that uses a payment card cannot capture a session".to_string(),
        ));
    }
    let mut approved = Approved::default();
    if card_forward {
        let detail = parts_detail.clone();
        let fingerprint = crate::card_use::fingerprint(
            &agent.id,
            req,
            capture_specs,
            &detail,
            &parts_ids,
            &parts_pairs,
        )?;
        gate.card = true;
        let by = approvals::gate_card_use(
            state,
            agent,
            ctx,
            &approvals::CardRequest {
                fingerprint: &fingerprint,
                detail: &detail,
                shown: &approvals::RequestShown::new(req, capture_specs),
                method: &req.normalized_method(),
                url: &req.url,
                origin: &origin,
            },
        )
        .await
        .inspect_err(|e| gate.vault_changed = matches!(e, FerroError::VaultLocked))?;
        gate.passed = Some(GateResult::CardUse);
        gate.by = vec![by];
        approved.card_use = Some(fingerprint);
    } else {
        approved.items = required
            .keys()
            .filter_map(|n| Some((n.clone(), approval_limits.ids.get(n)?.clone())))
            .collect();
        if !required.is_empty() && approval_limits.every_use(&required, global) {
            // An item (or a session's source) that needs approval for every
            // use: a human approves this exact request, once, as for a card.
            let fingerprint = crate::card_use::once_fingerprint(
                &agent.id,
                req,
                capture_specs,
                &parts_detail,
                &parts_ids,
                &parts_pairs,
            )?;
            let by = approvals::gate_forward_once(
                state,
                agent,
                ctx,
                &approvals::OnceRequest {
                    fingerprint: &fingerprint,
                    required: &required,
                    limits: &approval_limits,
                    shown: &approvals::RequestShown::new(req, capture_specs),
                    method: &req.normalized_method(),
                    url: &req.url,
                    origin: &origin,
                },
            )
            .await
            .inspect_err(|e| gate.vault_changed = matches!(e, FerroError::VaultLocked))?;
            gate.passed = Some(GateResult::OneShot);
            gate.by = vec![by];
            approved.once = Some(fingerprint);
        } else if !required.is_empty() {
            let passed = approvals::gate(
                state,
                agent,
                ctx,
                &req.normalized_method(),
                &req.url,
                &origin,
                (&required, &approval_limits),
            )
            .await
            .inspect_err(|e| gate.vault_changed = matches!(e, FerroError::VaultLocked))?;
            gate.passed = Some(passed.result);
            gate.by = passed.by;
        }
    }

    // The wait for a human can be long, and the vault, the target policy and
    // the host bindings may have changed meanwhile: run every check again on
    // them as they are now, and fetch from that plan. A request that the
    // checks now refuse is refused before any value is read.
    let (plan, session_values, parts_ids, inherited_now) = if gate.passed.is_some() {
        // The sessions first: one that expired, was deleted or was replaced
        // (a new value, or a new source) while the request waited is not what
        // was approved to be sent.
        let (now, sources_now, bound_now) =
            state
                .sessions
                .resolve_full(&agent.id, &used.sessions, &origin, Utc::now())?;
        if now != session_values || sources_now != session_sources || bound_now != session_bound {
            return Err(FerroError::InvalidRequest(
                "a session changed while the request waited for approval: send it again"
                    .to_string(),
            ));
        }
        // The item ids come back with the plan: the sources a new capture
        // records are those of the plan the request is sent with, not of the
        // one that was approved.
        let (plan, ids, inherited_now) = recheck_after_approval(
            state,
            agent,
            req,
            used,
            capture_specs,
            &approved,
            (&sources_now, &session_bound),
        )
        .await?;
        (plan, now, ids, inherited_now)
    } else {
        (plan, session_values, parts_ids, inherited.clone())
    };

    let values = fetch_credentials(&plan, &*state.vault).await?;
    // The last look at the time, after every wait and the fetch, with the
    // windows of every item the request and its sessions use, and before
    // anything is built or sent.
    check_item_windows(state, &plan, &inherited_now, &session_bound).await?;
    // The rules the answer is redacted with: those of the items as they are
    // now (the plan's are the ones the values were read under).
    let redact = check_item_redact(state, &plan, &inherited_now, &session_bound).await?;
    gate.redact_rules = redact.rule_count();

    // Every substitution of the request (URL, headers, body) draws on one
    // budget, checked before anything is allocated.
    let mut budget = Budget::new(FORWARD_SUBSTITUTED_MAX);
    // URL: substitute, then require the scheme/host/port to be unchanged.
    let subst_url = substitute_str(&req.url, &values, &session_values, &mut budget)?;
    let subst_target = Url::parse(subst_url.as_str()).map_err(|_| {
        FerroError::InvalidTargetUrl("URL is invalid after credential substitution".to_string())
    })?;
    if subst_target.scheme() != target.scheme()
        || subst_target.host_str() != target.host_str()
        || subst_target.port_or_known_default() != target.port_or_known_default()
    {
        return Err(FerroError::InvalidTargetUrl(
            "placeholders may not change the URL scheme, host, or port".to_string(),
        ));
    }
    // ...nor the path the approver was shown: a value fills its own segment
    // (or query, or fragment) and cannot add or remove a path segment.
    // A value may not hold a character that ends its part of the URL: one
    // with `?` or `#` in the path, or `#` in the query, could move text into
    // a part that also holds a placeholder, which the shape check alone would
    // not see.
    let same_shape = crate::proxy::url_shape::Marked::parse(&req.url).is_some_and(|marked| {
        marked.same_shape(&subst_target)
            && marked
                .forbidden_in_values()
                .into_iter()
                .all(|(placeholder, forbidden)| {
                    // One placeholder alone, on a budget of its own: a check,
                    // not part of what is sent.
                    substitute_str(
                        placeholder,
                        &values,
                        &session_values,
                        &mut Budget::new(FORWARD_SUBSTITUTED_MAX),
                    )
                    .is_ok_and(|value| !value.contains(forbidden))
                })
    });
    if !same_shape {
        return Err(FerroError::InvalidTargetUrl(
            "a credential value in the URL may not change its parts: a value in the path cannot hold '/', '\\', '?' or '#', one in the query cannot hold '#', and none may make a '.' or '..' segment".to_string(),
        ));
    }

    let mut subst_headers: ZeroizingHeaders = HashMap::new();
    for (k, v) in &req.headers {
        subst_headers.insert(
            k.clone(),
            substitute_str(v, &values, &session_values, &mut budget)?,
        );
    }

    // Body: a JSON string is sent as raw text; anything else is sent as JSON
    // with placeholders substituted inside its strings (never into the
    // serialized text, so values are escaped correctly).
    let subst_body: Option<Zeroizing<String>> = match &req.body {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(substitute_str(s, &values, &session_values, &mut budget)?),
        Some(other) => {
            let mut v = substitute_json(other, &values, &session_values, &mut budget)?;
            // Written into a buffer that is wiped on drop and sized up front
            // (the serialized text is about as long as the strings in it).
            let written = crate::secret_buf::json_bytes(&v, 2 * json_size_hint(&v) + 64);
            zeroize_json(&mut v);
            let mut written = written.map_err(|e| FerroError::Internal(e.to_string()))?;
            let text = Zeroizing::new(
                String::from_utf8(std::mem::take(&mut *written))
                    .map_err(|_| FerroError::Internal("JSON body is not text".to_string()))?,
            );
            if !subst_headers
                .keys()
                .any(|k| k.eq_ignore_ascii_case("content-type"))
            {
                subst_headers.insert(
                    "Content-Type".to_string(),
                    Zeroizing::new("application/json".to_string()),
                );
            }
            Some(text)
        }
    };

    let limits = ForwardLimits {
        timeout: Duration::from_secs(state.config.forward_timeout_secs),
        max_response_bytes: state.config.max_response_bytes,
        tls: state.forward_tls.clone(),
    };

    gate.credential_sent = crate::proxy::forward::sends_a_credential(req, &subst_headers);
    let up = send_request(
        &req.method,
        &subst_target,
        subst_headers,
        subst_body,
        &state.target_policy,
        &limits,
    )
    .await?;

    // Captures read the raw answer, before anything is scrubbed, whatever the
    // status. A failed capture does not fail the request: the login already
    // happened at the target, so the agent still gets the (scrubbed) answer.
    // The new sessions inherit the approval of this request: its items that
    // needed one (a request with none leaves its sessions as they are today).
    let new_sources = if card_forward || captures.is_empty() {
        Vec::new()
    } else {
        approvals::session_sources(&required, &approval_limits, &parts_ids, &inherited, global)
    };
    gate.capture_items = sessions::sources::source_names(&new_sources);
    // Every credential the request used, approval or not, so that the session
    // ends when any of them changes (sessions.md, "When a session ends").
    let bound: Vec<sessions::BoundItem> = if card_forward || captures.is_empty() {
        Vec::new()
    } else {
        // This request's own credentials, and those of the sessions it used:
        // a session made through `{{session:X}}` ends with X's credentials
        // too. Each once.
        let mut all: BTreeSet<(String, String)> = parts_ids
            .iter()
            .map(|(item, item_id)| (item.clone(), item_id.clone()))
            .collect();
        all.extend(
            session_bound
                .iter()
                .map(|b| (b.item.clone(), b.item_id.clone())),
        );
        all.into_iter()
            .map(|(item, item_id)| sessions::BoundItem { item, item_id })
            .collect()
    };
    let owner = Owner {
        key_id: &agent.id,
        key_name: &agent.name,
        origin: &origin,
        generation,
        key_generation: agent.session_generation,
        sources: &new_sources,
        bound: &bound,
    };
    let now = Utc::now();
    let mut results = Vec::with_capacity(captures.len());
    let mut unstored: Vec<Zeroizing<String>> = Vec::new();
    let mut stored: Vec<(String, Zeroizing<String>)> = Vec::new();
    for c in captures {
        let outcome = sessions::capture(
            &state.sessions,
            &owner,
            c,
            &up,
            now,
            state.config.sessions.max_per_key,
        );
        results.push(outcome.result);
        stored.extend(outcome.stored);
        unstored.extend(outcome.unstored);
        // An ambiguous source's values: none was stored, all are hidden.
        unstored.extend(outcome.candidates);
    }

    // The scrub set. First every session value of this key (the ones just
    // captured included), whether or not this request used them: they come
    // back as `[CAPTURED:name]`. Then the vault values substituted into this
    // request, and finally values that were found at a capture source but
    // could not be stored. Exact-value scrubbing covers secrets only:
    // usernames, TOTP codes and boolean fields are excluded (see
    // `Resolved::scrub`).
    // The values this request sent and the values just captured from this
    // answer come first: one replaced, deleted or cleared since is no longer
    // in the store, and must still be hidden (a value still stored gets the
    // same label either way).
    let mut session_secrets: Vec<(String, Zeroizing<String>)> = session_values
        .iter()
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    session_secrets.extend(stored);
    session_secrets.extend(state.sessions.values_for_key(&agent.id));
    let session_labels: Vec<String> = session_secrets
        .iter()
        .map(|(name, _)| format!("[CAPTURED:{name}]"))
        .collect();
    let mut secrets: Vec<Secret<'_>> = session_secrets
        .iter()
        .zip(&session_labels)
        .map(|((_, value), label)| Secret {
            value: value.as_str(),
            replacement: label,
        })
        .collect();
    secrets.extend(
        values
            .values()
            .filter(|r| r.scrub)
            .map(|r| Secret::redacted(r.value.as_str())),
    );
    secrets.extend(unstored.iter().map(|v| Secret::redacted(v.as_str())));
    // A card number is also scrubbed in the other ways it is written (digits
    // only, in groups with spaces or dashes).
    let card_forms: Vec<Zeroizing<String>> = values
        .values()
        .filter(|r| r.card_number)
        .flat_map(|r| cards::card_number_forms(r.value.as_str()))
        .collect();
    secrets.extend(card_forms.iter().map(|v| Secret::redacted(v.as_str())));

    let basic = crate::proxy::forward::basic_token(&subst_target);
    secrets.extend(basic.iter().map(|v| Secret::redacted(v.as_str())));

    let set = ScrubSet::new(&secrets);
    let mut response = render_response_bounded(up, set, card_forward, redact).await;
    if !captures.is_empty() {
        response.captures = Some(results);
    }
    Ok(response)
    // `values`, `subst_url`, headers, body and the session values are
    // Zeroizing and wiped on drop.
}
