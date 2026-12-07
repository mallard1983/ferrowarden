use axum::{
    extract::{Query, State},
    http::HeaderMap,
    Json,
};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::Arc;

use crate::error::{FerroError, FerroResult};
use crate::events::{emit_rejected, Action, Reason, SecurityEvent};
use crate::middleware::request_context::RequestContext;
use crate::policy::KeyPolicy;
use crate::proxy::placeholder::{Placeholder, Selector};
use crate::state::AppState;
use crate::vault::model::{CardValue, CredentialEntry, FieldKind, FieldLookup, ItemKind};
use crate::vault::CredentialMap;

/// One credential in the detailed listing: ready-made placeholders for every
/// available value, so agents copy strings instead of building quoting
/// themselves. Never contains a value.
#[derive(Debug, Serialize, PartialEq)]
pub struct CredentialDetail {
    pub name: String,
    /// "login", "secure_note", "card" or "ssh_key"; omitted when the name is ambiguous.
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub kind: Option<&'static str>,
    /// Placeholder for the password.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub placeholder: Option<String>,
    /// Placeholder for the pending new password of a rotation that has been
    /// started and not yet committed or aborted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
    /// A rotation has been started on this credential and is pending.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub rotation_pending: bool,
    /// Identifies exactly this rotation (a random identifier, not derived
    /// from anything): what a commit or an abort must name. Shown so that an
    /// agent that lost the answer of a start can still finish the rotation it
    /// means. Omitted when the pending field cannot be named (a person has to
    /// fix the item), and when a person replaced the pending value the
    /// rotation recorded (a commit would be refused; the admin UI can still
    /// abort it).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rotation_id: Option<String>,
    /// The day the credential has to be rotated (`YYYY-MM-DD`, UTC), from its
    /// `ferrowarden_rotate_days` or `ferrowarden_rotate_date` field. Omitted
    /// when it has none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub due_date: Option<String>,
    /// The due date is seven days away or less, or already past: an agent
    /// that maintains this credential can rotate it now.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub rotation_due: bool,
    /// The due date is past.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub rotation_overdue: bool,
    /// For a card: value name (`number`, `code`, `exp_month`, `exp_year`,
    /// `cardholder`, `brand`) -> placeholder, for the values the card holds.
    /// Never a value, not even the last digits.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub card: BTreeMap<&'static str, String>,
    /// `every_use` for a card: each use needs a human's approval of that
    /// exact request, and nothing can switch that off. Omitted for others.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub totp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    /// Custom field name → placeholder.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub fields: BTreeMap<String, String>,
    /// Custom field name → why it cannot be used.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub unavailable_fields: BTreeMap<String, String>,
    /// Hosts the credential may be sent to (its bindings).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub bound_to: Vec<String>,
    /// Set when the whole credential cannot be used, with the reason.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unavailable: Option<String>,
}

/// The detailed listing of the credentials `policy` allows, sorted by name.
/// Shared by `GET /v1/credentials?detail=true` and the policy preview.
pub(crate) fn visible_details(
    credentials: &CredentialMap,
    policy: &KeyPolicy,
    today: chrono::NaiveDate,
) -> Vec<CredentialDetail> {
    credentials
        .iter()
        .filter(|(name, _)| policy.allows_credential(name))
        .map(|(name, entries)| detail(name, entries, today))
        .collect()
}

fn detail(name: &str, entries: &[CredentialEntry], today: chrono::NaiveDate) -> CredentialDetail {
    let mut d = CredentialDetail {
        name: name.to_string(),
        kind: None,
        placeholder: None,
        next: None,
        rotation_pending: false,
        rotation_id: None,
        card: BTreeMap::new(),
        approval: None,
        due_date: None,
        rotation_due: false,
        rotation_overdue: false,
        username: None,
        totp: None,
        notes: None,
        fields: BTreeMap::new(),
        unavailable_fields: BTreeMap::new(),
        bound_to: Vec::new(),
        unavailable: None,
    };
    let entry = match entries {
        [one] => one,
        _ => {
            d.unavailable = Some(format!(
                "ambiguous: {} vault items share this name; rename one of them",
                entries.len()
            ));
            return d;
        }
    };
    d.kind = Some(entry.kind.as_str());
    if entry.kind == ItemKind::SshKey {
        // Listed so that an agent can see the name and why it is no use to
        // it: no placeholder, no field, no host, whatever the item holds.
        d.unavailable = Some(crate::proxy::substitute::SSH_KEY_NOT_A_PLACEHOLDER.to_string());
        return d;
    }
    d.bound_to = entry.uris.clone();
    if let Some(due) = entry.due {
        // The current date, not the last daily check's.
        let days_left = due.days_left(today);
        d.due_date = Some(due.date.to_string());
        d.rotation_due = days_left <= crate::reminders::SOON_DAYS;
        d.rotation_overdue = days_left < 0;
    }
    if entry.reprompt {
        d.unavailable = Some(
            "master password re-prompt is enabled on this item; it is not available to agents, with or without approval"
                .to_string(),
        );
        return d;
    }

    let render = |selector: Selector| {
        Placeholder {
            item: name.to_string(),
            selector,
        }
        .render()
    };
    let login = entry.kind == ItemKind::Login;
    if entry.kind == ItemKind::Card {
        d.approval = Some("every_use");
        for value in CardValue::ALL {
            if entry.card.has(value) {
                d.card.insert(value.as_str(), render(Selector::Card(value)));
            }
        }
    }
    if login && entry.has_password {
        d.placeholder = Some(render(Selector::Password));
    }
    if login && entry.has_next {
        d.next = Some(render(Selector::Next));
        d.rotation_pending = true;
        // The id of a record whose pending value a person replaced names
        // another value: not one to commit (the operator can still abort).
        d.rotation_id = entry.rotation_id.clone().filter(|_| !entry.next_replaced);
    }
    if login && entry.has_username {
        d.username = Some(render(Selector::Username));
    }
    if login && entry.has_totp {
        d.totp = Some(render(Selector::Totp));
    }
    if entry.has_notes {
        d.notes = Some(render(Selector::Notes));
    }
    for f in &entry.fields {
        if d.fields.contains_key(&f.name) || d.unavailable_fields.contains_key(&f.name) {
            continue;
        }
        let reason = match (entry.field(&f.name), f.kind) {
            (FieldLookup::Duplicate, _) => {
                Some("ambiguous: the item has more than one field with this name")
            }
            (_, FieldKind::LinkedOther) => Some("linked to a value that is not supported"),
            (_, FieldKind::LinkedUsername | FieldKind::LinkedPassword) if !login => {
                Some("linked field on a non-login item")
            }
            _ => None,
        };
        match reason {
            Some(r) => {
                d.unavailable_fields.insert(f.name.clone(), r.to_string());
            }
            None => {
                d.fields
                    .insert(f.name.clone(), render(Selector::Field(f.name.clone())));
            }
        }
    }
    d
}

/// Query parameters of `GET /v1/credentials`: only `detail`, at most once.
/// Unknown or repeated parameters are rejected rather than resolved
/// first-wins or last-wins. Returns whether the detailed listing was asked for.
fn parse_detail(params: &[(String, String)]) -> FerroResult<bool> {
    let mut detail = None;
    for (k, v) in params {
        if k != "detail" {
            return Err(FerroError::InvalidRequest(format!(
                "unknown query parameter {:?}; only `detail` is allowed",
                k.chars().take(64).collect::<String>()
            )));
        }
        if detail.replace(v).is_some() {
            return Err(FerroError::InvalidRequest(
                "query parameter `detail` may be given only once".to_string(),
            ));
        }
    }
    Ok(
        detail
            .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "" | "1" | "true" | "yes")),
    )
}

/// GET /v1/credentials
///
/// Returns the credentials available in the vault — names only, never
/// values, and only those the agent key's policy allows. With `?detail=true`, returns [`CredentialDetail`] objects with
/// ready-made placeholders for every usable value and field.
/// Requires a valid agent key in the X-Agent-Key header.
pub async fn list_credentials(
    State(state): State<Arc<AppState>>,
    ctx: RequestContext,
    headers: HeaderMap,
    Query(params): Query<Vec<(String, String)>>,
) -> FerroResult<Json<Value>> {
    const ENDPOINT: &str = "/v1/credentials";
    let agent = authenticate_agent(&state, &ctx, &headers, ENDPOINT).await?;
    let detailed = match parse_detail(&params) {
        Ok(detailed) => detailed,
        Err(e) => {
            emit_rejected(&state.events, &ctx, Some(&agent), ENDPOINT, &e);
            return Err(e);
        }
    };

    let result = list(&state, &agent.policy, detailed).await;

    let event = SecurityEvent::new(Action::CredentialsList)
        .request(&ctx)
        .key(&agent)
        .detail("detail", detailed);
    state.events.emit(match &result {
        Ok((_, count)) => event.detail("count", *count).status(200),
        Err(e) => event.failed_with(e).status(e.status_code().as_u16()),
    });

    result.map(|(body, _)| Json(body))
}

/// The credential listing (limited to what `policy` allows) and how many
/// credentials it holds.
async fn list(
    state: &Arc<AppState>,
    policy: &KeyPolicy,
    detailed: bool,
) -> FerroResult<(Value, usize)> {
    // In file mode, try to unlock again right away (e.g. after the vault
    // locked) instead of failing until the next refresh.
    if state.is_locked().await && !crate::vault::refresh::reunlock_if_possible(state).await {
        return Err(FerroError::VaultLocked);
    }

    let credentials = state.credentials.read().await;
    let (body, count) = if detailed {
        let list = visible_details(&credentials, policy, chrono::Utc::now().date_naive());
        let count = list.len();
        (serde_json::to_value(list), count)
    } else {
        // BTreeMap keys: sorted, de-duplicated names.
        let names: Vec<&String> = credentials
            .keys()
            .filter(|name| policy.allows_credential(name))
            .collect();
        let count = names.len();
        (serde_json::to_value(names), count)
    };
    let body = body.map_err(|e| FerroError::Internal(e.to_string()))?;

    Ok((body, count))
}

/// Extract and validate the agent key from the X-Agent-Key header. A failure
/// is recorded as an `agent_auth` event (reason `missing_key` or
/// `invalid_key`) — never with the presented token, not even a prefix.
/// `endpoint` is the route template, not the raw request path.
pub async fn authenticate_agent(
    state: &Arc<AppState>,
    ctx: &RequestContext,
    headers: &HeaderMap,
    endpoint: &'static str,
) -> FerroResult<crate::state::AgentKey> {
    let reason = match headers.get("x-agent-key") {
        None => Reason::MissingKey,
        Some(value) => {
            if let Some(key) = match value.to_str() {
                Ok(token) => state.authenticate(token).await,
                Err(_) => None,
            } {
                return Ok(key);
            }
            Reason::InvalidKey
        }
    };
    state.events.emit(
        SecurityEvent::new(Action::AgentAuth)
            .request(ctx)
            .reason(reason)
            .status(401)
            .detail("endpoint", endpoint),
    );
    Err(FerroError::Unauthorized)
}

#[cfg(test)]
mod tests;
