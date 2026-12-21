//! The Approvals pages of the admin UI (docs/approvals.md).
//!
//! A list of the approvals waiting for a decision and of the live grants, a
//! detail page per approval, and the three decisions: approve (with a
//! duration), deny, and end a grant early. Every decision goes through
//! `api::approval_service`, the code the admin API uses.
//!
//! The rules are those of the other sensitive actions (`admin_pages`):
//!
//! * a session is required; the id in a link is **not** a capability, so a
//!   link only ever leads to a sign-in;
//! * a decision needs a sign-in within the sudo window (checked on the GET of
//!   the detail page **and** on every POST), the session's CSRF token and the
//!   same-origin proof;
//! * everything shown goes through askama's escaping; the request is shown as
//!   the agent sent it (placeholders), never a value.
//!
//! The approver recorded is the vault account signed in to the UI.

use std::sync::Arc;

use askama::Template;
use axum::{
    extract::{Extension, Path, RawQuery, Request, State},
    http::{HeaderMap, StatusCode, Uri},
};
use chrono::{DateTime, NaiveDateTime, Utc};
use chrono_tz::Tz;

use crate::api::{approval_service, rotate_credential};
use crate::approvals::{self, ApprovalNeed, GrantView, PendingView};
use crate::error::FerroError;
use crate::middleware::request_context::RequestContext;
use crate::ssh::plans::PlanOutput;
use crate::ui::admin_pages::{begin_post, caller, fmt_time, nav};
use crate::ui::handlers::{page, Reply};
use crate::ui::pages::{
    ApprovalDetail, ApprovalListRow, ApprovalPage, ApprovalRow, ApprovalsPage, ArgvRow, CaptureRow,
    CardUseRow, CreateRow, GrantCredential, GrantRow, HeaderRow, PlanRow, Preset, RequestRow,
    RotateRow, RotationRow, SessionRow, ShownRow, SshRow,
};
use crate::ui::session::SessionView;
use crate::ui::web::{parse_form, Transport};
use crate::ui::UiState;

/// The duration presets offered next to the free number field, in minutes.
pub const PRESETS: [u32; 4] = [5, 15, 60, 240];
/// The preset that is selected when the page opens.
const DEFAULT_PRESET: u32 = 15;

const BACK: Option<(&str, &str)> = Some(("/ui/approvals", "Approvals"));

/// The notice behind `?m=`: a fixed list, never echoed.
pub(super) fn notice_text(code: &str) -> Option<&'static str> {
    match code {
        "approved" => Some(
            "Approved. The agent's next request for these credentials passes until the grant ends.",
        ),
        "approved_create" => Some(
            "Approved. Ferrowarden generates the password and stores the credential now; the agent never sees it. This approval covers that one credential only.",
        ),
        "approved_rotate" => Some(
            "Approved. Ferrowarden generates the new password and stores it on the item as a pending value now; the current password stays until the agent commits. The agent never sees either. This approval covers that one rotation only.",
        ),
        "approved_card" => Some(
            "Approved. That one request can now be sent, with the card's values filled in; the agent never sees them. If the agent is still waiting, it is sent now; if the agent stopped waiting, it is sent when the agent sends the same request again. This approval covers that one request only: the next use of the card asks again.",
        ),
        "approved_once" => Some(
            "Approved. That one request can now be sent, with the credentials filled in; the agent never sees them. If the agent is still waiting, it is sent now; if the agent stopped waiting, it is sent when the agent sends the same request again. This approval covers that one request only: the next use asks again.",
        ),
        "approved_ssh_once" => Some(
            "Approved. That one command can now run, with the credentials filled in; the agent never sees them. If the agent is still waiting, it runs now; if the agent stopped waiting, it runs when the agent sends the same command again. This approval covers that one command only and is used up by it: the next one asks again.",
        ),
        "approved_ssh" => Some(
            "Approved. The agent's commands that the grant covers now run without asking again. The grant covers this key and these credentials on this target with this profile until it ends, for any read rule of the target that needs only those credentials, not only the rule that was shown.",
        ),
        "rotation_aborted" => Some(
            "Rotation aborted. The pending new password was removed and the item's password is unchanged. The discarded value is kept in the item's password history in the vault.",
        ),
        "denied" => Some("Denied. The agent is refused for these credentials for a while."),
        "revoked" => Some("Grant revoked. The next request asks again."),
        _ => None,
    }
}

fn notice_from_query(uri: &Uri) -> Option<&'static str> {
    uri.query()
        .and_then(|q| parse_form(q.as_bytes(), &["m"]).ok())
        .and_then(|mut f| f.take("m"))
        .and_then(|m| notice_text(&m))
}

/// `vault field`, `key policy` or both.
fn row(need: &ApprovalNeed) -> ApprovalRow {
    let mut why = Vec::new();
    if need.reasons.vault_field {
        why.push("vault field");
    }
    if need.reasons.key_policy {
        why.push("key policy");
    }
    if need.reasons.every_use {
        why.push("every use");
    }
    ApprovalRow {
        name: need.item.clone(),
        why: why.join(" and "),
    }
}

/// A forward whose approval covers one request and makes no grant: a
/// credential it covers needs approval for every use (a card has its own
/// page).
fn is_once(v: &PendingView) -> bool {
    v.kind == approvals::ApprovalKind::Forward && v.is_one_shot()
}

/// What an SSH approval shows: the target, the rule, the profile and, for a
/// one-shot only, the command as sent. Empty for the other kinds.
fn ssh_row(v: &PendingView) -> SshRow {
    match &v.ssh {
        None => SshRow::default(),
        Some(s) => SshRow {
            one_shot: v.is_one_shot(),
            target: s.target.clone(),
            host: s.host.clone(),
            port: s.port,
            user: s.user.clone(),
            rule_index: s.rule_index,
            rule: s.rule.clone(),
            write_rule: s.write_rule,
            program: s.program.clone(),
            has_profile: s.profile.is_some(),
            profile: s.profile.clone().unwrap_or_default(),
            arg_count: s.arg_count,
            stdin_bytes: s.stdin_bytes,
            has_stdin: s.stdin.is_some(),
            stdin: s.stdin.as_ref().map(shown_row).unwrap_or_default(),
            has_argv: s.argv.is_some(),
            argv: s
                .argv
                .as_ref()
                .map(|a| {
                    a.args
                        .iter()
                        .enumerate()
                        .map(|(i, text)| ArgvRow {
                            text: text.clone(),
                            cut: a.truncated.contains(&i),
                        })
                        .collect()
                })
                .unwrap_or_default(),
            argv_omitted: s.argv.as_ref().map_or(0, |a| a.omitted),
            has_plan: s.plan.is_some(),
            plan: s.plan.as_ref().map(plan_row).unwrap_or_default(),
            is_write_file: s.write_file.is_some(),
            write_path: s
                .write_file
                .as_ref()
                .map_or_else(String::new, |w| w.path.clone()),
            write_mode: s
                .write_file
                .as_ref()
                .map_or_else(String::new, |w| w.mode.to_string()),
            write_has_group: s.write_file.as_ref().is_some_and(|w| w.group.is_some()),
            write_group: s
                .write_file
                .as_ref()
                .and_then(|w| w.group.clone())
                .unwrap_or_default(),
            write_template: s
                .write_file
                .as_ref()
                .map_or_else(String::new, |w| approvals::visible(&w.template)),
        },
    }
}

fn shown_row(t: &approvals::ShownText) -> ShownRow {
    ShownRow {
        text: t.text.clone(),
        bytes: t.bytes,
        cut: t.cut,
        sha384: t.sha384.clone(),
    }
}

/// The request a forward approval lets through once, for the page.
fn request_row(r: &approvals::RequestShown) -> RequestRow {
    RequestRow {
        url: shown_row(&r.url),
        headers: r
            .headers
            .iter()
            .map(|(name, value)| HeaderRow {
                name: name.clone(),
                value: value.clone(),
            })
            .collect(),
        has_body: r.body.is_some(),
        body: r.body.as_ref().map(shown_row).unwrap_or_default(),
        captures: r
            .captures
            .iter()
            .map(|c| CaptureRow {
                from: c.from.clone(),
                name: c.name.clone(),
            })
            .collect(),
    }
}

/// The plan an approval of a `bind_file` rule is bound to, for the page.
fn plan_row(p: &approvals::PlanShown) -> PlanRow {
    let (has_output, output, cut, no_output) = match &p.output {
        PlanOutput::Text { text, cut } => (true, text.clone(), *cut, ""),
        PlanOutput::Empty => (false, String::new(), false, "empty"),
        PlanOutput::Binary => (false, String::new(), false, "binary output"),
    };
    PlanRow {
        path: p.path.clone(),
        sha384: p.sha384.clone(),
        made_by: p.made_by.clone(),
        key_name: p.made_with.key_name.clone(),
        key_id: p.made_with.key_id.clone(),
        made_at: fmt_time(p.made_at),
        has_output,
        output,
        cut,
        no_output: no_output.to_string(),
    }
}

/// `scheme://host[:port]`.
fn target(v: &PendingView) -> String {
    format!("{}://{}", v.scheme, v.host)
}

/// `create` details of a pending approval, for the detail page.
fn create_row(v: &PendingView) -> CreateRow {
    match &v.create {
        None => CreateRow::default(),
        Some(c) => CreateRow {
            name: c.name.clone(),
            has_username: c.username.is_some(),
            username: c.username.clone().unwrap_or_default(),
            uris: c.uris.clone(),
            charset: c.charset.clone(),
            length: c.length,
            approval_required: c.approval_required,
            collection: c.collection.clone(),
        },
    }
}

/// `rotate` details of a pending approval, for the detail page.
fn rotate_row(v: &PendingView) -> RotateRow {
    match &v.rotate {
        None => RotateRow::default(),
        Some(r) => RotateRow {
            name: r.name.clone(),
            charset: r.charset.clone(),
            length: r.length,
            collection: r.collection.clone(),
        },
    }
}

/// The card items of a card use and the values it uses, for the detail page.
fn card_rows(v: &PendingView) -> Vec<CardUseRow> {
    v.card
        .iter()
        .flat_map(|c| c.uses.iter())
        .map(|(name, values)| CardUseRow {
            name: name.clone(),
            values: values.join(", "),
        })
        .collect()
}

fn pending_row(v: &PendingView) -> ApprovalListRow {
    ApprovalListRow {
        id: v.id.clone(),
        kind: v.kind.as_str(),
        is_create: v.create.is_some(),
        is_rotate: v.rotate.is_some(),
        is_card: v.card.is_some(),
        is_once: is_once(v),
        is_ssh: v.ssh.is_some(),
        ssh_summary: v
            .ssh
            .as_ref()
            .map(|s| {
                if s.write_file.is_some() {
                    s.target.clone()
                } else {
                    format!("{} (rule {})", s.target, s.rule_index)
                }
            })
            .unwrap_or_default(),
        ssh_what: if v.ssh.as_ref().is_some_and(|s| s.write_file.is_some()) {
            "Write a file".to_string()
        } else {
            "Run a command".to_string()
        },
        key_name: v.key_name.clone(),
        collection: v
            .create
            .as_ref()
            .map(|c| c.collection.clone())
            .or_else(|| v.rotate.as_ref().map(|r| r.collection.clone()))
            .unwrap_or_default(),
        credentials: v.items.iter().map(row).collect(),
        method: v.method.clone(),
        target: target(v),
        path: v.path(),
        created: fmt_time(v.created),
        expires: fmt_time(v.expires),
    }
}

fn grant_row(g: &GrantView) -> GrantRow {
    GrantRow {
        id: g.id.clone(),
        key_name: g.key_name.clone(),
        credentials: g
            .items
            .iter()
            .zip(&g.item_ids)
            .map(|(name, item_id)| GrantCredential {
                name: name.clone(),
                item_id: item_id.clone(),
            })
            .collect(),
        target: match &g.ssh {
            Some(s) => format!(
                "ssh target {}, profile {}",
                s.target,
                s.profile.as_deref().unwrap_or("none")
            ),
            None => format!("{}://{}", g.scheme, g.host),
        },
        approver: g.approver.clone(),
        expires: fmt_time(g.expires),
        not_before: g.not_before.map(fmt_time).unwrap_or_default(),
    }
}

/// The signed-in vault account, as the approver recorded in events.
async fn approver(ui: &UiState, view: &SessionView) -> String {
    ui.session_actor_or(view, "ui").await
}

async fn no_longer_pending(ui: &UiState, view: &SessionView) -> Reply {
    ui.message_in(
        view,
        StatusCode::CONFLICT,
        "No longer pending",
        "That approval is no longer pending: it was decided, has expired or was cleared. \
         Nothing was changed.",
        BACK,
    )
    .await
}

async fn grant_gone(ui: &UiState, view: &SessionView) -> Reply {
    ui.message_in(
        view,
        StatusCode::NOT_FOUND,
        "No such grant",
        "That grant is not live any more: it was revoked, has expired or was cleared.",
        BACK,
    )
    .await
}

async fn failed(ui: &UiState, view: &SessionView, e: &FerroError) -> Reply {
    match e {
        FerroError::ApprovalNotPending => no_longer_pending(ui, view).await,
        FerroError::GrantNotFound => grant_gone(ui, view).await,
        FerroError::NoRotationPending(_) => {
            ui.message_in(
                view,
                StatusCode::CONFLICT,
                "No rotation pending",
                "That credential has no pending rotation any more. Nothing was changed.",
                BACK,
            )
            .await
        }
        FerroError::RotationMismatch(_) => {
            ui.message_in(
                view,
                StatusCode::CONFLICT,
                "That rotation has changed",
                "The pending value is not the one this page showed: the rotation was finished or replaced since. Nothing was written. Reload the Approvals page and check again.",
                BACK,
            )
            .await
        }
        FerroError::VaultItemGone => {
            ui.message_in(
                view,
                StatusCode::CONFLICT,
                "The item no longer exists",
                "The item is gone from the vault. Nothing was changed.",
                BACK,
            )
            .await
        }
        FerroError::CredentialCreateUnfinished(_) => {
            ui.message_in(
                view,
                StatusCode::BAD_GATEWAY,
                "The credential may be half made",
                "The secret may exist in the KV store, possibly without its binding. A person must look at it, then finish it (the approval setting first, if the create asked for approval, then the binding) or delete its metadata, before the name can be created again (docs/kv-backend.md).",
                BACK,
            )
            .await
        }
        FerroError::VaultWriteUnknown => {
            ui.message_in(
                view,
                StatusCode::BAD_GATEWAY,
                "The result is not known",
                "The write may have been applied. Reload the Approvals page and check the item in the vault before trying again.",
                BACK,
            )
            .await
        }
        FerroError::VaultConflict | FerroError::VaultItemReplaced => {
            ui.message_in(
                view,
                StatusCode::CONFLICT,
                "The item was changed",
                "Someone changed the item in the vault, or it needs a person to fix it. Nothing was overwritten. Open the item in the vault, check it, and try again.",
                BACK,
            )
            .await
        }
        FerroError::CredentialNotManaged(_) | FerroError::CredentialNotFound(_) => {
            ui.message_in(
                view,
                StatusCode::NOT_FOUND,
                "Not in the managed collection",
                "There is no such credential in the managed collection. Nothing was changed.",
                BACK,
            )
            .await
        }
        _ => {
            ui.message_in(
                view,
                StatusCode::INTERNAL_SERVER_ERROR,
                "Something went wrong",
                "Ferrowarden could not complete that. See the logs and try again.",
                BACK,
            )
            .await
        }
    }
}

// -- The list -------------------------------------------------------------------

pub async fn approvals_list(
    State(ui): State<Arc<UiState>>,
    ctx: RequestContext,
    headers: HeaderMap,
    uri: Uri,
) -> Reply {
    let view = match ui.require_session(&headers, &ctx) {
        Ok(view) => view,
        Err(redirect) => return redirect,
    };
    let (pending, grants) = ui.app.approvals.list(Utc::now());
    let email = ui.session_account(&view).await;
    let rotations = pending_rotations(&ui).await;
    page(
        StatusCode::OK,
        ApprovalsPage {
            css_path: &ui.css_path,
            nav: nav(&ui, "approvals", &email, &view),
            sudo: ui.sudo_info(&view),
            csrf: &view.csrf,
            notice: notice_from_query(&uri),
            pending: pending.iter().map(pending_row).collect(),
            grants: grants.iter().map(grant_row).collect(),
            rotations,
        }
        .render(),
    )
}

/// The credentials in the managed collection that have a rotation pending.
async fn pending_rotations(ui: &UiState) -> Vec<RotationRow> {
    use crate::vault::{model::ManagedState, Vault};
    let Ok(ManagedState::Usable(collection)) = ui.app.vault.managed_collection().await else {
        return Vec::new();
    };
    ui.app
        .credentials
        .read()
        .await
        .iter()
        .filter(|(_, entries)| {
            entries
                .iter()
                .any(|e| e.has_next && e.collection_ids.contains(&collection.id))
        })
        .map(|(name, entries)| RotationRow {
            name: name.clone(),
            // The same function the abort itself uses: a button only where
            // the POST would be accepted.
            rotation_id: crate::rotate::abortable_rotation(name, entries, &collection)
                .map(str::to_string),
        })
        .collect()
}

// -- The detail page --------------------------------------------------------------

/// The presets that fit under `max` minutes, the longest of the allowed ones
/// being selected when the default is too long.
pub(super) fn presets(selected: Option<u32>, max: u32) -> Vec<Preset> {
    let allowed: Vec<u32> = PRESETS.iter().copied().filter(|m| *m <= max).collect();
    let wanted = selected.or(Some(DEFAULT_PRESET));
    let checked = if allowed.iter().any(|m| Some(*m) == wanted) {
        wanted
    } else {
        allowed.last().copied()
    };
    allowed
        .into_iter()
        .map(|m| Preset {
            minutes: m,
            checked: Some(m) == checked,
        })
        .collect()
}

/// What the detail pages show of a pending approval: the request as the agent
/// sent it (placeholders, never a value), and its limits.
pub(super) fn detail(v: &PendingView) -> ApprovalDetail {
    ApprovalDetail {
        id: v.id.clone(),
        kind: v.kind.as_str(),
        is_create: v.create.is_some(),
        is_rotate: v.rotate.is_some(),
        is_card: v.card.is_some(),
        card_uses: card_rows(v),
        card_also: v.card.iter().flat_map(|c| c.others.clone()).collect(),
        is_once: is_once(v),
        is_ssh: v.ssh.is_some(),
        ssh: ssh_row(v),
        max_minutes: v.max_minutes,
        // The row's own label when the approval has one (an SSH one-shot): the
        // target's key and a placeholder of the same name are told apart.
        max_item: v
            .max_item_label
            .clone()
            .or_else(|| v.max_item.clone())
            .unwrap_or_default(),
        sessions: v
            .via
            .iter()
            .map(|s| SessionRow {
                session: s.session.clone(),
                item: s.item.clone(),
            })
            .collect(),
        create: create_row(v),
        rotate: rotate_row(v),
        key_id: v.key_id.clone(),
        key_name: v.key_name.clone(),
        credentials: v.items.iter().map(row).collect(),
        method: v.method.clone(),
        target: target(v),
        path: v.path(),
        url: v.url.clone(),
        request: v.request.as_ref().map(request_row).unwrap_or_default(),
        request_id: v.request_id.clone(),
        created: fmt_time(v.created),
        expires: fmt_time(v.expires),
    }
}

fn detail_page(
    ui: &UiState,
    view: &SessionView,
    email: &str,
    v: &PendingView,
    status: StatusCode,
    error: Option<&str>,
    not_before: &str,
) -> Reply {
    page(
        status,
        ApprovalPage {
            css_path: &ui.css_path,
            nav: nav(ui, "approvals", email, view),
            sudo: ui.sudo_info(view),
            csrf: &view.csrf,
            error,
            d: detail(v),
            presets: presets(None, v.max_minutes),
            max_minutes: v.max_minutes,
            time_zone: ui.app.config.approval.time_zone.clone(),
            not_before,
        }
        .render(),
    )
}

pub async fn approval_get(
    State(ui): State<Arc<UiState>>,
    ctx: RequestContext,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Reply {
    let view = match ui.require_session(&headers, &ctx) {
        Ok(view) => view,
        Err(redirect) => return redirect,
    };
    if !approvals::valid_id(&id) {
        return no_longer_pending_get(&ui, &view).await;
    }
    // A decision needs a recent sign-in, so the page that offers one asks for
    // it first: a link from a notification goes through the sign-in and comes
    // back here.
    if let Err(redirect) = ui.require_sudo(&view, &format!("/ui/approvals/{id}")) {
        return redirect;
    }
    let Some(pending) = ui.app.approvals.get(&id, Utc::now()) else {
        return no_longer_pending_get(&ui, &view).await;
    };
    let email = ui.session_account(&view).await;
    detail_page(&ui, &view, &email, &pending, StatusCode::OK, None, "")
}

/// A GET of an approval that is gone: a plain 404 page (a POST says 409).
async fn no_longer_pending_get(ui: &UiState, view: &SessionView) -> Reply {
    ui.message_in(
        view,
        StatusCode::NOT_FOUND,
        "No longer pending",
        "That approval is not pending any more: it was decided, has expired or was cleared.",
        BACK,
    )
    .await
}

// -- Decisions ------------------------------------------------------------------------

/// The minutes of an approve form: the free number field when it has
/// something in it, else the selected preset. Digits only.
pub(super) fn minutes_of(preset: Option<&str>, custom: Option<&str>) -> Result<u64, &'static str> {
    const BAD: &str = "Enter the grant length as a whole number of minutes.";
    let custom = custom.map(str::trim).filter(|c| !c.is_empty());
    let text = match (custom, preset) {
        (Some(c), _) => c,
        (None, Some(p)) => p,
        (None, None) => return Err("Choose how long the approval lasts."),
    };
    if text.len() > 6 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(BAD);
    }
    text.parse().map_err(|_| BAD)
}

/// The "not before" of an approve form: a local date and time as a
/// `datetime-local` input sends it (`2026-12-14T02:30`), read in the configured
/// zone `tz`. Empty: none. The limits are those of the API
/// ([`crate::windows::check_not_before`]); the error is the sentence to show.
pub(super) fn not_before_of(
    text: Option<&str>,
    tz: Tz,
    now: DateTime<Utc>,
) -> Result<Option<DateTime<Utc>>, String> {
    let Some(text) = text.map(str::trim).filter(|t| !t.is_empty()) else {
        return Ok(None);
    };
    let local = NaiveDateTime::parse_from_str(text, "%Y-%m-%dT%H:%M")
        .or_else(|_| NaiveDateTime::parse_from_str(text, "%Y-%m-%dT%H:%M:%S"))
        .map_err(|_| "Enter \"not before\" as a date and a time, or leave it empty.".to_string())?;
    crate::windows::check_not_before(crate::windows::local_to_utc(tz, local), now)
}

/// Why a length was not accepted.
pub(super) enum Refusal {
    /// Not a number, or nothing chosen.
    Text(&'static str),
    /// Longer than the approval may give.
    TooLong,
    /// Zero, or otherwise out of range.
    Range,
}

/// The message for a length above the maximum: it says what the maximum is
/// and which credential sets it (nothing is cut to fit).
pub(super) fn too_long_text(max: u32, item: Option<&str>) -> String {
    match item {
        Some(item) => format!(
            "That is too long: this approval may last at most {max} minutes, the cap of the credential {item}. Choose {max} minutes or fewer."
        ),
        None => format!(
            "That is too long: this approval may last at most {max} minutes (approval.max_grant_minutes). Choose {max} minutes or fewer."
        ),
    }
}

pub async fn approve_post(
    State(ui): State<Arc<UiState>>,
    ctx: RequestContext,
    Extension(transport): Extension<Transport>,
    Path(id): Path<String>,
    request: Request,
) -> Reply {
    let (view, mut form) = match begin_post(
        &ui,
        &ctx,
        &transport,
        request,
        "/ui/approvals/{id}/approve",
        &["csrf", "preset", "minutes", "not_before"],
    )
    .await
    {
        Ok(ok) => ok,
        Err(reply) => return reply,
    };
    if !approvals::valid_id(&id) {
        return no_longer_pending(&ui, &view).await;
    }
    if let Err(redirect) = ui.require_sudo(&view, &format!("/ui/approvals/{id}")) {
        return redirect;
    }
    // An approval to create a credential, to rotate one, to use a card or to
    // use a credential that needs approval for every use has no duration: it
    // allows exactly one operation, once. Approve or deny, nothing else.
    let open = ui.app.approvals.get(&id, Utc::now());
    // "Not before", read in the configured zone. A create or a rotation
    // cannot wait for a later time.
    let not_before_text = form.take("not_before");
    // Kept in the page shown again after an error, so a correction elsewhere
    // does not lose it (an empty field would approve for now).
    let typed = not_before_text
        .as_ref()
        .map_or("", |t| t.as_str())
        .to_string();
    let not_before = not_before_of(
        not_before_text.as_ref().map(|t| t.as_str()),
        ui.app.config.approval.zone(),
        Utc::now(),
    )
    .and_then(|nb| match (nb, open.as_ref().map(|v| v.kind)) {
        (Some(_), Some(approvals::ApprovalKind::Create | approvals::ApprovalKind::Rotate)) => Err(
            "An approval to create or rotate a credential cannot wait for a later time."
                .to_string(),
        ),
        (nb, _) => Ok(nb),
    });
    let not_before = match not_before {
        Ok(nb) => nb,
        Err(text) => {
            let email = ui.session_account(&view).await;
            return match open {
                Some(v) => detail_page(
                    &ui,
                    &view,
                    &email,
                    &v,
                    StatusCode::BAD_REQUEST,
                    Some(&text),
                    &typed,
                ),
                None => no_longer_pending(&ui, &view).await,
            };
        }
    };
    if let Some(one_shot) = open.as_ref().filter(|v| v.is_one_shot()) {
        let kind = one_shot.kind;
        if form.take("preset").is_some() || form.take("minutes").is_some() {
            let email = ui.session_account(&view).await;
            return detail_page(
                    &ui,
                    &view,
                    &email,
                    one_shot,
                    StatusCode::BAD_REQUEST,
                    Some(match kind {
                        approvals::ApprovalKind::CardUse => {
                            "An approval to use a card has no duration: it covers that one request."
                        }
                        approvals::ApprovalKind::Forward => {
                            "This approval has no duration: a credential in the request needs approval for every use, so it covers that one request."
                        }
                        approvals::ApprovalKind::SshExec => {
                            "This approval has no duration: it covers that one SSH command."
                        }
                        _ => {
                            "An approval to create a credential has no duration: it covers that one credential."
                        }
                    }),
                    &typed,
                );
        }
        return match approval_service::approve_create(
            &ui.app,
            caller(&ctx),
            &id,
            not_before,
            &approver(&ui, &view).await,
        )
        .await
        {
            Ok(_) if kind == approvals::ApprovalKind::Rotate => {
                Reply::redirect("/ui/approvals?m=approved_rotate")
            }
            Ok(_) if kind == approvals::ApprovalKind::CardUse => {
                Reply::redirect("/ui/approvals?m=approved_card")
            }
            Ok(_) if kind == approvals::ApprovalKind::Forward => {
                Reply::redirect("/ui/approvals?m=approved_once")
            }
            Ok(_) if kind == approvals::ApprovalKind::SshExec => {
                Reply::redirect("/ui/approvals?m=approved_ssh_once")
            }
            Ok(_) => Reply::redirect("/ui/approvals?m=approved_create"),
            Err(e) => failed(&ui, &view, &e).await,
        };
    }
    let preset = form.take("preset");
    let custom = form.take("minutes");
    // The longest this approval may give: the smallest cap among its
    // credentials. A longer length is refused with the maximum named, never
    // cut to fit.
    let max = open.as_ref().map_or(1, |v| v.max_minutes);
    let max_item = open.as_ref().and_then(|v| v.max_item.clone());
    let minutes = minutes_of(
        preset.as_ref().map(|p| p.as_str()),
        custom.as_ref().map(|c| c.as_str()),
    )
    .map_err(Refusal::Text)
    .and_then(|m| {
        approval_service::check_minutes(max, m).map_err(|e| match e {
            FerroError::GrantTooLong { .. } => Refusal::TooLong,
            _ => Refusal::Range,
        })
    });
    let email = ui.session_account(&view).await;
    let minutes = match minutes {
        Ok(m) => m,
        Err(text) => {
            let text = match text {
                Refusal::Text(text) => text.to_string(),
                Refusal::TooLong => too_long_text(max, max_item.as_deref()),
                Refusal::Range => format!("The grant must last from 1 to {max} minutes."),
            };
            return match ui.app.approvals.get(&id, Utc::now()) {
                Some(v) => detail_page(
                    &ui,
                    &view,
                    &email,
                    &v,
                    StatusCode::BAD_REQUEST,
                    Some(&text),
                    &typed,
                ),
                None => no_longer_pending(&ui, &view).await,
            };
        }
    };
    match approval_service::approve(
        &ui.app,
        caller(&ctx),
        &id,
        minutes,
        not_before,
        &approver(&ui, &view).await,
    )
    .await
    {
        Ok((pending, _)) if pending.kind == approvals::ApprovalKind::SshExec => {
            Reply::redirect("/ui/approvals?m=approved_ssh")
        }
        Ok(_) => Reply::redirect("/ui/approvals?m=approved"),
        Err(e) => failed(&ui, &view, &e).await,
    }
}

pub async fn deny_post(
    State(ui): State<Arc<UiState>>,
    ctx: RequestContext,
    Extension(transport): Extension<Transport>,
    Path(id): Path<String>,
    request: Request,
) -> Reply {
    let (view, _form) = match begin_post(
        &ui,
        &ctx,
        &transport,
        request,
        "/ui/approvals/{id}/deny",
        &["csrf"],
    )
    .await
    {
        Ok(ok) => ok,
        Err(reply) => return reply,
    };
    if !approvals::valid_id(&id) {
        return no_longer_pending(&ui, &view).await;
    }
    if let Err(redirect) = ui.require_sudo(&view, &format!("/ui/approvals/{id}")) {
        return redirect;
    }
    match approval_service::deny(&ui.app, caller(&ctx), &id, &approver(&ui, &view).await).await {
        Ok(_) => Reply::redirect("/ui/approvals?m=denied"),
        Err(e) => failed(&ui, &view, &e).await,
    }
}

pub async fn grant_revoke_post(
    State(ui): State<Arc<UiState>>,
    ctx: RequestContext,
    Extension(transport): Extension<Transport>,
    Path(id): Path<String>,
    request: Request,
) -> Reply {
    let (view, _form) = match begin_post(
        &ui,
        &ctx,
        &transport,
        request,
        "/ui/grants/{id}/revoke",
        &["csrf"],
    )
    .await
    {
        Ok(ok) => ok,
        Err(reply) => return reply,
    };
    if !approvals::valid_id(&id) {
        return grant_gone(&ui, &view).await;
    }
    if let Err(redirect) = ui.require_sudo(&view, "/ui/approvals") {
        return redirect;
    }
    match approval_service::revoke_grant(&ui.app, caller(&ctx), &id, &approver(&ui, &view).await)
        .await
    {
        Ok(_) => Reply::redirect("/ui/approvals?m=revoked"),
        Err(e) => failed(&ui, &view, &e).await,
    }
}

/// `POST /ui/rotations/abort`: throw away the pending new password of the
/// credential named in the form. Needs the same sign-in, CSRF token and
/// same-origin proof as every decision.
pub async fn rotation_abort_post(
    State(ui): State<Arc<UiState>>,
    ctx: RequestContext,
    Extension(transport): Extension<Transport>,
    request: Request,
) -> Reply {
    let (view, mut form) = match begin_post(
        &ui,
        &ctx,
        &transport,
        request,
        "/ui/rotations/abort",
        &["csrf", "name", "rotation_id"],
    )
    .await
    {
        Ok(ok) => ok,
        Err(reply) => return reply,
    };
    if let Err(redirect) = ui.require_sudo(&view, "/ui/approvals") {
        return redirect;
    }
    let Some(name) = form.take("name").map(|n| n.to_string()) else {
        return failed(&ui, &view, &FerroError::NoRotationPending(String::new())).await;
    };
    // The rotation the page showed: a stale form (the rotation was finished or
    // replaced since) is refused by name, not applied to what is there now.
    let rotation_id = form
        .take("rotation_id")
        .map(|id| id.to_string())
        .unwrap_or_default();
    match rotate_credential::admin_abort(
        &ui.app,
        caller(&ctx),
        &name,
        &rotation_id,
        &approver(&ui, &view).await,
    )
    .await
    {
        Ok(_) => Reply::redirect("/ui/approvals?m=rotation_aborted"),
        Err(e) => failed(&ui, &view, &e).await,
    }
}

// -- Short links -------------------------------------------------------------------------

/// `/approvals` -> `/ui/approvals`: the link of a prompt is
/// `<ui.public_url>/approvals/<id>`, and the UI itself lives under `/ui`.
pub async fn alias_list() -> Reply {
    Reply::redirect("/ui/approvals")
}

/// `/approvals/{id}?k=<token>` -> `/ui/approve/{id}?k=<token>` (a valid id
/// only): the page behind the link in a notification, which needs no sign-in
/// and approves with an approver's code (`link_pages`). The short form is what
/// the prompt carries (`ui.public_url` plus a short path); the page lives
/// under `/ui` with the rest of the UI. The signed-in detail page stays at
/// `/ui/approvals/{id}`.
///
/// The link token is carried across, but only if it is shaped like one (short,
/// URL-safe characters), so that nothing else in the query is echoed into the
/// `Location` header. Without a token (an old link, or an id typed by hand) the
/// redirect goes to the page without one, which answers as for an approval
/// that is not pending: the id alone opens nothing. Whether the token is the
/// right one is the page's business, not this redirect's.
pub async fn alias_detail(Path(id): Path<String>, RawQuery(query): RawQuery) -> Reply {
    if !approvals::valid_id(&id) {
        return Reply::redirect("/ui/approvals");
    }
    let token = query
        .and_then(|q| parse_form(q.as_bytes(), &["k"]).ok())
        .and_then(|mut f| f.take("k"))
        .filter(|k| approvals::valid_link_token_shape(k));
    match token {
        Some(k) => Reply::redirect(&format!("/ui/approve/{id}?k={}", k.as_str())),
        None => Reply::redirect(&format!("/ui/approve/{id}")),
    }
}
