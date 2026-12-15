//! The Approvers page of the admin UI (docs/read-write-credentials.md).
//!
//! The approvers are the people whose one-time code an approval through the
//! admin API or a notification link needs. They can be enrolled here, by a
//! signed-in admin, because that takes the vault master password; the admin
//! key alone cannot do it (there is no admin API for it). The same rules as
//! the other sensitive pages apply:
//!
//! * a session is required, and so is a sign-in within the sudo window (on the
//!   GET of the page **and** on every POST);
//! * a POST needs the session's CSRF token and the same-origin proof;
//! * the `otpauth://` URI and the secret are shown **once**, in the answer to
//!   the POST that made them, and are in no list, no event and no log. This
//!   build draws no QR code (there is no QR library in the project): the URI is
//!   shown as text, which every authenticator app can take, and the secret
//!   alone for apps that are typed into;
//! * enrolling and removing are `approver_enrol` and `approver_remove`
//!   events naming the approver and the signed-in account, never a secret;
//! * **resetting a lock** (`POST /ui/approvers/{name}/unlock`) clears a locked
//!   approver's count of wrong codes, under the same rules. It is here and in
//!   the container's `ferrowarden approver unlock NAME`, and **nowhere in the
//!   admin API or the agent API**: the admin key alone must not be able to
//!   clear the count and keep guessing. It is an `approver_unlocked` event
//!   naming the approver and the signed-in account.

use std::sync::Arc;

use askama::Template;
use axum::{
    extract::{Extension, Path, Request, State},
    http::{HeaderMap, StatusCode, Uri},
};
use zeroize::Zeroizing;

use crate::approvers::{self, EnrolError};
use crate::events::{Action, Outcome, SecurityEvent};
use crate::journal::Effect;
use crate::middleware::request_context::RequestContext;
use crate::ui::admin_pages::{begin_post, fmt_time, nav};
use crate::ui::handlers::{page, Reply};
use crate::ui::pages::{ApproverRow, ApproversPage, EnrolledView};
use crate::ui::session::SessionView;
use crate::ui::web::{parse_form, Transport};
use crate::ui::UiState;

const BACK: Option<(&str, &str)> = Some(("/ui/approvers", "Approvers"));

fn notice_text(code: &str) -> Option<&'static str> {
    match code {
        "removed" => Some("Approver removed. Its codes no longer work."),
        "unlocked" => Some("Approver unlocked. Its count of wrong codes is cleared."),
        _ => None,
    }
}

fn notice_from_query(uri: &Uri) -> Option<&'static str> {
    uri.query()
        .and_then(|q| parse_form(q.as_bytes(), &["m"]).ok())
        .and_then(|mut f| f.take("m"))
        .and_then(|m| notice_text(&m))
}

/// The page: the list, the form, and, right after enrolling, the one-time
/// secret.
async fn render(
    ui: &UiState,
    view: &SessionView,
    status: StatusCode,
    error: Option<&str>,
    notice: Option<&str>,
    enrolled: Option<&approvers::Enrolment>,
) -> Reply {
    let email = ui.session_account(view).await;
    let listed = crate::approvers::blocking(&ui.app.approvers, |s| s.list()).await;
    let rows = match listed {
        Some(Ok(list)) => list
            .into_iter()
            .map(|a| ApproverRow {
                name: a.name,
                created: if a.locked {
                    format!(
                        "{} (locked by wrong codes: reset the lock, or remove it and enrol it again)",
                        fmt_time(a.created_at)
                    )
                } else {
                    fmt_time(a.created_at)
                },
                locked: a.locked,
            })
            .collect(),
        _ => {
            return ui
                .message_in(
                    view,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "The approver store is not available",
                    "Ferrowarden could not read the approvers. See the logs.",
                    None,
                )
                .await
        }
    };
    page(
        status,
        ApproversPage {
            css_path: &ui.css_path,
            nav: nav(ui, "approvers", &email, view),
            sudo: ui.sudo_info(view),
            csrf: &view.csrf,
            error,
            notice,
            rows,
            enrolled: enrolled.map(|e| EnrolledView {
                name: &e.name,
                uri: &e.uri,
                secret: &e.secret,
            }),
            persistent: ui.app.approvers.path().is_some(),
        }
        .render(),
    )
}

/// The signed-in account, for the events.
async fn account(ui: &UiState, view: &SessionView) -> String {
    ui.session_actor_or(view, "ui").await
}

pub async fn approvers_get(
    State(ui): State<Arc<UiState>>,
    ctx: RequestContext,
    headers: HeaderMap,
    uri: Uri,
) -> Reply {
    let view = match ui.require_session(&headers, &ctx) {
        Ok(view) => view,
        Err(redirect) => return redirect,
    };
    if let Err(redirect) = ui.require_sudo(&view, "/ui/approvers") {
        return redirect;
    }
    render(
        &ui,
        &view,
        StatusCode::OK,
        None,
        notice_from_query(&uri),
        None,
    )
    .await
}

/// `POST /ui/approvers`: enrol an approver and show its secret, once.
pub async fn approvers_post(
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
        "/ui/approvers",
        &["csrf", "name"],
    )
    .await
    {
        Ok(ok) => ok,
        Err(reply) => return reply,
    };
    if let Err(redirect) = ui.require_sudo(&view, "/ui/approvers") {
        return redirect;
    }
    let name = form
        .take("name")
        .map(|n| Zeroizing::new(n.trim().to_string()))
        .unwrap_or_default();
    let wanted = name.to_string();
    let by = account(&ui, &view).await;
    let event = |who: &str| {
        SecurityEvent::new(Action::ApproverEnrol)
            .request(&ctx)
            .detail("via", "ui")
            .detail_str("approver", who)
            .detail_str("by", &by)
    };
    // The intent, before the approver exists: an approver is access. A name
    // that cannot be one is refused below, before anything starts.
    let op = if approvers::valid_name(&wanted) {
        match ui.app.journal.intent(Effect::Widens, &event(&wanted)).await {
            Ok(op) => Some(op),
            Err(_) => return journal_refused(&ui, &view, "Could not enrol").await,
        }
    } else {
        None
    };
    let attempt = wanted.clone();
    let enrolled = crate::approvers::blocking(&ui.app.approvers, move |s| {
        s.enrol(&attempt, chrono::Utc::now())
    })
    .await
    .unwrap_or(Err(EnrolError::Unavailable));
    // An enrolment that did not happen, after its intent: the journal says so.
    let op = if enrolled.is_err() {
        let failed = event(&wanted).outcome(Outcome::Failure);
        ui.app.journal.finish(op, &failed).await;
        None
    } else {
        op
    };
    match enrolled {
        Ok(enrolled) => {
            let done = enrolled.durability.on_event(event(&enrolled.name));
            ui.app.journal.finish(op, &done).await;
            ui.app.events.emit(done);
            render(&ui, &view, StatusCode::OK, None, None, Some(&enrolled)).await
        }
        Err(e @ (EnrolError::InvalidName | EnrolError::Exists | EnrolError::Full)) => {
            render(
                &ui,
                &view,
                StatusCode::BAD_REQUEST,
                Some(match e {
                    EnrolError::InvalidName => {
                        "An approver name is 1 to 64 letters, digits, dashes, underscores or dots."
                    }
                    EnrolError::Exists => "An approver with that name exists already.",
                    _ => "There are as many approvers as can be enrolled. Remove one first.",
                }),
                None,
                None,
            )
            .await
        }
        Err(EnrolError::Unavailable) => {
            ui.message_in(
                &view,
                StatusCode::INTERNAL_SERVER_ERROR,
                "Could not enrol",
                "Ferrowarden could not write the approver store. See the logs.",
                BACK,
            )
            .await
        }
    }
}

/// `POST /ui/approvers/{name}/remove`.
pub async fn approver_remove_post(
    State(ui): State<Arc<UiState>>,
    ctx: RequestContext,
    Extension(transport): Extension<Transport>,
    Path(name): Path<String>,
    request: Request,
) -> Reply {
    let (view, _form) = match begin_post(
        &ui,
        &ctx,
        &transport,
        request,
        "/ui/approvers/{name}/remove",
        &["csrf"],
    )
    .await
    {
        Ok(ok) => ok,
        Err(reply) => return reply,
    };
    if let Err(redirect) = ui.require_sudo(&view, "/ui/approvers") {
        return redirect;
    }
    if !approvers::valid_name(&name) {
        return not_found(&ui, &view).await;
    }
    let wanted = name.clone();
    let by = account(&ui, &view).await;
    let event = || {
        SecurityEvent::new(Action::ApproverRemove)
            .request(&ctx)
            .detail("via", "ui")
            .detail_str("approver", &name)
            .detail_str("by", &by)
    };
    // The intent. Removing an approver only takes access away: it is made
    // whatever the journal does.
    let op = ui.app.journal.intent(Effect::Reduces, &event()).await.ok();
    let removed = crate::approvers::blocking(&ui.app.approvers, move |s| s.remove_saved(&wanted))
        .await
        .unwrap_or_else(|| Err(std::io::Error::other("task lost")));
    match removed {
        Ok((true, durability)) => {
            let done = durability.on_event(event());
            ui.app.journal.finish(op, &done).await;
            ui.app.events.emit(done);
            Reply::redirect("/ui/approvers?m=removed")
        }
        Ok((false, _)) => {
            ui.app
                .journal
                .finish(op, &event().outcome(Outcome::Failure))
                .await;
            not_found(&ui, &view).await
        }
        Err(_) => {
            ui.app
                .journal
                .finish(op, &event().outcome(Outcome::Failure))
                .await;
            ui.message_in(
                &view,
                StatusCode::INTERNAL_SERVER_ERROR,
                "Could not remove",
                "Ferrowarden could not write the approver store. See the logs.",
                BACK,
            )
            .await
        }
    }
}

/// `POST /ui/approvers/{name}/unlock`: clear an approver's lock and its
/// count of wrong codes. Signed in, inside the sudo window, with the CSRF
/// token and the same-origin proof, like enrolling and removing.
pub async fn approver_unlock_post(
    State(ui): State<Arc<UiState>>,
    ctx: RequestContext,
    Extension(transport): Extension<Transport>,
    Path(name): Path<String>,
    request: Request,
) -> Reply {
    let (view, _form) = match begin_post(
        &ui,
        &ctx,
        &transport,
        request,
        "/ui/approvers/{name}/unlock",
        &["csrf"],
    )
    .await
    {
        Ok(ok) => ok,
        Err(reply) => return reply,
    };
    if let Err(redirect) = ui.require_sudo(&view, "/ui/approvers") {
        return redirect;
    }
    if !approvers::valid_name(&name) {
        return not_found(&ui, &view).await;
    }
    let wanted = name.clone();
    let by = account(&ui, &view).await;
    let event = || {
        SecurityEvent::new(Action::ApproverUnlocked)
            .request(&ctx)
            .detail("via", "ui")
            .detail_str("approver", &name)
            .detail_str("by", &by)
    };
    // The intent, before the lock is cleared: an unlocked approver accepts
    // codes again.
    let op = match ui.app.journal.intent(Effect::Widens, &event()).await {
        Ok(op) => op,
        Err(_) => return journal_refused(&ui, &view, "Could not unlock").await,
    };
    let unlocked = crate::approvers::blocking(&ui.app.approvers, move |s| s.unlock_saved(&wanted))
        .await
        .unwrap_or_else(|| Err(std::io::Error::other("task lost")));
    match unlocked {
        Ok((Some(was_locked), durability)) => {
            let done = durability.on_event(event().detail("was_locked", was_locked));
            ui.app.journal.finish(Some(op), &done).await;
            ui.app.events.emit(done);
            Reply::redirect("/ui/approvers?m=unlocked")
        }
        Ok((None, _)) => {
            ui.app
                .journal
                .outcome(op, &event().outcome(Outcome::Failure))
                .await;
            not_found(&ui, &view).await
        }
        Err(_) => {
            ui.app
                .journal
                .outcome(op, &event().outcome(Outcome::Failure))
                .await;
            ui.message_in(
                &view,
                StatusCode::INTERNAL_SERVER_ERROR,
                "Could not unlock",
                "Ferrowarden could not write the approver store. See the logs.",
                BACK,
            )
            .await
        }
    }
}

/// The answer to a change the journal could not take the intent of: nothing
/// was changed.
async fn journal_refused(ui: &UiState, view: &SessionView, title: &str) -> Reply {
    ui.message_in(
        view,
        StatusCode::SERVICE_UNAVAILABLE,
        title,
        "Ferrowarden could not write the audit journal, so it changed nothing. See the logs.",
        BACK,
    )
    .await
}

async fn not_found(ui: &UiState, view: &SessionView) -> Reply {
    ui.message_in(
        view,
        StatusCode::NOT_FOUND,
        "No such approver",
        "There is no approver of that name.",
        BACK,
    )
    .await
}
