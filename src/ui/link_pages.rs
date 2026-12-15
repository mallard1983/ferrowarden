//! The page behind the link in an approval prompt (`/ui/approve/{id}`).
//!
//! The link in a notification (`<ui.public_url>/approvals/<id>?k=<token>`)
//! leads here, and this page needs **no sign-in**: the person holding the
//! phone decides with an approver's one-time code instead
//! (docs/read-write-credentials.md). That makes it the page an attacker who
//! learns an approval id would try, so:
//!
//! * **the id alone opens nothing.** The requesting agent is told its own
//!   approval's id, so the id is not a capability. Each approval has a second,
//!   random **link token** (256 bits), made when the approval is opened and
//!   put into the prompt's link and nowhere else; the approval keeps only its
//!   SHA-384 digest, in memory, and the digests are compared in constant time
//!   ([`approvals::ApprovalStore::get_with_link`]). The page and every POST
//!   from it need it. A missing or wrong token gets the answer of an unknown
//!   id, is never passed to the code verifier, and so cannot spend an
//!   approver's budget of wrong codes; it costs the client address one request
//!   of the page's own rate limit, like every request to it. The token is in
//!   the query of the link (`?k=`), and the forms send it back in their body,
//!   so no other URL carries it; every page of the UI is answered with
//!   `Referrer-Policy: no-referrer` and `Cache-Control: no-store`, and
//!   Ferrowarden logs no request URL;
//! * the link alone approves nothing. Approving needs an enrolled approver's
//!   name and current code, checked by the same function the admin API uses
//!   ([`approval_service::verify_approver_code`]): a code is good once, wrong
//!   ones count towards the lockout, and with no approver enrolled nothing is
//!   accepted;
//! * a form has a **token** instead of a session's CSRF token: an HMAC of the
//!   approval id and an expiry under a key made at start-up, so it cannot be
//!   made for another approval or kept for later, and it dies with a restart.
//!   Every POST also needs the same-origin proof;
//! * the page is served only while the approval is pending. Anything else (a
//!   decided, expired, cleared or never-existing approval) is the same neutral
//!   page, with nothing about the approval;
//! * it shows the request as the agent sent it (placeholders, never a value),
//!   like the sign-in-protected detail page;
//! * **Deny** is offered without a code: refusing a request cannot do harm
//!   that the agent's own retry would not undo, and asking for a code to say
//!   no would leave a phone with a request it can only approve.
//!
//! The UI's own rules still apply to it: the HTTPS rule, the security
//! headers, no scripts.

use std::sync::Arc;

use askama::Template;
use axum::{
    extract::{Extension, Path, RawQuery, Request, State},
    http::StatusCode,
};
use chrono::Utc;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha384;
use zeroize::Zeroizing;

use crate::api::approval_service;
use crate::api::key_service::{Caller, Via};
use crate::approvals::{self, PendingView};
use crate::error::FerroError;
use crate::middleware::request_context::RequestContext;
use crate::ui::approval_pages::{
    detail, minutes_of, not_before_of, notice_text, presets, too_long_text, Refusal,
};
use crate::ui::handlers::{page, Reply};
use crate::ui::pages::ApproveLinkPage;
use crate::ui::web::MAX_FORM_BYTES;
use crate::ui::web::{is_form_content_type, origin_ok, parse_form, read_body, Form, Transport};
use crate::ui::UiState;

/// How long a form's token lasts.
const TOKEN_TTL_SECS: u64 = 15 * 60;
/// What the approver recorded on a denial from this page is called.
const LINK_DENIER: &str = "notification_link";

const MSG_REQUEST_BAD: &str =
    "The request could not be understood. Go back, reload the page and try again.";
const MSG_NOT_ACCEPTED: &str =
    "That approver name and code were not accepted. Check the name and use the current code from your authenticator app: a code works once.";
const MSG_LOCKED: &str = "Too many wrong codes. Try again later.";
const MSG_MISSING: &str = "Enter the approver name and the six-digit code.";

fn caller(ctx: &RequestContext) -> Caller<'_> {
    Caller {
        ctx,
        via: Via::Link,
    }
}

// ── The form token ────────────────────────────────────────────────────────────

fn mac_of(key: &[u8], id: &str, exp: u64) -> Option<Hmac<Sha384>> {
    let mut mac = <Hmac<Sha384> as KeyInit>::new_from_slice(key).ok()?;
    mac.update(b"ferrowarden approval link form v2\0");
    mac.update(id.as_bytes());
    mac.update(b"\0");
    mac.update(&exp.to_be_bytes());
    Some(mac)
}

/// The token for the form of approval `id`, good until `exp` (unix seconds):
/// `<exp>.<hex of the HMAC>`.
pub(super) fn form_token(key: &[u8], id: &str, exp: u64) -> Option<String> {
    use std::fmt::Write;
    let tag = mac_of(key, id, exp)?.finalize().into_bytes();
    let mut out = format!("{exp}.");
    for b in tag {
        let _ = write!(out, "{b:02x}");
    }
    Some(out)
}

/// Is `token` one [`form_token`] made for `id`, not yet expired at `now`? The
/// tag is compared in constant time.
pub(super) fn form_token_ok(key: &[u8], id: &str, token: &str, now: u64) -> bool {
    let Some((exp, tag)) = token.split_once('.') else {
        return false;
    };
    let Ok(exp) = exp.parse::<u64>() else {
        return false;
    };
    if exp < now || tag.len() != 2 * crate::digest::LEN {
        return false;
    }
    let mut bytes = [0u8; crate::digest::LEN];
    for (i, chunk) in tag.as_bytes().chunks(2).enumerate() {
        let Ok(pair) = std::str::from_utf8(chunk) else {
            return false;
        };
        let Ok(b) = u8::from_str_radix(pair, 16) else {
            return false;
        };
        bytes[i] = b;
    }
    mac_of(key, id, exp).is_some_and(|mac| mac.verify_slice(&bytes).is_ok())
}

fn fresh_token(ui: &UiState, id: &str) -> Option<String> {
    form_token(
        &ui.form_key[..],
        id,
        crate::approvers::unix_now() + TOKEN_TTL_SECS,
    )
}

// ── Pages ─────────────────────────────────────────────────────────────────────

/// The neutral page for anything that is not a pending approval: it says
/// nothing about whether one ever existed.
fn gone(ui: &UiState, status: StatusCode) -> Reply {
    ui.message(
        status,
        "No longer pending",
        "That approval is not pending any more. There is nothing to decide here.",
        None,
    )
}

fn form_page(
    ui: &UiState,
    v: &PendingView,
    link: &str,
    no_approvers: bool,
    status: StatusCode,
    error: Option<&str>,
    not_before: &str,
) -> Reply {
    let Some(token) = fresh_token(ui, &v.id) else {
        return ui.internal_error();
    };
    page(
        status,
        ApproveLinkPage {
            css_path: &ui.css_path,
            nav: None,
            error,
            d: detail(v),
            presets: presets(None, v.max_minutes),
            max_minutes: v.max_minutes,
            time_zone: ui.app.config.approval.time_zone.clone(),
            not_before,
            token: &token,
            link,
            no_approvers,
        }
        .render(),
    )
}

/// Is no approver enrolled? (Read off the async workers.)
async fn no_approvers(ui: &UiState) -> bool {
    matches!(
        crate::approvers::blocking(&ui.app.approvers, |s| s.count()).await,
        Some(Ok(0))
    )
}

/// Spend a token of this client's budget for the page, or answer 429.
fn limited(ui: &UiState, ctx: &RequestContext) -> Option<Reply> {
    ui.link_limiter.check_key(&ctx.client_ip).err().map(|_| {
        ui.message(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many requests",
            "Too many requests to this page. Wait a minute and try again.",
            None,
        )
    })
}

/// The link token in the query of the page's address (`?k=<token>`), if there
/// is exactly that.
fn link_of_query(query: Option<&str>) -> Option<Zeroizing<String>> {
    let mut form = parse_form(query?.as_bytes(), &["k"]).ok()?;
    form.take("k")
}

/// `GET /ui/approve/{id}?k=<token>`: the request and the form, while it is
/// pending and the token is the one of its link.
pub async fn link_get(
    State(ui): State<Arc<UiState>>,
    ctx: RequestContext,
    Path(id): Path<String>,
    RawQuery(query): RawQuery,
) -> Reply {
    if let Some(reply) = limited(&ui, &ctx) {
        return reply;
    }
    let Some(link) = link_of_query(query.as_deref()) else {
        return gone(&ui, StatusCode::NOT_FOUND);
    };
    if !approvals::valid_id(&id) {
        return gone(&ui, StatusCode::NOT_FOUND);
    }
    match ui.app.approvals.get_with_link(&id, &link, Utc::now()) {
        Some(v) => {
            let none = no_approvers(&ui).await;
            form_page(&ui, &v, &link, none, StatusCode::OK, None, "")
        }
        None => gone(&ui, StatusCode::NOT_FOUND),
    }
}

/// The checks every POST of this page starts with: the same-origin proof, a
/// well-formed form, a valid id and this approval's form token. Nothing is
/// decided before all of them pass. The link token is the next check
/// ([`approvals::ApprovalStore::get_with_link`]), once the form is known to
/// come from the page.
async fn begin(
    ui: &UiState,
    ctx: &RequestContext,
    transport: &Transport,
    request: Request,
    endpoint: &'static str,
    id: &str,
    allowed: &[&str],
) -> Result<Form, Reply> {
    let (parts, body) = request.into_parts();
    if !origin_ok(&parts.headers, transport) {
        return Err(ui.forbidden(ctx, endpoint, "origin_check_failed"));
    }
    let bad = || {
        ui.message(
            StatusCode::BAD_REQUEST,
            "Bad request",
            MSG_REQUEST_BAD,
            None,
        )
    };
    if !is_form_content_type(&parts.headers) {
        return Err(bad());
    }
    let Ok(bytes) = read_body(body, MAX_FORM_BYTES).await else {
        return Err(bad());
    };
    let Ok(mut form) = parse_form(&bytes, allowed) else {
        return Err(bad());
    };
    let token_ok = form.take("token").is_some_and(|t| {
        approvals::valid_id(id)
            && form_token_ok(&ui.form_key[..], id, &t, crate::approvers::unix_now())
    });
    if !token_ok {
        return Err(ui.forbidden(ctx, endpoint, "csrf_check_failed"));
    }
    Ok(form)
}

/// `POST /ui/approve/{id}/approve`: approve with an approver's code.
pub async fn link_approve_post(
    State(ui): State<Arc<UiState>>,
    ctx: RequestContext,
    Extension(transport): Extension<Transport>,
    Path(id): Path<String>,
    request: Request,
) -> Reply {
    if let Some(reply) = limited(&ui, &ctx) {
        return reply;
    }
    let mut form = match begin(
        &ui,
        &ctx,
        &transport,
        request,
        "/ui/approve/{id}/approve",
        &id,
        &[
            "token",
            "link",
            "approver",
            "code",
            "preset",
            "minutes",
            "not_before",
        ],
    )
    .await
    {
        Ok(form) => form,
        Err(reply) => return reply,
    };
    // Gone, or not the token of this approval's link: nothing is said, the
    // code is not looked at and no code is used up. A wrong token is not a
    // wrong code and does not count towards any approver's lock.
    let link = form.take("link").unwrap_or_default();
    let Some(open) = ui.app.approvals.get_with_link(&id, &link, Utc::now()) else {
        return gone(&ui, StatusCode::CONFLICT);
    };
    let none = no_approvers(&ui).await;
    // "Not before", read in the configured zone; not for a create or a
    // rotation. What was typed is kept in every page shown again after an
    // error (an empty field would approve for now).
    let not_before_text = form.take("not_before");
    let typed = not_before_text
        .as_ref()
        .map_or("", |t| t.as_str())
        .to_string();
    let again = |status: StatusCode, text: &str| {
        form_page(&ui, &open, &link, none, status, Some(text), &typed)
    };

    let name = form.take("approver").map(|n| n.trim().to_string());
    let code = form.take("code").map(|c| c.trim().to_string());
    let (Some(name), Some(code)) = (name, code) else {
        return again(StatusCode::BAD_REQUEST, MSG_MISSING);
    };
    if name.is_empty() || code.is_empty() {
        return again(StatusCode::BAD_REQUEST, MSG_MISSING);
    }

    // What is being approved: one operation once, or a grant of some length.
    // The length is checked before the code, so a mistyped one costs no code.
    let one_shot = open.is_one_shot();
    let not_before = match not_before_of(
        not_before_text.as_ref().map(|t| t.as_str()),
        ui.app.config.approval.zone(),
        Utc::now(),
    ) {
        Ok(Some(_))
            if matches!(
                open.kind,
                approvals::ApprovalKind::Create | approvals::ApprovalKind::Rotate
            ) =>
        {
            return again(
                StatusCode::BAD_REQUEST,
                "An approval to create or rotate a credential cannot wait for a later time.",
            );
        }
        Ok(nb) => nb,
        Err(text) => return again(StatusCode::BAD_REQUEST, &text),
    };
    let preset = form.take("preset");
    let custom = form.take("minutes");
    let minutes = if one_shot {
        if preset.is_some() || custom.is_some() {
            return again(
                StatusCode::BAD_REQUEST,
                "This approval has no duration: it covers one request.",
            );
        }
        None
    } else {
        let max = open.max_minutes;
        let checked = minutes_of(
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
        match checked {
            Ok(m) => Some(m),
            Err(refusal) => {
                let text = match refusal {
                    Refusal::Text(text) => text.to_string(),
                    Refusal::TooLong => too_long_text(max, open.max_item.as_deref()),
                    Refusal::Range => format!("The grant must last from 1 to {max} minutes."),
                };
                return again(StatusCode::BAD_REQUEST, &text);
            }
        }
    };

    match approval_service::verify_approver_code(&ui.app, caller(&ctx), &id, &name, &code).await {
        Ok(()) => {}
        Err(FerroError::ApproverLocked) => return again(StatusCode::TOO_MANY_REQUESTS, MSG_LOCKED),
        Err(FerroError::ApproverCodeInvalid) => {
            return again(StatusCode::FORBIDDEN, MSG_NOT_ACCEPTED)
        }
        Err(_) => {
            return ui.message(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Something went wrong",
                "Ferrowarden could not check the code. See the logs and try again.",
                None,
            )
        }
    }

    let result = match minutes {
        None => approval_service::approve_create(&ui.app, caller(&ctx), &id, not_before, &name)
            .await
            .map(|_| ()),
        Some(m) => approval_service::approve(&ui.app, caller(&ctx), &id, m, not_before, &name)
            .await
            .map(|_| ()),
    };
    match result {
        Ok(()) => {
            let notice = match (open.kind, one_shot) {
                (approvals::ApprovalKind::Create, _) => "approved_create",
                (approvals::ApprovalKind::Rotate, _) => "approved_rotate",
                (approvals::ApprovalKind::CardUse, _) => "approved_card",
                (approvals::ApprovalKind::Forward, true) => "approved_once",
                (approvals::ApprovalKind::Forward, false) => "approved",
                (approvals::ApprovalKind::SshExec, true) => "approved_ssh_once",
                (approvals::ApprovalKind::SshExec, false) => "approved_ssh",
            };
            ui.message(
                StatusCode::OK,
                "Approved",
                notice_text(notice).unwrap_or("Approved."),
                None,
            )
        }
        Err(FerroError::ApprovalNotPending) => gone(&ui, StatusCode::CONFLICT),
        Err(_) => ui.message(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Something went wrong",
            "Ferrowarden could not complete that. See the logs and try again.",
            None,
        ),
    }
}

/// `POST /ui/approve/{id}/deny`: deny, with no code.
pub async fn link_deny_post(
    State(ui): State<Arc<UiState>>,
    ctx: RequestContext,
    Extension(transport): Extension<Transport>,
    Path(id): Path<String>,
    request: Request,
) -> Reply {
    if let Some(reply) = limited(&ui, &ctx) {
        return reply;
    }
    let mut form = match begin(
        &ui,
        &ctx,
        &transport,
        request,
        "/ui/approve/{id}/deny",
        &id,
        &["token", "link"],
    )
    .await
    {
        Ok(form) => form,
        Err(reply) => return reply,
    };
    let link = form.take("link").unwrap_or_default();
    if ui
        .app
        .approvals
        .get_with_link(&id, &link, Utc::now())
        .is_none()
    {
        return gone(&ui, StatusCode::CONFLICT);
    }
    match approval_service::deny(&ui.app, caller(&ctx), &id, LINK_DENIER).await {
        Ok(_) => ui.message(
            StatusCode::OK,
            "Denied",
            notice_text("denied").unwrap_or("Denied."),
            None,
        ),
        Err(_) => gone(&ui, StatusCode::CONFLICT),
    }
}

#[cfg(test)]
mod token_tests {
    use super::*;

    /// A fresh random key for each test, so no key is written in the source.
    fn random_key() -> [u8; crate::digest::LEN] {
        let mut key = [0u8; crate::digest::LEN];
        getrandom::fill(&mut key).expect("random key");
        key
    }

    #[test]
    fn a_token_is_good_for_its_approval_until_it_expires() {
        let key = random_key();
        let t = form_token(&key, "abc", 2_000).unwrap();
        assert!(form_token_ok(&key, "abc", &t, 1_000));
        assert!(form_token_ok(&key, "abc", &t, 2_000));
        assert!(!form_token_ok(&key, "abc", &t, 2_001), "expired");
        assert!(!form_token_ok(&key, "abd", &t, 1_000), "another approval");
        assert!(
            !form_token_ok(&random_key(), "abc", &t, 1_000),
            "another key"
        );
    }

    #[test]
    fn a_changed_or_malformed_token_is_refused() {
        let key = random_key();
        let t = form_token(&key, "abc", 2_000).unwrap();
        let (_, tag) = t.split_once('.').unwrap();
        // The expiry cannot be moved.
        assert!(!form_token_ok(&key, "abc", &format!("9999.{tag}"), 1_000));
        // One digit of the tag changed.
        let mut flipped = tag.to_string();
        let last = if flipped.ends_with('0') { '1' } else { '0' };
        flipped.pop();
        flipped.push(last);
        assert!(!form_token_ok(
            &key,
            "abc",
            &format!("2000.{flipped}"),
            1_000
        ));
        for bad in [
            "",
            ".",
            "2000",
            "2000.",
            "x.y",
            "2000.zz",
            &format!("2000.{}", "g".repeat(64)),
        ] {
            assert!(!form_token_ok(&key, "abc", bad, 1_000), "{bad}");
        }
    }

    #[test]
    fn a_tag_that_splits_a_multibyte_character_is_refused_not_a_panic() {
        let key = random_key();
        // 64 bytes: 'a', a two-byte character, then 61 more: the second pair
        // of hex digits would start inside the character.
        let tag = format!("a\u{e9}{}", "a".repeat(61));
        assert_eq!(tag.len(), 64);
        assert!(!form_token_ok(&key, "abc", &format!("2000.{tag}"), 1_000));
    }
}
