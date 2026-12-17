//! Route handlers of the admin UI.
//!
//! The order of checks in every POST is the same, and deliberate:
//! 1. origin (same-origin proof) -> 403,
//! 2. content type, size and strict parse of the form -> 400,
//! 3. CSRF token -> 403,
//! 4. lockouts -> 429 (before any key derivation or upstream call),
//! 5. only then the work.
//!
//! Vaultwarden's words never reach a page or an event: the pages say one of a
//! few fixed things.

use std::sync::Arc;

use askama::Template;
use axum::{
    body::Body,
    extract::{Extension, Path, Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode, Uri},
    response::{IntoResponse, Response},
};
use zeroize::Zeroizing;

use crate::events::{Action, Outcome, Reason, SecurityEvent};
use crate::middleware::request_context::RequestContext;
use crate::ui::crypto::{self, Kdf};
use crate::ui::kv_login::{self, KvError, Login};
use crate::ui::local_accounts;
use crate::ui::lockout::LockedBy;
use crate::ui::pages::{
    InsecurePage, LocalLoginPage, LoginPage, ManagedView, MessagePage, Nav, NotifySenderRow,
    NotifyTestView, NotifyView, ProviderOption, RotationView, StatusPage, SudoInfo, TwoFactorPage,
};
use crate::ui::session::{
    random_token, secrets_equal, Lookup, Method, PendingCheck, PendingLogin, PendingSetError,
    SessionView,
};
use crate::ui::vw_login::{LoginOutcome, Provider, TwoFactorRequired, VwError};
use crate::ui::web::{
    clear_cookie, cookie_value, is_form_content_type, origin_ok, parse_form, read_body, safe_next,
    set_cookie, Form, Transport, LOGIN_COOKIE, LOGIN_COOKIE_MAX_AGE, MAX_FORM_BYTES,
    PENDING_COOKIE, PENDING_COOKIE_MAX_AGE, SESSION_COOKIE,
};
use crate::ui::{lock, UiState};
use crate::vault::Vault;

// ── Fixed texts ───────────────────────────────────────────────────────────────

const MSG_INVALID: &str = "Invalid password or code.";
const MSG_LOCKED: &str = "Too many attempts. Try again later.";
const MSG_TOO_MANY_PENDING: &str =
    "Too many sign-ins are waiting for their second factor. Wait a few minutes and try again.";
const MSG_BUSY: &str = "Another sign-in is being checked. Wait a moment and try again.";
const MSG_UPSTREAM: &str =
    "Ferrowarden could not complete the sign-in with Vaultwarden. Try again later.";
const MSG_KV_NOT_AUTHORIZED: &str = "This account may not administer Ferrowarden.";
const MSG_KV_NO_MFA: &str = "This account has no second factor set up, and the admin UI requires one. Add login MFA (an authenticator app) to the account in the store.";
const MSG_REJECTED: &str = "The request was rejected. Go back, reload the page and try again.";
const MSG_BAD_REQUEST: &str = "The request could not be understood.";
const MSG_NO_SUPPORTED_FACTOR: &str = "This account requires a second factor that the admin UI \
cannot complete. The UI supports an authenticator app (TOTP), an email code or a YubiKey OTP. \
Add one of them to the account, or sign in another way.";

/// The `?m=` values the login page understands: a fixed list, never echoed.
fn login_notice(code: &str) -> Option<&'static str> {
    match code {
        "expired" => Some("That sign-in expired or was cancelled. Start again."),
        "failed" => Some(MSG_INVALID),
        "logged_out" => Some("You have been signed out."),
        "session" => Some("Your session ended. Sign in again."),
        "sudo" => Some("Sign in again to continue."),
        _ => None,
    }
}

// ── Response plumbing ─────────────────────────────────────────────────────────

pub struct Reply {
    pub(super) status: StatusCode,
    body: Option<String>,
    location: Option<String>,
    cookies: Vec<String>,
}

impl Reply {
    pub(super) fn html(status: StatusCode, body: String) -> Self {
        Self {
            status,
            body: Some(body),
            location: None,
            cookies: Vec::new(),
        }
    }

    pub(super) fn redirect(location: &str) -> Self {
        Self {
            status: StatusCode::SEE_OTHER,
            body: None,
            location: Some(location.to_string()),
            cookies: Vec::new(),
        }
    }

    pub(super) fn cookie(mut self, cookie: String) -> Self {
        self.cookies.push(cookie);
        self
    }

    pub(super) fn clear(self, name: &str) -> Self {
        self.cookie(clear_cookie(name))
    }
}

impl IntoResponse for Reply {
    fn into_response(self) -> Response {
        let has_body = self.body.is_some();
        let mut response = Response::new(match self.body {
            Some(body) => Body::from(body),
            None => Body::empty(),
        });
        *response.status_mut() = self.status;
        let headers = response.headers_mut();
        if has_body {
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            );
        }
        if let Some(location) = self.location {
            if let Ok(value) = HeaderValue::from_str(&location) {
                headers.insert(header::LOCATION, value);
            }
        }
        for cookie in self.cookies {
            // Cookie values here are base64url tokens: always valid header text.
            if let Ok(value) = HeaderValue::from_str(&cookie) {
                headers.append(header::SET_COOKIE, value);
            }
        }
        response
    }
}

pub(super) fn page(status: StatusCode, rendered: askama::Result<String>) -> Reply {
    match rendered {
        Ok(body) => Reply::html(status, body),
        // Never show the template error: it could quote template source.
        Err(_) => Reply::html(
            StatusCode::INTERNAL_SERVER_ERROR,
            "<!doctype html><title>Error</title><h1>Internal error</h1>".to_string(),
        ),
    }
}

/// Plain page for a request that arrived over plain HTTP.
pub fn insecure_page(ui: &UiState) -> Response {
    page(
        StatusCode::BAD_REQUEST,
        InsecurePage {
            css_path: &ui.css_path,
            nav: None,
        }
        .render(),
    )
    .into_response()
}

impl UiState {
    pub(super) fn message(
        &self,
        status: StatusCode,
        heading: &str,
        message: &str,
        link: Option<(&str, &str)>,
    ) -> Reply {
        page(
            status,
            MessagePage {
                css_path: &self.css_path,
                nav: None,
                heading,
                message,
                link: link.map(|l| l.0),
                link_label: link.map(|l| l.1).unwrap_or(""),
            }
            .render(),
        )
    }

    pub(super) fn internal_error(&self) -> Reply {
        self.message(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Something went wrong",
            "Ferrowarden could not process the request. Try again.",
            Some(("/ui/login", "Back to sign in")),
        )
    }

    /// The password was right but its pending login could not be stored: no
    /// random id (an internal error), or too many other users are mid-sign-in
    /// (refused, with an event; nobody else's pending login is touched).
    fn pending_refused(
        &self,
        ctx: &RequestContext,
        method: Method,
        error: PendingSetError,
    ) -> Reply {
        match error {
            PendingSetError::Random => self.internal_error(),
            PendingSetError::Full => {
                self.login_event_as(
                    ctx,
                    method,
                    None,
                    Outcome::Failure,
                    Some(Reason::LoginLockedOut),
                    None,
                    StatusCode::TOO_MANY_REQUESTS,
                );
                self.message(
                    StatusCode::TOO_MANY_REQUESTS,
                    "Sign-in busy",
                    MSG_TOO_MANY_PENDING,
                    Some(("/ui/login", "Back to sign in")),
                )
            }
        }
    }

    fn back_to_login(&self, status: StatusCode, heading: &str, message: &str) -> Reply {
        self.message(
            status,
            heading,
            message,
            Some(("/ui/login", "Back to sign in")),
        )
    }

    // ── events ───────────────────────────────────────────────────────────────

    /// A `ui_login` event of the Vaultwarden sign-in.
    fn login_event(
        &self,
        ctx: &RequestContext,
        outcome: Outcome,
        reason: Option<Reason>,
        provider: Option<Provider>,
        status: StatusCode,
    ) {
        self.login_event_as(
            ctx,
            Method::Vaultwarden,
            None,
            outcome,
            reason,
            provider,
            status,
        );
    }

    /// A `ui_login` event of a sign-in by `method`. `account` (the username,
    /// after validation) goes in only on a success and on a refusal of an
    /// account whose password was right: never on another failure, because a
    /// password typed into the username box must not reach the log.
    #[allow(clippy::too_many_arguments)]
    fn login_event_as(
        &self,
        ctx: &RequestContext,
        method: Method,
        account: Option<&str>,
        outcome: Outcome,
        reason: Option<Reason>,
        provider: Option<Provider>,
        status: StatusCode,
    ) {
        let mut event = SecurityEvent::new(Action::UiLogin)
            .request(ctx)
            .outcome(outcome)
            .status(status.as_u16())
            .detail("method", method.name());
        if let Some(reason) = reason {
            event = event.reason(reason);
        }
        if let Some(provider) = provider {
            event = event.detail("provider", provider.name());
        }
        if let Some(account) = account {
            event = event.detail("account", account);
        }
        // A sign-in goes in the audit journal; a refused one does not, or
        // anybody who can reach the login page could fill it.
        if outcome == Outcome::Success {
            self.app.emit_noted(event);
        } else {
            self.app.events.emit(event);
        }
    }

    fn locked_event(&self, ctx: &RequestContext, by: LockedBy, provider: Option<Provider>) {
        self.locked_event_as(ctx, Method::Vaultwarden, by, provider);
    }

    fn locked_event_as(
        &self,
        ctx: &RequestContext,
        method: Method,
        by: LockedBy,
        provider: Option<Provider>,
    ) {
        let mut event = SecurityEvent::new(Action::UiLogin)
            .request(ctx)
            .outcome(Outcome::Failure)
            .reason(Reason::LoginLockedOut)
            .status(StatusCode::TOO_MANY_REQUESTS.as_u16())
            .detail("scope", by.as_str())
            .detail("method", method.name());
        if let Some(provider) = provider {
            event = event.detail("provider", provider.name());
        }
        self.app.events.emit(event);
    }

    /// A POST refused for CSRF or origin reasons (403).
    pub(super) fn rejected_event(
        &self,
        ctx: &RequestContext,
        endpoint: &'static str,
        why: &'static str,
    ) {
        self.app.events.emit(
            SecurityEvent::new(Action::RequestRejected)
                .request(ctx)
                .reason(Reason::InvalidRequest)
                .status(StatusCode::FORBIDDEN.as_u16())
                .detail("endpoint", endpoint)
                .detail("error", why),
        );
    }

    pub(super) fn forbidden(
        &self,
        ctx: &RequestContext,
        endpoint: &'static str,
        why: &'static str,
    ) -> Reply {
        self.rejected_event(ctx, endpoint, why);
        self.message(
            StatusCode::FORBIDDEN,
            "Request rejected",
            MSG_REJECTED,
            Some(("/ui/login", "Back to sign in")),
        )
    }

    // ── pages ────────────────────────────────────────────────────────────────

    /// The pre-session CSRF token for a form: the browser's current one, so a
    /// second tab or a re-rendered page keeps working, or a fresh one. The
    /// cookie is (re)issued either way, which also renews its lifetime.
    fn login_token(headers: &HeaderMap) -> Option<Zeroizing<String>> {
        match cookie_value(headers, LOGIN_COOKIE) {
            Some(existing) if existing.len() == 43 => Some(Zeroizing::new(existing.to_string())),
            _ => random_token(),
        }
    }

    /// The login form (the master password).
    fn login_page(
        &self,
        headers: &HeaderMap,
        status: StatusCode,
        error: Option<&str>,
        notice: Option<&str>,
        next: Option<&str>,
    ) -> Reply {
        self.login_form(headers, status, error, notice, next, None)
    }

    /// The login form of the KV store: a username and a password.
    async fn kv_login_page(
        &self,
        headers: &HeaderMap,
        status: StatusCode,
        error: Option<&str>,
        notice: Option<&str>,
        next: Option<&str>,
    ) -> Reply {
        let store = self.kv_store_name().await;
        self.login_form(headers, status, error, notice, next, Some(store))
    }

    /// The sign-in form of the backend in use.
    async fn sign_in_page(
        &self,
        headers: &HeaderMap,
        status: StatusCode,
        error: Option<&str>,
        notice: Option<&str>,
        next: Option<&str>,
    ) -> Reply {
        if self.kv.is_some() {
            self.kv_login_page(headers, status, error, notice, next)
                .await
        } else {
            self.login_page(headers, status, error, notice, next)
        }
    }

    /// The sign-in form of the local accounts: a name, a password and a code.
    fn local_login_page(
        &self,
        headers: &HeaderMap,
        status: StatusCode,
        error: Option<&str>,
        notice: Option<&str>,
        next: Option<&str>,
    ) -> Reply {
        let Some(token) = Self::login_token(headers) else {
            return self.internal_error();
        };
        page(
            status,
            LocalLoginPage {
                css_path: &self.css_path,
                csrf: &token,
                error,
                notice,
                next,
            }
            .render(),
        )
        .cookie(set_cookie(LOGIN_COOKIE, &token, Some(LOGIN_COOKIE_MAX_AGE)))
    }

    /// The form of the sign-in the browser is on: the local one, or the
    /// backend's.
    async fn form_page(
        &self,
        local: bool,
        headers: &HeaderMap,
        status: StatusCode,
        error: Option<&str>,
        notice: Option<&str>,
        next: Option<&str>,
    ) -> Reply {
        if local {
            self.local_login_page(headers, status, error, notice, next)
        } else {
            self.sign_in_page(headers, status, error, notice, next)
                .await
        }
    }

    /// What the store is called on the page: the server's own name, learned
    /// from it (unauthenticated) when it was not known yet.
    async fn kv_store_name(&self) -> &'static str {
        let known = self
            .app
            .vault
            .backend_status()
            .await
            .and_then(|s| s["flavour"].as_str().map(str::to_string));
        let flavour = match known.as_deref() {
            Some("openbao") => "openbao",
            Some("vault") => "vault",
            _ => self.app.vault.server_flavour().await.unwrap_or("unknown"),
        };
        match flavour {
            "openbao" => "OpenBao",
            "vault" => "HashiCorp Vault",
            _ => "KV store",
        }
    }

    fn login_form(
        &self,
        headers: &HeaderMap,
        status: StatusCode,
        error: Option<&str>,
        notice: Option<&str>,
        next: Option<&str>,
        kv_store: Option<&str>,
    ) -> Reply {
        let Some(token) = Self::login_token(headers) else {
            return self.internal_error();
        };
        page(
            status,
            LoginPage {
                css_path: &self.css_path,
                csrf: &token,
                error,
                notice,
                next,
                kv_store,
                local_accounts: self.local.is_some(),
            }
            .render(),
        )
        .cookie(set_cookie(LOGIN_COOKIE, &token, Some(LOGIN_COOKIE_MAX_AGE)))
    }

    /// The second-factor form for the pending login `id`.
    fn twofa_page(
        &self,
        ctx: &RequestContext,
        headers: &HeaderMap,
        selected: Option<Provider>,
        status: StatusCode,
        error: Option<&str>,
        notice: Option<&str>,
    ) -> Reply {
        let now = self.now();
        let Some(pending_id) = cookie_value(headers, PENDING_COOKIE) else {
            return self.pending_gone(&PendingCheck::Missing);
        };
        let (providers, hint) = {
            let mut slot = lock(&self.pending);
            match slot.peek(pending_id, ctx.client_ip, now) {
                // A KV sign-in has one second factor: the authenticator app.
                Ok(p) if p.is_kv() => (vec![Provider::Authenticator], None),
                Ok(p) => (p.providers().to_vec(), p.email_hint().map(str::to_string)),
                Err(check) => return self.pending_gone(&check),
            }
        };
        let selected = selected
            .filter(|s| providers.contains(s))
            .or_else(|| providers.first().copied());
        let Some(selected) = selected else {
            return self.internal_error();
        };
        let Some(token) = Self::login_token(headers) else {
            return self.internal_error();
        };
        let options = providers
            .iter()
            .map(|p| ProviderOption {
                id: p.id(),
                label: p.label(),
                selected: *p == selected,
            })
            .collect();
        page(
            status,
            TwoFactorPage {
                css_path: &self.css_path,
                csrf: &token,
                error,
                notice,
                providers: options,
                selected_id: selected.id(),
                selected_label: selected.label(),
                is_email: selected == Provider::Email,
                is_yubikey: selected == Provider::YubiKey,
                email_hint: if selected == Provider::Email {
                    hint.as_deref()
                } else {
                    None
                },
            }
            .render(),
        )
        .cookie(set_cookie(LOGIN_COOKIE, &token, Some(LOGIN_COOKIE_MAX_AGE)))
    }

    /// The pending login is gone, expired or belongs to another address: back
    /// to the password form with a fixed message. (The slot itself is left
    /// alone for a wrong-address request.)
    fn pending_gone(&self, _check: &PendingCheck) -> Reply {
        Reply::redirect("/ui/login?m=expired").clear(PENDING_COOKIE)
    }

    // ── sessions ─────────────────────────────────────────────────────────────

    /// Who is calling? Emits `ui_session_expired` when it finds a session
    /// that ran out.
    pub(super) fn authenticate(&self, headers: &HeaderMap, ctx: &RequestContext) -> Auth {
        let Some(id) = cookie_value(headers, SESSION_COOKIE) else {
            return Auth::None;
        };
        let lookup = lock(&self.sessions).lookup(id, self.now());
        match lookup {
            Lookup::Valid(view) => Auth::Session(view),
            Lookup::Expired => {
                self.app
                    .events
                    .emit(SecurityEvent::new(Action::UiSessionExpired).request(ctx));
                Auth::Expired
            }
            Lookup::Missing => Auth::None,
        }
    }

    /// A session, or the redirect that sends the browser to sign in.
    pub(super) fn require_session(
        &self,
        headers: &HeaderMap,
        ctx: &RequestContext,
    ) -> Result<SessionView, Reply> {
        match self.authenticate(headers, ctx) {
            Auth::Session(view) => Ok(view),
            Auth::Expired => Err(Reply::redirect("/ui/login?m=session").clear(SESSION_COOKIE)),
            Auth::None => Err(Reply::redirect("/ui/login")),
        }
    }

    /// The sudo window: a sensitive action needs a sign-in within the last
    /// ten minutes. If it is stale, the redirect to sign in again, which
    /// brings the browser back to `next` afterwards. Used on the GET of a
    /// sensitive form and on its POST.
    pub(super) fn require_sudo(&self, view: &SessionView, next: &str) -> Result<(), Reply> {
        if view.sudo_active(self.now()) {
            return Ok(());
        }
        // `next` is built from fixed paths and a validated key id; it goes
        // through the same validator as one read from the query, so the
        // redirect can never carry anything else.
        let login = view.method.login_path();
        let target = match safe_next(next) {
            Some(next) => format!("{login}?m=sudo&next={next}"),
            None => format!("{login}?m=sudo"),
        };
        Err(Reply::redirect(&target))
    }

    /// Approvals waiting for a decision (the count in the navigation).
    pub(super) fn pending_approvals(&self) -> usize {
        self.app.approvals.counts(chrono::Utc::now()).0
    }

    /// "Signed in N minutes ago" and the sudo state, for pages with
    /// sensitive actions.
    pub(super) fn sudo_info(&self, view: &SessionView) -> SudoInfo {
        let now = self.now();
        let minutes = view.signed_in_minutes(now);
        SudoInfo {
            active: view.sudo_active(now),
            signed_in: match minutes {
                0 => "just now".to_string(),
                1 => "1 minute ago".to_string(),
                n => format!("{n} minutes ago"),
            },
        }
    }

    /// A message page inside the signed-in frame (with the navigation).
    pub(super) async fn message_in(
        &self,
        view: &SessionView,
        status: StatusCode,
        heading: &str,
        message: &str,
        link: Option<(&str, &str)>,
    ) -> Reply {
        let email = self.session_account(view).await;
        page(
            status,
            MessagePage {
                css_path: &self.css_path,
                nav: Some(Nav {
                    current: "",
                    pending_approvals: self.pending_approvals(),
                    account_email: &email,
                    csrf: &view.csrf,
                    local_accounts: self.local.is_some(),
                }),
                heading,
                message,
                link: link.map(|l| l.0),
                link_label: link.map(|l| l.1).unwrap_or(""),
            }
            .render(),
        )
    }

    /// Start a session after a verified sign-in: new id (rotation), the old
    /// session and any pending login are gone, the login cookie is cleared.
    /// The browser goes to `next` if it passes `safe_next` again, else to
    /// the status page.
    fn start_session(
        &self,
        ctx: &RequestContext,
        headers: &HeaderMap,
        provider: Option<Provider>,
        next: Option<&str>,
        clear_pending: bool,
    ) -> Reply {
        self.start_session_as(
            ctx,
            headers,
            Method::Vaultwarden,
            None,
            provider,
            next,
            clear_pending,
        )
    }

    /// [`start_session`](Self::start_session) for a sign-in by `method` as
    /// `account` (the username of a KV or local account).
    #[allow(clippy::too_many_arguments)]
    fn start_session_as(
        &self,
        ctx: &RequestContext,
        headers: &HeaderMap,
        method: Method,
        account: Option<&str>,
        provider: Option<Provider>,
        next: Option<&str>,
        clear_pending: bool,
    ) -> Reply {
        let now = self.now();
        let created = {
            let mut sessions = lock(&self.sessions);
            if let Some(old) = cookie_value(headers, SESSION_COOKIE) {
                sessions.destroy(old);
            }
            sessions.create_for(now, method, account.map(str::to_string))
        };
        let Some((id, _csrf)) = created else {
            return self.internal_error();
        };
        // The password-only path ends the pending sign-in of THIS browser (the
        // one its pending cookie names), if it has one, and no other: another
        // browser's pending login stays. The second-factor path has already
        // consumed its own, and must not clear one that a newer password step
        // has stored since.
        if clear_pending {
            if let Some(own) = cookie_value(headers, PENDING_COOKIE) {
                lock(&self.pending).clear_if(own);
            }
        }
        lock(&self.lockouts).record_success(ctx.client_ip);
        self.login_event_as(
            ctx,
            method,
            account,
            Outcome::Success,
            None,
            provider,
            StatusCode::SEE_OTHER,
        );
        let target = next
            .and_then(safe_next)
            .unwrap_or_else(|| "/ui/".to_string());
        Reply::redirect(&target)
            .cookie(set_cookie(SESSION_COOKIE, &id, None))
            .clear(PENDING_COOKIE)
            .clear(LOGIN_COOKIE)
    }

    // ── form handling ────────────────────────────────────────────────────────

    /// Steps 2 of the POST order: content type, bounded read, strict parse.
    async fn read_form(
        &self,
        headers: &HeaderMap,
        body: Body,
        allowed: &[&str],
    ) -> Result<Form, Reply> {
        let bad =
            || Err(self.back_to_login(StatusCode::BAD_REQUEST, "Bad request", MSG_BAD_REQUEST));
        if !is_form_content_type(headers) {
            return bad();
        }
        let Ok(bytes) = read_body(body, MAX_FORM_BYTES).await else {
            return bad();
        };
        match parse_form(&bytes, allowed) {
            Ok(form) => Ok(form),
            Err(_) => bad(),
        }
    }
}

pub(super) enum Auth {
    Session(SessionView),
    Expired,
    None,
}

/// The pre-session CSRF check: the cookie value and the form field must match.
fn login_csrf_ok(headers: &HeaderMap, field: Option<&Zeroizing<String>>) -> bool {
    match (cookie_value(headers, LOGIN_COOKIE), field) {
        (Some(cookie), Some(field)) => secrets_equal(cookie, field),
        _ => false,
    }
}

// ── GET / and unknown paths ───────────────────────────────────────────────────

pub async fn root() -> Reply {
    Reply::redirect("/ui/")
}

pub async fn fallback(
    State(ui): State<Arc<UiState>>,
    ctx: RequestContext,
    uri: Uri,
    headers: HeaderMap,
) -> Reply {
    let path = uri.path();
    // The local sign-in is routed only when the accounts are on: without
    // them it is a 404 for everyone, signed in or not.
    if path == "/ui/login/local" {
        return ui.message(
            StatusCode::NOT_FOUND,
            "Not found",
            "There is nothing here.",
            None,
        );
    }
    if path == "/ui" || path.starts_with("/ui/") {
        return match ui.require_session(&headers, &ctx) {
            Ok(view) => {
                ui.message_in(
                    &view,
                    StatusCode::NOT_FOUND,
                    "Not found",
                    "There is nothing here.",
                    Some(("/ui/", "Status")),
                )
                .await
            }
            Err(redirect) => redirect,
        };
    }
    ui.message(
        StatusCode::NOT_FOUND,
        "Not found",
        "There is nothing here.",
        None,
    )
}

/// A static asset: no session needed, cached for a day. (`nosniff` and the
/// other security headers are added by the gate for every response.)
fn asset(body: Body, content_type: &'static str) -> Response {
    let mut response = Response::new(body);
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=86400"),
    );
    response
}

/// `/ui/static/{file}`: the stylesheet (under its content-hashed name), the
/// font and the icons. Anything else is a 404.
pub async fn static_file(State(ui): State<Arc<UiState>>, Path(file): Path<String>) -> Response {
    if file == ui.css_path.rsplit('/').next().unwrap_or_default() {
        return asset(Body::from(crate::ui::CSS), "text/css; charset=utf-8");
    }
    match file.as_str() {
        crate::ui::FONT_FILE => asset(Body::from(crate::ui::FONT), "font/woff2"),
        "favicon.ico" => asset(Body::from(crate::ui::FAVICON_ICO), "image/x-icon"),
        "favicon-32.png" => asset(Body::from(crate::ui::FAVICON_32), "image/png"),
        "apple-touch-icon.png" => asset(Body::from(crate::ui::APPLE_TOUCH_ICON), "image/png"),
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

/// `/favicon.ico`: browsers ask for it at the root whatever the page says.
pub async fn favicon() -> Response {
    asset(Body::from(crate::ui::FAVICON_ICO), "image/x-icon")
}

// ── Status page ───────────────────────────────────────────────────────────────

pub async fn index(
    State(ui): State<Arc<UiState>>,
    ctx: RequestContext,
    Extension(transport): Extension<Transport>,
    headers: HeaderMap,
) -> Reply {
    let view = match ui.authenticate(&headers, &ctx) {
        Auth::Session(view) => view,
        Auth::Expired => return Reply::redirect("/ui/login?m=session").clear(SESSION_COOKIE),
        Auth::None => return Reply::redirect("/ui/login"),
    };
    status_page(&ui, &view, &transport, None).await
}

/// The status page for a signed-in session. `test` is the outcome of a test
/// notification, shown above the Notifications section.
pub(super) async fn status_page(
    ui: &UiState,
    view: &SessionView,
    transport: &Transport,
    test: Option<NotifyTestView>,
) -> Reply {
    let email = ui.session_account(view).await;
    let nav = Nav {
        current: "status",
        pending_approvals: ui.pending_approvals(),
        account_email: &email,
        csrf: &view.csrf,
        local_accounts: ui.local.is_some(),
    };
    let vault_locked = ui.app.is_locked().await;
    let credential_count = ui.app.credentials.read().await.len();
    let key_count = ui.app.agent_keys.read().await.len();
    let last_sync = ui
        .app
        .vault
        .status()
        .await
        .ok()
        .and_then(|s| s.last_sync)
        .unwrap_or_else(|| "unknown".to_string());
    let remaining = view.expires_at.saturating_duration_since(ui.now());
    let expires = chrono::Utc::now()
        + chrono::Duration::from_std(remaining).unwrap_or_else(|_| chrono::Duration::zero());
    let expires = expires.format("%Y-%m-%d %H:%M UTC").to_string();

    let snapshot = ui.app.notify.snapshot();
    let notify = NotifyView {
        enabled: snapshot.enabled(),
        sent: snapshot.sent(),
        failed: snapshot.failed(),
        suppressed: snapshot.suppressed,
        dropped: snapshot.dropped,
        categories: snapshot.categories.join(", "),
        senders: snapshot
            .senders
            .into_iter()
            .map(|s| NotifySenderRow {
                kind: s.kind,
                host: s.host,
                sent: s.sent,
                failed: s.failed,
            })
            .collect(),
        test,
    };

    let managed = managed_view(&ui.app).await;
    let counts = crate::reminders::counts(&*ui.app.credentials.read().await, chrono::Utc::now());
    let rotation = RotationView {
        enabled: ui.app.config.reminders.enabled,
        check_at: ui.app.config.reminders.check_at.trim().to_string(),
        due: counts.due,
        overdue: counts.overdue,
        pending: counts.pending,
    };
    page(
        StatusCode::OK,
        StatusPage {
            css_path: &ui.css_path,
            nav: Some(nav),
            account_email: &email,
            vault_locked,
            vault_backend: ui.app.vault.name(),
            credential_count,
            last_sync: &last_sync,
            version: env!("CARGO_PKG_VERSION"),
            https: transport.secure,
            api_tls: ui.app.config.tls_enabled,
            key_count,
            events_dropped: ui.app.events.dropped_total(),
            session_expires: &expires,
            csrf: &view.csrf,
            notify,
            managed,
            cards_enabled: ui.app.config.vault.allow_cards,
            rotation,
            // What Ferrowarden loaded at startup, not the file now: a bundle
            // renewed since is not trusted until a restart.
            stores_unconfirmed: crate::durability::unconfirmed(),
            journal: ui.app.journal.status(),
            archive: ui.app.archive_status(),
            ssh_targets_disabled: crate::api::ssh_targets::disabled_names(&ui.app).await,
            ca_renewal_due: crate::pki::startup_ca_status()
                .filter(|c| c.renewal_due)
                .and_then(|c| c.latest_not_after_rfc3339())
                .map(|t| t.chars().take(10).collect()),
        }
        .render(),
    )
}

/// The managed collection as the status page shows it.
async fn managed_view(app: &crate::state::AppState) -> ManagedView {
    use crate::vault::model::ManagedState;
    let setting = app.config.vault.managed_setting().is_some();
    match app.vault.managed_collection().await {
        Ok(ManagedState::Off) => ManagedView {
            configured: false,
            usable: false,
            name: String::new(),
            id: String::new(),
            problem: String::new(),
        },
        Ok(ManagedState::Usable(c)) => ManagedView {
            configured: true,
            usable: true,
            name: c.name,
            id: c.id,
            problem: String::new(),
        },
        Ok(ManagedState::Unavailable { setting, problem }) => ManagedView {
            configured: true,
            usable: false,
            name: setting,
            id: String::new(),
            problem: problem.describe().to_string(),
        },
        Err(_) => ManagedView {
            configured: setting,
            usable: false,
            name: app.config.vault.managed_setting().unwrap_or_default(),
            id: String::new(),
            problem: "the vault is locked, so it is not known yet".to_string(),
        },
    }
}

// ── Sign-in: password ─────────────────────────────────────────────────────────

pub async fn login_get(
    State(ui): State<Arc<UiState>>,
    ctx: RequestContext,
    headers: HeaderMap,
    uri: Uri,
) -> Reply {
    login_get_for(&ui, &ctx, &headers, &uri, false).await
}

/// GET of a sign-in page: the backend's (`local` false) or the local one.
async fn login_get_for(
    ui: &UiState,
    ctx: &RequestContext,
    headers: &HeaderMap,
    uri: &Uri,
    local: bool,
) -> Reply {
    // `?m=` picks a fixed message; `?next=` is where to go after signing in.
    // Anything else, or a bad `next`, is ignored.
    let (code, next) = match uri
        .query()
        .and_then(|q| parse_form(q.as_bytes(), &["m", "next"]).ok())
    {
        Some(mut f) => (f.take("m"), f.take("next").and_then(|n| safe_next(&n))),
        None => (None, None),
    };
    match ui.authenticate(headers, ctx) {
        Auth::Session(view) => {
            // A current sign-in needs no form. A stale one does when the
            // browser came for a specific page that needs a recent sign-in.
            match &next {
                Some(next) if view.sudo_active(ui.now()) => return Reply::redirect(next),
                Some(_) => {}
                None => return Reply::redirect("/ui/"),
            }
        }
        Auth::Expired => {
            return ui
                .form_page(
                    local,
                    headers,
                    StatusCode::OK,
                    None,
                    login_notice("session"),
                    next.as_deref(),
                )
                .await
                .clear(SESSION_COOKIE)
        }
        Auth::None => {}
    }
    let notice = code.and_then(|m| login_notice(&m));
    ui.form_page(
        local,
        headers,
        StatusCode::OK,
        None,
        notice,
        next.as_deref(),
    )
    .await
}

pub async fn login_post(
    State(ui): State<Arc<UiState>>,
    ctx: RequestContext,
    Extension(transport): Extension<Transport>,
    request: Request,
) -> Reply {
    if ui.kv.is_some() {
        return kv_login_post(&ui, &ctx, &transport, request).await;
    }
    let (parts, body) = request.into_parts();
    let headers = &parts.headers;

    if !origin_ok(headers, &transport) {
        return ui.forbidden(&ctx, "/ui/login", "origin_check_failed");
    }
    let mut form = match ui
        .read_form(headers, body, &["csrf", "password", "next"])
        .await
    {
        Ok(form) => form,
        Err(reply) => return reply,
    };
    let csrf = form.take("csrf");
    if !login_csrf_ok(headers, csrf.as_ref()) {
        return ui.forbidden(&ctx, "/ui/login", "csrf_check_failed");
    }
    let Some(password) = form.take("password") else {
        return ui.back_to_login(StatusCode::BAD_REQUEST, "Bad request", MSG_BAD_REQUEST);
    };
    // Validated again: the hidden field is as tamperable as a query string.
    let next = form.take("next").and_then(|n| safe_next(&n));
    drop(form);

    // Lockouts come first: no key derivation, no upstream call.
    let ip = ctx.client_ip;
    let locked = lock(&ui.lockouts).check_password(ip, ui.now());
    if let Err(by) = locked {
        ui.locked_event(&ctx, by, None);
        return ui.message(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many attempts",
            MSG_LOCKED,
            None,
        );
    }

    if password.is_empty() {
        return ui.login_page(
            headers,
            StatusCode::BAD_REQUEST,
            Some("Enter the master password."),
            None,
            next.as_deref(),
        );
    }

    // One verification at a time (see `UiState::login_gate`). A concurrent
    // submission is refused before any work; it is not counted as a failure.
    let Ok(verifying) = ui.login_gate.clone().try_acquire_owned() else {
        ui.login_event(
            &ctx,
            Outcome::Failure,
            Some(Reason::LoginLockedOut),
            None,
            StatusCode::TOO_MANY_REQUESTS,
        );
        return ui.message(
            StatusCode::TOO_MANY_REQUESTS,
            "Sign-in busy",
            MSG_BUSY,
            None,
        );
    };
    // The lockout is checked again now that this request is the only one
    // verifying: the check above came before the permit, so a failure that was
    // recorded while this request waited for it (the one before it holds the
    // permit until it has recorded) would otherwise let one more attempt in.
    if let Err(by) = lock(&ui.lockouts).check_password(ip, ui.now()) {
        drop(verifying);
        ui.locked_event(&ctx, by, None);
        return ui.message(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many attempts",
            MSG_LOCKED,
            None,
        );
    }

    let upstream_error = |status: StatusCode| {
        ui.login_event(
            &ctx,
            Outcome::Failure,
            Some(Reason::UpstreamError),
            None,
            status,
        );
        ui.back_to_login(status, "Sign-in unavailable", MSG_UPSTREAM)
    };
    let upstream_limited = || {
        ui.login_event(
            &ctx,
            Outcome::Failure,
            Some(Reason::UpstreamRateLimited),
            None,
            StatusCode::TOO_MANY_REQUESTS,
        );
        ui.message(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many attempts",
            MSG_LOCKED,
            None,
        )
    };

    let Some(email) = ui.account_email().await else {
        return upstream_error(StatusCode::BAD_GATEWAY);
    };
    let kdf: Kdf = match ui.vw.prelogin(&email).await {
        Ok(kdf) => kdf,
        Err(VwError::RateLimited) => return upstream_limited(),
        Err(VwError::Upstream) => return upstream_error(StatusCode::BAD_GATEWAY),
    };

    // Key derivation is CPU-heavy: off the async workers. The closure owns
    // the password and wipes it when it returns; only the hash comes back.
    //
    // The closure also owns the gate permit. A blocking task cannot be
    // stopped, so if this request is dropped (the client went away) the
    // derivation runs on, and the permit must stay with it: it is released
    // when the closure's result is dropped, i.e. when the derivation is over,
    // not when this future is. On the normal path the permit comes back with
    // the hash, so the gate still covers the token call below.
    let derive_email = email.clone();
    #[cfg(test)]
    let hook = lock(&ui.derive_hook).clone();
    let derived = tokio::task::spawn_blocking(move || {
        #[cfg(test)]
        if let Some(hook) = hook {
            hook();
        }
        (crypto::auth_hash(&password, &derive_email, kdf), verifying)
    })
    .await;
    let (auth_hash, _verifying) = match derived {
        Ok((Ok(hash), permit)) => (hash, permit),
        _ => return upstream_error(StatusCode::BAD_GATEWAY),
    };

    match ui.vw.token(&email, &auth_hash, None).await {
        Ok(LoginOutcome::Authenticated) => {
            ui.start_session(&ctx, headers, None, next.as_deref(), true)
        }
        Ok(LoginOutcome::TwoFactorRequired(two_factor)) => {
            begin_two_factor(&ui, &ctx, auth_hash, email, two_factor, next)
        }
        Ok(LoginOutcome::InvalidCredentials) => {
            lock(&ui.lockouts).record_failure(ip, ui.now());
            ui.login_event(
                &ctx,
                Outcome::Failure,
                Some(Reason::InvalidCredentials),
                None,
                StatusCode::UNAUTHORIZED,
            );
            ui.login_page(
                headers,
                StatusCode::UNAUTHORIZED,
                Some(MSG_INVALID),
                None,
                next.as_deref(),
            )
        }
        Err(VwError::RateLimited) => upstream_limited(),
        Err(VwError::Upstream) => upstream_error(StatusCode::BAD_GATEWAY),
    }
}

/// The password was right and a second factor is needed: park the hash in the
/// pending slot and send the browser to the second-factor page.
fn begin_two_factor(
    ui: &UiState,
    ctx: &RequestContext,
    auth_hash: Zeroizing<String>,
    email: String,
    two_factor: TwoFactorRequired,
    next: Option<String>,
) -> Reply {
    if two_factor.providers.is_empty() {
        // The password is right but nothing here can finish the login. The
        // hash is dropped (and wiped) with this function's arguments.
        ui.login_event(
            ctx,
            Outcome::Failure,
            Some(Reason::TwoFactorRequired),
            None,
            StatusCode::UNPROCESSABLE_ENTITY,
        );
        return ui.back_to_login(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Second factor not supported",
            MSG_NO_SUPPORTED_FACTOR,
        );
    }
    // `next` stays on the server, with the pending login, until the second
    // factor is verified.
    let login =
        PendingLogin::new(auth_hash, email, two_factor, ctx.client_ip, ui.now()).with_next(next);
    let id = match lock(&ui.pending).set(login) {
        Ok(id) => id,
        Err(error) => return ui.pending_refused(ctx, Method::Vaultwarden, error),
    };
    ui.login_event(
        ctx,
        Outcome::Unknown,
        Some(Reason::TwoFactorRequired),
        None,
        StatusCode::SEE_OTHER,
    );
    Reply::redirect("/ui/login/2fa").cookie(set_cookie(
        PENDING_COOKIE,
        &id,
        Some(PENDING_COOKIE_MAX_AGE),
    ))
}

// ── Sign-in: second factor ────────────────────────────────────────────────────

pub async fn twofa_get(
    State(ui): State<Arc<UiState>>,
    ctx: RequestContext,
    headers: HeaderMap,
    uri: Uri,
) -> Reply {
    let selected = uri
        .query()
        .and_then(|q| parse_form(q.as_bytes(), &["provider"]).ok())
        .and_then(|mut f| f.take("provider"))
        .and_then(|p| Provider::from_id(&p));
    ui.twofa_page(&ctx, &headers, selected, StatusCode::OK, None, None)
}

pub async fn twofa_post(
    State(ui): State<Arc<UiState>>,
    ctx: RequestContext,
    Extension(transport): Extension<Transport>,
    request: Request,
) -> Reply {
    let (parts, body) = request.into_parts();
    let headers = &parts.headers;

    if !origin_ok(headers, &transport) {
        return ui.forbidden(&ctx, "/ui/login/2fa", "origin_check_failed");
    }
    let mut form = match ui
        .read_form(headers, body, &["csrf", "provider", "action", "code"])
        .await
    {
        Ok(form) => form,
        Err(reply) => return reply,
    };
    let csrf = form.take("csrf");
    if !login_csrf_ok(headers, csrf.as_ref()) {
        return ui.forbidden(&ctx, "/ui/login/2fa", "csrf_check_failed");
    }
    let Some(pending_id) = cookie_value(headers, PENDING_COOKIE) else {
        return Reply::redirect("/ui/login?m=expired");
    };
    let provider = form.take("provider").and_then(|p| Provider::from_id(&p));
    let action = form.take("action");
    let code = form.take("code");
    drop(form);

    // A KV sign-in has one second factor and no provider to choose.
    let is_kv = lock(&ui.pending)
        .peek(pending_id, ctx.client_ip, ui.now())
        .is_ok_and(|p| p.is_kv());
    if is_kv {
        return kv_verify_code(
            &ui,
            &ctx,
            headers,
            pending_id,
            action.as_ref().map(|a| a.as_str()),
            code,
        )
        .await;
    }

    let Some(provider) = provider else {
        return ui.back_to_login(StatusCode::BAD_REQUEST, "Bad request", MSG_BAD_REQUEST);
    };
    // The provider must be one the server offered for this login.
    let offered = lock(&ui.pending)
        .peek(pending_id, ctx.client_ip, ui.now())
        .map(|p| p.offers(provider));
    match offered {
        Ok(true) => {}
        Ok(false) => {
            return ui.back_to_login(StatusCode::BAD_REQUEST, "Bad request", MSG_BAD_REQUEST)
        }
        Err(check) => return ui.pending_gone(&check),
    }

    match action.as_ref().map(|a| a.as_str()) {
        Some("send_email") if provider == Provider::Email => {
            send_email(&ui, &ctx, headers, pending_id).await
        }
        Some("verify") => verify_code(&ui, &ctx, headers, pending_id, provider, code).await,
        _ => ui.back_to_login(StatusCode::BAD_REQUEST, "Bad request", MSG_BAD_REQUEST),
    }
}

async fn send_email(
    ui: &UiState,
    ctx: &RequestContext,
    headers: &HeaderMap,
    pending_id: &str,
) -> Reply {
    let provider = Some(Provider::Email);
    let ip = ctx.client_ip;
    let locked = lock(&ui.lockouts).check_code(ip, ui.now());
    if let Err(by) = locked {
        ui.locked_event(ctx, by, provider);
        return ui.message(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many attempts",
            MSG_LOCKED,
            None,
        );
    }

    let begun = lock(&ui.pending).begin_email_send(pending_id, ip, ui.now());
    let (hash, email) =
        match begun {
            Err(check) => return ui.pending_gone(&check),
            Ok(None) => return ui.twofa_page(
                ctx,
                headers,
                provider,
                StatusCode::TOO_MANY_REQUESTS,
                Some("A code was requested a moment ago. Wait a minute before asking for another."),
                None,
            ),
            Ok(Some(pair)) => pair,
        };

    let failed_event = |reason: Reason, status: StatusCode| {
        ui.app.events.emit(
            SecurityEvent::new(Action::UiTwoFactorEmailSent)
                .request(ctx)
                .outcome(Outcome::Failure)
                .reason(reason)
                .status(status.as_u16()),
        );
    };
    match ui.vw.send_email_login(&email, &hash).await {
        Ok(()) => {
            ui.app.events.emit(
                SecurityEvent::new(Action::UiTwoFactorEmailSent)
                    .request(ctx)
                    .status(StatusCode::OK.as_u16()),
            );
            ui.twofa_page(
                ctx,
                headers,
                provider,
                StatusCode::OK,
                None,
                Some("The code was sent. It can take a minute to arrive."),
            )
        }
        Err(VwError::RateLimited) => {
            failed_event(Reason::UpstreamRateLimited, StatusCode::TOO_MANY_REQUESTS);
            ui.twofa_page(
                ctx,
                headers,
                provider,
                StatusCode::TOO_MANY_REQUESTS,
                Some(MSG_LOCKED),
                None,
            )
        }
        Err(VwError::Upstream) => {
            failed_event(Reason::UpstreamError, StatusCode::BAD_GATEWAY);
            ui.twofa_page(
                ctx,
                headers,
                provider,
                StatusCode::BAD_GATEWAY,
                Some("The code could not be sent. Try again later."),
                None,
            )
        }
    }
}

async fn verify_code(
    ui: &UiState,
    ctx: &RequestContext,
    headers: &HeaderMap,
    pending_id: &str,
    provider: Provider,
    code: Option<Zeroizing<String>>,
) -> Reply {
    let ip = ctx.client_ip;
    let Some(code) = code.as_ref().and_then(|c| provider.normalize_code(c)) else {
        // Wrong shape: nothing is sent anywhere and nothing is counted.
        return ui.twofa_page(
            ctx,
            headers,
            Some(provider),
            StatusCode::BAD_REQUEST,
            Some("That code does not look right. Check it and try again."),
            None,
        );
    };

    // Lockout first (per IP; the password was already right).
    let locked = lock(&ui.lockouts).check_code(ip, ui.now());
    if let Err(by) = locked {
        ui.locked_event(ctx, by, Some(provider));
        return ui.message(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many attempts",
            MSG_LOCKED,
            None,
        );
    }

    // Reserve one of the three attempts before the call.
    let begun = lock(&ui.pending).begin_code_attempt(pending_id, ip, ui.now());
    let (hash, email) = match begun {
        Ok(pair) => pair,
        Err(check) => return ui.pending_gone(&check),
    };

    let result = ui.vw.token(&email, &hash, Some((provider, &code))).await;
    drop(code);
    drop(hash);

    match result {
        Ok(LoginOutcome::Authenticated) => {
            // Validate and consume the pending login in one step: a login
            // that expired while the code was being checked, was replaced, or
            // was already used by a concurrent success gets no session.
            let taken = lock(&ui.pending).take(pending_id, ip, ui.now());
            match taken {
                Ok(login) => {
                    ui.start_session(ctx, headers, Some(provider), login.next.as_deref(), false)
                }
                Err(_) => {
                    lock(&ui.lockouts).record_failure(ip, ui.now());
                    ui.login_event(
                        ctx,
                        Outcome::Failure,
                        Some(Reason::TwoFactorFailed),
                        Some(provider),
                        StatusCode::UNAUTHORIZED,
                    );
                    Reply::redirect("/ui/login?m=failed").clear(PENDING_COOKIE)
                }
            }
        }
        // Anything but a success on the second step is a rejected code (the
        // server asking for the second factor again counts as a rejection).
        Ok(LoginOutcome::InvalidCredentials) | Ok(LoginOutcome::TwoFactorRequired(_)) => {
            lock(&ui.lockouts).record_failure(ip, ui.now());
            ui.login_event(
                ctx,
                Outcome::Failure,
                Some(Reason::TwoFactorFailed),
                Some(provider),
                StatusCode::UNAUTHORIZED,
            );
            let used_up = lock(&ui.pending).code_rejected(pending_id);
            if used_up {
                Reply::redirect("/ui/login?m=failed").clear(PENDING_COOKIE)
            } else {
                ui.twofa_page(
                    ctx,
                    headers,
                    Some(provider),
                    StatusCode::UNAUTHORIZED,
                    Some(MSG_INVALID),
                    None,
                )
            }
        }
        Err(error) => {
            // No verdict: the attempt is given back.
            lock(&ui.pending).refund_code_attempt(pending_id);
            let (reason, status, text) = match error {
                VwError::RateLimited => (
                    Reason::UpstreamRateLimited,
                    StatusCode::TOO_MANY_REQUESTS,
                    MSG_LOCKED,
                ),
                VwError::Upstream => (Reason::UpstreamError, StatusCode::BAD_GATEWAY, MSG_UPSTREAM),
            };
            ui.login_event(ctx, Outcome::Failure, Some(reason), Some(provider), status);
            ui.twofa_page(ctx, headers, Some(provider), status, Some(text), None)
        }
    }
}

// ── Sign-in: the KV store ─────────────────────────────────────────────────────
//
// The same order as the Vaultwarden sign-in: origin, form, CSRF, lockout, the
// fields, the login gate, then the store. The store's words never reach a page
// or an event (`kv_login.rs`); the user's token never leaves `kv_complete` and
// the function that holds it for the second step.

const MSG_KV_UPSTREAM: &str =
    "Ferrowarden could not complete the sign-in with the KV store. Try again later.";
const MSG_KV_NO_SUPPORTED_FACTOR: &str = "This account requires a second factor that the admin UI \
cannot complete. The UI supports one authenticator app (TOTP) as login MFA. Change the account's \
login MFA in the store, or sign in another way.";

async fn kv_login_post(
    ui: &UiState,
    ctx: &RequestContext,
    transport: &Transport,
    request: Request,
) -> Reply {
    let Some(kv) = ui.kv.as_ref() else {
        return ui.internal_error();
    };
    let (parts, body) = request.into_parts();
    let headers = &parts.headers;

    if !origin_ok(headers, transport) {
        return ui.forbidden(ctx, "/ui/login", "origin_check_failed");
    }
    let mut form = match ui
        .read_form(headers, body, &["csrf", "username", "password", "next"])
        .await
    {
        Ok(form) => form,
        Err(reply) => return reply,
    };
    let csrf = form.take("csrf");
    if !login_csrf_ok(headers, csrf.as_ref()) {
        return ui.forbidden(ctx, "/ui/login", "csrf_check_failed");
    }
    let (Some(username), Some(password)) = (form.take("username"), form.take("password")) else {
        return ui.back_to_login(StatusCode::BAD_REQUEST, "Bad request", MSG_BAD_REQUEST);
    };
    // Validated again: the hidden field is as tamperable as a query string.
    let next = form.take("next").and_then(|n| safe_next(&n));
    drop(form);

    // Lockouts come first: no upstream call.
    let ip = ctx.client_ip;
    let locked = lock(&ui.lockouts).check_password(ip, ui.now());
    if let Err(by) = locked {
        ui.locked_event_as(ctx, Method::KvUserpass, by, None);
        return ui.message(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many attempts",
            MSG_LOCKED,
            None,
        );
    }

    if username.is_empty() || password.is_empty() {
        return ui
            .kv_login_page(
                headers,
                StatusCode::BAD_REQUEST,
                Some("Enter the username and the password."),
                None,
                next.as_deref(),
            )
            .await;
    }
    // Refused here, as a wrong password: nothing is sent to the store, and
    // the event does not say what was typed (it may be a password).
    if !kv_login::valid_username(&username) {
        return kv_invalid_credentials(ui, ctx, headers, next.as_deref(), None).await;
    }

    // One verification at a time, as for the master password: a burst of
    // submissions is refused before any work, and is not counted.
    let Ok(verifying) = ui.login_gate.clone().try_acquire_owned() else {
        ui.login_event_as(
            ctx,
            Method::KvUserpass,
            None,
            Outcome::Failure,
            Some(Reason::LoginLockedOut),
            None,
            StatusCode::TOO_MANY_REQUESTS,
        );
        return ui.message(
            StatusCode::TOO_MANY_REQUESTS,
            "Sign-in busy",
            MSG_BUSY,
            None,
        );
    };
    // Checked again now that this request is the only one verifying (see the
    // master-password sign-in).
    if let Err(by) = lock(&ui.lockouts).check_password(ip, ui.now()) {
        drop(verifying);
        ui.locked_event_as(ctx, Method::KvUserpass, by, None);
        return ui.message(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many attempts",
            MSG_LOCKED,
            None,
        );
    }
    let result = kv.login(&username, &password).await;
    drop(password);
    // The permit is held until the outcome is recorded, so that the next
    // request's second check sees a failure that this one counted. A wrong
    // password hands it to `kv_invalid_credentials`, which lets it go before
    // the failure page is drawn (drawing it may ask the store what it is).

    match result {
        Ok(Login::Token(token)) => {
            if kv.require_mfa {
                // The sign-in completed without a second factor: not
                // accepted, and the token is not kept.
                kv_revoke_detached(kv, token).await;
                ui.login_event_as(
                    ctx,
                    Method::KvUserpass,
                    None,
                    Outcome::Failure,
                    Some(Reason::SecondFactorMissing),
                    None,
                    StatusCode::FORBIDDEN,
                );
                return ui
                    .back_to_login(
                        StatusCode::FORBIDDEN,
                        "Second factor required",
                        MSG_KV_NO_MFA,
                    )
                    .clear(PENDING_COOKIE);
            }
            kv_complete(
                ui,
                kv,
                ctx,
                headers,
                token,
                &username,
                None,
                next.as_deref(),
                true,
            )
            .await
        }
        Ok(Login::Mfa(challenge)) => {
            let login = PendingLogin::kv(
                challenge.request_id,
                challenge.method_id,
                username.to_string(),
                ip,
                ui.now(),
            )
            .with_next(next);
            let id = match lock(&ui.pending).set(login) {
                Ok(id) => id,
                Err(error) => return ui.pending_refused(ctx, Method::KvUserpass, error),
            };
            ui.login_event_as(
                ctx,
                Method::KvUserpass,
                None,
                Outcome::Unknown,
                Some(Reason::TwoFactorRequired),
                None,
                StatusCode::SEE_OTHER,
            );
            Reply::redirect("/ui/login/2fa").cookie(set_cookie(
                PENDING_COOKIE,
                &id,
                Some(PENDING_COOKIE_MAX_AGE),
            ))
        }
        Ok(Login::NoSupportedFactor) => {
            ui.login_event_as(
                ctx,
                Method::KvUserpass,
                None,
                Outcome::Failure,
                Some(Reason::TwoFactorRequired),
                None,
                StatusCode::UNPROCESSABLE_ENTITY,
            );
            ui.back_to_login(
                StatusCode::UNPROCESSABLE_ENTITY,
                "Second factor not supported",
                MSG_KV_NO_SUPPORTED_FACTOR,
            )
        }
        Err(KvError::InvalidCredentials) => {
            kv_invalid_credentials(ui, ctx, headers, next.as_deref(), Some(verifying)).await
        }
        Err(error) => kv_upstream_failure(ui, ctx, error),
    }
}

/// A password (or username) that was not accepted: counted, recorded without
/// the username, and answered with the one message. The sign-in permit, if
/// the caller holds it, is released once the failure is counted and before
/// the page is drawn, which may wait on the store.
async fn kv_invalid_credentials(
    ui: &UiState,
    ctx: &RequestContext,
    headers: &HeaderMap,
    next: Option<&str>,
    verifying: Option<tokio::sync::OwnedSemaphorePermit>,
) -> Reply {
    lock(&ui.lockouts).record_failure(ctx.client_ip, ui.now());
    drop(verifying);
    ui.login_event_as(
        ctx,
        Method::KvUserpass,
        None,
        Outcome::Failure,
        Some(Reason::InvalidCredentials),
        None,
        StatusCode::UNAUTHORIZED,
    );
    ui.kv_login_page(
        headers,
        StatusCode::UNAUTHORIZED,
        Some(MSG_INVALID),
        None,
        next,
    )
    .await
}

/// The store did not give a verdict: rate-limited, or not working. Records
/// the event; the reply is the caller's to shape.
fn kv_upstream_event(
    ui: &UiState,
    ctx: &RequestContext,
    error: KvError,
    provider: Option<Provider>,
) -> (StatusCode, &'static str) {
    let (reason, status, text) = match error {
        KvError::RateLimited => (
            Reason::UpstreamRateLimited,
            StatusCode::TOO_MANY_REQUESTS,
            MSG_LOCKED,
        ),
        _ => (
            Reason::UpstreamError,
            StatusCode::BAD_GATEWAY,
            MSG_KV_UPSTREAM,
        ),
    };
    ui.login_event_as(
        ctx,
        Method::KvUserpass,
        None,
        Outcome::Failure,
        Some(reason),
        provider,
        status,
    );
    (status, text)
}

/// [`kv_upstream_event`] answered with a page of its own.
fn kv_upstream_failure(ui: &UiState, ctx: &RequestContext, error: KvError) -> Reply {
    let (status, text) = kv_upstream_event(ui, ctx, error, None);
    if status == StatusCode::TOO_MANY_REQUESTS {
        ui.message(status, "Too many attempts", text, None)
    } else {
        ui.back_to_login(status, "Sign-in unavailable", text)
    }
}

/// Revoke a token the store issued, in a task of its own that owns (and wipes)
/// it, so that the revocation does not depend on the request staying open.
async fn kv_revoke_detached(kv: &Arc<kv_login::KvLogin>, token: Zeroizing<String>) {
    let kv = kv.clone();
    let _ = tokio::spawn(async move {
        kv.revoke(&token).await;
    })
    .await;
}

/// The store accepted the sign-in and gave a token. Is the account allowed to
/// administer Ferrowarden? Then, in every case, revoke the token: Ferrowarden
/// keeps none, the session only proves that the sign-in was accepted. The
/// token is owned here and dropped (and wiped) before the reply is made.
#[allow(clippy::too_many_arguments)]
async fn kv_complete(
    ui: &UiState,
    kv: &Arc<kv_login::KvLogin>,
    ctx: &RequestContext,
    headers: &HeaderMap,
    token: Zeroizing<String>,
    username: &str,
    provider: Option<Provider>,
    next: Option<&str>,
    clear_pending: bool,
) -> Reply {
    // The check and the revocation run in a task of their own that owns the
    // token: a client that disconnects drops this future, and the token must
    // still be revoked. A task that was lost (a panic) is an upstream failure.
    let (allowed, revoked) = {
        let kv = kv.clone();
        tokio::spawn(async move {
            let allowed = kv.authorized(&token).await;
            let revoked = kv.revoke(&token).await;
            (allowed, revoked)
        })
        .await
        .unwrap_or((Err(KvError::Upstream), false))
    };
    match allowed {
        Ok(true) => {
            if !revoked {
                tracing::warn!(
                    "the KV store did not revoke the token of an admin UI sign-in; it ends with its own lease"
                );
            }
            ui.start_session_as(
                ctx,
                headers,
                Method::KvUserpass,
                Some(username),
                provider,
                next,
                clear_pending,
            )
        }
        Ok(false) => {
            lock(&ui.lockouts).record_failure(ctx.client_ip, ui.now());
            ui.login_event_as(
                ctx,
                Method::KvUserpass,
                Some(username),
                Outcome::Failure,
                Some(Reason::NotAuthorized),
                None,
                StatusCode::FORBIDDEN,
            );
            ui.back_to_login(
                StatusCode::FORBIDDEN,
                "Not authorized",
                MSG_KV_NOT_AUTHORIZED,
            )
            .clear(PENDING_COOKIE)
        }
        Err(error) => kv_upstream_failure(ui, ctx, error).clear(PENDING_COOKIE),
    }
}

/// Ends the in-flight mark of a pending KV login when dropped.
struct CheckGuard<'a> {
    ui: &'a UiState,
    id: &'a str,
}

impl Drop for CheckGuard<'_> {
    fn drop(&mut self) {
        lock(&self.ui.pending).finish_check(self.id);
    }
}

/// The code of a KV sign-in that is waiting for it.
async fn kv_verify_code(
    ui: &UiState,
    ctx: &RequestContext,
    headers: &HeaderMap,
    pending_id: &str,
    action: Option<&str>,
    code: Option<Zeroizing<String>>,
) -> Reply {
    let Some(kv) = ui.kv.as_ref() else {
        return ui.internal_error();
    };
    if action != Some("verify") {
        return ui.back_to_login(StatusCode::BAD_REQUEST, "Bad request", MSG_BAD_REQUEST);
    }
    let provider = Provider::Authenticator;
    let ip = ctx.client_ip;
    let Some(code) = code.as_ref().and_then(|c| provider.normalize_code(c)) else {
        // Wrong shape: nothing is sent anywhere and nothing is counted.
        return ui.twofa_page(
            ctx,
            headers,
            Some(provider),
            StatusCode::BAD_REQUEST,
            Some("That code does not look right. Check it and try again."),
            None,
        );
    };

    let locked = lock(&ui.lockouts).check_code(ip, ui.now());
    if let Err(by) = locked {
        ui.locked_event_as(ctx, Method::KvUserpass, by, Some(provider));
        return ui.message(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many attempts",
            MSG_LOCKED,
            None,
        );
    }

    // Reserve one of the three attempts before the call.
    let begun = lock(&ui.pending).begin_kv_code_attempt(pending_id, ip, ui.now());
    let (request_id, method_id, username) = match begun {
        Ok(parts) => parts,
        // A check of this login is still running: wait for its answer. Not a
        // wrong code, not counted, and the login stays.
        Err(PendingCheck::Busy) => {
            return ui.twofa_page(
                ctx,
                headers,
                Some(provider),
                StatusCode::TOO_MANY_REQUESTS,
                Some("A code is already being checked. Wait a moment and try again."),
                None,
            );
        }
        Err(check) => return ui.pending_gone(&check),
    };
    // The in-flight mark ends with every outcome, and also when this request
    // is dropped before one.
    let _in_flight = CheckGuard { ui, id: pending_id };

    let result = kv.validate(&request_id, &method_id, &code).await;
    drop(code);
    drop(request_id);

    let rejected = |status: StatusCode| {
        ui.login_event_as(
            ctx,
            Method::KvUserpass,
            None,
            Outcome::Failure,
            Some(Reason::TwoFactorFailed),
            Some(provider),
            status,
        );
    };
    match result {
        Ok(token) => {
            // Validate and consume the pending login in one step, as for
            // Vaultwarden: one that expired meanwhile, or was replaced, gets
            // no session, and the token that was issued is revoked.
            let taken = lock(&ui.pending).take(pending_id, ip, ui.now());
            match taken {
                Ok(login) => {
                    kv_complete(
                        ui,
                        kv,
                        ctx,
                        headers,
                        token,
                        &username,
                        Some(provider),
                        login.next.as_deref(),
                        false,
                    )
                    .await
                }
                Err(_) => {
                    kv_revoke_detached(kv, token).await;
                    lock(&ui.lockouts).record_failure(ip, ui.now());
                    rejected(StatusCode::UNAUTHORIZED);
                    Reply::redirect("/ui/login?m=failed").clear(PENDING_COOKIE)
                }
            }
        }
        Err(KvError::InvalidCredentials) => {
            lock(&ui.lockouts).record_failure(ip, ui.now());
            rejected(StatusCode::UNAUTHORIZED);
            let used_up = lock(&ui.pending).code_rejected(pending_id);
            if used_up {
                Reply::redirect("/ui/login?m=failed").clear(PENDING_COOKIE)
            } else {
                ui.twofa_page(
                    ctx,
                    headers,
                    Some(provider),
                    StatusCode::UNAUTHORIZED,
                    Some(MSG_INVALID),
                    None,
                )
            }
        }
        Err(error) => {
            // No verdict: the attempt is given back, and the second-step page
            // says so (the login is still pending).
            lock(&ui.pending).refund_code_attempt(pending_id);
            let (status, text) = kv_upstream_event(ui, ctx, error, Some(provider));
            ui.twofa_page(ctx, headers, Some(provider), status, Some(text), None)
        }
    }
}

// ── Sign-out ──────────────────────────────────────────────────────────────────

// ── Sign-in: local account ───────────────────────────────────────────────────

pub async fn local_login_get(
    State(ui): State<Arc<UiState>>,
    ctx: RequestContext,
    headers: HeaderMap,
    uri: Uri,
) -> Reply {
    login_get_for(&ui, &ctx, &headers, &uri, true).await
}

/// A sign-in that was not accepted, whatever the reason (an unknown name, a
/// wrong password, a wrong or a replayed code, a name or a code of the wrong
/// shape): one lockout failure, one event without the name, one page. Nothing
/// in the answer tells which of them it was.
fn local_invalid_credentials(
    ui: &UiState,
    ctx: &RequestContext,
    headers: &HeaderMap,
    next: Option<&str>,
) -> Reply {
    lock(&ui.lockouts).record_failure(ctx.client_ip, ui.now());
    ui.login_event_as(
        ctx,
        Method::Local,
        None,
        Outcome::Failure,
        Some(Reason::InvalidCredentials),
        None,
        StatusCode::UNAUTHORIZED,
    );
    ui.local_login_page(
        headers,
        StatusCode::UNAUTHORIZED,
        Some(MSG_INVALID),
        None,
        next,
    )
}

/// The authenticator code as typed: apps show `123 456`, so spaces go.
fn normalise_local_code(raw: &str) -> String {
    raw.chars().filter(|c| !c.is_ascii_whitespace()).collect()
}

pub async fn local_login_post(
    State(ui): State<Arc<UiState>>,
    ctx: RequestContext,
    Extension(transport): Extension<Transport>,
    request: Request,
) -> Reply {
    let Some(store) = ui.local.clone() else {
        return ui.internal_error();
    };
    let (parts, body) = request.into_parts();
    let headers = &parts.headers;

    if !origin_ok(headers, &transport) {
        return ui.forbidden(&ctx, "/ui/login/local", "origin_check_failed");
    }
    let mut form = match ui
        .read_form(
            headers,
            body,
            &["csrf", "username", "password", "code", "next"],
        )
        .await
    {
        Ok(form) => form,
        Err(reply) => return reply,
    };
    let csrf = form.take("csrf");
    if !login_csrf_ok(headers, csrf.as_ref()) {
        return ui.forbidden(&ctx, "/ui/login/local", "csrf_check_failed");
    }
    let (Some(username), Some(password), Some(code)) = (
        form.take("username"),
        form.take("password"),
        form.take("code"),
    ) else {
        return ui.back_to_login(StatusCode::BAD_REQUEST, "Bad request", MSG_BAD_REQUEST);
    };
    // Validated again: the hidden field is as tamperable as a query string.
    let next = form.take("next").and_then(|n| safe_next(&n));
    drop(form);

    // Lockouts come first: no hash, no file access.
    let ip = ctx.client_ip;
    let locked = lock(&ui.lockouts).check_password(ip, ui.now());
    if let Err(by) = locked {
        ui.locked_event_as(&ctx, Method::Local, by, None);
        return ui.message(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many attempts",
            MSG_LOCKED,
            None,
        );
    }

    if username.is_empty() || password.is_empty() || code.trim().is_empty() {
        return ui.local_login_page(
            headers,
            StatusCode::BAD_REQUEST,
            Some("Enter the username, the password and the code."),
            None,
            next.as_deref(),
        );
    }
    // Refused here, as a wrong password: nothing is hashed, and the event does
    // not say what was typed (it may be a password).
    let code = Zeroizing::new(normalise_local_code(&code));
    if !kv_login::valid_username(&username)
        || !crate::approvers::valid_code_shape(&code)
        || password.len() > local_accounts::MAX_PASSWORD_BYTES
    {
        return local_invalid_credentials(&ui, &ctx, headers, next.as_deref());
    }

    // One verification at a time, as for the master password (see
    // `UiState::login_gate`): a burst is refused before any work and is not
    // counted as a failure.
    let Ok(verifying) = ui.login_gate.clone().try_acquire_owned() else {
        ui.login_event_as(
            &ctx,
            Method::Local,
            None,
            Outcome::Failure,
            Some(Reason::LoginLockedOut),
            None,
            StatusCode::TOO_MANY_REQUESTS,
        );
        return ui.message(
            StatusCode::TOO_MANY_REQUESTS,
            "Sign-in busy",
            MSG_BUSY,
            None,
        );
    };
    // Checked again now that this request is the only one verifying (see the
    // master-password sign-in).
    if let Err(by) = lock(&ui.lockouts).check_password(ip, ui.now()) {
        drop(verifying);
        ui.locked_event_as(&ctx, Method::Local, by, None);
        return ui.message(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many attempts",
            MSG_LOCKED,
            None,
        );
    }

    // Argon2id is CPU- and memory-heavy: off the async workers. The closure
    // owns the password and wipes it when it returns, and it owns the gate
    // permit. A blocking task cannot be stopped, so if this request is dropped
    // (the client went away) the hash runs on, and the permit must stay with
    // it: it is released when the closure's result is dropped, i.e. when the
    // hash is over, not when this future is. On the normal path the permit
    // comes back with the answer, so the gate still covers the code check
    // below. An unknown name costs the same hash (against a fixed dummy), so
    // the time taken does not say which names exist.
    let name = username.to_string();
    let store_for_hash = store.clone();
    let checked = tokio::task::spawn_blocking(move || {
        (store_for_hash.check_password(&name, &password), verifying)
    })
    .await;
    let (password_ok, _verifying) = match checked {
        Ok((Ok(ok), permit)) => (ok, permit),
        _ => return local_store_failure(&ui, &ctx, headers, next.as_deref()),
    };
    if !password_ok {
        return local_invalid_credentials(&ui, &ctx, headers, next.as_deref());
    }

    // The code, with replay protection: the step is written to the store
    // before the code is accepted.
    let name = username.to_string();
    let now = crate::approvers::unix_now();
    let verdict = local_accounts::blocking(&store, move |s| s.verify_code(&name, &code, now)).await;
    match verdict {
        Some(Ok(())) => ui.start_session_as(
            &ctx,
            headers,
            Method::Local,
            Some(&username),
            None,
            next.as_deref(),
            true,
        ),
        Some(Err(local_accounts::CodeError::Invalid | local_accounts::CodeError::Replay)) => {
            local_invalid_credentials(&ui, &ctx, headers, next.as_deref())
        }
        Some(Err(local_accounts::CodeError::Unavailable)) | None => {
            local_store_failure(&ui, &ctx, headers, next.as_deref())
        }
    }
}

/// The store of the local accounts could not be read or written: nothing was
/// accepted, and it is not a wrong password (no lockout failure).
///
/// The answer is a page whose link goes back to the LOCAL sign-in, with the
/// validated `next` (and `m=sudo` when the request came from a signed-in
/// session, i.e. a re-authentication): the generic page would send the
/// operator to `/ui/login`, where a still-valid session lands on Status
/// instead of the task that was asked for.
fn local_store_failure(
    ui: &UiState,
    ctx: &RequestContext,
    headers: &HeaderMap,
    next: Option<&str>,
) -> Reply {
    ui.login_event_as(
        ctx,
        Method::Local,
        None,
        Outcome::Failure,
        Some(Reason::InternalError),
        None,
        StatusCode::INTERNAL_SERVER_ERROR,
    );
    let signed_in = cookie_value(headers, SESSION_COOKIE)
        .is_some_and(|id| matches!(lock(&ui.sessions).lookup(id, ui.now()), Lookup::Valid(_)));
    let mut query = Vec::new();
    if signed_in {
        query.push("m=sudo".to_string());
    }
    if let Some(next) = next.and_then(safe_next) {
        query.push(format!("next={next}"));
    }
    let retry = if query.is_empty() {
        "/ui/login/local".to_string()
    } else {
        format!("/ui/login/local?{}", query.join("&"))
    };
    ui.message(
        StatusCode::INTERNAL_SERVER_ERROR,
        "Something went wrong",
        "Ferrowarden could not process the request. Try again.",
        Some((&retry, "Try signing in again")),
    )
}

pub async fn logout_post(
    State(ui): State<Arc<UiState>>,
    ctx: RequestContext,
    Extension(transport): Extension<Transport>,
    request: Request,
) -> Reply {
    let (parts, body) = request.into_parts();
    let headers = &parts.headers;

    if !origin_ok(headers, &transport) {
        return ui.forbidden(&ctx, "/ui/logout", "origin_check_failed");
    }
    let view = match ui.authenticate(headers, &ctx) {
        Auth::Session(view) => view,
        Auth::Expired => return Reply::redirect("/ui/login?m=session").clear(SESSION_COOKIE),
        Auth::None => return Reply::redirect("/ui/login"),
    };
    let mut form = match ui.read_form(headers, body, &["csrf"]).await {
        Ok(form) => form,
        Err(reply) => return reply,
    };
    let ok = form
        .take("csrf")
        .is_some_and(|field| secrets_equal(&view.csrf, &field));
    if !ok {
        return ui.forbidden(&ctx, "/ui/logout", "csrf_check_failed");
    }

    if let Some(id) = cookie_value(headers, SESSION_COOKIE) {
        lock(&ui.sessions).destroy(id);
    }
    if let Some(own) = cookie_value(headers, PENDING_COOKIE) {
        lock(&ui.pending).clear_if(own);
    }
    ui.app.emit_noted(
        SecurityEvent::new(Action::UiLogout)
            .request(&ctx)
            .status(StatusCode::SEE_OTHER.as_u16()),
    );
    Reply::redirect("/ui/login?m=logged_out")
        .clear(SESSION_COOKIE)
        .clear(PENDING_COOKIE)
        .clear(LOGIN_COOKIE)
}
