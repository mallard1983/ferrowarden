//! The admin web UI (phase 1: sign-in with Vaultwarden, sessions, status).
//!
//! It is a **separate axum server** on `ui.bind`. The agent and admin API
//! router is never merged into it and it is never merged into that one, so an
//! agent that can reach the API port cannot reach the UI. The UI accepts the
//! vault master password, which makes it the most sensitive code in the
//! project; `docs/admin-ui.md` and `docs/security.md` describe the threat
//! model. In short:
//!
//! * the password is verified by Vaultwarden itself (the real login
//!   handshake); Ferrowarden keeps only a session, never a Vaultwarden token;
//! * the sign-in form is only served over HTTPS (own TLS, or a trusted proxy);
//! * every POST needs a CSRF token and a same-origin proof;
//! * wrong passwords and codes are rate-limited before any key derivation or
//!   upstream call;
//! * no scripts, no external assets (the stylesheet, its font and the icons
//!   are embedded and served from the UI's own origin), strict security
//!   headers.

mod admin_pages;
mod approval_pages;
mod approver_pages;
pub mod crypto;
mod drafts;
mod handlers;
pub mod kv_login;
mod link_pages;
pub mod local_accounts;
pub mod lockout;
mod pages;
pub mod session;
pub mod vw_login;
pub mod web;

#[cfg(test)]
mod tests;

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use axum::{
    extract::{Request, State},
    http::StatusCode,
    middleware::{self, Next},
    response::Response,
    routing::{get, post},
    Router,
};

use crate::config::split_list;
use crate::events::{Action, Outcome, Reason, SecurityEvent};
use crate::middleware::request_context::{request_context, RequestContext, TrustedProxies};
use crate::middleware::run_to_end::run_to_end;
use crate::net::Cidr;
use crate::state::AppState;
use crate::vault::Vault;
use drafts::DraftStore;
use kv_login::KvLogin;
use lockout::Lockouts;
use session::{PendingSlot, SessionStore};
use vw_login::VwClient;
use web::Transport;

/// The page behind a notification link: requests per minute and burst, per
/// client address.
pub(crate) const LINK_REQUESTS_PER_MINUTE: u32 = 60;
pub(crate) const LINK_BURST: u32 = 20;

pub(crate) const CSS: &str = include_str!("app.css");
/// Inter (variable, latin subset; SIL OFL, see `assets/fonts/OFL-Inter.txt`).
pub(crate) const FONT_FILE: &str = "inter-latin-wght.woff2";
pub(crate) const FONT: &[u8] = include_bytes!("assets/fonts/inter-latin-wght.woff2");
/// The brand kit's favicons (`branding/assets/favicons`), copied next to the
/// sources so the Docker build (which only copies `src/`) can embed them.
pub(crate) const FAVICON_ICO: &[u8] = include_bytes!("assets/favicons/favicon.ico");
pub(crate) const FAVICON_32: &[u8] = include_bytes!("assets/favicons/favicon-32.png");
pub(crate) const APPLE_TOUCH_ICON: &[u8] = include_bytes!("assets/favicons/apple-touch-icon.png");

/// One "insecure transport" event per this long (with a count of the rest).
const INSECURE_EVENT_INTERVAL: Duration = Duration::from_secs(30);

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    // A panic while holding one of these locks leaves plain data behind;
    // carry on rather than turning every later request into a 500.
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Everything the UI handlers share.
pub struct UiState {
    pub(crate) app: Arc<AppState>,
    pub(crate) vw: VwClient,
    /// The sign-in through the KV store: `Some` with `vault.backend = "kv"`.
    pub(crate) kv: Option<Arc<KvLogin>>,
    /// The local accounts (`ui.local_accounts`): `Some` when they are on.
    pub(crate) local: Option<Arc<local_accounts::LocalAccounts>>,
    pub(crate) sessions: Mutex<SessionStore>,
    pub(crate) pending: Mutex<PendingSlot>,
    pub(crate) lockouts: Mutex<Lockouts>,
    /// Unsaved key forms parked while the operator signs in again.
    pub(crate) drafts: Mutex<DraftStore>,
    /// One password verification at a time. Lockouts only count failures
    /// once Vaultwarden has answered, so without this a burst of concurrent
    /// submissions would all pass the lockout check: each would run a KDF
    /// (Argon2 can take up to 1 GiB) and spend a slot of Vaultwarden's
    /// per-IP login limit, which every Ferrowarden attempt shares.
    ///
    /// Shared (`Arc`) so a permit can be owned: it moves into the blocking
    /// derivation and is released only when that finishes, even if the
    /// request that started it is dropped.
    pub(crate) login_gate: Arc<tokio::sync::Semaphore>,
    /// The vault account's email, cached after the first successful lookup.
    email: Mutex<Option<String>>,
    pub(crate) trusted: Arc<Vec<Cidr>>,
    /// The UI listener itself terminates TLS.
    pub(crate) listener_tls: bool,
    pub(crate) insecure_http: bool,
    pub(crate) css_path: String,
    /// The key of the form tokens of the notification-link page
    /// (`link_pages`): made at start, never stored, so a restart ends every
    /// open form.
    pub(crate) form_key: zeroize::Zeroizing<[u8; crate::digest::LEN]>,
    /// Per-client limit on the page behind a notification link, which needs no
    /// sign-in: every GET and POST of it spends a token.
    pub(crate) link_limiter: Arc<crate::middleware::rate_limit::IpRateLimiter>,
    insecure_events: Mutex<InsecureThrottle>,
    /// Added to the clock so tests can move through time.
    #[cfg(test)]
    skew: Mutex<Duration>,
    /// Runs inside the blocking key derivation, before it starts (tests make
    /// the derivation slow with it).
    #[cfg(test)]
    pub(crate) derive_hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

#[derive(Default)]
struct InsecureThrottle {
    last: Option<Instant>,
    suppressed: u64,
}

impl UiState {
    pub fn new(app: Arc<AppState>) -> Result<Arc<Self>, String> {
        let ui = &app.config.ui;
        let vw = VwClient::new(ui, app.config.crypto.vault())?;
        let kv = (app.config.vault.backend == crate::config::VaultBackend::Kv)
            .then(|| {
                KvLogin::new(&app.config.vault.kv, ui, app.config.crypto.vault()).map(Arc::new)
            })
            .transpose()?;
        let local = ui
            .local_accounts
            .then(|| {
                let store = local_accounts::LocalAccounts::new(local_accounts::store_path(
                    ui.local_accounts_file.as_deref(),
                    app.config.approvers_file.as_deref(),
                    app.config.keys_file.as_deref(),
                ));
                // A file that is there and is not a valid store stops the
                // start, as the approver store does.
                store
                    .check()
                    .map_err(|e| format!("local accounts store: {e}"))?;
                Ok::<_, String>(Arc::new(store))
            })
            .transpose()?;
        let trusted = Arc::new(
            split_list(&app.config.trusted_proxies)
                .iter()
                .filter_map(|e| Cidr::parse(e))
                .collect::<Vec<_>>(),
        );
        let mut form_key = zeroize::Zeroizing::new([0u8; crate::digest::LEN]);
        getrandom::fill(&mut *form_key)
            .map_err(|_| "the operating system gave no random bytes".to_string())?;
        let hash = crate::digest::hex(&crate::digest::sha384(CSS.as_bytes())[..8]);
        Ok(Arc::new(Self {
            sessions: Mutex::new(SessionStore::new(
                Duration::from_secs(ui.session_idle_minutes * 60),
                Duration::from_secs(ui.session_max_hours * 3600),
            )),
            pending: Mutex::new(PendingSlot::new()),
            lockouts: Mutex::new(Lockouts::new()),
            drafts: Mutex::new(DraftStore::new()),
            login_gate: Arc::new(tokio::sync::Semaphore::new(1)),
            email: Mutex::new(None),
            trusted,
            listener_tls: app.config.tls_enabled,
            insecure_http: ui.insecure_http,
            css_path: format!("/ui/static/app-{hash}.css"),
            form_key,
            link_limiter: crate::middleware::rate_limit::new_limiter(
                LINK_REQUESTS_PER_MINUTE,
                LINK_BURST,
            ),
            insecure_events: Mutex::new(InsecureThrottle::default()),
            #[cfg(test)]
            skew: Mutex::new(Duration::ZERO),
            #[cfg(test)]
            derive_hook: Mutex::new(None),
            vw,
            kv,
            local,
            app,
        }))
    }

    /// Signed-in sessions that have not expired (the metrics endpoint's
    /// `ferrowarden_ui_sessions`).
    pub fn live_sessions(&self) -> usize {
        lock(&self.sessions).live(self.now())
    }

    pub(crate) fn now(&self) -> Instant {
        #[cfg(test)]
        {
            Instant::now() + *lock(&self.skew)
        }
        #[cfg(not(test))]
        {
            Instant::now()
        }
    }

    /// Move the clock forward (tests of idle and absolute expiry).
    #[cfg(test)]
    pub(crate) fn advance(&self, by: Duration) {
        *lock(&self.skew) += by;
    }

    /// The vault account to sign in as: what the vault backend reports. Cached after
    /// the first success; `None` if the vault backend is unreachable or not logged in.
    pub(crate) async fn account_email(&self) -> Option<String> {
        if let Some(email) = lock(&self.email).clone() {
            return Some(email);
        }
        let status = self.app.vault.status().await.ok()?;
        if status.status == "unauthenticated" {
            return None;
        }
        let email = status.user_email?;
        *lock(&self.email) = Some(email.clone());
        Some(email)
    }

    /// Who the session says is signed in: the username of a KV or local
    /// sign-in, or the vault account's email for a Vaultwarden one. Empty when
    /// the email is not known.
    pub(crate) async fn session_account(&self, view: &session::SessionView) -> String {
        match &view.account {
            Some(account) => account.clone(),
            None => self.account_email().await.unwrap_or_default(),
        }
    }

    /// [`session_account`](Self::session_account), or `fallback` when there is
    /// none (the name recorded in events as the one who decided).
    pub(crate) async fn session_account_or(
        &self,
        view: &session::SessionView,
        fallback: &str,
    ) -> String {
        Some(self.session_account(view).await)
            .filter(|a| !a.is_empty())
            .unwrap_or_else(|| fallback.to_string())
    }

    /// Who to record as the actor of a decision: the account with the way it
    /// signed in (`alice (kv)`, `alice (local)`), so that a KV and a local
    /// account of the same name can be told apart. A Vaultwarden session keeps
    /// the vault account's email. `fallback` when none is known.
    pub(crate) async fn session_actor_or(
        &self,
        view: &session::SessionView,
        fallback: &str,
    ) -> String {
        if let Some(account) = view.account.as_ref().filter(|a| !a.is_empty()) {
            let via = match view.method {
                session::Method::KvUserpass => "kv",
                session::Method::Local => "local",
                session::Method::Vaultwarden => return account.clone(),
            };
            return format!("{account} ({via})");
        }
        self.session_account_or(view, fallback).await
    }

    /// `ui_login` / `insecure_transport`, at most one per interval.
    fn note_insecure_request(&self, ctx: &RequestContext) {
        let suppressed = {
            let mut t = lock(&self.insecure_events);
            let now = self.now();
            if t.last
                .is_some_and(|l| now.duration_since(l) < INSECURE_EVENT_INTERVAL)
            {
                t.suppressed += 1;
                return;
            }
            t.last = Some(now);
            std::mem::take(&mut t.suppressed)
        };
        self.app.events.emit(
            SecurityEvent::new(Action::UiLogin)
                .request(ctx)
                .outcome(Outcome::Failure)
                .reason(Reason::InsecureTransport)
                .status(StatusCode::BAD_REQUEST.as_u16())
                .detail("suppressed", suppressed),
        );
    }
}

/// Per request: decide whether the connection counts as HTTPS, refuse the UI
/// on plain HTTP unless `insecure_http` is set, and put the security headers
/// on whatever response comes out.
async fn gate(State(ui): State<Arc<UiState>>, mut request: Request, next: Next) -> Response {
    let ctx = request
        .extensions()
        .get::<RequestContext>()
        .cloned()
        .unwrap_or_else(|| RequestContext::new([127, 0, 0, 1].into()));
    let transport: Transport = web::transport(
        ui.listener_tls,
        ctx.peer_ip,
        request.headers(),
        request.uri().authority().map(|a| a.as_str()),
        &ui.trusted,
    );
    let secure = transport.secure;
    let is_static =
        request.uri().path().starts_with("/ui/static/") || request.uri().path() == "/favicon.ico";

    let mut response = if !secure && !ui.insecure_http && !is_static {
        ui.note_insecure_request(&ctx);
        handlers::insecure_page(&ui)
    } else {
        request.extensions_mut().insert(transport);
        next.run(request).await
    };
    web::apply_security_headers(response.headers_mut(), secure);
    response
}

/// The UI router: its own routes, the gate, and the request-context layer
/// (request id and client IP, as on the API router) outermost.
pub fn router(ui: Arc<UiState>) -> Router {
    let trusted = TrustedProxies(ui.trusted.clone());
    let router = Router::new()
        .route("/", get(handlers::root))
        .route("/ui", get(handlers::root))
        .route("/ui/", get(handlers::index))
        .route(
            "/ui/login",
            get(handlers::login_get).post(handlers::login_post),
        )
        .route(
            "/ui/login/2fa",
            get(handlers::twofa_get).post(handlers::twofa_post),
        )
        .route("/ui/logout", post(handlers::logout_post));
    // The local-account sign-in exists only when the accounts are on; without
    // them the path is a plain 404 (see `handlers::fallback`).
    let router = if ui.local.is_some() {
        router.route(
            "/ui/login/local",
            get(handlers::local_login_get).post(handlers::local_login_post),
        )
    } else {
        router
    };
    router
        .route("/ui/keys", get(admin_pages::keys_list))
        .route(
            "/ui/keys/new",
            get(admin_pages::key_new_get).post(admin_pages::key_new_post),
        )
        .route(
            "/ui/keys/new/draft/{draft_id}",
            get(admin_pages::key_new_draft),
        )
        .route(
            "/ui/keys/{id}",
            get(admin_pages::key_get).post(admin_pages::key_post),
        )
        .route(
            "/ui/keys/{id}/draft/{draft_id}",
            get(admin_pages::key_draft),
        )
        .route(
            "/ui/keys/{id}/revoke",
            get(admin_pages::revoke_get).post(admin_pages::revoke_post),
        )
        .route("/ui/approvals", get(approval_pages::approvals_list))
        .route("/ui/approvals/{id}", get(approval_pages::approval_get))
        .route(
            "/ui/approvals/{id}/approve",
            post(approval_pages::approve_post),
        )
        .route("/ui/approvals/{id}/deny", post(approval_pages::deny_post))
        .route(
            "/ui/grants/{id}/revoke",
            post(approval_pages::grant_revoke_post),
        )
        .route(
            "/ui/rotations/abort",
            post(approval_pages::rotation_abort_post),
        )
        .route(
            "/ui/approvers",
            get(approver_pages::approvers_get).post(approver_pages::approvers_post),
        )
        .route(
            "/ui/approvers/{name}/remove",
            post(approver_pages::approver_remove_post),
        )
        .route(
            "/ui/approvers/{name}/unlock",
            post(approver_pages::approver_unlock_post),
        )
        // The page behind a notification link: no sign-in, an approver's code.
        .route("/ui/approve/{id}", get(link_pages::link_get))
        .route(
            "/ui/approve/{id}/approve",
            post(link_pages::link_approve_post),
        )
        .route("/ui/approve/{id}/deny", post(link_pages::link_deny_post))
        // The link in an approval prompt is `<ui.public_url>/approvals/<id>`.
        .route("/approvals", get(approval_pages::alias_list))
        .route("/approvals/{id}", get(approval_pages::alias_detail))
        .route("/ui/audit", get(admin_pages::audit_get))
        .route("/ui/notify/test", post(admin_pages::notify_test_post))
        .route("/ui/static/{file}", get(handlers::static_file))
        .route("/favicon.ico", get(handlers::favicon))
        .fallback(handlers::fallback)
        .with_state(ui.clone())
        .layer(middleware::from_fn_with_state(ui.clone(), gate))
        // Every request runs to its end in a task of its own, as on the API
        // (middleware::run_to_end): an approval, an approver change or a
        // sign-in is not stopped between its change and its event by a
        // browser that went away.
        .layer(middleware::from_fn_with_state(
            ui.app.requests.clone(),
            run_to_end,
        ))
        .layer(middleware::from_fn_with_state(trusted, request_context))
}
