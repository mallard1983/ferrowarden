//! The senders: Gotify, ntfy and a generic webhook.
//!
//! One `reqwest` client serves all of them: `https://` is enforced by the
//! configuration (loopback and `allow_http` excepted), redirects are never
//! followed, the connection and the whole request time out, and an extra CA
//! can be trusted. A failed send is retried twice with backoff on network
//! errors and 5xx answers, never on 4xx, and then counted and logged (at most
//! once a minute per sender). An approval prompt whose approval has expired,
//! or is no longer open at all (decided, or cleared by a key change, a locked
//! vault or a changed SSH target), is never sent: the deadline and the
//! approval store are checked before every attempt, so a prompt that waited
//! in the queue, or through retries, is skipped instead of asking the
//! operator to decide something already closed (or handing out a link to an
//! approval that no longer exists). The check is made at the attempt, not
//! atomically with the send: an approval removed after it is not recalled.
//! Tokens are held in `Zeroizing` memory, set as
//! sensitive header values and never logged.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use reqwest::header::{HeaderName, HeaderValue, AUTHORIZATION, CONTENT_TYPE};
use reqwest::redirect::Policy;
use reqwest::{Client, RequestBuilder, Url};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use super::content::Notification;
use crate::config::NotifyConfig;
use crate::error::{FerroError, FerroResult};

/// The same deadline for connecting and for the whole request.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Warn about a failing sender at most this often.
const WARN_EVERY: Duration = Duration::from_secs(60);

/// How the senders behave on the wire; the defaults are the documented
/// ones, tests shorten them.
#[derive(Debug, Clone)]
pub struct SendOptions {
    pub timeout: Duration,
    /// Waits before the first and second retry.
    pub retry_delays: Vec<Duration>,
    /// The crypto profile of the connection (`crypto.notify`).
    pub profile: crate::tls::Profile,
}

impl Default for SendOptions {
    fn default() -> Self {
        Self {
            timeout: REQUEST_TIMEOUT,
            retry_delays: vec![Duration::from_millis(500), Duration::from_secs(2)],
            profile: crate::tls::Profile::default(),
        }
    }
}

/// Why a send failed, in words that carry no URL, path or token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendError {
    Timeout,
    Connect,
    Status(u16),
    Other,
    /// The approval this prompt asks about has expired: skipped, not sent.
    Expired,
    /// The approval this prompt asks about is not open any more (decided or
    /// removed): skipped, not sent.
    Gone,
}

impl SendError {
    /// The HTTP status, when the notifier answered.
    pub fn status(&self) -> Option<u16> {
        match self {
            SendError::Status(s) => Some(*s),
            _ => None,
        }
    }

    /// Network errors and server errors are worth another try.
    fn retryable(&self) -> bool {
        match self {
            SendError::Status(s) => *s >= 500,
            SendError::Expired | SendError::Gone => false,
            _ => true,
        }
    }

    fn from_reqwest(e: &reqwest::Error) -> Self {
        if e.is_timeout() {
            SendError::Timeout
        } else if e.is_connect() {
            SendError::Connect
        } else {
            SendError::Other
        }
    }
}

impl fmt::Display for SendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SendError::Timeout => write!(f, "timed out"),
            SendError::Connect => write!(f, "could not connect"),
            SendError::Status(s) => write!(f, "the notifier answered HTTP {s}"),
            SendError::Other => write!(f, "the request failed"),
            SendError::Expired => write!(f, "the approval had expired"),
            SendError::Gone => write!(f, "the approval was no longer open"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SenderKind {
    Gotify,
    Ntfy,
    Webhook,
}

impl SenderKind {
    pub fn name(self) -> &'static str {
        match self {
            SenderKind::Gotify => "gotify",
            SenderKind::Ntfy => "ntfy",
            SenderKind::Webhook => "webhook",
        }
    }
}

/// Whether the approval with this id is still open: what the sender asks
/// before it sends a prompt (set once the approval store exists, see
/// [`Sender::attach_approvals`]).
pub type OpenProbe = Arc<dyn Fn(&str) -> bool + Send + Sync>;

pub struct Sender {
    kind: SenderKind,
    open: OnceLock<OpenProbe>,
    url: Url,
    /// Host only, for display.
    host: String,
    token: Option<Zeroizing<String>>,
    client: Client,
    retry_delays: Vec<Duration>,
    pub sent: AtomicU64,
    pub failed: AtomicU64,
    /// Prompts not sent because their approval had expired or was gone.
    pub skipped: AtomicU64,
    last_warn: Mutex<Option<Instant>>,
}

impl Sender {
    pub fn name(&self) -> &'static str {
        self.kind.name()
    }

    /// Ask `open` before every attempt to send an approval prompt. The
    /// sender holds no approval store, only this question, so that the
    /// notifier does not depend on the store; the first probe is kept.
    pub fn attach_approvals(&self, open: OpenProbe) {
        let _ = self.open.set(open);
    }

    /// Whether `n` is an approval prompt whose approval is not open now.
    fn gone(&self, n: &Notification) -> bool {
        let Some(approval) = n.event.approval.as_ref() else {
            return false;
        };
        self.open.get().is_some_and(|open| !open(&approval.id))
    }

    /// The host of the notifier URL, for the admin UI.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The token as a header value that stays out of debug output.
    fn secret_header(&self, prefix: &str) -> Option<HeaderValue> {
        let token = self.token.as_ref()?;
        let text = Zeroizing::new(format!("{prefix}{}", token.as_str()));
        let mut value = HeaderValue::from_str(&text).ok()?;
        value.set_sensitive(true);
        Some(value)
    }

    /// The request for `n`: the shape each notifier expects.
    pub fn build_request(&self, n: &Notification) -> RequestBuilder {
        match self.kind {
            SenderKind::Gotify => {
                let url = format!("{}/message", self.url.as_str().trim_end_matches('/'));
                let mut req = self.client.post(url).json(&serde_json::json!({
                    "title": n.title,
                    "message": n.message,
                    "priority": n.severity.gotify_priority(),
                }));
                if let Some(v) = self.secret_header("") {
                    req = req.header(HeaderName::from_static("x-gotify-key"), v);
                }
                req
            }
            SenderKind::Ntfy => {
                let mut req = self
                    .client
                    .post(self.url.clone())
                    .header(CONTENT_TYPE, "text/plain; charset=utf-8")
                    .header("Title", n.title.as_str())
                    .header("Priority", n.severity.ntfy_priority())
                    .header("Tags", n.tags)
                    .body(n.message.clone());
                if let Some(v) = self.secret_header("Bearer ") {
                    req = req.header(AUTHORIZATION, v);
                }
                req
            }
            SenderKind::Webhook => {
                let mut req = self.client.post(self.url.clone()).json(&n.webhook_body());
                if let Some(v) = self.secret_header("Bearer ") {
                    req = req.header(AUTHORIZATION, v);
                }
                req
            }
        }
    }

    /// Send `n`; with `retries`, a network error or a 5xx answer is retried
    /// after each of the configured delays. Returns the HTTP status.
    pub async fn deliver(&self, n: &Notification, retries: bool) -> Result<u16, SendError> {
        let delays: &[Duration] = if retries { &self.retry_delays } else { &[] };
        let mut attempt = 0;
        loop {
            // Checked before every attempt, so also after a wait in the queue
            // and after a retry delay.
            if expired(n, Utc::now()) {
                return Err(SendError::Expired);
            }
            if self.gone(n) {
                return Err(SendError::Gone);
            }
            let error = match self.build_request(n).send().await {
                Ok(resp) if resp.status().is_success() => return Ok(resp.status().as_u16()),
                Ok(resp) => SendError::Status(resp.status().as_u16()),
                Err(e) => SendError::from_reqwest(&e),
            };
            match delays.get(attempt) {
                Some(delay) if error.retryable() => {
                    tokio::time::sleep(*delay).await;
                    attempt += 1;
                }
                _ => return Err(error),
            }
        }
    }

    /// Deliver and count; a failure is logged at most once a minute.
    async fn deliver_and_count(&self, n: &Notification) {
        match self.deliver(n, true).await {
            Ok(_) => {
                self.sent.fetch_add(1, Ordering::Relaxed);
            }
            Err(SendError::Expired) => {
                self.skipped.fetch_add(1, Ordering::Relaxed);
                tracing::info!(
                    sender = self.name(),
                    "approval prompt not sent: the approval had expired"
                );
            }
            Err(SendError::Gone) => {
                self.skipped.fetch_add(1, Ordering::Relaxed);
                // The approval's id only, never the link that carries its token.
                tracing::debug!(
                    sender = self.name(),
                    approval_id = n.event.approval.as_ref().map_or("", |a| a.id.as_str()),
                    "approval prompt not sent: the approval was no longer open"
                );
            }
            Err(e) => {
                self.failed.fetch_add(1, Ordering::Relaxed);
                let mut last = self.last_warn.lock().unwrap_or_else(|e| e.into_inner());
                if last.is_none_or(|at| at.elapsed() >= WARN_EVERY) {
                    *last = Some(Instant::now());
                    tracing::warn!(
                        sender = self.name(),
                        host = %self.host,
                        error = %e,
                        "notification could not be delivered"
                    );
                }
            }
        }
    }
}

/// The deadline of the approval a prompt asks about, when it has one.
fn approval_deadline(n: &Notification) -> Option<DateTime<Utc>> {
    let approval = n.event.approval.as_ref()?;
    DateTime::parse_from_rfc3339(&approval.expires_at)
        .ok()
        .map(|t| t.with_timezone(&Utc))
}

/// Whether `n` is an approval prompt whose approval has run out at `now`.
fn expired(n: &Notification, now: DateTime<Utc>) -> bool {
    approval_deadline(n).is_some_and(|deadline| deadline <= now)
}

/// One sender's worker: takes notifications off its queue one at a time, so a
/// slow notifier delays only itself.
pub async fn run_worker(sender: Arc<Sender>, mut rx: mpsc::Receiver<Arc<Notification>>) {
    while let Some(n) = rx.recv().await {
        sender.deliver_and_count(&n).await;
    }
}

/// The extra CA certificates in `path`, or why they cannot be used (no file
/// content in the message).
pub fn load_ca(path: &str) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>, String> {
    crate::tls::load_pem_certs(std::path::Path::new(path), "notify.ca_file")
}

/// The shared client: no redirects, a timeout, optional extra CA. It ignores
/// proxy environment variables, like the other clients of the project.
fn build_client(cfg: &NotifyConfig, opts: &SendOptions) -> FerroResult<Client> {
    let mut roots = crate::tls::public_roots();
    if !cfg.ca_file.trim().is_empty() {
        let certs = load_ca(cfg.ca_file.trim()).map_err(FerroError::Config)?;
        crate::tls::add_roots(&mut roots, &certs).map_err(|_| {
            FerroError::Config("notify.ca_file holds a certificate that cannot be a CA".into())
        })?;
    }
    let tls = crate::tls::client_config(opts.profile, crate::tls::Class::Notify, roots)
        .map_err(FerroError::Config)?;
    crate::tls::http_client(&tls)
        .redirect(Policy::none())
        .timeout(opts.timeout)
        .connect_timeout(opts.timeout)
        .no_proxy()
        .user_agent(concat!("ferrowarden/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|_| FerroError::Config("cannot build the notifier HTTP client".to_string()))
}

/// The senders `cfg` enables, sharing one client.
pub fn build(cfg: &NotifyConfig, opts: &SendOptions) -> FerroResult<Vec<Arc<Sender>>> {
    let client = build_client(cfg, opts)?;
    let mut out = Vec::new();
    for (name, raw) in cfg.urls() {
        let (kind, token) = match name {
            "gotify" => (SenderKind::Gotify, cfg.tokens.gotify.clone()),
            "ntfy" => (SenderKind::Ntfy, cfg.tokens.ntfy.clone()),
            _ => (SenderKind::Webhook, cfg.tokens.webhook.clone()),
        };
        let url = Url::parse(raw)
            .map_err(|_| FerroError::Config(format!("notify.{name}_url is not a valid URL")))?;
        let host = url.host_str().unwrap_or_default().to_string();
        out.push(Arc::new(Sender {
            kind,
            open: OnceLock::new(),
            url,
            host,
            token,
            client: client.clone(),
            retry_delays: opts.retry_delays.clone(),
            sent: AtomicU64::new(0),
            failed: AtomicU64::new(0),
            skipped: AtomicU64::new(0),
            last_warn: Mutex::new(None),
        }));
    }
    Ok(out)
}
