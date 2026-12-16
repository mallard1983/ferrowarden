//! What a notification says, and the only fields it may be built from.
//!
//! [`EventFields`] is the allow-list. [`EventFields::from_event`] is the one
//! place a [`SecurityEvent`] is read for a notification, and it reads exactly
//! these things: the category and action, the outcome and reason code, the key
//! name and short id, the credential names (placeholder labels), the target
//! **host** (`url.domain`, never `url.original`), the source IP, the request id
//! and the timestamp, plus one count. The one exception is the approval prompt
//! (`approval_requested`), which also carries the method, the target host with
//! its port, the path **without the query string** (cut to 200 characters),
//! the approval id, its expiry and a link: the operator needs them to decide.
//! Every title and message is rendered from
//! an `EventFields` and nothing else, and the webhook's `event` object is that
//! same struct serialized, so there is no field for a URL path or query, a
//! header name or value, a body, a credential value, a token, the API prefix or
//! a Vaultwarden message to be copied into. Free text that does come from an
//! agent or an operator (names, hosts) is reduced to a safe character set and
//! cut short first.

use chrono::{DateTime, SecondsFormat, Utc};
use serde::Serialize;
use serde_json::{json, Value};

use super::Category;
use crate::events::{Action, Outcome, SecurityEvent};

/// Longest name (key or credential) in a notification.
const MAX_NAME: usize = 48;
/// Credential names kept in the event fields.
const MAX_CREDENTIALS: usize = 10;
/// Credential names spelled out in a message.
const NAMES_IN_MESSAGE: usize = 3;
/// Longest host name (RFC 1035).
const MAX_HOST: usize = 253;
/// Longest path in an approval prompt.
const MAX_PATH: usize = 200;
/// Longest link in an approval prompt.
const MAX_LINK: usize = 512;

/// How urgent a notification is. Maps to Gotify priority 8/4 and ntfy
/// `high`/`default`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    High,
    Normal,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::High => "high",
            Severity::Normal => "normal",
        }
    }
    pub fn gotify_priority(self) -> u8 {
        match self {
            Severity::High => 8,
            Severity::Normal => 4,
        }
    }
    pub fn ntfy_priority(self) -> &'static str {
        match self {
            Severity::High => "high",
            Severity::Normal => "default",
        }
    }
}

// ── The allow-list ────────────────────────────────────────────────────────────

/// The event fields a notification may carry. Adding a field here is the only
/// way to put more of an event into a notification.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct EventFields {
    pub category: &'static str,
    pub action: &'static str,
    pub outcome: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_name: Option<String>,
    /// The first eight characters of the key id.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    /// Placeholder labels, never values.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub credentials: Vec<String>,
    /// The host only (`url.domain`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// RFC 3339, UTC.
    pub timestamp: String,
    /// How many occurrences this notification stands for.
    pub count: u64,
    /// What an approval prompt shows (`approval_requested` only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval: Option<ApprovalFields>,
    /// What a rotation digest lists (`rotation_check` only). Not part of the
    /// webhook's `event` object: the webhook body carries it as its own
    /// `rotation` member ([`Notification::webhook_body`]).
    #[serde(skip)]
    pub rotation: Option<RotationFields>,
}

/// The lists of a rotation digest: names and dates, never a value. At most
/// ten items per list; the totals say how many there were.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RotationFields {
    /// A reminder stage was reached; not yet past the due date.
    pub due: Vec<RotationDueItem>,
    /// Past the due date.
    pub overdue: Vec<RotationDueItem>,
    /// A rotation started and never committed or aborted, for over a day.
    pub pending: Vec<RotationPendingItem>,
    pub due_total: u64,
    pub overdue_total: u64,
    pub pending_total: u64,
}

/// One item of a digest's `due` or `overdue` list.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RotationDueItem {
    pub name: String,
    /// `YYYY-MM-DD`, UTC.
    pub due_date: String,
    /// Negative once overdue.
    pub days_left: i64,
}

/// One item of a digest's `pending` list.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RotationPendingItem {
    pub name: String,
    /// `YYYY-MM-DD`, UTC: the item's last edit, which started the rotation.
    pub since: String,
}

impl RotationFields {
    fn from_event(event: &SecurityEvent) -> Option<Self> {
        if event.event.action != Action::RotationCheck {
            return None;
        }
        let details = event.ferrowarden.details.as_ref()?;
        let total = |key: &str| details.get(key).and_then(Value::as_u64).unwrap_or(0);
        let list = |key: &str| {
            details
                .get(key)
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .take(MAX_CREDENTIALS)
        };
        let due = |key: &str| -> Vec<RotationDueItem> {
            list(key)
                .filter_map(|i| {
                    Some(RotationDueItem {
                        name: clean_name(i.get("credential")?.as_str()?, MAX_NAME),
                        due_date: clean_date(i.get("due_date")?.as_str()?),
                        days_left: i.get("days_left")?.as_i64()?,
                    })
                })
                .collect()
        };
        Some(Self {
            due: due("due"),
            overdue: due("overdue"),
            pending: list("pending")
                .filter_map(|i| {
                    Some(RotationPendingItem {
                        name: clean_name(i.get("credential")?.as_str()?, MAX_NAME),
                        since: clean_date(i.get("revision_date")?.as_str()?),
                    })
                })
                .collect(),
            due_total: total("due_count"),
            overdue_total: total("overdue_count"),
            pending_total: total("pending_count"),
        })
    }
}

/// A date for display: digits and `-` only, the first ten characters
/// (`YYYY-MM-DD`; anything after, such as a time, is cut).
fn clean_date(s: &str) -> String {
    s.chars()
        .take(10)
        .filter(|c| c.is_ascii_digit() || *c == '-')
        .collect()
}

/// The fields of an approval prompt beyond the common ones. Never a value: the
/// path has no query string, and the credentials are names.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ApprovalFields {
    pub id: String,
    /// `forward` (use a credential), `create` (create one), `rotate`
    /// (rotate its password), `card_use` (use a payment card, for this one
    /// request) or `ssh_exec` (run a command on an SSH target).
    pub kind: &'static str,
    /// Empty for a create.
    pub method: String,
    /// The target host, with `:port` when the port is not the default. Empty
    /// for a create.
    pub target: String,
    /// The path as the agent sent it, without query or fragment, cut to 200
    /// characters. Empty for a create.
    pub path: String,
    /// What a create asks for: names, URIs and generation options, never a
    /// value (there is none yet).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub create: Option<CreateFields>,
    /// What a rotation asks for: the name, the collection and the generation
    /// options, never a value (there is none yet).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rotate: Option<RotateFields>,
    /// The cards a `card_use` asks for and which of their values it uses:
    /// names only, never a value or a digit. Empty for the other kinds.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub card: Vec<CardUseFields>,
    /// The other credentials a `card_use` request uses (names): the one
    /// approval covers them too, for this request, so the human is told.
    /// Empty for the other kinds.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub card_also_uses: Vec<String>,
    /// What an `ssh_exec` asks for: the target, the rule, the profile and
    /// whether approving covers one command. **Never the command** (its argv
    /// is shown to the approver on the approval page, behind a sign-in or the
    /// link's token, and nowhere else), and no host or user.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssh: Option<SshFields>,
    /// For a `forward`: the longest approval the approver may give, in
    /// minutes (0: this one request only), and the credential whose cap set
    /// it, when one did.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_minutes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_minutes_credential: Option<String>,
    /// For a `forward`: the sessions the request uses and the credential each
    /// came from (names only).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sessions: Vec<SessionFields>,
    /// RFC 3339, UTC.
    pub expires_at: String,
    /// `<ui.public_url>/approvals/<id>`, when `ui.public_url` is set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub link: Option<String>,
}

/// What an SSH approval prompt shows. Cleaned like every other field.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SshFields {
    /// The target's name.
    pub target: String,
    /// The place of the rule in the target's list.
    pub rule_index: u64,
    /// The program as the rule names it.
    pub program: String,
    pub profile: Option<String>,
    pub write_rule: bool,
    /// Approving covers this one command (used up by it); otherwise it is a
    /// grant for the minutes in `max_minutes`, covering any read rule of the
    /// target with this profile that needs only these credentials.
    pub one_shot: bool,
    /// The approval is for writing a file (`POST /v1/ssh/write-file`), not
    /// for running a command.
    pub write_file: bool,
}

impl SshFields {
    fn from_details(d: &serde_json::Map<String, Value>) -> Option<Self> {
        let text = |key: &str| d.get(key).and_then(Value::as_str);
        Some(Self {
            target: clean_name(text("target")?, MAX_NAME),
            rule_index: d.get("rule_index")?.as_u64()?,
            program: clean_name(text("rule_program")?, MAX_NAME),
            profile: text("profile").map(|p| clean_name(p, MAX_NAME)),
            write_rule: d.get("write_rule")?.as_bool()?,
            one_shot: d.get("one_shot")?.as_bool()?,
            write_file: d
                .get("write_file")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        })
    }
}

/// A session a forward request uses, and the credential it came from.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SessionFields {
    pub session: String,
    pub credential: String,
}

impl SessionFields {
    fn from_detail(d: &serde_json::Map<String, Value>) -> Vec<Self> {
        d.get("sessions")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .take(MAX_CREDENTIALS)
            .filter_map(|s| {
                Some(Self {
                    session: clean_name(s.get("session")?.as_str()?, MAX_NAME),
                    credential: clean_name(s.get("credential")?.as_str()?, MAX_NAME),
                })
            })
            .collect()
    }
}

/// One card of a card-use prompt: its name and the names of the values the
/// request uses (`number`, `code`, ...). Cleaned like every other field.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CardUseFields {
    pub name: String,
    pub values: Vec<String>,
}

impl CardUseFields {
    /// The names of the other credentials the request uses, cleaned.
    fn also_uses(d: &Value) -> Vec<String> {
        d.get("also_uses")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .take(MAX_CREDENTIALS)
            .map(|v| clean_name(v, MAX_NAME))
            .collect()
    }

    fn from_detail(d: &Value) -> Vec<Self> {
        d.get("credentials")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .take(MAX_CREDENTIALS)
            .filter_map(|c| {
                Some(Self {
                    name: clean_name(c.get("credential")?.as_str()?, MAX_NAME),
                    values: c
                        .get("values")?
                        .as_array()?
                        .iter()
                        .filter_map(Value::as_str)
                        .take(MAX_CREDENTIALS)
                        .map(|v| clean_name(v, MAX_NAME))
                        .collect(),
                })
            })
            .collect()
    }
}

/// What a create prompt shows. Cleaned like every other field.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CreateFields {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    pub uris: Vec<String>,
    pub charset: String,
    pub length: u64,
    pub approval_required: bool,
    pub collection: String,
}

impl CreateFields {
    fn from_detail(c: &Value) -> Option<Self> {
        let text = |key: &str| c.get(key).and_then(Value::as_str);
        let generate = c.get("generate")?;
        Some(Self {
            name: clean_name(text("name")?, MAX_NAME),
            username: text("username").map(|u| clean_name(u, MAX_NAME)),
            uris: c
                .get("uris")?
                .as_array()?
                .iter()
                .filter_map(Value::as_str)
                .take(MAX_CREDENTIALS)
                .map(clean_uri)
                .collect(),
            charset: clean_id(generate.get("charset")?.as_str()?, 16),
            length: generate.get("length")?.as_u64()?,
            approval_required: c.get("approval_required")?.as_bool()?,
            collection: clean_name(text("collection")?, MAX_NAME),
        })
    }
}

/// What a rotate prompt shows. Cleaned like every other field.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RotateFields {
    pub name: String,
    pub charset: String,
    pub length: u64,
    pub collection: String,
}

impl RotateFields {
    fn from_detail(c: &Value) -> Option<Self> {
        let text = |key: &str| c.get(key).and_then(Value::as_str);
        let generate = c.get("generate")?;
        Some(Self {
            name: clean_name(text("name")?, MAX_NAME),
            charset: clean_id(generate.get("charset")?.as_str()?, 16),
            length: generate.get("length")?.as_u64()?,
            collection: clean_name(text("collection")?, MAX_NAME),
        })
    }
}

/// A URI for display: printable ASCII only, cut to [`MAX_LINK`] characters.
fn clean_uri(s: &str) -> String {
    s.chars()
        .take(MAX_LINK)
        .map(|c| if c.is_ascii_graphic() { c } else { '?' })
        .collect()
}

impl ApprovalFields {
    fn from_event(event: &SecurityEvent) -> Option<Self> {
        if event.event.action != Action::ApprovalRequested {
            return None;
        }
        let details = event.ferrowarden.details.as_ref()?;
        let text = |key: &str| details.get(key).and_then(Value::as_str);
        if text("kind") == Some("create") {
            return Some(Self {
                id: clean_token(text("approval_id")?, 64),
                kind: "create",
                method: String::new(),
                target: String::new(),
                path: String::new(),
                create: Some(CreateFields::from_detail(details.get("create")?)?),
                rotate: None,
                card: Vec::new(),
                card_also_uses: Vec::new(),
                ssh: None,
                max_minutes: None,
                max_minutes_credential: None,
                sessions: Vec::new(),
                expires_at: clean_time(text("expires_at")?),
                link: text("link").and_then(clean_link),
            });
        }
        if text("kind") == Some("rotate") {
            return Some(Self {
                id: clean_token(text("approval_id")?, 64),
                kind: "rotate",
                method: String::new(),
                target: String::new(),
                path: String::new(),
                create: None,
                rotate: Some(RotateFields::from_detail(details.get("rotate")?)?),
                card: Vec::new(),
                card_also_uses: Vec::new(),
                ssh: None,
                max_minutes: None,
                max_minutes_credential: None,
                sessions: Vec::new(),
                expires_at: clean_time(text("expires_at")?),
                link: text("link").and_then(clean_link),
            });
        }
        if text("kind") == Some("ssh_exec") {
            return Some(Self {
                id: clean_token(text("approval_id")?, 64),
                kind: "ssh_exec",
                method: String::new(),
                target: String::new(),
                path: String::new(),
                create: None,
                rotate: None,
                card: Vec::new(),
                card_also_uses: Vec::new(),
                ssh: Some(SshFields::from_details(details)?),
                max_minutes: details.get("max_minutes").and_then(Value::as_u64),
                max_minutes_credential: text("max_minutes_credential")
                    .map(|c| clean_name(c, MAX_NAME)),
                sessions: Vec::new(),
                expires_at: clean_time(text("expires_at")?),
                link: text("link").and_then(clean_link),
            });
        }
        let card_use = text("kind") == Some("card_use");
        let (card, card_also_uses) = if card_use {
            let detail = details.get("card_use")?;
            (
                CardUseFields::from_detail(detail),
                CardUseFields::also_uses(detail),
            )
        } else {
            (Vec::new(), Vec::new())
        };
        Some(Self {
            id: clean_token(text("approval_id")?, 64),
            kind: if card_use { "card_use" } else { "forward" },
            create: None,
            rotate: None,
            card,
            card_also_uses,
            ssh: None,
            max_minutes: if card_use {
                None
            } else {
                details.get("max_minutes").and_then(Value::as_u64)
            },
            max_minutes_credential: if card_use {
                None
            } else {
                text("max_minutes_credential").map(|c| clean_name(c, MAX_NAME))
            },
            sessions: if card_use {
                Vec::new()
            } else {
                SessionFields::from_detail(details)
            },
            method: clean_id(
                &event
                    .http
                    .as_ref()?
                    .request
                    .as_ref()?
                    .method
                    .to_ascii_uppercase(),
                16,
            ),
            target: clean_host(text("host")?)?,
            path: clean_path(text("path").unwrap_or("/")),
            expires_at: clean_time(text("expires_at")?),
            link: text("link").and_then(clean_link),
        })
    }
}

impl EventFields {
    /// Project `event` onto the allow-list. This function is the whole
    /// interface between an event and a notification.
    pub fn from_event(category: Category, event: &SecurityEvent, count: u64) -> Self {
        Self {
            category: category.as_str(),
            action: event.event.action.as_str(),
            outcome: event.event.outcome.as_str(),
            reason: event.event.reason.map(|r| r.as_str()),
            key_name: event
                .ferrowarden
                .key
                .as_ref()
                .map(|k| clean_name(&k.name, MAX_NAME)),
            key_id: event
                .ferrowarden
                .key
                .as_ref()
                .map(|k| clean_id(&k.id, 8))
                .filter(|id| !id.is_empty()),
            credentials: event
                .ferrowarden
                .credentials
                .iter()
                .take(MAX_CREDENTIALS)
                .map(|c| clean_name(c, MAX_NAME))
                .collect(),
            target_host: event
                .url
                .as_ref()
                .and_then(|u| u.domain.as_deref())
                .and_then(clean_host),
            source_ip: event.source.as_ref().map(|s| s.ip.to_string()),
            request_id: event
                .ferrowarden
                .request_id
                .as_deref()
                .map(|r| clean_id(r, 40))
                .filter(|r| !r.is_empty()),
            timestamp: rfc3339(event.timestamp),
            count,
            approval: ApprovalFields::from_event(event),
            rotation: RotationFields::from_event(event),
        }
    }

    /// Fields of a notification Ferrowarden raises itself (paused, dropped,
    /// test): fixed words and a count, nothing from a request.
    pub fn internal(
        category: Category,
        action: &'static str,
        outcome: Outcome,
        count: u64,
        at: DateTime<Utc>,
    ) -> Self {
        Self {
            category: category.as_str(),
            action,
            outcome: outcome.as_str(),
            reason: None,
            key_name: None,
            key_id: None,
            credentials: Vec::new(),
            target_host: None,
            source_ip: None,
            request_id: None,
            timestamp: rfc3339(at),
            count,
            approval: None,
            rotation: None,
        }
    }
}

fn rfc3339(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// A name for display: letters, digits and a few punctuation marks survive,
/// everything else (control characters, braces, slashes, quotes of other
/// kinds) becomes `?`. Cut to `max` characters.
fn clean_name(s: &str, max: usize) -> String {
    s.chars()
        .take(max)
        .map(|c| {
            if c.is_ascii_alphanumeric()
                || matches!(c, ' ' | '_' | '.' | '-' | ':' | '\'' | '(' | ')' | '+')
            {
                c
            } else {
                '?'
            }
        })
        .collect()
}

/// An identifier: letters, digits and `-` only, cut to `max` characters.
fn clean_id(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(max)
        .collect()
}

/// A path for display: printable ASCII only (anything else becomes `?`), cut
/// to [`MAX_PATH`] characters. The query string is gone before it gets here.
fn clean_path(s: &str) -> String {
    let path = s.split(['?', '#']).next().unwrap_or("");
    path.chars()
        .take(MAX_PATH)
        .map(|c| if c.is_ascii_graphic() { c } else { '?' })
        .collect()
}

/// An RFC 3339 time: digits and `-:.TZ+` only.
fn clean_time(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_digit() || matches!(c, '-' | ':' | '.' | 'T' | 'Z' | '+'))
        .take(40)
        .collect()
}

/// A link for display: an absolute `http(s)` URL of printable ASCII.
fn clean_link(s: &str) -> Option<String> {
    let ok = s.len() <= MAX_LINK
        && (s.starts_with("https://") || s.starts_with("http://"))
        && s.chars().all(|c| c.is_ascii_graphic());
    ok.then(|| s.to_string())
}

/// A URL-safe token (an approval id): letters, digits, `-` and `_`.
fn clean_token(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(max)
        .collect()
}

/// A host name or IP literal as the URL parser produced it. Anything with
/// other characters is dropped rather than shown.
fn clean_host(s: &str) -> Option<String> {
    let ok = !s.is_empty()
        && s.len() <= MAX_HOST
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '[' | ']'));
    ok.then(|| s.to_ascii_lowercase())
}

// ── What kind of notification it is ───────────────────────────────────────────

/// Why a notification is sent. It decides the title, the text, the severity
/// and the tags.
#[derive(Debug, Clone, PartialEq)]
pub enum Kind {
    Blocked,
    AuthFailures {
        agent: u32,
        admin: u32,
        ui: u32,
        window_secs: u64,
    },
    LockedOut,
    VaultLocked,
    VaultUnlockFailed,
    VaultSyncFailed,
    VaultRecovered,
    KeyCreated,
    KeyRevoked,
    KeyPolicyChanged,
    UiSignIn,
    EventsDropped,
    /// The audit journal could not be written.
    JournalFailed,
    /// After a restart, the outcome of a journalled change is unknown.
    JournalOutcomeUnknown,
    AuditUploadFailed,
    NotificationsDropped,
    Paused {
        limit: u32,
    },
    Test,
    /// A request is waiting for a human to approve or deny it.
    ApprovalRequest,
    /// A credential was created (opt-in, `admin` category).
    CredentialCreated,
    /// A rotation was committed: the new password is the password (opt-in,
    /// `admin` category).
    RotationCommitted,
    /// A pending rotation was thrown away (opt-in, `admin` category).
    RotationAborted,
    /// The daily rotation digest (`rotation` category). `overdue`: at least
    /// one item is past its due date.
    RotationDigest {
        overdue: bool,
    },
}

impl Kind {
    pub fn severity(&self) -> Severity {
        match self {
            Kind::Blocked
            | Kind::AuthFailures { .. }
            | Kind::LockedOut
            | Kind::VaultLocked
            | Kind::VaultUnlockFailed
            | Kind::VaultSyncFailed
            | Kind::EventsDropped
            | Kind::JournalFailed
            | Kind::JournalOutcomeUnknown
            | Kind::AuditUploadFailed
            | Kind::NotificationsDropped
            | Kind::Paused { .. }
            | Kind::ApprovalRequest
            | Kind::RotationDigest { overdue: true } => Severity::High,
            Kind::VaultRecovered
            | Kind::KeyCreated
            | Kind::KeyRevoked
            | Kind::KeyPolicyChanged
            | Kind::UiSignIn
            | Kind::CredentialCreated
            | Kind::RotationCommitted
            | Kind::RotationAborted
            | Kind::RotationDigest { overdue: false }
            | Kind::Test => Severity::Normal,
        }
    }

    /// ntfy tags (emoji short codes).
    fn tags(&self) -> &'static str {
        match self {
            Kind::Blocked
            | Kind::EventsDropped
            | Kind::JournalFailed
            | Kind::JournalOutcomeUnknown
            | Kind::AuditUploadFailed
            | Kind::NotificationsDropped
            | Kind::Paused { .. } => "warning",
            Kind::AuthFailures { .. } | Kind::LockedOut => "lock,warning",
            Kind::VaultLocked | Kind::VaultUnlockFailed | Kind::VaultSyncFailed => "lock",
            Kind::VaultRecovered | Kind::Test => "white_check_mark",
            Kind::KeyCreated
            | Kind::KeyRevoked
            | Kind::KeyPolicyChanged
            | Kind::UiSignIn
            | Kind::CredentialCreated
            | Kind::RotationCommitted
            | Kind::RotationAborted => "key",
            Kind::ApprovalRequest => "key,hourglass_flowing_sand",
            Kind::RotationDigest { overdue: true } => "rotating_light,calendar",
            Kind::RotationDigest { overdue: false } => "calendar",
        }
    }

    fn title(&self) -> &'static str {
        match self {
            Kind::Blocked => "Ferrowarden: request blocked",
            Kind::AuthFailures { .. } => "Ferrowarden: repeated authentication failures",
            Kind::LockedOut => "Ferrowarden: sign-in locked out",
            Kind::VaultLocked => "Ferrowarden: vault locked",
            Kind::VaultUnlockFailed => "Ferrowarden: vault unlock failed",
            Kind::VaultSyncFailed => "Ferrowarden: vault sync failed",
            Kind::VaultRecovered => "Ferrowarden: vault unlocked",
            Kind::KeyCreated => "Ferrowarden: agent key created",
            Kind::KeyRevoked => "Ferrowarden: agent key revoked",
            Kind::KeyPolicyChanged => "Ferrowarden: agent key policy changed",
            Kind::UiSignIn => "Ferrowarden: admin UI sign-in",
            Kind::EventsDropped => "Ferrowarden: security events dropped",
            Kind::JournalFailed => "Ferrowarden: audit journal failing",
            Kind::JournalOutcomeUnknown => "Ferrowarden: change outcome unknown",
            Kind::AuditUploadFailed => "Ferrowarden: audit archive upload failing",
            Kind::NotificationsDropped => "Ferrowarden: notifications dropped",
            Kind::Paused { .. } => "Ferrowarden: notifications paused",
            Kind::Test => "Ferrowarden: test notification",
            Kind::ApprovalRequest => "Ferrowarden: approval needed",
            Kind::CredentialCreated => "Ferrowarden: credential created",
            Kind::RotationCommitted => "Ferrowarden: credential rotated",
            Kind::RotationAborted => "Ferrowarden: rotation aborted",
            Kind::RotationDigest { .. } => "Ferrowarden: rotation reminders",
        }
    }
}

// ── Rendering ─────────────────────────────────────────────────────────────────

/// A finished notification: what every sender gets.
#[derive(Debug, Clone, PartialEq)]
pub struct Notification {
    pub category: Category,
    pub severity: Severity,
    pub title: String,
    pub message: String,
    /// ntfy tags.
    pub tags: &'static str,
    /// The allow-listed fields the message was built from.
    pub event: EventFields,
    /// Occurrences folded into this notification by rate limiting.
    pub suppressed: u64,
}

impl Notification {
    /// Render `kind` from `fields`. `suppressed` and `since` summarise what
    /// the rate limit held back for the same subject.
    pub fn render(
        category: Category,
        kind: &Kind,
        fields: EventFields,
        suppressed: u64,
        since: Option<DateTime<Utc>>,
    ) -> Self {
        let mut message = message(kind, &fields);
        if suppressed > 0 {
            message.push_str(&format!(" And {suppressed} more"));
            if let Some(since) = since {
                message.push_str(&format!(" since {}", since.format("%H:%M UTC")));
            }
            message.push('.');
        }
        Self {
            category,
            severity: kind.severity(),
            title: kind.title().to_string(),
            message,
            tags: kind.tags(),
            event: fields,
            suppressed,
        }
    }

    /// The test notification. It carries no event, only fixed words.
    pub fn test() -> Self {
        let fields = EventFields::internal(
            Category::System,
            "notify_test",
            Outcome::Success,
            1,
            Utc::now(),
        );
        Self::render(Category::System, &Kind::Test, fields, 0, None)
    }

    /// The JSON body of the generic webhook.
    pub fn webhook_body(&self) -> Value {
        let mut body = json!({
            "source": "ferrowarden",
            "schema_version": 1,
            "category": self.category.as_str(),
            "severity": self.severity.as_str(),
            "title": self.title,
            "message": self.message,
            "event": self.event,
            "suppressed": self.suppressed,
        });
        // The rotation digest's lists, for a webhook that wants more than the
        // message text (docs/notifications.md).
        if let (Some(rotation), Some(map)) = (&self.event.rotation, body.as_object_mut()) {
            map.insert("rotation".to_string(), json!(rotation));
        }
        body
    }
}

/// Why a request was blocked, in a few plain words.
fn why(reason: Option<&str>) -> &'static str {
    match reason {
        Some("credential_host_not_allowed") => "credential not bound to that host",
        Some("target_blocked") => "target not allowed by the outbound policy",
        Some("credential_out_of_scope") => "credential not available to this key",
        Some("method_not_allowed") => "method not allowed for this key",
        Some("reprompt_required") => "credential needs a master password re-prompt",
        Some("protected_container") => {
            "Ferrowarden never lets a command reach inside a protected container or its data"
        }
        _ => "refused by policy",
    }
}

/// `a`, `a and b`, `a, b and c`, `a, b, c and N more`.
fn list(names: &[String]) -> String {
    let shown: Vec<&str> = names
        .iter()
        .take(NAMES_IN_MESSAGE)
        .map(String::as_str)
        .collect();
    let more = names.len().saturating_sub(NAMES_IN_MESSAGE);
    let mut out = match shown.as_slice() {
        [] => String::new(),
        [one] => (*one).to_string(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    };
    if more > 0 {
        out = format!("{} and {more} more", shown.join(", "));
    }
    out
}

/// `Source 1.2.3.4, request 0193abcd….` (whatever is known), or nothing.
fn origin(f: &EventFields) -> String {
    let mut parts = Vec::new();
    if let Some(ip) = &f.source_ip {
        parts.push(format!("Source {ip}"));
    }
    if let Some(id) = &f.request_id {
        let short: String = id.chars().take(8).collect();
        let ellipsis = if id.chars().count() > 8 {
            "\u{2026}"
        } else {
            ""
        };
        parts.push(format!("request {short}{ellipsis}"));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(" {}.", parts.join(", "))
    }
}

/// `Key "name" (id 11111111)`, or a fallback.
fn key_phrase(f: &EventFields, fallback: &str) -> String {
    match (&f.key_name, &f.key_id) {
        (Some(name), Some(id)) => format!("Key \"{name}\" (id {id})"),
        (Some(name), None) => format!("Key \"{name}\""),
        (None, Some(id)) => format!("Key {id}"),
        (None, None) => fallback.to_string(),
    }
}

fn window_text(secs: u64) -> String {
    if secs.is_multiple_of(3600) {
        let h = secs / 3600;
        format!("{h} hour{}", if h == 1 { "" } else { "s" })
    } else if secs.is_multiple_of(60) {
        let m = secs / 60;
        format!("{m} minute{}", if m == 1 { "" } else { "s" })
    } else {
        format!("{secs} seconds")
    }
}

fn message(kind: &Kind, f: &EventFields) -> String {
    let tail = origin(f);
    match kind {
        Kind::Blocked => {
            let who = key_phrase(f, "An agent key");
            // The container gate: an SSH command, no host and no credential
            // of the agent's own to name, and none of its text is known.
            if f.reason == Some("protected_container") {
                return format!(
                    "{who} tried to run an SSH command that reaches inside a protected container or its data. Blocked: {}.{tail}",
                    why(f.reason)
                );
            }
            let what = match (f.credentials.is_empty(), &f.target_host) {
                (false, Some(host)) => format!("tried to send {} to {host}", list(&f.credentials)),
                (false, None) => format!("tried to use {}", list(&f.credentials)),
                (true, Some(host)) => format!("sent a request to {host}"),
                (true, None) => "sent a request".to_string(),
            };
            format!("{who} {what}. Blocked: {}.{tail}", why(f.reason))
        }
        Kind::AuthFailures {
            agent,
            admin,
            ui,
            window_secs,
        } => {
            let ip = f.source_ip.as_deref().unwrap_or("one address");
            let mut parts = Vec::new();
            if *agent > 0 {
                parts.push(format!("agent key {agent}"));
            }
            if *admin > 0 {
                parts.push(format!("admin key {admin}"));
            }
            if *ui > 0 {
                parts.push(format!("admin UI {ui}"));
            }
            format!(
                "{} failed authentication attempts from {ip} in the last {} ({}).{}",
                f.count,
                window_text(*window_secs),
                parts.join(", "),
                request_only(f)
            )
        }
        Kind::LockedOut => {
            let ip = f.source_ip.as_deref().unwrap_or("one address");
            format!("The admin UI locked out sign-ins from {ip} after too many failed attempts.{}", request_only(f))
        }
        Kind::VaultLocked => format!(
            "The vault is locked. Agents cannot use credentials until it is unlocked again.{tail}"
        ),
        Kind::VaultUnlockFailed => format!(
            "Ferrowarden could not unlock the vault. Credentials stay unavailable until it can.{tail}"
        ),
        Kind::VaultSyncFailed => format!("Ferrowarden could not sync with the vault.{tail}"),
        Kind::VaultRecovered => {
            "The vault is unlocked again. Credentials are available to agents.".to_string()
        }
        Kind::KeyCreated => format!("{} was created.{tail}", key_phrase(f, "An agent key")),
        Kind::KeyRevoked => format!("{} was revoked.{tail}", key_phrase(f, "An agent key")),
        Kind::KeyPolicyChanged => {
            format!("The policy of {} was changed.{tail}", key_phrase(f, "an agent key"))
        }
        Kind::UiSignIn => format!("Someone signed in to the admin UI.{tail}"),
        Kind::EventsDropped => format!(
            "{} security event{} dropped because the event queue was full.",
            f.count,
            if f.count == 1 { " was" } else { "s were" }
        ),
        Kind::JournalFailed => "The audit journal could not be written. Changes that grant or widen access are refused until it can be; changes that take access away still go through. Check the disk that holds the journal.".to_string(),
        Kind::JournalOutcomeUnknown => "Ferrowarden restarted while an audited change was in progress: the change may or may not have been made. The journal_outcome_unknown event names it; check its state.".to_string(),
        Kind::AuditUploadFailed => "The audit journal's segments could not be uploaded to the archive. They stay on the disk and are tried again; nothing is refused. The audit_upload_failed event says why.".to_string(),
        Kind::NotificationsDropped => format!(
            "{} notification{} dropped because a queue was full.",
            f.count,
            if f.count == 1 { " was" } else { "s were" }
        ),
        Kind::Paused { limit } => format!(
            "Notification limit reached ({limit} per hour). Notifications are paused until the hour rolls over; {} suppressed so far.",
            f.count
        ),
        Kind::Test => "This is a test notification from Ferrowarden. If you can read it, this notifier is set up correctly.".to_string(),
        Kind::ApprovalRequest => approval_message(f),
        Kind::RotationDigest { .. } => rotation_message(f),
        Kind::RotationCommitted | Kind::RotationAborted => {
            let what = if f.credentials.is_empty() {
                "A credential".to_string()
            } else {
                list(&f.credentials)
            };
            let by = key_phrase(f, "an operator");
            if matches!(kind, Kind::RotationCommitted) {
                format!(
                    "The password of {what} was rotated by {by}: the new password the agent set at the service is now the item's password, and the old one is in its password history. No one has seen either.{tail}"
                )
            } else {
                format!(
                    "The pending rotation of {what} was aborted by {by}: the item's password is unchanged.{tail}"
                )
            }
        }
        Kind::CredentialCreated => {
            let what = if f.credentials.is_empty() {
                "A credential".to_string()
            } else {
                list(&f.credentials)
            };
            format!(
                "{what} was created by {} in the managed collection. The password was generated by Ferrowarden and no one has seen it.{tail}",
                key_phrase(f, "an agent key")
            )
        }
    }
}

/// The rotation digest: how many items need attention, then the items by
/// section. The lists are cut to ten each, with "and N more".
fn rotation_message(f: &EventFields) -> String {
    let Some(r) = &f.rotation else {
        return "Some credentials need rotating.".to_string();
    };
    let plural = |n: u64, one: &str, many: &str| format!("{n} {}", if n == 1 { one } else { many });
    let mut summary = Vec::new();
    if r.overdue_total > 0 {
        summary.push(format!("{} overdue", r.overdue_total));
    }
    if r.due_total > 0 {
        summary.push(format!("{} due soon", r.due_total));
    }
    let mut out = String::new();
    if !summary.is_empty() {
        let n = r.overdue_total + r.due_total;
        out.push_str(&format!(
            "{} {} rotating: {}.",
            plural(n, "credential", "credentials"),
            if n == 1 { "needs" } else { "need" },
            summary.join(", ")
        ));
    }
    if r.pending_total > 0 {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(&format!(
            "{} {} started and never finished.",
            plural(r.pending_total, "rotation", "rotations"),
            if r.pending_total == 1 { "was" } else { "were" }
        ));
    }
    let more = |out: &mut String, shown: usize, total: u64| {
        let rest = total.saturating_sub(shown as u64);
        if rest > 0 {
            out.push_str(&format!("\n- and {rest} more"));
        }
    };
    if !r.overdue.is_empty() {
        out.push_str("\n\nOverdue:");
        for i in &r.overdue {
            let late = i.days_left.unsigned_abs();
            out.push_str(&format!(
                "\n- {}: due {} ({late} day{} ago)",
                i.name,
                i.due_date,
                if late == 1 { "" } else { "s" }
            ));
        }
        more(&mut out, r.overdue.len(), r.overdue_total);
    }
    if !r.due.is_empty() {
        out.push_str("\n\nDue soon:");
        for i in &r.due {
            let when = match i.days_left {
                0 => "today".to_string(),
                1 => "tomorrow".to_string(),
                n => format!("in {n} days"),
            };
            out.push_str(&format!("\n- {}: due {} ({when})", i.name, i.due_date));
        }
        more(&mut out, r.due.len(), r.due_total);
    }
    if !r.pending.is_empty() {
        out.push_str("\n\nStarted, not committed or aborted:");
        for i in &r.pending {
            out.push_str(&format!("\n- {}: pending since {}", i.name, i.since));
        }
        more(&mut out, r.pending.len(), r.pending_total);
    }
    out
}

/// The approval prompt: who, which credentials, what request, how to decide.
/// Nothing a request carried beyond its method, host and path.
fn approval_message(f: &EventFields) -> String {
    let who = key_phrase(f, "An agent key");
    let what = if f.credentials.is_empty() {
        "a credential".to_string()
    } else {
        list(&f.credentials)
    };
    let Some(a) = &f.approval else {
        return format!("{who} is waiting for approval to use {what}.");
    };
    if let Some(c) = &a.create {
        return create_message(&who, a, c);
    }
    if let Some(r) = &a.rotate {
        return rotate_message(&who, a, r);
    }
    if a.kind == "card_use" {
        return card_message(&who, a);
    }
    if let Some(ssh) = &a.ssh {
        return ssh_message(&who, &what, a, ssh);
    }
    let expires = DateTime::parse_from_rfc3339(&a.expires_at)
        .map(|t| t.with_timezone(&Utc).format("%H:%M UTC").to_string())
        .unwrap_or_else(|_| a.expires_at.clone());
    let decide = match &a.link {
        Some(link) => format!("Approve or deny: {link} (approving needs an approver code)"),
        None => {
            "Open the Approvals page of the Ferrowarden admin UI to approve or deny.".to_string()
        }
    };
    // Which sessions the request comes in through, and how long the approver
    // may approve for (the smallest cap among the credentials).
    let sessions = if a.sessions.is_empty() {
        String::new()
    } else {
        let from = a
            .sessions
            .iter()
            .map(|s| format!("session {}, from {}", s.session, s.credential))
            .collect::<Vec<_>>();
        format!(" It uses {}.", list(&from))
    };
    let limit = match (a.max_minutes, &a.max_minutes_credential) {
        (Some(0), Some(c)) => format!(
            " {c} needs approval for every use: approving covers this one request only, and the next use asks again."
        ),
        (Some(0), None) => {
            " Approving covers this one request only: the next use asks again.".to_string()
        }
        (Some(n), Some(c)) => format!(" You can approve for at most {n} minutes (the cap of {c})."),
        (Some(n), None) => format!(" You can approve for at most {n} minutes."),
        (None, _) => String::new(),
    };
    format!(
        "{who} wants to use {what} for {} {}{}.{sessions}{limit} {decide} Approval {}, open until {expires}.",
        a.method, a.target, a.path, a.id
    )
}

/// The prompt for an SSH command: who, which target, which rule and profile,
/// the credentials, and whether approving covers one command or a grant. It
/// says what the decision covers. **Never the command**: the approver
/// reads it on the approval page, which needs a sign-in or the link's token.
fn ssh_message(who: &str, what: &str, a: &ApprovalFields, s: &SshFields) -> String {
    let expires = DateTime::parse_from_rfc3339(&a.expires_at)
        .map(|t| t.with_timezone(&Utc).format("%H:%M UTC").to_string())
        .unwrap_or_else(|_| a.expires_at.clone());
    // A write-file approval shows a path and a template, not a command.
    let seen = if s.write_file {
        "the file's path and content"
    } else {
        "the command"
    };
    let decide = match &a.link {
        Some(link) => {
            format!("See {seen} and approve or deny: {link} (approving needs an approver code)")
        }
        None => format!(
            "Open the Approvals page of the Ferrowarden admin UI to see {seen} and approve or deny."
        ),
    };
    let profile = match &s.profile {
        Some(p) => format!(", profile {p}"),
        None => String::new(),
    };
    if s.write_file {
        // Never the path or the template: the approver reads them on the
        // approval page.
        return format!(
            "{who} wants to write a file on the SSH target {} using {}. Approving covers this one write only: the next one asks again. {decide} Approval {}, open until {expires}.",
            s.target, what, a.id
        );
    }
    let kind = if s.write_rule { "write" } else { "read" };
    let covers = match (s.one_shot, a.max_minutes) {
        (true, _) => " Approving covers this one command only: the next one asks again.".to_string(),
        (false, Some(n)) => format!(
            " Approving lets this key run any read rule of this target with this profile that needs only these credentials (not only this rule), for at most {n} minutes."
        ),
        (false, None) => " Approving lets this key run any read rule of this target with this profile that needs only these credentials (not only this rule), for the minutes you choose.".to_string(),
    };
    format!(
        "{who} wants to run a command on the SSH target {} (rule {}, {kind}, program {}{profile}) using {}.{covers} {decide} Approval {}, open until {expires}.",
        s.target,
        s.rule_index,
        s.program,
        what,
        a.id
    )
}

/// The prompt for a request that uses a payment card: who, which card and
/// which of its values, and what the request is. It says plainly that this is
/// a card and that approval covers this one request only. Never a value.
fn card_message(who: &str, a: &ApprovalFields) -> String {
    let expires = DateTime::parse_from_rfc3339(&a.expires_at)
        .map(|t| t.with_timezone(&Utc).format("%H:%M UTC").to_string())
        .unwrap_or_else(|_| a.expires_at.clone());
    let decide = match &a.link {
        Some(link) => format!("Approve or deny: {link} (approving needs an approver code)"),
        None => {
            "Open the Approvals page of the Ferrowarden admin UI to approve or deny.".to_string()
        }
    };
    let cards = a
        .card
        .iter()
        .map(|c| format!("{} ({})", c.name, c.values.join(", ")))
        .collect::<Vec<_>>();
    let cards = if cards.is_empty() {
        "a payment card".to_string()
    } else {
        list(&cards)
    };
    let also = if a.card_also_uses.is_empty() {
        String::new()
    } else {
        format!(
            " The request also uses {}, which this approval covers too.",
            list(&a.card_also_uses)
        )
    };
    format!(
        "{who} wants to use the PAYMENT CARD {cards} for {} {}{}.{also} Approving covers this one request only: the next use of the card, even an identical request, asks again. {decide} Approval {}, open until {expires}.",
        a.method, a.target, a.path, a.id
    )
}

/// The prompt for a request to create a credential: who, what is made, where
/// it goes and how it is generated. The value is generated only after the
/// approval and is never shown to anyone.
fn create_message(who: &str, a: &ApprovalFields, c: &CreateFields) -> String {
    let expires = DateTime::parse_from_rfc3339(&a.expires_at)
        .map(|t| t.with_timezone(&Utc).format("%H:%M UTC").to_string())
        .unwrap_or_else(|_| a.expires_at.clone());
    let decide = match &a.link {
        Some(link) => format!("Approve or deny: {link} (approving needs an approver code)"),
        None => {
            "Open the Approvals page of the Ferrowarden admin UI to approve or deny.".to_string()
        }
    };
    let username = match &c.username {
        Some(u) => format!(" with username {u}"),
        None => String::new(),
    };
    let flag = if c.approval_required {
        " Using it will need approval too."
    } else {
        ""
    };
    format!(
        "{who} wants to create the credential {}{username} for {} in the collection {}: a {}-character {} password that Ferrowarden generates and the agent never sees.{flag} {decide} Approval {}, open until {expires}.",
        c.name,
        list(&c.uris),
        c.collection,
        c.length,
        c.charset,
        a.id
    )
}

/// The prompt for a request to rotate a credential's password: who, which
/// credential, where it is and how the new one is generated. The value is
/// generated only after the approval and is never shown to anyone.
fn rotate_message(who: &str, a: &ApprovalFields, r: &RotateFields) -> String {
    let expires = DateTime::parse_from_rfc3339(&a.expires_at)
        .map(|t| t.with_timezone(&Utc).format("%H:%M UTC").to_string())
        .unwrap_or_else(|_| a.expires_at.clone());
    let decide = match &a.link {
        Some(link) => format!("Approve or deny: {link} (approving needs an approver code)"),
        None => {
            "Open the Approvals page of the Ferrowarden admin UI to approve or deny.".to_string()
        }
    };
    format!(
        "{who} wants to rotate the password of the credential {} in the collection {}: Ferrowarden generates a new {}-character {} password that the agent never sees, and the current password stays until the agent commits. {decide} Approval {}, open until {expires}.",
        r.name, r.collection, r.length, r.charset, a.id
    )
}

/// ` Request 0193abcd….` when only a request id is worth showing.
fn request_only(f: &EventFields) -> String {
    match &f.request_id {
        Some(id) => {
            let short: String = id.chars().take(8).collect();
            let ellipsis = if id.chars().count() > 8 {
                "\u{2026}"
            } else {
                ""
            };
            format!(" Request {short}{ellipsis}.")
        }
        None => String::new(),
    }
}
