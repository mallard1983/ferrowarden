//! Page templates. Askama escapes every interpolated value (the `.html`
//! extension turns auto-escaping on); the templates live in `templates/ui/`.

use askama::Template;

use crate::api::credentials::CredentialDetail;

/// The header navigation of a signed-in page. `current` is one of `status`,
/// `keys`, `approvals`, `audit` (or empty on a page that is none of them);
/// pages without a session pass `None` instead.
pub struct Nav<'a> {
    pub current: &'a str,
    /// Approvals waiting for a decision, shown next to the Approvals link.
    pub pending_approvals: usize,
    pub account_email: &'a str,
    /// The session's CSRF token, for the sign-out button.
    pub csrf: &'a str,
    /// `ui.local_accounts` is on: the warning banner is shown.
    pub local_accounts: bool,
}

/// "Signed in N minutes ago" and whether the sudo window is open.
pub struct SudoInfo {
    pub active: bool,
    pub signed_in: String,
}

#[derive(Template)]
#[template(path = "ui/login.html")]
pub struct LoginPage<'a> {
    pub css_path: &'a str,
    pub csrf: &'a str,
    pub error: Option<&'a str>,
    pub notice: Option<&'a str>,
    /// Validated post-sign-in target (see `web::safe_next`).
    pub next: Option<&'a str>,
    /// The KV store the form signs in through ("OpenBao", "HashiCorp Vault"):
    /// a username and a password. `None`: the master password of the vault.
    pub kv_store: Option<&'a str>,
    /// `ui.local_accounts` is on: the warning and the link to the local form.
    pub local_accounts: bool,
}

#[derive(Template)]
#[template(path = "ui/login_local.html")]
pub struct LocalLoginPage<'a> {
    pub css_path: &'a str,
    pub csrf: &'a str,
    pub error: Option<&'a str>,
    pub notice: Option<&'a str>,
    /// Validated post-sign-in target (see `web::safe_next`).
    pub next: Option<&'a str>,
}

pub struct ProviderOption {
    pub id: u8,
    pub label: &'static str,
    pub selected: bool,
}

#[derive(Template)]
#[template(path = "ui/twofactor.html")]
pub struct TwoFactorPage<'a> {
    pub css_path: &'a str,
    pub csrf: &'a str,
    pub error: Option<&'a str>,
    pub notice: Option<&'a str>,
    pub providers: Vec<ProviderOption>,
    pub selected_id: u8,
    pub selected_label: &'static str,
    pub is_email: bool,
    pub is_yubikey: bool,
    pub email_hint: Option<&'a str>,
}

#[derive(Template)]
#[template(path = "ui/status.html")]
pub struct StatusPage<'a> {
    pub css_path: &'a str,
    pub nav: Option<Nav<'a>>,
    pub account_email: &'a str,
    pub vault_locked: bool,
    /// Always `native`.
    pub vault_backend: &'a str,
    pub credential_count: usize,
    pub last_sync: &'a str,
    pub version: &'a str,
    pub https: bool,
    pub api_tls: bool,
    pub key_count: usize,
    pub events_dropped: u64,
    pub session_expires: &'a str,
    pub csrf: &'a str,
    pub notify: NotifyView,
    /// The managed collection, as one line for the status page.
    pub managed: ManagedView,
    /// `vault.allow_cards` is on: agents can use payment cards, each use with
    /// a human's approval.
    pub cards_enabled: bool,
    /// Items by rotation reminder state (docs/managed-credentials.md).
    pub rotation: RotationView,
    /// The newest CA in `vault.ca_file` ends within a year (a date, `YYYY-MM-DD`):
    /// `internal-certs` has not renewed it.
    pub ca_renewal_due: Option<String>,
    /// The stores whose last save is not confirmed on disk
    /// ([`crate::durability::unconfirmed`]); empty when all is confirmed.
    pub stores_unconfirmed: Vec<&'static str>,
    /// The audit journal ([`crate::journal::Journal::status`]).
    pub journal: crate::journal::Status,
    /// The audit archive ([`crate::archive::upload::Status`]).
    pub archive: crate::archive::upload::Status,
    /// The SSH targets this version refuses to use (a rule or a profile of
    /// theirs is one that a fixed list now forbids); empty when there are
    /// none. Names only.
    /// `None`: the targets could not be read, so this could not be checked.
    pub ssh_targets_disabled: Option<Vec<String>>,
}

/// The rotation reminders on the status page: counts only, never names.
pub struct RotationView {
    /// `reminders.enabled`.
    pub enabled: bool,
    /// The daily check time, `HH:MM` UTC.
    pub check_at: String,
    pub due: usize,
    pub overdue: usize,
    pub pending: usize,
}

/// The managed collection on the status page (docs/managed-credentials.md).
pub struct ManagedView {
    /// `vault.managed.collection` is set.
    pub configured: bool,
    pub usable: bool,
    /// Name and id when usable; the configured text otherwise.
    pub name: String,
    pub id: String,
    /// Why it is not usable.
    pub problem: String,
}

/// The "Notifications" section of the status page.
pub struct NotifyView {
    pub enabled: bool,
    pub senders: Vec<NotifySenderRow>,
    /// Enabled categories, comma-separated.
    pub categories: String,
    pub sent: u64,
    pub failed: u64,
    pub suppressed: u64,
    pub dropped: u64,
    /// Set on the page that answers "Send test notification".
    pub test: Option<NotifyTestView>,
}

/// One enabled sender: its type and host, never the URL.
pub struct NotifySenderRow {
    pub kind: &'static str,
    pub host: String,
    pub sent: u64,
    pub failed: u64,
}

/// What a test notification did.
pub struct NotifyTestView {
    /// Seconds to wait when the test was refused for being too soon.
    pub wait: Option<u64>,
    pub rows: Vec<NotifyTestRow>,
}

pub struct NotifyTestRow {
    pub sender: &'static str,
    pub ok: bool,
    /// What happened, in fixed words (HTTP status or the failure).
    pub detail: String,
}

#[derive(Template)]
#[template(path = "ui/message.html")]
pub struct MessagePage<'a> {
    pub css_path: &'a str,
    pub nav: Option<Nav<'a>>,
    pub heading: &'a str,
    pub message: &'a str,
    pub link: Option<&'a str>,
    pub link_label: &'a str,
}

#[derive(Template)]
#[template(path = "ui/insecure.html")]
pub struct InsecurePage<'a> {
    pub css_path: &'a str,
    pub nav: Option<Nav<'a>>,
}

// -- Keys ---------------------------------------------------------------------

/// One row of the keys table.
pub struct KeyRow {
    pub id: String,
    pub short_id: String,
    pub name: String,
    pub created: String,
    /// The methods as chips: `none`, `all (*)` or one per method.
    pub method_chips: Vec<String>,
    /// The first few credential patterns, and how many more there are.
    pub shown: Vec<String>,
    pub more: usize,
    pub count: usize,
}

#[derive(Template)]
#[template(path = "ui/keys.html")]
pub struct KeysPage<'a> {
    pub css_path: &'a str,
    pub nav: Option<Nav<'a>>,
    pub sudo: SudoInfo,
    pub notice: Option<&'a str>,
    pub rows: Vec<KeyRow>,
}

/// One method checkbox (`m_GET`, ...).
pub struct MethodBox {
    pub field: String,
    pub label: &'static str,
    pub checked: bool,
}

#[derive(Template)]
#[template(path = "ui/key_new.html")]
pub struct KeyNewPage<'a> {
    pub css_path: &'a str,
    pub nav: Option<Nav<'a>>,
    pub sudo: SudoInfo,
    pub csrf: &'a str,
    /// The single-use id of this form (see `session::issue_form_id`).
    pub form_id: &'a str,
    pub notice: Option<&'a str>,
    pub error: Option<&'a str>,
    pub name: &'a str,
    pub patterns: &'a str,
    pub approval: &'a str,
    pub create: &'a str,
    pub rotate: &'a str,
    pub methods: Vec<MethodBox>,
    pub all_methods: bool,
}

/// Shown instead of creating a key when the form was already submitted.
#[derive(Template)]
#[template(path = "ui/key_form_used.html")]
pub struct KeyFormUsedPage<'a> {
    pub css_path: &'a str,
    pub nav: Option<Nav<'a>>,
}

#[derive(Template)]
#[template(path = "ui/key_token.html")]
pub struct KeyTokenPage<'a> {
    pub css_path: &'a str,
    pub nav: Option<Nav<'a>>,
    pub id: &'a str,
    pub name: &'a str,
    pub token: &'a str,
    pub credentials: &'a [String],
    pub methods: &'a str,
    pub approval: &'a [String],
    pub create: &'a [String],
    pub rotate: &'a [String],
}

/// A policy as text: the pattern list and the method label.
pub struct PolicyView {
    pub credentials: Vec<String>,
    pub methods: String,
    pub approval: Vec<String>,
    pub create: Vec<String>,
    pub rotate: Vec<String>,
}

/// One credential that needs approval, and why (`vault field`, `key policy`).
pub struct ApprovalRow {
    pub name: String,
    pub why: String,
}

/// One credential the draft reaches.
pub struct CredRow {
    pub d: CredentialDetail,
    pub gained: bool,
}

pub struct PreviewView {
    pub saved: PolicyView,
    pub draft: PolicyView,
    pub gained: Vec<String>,
    pub lost: Vec<String>,
    pub creds: Vec<CredRow>,
    /// The credentials the draft reaches that need approval, and why.
    pub approval_required: Vec<ApprovalRow>,
    pub widens: bool,
}

pub struct RequestCheckView {
    pub allowed: bool,
    pub status: u16,
    pub reason: String,
    pub message: String,
    pub note: &'static str,
    /// The request's credentials that would need approval (a check never
    /// asks for one).
    pub approval: Vec<ApprovalRow>,
}

pub struct Opt {
    pub value: String,
    pub selected: bool,
}

/// The values of the edit form (also what the confirmation page carries).
pub struct DraftForm {
    pub patterns: String,
    pub approval: String,
    pub create: String,
    pub rotate: String,
    pub methods: Vec<MethodBox>,
    pub all_methods: bool,
    pub req_methods: Vec<Opt>,
    pub req_url: String,
    pub req_headers: String,
    pub req_body: String,
}

pub struct KeyFacts {
    pub id: String,
    pub name: String,
    pub created: String,
    pub credentials: Vec<String>,
    pub methods: String,
    pub approval: Vec<String>,
    pub create: Vec<String>,
    pub rotate: Vec<String>,
    /// Fingerprint of the saved policy, carried in the forms as the base a
    /// save is bound to.
    pub version: String,
}

#[derive(Template)]
#[template(path = "ui/key.html")]
pub struct KeyPage<'a> {
    pub css_path: &'a str,
    pub nav: Option<Nav<'a>>,
    pub sudo: SudoInfo,
    pub csrf: &'a str,
    pub key: KeyFacts,
    pub notice: Option<&'a str>,
    pub error: Option<&'a str>,
    pub form: DraftForm,
    pub preview: Option<PreviewView>,
    pub check: Option<RequestCheckView>,
    /// Show the "this widens access" confirmation step.
    pub confirm: bool,
}

#[derive(Template)]
#[template(path = "ui/key_revoke.html")]
pub struct KeyRevokePage<'a> {
    pub css_path: &'a str,
    pub nav: Option<Nav<'a>>,
    pub sudo: SudoInfo,
    pub csrf: &'a str,
    pub id: &'a str,
    pub name: &'a str,
}

// -- Approvals ----------------------------------------------------------------

/// One approval in the list.
pub struct ApprovalListRow {
    pub id: String,
    /// `forward`, `create` or `rotate`.
    pub kind: &'static str,
    pub is_create: bool,
    pub is_rotate: bool,
    /// A payment card is used: this one request needs approval, every time.
    pub is_card: bool,
    /// A forward with a credential that needs approval for every use: this one
    /// request, no grant.
    pub is_once: bool,
    /// An SSH command: the target and the rule are in `ssh_summary`.
    pub is_ssh: bool,
    pub ssh_summary: String,
    /// What the request is, for the list: "Run a command" or "Write a file".
    pub ssh_what: String,
    pub key_name: String,
    pub credentials: Vec<ApprovalRow>,
    /// For a create or a rotation: the collection involved.
    pub collection: String,
    pub method: String,
    /// `scheme://host[:port]`.
    pub target: String,
    pub path: String,
    pub created: String,
    pub expires: String,
}

/// One credential with a rotation pending, on the Approvals page.
pub struct RotationRow {
    pub name: String,
    /// The rotation the Abort button names. `None`: an abort would be refused
    /// (the item needs a person to fix it in the vault), so there is no button.
    pub rotation_id: Option<String>,
}

/// One live grant.
pub struct GrantRow {
    pub id: String,
    pub key_name: String,
    pub credentials: Vec<GrantCredential>,
    pub target: String,
    pub approver: String,
    pub expires: String,
    /// When the grant starts, if it was approved "not before" a later time
    /// (empty otherwise).
    pub not_before: String,
}

/// A credential a grant covers: its name and the vault item it covers under
/// that name (another item given the name is not covered).
pub struct GrantCredential {
    pub name: String,
    pub item_id: String,
}

#[derive(Template)]
#[template(path = "ui/approvals.html")]
pub struct ApprovalsPage<'a> {
    pub css_path: &'a str,
    pub nav: Option<Nav<'a>>,
    pub sudo: SudoInfo,
    pub csrf: &'a str,
    pub notice: Option<&'a str>,
    pub pending: Vec<ApprovalListRow>,
    pub grants: Vec<GrantRow>,
    /// Credentials in the managed collection with a rotation started and not
    /// finished.
    pub rotations: Vec<RotationRow>,
}

/// Everything the detail page shows about one approval.
pub struct ApprovalDetail {
    pub id: String,
    /// `forward`, `create` or `rotate`.
    pub kind: &'static str,
    pub is_create: bool,
    pub is_rotate: bool,
    /// A payment card is used: this one request needs approval, every time.
    pub is_card: bool,
    /// The card items a card use involves, with the values it uses (names,
    /// never a value).
    pub card_uses: Vec<CardUseRow>,
    /// The other credentials a card use also uses (names): decided by the
    /// same one approval.
    pub card_also: Vec<String>,
    /// A forward with a credential that needs approval for every use: approving
    /// lets this one request through and makes no grant, so there is no
    /// duration to choose.
    pub is_once: bool,
    /// An SSH command: `ssh` says what is asked.
    pub is_ssh: bool,
    pub ssh: SshRow,
    /// The longest grant this approval may give, in minutes (0: no grant).
    pub max_minutes: u32,
    /// The credential whose cap set `max_minutes` (empty: only the global
    /// maximum applies).
    pub max_item: String,
    /// The sessions the request uses whose source credentials need approval.
    pub sessions: Vec<SessionRow>,
    /// What a create asks for (empty strings and lists otherwise).
    pub create: CreateRow,
    /// What a rotation asks for (empty strings otherwise).
    pub rotate: RotateRow,
    pub key_id: String,
    pub key_name: String,
    pub credentials: Vec<ApprovalRow>,
    pub method: String,
    pub target: String,
    pub path: String,
    /// The URL as the agent sent it: placeholders, never values.
    pub url: String,
    /// The whole request of a forward that the approval lets through once.
    pub request: RequestRow,
    pub request_id: String,
    pub created: String,
    pub expires: String,
}

/// A text the agent wrote, or its beginning when `cut`.
#[derive(Default)]
pub struct ShownRow {
    pub text: String,
    pub bytes: usize,
    pub cut: bool,
    pub sha384: String,
}

/// A forward request as the agent wrote it, shown to a signed-in approver or
/// the holder of the link.
#[derive(Default)]
pub struct RequestRow {
    pub url: ShownRow,
    pub headers: Vec<HeaderRow>,
    pub has_body: bool,
    pub body: ShownRow,
    pub captures: Vec<CaptureRow>,
}

pub struct HeaderRow {
    pub name: String,
    pub value: String,
}

/// A value kept from the answer, and the session it becomes.
pub struct CaptureRow {
    pub from: String,
    pub name: String,
}

/// What an SSH approval shows: where the command would run, which rule
/// allowed it, and for a one-shot the command as the agent sent it (cut for
/// display). Shown only to a signed-in approver or the holder of the link.
#[derive(Default)]
pub struct SshRow {
    /// Approving covers this one command (no grant).
    pub one_shot: bool,
    pub target: String,
    pub host: String,
    pub port: u16,
    pub user: String,
    pub rule_index: usize,
    pub rule: String,
    pub write_rule: bool,
    pub program: String,
    pub has_profile: bool,
    pub profile: String,
    pub arg_count: usize,
    pub stdin_bytes: usize,
    pub has_stdin: bool,
    pub stdin: ShownRow,
    pub has_argv: bool,
    pub argv: Vec<ArgvRow>,
    pub argv_omitted: usize,
    /// The plan a `bind_file` rule's one-shot is bound to.
    pub has_plan: bool,
    pub plan: PlanRow,
    /// A write-file approval: the file, its mode and group, and the template
    /// (cut), instead of a rule and a command.
    pub is_write_file: bool,
    pub write_path: String,
    pub write_mode: String,
    pub write_has_group: bool,
    pub write_group: String,
    pub write_template: String,
}

/// The plan a one-shot approval of a `bind_file` rule is bound to, as the
/// approver sees it: what it is (the hash), where and when it was made, and
/// what the run that made it printed. Shown only to a signed-in approver or
/// the holder of the link, as the argv is.
#[derive(Default)]
pub struct PlanRow {
    /// The rule's `bind_file`.
    pub path: String,
    /// The SHA-384 of the plan file, in hex.
    pub sha384: String,
    pub made_by: String,
    /// The agent key whose run made the plan: its name and id.
    pub key_name: String,
    pub key_id: String,
    pub made_at: String,
    /// The output was kept as text: `output` holds it.
    pub has_output: bool,
    pub output: String,
    /// The output was cut at the limit of what is kept.
    pub cut: bool,
    /// Why no output was kept (`binary output`, `empty`), when none was.
    pub no_output: String,
}

/// One argument of a one-shot SSH command as the approver sees it.
pub struct ArgvRow {
    pub text: String,
    /// The argument was longer than what is shown: the text is its start.
    pub cut: bool,
}

/// A session the request uses and the credential it was captured from.
pub struct SessionRow {
    pub session: String,
    pub item: String,
}

/// One card item of a card use, with the values the request uses
/// (`number, code`): names of values, never a value or a digit.
pub struct CardUseRow {
    pub name: String,
    pub values: String,
}

/// What a create approval shows: everything the human decides on. There is no
/// value to show, because none has been generated yet.
#[derive(Default)]
pub struct CreateRow {
    pub name: String,
    pub has_username: bool,
    pub username: String,
    pub uris: Vec<String>,
    pub charset: String,
    pub length: u32,
    pub approval_required: bool,
    pub collection: String,
}

/// What a rotate approval shows: everything the human decides on. There is no
/// value to show, because none has been generated yet.
#[derive(Default)]
pub struct RotateRow {
    pub name: String,
    pub charset: String,
    pub length: u32,
    pub collection: String,
}

/// One duration preset of the approve form.
pub struct Preset {
    pub minutes: u32,
    pub checked: bool,
}

#[derive(Template)]
#[template(path = "ui/approval.html")]
pub struct ApprovalPage<'a> {
    pub css_path: &'a str,
    pub nav: Option<Nav<'a>>,
    pub sudo: SudoInfo,
    pub csrf: &'a str,
    pub error: Option<&'a str>,
    pub d: ApprovalDetail,
    pub presets: Vec<Preset>,
    pub max_minutes: u32,
    /// The configured zone (`approval.time_zone`) the "not before" field is
    /// read in.
    pub time_zone: String,
    /// What was typed in the "not before" field, kept when the page is shown
    /// again after an error (empty on a first visit).
    pub not_before: &'a str,
}

/// The page behind a notification link (`/ui/approve/{id}`): no session, so no
/// navigation, and a form token instead of a CSRF token.
#[derive(Template)]
#[template(path = "ui/approve_link.html")]
pub struct ApproveLinkPage<'a> {
    pub css_path: &'a str,
    pub nav: Option<Nav<'a>>,
    pub error: Option<&'a str>,
    pub d: ApprovalDetail,
    pub presets: Vec<Preset>,
    pub max_minutes: u32,
    pub time_zone: String,
    /// What was typed in the "not before" field, kept after an error.
    pub not_before: &'a str,
    pub token: &'a str,
    /// The approval's link token, sent back with each form (in the body, so
    /// that no URL but the one in the prompt carries it).
    pub link: &'a str,
    /// No approver is enrolled: the page says so.
    pub no_approvers: bool,
}

pub struct ApproverRow {
    pub name: String,
    pub created: String,
    /// Locked by wrong codes: the row offers a reset.
    pub locked: bool,
}

/// The secret of an approver that was just enrolled, shown once.
pub struct EnrolledView<'a> {
    pub name: &'a str,
    pub uri: &'a str,
    pub secret: &'a str,
}

#[derive(Template)]
#[template(path = "ui/approvers.html")]
pub struct ApproversPage<'a> {
    pub css_path: &'a str,
    pub nav: Option<Nav<'a>>,
    pub sudo: SudoInfo,
    pub csrf: &'a str,
    pub error: Option<&'a str>,
    pub notice: Option<&'a str>,
    pub rows: Vec<ApproverRow>,
    pub enrolled: Option<EnrolledView<'a>>,
    /// The store is a file (it survives a restart).
    pub persistent: bool,
}

// -- Audit --------------------------------------------------------------------

pub struct AuditRow {
    pub time: String,
    pub action: String,
    pub outcome: String,
    pub reason: String,
    pub key_name: String,
    pub ip: String,
    pub method: String,
    pub host: String,
    pub status: String,
    pub request_id: String,
    /// The whole event, pretty-printed. Rendered as escaped text in a `<pre>`.
    pub json: String,
}

pub struct LimitOpt {
    pub value: usize,
    pub selected: bool,
}

#[derive(Template)]
#[template(path = "ui/audit.html")]
pub struct AuditPage<'a> {
    pub css_path: &'a str,
    pub nav: Option<Nav<'a>>,
    pub rows: Vec<AuditRow>,
    pub actions: Vec<Opt>,
    pub outcomes: Vec<Opt>,
    pub limits: Vec<LimitOpt>,
    pub key: &'a str,
    pub ip: &'a str,
}

#[cfg(test)]
mod tests;
