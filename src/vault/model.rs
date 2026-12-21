//! What the rest of Ferrowarden knows about a vault item, whichever backend
//! supplies it: names, ids, URIs and which values exist. Never a value.

use zeroize::Zeroizing;

pub use super::rotation::RotationDue;

/// Name of the reserved custom field that lists a credential's host bindings
/// (comma- or newline-separated URIs). It provides bindings for secure notes
/// and overrides a login's URIs when present. Not offered as a selectable field.
pub const BINDINGS_FIELD: &str = "ferrowarden_uris";

/// Name of the reserved custom field that marks a credential as needing a
/// human's approval before it is used (docs/approvals.md). `required` says so;
/// any other value, an empty one included, also means required, so a typo can
/// only ever make a credential stricter. Not offered as a selectable field.
pub const APPROVAL_FIELD: &str = "ferrowarden_approval";

/// Is a custom field named `name` the approval field? Trimmed and in any
/// letter case, so a mistyped capital cannot silently drop the requirement.
pub fn is_approval_field_name(name: &str) -> bool {
    name.trim().eq_ignore_ascii_case(APPROVAL_FIELD)
}

/// What a `ferrowarden_approval` field says. Fail closed: only the value
/// `required` (trimmed, any letter case) is a clean spelling, and every
/// other value still means approval is required.
pub fn approval_field_valid(value: &str) -> bool {
    value.trim().eq_ignore_ascii_case("required")
}

/// Name of the reserved custom field (a `custom_metadata` key on KV) that caps
/// how long a grant for the credential can last, in minutes
/// (docs/approvals.md). `0` means every use needs its own approval. It never
/// makes an item need approval by itself. Not offered as a selectable field.
pub const APPROVAL_MAX_MINUTES_FIELD: &str = "ferrowarden_approval_max_minutes";

/// Is a custom field named `name` the grant-cap field? Trimmed and in any
/// letter case, like [`is_approval_field_name`].
pub fn is_approval_max_field_name(name: &str) -> bool {
    name.trim().eq_ignore_ascii_case(APPROVAL_MAX_MINUTES_FIELD)
}

/// What an item's `ferrowarden_approval_max_minutes` says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ApprovalCap {
    /// No such field: the global `approval.max_grant_minutes` applies.
    #[default]
    Absent,
    /// A whole number of minutes (the range is checked against the global
    /// maximum by [`ApprovalCap::effective`]).
    Minutes(u32),
    /// There, but not a whole number (or given twice): fail closed.
    Invalid,
}

impl ApprovalCap {
    /// Read a field's value: digits only, once trimmed, and small enough for
    /// a `u32`. Anything else is [`ApprovalCap::Invalid`].
    pub fn parse(value: &str) -> Self {
        let text = value.trim();
        if text.is_empty() || text.len() > 10 || !text.bytes().all(|b| b.is_ascii_digit()) {
            return ApprovalCap::Invalid;
        }
        text.parse()
            .map_or(ApprovalCap::Invalid, ApprovalCap::Minutes)
    }

    /// A second field of the same name: ambiguous, so unusable.
    pub fn again(self, value: &str) -> Self {
        match self {
            ApprovalCap::Absent => Self::parse(value),
            _ => ApprovalCap::Invalid,
        }
    }

    /// The cap in force, in minutes, under the global maximum `global`: the
    /// field's number, or `global` with no field. An unreadable value or one
    /// above `global` is `0` (every use needs its own approval).
    pub fn effective(self, global: u32) -> u32 {
        match self {
            ApprovalCap::Absent => global,
            ApprovalCap::Minutes(n) if n <= global => n,
            ApprovalCap::Minutes(_) | ApprovalCap::Invalid => 0,
        }
    }

    /// The field is there but unusable under `global` (the sync warns).
    pub fn unusable(self, global: u32) -> bool {
        match self {
            ApprovalCap::Absent => false,
            ApprovalCap::Minutes(n) => n > global,
            ApprovalCap::Invalid => true,
        }
    }
}

/// Name of the reserved custom field that records which agent key created an
/// item (docs/managed-credentials.md). A plain text field, written when
/// Ferrowarden creates an item. Not offered as a field (nor read as one):
/// people see it in the vault.
pub const CREATED_BY_FIELD: &str = "ferrowarden_created_by";

/// Is a field (native) or data key (KV) named `name` one of Ferrowarden's own:
/// a rotation's pending value and its record, the approval, reminder, window
/// and redaction settings, the bindings or who created the item? Never offered
/// as a `field:` placeholder, never read as one. One list for both backends.
pub fn is_reserved_field_name(name: &str) -> bool {
    is_next_field_name(name)
        || is_rotation_field_name(name)
        || is_approval_field_name(name)
        || is_approval_max_field_name(name)
        || crate::windows::is_windows_field_name(name)
        || crate::redact::is_redact_field_name(name)
        || super::rotation::is_rotation_reminder_field_name(name)
        || name == BINDINGS_FIELD
        || name == CREATED_BY_FIELD
}

/// Name of the reserved **hidden** custom field that holds the pending new
/// password of a rotation that has started and not yet been committed or
/// aborted (docs/managed-credentials.md). Written and removed only by
/// Ferrowarden's rotation; never offered as a `field:` placeholder (the
/// pending value is reached with `{{vault:NAME:next}}`) and never listed.
pub const NEXT_FIELD: &str = "ferrowarden_next";

/// Is `name` the reserved pending-rotation field? Compared trimmed and
/// case-insensitively, like [`APPROVAL_FIELD`], so a hand-typed variant is
/// still recognised (and not offered as an ordinary field).
pub fn is_next_field_name(name: &str) -> bool {
    name.trim().eq_ignore_ascii_case(NEXT_FIELD)
}

/// Name of the second reserved **hidden** custom field of a rotation: the
/// rotation record ([`RotationRecord`]), written in the same edit as
/// `ferrowarden_next` and removed with it, so that a commit can tell that a
/// person changed the password or replaced the pending value since
/// (docs/managed-credentials.md). Never offered as a `field:` placeholder,
/// never listed.
pub const ROTATION_FIELD: &str = "ferrowarden_rotation";

/// Is `name` the reserved rotation-record field? Trimmed and case-insensitive,
/// like [`is_next_field_name`].
pub fn is_rotation_field_name(name: &str) -> bool {
    name.trim().eq_ignore_ascii_case(ROTATION_FIELD)
}

/// The content of the `ferrowarden_rotation` field (a JSON object, encrypted
/// under the item's key like every field value). Nothing in it is derived from
/// anything: the id is random, and the two texts are ciphertexts kept as they
/// are, compared by plain equality.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RotationRecord {
    /// The identifier of this rotation: random, shown in the detailed listing,
    /// named by a commit or an abort.
    pub id: String,
    /// The ciphertext text of `login.password` when the rotation started.
    pub from: String,
    /// The ciphertext text of the `ferrowarden_next` field as it was written.
    pub next: String,
}

impl RotationRecord {
    /// A record with a fresh random id (16 bytes, base64url without padding).
    /// `None` when the system has no randomness.
    pub fn new(from: &str, next: &str) -> Option<Self> {
        use base64::Engine;
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).ok()?;
        Some(Self {
            id: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes),
            from: from.to_string(),
            next: next.to_string(),
        })
    }

    /// The record's text, as stored (before encryption).
    /// A record of strings and numbers serializes; if it ever did not, the
    /// write is refused rather than storing an empty record.
    pub fn to_text(&self) -> Option<String> {
        serde_json::to_string(self).ok()
    }

    /// Read a record strictly: a JSON object with exactly these three
    /// members, no duplicate or unknown member, and none empty.
    pub fn parse(text: &str) -> Option<Self> {
        let r: Self = crate::api::strict_json::parse_request(text.as_bytes()).ok()?;
        (!r.id.is_empty() && !r.from.is_empty() && !r.next.is_empty()).then_some(r)
    }
}

/// Kind of vault item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItemKind {
    Login,
    SecureNote,
    /// A payment card. Only ever read when `vault.allow_cards` is on, and
    /// every use of one needs a human's approval (docs/approvals.md).
    Card,
    /// An SSH private key (a Bitwarden SSH key item, or a KV secret marked
    /// `ferrowarden_kind = ssh_key`). It is kept for the SSH client and for
    /// nothing else: it is never a `{{vault:NAME}}` placeholder, in a
    /// forward, an MCP call or a session (see [`crate::vault::ssh_key`]).
    SshKey,
}

impl ItemKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ItemKind::Login => "login",
            ItemKind::SecureNote => "secure_note",
            ItemKind::Card => "card",
            ItemKind::SshKey => "ssh_key",
        }
    }

    /// Bitwarden's item type number: 1 login, 2 secure note, 3 card, 5 SSH
    /// key. Identities (4) and anything newer are not offered. That a card is
    /// *recognised* does not make it usable: the native backend leaves cards
    /// out unless `vault.allow_cards` is on. An SSH key is recognised so that
    /// the SSH client can read it, and is refused everywhere a value could
    /// reach an agent or an HTTP request.
    pub fn from_type(item_type: u8) -> Option<Self> {
        match item_type {
            1 => Some(ItemKind::Login),
            2 => Some(ItemKind::SecureNote),
            3 => Some(ItemKind::Card),
            5 => Some(ItemKind::SshKey),
            _ => None,
        }
    }
}

/// One value of a card item that can be used in a request
/// (`{{vault:NAME:number}}` and so on).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CardValue {
    Number,
    /// The security code (CVV).
    Code,
    ExpMonth,
    ExpYear,
    Cardholder,
    Brand,
}

impl CardValue {
    /// Every value, in the order a listing shows them.
    pub const ALL: [CardValue; 6] = [
        CardValue::Number,
        CardValue::Code,
        CardValue::ExpMonth,
        CardValue::ExpYear,
        CardValue::Cardholder,
        CardValue::Brand,
    ];

    /// The selector word of the placeholder grammar.
    pub fn as_str(self) -> &'static str {
        match self {
            CardValue::Number => "number",
            CardValue::Code => "code",
            CardValue::ExpMonth => "exp_month",
            CardValue::ExpYear => "exp_year",
            CardValue::Cardholder => "cardholder",
            CardValue::Brand => "brand",
        }
    }

    pub fn from_word(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.as_str() == word)
    }
}

/// Which values a card item holds (read from the presence of the ciphertext,
/// never from a value).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CardParts {
    pub number: bool,
    pub code: bool,
    pub exp_month: bool,
    pub exp_year: bool,
    pub cardholder: bool,
    pub brand: bool,
}

impl CardParts {
    pub fn has(self, value: CardValue) -> bool {
        match value {
            CardValue::Number => self.number,
            CardValue::Code => self.code,
            CardValue::ExpMonth => self.exp_month,
            CardValue::ExpYear => self.exp_year,
            CardValue::Cardholder => self.cardholder,
            CardValue::Brand => self.brand,
        }
    }
}

/// Kind of custom field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldKind {
    Text,
    Hidden,
    Boolean,
    /// Linked to the login's username.
    LinkedUsername,
    /// Linked to the login's password.
    LinkedPassword,
    /// Linked to something not supported (e.g. card/identity properties).
    LinkedOther,
}

impl FieldKind {
    /// Map Bitwarden's field type (0 text, 1 hidden, 2 boolean, 3 linked) and,
    /// for linked fields, the linked id (100 username, 101 password). Unknown
    /// field types are not offered (`None`).
    pub fn from_wire(field_type: u8, linked_id: Option<u32>) -> Option<Self> {
        match (field_type, linked_id) {
            (0, _) => Some(FieldKind::Text),
            (1, _) => Some(FieldKind::Hidden),
            (2, _) => Some(FieldKind::Boolean),
            (3, Some(100)) => Some(FieldKind::LinkedUsername),
            (3, Some(101)) => Some(FieldKind::LinkedPassword),
            (3, _) => Some(FieldKind::LinkedOther),
            _ => None,
        }
    }
}

/// Whether a login URI with this match type is a host binding. Bitwarden's
/// match types: null default, 0 domain, 1 host, 2 starts with, 3 exact,
/// 4 regular expression, 5 never. The last two are not host bindings.
pub fn match_type_is_binding(match_type: Option<u8>) -> bool {
    !matches!(match_type, Some(4) | Some(5))
}

/// A built-in value of an item that can be fetched on its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Builtin {
    /// The pending new password of a rotation (`{{vault:NAME:next}}`): the
    /// value of the reserved `ferrowarden_next` field.
    Next,
    Password,
    Username,
    /// The current one-time code, not the stored secret.
    Totp,
    Notes,
    /// One value of a card item.
    Card(CardValue),
}

/// A custom field's metadata — never its value.
#[derive(Debug, Clone, PartialEq)]
pub struct FieldInfo {
    pub name: String,
    pub kind: FieldKind,
}

/// Result of looking a custom field up by name.
pub enum FieldLookup<'a> {
    Missing,
    Unique(&'a FieldInfo),
    Duplicate,
}

/// One vault item as seen by ferrowarden: never a value, only the id used to
/// fetch values, which values exist, and the URIs that bind it to hosts.
#[derive(Debug, Clone, PartialEq)]
pub struct CredentialEntry {
    pub id: String,
    pub kind: ItemKind,
    /// Host bindings: `ferrowarden_uris` if present, otherwise the login's
    /// URIs excluding those with match type "regex" or "never".
    pub uris: Vec<String>,
    pub has_username: bool,
    pub has_password: bool,
    pub has_totp: bool,
    pub has_notes: bool,
    /// Which values a card holds (all false for other kinds).
    pub card: CardParts,
    /// Custom fields, excluding the reserved bindings and approval fields.
    pub fields: Vec<FieldInfo>,
    /// Master password re-prompt is enabled on the item.
    pub reprompt: bool,
    /// The item carries a `ferrowarden_approval` field: a human has to
    /// approve its use (whatever the field's value says: see
    /// [`APPROVAL_FIELD`]).
    pub approval_required: bool,
    /// The field's value is not `required`: it still means required, and the
    /// sync reports it as a warning so the operator can fix the spelling.
    pub approval_field_invalid: bool,
    /// The item's `ferrowarden_approval_max_minutes`: the longest grant for
    /// it ([`ApprovalCap`]).
    pub approval_cap: ApprovalCap,
    /// The item's `ferrowarden_windows`: when it may be used
    /// ([`crate::windows`]). Unreadable fails closed.
    pub windows: crate::windows::ItemWindows,
    /// The item's `ferrowarden_redact`: extra rules for what is removed from
    /// the output of a request that uses it ([`crate::redact`]). Unreadable
    /// fails closed.
    pub redact: crate::redact::ItemRedact,
    /// A rotation has started and is waiting to be committed or aborted: the
    /// item has a `ferrowarden_next` field.
    pub has_next: bool,
    /// The identifier of that pending value ([`RotationRecord::id`]);
    /// `None` when none is pending, or when the item is not in a state that
    /// can be finished (two pending fields, or one without a value).
    pub rotation_id: Option<String>,
    /// A person replaced the pending value after the rotation started: the
    /// record's [`rotation_id`](Self::rotation_id) names another value. The
    /// agent listing then leaves the id out (a commit is refused anyway); an
    /// operator can still abort with it, which keeps both values in the
    /// password history.
    pub next_replaced: bool,
    /// The collections the item is in (organisation items), as the sync lists
    /// them. A rotation is only ever done to an item in the managed one.
    pub collection_ids: Vec<String>,
    /// When the item has to be rotated, from its `ferrowarden_rotate_days` or
    /// `ferrowarden_rotate_date` field, and which of them says so
    /// ([`super::rotation`]). `None` when it has neither, or none is usable.
    pub due: Option<RotationDue>,
    /// One of the two reminder fields could not be used (a value that does
    /// not parse, a repeated field, a field of another type): the sync
    /// reports it, and the item is not tracked by that field.
    pub rotation_field_invalid: bool,
    /// The item's `revisionDate`: its last edit. A pending rotation's field
    /// write set it, so it stands in for when the rotation started.
    pub revision_date: Option<chrono::DateTime<chrono::Utc>>,
}

impl CredentialEntry {
    /// A login item with just a password and URIs (used by tests).
    #[cfg(test)]
    pub fn login(id: &str, uris: &[&str]) -> Self {
        Self {
            id: id.to_string(),
            kind: ItemKind::Login,
            uris: uris.iter().map(|u| u.to_string()).collect(),
            has_username: false,
            has_password: true,
            has_totp: false,
            has_notes: false,
            card: CardParts::default(),
            fields: Vec::new(),
            reprompt: false,
            approval_required: false,
            approval_field_invalid: false,
            approval_cap: ApprovalCap::Absent,
            windows: crate::windows::ItemWindows::Absent,
            redact: crate::redact::ItemRedact::Absent,
            has_next: false,
            rotation_id: None,
            next_replaced: false,
            collection_ids: Vec::new(),
            due: None,
            rotation_field_invalid: false,
            revision_date: None,
        }
    }

    /// A bound card holding every value (used by tests).
    #[cfg(test)]
    pub fn card(id: &str, uris: &[&str]) -> Self {
        let mut entry = Self::login(id, uris);
        entry.kind = ItemKind::Card;
        entry.has_password = false;
        entry.card = CardParts {
            number: true,
            code: true,
            exp_month: true,
            exp_year: true,
            cardholder: true,
            brand: true,
        };
        entry
    }

    /// An SSH key item with no other value (used by tests).
    #[cfg(test)]
    pub fn ssh_key(id: &str) -> Self {
        let mut entry = Self::login(id, &[]);
        entry.kind = ItemKind::SshKey;
        entry.has_password = false;
        entry
    }

    pub fn field(&self, name: &str) -> FieldLookup<'_> {
        let mut found = self.fields.iter().filter(|f| f.name == name);
        match (found.next(), found.next()) {
            (None, _) => FieldLookup::Missing,
            (Some(f), None) => FieldLookup::Unique(f),
            (Some(_), Some(_)) => FieldLookup::Duplicate,
        }
    }
}

/// Credential cache: item name -> all supported items with that name. More
/// than one entry means the name is ambiguous and cannot be used.
pub type CredentialMap = std::collections::BTreeMap<String, Vec<CredentialEntry>>;

/// Split a `ferrowarden_uris` value into URIs.
pub fn split_uris(raw: &str) -> Vec<String> {
    raw.split([',', '\n', '\r'])
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Whether the vault is usable, and for which account.
#[derive(Debug, Clone, PartialEq)]
pub struct VaultStatus {
    /// `unauthenticated`, `locked` or `unlocked`.
    pub status: String,
    /// Email of the logged-in account (absent when unauthenticated).
    pub user_email: Option<String>,
    /// Timestamp of the last sync with the server (RFC 3339 for the native
    /// backend).
    pub last_sync: Option<String>,
}

/// Which items a sync left out because they could not be read safely, by
/// reason (a fixed code). Item ids are Bitwarden's random UUIDs, not names.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExclusionReport {
    /// Reason code -> number of items.
    pub counts: std::collections::BTreeMap<&'static str, usize>,
    /// Up to [`ExclusionReport::MAX_IDS`] ids of excluded items.
    pub ids: Vec<String>,
    /// The same items with their reason, and their name where the backend
    /// knows it. Only for `GET /v1/admin/vault/excluded`: never in an event.
    pub items: Vec<ExcludedItem>,
}

/// One item a sync left out: its id, why, and (KV only) its name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExcludedItem {
    pub id: String,
    pub reason: &'static str,
    pub name: Option<String>,
}

impl ExclusionReport {
    pub const MAX_IDS: usize = 20;

    pub fn is_empty(&self) -> bool {
        self.counts.is_empty()
    }

    pub fn total(&self) -> usize {
        self.counts.values().sum()
    }

    pub fn add(&mut self, reason: &'static str, id: &str) {
        self.add_item(reason, id, None);
    }

    /// [`add`](Self::add) with the item's name, for a backend whose ids are
    /// not something an operator can look up (KV).
    pub fn add_named(&mut self, reason: &'static str, id: &str, name: &str) {
        self.add_item(reason, id, Some(name.to_string()));
    }

    fn add_item(&mut self, reason: &'static str, id: &str, name: Option<String>) {
        *self.counts.entry(reason).or_default() += 1;
        if self.ids.len() < Self::MAX_IDS {
            self.ids.push(id.to_string());
            self.items.push(ExcludedItem {
                id: id.to_string(),
                reason,
                name,
            });
        }
    }
}

/// What listing the vault's credentials produced.
#[derive(Debug, Default)]
pub struct Listing {
    pub map: CredentialMap,
    /// Set (once) when the native backend rebuilt its metadata and excluded
    /// items while doing so.
    pub excluded: Option<ExclusionReport>,
    /// How many items the latest rebuild of the native backend's metadata
    /// left out. Unlike `excluded` it is reported on every
    /// listing, so a metric can fall back to 0 when the cause is fixed.
    pub excluded_count: usize,
}

/// What the refresher learned from the vault, for the metrics endpoint
/// (`ferrowarden_vault_last_sync_timestamp_seconds`,
/// `ferrowarden_vault_excluded_items`). Plain numbers, no names, no values.
#[derive(Debug, Default)]
pub struct SyncStats {
    /// Unix time of the last refresh whose sync and listing both succeeded;
    /// 0 until the first one.
    last_sync_unix: std::sync::atomic::AtomicI64,
    excluded: std::sync::atomic::AtomicU64,
    /// Items whose `ferrowarden_approval` value is not `required`, as of the
    /// last listing (to report a change once, not on every refresh).
    approval_invalid: std::sync::atomic::AtomicU64,
    /// Items whose `ferrowarden_approval_max_minutes` cannot be used, as of the
    /// last listing (to report a change once, not on every refresh).
    cap_invalid: std::sync::atomic::AtomicU64,
    /// Items with a `ferrowarden_approval_max_minutes` but no
    /// `ferrowarden_approval`, as of the last listing.
    cap_orphan: std::sync::atomic::AtomicU64,
    /// Items whose `ferrowarden_windows` cannot be read, as of the last
    /// listing (to report a change once, not on every refresh).
    windows_invalid: std::sync::atomic::AtomicU64,
    /// Items with an unusable rotation reminder field, as of the last
    /// listing (to report a change once, not on every refresh).
    rotation_invalid: std::sync::atomic::AtomicU64,
    /// The managed collection's problem code as of the last listing, to report
    /// a change once, not on every refresh.
    managed_problem: std::sync::Mutex<Option<&'static str>>,
}

impl SyncStats {
    pub fn record_success(&self, excluded: usize) {
        use std::sync::atomic::Ordering::Relaxed;
        self.excluded
            .store(u64::try_from(excluded).unwrap_or(u64::MAX), Relaxed);
        self.last_sync_unix
            .store(chrono::Utc::now().timestamp(), Relaxed);
    }

    pub fn last_sync_unix(&self) -> i64 {
        self.last_sync_unix
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Record how many items carry a `ferrowarden_approval` field whose value
    /// is not `required`; returns the number before.
    pub fn swap_approval_invalid(&self, n: usize) -> u64 {
        self.approval_invalid.swap(
            u64::try_from(n).unwrap_or(u64::MAX),
            std::sync::atomic::Ordering::Relaxed,
        )
    }

    /// Record how many items have an unusable grant cap; returns the number
    /// before.
    pub fn swap_cap_invalid(&self, n: usize) -> u64 {
        self.cap_invalid.swap(
            u64::try_from(n).unwrap_or(u64::MAX),
            std::sync::atomic::Ordering::Relaxed,
        )
    }

    /// Record how many items have a grant cap but no approval field; returns
    /// the number before.
    pub fn swap_cap_orphan(&self, n: usize) -> u64 {
        self.cap_orphan.swap(
            u64::try_from(n).unwrap_or(u64::MAX),
            std::sync::atomic::Ordering::Relaxed,
        )
    }

    /// Record how many items have an unreadable `ferrowarden_windows`;
    /// returns the number before.
    pub fn swap_windows_invalid(&self, n: usize) -> u64 {
        self.windows_invalid.swap(
            u64::try_from(n).unwrap_or(u64::MAX),
            std::sync::atomic::Ordering::Relaxed,
        )
    }

    /// Record how many items carry an unusable rotation reminder field;
    /// returns the number before.
    pub fn swap_rotation_invalid(&self, n: usize) -> u64 {
        self.rotation_invalid.swap(
            u64::try_from(n).unwrap_or(u64::MAX),
            std::sync::atomic::Ordering::Relaxed,
        )
    }

    /// Record the managed collection's problem (`None`: usable or not
    /// configured); returns the one before.
    pub fn swap_managed_problem(&self, problem: Option<&'static str>) -> Option<&'static str> {
        std::mem::replace(
            &mut *self
                .managed_problem
                .lock()
                .unwrap_or_else(|e| e.into_inner()),
            problem,
        )
    }

    pub fn excluded(&self) -> u64 {
        self.excluded.load(std::sync::atomic::Ordering::Relaxed)
    }
}

// ── The managed collection (docs/managed-credentials.md) ──────────────────────

/// Why the managed collection cannot be written to right now. A fixed set:
/// the reason is shown to the operator and, as a code, to the agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManagedProblem {
    /// No collection with that id or name in the account's sync.
    NotFound,
    /// The account has "View only" on the collection.
    ReadOnly,
    /// The account has "Hide passwords" on the collection.
    HidesPasswords,
    /// More than one collection has that name: use the id.
    Ambiguous,
    /// The collection's organisation key could not be unwrapped.
    NoOrganizationKey,
}

impl ManagedProblem {
    /// The fixed code.
    pub fn code(self) -> &'static str {
        match self {
            ManagedProblem::NotFound => "not_found",
            ManagedProblem::ReadOnly => "read_only",
            ManagedProblem::HidesPasswords => "hides_passwords",
            ManagedProblem::Ambiguous => "ambiguous_name",
            ManagedProblem::NoOrganizationKey => "no_organization_key",
        }
    }

    /// A sentence for the operator, the log and the agent.
    pub fn describe(self) -> &'static str {
        match self {
            ManagedProblem::NotFound => {
                "the managed collection was not found in the account's vault"
            }
            ManagedProblem::ReadOnly => {
                "the account has only view access to the managed collection (it needs Can edit)"
            }
            ManagedProblem::HidesPasswords => {
                "the managed collection hides passwords from the account (turn off Hide passwords)"
            }
            ManagedProblem::Ambiguous => {
                "more than one collection has the configured name; set the collection's id instead"
            }
            ManagedProblem::NoOrganizationKey => {
                "the managed collection's organisation key could not be read"
            }
        }
    }
}

/// The collection Ferrowarden may create items in: a collection the account
/// can edit and whose passwords it can see.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedCollection {
    pub id: String,
    pub organization_id: String,
    pub name: String,
    /// How many readable items of the vault are in it.
    pub items: usize,
}

/// Where `vault.managed.collection` stands, evaluated on every unlock and
/// sync.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ManagedState {
    /// Not configured: creating is off.
    #[default]
    Off,
    /// Configured and writable.
    Usable(ManagedCollection),
    /// Configured but not writable now. `setting` is what the operator wrote
    /// (an id or a name, not a secret).
    Unavailable {
        setting: String,
        problem: ManagedProblem,
    },
}

impl ManagedState {
    /// The status shown to the operator (admin API and UI): the collection's
    /// name and id and whether it is usable. No secrets.
    pub fn to_json(&self) -> serde_json::Value {
        match self {
            ManagedState::Off => serde_json::json!({ "configured": false, "usable": false }),
            ManagedState::Usable(c) => serde_json::json!({
                "configured": true,
                "usable": true,
                "id": c.id,
                "name": c.name,
                "items": c.items,
            }),
            ManagedState::Unavailable { setting, problem } => serde_json::json!({
                "configured": true,
                "usable": false,
                "setting": setting,
                "reason": problem.code(),
                "message": problem.describe(),
            }),
        }
    }
}

/// What the vault is asked to write as a new login item. The value is wiped
/// when dropped and never printed.
pub struct NewLogin {
    pub name: String,
    pub username: Option<String>,
    pub uris: Vec<String>,
    pub password: Zeroizing<String>,
    /// The agent key's name, recorded in the `ferrowarden_created_by` field.
    pub created_by: String,
    /// Add a `ferrowarden_approval = required` field.
    pub approval_required: bool,
    /// The id of the managed collection the human approved the create in.
    /// The write goes there or nowhere: a collection that the configured
    /// name resolves to now but was not the approved one is refused.
    pub collection_id: String,
}

/// The answer when the managed collection is no longer the one a create was
/// approved for.
pub const COLLECTION_CHANGED: &str =
    "the managed collection changed while the request waited for approval: send it again";

impl std::fmt::Debug for NewLogin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewLogin")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
