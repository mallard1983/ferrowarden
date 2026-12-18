//! From encrypted vault items to what Ferrowarden needs, and nothing more.
//!
//! Two jobs, kept apart on purpose:
//!
//! - [`build_metadata`] runs at unlock and sync. It decrypts only what a
//!   [`CredentialEntry`] holds: the name, the URIs that bind the item to
//!   hosts, custom field names, and the value of the reserved
//!   `ferrowarden_uris` and `ferrowarden_approval` fields. Which secrets exist (password, username, TOTP,
//!   notes) is read from the presence of the ciphertext; the secrets
//!   themselves are not touched.
//! - [`ssh_key_text`] reads the SSH key of a type 5 item, for the SSH client
//!   only.
//! - [`builtin_value`] and [`field_value`] run per request. They decrypt one
//!   value into a [`Zeroizing`] string and return it; nothing is cached.
//!
//! Fail closed, per item: if anything needed for an item cannot be read
//! safely (an EncString type outside the allow-list, a key of the wrong
//! length, bad base64, a MAC that does not verify, a missing or undecryptable
//! organisation or per-item key, text that is not UTF-8), the item is left
//! out and the reason is counted ([`ExclusionReport`]). There is no fallback
//! to a weaker format.

use std::collections::HashMap;
use std::ops::Deref;

use zeroize::Zeroizing;

use super::api::{RawCipher, RawField};
use super::enc::{EncError, EncString, RsaKey, SymKey};
use super::keys::unwrap_sym_key;
use crate::error::{FerroError, FerroResult};
use crate::vault::model::{
    approval_field_valid, is_approval_field_name, is_approval_max_field_name, is_next_field_name,
    is_rotation_field_name, match_type_is_binding, split_uris, ApprovalCap, Builtin, CardParts,
    CardValue, CredentialEntry, FieldInfo, FieldKind, ItemKind, RotationRecord, BINDINGS_FIELD,
    CREATED_BY_FIELD, NEXT_FIELD,
};
use crate::vault::rotation::{
    is_rotate_days_field_name, is_rotation_reminder_field_name, last_change_date, parse_timestamp,
    resolve, FieldValue,
};
use crate::vault::ssh_key::SshKeyText;
use crate::vault::totp;

/// Every key needed to read the vault. Wiped on drop; never printed.
pub struct KeyRing {
    pub user: SymKey,
    /// Kept for organisations that appear in a later sync.
    pub rsa: Option<RsaKey>,
    /// Organisation id -> organisation key. An organisation whose key could
    /// not be unwrapped is absent, and its items are excluded.
    pub org: HashMap<String, SymKey>,
}

impl KeyRing {
    pub fn view(&self) -> Keys<'_> {
        Keys {
            user: &self.user,
            org: &self.org,
        }
    }
}

/// Borrowed view of the keys, so a sync can decrypt with the keys of the old
/// state and the organisation keys of the new one without copying a key.
pub struct Keys<'a> {
    pub user: &'a SymKey,
    pub org: &'a HashMap<String, SymKey>,
}

impl std::fmt::Debug for KeyRing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyRing")
            .field("organizations", &self.org.len())
            .finish_non_exhaustive()
    }
}

/// The key that decrypts one item's fields: the user or organisation key, or
/// the item's own key.
enum ItemKey<'a> {
    Shared(&'a SymKey),
    Own(SymKey),
}

impl Deref for ItemKey<'_> {
    type Target = SymKey;
    fn deref(&self) -> &SymKey {
        match self {
            ItemKey::Shared(k) => k,
            ItemKey::Own(k) => k,
        }
    }
}

/// Reason codes for excluded items (events carry these, never names).
pub mod reason {
    pub const MISSING_ORG_KEY: &str = "missing_org_key";
    pub const ITEM_KEY: &str = "item_key_undecryptable";
    pub const MISSING_NAME: &str = "missing_name";
    /// The item's collection hides passwords from this account
    /// (`viewPassword: false`) and `vault.allow_hidden_passwords` is off.
    pub const HIDDEN_PASSWORD: &str = "hidden_password";
    /// A card item, and `vault.allow_cards` is off (the default): nothing of
    /// the item is read but its type.
    pub const CARDS_DISABLED: &str = "cards_disabled";
    /// A card item with no host binding (no `ferrowarden_uris` field): a card
    /// has no URIs of its own, so it could be sent anywhere.
    pub const CARD_UNBOUND: &str = "card_unbound";
}

/// Whether the server marks this item's password as hidden from the account
/// (a collection with "Hide passwords"). Only an explicit `false` counts.
pub fn is_password_hidden(c: &RawCipher) -> bool {
    c.view_password == Some(false)
}

/// Items of the kinds Ferrowarden can read: login, secure note, card (a
/// card is only kept when `vault.allow_cards` is on: see `build_all`) and
/// SSH key (read only by the SSH client: see [`ssh_key_text`]).
pub fn is_supported_kind(c: &RawCipher) -> bool {
    u8::try_from(c.item_type)
        .ok()
        .and_then(ItemKind::from_type)
        .is_some()
}

/// Is this an SSH key item (type 5)?
pub fn is_ssh_key(c: &RawCipher) -> bool {
    c.item_type == 5
}

/// Is this a card item (type 3)?
pub fn is_card(c: &RawCipher) -> bool {
    c.item_type == 3
}

fn item_key<'a>(keys: &Keys<'a>, c: &RawCipher) -> Result<ItemKey<'a>, &'static str> {
    let base: &'a SymKey = match &c.organization_id {
        Some(org) => keys.org.get(org).ok_or(reason::MISSING_ORG_KEY)?,
        None => keys.user,
    };
    match c.key.as_deref().filter(|k| !k.is_empty()) {
        None => Ok(ItemKey::Shared(base)),
        Some(wrapped) => unwrap_sym_key(base, wrapped)
            .map(ItemKey::Own)
            .map_err(|e| match e {
                // A wrong length or format is reported as such; a failed MAC
                // or padding is "this item's key cannot be read".
                EncError::KeyLength | EncError::UnsupportedType(_) | EncError::Malformed => {
                    e.code()
                }
                _ => reason::ITEM_KEY,
            }),
    }
}

/// Decrypt one EncString field to text.
fn dec(key: &SymKey, s: &str) -> Result<Zeroizing<String>, &'static str> {
    EncString::parse(s)
        .and_then(|e| e.decrypt_string(key))
        .map_err(EncError::code)
}

/// Whether a ciphertext field holds a value: present and not empty.
fn present(s: &Option<String>) -> bool {
    s.as_deref().is_some_and(|v| !v.is_empty())
}

/// What an item contributes to the credential map, or why it cannot.
/// Only call this for supported kinds ([`is_supported_kind`]).
pub fn build_metadata(
    keys: &Keys<'_>,
    c: &RawCipher,
) -> Result<(String, CredentialEntry), &'static str> {
    let kind = u8::try_from(c.item_type)
        .ok()
        .and_then(ItemKind::from_type)
        .ok_or("unsupported_item_type")?;
    let key = item_key(keys, c)?;

    let name = match c.name.as_deref() {
        Some(n) if !n.is_empty() => dec(&key, n)?,
        _ => return Err(reason::MISSING_NAME),
    };

    // Custom fields: names and kinds, plus the reserved bindings field's value
    // and whether the reserved approval field is there and how it is spelled.
    let mut bindings_override = None;
    let mut approval_required = false;
    let mut approval_field_invalid = false;
    let mut approval_cap = ApprovalCap::Absent;
    let mut windows = crate::windows::ItemWindows::Absent;
    let mut redact = crate::redact::ItemRedact::Absent;
    let mut has_next = false;
    let mut rotate_days = FieldValue::Absent;
    let mut rotate_date = FieldValue::Absent;
    let mut pending_ciphertexts: Vec<&str> = Vec::new();
    let mut record_ciphertexts: Vec<&str> = Vec::new();
    let mut fields = Vec::new();
    for f in c.fields.as_deref().unwrap_or_default() {
        let Some(enc_name) = f.name.as_deref().filter(|n| !n.is_empty()) else {
            continue;
        };
        let field_name = dec(&key, enc_name)?;
        if field_name.as_str() == BINDINGS_FIELD {
            // Present with no value (null, empty or an encrypted empty text)
            // is an empty override, like any other empty list: it clears the
            // login URIs' bindings rather than leaving them in force.
            bindings_override = Some(match f.value.as_deref().filter(|v| !v.is_empty()) {
                Some(v) => split_uris(&dec(&key, v)?),
                None => Vec::new(),
            });
            continue;
        }
        if field_name.as_str() == CREATED_BY_FIELD {
            // Written by Ferrowarden itself (the agent key that created the
            // item): not offered as a field.
            continue;
        }
        if is_rotation_reminder_field_name(&field_name) {
            // `ferrowarden_rotate_days` and `ferrowarden_rotate_date`: when
            // the item is due for rotation. Metadata, never offered as a
            // field; one that cannot be used is flagged, not fatal.
            let slot = if is_rotate_days_field_name(&field_name) {
                &mut rotate_days
            } else {
                &mut rotate_date
            };
            *slot = reminder_value(&key, f, slot);
            continue;
        }
        if is_rotation_field_name(&field_name) {
            // The rotation record: ours, never offered.
            record_ciphertexts.push(f.value.as_deref().unwrap_or_default());
            continue;
        }
        if is_next_field_name(&field_name) {
            // The pending password of a rotation: reached with
            // `{{vault:NAME:next}}`, never offered as a field.
            has_next = true;
            pending_ciphertexts.push(f.value.as_deref().unwrap_or_default());
            continue;
        }
        if crate::windows::is_windows_field_name(&field_name) {
            // When the item may be used. Metadata, never offered as a field;
            // one that cannot be read fails closed (the item is unusable).
            // A value that does not decrypt is unreadable like one that does
            // not parse: the item stays, flagged, and is refused when used
            // (dropping it would let a duplicate name resolve to another).
            windows = match f.value.as_deref().filter(|v| !v.is_empty()) {
                Some(v) => match dec(&key, v) {
                    Ok(value) => windows.again(&value),
                    Err(_) => crate::windows::ItemWindows::Invalid,
                },
                None => windows.again(""),
            };
            continue;
        }
        if crate::redact::is_redact_field_name(&field_name) {
            // Extra output redaction rules. Metadata, never offered as a
            // field; unreadable (or not decryptable) fails closed like the
            // windows: the item stays, flagged, and is refused when used.
            redact = match f.value.as_deref().filter(|v| !v.is_empty()) {
                Some(v) => match dec(&key, v) {
                    Ok(value) => redact.again(&value),
                    Err(_) => crate::redact::ItemRedact::Invalid,
                },
                None => redact.again(""),
            };
            continue;
        }
        if is_approval_max_field_name(&field_name) {
            // The longest grant for the item, in minutes. Metadata, never
            // offered as a field; an unreadable one is flagged and fails
            // closed (every use needs approval).
            let value = match f.value.as_deref().filter(|v| !v.is_empty()) {
                Some(v) => dec(&key, v)?,
                None => Zeroizing::new(String::new()),
            };
            approval_cap = approval_cap.again(&value);
            continue;
        }
        if is_approval_field_name(&field_name) {
            // Present means required, whatever it says (fail closed). The
            // name also matches in any letter case and with stray spaces, so
            // a mistyped name cannot silently drop the requirement. An
            // empty or unreadable-as-`required` value is flagged so the sync
            // can warn about it.
            approval_required = true;
            let value = match f.value.as_deref().filter(|v| !v.is_empty()) {
                Some(v) => dec(&key, v)?,
                None => Zeroizing::new(String::new()),
            };
            if !approval_field_valid(&value) {
                approval_field_invalid = true;
            }
            continue;
        }
        let kind = u8::try_from(f.field_type)
            .ok()
            .and_then(|t| FieldKind::from_wire(t, f.linked_id));
        let Some(kind) = kind else { continue };
        fields.push(FieldInfo {
            name: field_name.as_str().to_string(),
            kind,
        });
    }

    // Login URIs. Regular-expression and "never" matches are not host
    // bindings, so they are not even decrypted.
    // A card has no login: whatever a server sent in `login` for one is not
    // read, so a card's bindings are only ever its `ferrowarden_uris`.
    // An SSH key has none either.
    let login = c
        .login
        .as_ref()
        .filter(|_| !matches!(kind, ItemKind::Card | ItemKind::SshKey));
    // An explicit `ferrowarden_uris` override replaces them, so they are not
    // even decrypted then (an unreadable old URI must not hide the item).
    let mut login_uris = Vec::new();
    let login_uri_source: &[_] = if bindings_override.is_some() {
        &[]
    } else {
        login.and_then(|l| l.uris.as_deref()).unwrap_or_default()
    };
    for u in login_uri_source {
        let match_type = u.match_type.and_then(|m| u8::try_from(m).ok());
        if u.match_type.is_some() && match_type.is_none() {
            // A match type that does not fit the format: not understood.
            return Err("malformed_item");
        }
        if !match_type_is_binding(match_type) {
            continue;
        }
        let Some(enc_uri) = u.uri.as_deref().filter(|u| !u.is_empty()) else {
            continue;
        };
        let uri = dec(&key, enc_uri)?;
        if !uri.trim().is_empty() {
            login_uris.push(uri.as_str().to_string());
        }
    }

    let card = match (kind, c.card.as_ref()) {
        (ItemKind::Card, Some(card)) => CardParts {
            number: present(&card.number),
            code: present(&card.code),
            exp_month: present(&card.exp_month),
            exp_year: present(&card.exp_year),
            cardholder: present(&card.cardholder_name),
            brand: present(&card.brand),
        },
        _ => CardParts::default(),
    };

    // One pending value with one readable record: its id, and whether a
    // person replaced the pending value the record names since. Anything else
    // is a state a person has to fix, and has no id.
    let rotation = match (
        pending_ciphertexts.as_slice(),
        record_ciphertexts.as_slice(),
    ) {
        ([pending], [record]) if !pending.is_empty() && !record.is_empty() => dec(&key, record)
            .ok()
            .and_then(|text| RotationRecord::parse(&text))
            .map(|r| (r.id, r.next != *pending)),
        _ => None,
    };
    // When the item is due for rotation. A card or a note has no password to
    // change, so its last edit counts as the last change.
    let (due, rotation_field_invalid) = resolve(
        &rotate_days,
        &rotate_date,
        last_change_date(
            login.is_some_and(|l| present(&l.password)),
            login.and_then(|l| l.password_revision_date.as_deref()),
            c.creation_date.as_deref(),
            c.revision_date.as_deref(),
        ),
    );
    let entry = CredentialEntry {
        id: c.id.clone(),
        kind,
        uris: bindings_override.unwrap_or(login_uris),
        has_username: login.is_some_and(|l| present(&l.username)),
        has_password: login.is_some_and(|l| present(&l.password)),
        has_totp: login.is_some_and(|l| present(&l.totp)),
        has_notes: present(&c.notes),
        card,
        fields,
        reprompt: c.reprompt != 0,
        approval_required,
        approval_field_invalid,
        approval_cap,
        windows,
        redact,
        has_next,
        rotation_id: rotation.as_ref().map(|(id, _)| id.clone()),
        next_replaced: rotation.as_ref().is_some_and(|(_, replaced)| *replaced),
        collection_ids: c.collection_ids.clone(),
        due,
        rotation_field_invalid,
        revision_date: parse_timestamp(c.revision_date.as_deref()),
    };
    // A card with no host binding is left out: it has no URIs, so nothing
    // would say where it may be sent.
    if kind == ItemKind::Card && entry.uris.is_empty() {
        return Err(reason::CARD_UNBOUND);
    }
    Ok((name.as_str().to_string(), entry))
}

/// What a rotation reminder field holds. A second field of the same name, a
/// field that is not text or hidden, and a value that cannot be decrypted are
/// all [`FieldValue::Invalid`]: the reminder is not worth hiding the item for.
fn reminder_value(key: &SymKey, f: &RawField, current: &FieldValue) -> FieldValue {
    if *current != FieldValue::Absent || !matches!(f.field_type, 0 | 1) {
        return FieldValue::Invalid;
    }
    match f.value.as_deref().filter(|v| !v.is_empty()) {
        None => FieldValue::Text(String::new()),
        Some(v) => match dec(key, v) {
            Ok(text) => FieldValue::Text(text.as_str().to_string()),
            Err(_) => FieldValue::Invalid,
        },
    }
}

fn not_found(label: &str) -> FerroError {
    FerroError::CredentialNotFound(label.to_string())
}

/// A failure while decrypting a requested value. The reason is not shown to
/// the agent (one generic error for every cause); the log gets the fixed
/// code, never the item's name or any data.
fn unreadable(code: &'static str) -> FerroError {
    tracing::warn!(reason = code, "A vault value could not be decrypted");
    FerroError::Internal("vault returned an error".to_string())
}

fn dec_value(key: &SymKey, s: &str) -> FerroResult<Zeroizing<String>> {
    dec(key, s).map_err(unreadable)
}

/// One built-in value: decrypted now, returned, not kept.
pub fn builtin_value(
    keys: &Keys<'_>,
    c: &RawCipher,
    which: Builtin,
    unix_time: u64,
    label: &str,
) -> FerroResult<Zeroizing<String>> {
    // An SSH key item has no value that can be a placeholder, its notes
    // included: the same answer as for a value the item does not have.
    if is_ssh_key(c) {
        return Err(not_found(label));
    }
    let key = item_key(keys, c).map_err(unreadable)?;
    if which == Builtin::Next {
        return next_value(&key, c, label);
    }
    // The ciphertext to read, or "not found" when the item has no such value.
    let login = if c.item_type == 1 {
        c.login.as_ref()
    } else {
        None
    };
    let card = if c.item_type == 3 {
        c.card.as_ref()
    } else {
        None
    };
    let ciphertext: Option<&str> = match which {
        Builtin::Next => None,
        Builtin::Card(value) => card.and_then(|k| match value {
            CardValue::Number => k.number.as_deref(),
            CardValue::Code => k.code.as_deref(),
            CardValue::ExpMonth => k.exp_month.as_deref(),
            CardValue::ExpYear => k.exp_year.as_deref(),
            CardValue::Cardholder => k.cardholder_name.as_deref(),
            CardValue::Brand => k.brand.as_deref(),
        }),
        Builtin::Password => login.and_then(|l| l.password.as_deref()),
        Builtin::Username => login.and_then(|l| l.username.as_deref()),
        Builtin::Totp => login.and_then(|l| l.totp.as_deref()),
        Builtin::Notes => c.notes.as_deref(),
    };
    let ciphertext = ciphertext
        .filter(|s| !s.is_empty())
        .ok_or_else(|| not_found(label))?;
    let plain = dec_value(&key, ciphertext)?;
    // Like the Bitwarden CLI, a value that is only whitespace counts as none.
    if plain.trim().is_empty() {
        return Err(not_found(label));
    }
    if which == Builtin::Totp {
        // The code, never the stored secret. A specification that cannot
        // produce a code is the same as no TOTP.
        return totp::code(&plain, unix_time).ok_or_else(|| not_found(label));
    }
    Ok(plain)
}

/// The pending new password of a rotation: the value of the reserved
/// `ferrowarden_next` field of a login. More than one such field is ambiguous
/// (a person has to fix the item), exactly like a duplicated custom field.
fn next_value(key: &SymKey, c: &RawCipher, label: &str) -> FerroResult<Zeroizing<String>> {
    if c.item_type != 1 {
        return Err(not_found(label));
    }
    let mut found: Option<&RawField> = None;
    for f in c.fields.as_deref().unwrap_or_default() {
        let Some(enc_name) = f.name.as_deref().filter(|n| !n.is_empty()) else {
            continue;
        };
        if is_next_field_name(&dec_value(key, enc_name)?) && found.replace(f).is_some() {
            return Err(FerroError::AmbiguousField {
                item: label.to_string(),
                field: NEXT_FIELD.to_string(),
            });
        }
    }
    match found
        .and_then(|f| f.value.as_deref())
        .filter(|v| !v.is_empty())
    {
        // Empty or whitespace-only counts as none, like the password does.
        Some(v) => {
            let plain = dec_value(key, v)?;
            if plain.trim().is_empty() {
                return Err(not_found(label));
            }
            Ok(plain)
        }
        None => Err(not_found(label)),
    }
}

/// The SSH key of a type 5 item: the private key decrypted into a wiped
/// string, and the public key (not secret) when the item has one. Decrypted
/// now, returned, not kept. Not a placeholder value: the only reader is
/// [`crate::vault::ssh_key::ssh_key`].
/// The approval setting of cipher `c`, from the cipher itself: called with
/// the cipher a value was just decrypted from, under the same read lock, so
/// the answer cannot be older or newer than the value.
pub fn access_of(keys: &Keys<'_>, c: &RawCipher) -> FerroResult<crate::vault::ItemAccess> {
    let (_, entry) = build_metadata(keys, c).map_err(unreadable)?;
    Ok(crate::vault::ItemAccess {
        approval_required: entry.approval_required,
        approval_cap: entry.approval_cap,
        windows: entry.windows,
        redact: entry.redact,
        uris: entry.uris,
    })
}

pub fn ssh_key_text(keys: &Keys<'_>, c: &RawCipher, label: &str) -> FerroResult<SshKeyText> {
    let ssh = c
        .ssh_key
        .as_ref()
        .filter(|_| is_ssh_key(c))
        .ok_or_else(|| not_found(label))?;
    // The listing refuses an item with re-prompt on, but the caller may hold
    // a plan from before an operator turned it on and synced. The current
    // cipher is checked here, before anything of it is decrypted.
    if c.reprompt != 0 {
        return Err(FerroError::RepromptRequired(label.to_string()));
    }
    let key = item_key(keys, c).map_err(unreadable)?;
    let private = ssh
        .private_key
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| not_found(label))?;
    let private = dec_value(&key, private)?;
    let public = match ssh.public_key.as_deref().filter(|s| !s.is_empty()) {
        Some(s) => Some(dec_value(&key, s)?.as_str().to_string()),
        None => None,
    };
    // The approval setting of the same cipher the key was decrypted from, so
    // the answer cannot be older than the key.
    let (_, entry) = build_metadata(keys, c).map_err(unreadable)?;
    Ok(SshKeyText {
        private,
        public,
        approval_required: entry.approval_required,
        approval_cap: entry.approval_cap,
        windows: entry.windows,
        redact: entry.redact,
    })
}

/// One custom field's value, by name. Linked fields resolve to the login
/// username or password. More than one field with the name is ambiguous.
pub fn field_value(
    keys: &Keys<'_>,
    c: &RawCipher,
    field: &str,
    label: &str,
) -> FerroResult<Zeroizing<String>> {
    // Nor are an SSH key item's custom fields (see `builtin_value`).
    if is_ssh_key(c) {
        return Err(not_found(label));
    }
    let key = item_key(keys, c).map_err(unreadable)?;
    let mut matches: Vec<&RawField> = Vec::new();
    for f in c.fields.as_deref().unwrap_or_default() {
        let Some(enc_name) = f.name.as_deref().filter(|n| !n.is_empty()) else {
            continue;
        };
        let name = dec_value(&key, enc_name)?;
        // A field of a type Ferrowarden does not know is not listed, so it
        // does not count here either (the listing and the lookup agree).
        let known = u8::try_from(f.field_type)
            .ok()
            .and_then(|t| FieldKind::from_wire(t, f.linked_id))
            .is_some();
        if known && name.as_str() == field {
            matches.push(f);
        }
    }
    let found = match matches.as_slice() {
        [one] => *one,
        [] => return Err(not_found(label)),
        _ => {
            return Err(FerroError::AmbiguousField {
                item: label.to_string(),
                field: field.to_string(),
            })
        }
    };
    let ciphertext = if found.field_type == 3 {
        let login = c.login.as_ref();
        match found.linked_id {
            Some(100) => login.and_then(|l| l.username.as_deref()),
            Some(101) => login.and_then(|l| l.password.as_deref()),
            _ => return Err(not_found(label)),
        }
    } else {
        found.value.as_deref()
    };
    match ciphertext.filter(|s| !s.is_empty()) {
        Some(s) => dec_value(&key, s),
        None => Err(not_found(label)),
    }
}

#[cfg(test)]
mod tests;
