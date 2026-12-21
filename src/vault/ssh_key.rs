//! SSH private keys held in the vault, for the SSH client (issue #17,
//! docs/design/ssh-v0.5.0.md, "Targets" and "Cryptography").
//!
//! Both backends feed one place. A backend hands over the key's text
//! ([`SshKeyText`]): the native backend decrypts the `sshKey` of a Bitwarden
//! SSH key item (type 5), and the KV backend reads the `private_key` and
//! `public_key` of a secret marked `ferrowarden_kind = ssh_key`. This module
//! parses it ([`parse`]), and answers whether using it needs a human's
//! approval ([`ssh_key_access`]), without reading any key.
//!
//! An SSH key is a credential for the SSH client and for nothing else. It is
//! never a `{{vault:NAME}}` placeholder: the proxy refuses it before any
//! value is fetched (`proxy::substitute::check_credentials`), and the
//! backends refuse to read any of its values as a built-in or a field. The
//! parsed key never leaves Ferrowarden: it is held in an `Arc<PrivateKey>`
//! (which wipes itself when the last owner drops it), and nothing here
//! prints it.
//!
//! Ferrowarden holds no passphrases, so a passphrase-protected key is
//! refused with a clear error rather than half-read.

use std::sync::Arc;

use russh::keys::{PrivateKey, PublicKey};
use zeroize::Zeroizing;

use super::model::{ApprovalCap, CredentialMap, ItemKind};
use super::Vault;
use crate::error::FerroError;
use crate::redact::ItemRedact;
use crate::windows::ItemWindows;

/// The bytes of an item's SSH key as a backend read them: the private key in
/// OpenSSH format, wiped on drop, and the public key the item stores with it
/// (not secret), when it has one. Never printed.
pub struct SshKeyText {
    pub private: Zeroizing<String>,
    pub public: Option<String>,
    /// Whether the item needs approval, **as the backend found it in the
    /// same read that returned the key**: the native item as fetched, the KV
    /// metadata of that read. [`ssh_key`] takes the access from here and never
    /// from the caller's earlier credential map, which may be older.
    pub approval_required: bool,
    /// The item's `ferrowarden_approval_max_minutes`, from the same read.
    pub approval_cap: ApprovalCap,
    /// The item's `ferrowarden_windows`, from the same read.
    pub windows: ItemWindows,
    /// The item's `ferrowarden_redact`, from the same read.
    pub redact: ItemRedact,
}

impl std::fmt::Debug for SshKeyText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshKeyText").finish_non_exhaustive()
    }
}

/// Whether using a key is free or held for approval: the read/write split
/// of docs/read-write-credentials.md applied to a key. A key whose item has
/// `ferrowarden_approval` is a write key, like `proxmox_write`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyClass {
    Read,
    Write,
}

/// What the credential map says about an SSH key item, without reading the
/// key: enough to classify a target before anything is decrypted or asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshKeyAccess {
    /// The vault item's id (what a backend reads the key by).
    pub id: String,
    /// The item carries `ferrowarden_approval` (whatever it says: see
    /// [`super::model::APPROVAL_FIELD`]).
    pub approval_required: bool,
    /// The item's `ferrowarden_approval_max_minutes`.
    pub approval_cap: ApprovalCap,
    /// The item's `ferrowarden_windows`.
    pub windows: ItemWindows,
    /// The item's `ferrowarden_redact`.
    pub redact: ItemRedact,
}

impl SshKeyAccess {
    pub fn class(&self) -> KeyClass {
        if self.approval_required {
            KeyClass::Write
        } else {
            KeyClass::Read
        }
    }

    /// The longest grant for this key, in minutes, under the global maximum
    /// (`0`: every use needs its own approval), like any credential's.
    pub fn max_grant_minutes(&self, global_max: u32) -> u32 {
        self.approval_cap.effective(global_max)
    }
}

/// A parsed SSH key and how it is to be approved. Holds the secret key, so it
/// is not `Clone` and its `Debug` shows nothing but the item and the type.
pub struct SshKeyMaterial {
    /// The user key the SSH client authenticates with.
    pub key: Arc<PrivateKey>,
    pub access: SshKeyAccess,
    item: String,
}

impl std::fmt::Debug for SshKeyMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshKeyMaterial")
            .field("item", &self.item)
            .field("algorithm", &self.key.algorithm().as_str())
            .finish_non_exhaustive()
    }
}

/// Why an SSH key could not be used. Every message names the item (a name,
/// not a secret) and never carries any part of a key.
#[derive(Debug, thiserror::Error)]
pub enum SshKeyError {
    #[error("SSH key item {0} was not found in the vault")]
    NotFound(String),
    #[error("more than one vault item is named {0}; rename one of them")]
    Ambiguous(String),
    #[error("vault item {0} is not an SSH key (a Bitwarden SSH key item, or a KV secret with ferrowarden_kind = ssh_key)")]
    NotSshKey(String),
    #[error(
        "SSH key item {0} has master password re-prompt on, so it is not available to Ferrowarden"
    )]
    Reprompt(String),
    #[error("SSH key item {0} has a ferrowarden_redact field that cannot be used")]
    RedactInvalid(String),
    #[error("SSH key item {0} holds no private key")]
    NoPrivateKey(String),
    #[error("the private key of {0} is passphrase-protected; Ferrowarden does not hold passphrases, so store the key without one")]
    Encrypted(String),
    #[error("the private key of {0} is not an OpenSSH private key (-----BEGIN OPENSSH PRIVATE KEY-----) of a type Ferrowarden reads")]
    Unreadable(String),
    #[error("the public key stored with {0} cannot be read")]
    PublicUnreadable(String),
    #[error("the public key stored with {0} does not belong to its private key")]
    PublicMismatch(String),
    #[error("the approval setting of SSH key item {0} changed since it was listed; list again and ask for approval again")]
    AccessChanged(String),
    #[error(transparent)]
    Vault(FerroError),
}

/// What the credential map says about the SSH key item `name`: one item,
/// an SSH key, without master password re-prompt. Reads no key.
pub fn ssh_key_access(
    credentials: &CredentialMap,
    name: &str,
) -> Result<SshKeyAccess, SshKeyError> {
    let entry = match credentials.get(name).map(Vec::as_slice) {
        None | Some([]) => return Err(SshKeyError::NotFound(name.to_string())),
        Some([one]) => one,
        Some(_) => return Err(SshKeyError::Ambiguous(name.to_string())),
    };
    if entry.kind != ItemKind::SshKey {
        return Err(SshKeyError::NotSshKey(name.to_string()));
    }
    if entry.reprompt {
        return Err(SshKeyError::Reprompt(name.to_string()));
    }
    // Output that cannot be redacted as the operator asked is not produced.
    if entry.redact.is_invalid() {
        return Err(SshKeyError::RedactInvalid(name.to_string()));
    }
    Ok(SshKeyAccess {
        id: entry.id.clone(),
        approval_required: entry.approval_required,
        approval_cap: entry.approval_cap,
        windows: entry.windows,
        redact: entry.redact.clone(),
    })
}

/// Read and parse the SSH key of the item `name` from `vault`, under the
/// credential map `credentials` the caller checked it against. Whether the
/// use needs approval is [`SshKeyMaterial::access`]; the caller gets that
/// first with [`ssh_key_access`], before any key is read, and plans (and
/// asks a person) on it.
///
/// The access this returns is the one the backend found in the same read as
/// the key, never a copy of the caller's map: a map kept across a sync could
/// say "no approval" about an item that has since been made a write key. If
/// the two differ (the class or the longest grant changed) the read is
/// refused with [`SshKeyError::AccessChanged`] and no key leaves, so the
/// caller plans again and runs approval again. When they agree the key is
/// returned, but that only says the plan was current: approval itself still
/// applies to each use of the key, which is the gate's job in #19.
pub async fn ssh_key<V: Vault + ?Sized>(
    vault: &V,
    credentials: &CredentialMap,
    name: &str,
) -> Result<SshKeyMaterial, SshKeyError> {
    let (access, text) = read_text(vault, credentials, name).await?;
    let key = parse(name, &text)?;
    Ok(SshKeyMaterial {
        key,
        access,
        item: name.to_string(),
    })
}

/// The private key of the SSH key item `name`, as the text the wrapper loads
/// into its `ssh-agent` (a profile's `git_key`): OpenSSH format, line endings
/// as `\n`, one newline at the end. It is read and refused exactly as
/// [`ssh_key`] does, the item's key must parse (so a passphrase-protected or
/// unreadable one is refused here and not by the wrapper), and the same
/// check that the item's approval setting is still the one the caller
/// planned on applies. The text is a secret: wiped when dropped, and in no
/// error.
pub async fn git_key<V: Vault + ?Sized>(
    vault: &V,
    credentials: &CredentialMap,
    name: &str,
) -> Result<Zeroizing<Vec<u8>>, SshKeyError> {
    let (_, text) = read_text(vault, credentials, name).await?;
    let normal = normalized(&text.private);
    parse_normal(name, &normal, &text)?;
    let mut out = Zeroizing::new(Vec::with_capacity(normal.trim().len() + 1));
    out.extend_from_slice(normal.trim().as_bytes());
    out.push(b'\n');
    Ok(out)
}

/// Read the text of the key of item `name`, and the access the backend found
/// in the same read, refusing when it is not the access `credentials` says.
async fn read_text<V: Vault + ?Sized>(
    vault: &V,
    credentials: &CredentialMap,
    name: &str,
) -> Result<(SshKeyAccess, SshKeyText), SshKeyError> {
    let planned = ssh_key_access(credentials, name)?;
    let text = match vault.get_ssh_key(&planned.id, name).await {
        Ok(text) => text,
        Err(FerroError::CredentialNotFound(_)) => {
            return Err(SshKeyError::NoPrivateKey(name.to_string()))
        }
        // Turned on since the plan was made.
        Err(FerroError::RepromptRequired(_)) => {
            return Err(SshKeyError::Reprompt(name.to_string()))
        }
        Err(e) => return Err(SshKeyError::Vault(e)),
    };
    // The read itself is checked too: a field that cannot be used in this
    // read is never equal to a plan that could not be used either.
    if text.redact.is_invalid() {
        return Err(SshKeyError::RedactInvalid(name.to_string()));
    }
    let access = SshKeyAccess {
        id: planned.id.clone(),
        approval_required: text.approval_required,
        approval_cap: text.approval_cap,
        windows: text.windows,
        redact: text.redact.clone(),
    };
    if access != planned {
        return Err(SshKeyError::AccessChanged(name.to_string()));
    }
    Ok((access, text))
}

/// Parse an item's SSH key: an OpenSSH private key without a passphrase,
/// whose public half, when the item stores one, is the stored one.
///
/// `item` is only used in the error messages.
pub fn parse(item: &str, text: &SshKeyText) -> Result<Arc<PrivateKey>, SshKeyError> {
    parse_normal(item, &normalized(&text.private), text)
}

/// The private key text with every `\r\n` as `\n`: Bitwarden and KV writers
/// differ in line endings, and the format wants `\n`. The copy is a secret
/// like the original: it is written into a buffer of the original's length,
/// which it never outgrows (so no earlier, unwiped buffer is left behind by a
/// reallocation), and wiped when dropped.
fn normalized(private: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(private.len()));
    let mut parts = private.split("\r\n");
    if let Some(first) = parts.next() {
        out.push_str(first);
    }
    for part in parts {
        out.push('\n');
        out.push_str(part);
    }
    out
}

/// [`parse`] of the text [`normalized`] made of `text.private`.
fn parse_normal(
    item: &str,
    normal: &str,
    text: &SshKeyText,
) -> Result<Arc<PrivateKey>, SshKeyError> {
    let private = normal.trim();
    if private.is_empty() {
        return Err(SshKeyError::NoPrivateKey(item.to_string()));
    }
    let key = PrivateKey::from_openssh(private.as_bytes())
        .map_err(|_| SshKeyError::Unreadable(item.to_string()))?;
    if key.is_encrypted() {
        return Err(SshKeyError::Encrypted(item.to_string()));
    }
    if let Some(stored) = text
        .public
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
    {
        let stored = PublicKey::from_openssh(stored)
            .map_err(|_| SshKeyError::PublicUnreadable(item.to_string()))?;
        // The key data, not the comment: a comment is only a label.
        if stored.key_data() != key.public_key().key_data() {
            return Err(SshKeyError::PublicMismatch(item.to_string()));
        }
    }
    Ok(Arc::new(key))
}

#[cfg(test)]
pub mod test_support;
#[cfg(test)]
mod tests;
