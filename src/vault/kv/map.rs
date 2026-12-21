//! From a KV secret to what Ferrowarden needs, and nothing more
//! (docs/kv-backend.md, "How a secret becomes a credential").
//!
//! Three jobs, kept apart on purpose:
//!
//! - [`read_custom_metadata`] reads Ferrowarden's own settings of a secret
//!   from its `custom_metadata`: plain strings, readable with access to the
//!   metadata only.
//! - [`parse_probe`] learns **which keys a secret's data has and whether each
//!   holds text**, and keeps nothing else but the rotation record (an id and
//!   a version number, no secret). The sync needs that to say which
//!   values exist (`has_password`, `has_username`, `has_totp`, `has_notes`
//!   and the custom fields): KV has no way to list a secret's keys without
//!   reading it. The values pass through the parser and are dropped at once,
//!   never stored: there is no value in the credential map, in an event, in a
//!   log line or in the backend's state. This is the one place the sync
//!   reads a secret's data, and the reason is the alternative's cost: a
//!   reserved `ferrowarden_keys` metadata key would work without reading
//!   values, but it is one more thing every operator has to write and keep
//!   in step with the data.
//! - [`parse_values_live`] runs per request. It reads one secret's data into
//!   `Zeroizing` strings, with the secret's `custom_metadata` as the same read
//!   returned it, and
//!   the caller picks the one value it needs and drops the rest.
//!
//! Fail closed, per secret: whatever cannot be read as the documented shape
//! leaves the secret out, and the reason is counted ([`reason`]).

use std::collections::BTreeMap;
use std::fmt;

use chrono::{DateTime, Utc};
use serde::de::{self, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::Deserialize;
use sha2::Sha384;
use zeroize::{Zeroize, Zeroizing};

use super::api::{obj, Obj, SecretMetadata};
use crate::error::{FerroError, FerroResult};
use crate::vault::model::{
    approval_field_valid, is_approval_field_name, is_approval_max_field_name, is_next_field_name,
    is_reserved_field_name, is_rotation_field_name, ApprovalCap, CredentialEntry, FieldInfo,
    FieldKind, ItemKind, BINDINGS_FIELD, NEXT_FIELD, ROTATION_FIELD,
};
use crate::vault::rotation::{
    is_rotate_date_field_name, is_rotate_days_field_name, resolve, FieldValue,
};

/// Reason codes for secrets a sync leaves out. Events carry these and counts,
/// never a path.
pub mod reason {
    /// The current version is deleted or destroyed.
    pub const DELETED: &str = "deleted";
    /// No `ferrowarden_uris` in `custom_metadata`, or none that is a URI.
    pub const NO_BINDING: &str = "no_binding";
    /// The metadata is not the documented shape, or `custom_metadata` is
    /// beyond KV's own limits.
    pub const MALFORMED_METADATA: &str = "malformed_metadata";
    /// The data is not the documented shape (too many keys, a repeated key).
    pub const MALFORMED_DATA: &str = "malformed_data";
    /// The token may list the secret but not read it (a policy that is
    /// narrower than the prefix).
    pub const UNREADABLE: &str = "unreadable";
    /// A name Ferrowarden will not use as a credential name.
    pub const INVALID_PATH: &str = "invalid_path";
    /// More secrets than the sync reads (`MAX_SECRETS`): the rest are left
    /// out.
    pub const LIMIT_REACHED: &str = "limit_reached";
    /// A folder nested deeper than the sync lists (`MAX_DEPTH`): everything
    /// under it is left out.
    pub const TOO_DEEP: &str = "too_deep";
}

/// KV's own limits on `custom_metadata`: 64 keys, 128-byte keys, 512-byte
/// values. A secret beyond them is not what the server writes.
const MAX_CUSTOM_KEYS: usize = 64;
const MAX_CUSTOM_KEY_LEN: usize = 128;
const MAX_CUSTOM_VALUE_LEN: usize = 512;
/// Most host bindings one secret may list.
const MAX_URIS: usize = 64;
/// Most keys one secret's data may have.
pub const MAX_DATA_KEYS: usize = 512;
/// The longest credential name, in bytes, and the longest part of it.
const MAX_NAME_LEN: usize = 1024;
const MAX_SEGMENT_LEN: usize = 255;

/// The data key that holds the password: `{{vault:NAME}}` and
/// `{{vault:NAME:password}}`.
pub const KEY_PASSWORD: &str = "password";
pub const KEY_USERNAME: &str = "username";
pub const KEY_TOTP: &str = "totp";
pub const KEY_NOTES: &str = "notes";

/// The `custom_metadata` key that says what kind of secret this is. The one
/// value is [`KIND_SSH_KEY`]: the secret holds an SSH private key for the SSH
/// client (docs/kv-backend.md, "SSH keys"). Without the key a secret is an
/// ordinary credential, whatever its data holds.
pub const KIND_FIELD: &str = "ferrowarden_kind";
pub const KIND_SSH_KEY: &str = "ssh_key";
/// The data keys of an SSH key secret: the private key in OpenSSH format, and
/// optionally its public key (checked against the private one).
pub const KEY_SSH_PRIVATE: &str = "private_key";
pub const KEY_SSH_PUBLIC: &str = "public_key";

/// The key that makes secret ids unguessable: 32 bytes from the operating
/// system's random generator, wiped when dropped, never printed.
///
/// An id is a keyed hash of a name (and, once the metadata is read, of when
/// the secret was made: [`item_id`]), so that someone who reads the event log
/// cannot confirm that `hr/payroll` exists by hashing guesses: paths are
/// low-entropy, and an unkeyed hash of one is a dictionary oracle.
pub struct IdKey(Zeroizing<[u8; 32]>);

/// The file that holds the key, beside the agent key file.
pub const ID_KEY_FILE: &str = "kv_id_key";

impl IdKey {
    /// A fresh key. Ids made with it last as long as the process.
    pub fn random() -> FerroResult<Self> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut bytes[..])
            .map_err(|_| FerroError::Internal("the system has no randomness".to_string()))?;
        Ok(Self(bytes))
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// The key kept beside the agent key file (`kv_id_key`), so that ids stay
    /// the same across restarts. Missing: created, once, with
    /// [`crate::keys::write_atomic`] (an owner-only file, renamed into
    /// place). Unreadable or not 32 bytes: an error naming the file, and the
    /// file is left as it is: replacing it would change every id.
    pub fn load_or_create(keys_file: &std::path::Path) -> FerroResult<Self> {
        let dir = match keys_file.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => std::path::Path::new("."),
        };
        let path = dir.join(ID_KEY_FILE);
        match std::fs::read(&path).map(Zeroizing::new) {
            Ok(bytes) => {
                let key: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
                    FerroError::Config(format!(
                        "{} is not a 32-byte key. Ferrowarden will not replace it, because every id in the vault_sync event would change: restore it, or delete it to start new ids",
                        path.display()
                    ))
                })?;
                Ok(Self::from_bytes(key))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let key = Self::random()?;
                // An unconfirmed save is counted, listed (`kv_keys`) and
                // logged, and has no caller to tell: the key is in use now,
                // and if a power failure takes the file back, the next start
                // makes a new key (new ids, as for a start without a key
                // file).
                // data-inventory: kv-id-key-file
                let _durability =
                    crate::keys::write_atomic(crate::durability::Store::KvKeys, &path, &key.0[..])
                        .map_err(|e| {
                            FerroError::Config(format!(
                                "cannot write {} ({:?})",
                                path.display(),
                                e.kind()
                            ))
                        })?;
                Ok(key)
            }
            Err(e) => Err(FerroError::Config(format!(
                "cannot read {} ({:?})",
                path.display(),
                e.kind()
            ))),
        }
    }

    /// The key for this run: the file beside `keys_file`, or, without an agent
    /// key file, a key for this process alone (ids then change at a restart).
    pub fn for_run(keys_file: Option<&std::path::Path>) -> FerroResult<Self> {
        match keys_file {
            Some(path) => Self::load_or_create(path),
            None => {
                tracing::info!(
                    "No keys_file is set: the ids of excluded KV secrets in vault_sync events change at every restart"
                );
                Self::random()
            }
        }
    }
}

/// The opaque id of a name whose secret could not be told apart from another
/// at that path: `kv_` and 16 hex digits of the HMAC-SHA-384 of the name (the
/// path under the prefix) under the instance key. It is the id of what the
/// sync leaves out before it has read a secret's metadata (a folder, an
/// invalid name, a secret over the limits, metadata it may not read or cannot
/// parse). With a keys file it is the same in every run, so a `vault_sync`
/// event can say *which* names were left out without saying what they are
/// called: a path is a name, and names never go into events. An operator
/// finds the secret behind an id with `GET /v1/admin/vault/excluded`.
pub fn secret_id(key: &IdKey, name: &str) -> String {
    keyed_id(key, &[name.as_bytes()])
}

/// The id of a secret whose metadata was read: the keyed hash of its name
/// **and** the top-level `created_time` of its metadata (the time the secret
/// was made), with a NUL between them (a name never holds one). The id stays
/// the same across the secret's versions; a secret whose metadata was deleted
/// and that was written again at the same path is a new item, with a new id,
/// so nothing given to the old one (a time grant, a session) covers it.
pub fn item_id(key: &IdKey, name: &str, created: &str) -> String {
    keyed_id(key, &[name.as_bytes(), b"\0", created.as_bytes()])
}

fn keyed_id(key: &IdKey, parts: &[&[u8]]) -> String {
    use hmac::{Hmac, KeyInit, Mac};
    let mut mac = <Hmac<Sha384> as KeyInit>::new_from_slice(&key.0[..])
        .expect("HMAC takes a key of any length");
    for part in parts {
        mac.update(part);
    }
    let digest = mac.finalize().into_bytes();
    let hex: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
    format!("kv_{hex}")
}

/// Is `segment` usable as one part of a credential name: not empty, not `.`
/// or `..`, no control character and no `/`, at most 255 bytes?
pub fn valid_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment.len() <= MAX_SEGMENT_LEN
        && segment != "."
        && segment != ".."
        && !segment.contains('/')
        && !segment.chars().any(char::is_control)
}

/// Is `name` (a path under the prefix, without a trailing `/`) usable as a
/// credential name?
pub fn valid_name(name: &str) -> bool {
    name.len() <= MAX_NAME_LEN && name.split('/').all(valid_segment)
}

// ── custom_metadata ───────────────────────────────────────────────────────────

/// Ferrowarden's settings of one secret, from its `custom_metadata`.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Reserved {
    /// `ferrowarden_uris`, split at white space.
    pub uris: Vec<String>,
    /// A `ferrowarden_approval` key is there (whatever it says: fail closed).
    pub approval_required: bool,
    /// ... and its value is not `required`.
    pub approval_invalid: bool,
    /// `ferrowarden_approval_max_minutes`: the longest grant for the secret.
    pub approval_cap: ApprovalCap,
    /// `ferrowarden_windows`: when the secret may be used. A value that does
    /// not parse, or a second spelling of the key, is
    /// [`crate::windows::ItemWindows::Invalid`] (fail closed).
    pub windows: crate::windows::ItemWindows,
    /// `ferrowarden_redact`: extra output redaction rules (a JSON object). A
    /// value that cannot be used, or a second spelling of the key, is
    /// [`crate::redact::ItemRedact::Invalid`] (fail closed).
    pub redact: crate::redact::ItemRedact,
    /// `ferrowarden_kind = ssh_key`: an SSH key, kept for the SSH client and
    /// never a placeholder. It needs no host binding.
    pub ssh_key: bool,
    pub rotate_days: FieldValue,
    pub rotate_date: FieldValue,
}

/// Read the reserved keys. `Err` when `custom_metadata` is beyond KV's limits.
///
/// - `ferrowarden_uris` is matched by its exact name: without it the secret is
///   not offered, so a misspelling can only make it unavailable.
/// - `ferrowarden_kind` is matched trimmed and in any letter case too, and
///   its only value is `ssh_key`.
/// - The approval and reminder keys are matched trimmed and in any letter
///   case, like the Vaultwarden fields, so a mistyped capital cannot silently
///   drop the approval requirement. A key that is there twice (in two
///   spellings) is [`FieldValue::Invalid`] for a reminder.
pub fn read_custom_metadata(
    custom: Option<&BTreeMap<String, String>>,
) -> Result<Reserved, &'static str> {
    let mut out = Reserved::default();
    let Some(custom) = custom else {
        return Ok(out);
    };
    if custom.len() > MAX_CUSTOM_KEYS {
        return Err(reason::MALFORMED_METADATA);
    }
    for (key, value) in custom {
        if key.len() > MAX_CUSTOM_KEY_LEN || value.len() > MAX_CUSTOM_VALUE_LEN {
            return Err(reason::MALFORMED_METADATA);
        }
        if key == BINDINGS_FIELD {
            out.uris = value
                .split_ascii_whitespace()
                .take(MAX_URIS)
                .map(str::to_string)
                .collect();
        } else if is_approval_field_name(key) {
            out.approval_required = true;
            if !approval_field_valid(value) {
                out.approval_invalid = true;
            }
        } else if is_approval_max_field_name(key) {
            out.approval_cap = out.approval_cap.again(value);
        } else if crate::windows::is_windows_field_name(key) {
            out.windows = out.windows.again(value);
        } else if crate::redact::is_redact_field_name(key) {
            out.redact = std::mem::take(&mut out.redact).again(value);
        } else if key.trim().eq_ignore_ascii_case(KIND_FIELD) {
            // The one kind there is. Any other value is not understood, and a
            // secret that says what it is must not be offered as something
            // else, so it is left out like any other malformed metadata.
            if !value.trim().eq_ignore_ascii_case(KIND_SSH_KEY) {
                return Err(reason::MALFORMED_METADATA);
            }
            out.ssh_key = true;
        } else if is_rotate_days_field_name(key) {
            out.rotate_days = reminder(&out.rotate_days, value);
        } else if is_rotate_date_field_name(key) {
            out.rotate_date = reminder(&out.rotate_date, value);
        }
    }
    Ok(out)
}

fn reminder(current: &FieldValue, value: &str) -> FieldValue {
    match current {
        FieldValue::Absent => FieldValue::Text(value.to_string()),
        _ => FieldValue::Invalid,
    }
}

// ── The current version ───────────────────────────────────────────────────────

/// What a secret's current version is.
#[derive(Debug, PartialEq, Eq)]
pub enum Version {
    /// The metadata has no current version yet (written, never given data).
    None,
    /// Deleted (its deletion time has come) or destroyed.
    Gone,
    /// Readable, created at this time.
    Live { created: DateTime<Utc> },
}

/// The state of the current version at `now`. `Err`: the metadata does not
/// say (the current version is not among the versions, or a time that is not
/// RFC 3339).
pub fn version_of(meta: &SecretMetadata, now: DateTime<Utc>) -> Result<Version, &'static str> {
    if meta.current_version == 0 {
        return Ok(Version::None);
    }
    let v = meta.current().ok_or(reason::MALFORMED_METADATA)?;
    if v.destroyed {
        return Ok(Version::Gone);
    }
    // A deletion time in the future is `delete_version_after`: the version is
    // readable until then.
    if !v.deletion_time.is_empty() {
        let at = DateTime::parse_from_rfc3339(&v.deletion_time)
            .map_err(|_| reason::MALFORMED_METADATA)?;
        if at.with_timezone(&Utc) <= now {
            return Ok(Version::Gone);
        }
    }
    let created = DateTime::parse_from_rfc3339(&v.created_time)
        .map_err(|_| reason::MALFORMED_METADATA)?
        .with_timezone(&Utc);
    Ok(Version::Live { created })
}

// ── The data's keys ───────────────────────────────────────────────────────────

/// What one key of a secret's data holds, without the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    /// A string. `empty`: no characters; `blank`: only white space.
    Text { empty: bool, blank: bool },
    /// A number, a boolean, a list, an object or null: not offered.
    Other,
}

/// A value of the data, with the text kept (wiped on drop).
pub enum Value {
    Text(Zeroizing<String>),
    Other,
}

impl Value {
    pub fn shape(&self) -> Shape {
        match self {
            Value::Text(t) => Shape::Text {
                empty: t.is_empty(),
                blank: t.trim().is_empty(),
            },
            Value::Other => Shape::Other,
        }
    }
}

/// Drain a sequence or a map without keeping anything.
fn skip_seq<'de, A: SeqAccess<'de>>(mut seq: A) -> Result<(), A::Error> {
    while seq.next_element::<IgnoredAny>()?.is_some() {}
    Ok(())
}

fn skip_map<'de, A: MapAccess<'de>>(mut map: A) -> Result<(), A::Error> {
    while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
    Ok(())
}

struct ShapeVisitor;

impl<'de> Visitor<'de> for ShapeVisitor {
    type Value = Shape;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<Shape, E> {
        Ok(Shape::Text {
            empty: v.is_empty(),
            blank: v.trim().is_empty(),
        })
    }
    fn visit_string<E: de::Error>(self, mut v: String) -> Result<Shape, E> {
        let shape = self.visit_str::<E>(&v);
        v.zeroize();
        shape
    }
    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Shape, E> {
        Ok(Shape::Other)
    }
    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Shape, E> {
        Ok(Shape::Other)
    }
    fn visit_u64<E: de::Error>(self, _: u64) -> Result<Shape, E> {
        Ok(Shape::Other)
    }
    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Shape, E> {
        Ok(Shape::Other)
    }
    fn visit_unit<E: de::Error>(self) -> Result<Shape, E> {
        Ok(Shape::Other)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Shape, A::Error> {
        skip_seq(seq)?;
        Ok(Shape::Other)
    }
    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Shape, A::Error> {
        skip_map(map)?;
        Ok(Shape::Other)
    }
}

impl<'de> Deserialize<'de> for Shape {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(ShapeVisitor)
    }
}

struct ValueVisitor;

impl<'de> Visitor<'de> for ValueVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<Value, E> {
        Ok(Value::Text(Zeroizing::new(v.to_string())))
    }
    fn visit_string<E: de::Error>(self, v: String) -> Result<Value, E> {
        Ok(Value::Text(Zeroizing::new(v)))
    }
    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Value, E> {
        Ok(Value::Other)
    }
    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Value, E> {
        Ok(Value::Other)
    }
    fn visit_u64<E: de::Error>(self, _: u64) -> Result<Value, E> {
        Ok(Value::Other)
    }
    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Value, E> {
        Ok(Value::Other)
    }
    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Other)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Value, A::Error> {
        skip_seq(seq)?;
        Ok(Value::Other)
    }
    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Value, A::Error> {
        skip_map(map)?;
        Ok(Value::Other)
    }
}

impl<'de> Deserialize<'de> for Value {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(ValueVisitor)
    }
}

/// The data map: at most [`MAX_DATA_KEYS`] keys, none repeated.
struct Keyed<V>(BTreeMap<String, V>);

impl<'de, V: Deserialize<'de>> Deserialize<'de> for Keyed<V> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct MapVisitor<V>(std::marker::PhantomData<V>);

        impl<'de, V: Deserialize<'de>> Visitor<'de> for MapVisitor<V> {
            type Value = Keyed<V>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Keyed<V>, A::Error> {
                let mut out = BTreeMap::new();
                while let Some(key) = map.next_key::<String>()? {
                    if out.len() >= MAX_DATA_KEYS {
                        return Err(de::Error::custom("too many keys"));
                    }
                    let value = map.next_value::<V>()?;
                    if out.insert(key, value).is_some() {
                        return Err(de::Error::custom("a repeated key"));
                    }
                }
                Ok(Keyed(out))
            }
        }
        d.deserialize_map(MapVisitor(std::marker::PhantomData))
    }
}

/// `GET :mount/data/:path`: `{"data": {"data": {...}, "metadata": {...}}}`.
#[derive(Deserialize)]
#[serde(bound(deserialize = "M: Deserialize<'de>"))]
struct DataEnvelope<M> {
    #[serde(deserialize_with = "obj")]
    data: DataInner<M>,
}

/// The `metadata` of a data answer, as far as the live check and a write's
/// check-and-set need it.
#[derive(Deserialize)]
struct LiveMeta {
    #[serde(default)]
    custom_metadata: Option<BTreeMap<String, String>>,
    /// The version the answer is about.
    #[serde(default)]
    version: Option<u64>,
    /// When that version was written.
    #[serde(default)]
    created_time: Option<String>,
}

fn live_meta<'de, D: Deserializer<'de>>(d: D) -> Result<Option<LiveMeta>, D::Error> {
    Option::<Obj<LiveMeta>>::deserialize(d).map(|o| o.map(|o| o.0))
}

#[derive(Deserialize)]
#[serde(bound(deserialize = "M: Deserialize<'de>"))]
struct DataInner<M> {
    /// `null` for a version that was deleted; the member itself is required.
    #[serde(deserialize_with = "nullable")]
    data: Option<M>,
    /// Absent from an answer that does not carry it.
    #[serde(default, deserialize_with = "live_meta")]
    metadata: Option<LiveMeta>,
}

fn nullable<'de, D, M>(d: D) -> Result<Option<M>, D::Error>
where
    D: Deserializer<'de>,
    M: Deserialize<'de>,
{
    Option::<M>::deserialize(d)
}

/// Why a secret's data could not be read as a map of keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataError {
    /// Not the documented shape.
    Malformed,
    /// The answer has no data: the version is deleted.
    NoData,
}

/// The data, and the `custom_metadata` the answer carried: `None` when it
/// had no `metadata` at all, an empty map when its `custom_metadata` was null.
#[cfg(test)]
type Parsed<V> = (BTreeMap<String, V>, Option<BTreeMap<String, String>>);

/// The data (as the map type `M`) and the `metadata` member of an answer.
fn parse_envelope<M>(body: &[u8]) -> Result<(M, Option<LiveMeta>), DataError>
where
    M: for<'de> Deserialize<'de>,
{
    let envelope: DataEnvelope<M> = serde_json::from_slice::<Obj<DataEnvelope<M>>>(body)
        .map(|o| o.0)
        .map_err(|_| DataError::Malformed)?;
    let data = envelope.data.data.ok_or(DataError::NoData)?;
    Ok((data, envelope.data.metadata))
}

#[cfg(test)]
fn parse_data<V>(body: &[u8]) -> Result<Parsed<V>, DataError>
where
    V: for<'de> Deserialize<'de>,
{
    let (data, meta) = parse_envelope::<Keyed<V>>(body)?;
    let live = meta.map(|m| m.custom_metadata.unwrap_or_default());
    Ok((data.0, live))
}

/// The keys of a secret's data and what each holds, **without keeping any
/// value** (see the module documentation).
#[cfg(test)]
pub fn parse_shape(body: &[u8]) -> Result<BTreeMap<String, Shape>, DataError> {
    parse_data::<Shape>(body).map(|(data, _)| data)
}

/// What [`parse_probe`] found.
pub struct Probed {
    pub shape: BTreeMap<String, Shape>,
    /// The rotation record's text, when its key is there and holds text.
    pub record: Option<String>,
}

/// The keys of a secret's data and what each holds, without keeping any value
/// (see the module documentation), and the text of the rotation record (`ferrowarden_rotation`) when there is
/// one: it holds an id and a version number and no secret, and it is what
/// lets a sync say which rotation is pending. No other value is kept.
pub fn parse_probe(body: &[u8]) -> Result<Probed, DataError> {
    parse_envelope::<Probed>(body).map(|(probed, _)| probed)
}

impl<'de> Deserialize<'de> for Probed {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct ProbeVisitor;

        impl<'de> Visitor<'de> for ProbeVisitor {
            type Value = Probed;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Probed, A::Error> {
                let mut shape = BTreeMap::new();
                let mut record = None;
                while let Some(key) = map.next_key::<String>()? {
                    if shape.len() >= MAX_DATA_KEYS {
                        return Err(de::Error::custom("too many keys"));
                    }
                    let value = if key == ROTATION_FIELD {
                        match map.next_value::<Value>()? {
                            Value::Text(text) => {
                                let shape = Shape::Text {
                                    empty: text.is_empty(),
                                    blank: text.trim().is_empty(),
                                };
                                record = Some(text.as_str().to_string());
                                shape
                            }
                            Value::Other => Shape::Other,
                        }
                    } else {
                        map.next_value::<Shape>()?
                    };
                    if shape.insert(key, value).is_some() {
                        return Err(de::Error::custom("a repeated key"));
                    }
                }
                Ok(Probed { shape, record })
            }
        }
        d.deserialize_map(ProbeVisitor)
    }
}

/// The keys and the values of a secret's data, the text in `Zeroizing`
/// strings. For one request: the caller takes what it needs and drops it.
#[cfg(test)]
pub fn parse_values(body: &[u8]) -> Result<BTreeMap<String, Value>, DataError> {
    parse_data::<Value>(body).map(|(data, _)| data)
}

/// What the `metadata` member of a data answer says about the version read.
pub struct LiveSeen {
    /// The secret's live settings (an empty map when `custom_metadata` was
    /// null).
    pub custom: BTreeMap<String, String>,
    /// The version number and when it was written, when the answer gives
    /// both: what tells that this is the version the sync saw.
    pub stamp: Option<(u64, String)>,
}

/// The keys and the values of a secret's data, the text in `Zeroizing`
/// strings, with what the answer's `metadata` says (the secret's live
/// settings, the version), when the answer carries it. For one request: the
/// caller takes what it needs and drops the rest.
pub fn parse_values_live(
    body: &[u8],
) -> Result<(BTreeMap<String, Value>, Option<LiveSeen>), DataError> {
    let (data, meta) = parse_envelope::<Keyed<Value>>(body)?;
    let seen = meta.map(|m| LiveSeen {
        custom: m.custom_metadata.unwrap_or_default(),
        stamp: match (m.version, m.created_time) {
            (Some(v), Some(t)) if !t.is_empty() => Some((v, t)),
            _ => None,
        },
    });
    Ok((data.0, seen))
}

/// One value of a secret's data, kept as it came so that it can be written
/// back unchanged: text in a wiped string, anything else (a number, a list,
/// an object, `null`) as JSON.
pub enum Held {
    Text(Zeroizing<String>),
    Json(serde_json::Value),
}

impl Held {
    pub fn shape(&self) -> Shape {
        match self {
            Held::Text(t) => Shape::Text {
                empty: t.is_empty(),
                blank: t.trim().is_empty(),
            },
            Held::Json(_) => Shape::Other,
        }
    }

    pub fn text(&self) -> Option<&str> {
        match self {
            Held::Text(t) => Some(t.as_str()),
            Held::Json(_) => None,
        }
    }

    /// The same value? Text against text, JSON against JSON.
    pub fn same_as(&self, other: &Held) -> bool {
        match (self, other) {
            (Held::Text(a), Held::Text(b)) => a.as_str() == b.as_str(),
            (Held::Json(a), Held::Json(b)) => a == b,
            _ => false,
        }
    }
}

impl serde::Serialize for Held {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Held::Text(t) => s.serialize_str(t),
            Held::Json(v) => v.serialize(s),
        }
    }
}

struct HeldVisitor;

impl<'de> Visitor<'de> for HeldVisitor {
    type Value = Held;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<Held, E> {
        Ok(Held::Text(Zeroizing::new(v.to_string())))
    }
    fn visit_string<E: de::Error>(self, v: String) -> Result<Held, E> {
        Ok(Held::Text(Zeroizing::new(v)))
    }
    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Held, E> {
        Ok(Held::Json(serde_json::Value::Bool(v)))
    }
    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Held, E> {
        Ok(Held::Json(v.into()))
    }
    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Held, E> {
        Ok(Held::Json(v.into()))
    }
    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Held, E> {
        Ok(Held::Json(serde_json::Number::from_f64(v).map_or(
            serde_json::Value::Null,
            serde_json::Value::Number,
        )))
    }
    fn visit_unit<E: de::Error>(self) -> Result<Held, E> {
        Ok(Held::Json(serde_json::Value::Null))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Held, A::Error> {
        serde_json::Value::deserialize(de::value::SeqAccessDeserializer::new(seq)).map(Held::Json)
    }
    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Held, A::Error> {
        serde_json::Value::deserialize(de::value::MapAccessDeserializer::new(map)).map(Held::Json)
    }
}

impl<'de> Deserialize<'de> for Held {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(HeldVisitor)
    }
}

/// A secret's data as one version holds it, for a write that goes back on it.
pub struct Snapshot {
    pub data: BTreeMap<String, Held>,
    /// The version these values are: the `options.cas` of the write that
    /// goes back on them. `None`: the answer did not say.
    pub version: Option<u64>,
}

/// The data of one version, with the version number the answer gives it.
pub fn parse_snapshot(body: &[u8]) -> Result<Snapshot, DataError> {
    let (data, meta) = parse_envelope::<Keyed<Held>>(body)?;
    Ok(Snapshot {
        data: data.0,
        version: meta.and_then(|m| m.version),
    })
}

/// The content of the `ferrowarden_rotation` key (JSON text): which rotation
/// this is, and the version of the secret the start wrote. Nothing in it is a
/// secret. A commit reads that version to see whether a person changed the
/// password or replaced the pending value since.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RotationRecord {
    /// Random, 16 bytes in base64url without padding.
    pub id: String,
    /// The version the start wrote (the one that has `ferrowarden_next`).
    pub version: u64,
}

impl RotationRecord {
    /// A record with a fresh random id. `None` when the system has no
    /// randomness.
    pub fn new(version: u64) -> Option<Self> {
        use base64::Engine;
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).ok()?;
        Some(Self {
            id: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes),
            version,
        })
    }

    /// A record of strings and numbers serializes; if it ever did not, the
    /// write is refused rather than storing an empty record.
    pub fn to_text(&self) -> Option<String> {
        serde_json::to_string(self).ok()
    }

    /// Read a record strictly: a JSON object with exactly these two members,
    /// no repeated or unknown member, a non-empty id, a version of 1 or more.
    pub fn parse(text: &str) -> Option<Self> {
        let r: Self = crate::api::strict_json::parse_request(text.as_bytes()).ok()?;
        (!r.id.is_empty() && r.id.len() <= 64 && r.version >= 1).then_some(r)
    }
}

// ── The mapping table ─────────────────────────────────────────────────────────

/// Which keys of a secret's data are its built-in values and its fields.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Mapping {
    /// The key that holds the password, when there is one.
    pub password: Option<String>,
    pub username: bool,
    pub totp: bool,
    pub notes: bool,
    /// The other keys that hold text, by name.
    pub fields: Vec<String>,
    /// A rotation is pending: the data has a `ferrowarden_next` key (in any
    /// letter case).
    pub has_next: bool,
    /// The id of the pending rotation, when the data has one pending value
    /// and one readable record ([`RotationRecord`]). Filled in by the caller
    /// that read the record ([`parse_probe`]), not by [`resolve_mapping`].
    pub rotation_id: Option<String>,
}

/// A key that holds text with something in it.
fn is_text(shape: Option<&Shape>) -> bool {
    matches!(shape, Some(Shape::Text { blank: false, .. }))
}

/// Apply the mapping table to the shape of a secret's data:
///
/// | Placeholder | Data key |
/// |---|---|
/// | `{{vault:NAME}}`, `:password` | `password`, or the only key |
/// | `:username`, `:totp`, `:notes` | `username`, `totp`, `notes` |
/// | `:field:KEY` | any other key that holds text |
///
/// "The only key" counts the keys that are not Ferrowarden's own, and does not
/// apply when the one key is `username`, `totp` or `notes`: a secret that
/// holds only a user name has no password, it is not a password named
/// `username`. A value that is only white space counts as none (like the
/// Vaultwarden backend, and for a field too: a value too short to scrub
/// would be no use to anyone); so does a value that is not text.
pub fn resolve_mapping(shape: &BTreeMap<String, Shape>) -> Mapping {
    let builtin = |key: &str| matches!(key, KEY_PASSWORD | KEY_USERNAME | KEY_TOTP | KEY_NOTES);
    let password = if shape.contains_key(KEY_PASSWORD) {
        is_text(shape.get(KEY_PASSWORD)).then(|| KEY_PASSWORD.to_string())
    } else {
        let mut own = shape.iter().filter(|(k, _)| !is_reserved_field_name(k));
        match (own.next(), own.next()) {
            (Some((key, s)), None) if !builtin(key) && is_text(Some(s)) => Some(key.clone()),
            _ => None,
        }
    };
    Mapping {
        password,
        username: is_text(shape.get(KEY_USERNAME)),
        totp: is_text(shape.get(KEY_TOTP)),
        notes: is_text(shape.get(KEY_NOTES)),
        fields: shape
            .iter()
            .filter(|(k, s)| {
                !builtin(k) && !is_reserved_field_name(k) && is_text(Some(s)) && !k.is_empty()
            })
            .map(|(k, _)| k.clone())
            .collect(),
        has_next: shape.keys().any(|k| is_next_field_name(k)),
        rotation_id: None,
    }
}

/// The mapping of a [`Probed`] answer: the table of [`resolve_mapping`], and
/// the rotation's id when there is exactly one pending value and a record that
/// reads (`ferrowarden_next` and `ferrowarden_rotation`, in these spellings
/// only: anything else is a state a person has to fix, and has no id).
pub fn mapping_of_probe(probed: &Probed) -> Mapping {
    let mut mapping = resolve_mapping(&probed.shape);
    let one = |is: fn(&str) -> bool| probed.shape.keys().filter(|k| is(k)).count() == 1;
    let clean = one(is_next_field_name)
        && one(is_rotation_field_name)
        && probed.shape.contains_key(NEXT_FIELD)
        && matches!(
            probed.shape.get(NEXT_FIELD),
            Some(Shape::Text { blank: false, .. })
        );
    if clean {
        mapping.rotation_id = probed
            .record
            .as_deref()
            .and_then(RotationRecord::parse)
            .map(|r| r.id);
    }
    mapping
}

/// The credential of a secret that is readable, bound to hosts and mapped.
/// `created` is when its current version was written: the "last change" a
/// `ferrowarden_rotate_days` counts from.
pub fn build_entry(
    id: &str,
    reserved: &Reserved,
    mapping: &Mapping,
    created: DateTime<Utc>,
) -> CredentialEntry {
    let (due, rotation_field_invalid) = resolve(
        &reserved.rotate_days,
        &reserved.rotate_date,
        Some(created.date_naive()),
    );
    CredentialEntry {
        id: id.to_string(),
        kind: if reserved.ssh_key {
            ItemKind::SshKey
        } else {
            ItemKind::Login
        },
        uris: reserved.uris.clone(),
        has_username: mapping.username,
        has_password: mapping.password.is_some(),
        has_totp: mapping.totp,
        has_notes: mapping.notes,
        card: Default::default(),
        // Every field is a secret to scrub: `Hidden`.
        fields: mapping
            .fields
            .iter()
            .map(|name| FieldInfo {
                name: name.clone(),
                kind: FieldKind::Hidden,
            })
            .collect(),
        reprompt: false,
        approval_required: reserved.approval_required,
        approval_field_invalid: reserved.approval_invalid,
        approval_cap: reserved.approval_cap,
        windows: reserved.windows,
        redact: reserved.redact.clone(),
        has_next: mapping.has_next,
        rotation_id: mapping.rotation_id.clone(),
        // A person replacing the pending value is found by a commit (it
        // reads the version the start wrote), not by a sync.
        next_replaced: false,
        collection_ids: Vec::new(),
        due,
        rotation_field_invalid,
        revision_date: Some(created),
    }
}

#[cfg(test)]
mod tests;
