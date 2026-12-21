//! Creating and rotating credentials on the KV backend: the only writes this
//! backend makes, and only under `vault.kv.managed_prefix`
//! (docs/kv-backend.md, "Creating and rotating").
//!
//! **Nothing is ever written over someone else's change.** Every write to a
//! secret's data carries `options.cas`: the version the write is based on
//! (`0` for a secret that must not exist yet). The server refuses it when the
//! secret's current version is another, and that is [`FerroError::VaultConflict`]
//! (never retried, never overwritten). Metadata cannot be written with
//! check-and-set, so the only metadata write is the second step of a create,
//! a merge patch that sets Ferrowarden's keys and keeps any other. Nothing
//! here deletes anything: a delete could take versions another writer added.
//!
//! **A create** writes the data first (`cas = 0`, so a path that exists is
//! never touched), then the metadata that binds the secret to its hosts
//! (`ferrowarden_uris`, the approval flag, who created it). Until the second
//! step has landed the secret has no binding, and a sync leaves it out
//! (`no_binding`): it is never offered half made. If the second step fails
//! the data stays where it is, unbound, and the answer is
//! [`FerroError::CredentialCreateUnfinished`]: a person binds or removes it
//! (the same answer when the outcome of the data write is not known, since
//! the listing cannot show an unbound secret). The other order would write
//! custom metadata onto a secret that already exists before its existence had
//! been checked.
//!
//! **A rotation** is two phases like on Vaultwarden (rotate.rs). The pending
//! value is the data key `ferrowarden_next` and the record is the key
//! `ferrowarden_rotation` (JSON: a random id and the **version** the start
//! wrote). A commit reads that version again: if the password in it is not the
//! current one a person changed the password, and if the pending value in it
//! is not the current one a person replaced it. The old password is not lost:
//! it stays in the secret's version history (KV keeps the last versions, 10 by
//! default), as does a pending value that was aborted.
//!
//! The values pass through [`Zeroizing`] buffers, the request body is built
//! in one function and dropped at the end of it, and nothing here logs a
//! value, a body or a name: a warning carries a fixed text and a category.

use std::collections::BTreeMap;

use serde::Serialize;
use zeroize::Zeroizing;

use super::api::ApiError;
use super::map::{self, Held, RotationRecord, Snapshot};
use super::{Fail, Inner, State};
use crate::error::{FerroError, FerroResult};
use crate::vault::model::{
    is_next_field_name, is_rotation_field_name, NewLogin, APPROVAL_FIELD, BINDINGS_FIELD,
    COLLECTION_CHANGED, CREATED_BY_FIELD, NEXT_FIELD, ROTATION_FIELD,
};

/// KV's limit on a `custom_metadata` value, in bytes.
const MAX_METADATA_VALUE: usize = 512;

/// The `options` of a write.
#[derive(Serialize)]
struct Options {
    cas: u64,
}

/// The body of a data write.
#[derive(Serialize)]
struct DataBody<'a, D: Serialize> {
    options: Options,
    data: &'a D,
}

/// What a created secret holds: the password, and the user name when there is
/// one. Nothing else is data.
#[derive(Serialize)]
struct NewData<'a> {
    password: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    username: Option<&'a str>,
}

/// The body of a metadata write.
#[derive(Serialize)]
struct MetadataBody {
    custom_metadata: BTreeMap<&'static str, String>,
}

/// A body in a buffer that is wiped when dropped. The buffer is made as big as
/// it can get, so that it is not moved (and a copy left behind) while it
/// grows.
fn body_of<T: Serialize>(value: &T, room: usize) -> FerroResult<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::with_capacity(room));
    serde_json::to_writer(&mut *out, value).map_err(|_| FerroError::VaultWriteFailed)?;
    Ok(out)
}

/// What a failed write is to the caller, saying exactly what is known: a
/// cas mismatch is a change someone else made; a refusal changed nothing; a
/// timeout, a server error or an answer that cannot be read may have been
/// applied.
fn write_fail(f: Fail) -> FerroError {
    match f {
        Fail::Locked => FerroError::VaultLocked,
        Fail::Api(e) => {
            tracing::warn!(reason = ?e, "Writing to the KV store failed");
            match e {
                ApiError::Conflict => FerroError::VaultConflict,
                ApiError::Forbidden | ApiError::Rejected | ApiError::NotFound => {
                    FerroError::VaultWriteFailed
                }
                ApiError::RateLimited | ApiError::Unavailable | ApiError::BadResponse => {
                    FerroError::VaultWriteUnknown
                }
            }
        }
    }
}

/// The text of a secret's pending-rotation key, in a form that cannot be
/// mistaken for another.
fn text_of(held: &Held) -> Option<&str> {
    held.text()
}

impl Inner {
    /// The credential name a secret created as `name` has: its path below
    /// `vault.kv.prefix`. Refuses a name that cannot be a path, and a binding
    /// that cannot be stored, before anything is asked or written.
    pub(super) fn credential_name(&self, name: &str, uris: &[String]) -> FerroResult<String> {
        let Some(rel) = self.managed_rel() else {
            return Err(FerroError::CredentialCreateDisabled);
        };
        let full = format!("{rel}{name}");
        if name.is_empty() || !map::valid_name(&full) {
            return Err(FerroError::InvalidRequest(
                "`name` cannot be used as the path of a KV secret: no empty part, no `.` or `..`, \
                 no control character, at most 255 bytes a part and 1024 in all"
                    .to_string(),
            ));
        }
        if uris.iter().any(|u| u.chars().any(char::is_whitespace)) {
            return Err(FerroError::InvalidRequest(
                "a URI may not contain white space on the KV backend (they are stored in one \
                 space-separated value)"
                    .to_string(),
            ));
        }
        if uris.join(" ").len() > MAX_METADATA_VALUE {
            return Err(FerroError::InvalidRequest(format!(
                "the URIs are too long for the KV backend: together at most {MAX_METADATA_VALUE} \
                 bytes (the limit of one custom metadata value)"
            )));
        }
        Ok(full)
    }

    /// The managed prefix and the unlocked state, or why a write is not
    /// possible: locked, or creating and rotating are off.
    async fn writable(&self) -> FerroResult<()> {
        if matches!(&*self.state.read().await, State::Locked) {
            return Err(FerroError::VaultLocked);
        }
        if self.managed_prefix.is_empty() {
            return Err(FerroError::CredentialCreateDisabled);
        }
        Ok(())
    }

    /// The path of the secret with this id, which must be under the managed
    /// prefix (nothing outside it is ever written), and the secret as it is
    /// now with the check-and-set of the write that goes back on it. The
    /// secret must still be the one the sync gave this id: one deleted and
    /// made again at the path since is another item, and is not touched
    /// (`VaultItemGone`: the item the rotation is about no longer exists). Its metadata is read after its data, so a secret
    /// made again before the data was read shows a new `created_time`.
    async fn managed_snapshot(
        &self,
        id: &str,
        label: &str,
    ) -> FerroResult<(String, Snapshot, u64)> {
        self.writable().await?;
        let known = match &*self.state.read().await {
            State::Locked => return Err(FerroError::VaultLocked),
            State::Unlocked(u) => u.paths.get(id).cloned(),
        }
        .ok_or_else(|| FerroError::CredentialNotFound(label.to_string()))?;
        if !self.is_managed(&known.name) {
            return Err(FerroError::CredentialNotManaged(label.to_string()));
        }
        let path = format!("{}{}", self.prefix, known.name);
        let (snap, version) = self.snapshot(&path).await?;
        let mount = self.mount.as_str();
        let at = path.as_str();
        let meta = self
            .authed(|t| async move { self.api.metadata(&t, mount, at).await })
            .await
            .map_err(read_fail)?;
        if meta.created_time != known.created {
            tracing::warn!(
                reason = "secret_made_again",
                "A KV secret was deleted and made again at its path since the last sync: it is another item, and nothing is written"
            );
            return Err(FerroError::VaultItemGone);
        }
        Ok((path, snap, version))
    }

    /// One write of data: `data` goes in as the new version if the secret is
    /// at version `cas` now. Returns the version written.
    async fn put_data<D: Serialize>(
        &self,
        path: &str,
        cas: u64,
        data: &D,
        room: usize,
    ) -> FerroResult<u64> {
        let body = body_of(
            &DataBody {
                options: Options { cas },
                data,
            },
            room,
        )?;
        let mount = self.mount.as_str();
        let body = body.as_slice();
        self.authed(|t| async move { self.api.write_data(&t, mount, path, body).await })
            .await
            .map_err(write_fail)
    }

    /// The secret as it is now, in full, with the version that is the
    /// check-and-set of the write that goes back on it.
    async fn snapshot(&self, path: &str) -> FerroResult<(Snapshot, u64)> {
        let mount = self.mount.as_str();
        let body = self
            .authed(|t| async move { self.api.data(&t, mount, path).await })
            .await
            .map_err(read_fail)?;
        let snap = parse_snapshot(&body)?;
        drop(body);
        let (snap, version) = match snap.version {
            Some(v) => (snap, v),
            // An answer without its metadata: the version is read first, and
            // then the data **of that version**, so that the data and the
            // check-and-set are of the same version whatever is written
            // meanwhile (a newer write makes the check-and-set refuse).
            None => {
                let version = self
                    .authed(|t| async move { self.api.metadata(&t, mount, path).await })
                    .await
                    .map_err(read_fail)?
                    .current_version;
                if version == 0 {
                    return Err(FerroError::VaultItemGone);
                }
                let at = self
                    .authed(
                        |t| async move { self.api.data_version(&t, mount, path, version).await },
                    )
                    .await
                    .map_err(read_fail)?;
                (parse_snapshot(&at)?, version)
            }
        };
        if version == 0 {
            return Err(FerroError::VaultItemGone);
        }
        Ok((snap, version))
    }

    /// One older version of the secret, or `None` when it is deleted or
    /// destroyed.
    async fn old_version(&self, path: &str, version: u64) -> FerroResult<Option<Snapshot>> {
        let mount = self.mount.as_str();
        match self
            .authed(|t| async move { self.api.data_version(&t, mount, path, version).await })
            .await
        {
            Ok(body) => match map::parse_snapshot(&body) {
                Ok(snap) => Ok(Some(snap)),
                Err(map::DataError::NoData) => Ok(None),
                Err(map::DataError::Malformed) => Err(FerroError::VaultConflict),
            },
            Err(Fail::Api(ApiError::NotFound)) => Ok(None),
            Err(e) => Err(read_fail(e)),
        }
    }

    // ── Create ────────────────────────────────────────────────────────────────

    pub(super) async fn create(&self, new: NewLogin) -> FerroResult<Option<String>> {
        self.writable().await?;
        if new.collection_id != self.managed_prefix {
            return Err(FerroError::InvalidRequest(COLLECTION_CHANGED.to_string()));
        }
        let rel = self.credential_name(&new.name, &new.uris)?;
        let path = format!("{}{rel}", self.prefix);
        let path = path.as_str();
        let mount = self.mount.as_str();

        // 1. The data, for a path that does not exist: `cas = 0`.
        let room = 6 * (new.password.len() + new.username.as_deref().map_or(0, str::len)) + 256;
        self.put_data(
            path,
            0,
            &NewData {
                password: new.password.as_str(),
                username: new.username.as_deref(),
            },
            room,
        )
        .await
        .map_err(|e| match e {
            // The path was taken (or was, once: a deleted secret keeps its
            // metadata): nothing was written, and the name is not free.
            FerroError::VaultConflict => FerroError::CredentialExists(rel.clone()),
            // The outcome is not known: the secret may exist, unbound, and
            // the listing cannot show an unbound secret. Only a person can
            // tell.
            FerroError::VaultWriteUnknown => {
                tracing::warn!(
                    reason = "data_write_unknown",
                    "A new KV secret may exist without a binding (not offered to any agent)"
                );
                FerroError::CredentialCreateUnfinished(rel.clone())
            }
            other => other,
        })?;

        // 2. The binding and the settings. Until this lands the secret is not
        // offered. It is merged into the custom metadata (`PATCH`): whatever
        // else an operator put there meanwhile is kept.
        let mut custom = BTreeMap::new();
        custom.insert(BINDINGS_FIELD, new.uris.join(" "));
        if new.approval_required {
            custom.insert(APPROVAL_FIELD, "required".to_string());
        }
        let mut by = new.created_by.clone();
        if by.len() > MAX_METADATA_VALUE {
            let mut end = MAX_METADATA_VALUE;
            while !by.is_char_boundary(end) {
                end -= 1;
            }
            by.truncate(end);
        }
        custom.insert(CREATED_BY_FIELD, by);
        let meta = body_of(
            &MetadataBody {
                custom_metadata: custom,
            },
            2048,
        )?;
        let meta = meta.as_slice();
        let written = self
            .authed(|t| async move { self.api.patch_metadata(&t, mount, path, meta).await })
            .await;
        if written.is_err() {
            // The data stays where it is: nothing here may delete versions
            // that another writer could have added since. It has no binding,
            // so it is never offered, and a person has to finish or remove it.
            tracing::warn!(
                reason = "binding_not_written",
                "A new KV secret may not have been bound to its hosts: it may exist without its binding (not offered to any agent until bound) and needs a person"
            );
            return Err(FerroError::CredentialCreateUnfinished(rel));
        }
        // 3. The id: it depends on when the secret was made, which only its
        // metadata says. The secret exists whatever this read gives; without
        // the time its id is not known (`None`), and the sync that follows
        // finds it.
        let made = self
            .authed(|t| async move { self.api.metadata(&t, mount, path).await })
            .await
            .ok()
            .map(|m| m.created_time)
            .filter(|t| !t.trim().is_empty());
        Ok(made.map(|t| map::item_id(&self.id_key, &rel, &t)))
    }

    // ── Rotation ──────────────────────────────────────────────────────────────

    /// The key that holds the password, or why this secret is not a login
    /// that can be rotated.
    fn password_key(data: &BTreeMap<String, Held>, label: &str) -> FerroResult<String> {
        let shape: BTreeMap<String, map::Shape> =
            data.iter().map(|(k, v)| (k.clone(), v.shape())).collect();
        map::resolve_mapping(&shape)
            .password
            .ok_or_else(|| FerroError::CredentialNotRotatable(label.to_string()))
    }

    pub(super) async fn rotate_start(
        &self,
        id: &str,
        label: &str,
        next: Zeroizing<String>,
    ) -> FerroResult<String> {
        let (path, mut snap, version) = self.managed_snapshot(id, label).await?;
        if snap
            .data
            .keys()
            .any(|k| is_next_field_name(k) || is_rotation_field_name(k))
        {
            return Err(FerroError::RotationInProgress(label.to_string()));
        }
        Self::password_key(&snap.data, label)?;
        if next.trim().is_empty() {
            return Err(FerroError::InvalidRequest(
                "the new password must not be empty or only whitespace".to_string(),
            ));
        }
        let record = RotationRecord::new(version + 1)
            .ok_or_else(|| FerroError::Internal("the system has no randomness".to_string()))?;
        let rotation_id = record.id.clone();
        snap.data.insert(NEXT_FIELD.to_string(), Held::Text(next));
        snap.data.insert(
            ROTATION_FIELD.to_string(),
            Held::Text(Zeroizing::new(record.to_text().ok_or_else(|| {
                FerroError::Internal("a rotation record could not be written".to_string())
            })?)),
        );
        let room = data_room(&snap.data)?;
        let written = self.put_data(&path, version, &snap.data, room).await?;
        if written != version + 1 {
            // The record names a version that is not the one written: a
            // commit will find the secret in a state a person has to look at.
            tracing::warn!("A KV write made another version than the one it was based on");
            return Err(FerroError::VaultWriteUnknown);
        }
        Ok(rotation_id)
    }

    /// The record of a pending rotation, from the keys of the current
    /// version. `NoRotationPending` when there is none, a state a person has
    /// to fix (`VaultConflict`) when the keys are not exactly one pending
    /// value and one record that reads.
    fn pending(data: &BTreeMap<String, Held>, label: &str) -> FerroResult<RotationRecord> {
        let next = data.get(NEXT_FIELD);
        let record = data.get(ROTATION_FIELD);
        if next.is_none()
            && record.is_none()
            && !data
                .keys()
                .any(|k| is_next_field_name(k) || is_rotation_field_name(k))
        {
            return Err(FerroError::NoRotationPending(label.to_string()));
        }
        // Another spelling of either key is as ambiguous as a second one.
        let spellings = data
            .keys()
            .filter(|k| is_next_field_name(k) || is_rotation_field_name(k))
            .count();
        let (Some(next), Some(record)) = (next, record) else {
            return Err(FerroError::VaultConflict);
        };
        if spellings != 2 || next.shape() == map::Shape::Other {
            return Err(FerroError::VaultConflict);
        }
        match next.shape() {
            map::Shape::Text { blank: false, .. } => {}
            _ => return Err(FerroError::VaultConflict),
        }
        text_of(record)
            .and_then(RotationRecord::parse)
            .ok_or(FerroError::VaultConflict)
    }

    pub(super) async fn rotate_commit(
        &self,
        id: &str,
        label: &str,
        rotation_id: &str,
    ) -> FerroResult<()> {
        let (path, mut snap, version) = self.managed_snapshot(id, label).await?;
        let record = Self::pending(&snap.data, label)?;
        if record.id != rotation_id {
            return Err(FerroError::RotationMismatch(label.to_string()));
        }
        let Some(started) = self.old_version(&path, record.version).await? else {
            return Err(FerroError::VaultConflict);
        };
        let same_record = started
            .data
            .get(ROTATION_FIELD)
            .and_then(text_of)
            .and_then(RotationRecord::parse)
            .is_some_and(|r| r.id == record.id);
        if !same_record {
            return Err(FerroError::VaultConflict);
        }
        // A person replaced the pending value since: another value than the
        // one the start wrote.
        let same_next = match (started.data.get(NEXT_FIELD), snap.data.get(NEXT_FIELD)) {
            (Some(then), Some(now)) => then.same_as(now),
            _ => false,
        };
        if !same_next {
            return Err(FerroError::RotationMismatch(label.to_string()));
        }
        // A person changed the password since: not the one the rotation
        // started from. The key is looked for in both versions and must be
        // the same key with the same value (a person who removed `password`
        // from a secret with another key would otherwise move the password
        // to that key).
        let key = Self::password_key(&started.data, label)?;
        let same_password = Self::password_key(&snap.data, label).is_ok_and(|now_key| {
            now_key == key
                && match (started.data.get(&key), snap.data.get(&key)) {
                    (Some(then), Some(now)) => then.same_as(now),
                    _ => false,
                }
        });
        if !same_password {
            return Err(FerroError::VaultPasswordChanged);
        }
        let Some(next) = snap.data.remove(NEXT_FIELD) else {
            return Err(FerroError::VaultConflict);
        };
        snap.data.remove(ROTATION_FIELD);
        snap.data.insert(key, next);
        let room = data_room(&snap.data)?;
        self.put_data(&path, version, &snap.data, room).await?;
        Ok(())
    }

    pub(super) async fn rotate_abort(
        &self,
        id: &str,
        label: &str,
        rotation_id: &str,
    ) -> FerroResult<()> {
        let (path, mut snap, version) = self.managed_snapshot(id, label).await?;
        let record = Self::pending(&snap.data, label)?;
        if record.id != rotation_id {
            return Err(FerroError::RotationMismatch(label.to_string()));
        }
        snap.data.remove(NEXT_FIELD);
        snap.data.remove(ROTATION_FIELD);
        let room = data_room(&snap.data)?;
        self.put_data(&path, version, &snap.data, room).await?;
        Ok(())
    }
}

/// Room for what a data body adds around its entries: the options with the
/// largest `cas`, the braces, and slack.
const BODY_ROOM: usize = 256;

/// Room for what one entry adds around its key and value: the quotes, the
/// colon and the comma.
const ENTRY_ROOM: usize = 8;

/// The most the data body of `data` can take as JSON, for the buffer it is
/// built in ([`body_of`]), so that the buffer never grows. Escaping makes a
/// string up to six times as long (a control character is written `\u00XX`),
/// so every key and every text value counts six times its length; a JSON value
/// counts its written length, which is exactly what it takes again (it is
/// measured without being written anywhere: it can hold a secret).
fn data_room(data: &BTreeMap<String, Held>) -> FerroResult<usize> {
    data.iter().try_fold(BODY_ROOM, |room, (key, value)| {
        let value = match value {
            Held::Text(t) => 6 * t.len() + 2,
            Held::Json(v) => written_len(v).ok_or(FerroError::VaultWriteFailed)?,
        };
        Ok(room.saturating_add(6 * key.len() + value + ENTRY_ROOM))
    })
}

/// How long `value` is as compact JSON, counted and not kept. `None` only if
/// it cannot be written, and then it cannot be written into a body either.
fn written_len(value: &serde_json::Value) -> Option<usize> {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 = self.0.saturating_add(buf.len());
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    serde_json::to_writer(&mut count, value).ok()?;
    Some(count.0)
}

/// A read that failed: the item is gone, or the store cannot be used.
fn read_fail(f: Fail) -> FerroError {
    match f {
        Fail::Api(ApiError::NotFound) => FerroError::VaultItemGone,
        other => other.into(),
    }
}

/// The data of the answer, or why it cannot be written back to: a secret
/// whose data is not the documented shape is for a person to fix.
fn parse_snapshot(body: &[u8]) -> FerroResult<Snapshot> {
    map::parse_snapshot(body).map_err(|e| match e {
        map::DataError::NoData => FerroError::VaultItemGone,
        map::DataError::Malformed => FerroError::VaultConflict,
    })
}

#[cfg(test)]
mod room_tests {
    use super::*;

    /// Every key and value at its worst: control characters, each written as
    /// `\u00XX` (six bytes for one), and JSON values with strings of them.
    #[test]
    fn the_body_buffer_is_big_enough_for_values_that_escape_the_most() {
        let worst: String = (0u8..0x20).map(char::from).cycle().take(4000).collect();
        let mut data = BTreeMap::new();
        data.insert(
            worst[..300].to_string(),
            Held::Text(Zeroizing::new(worst.clone())),
        );
        data.insert(
            "password".to_string(),
            Held::Text(Zeroizing::new(worst.clone())),
        );
        data.insert(
            "\u{1}".to_string(),
            Held::Json(serde_json::json!({ "a": worst, "n": [1, 2.5, null, true] })),
        );
        data.insert(
            "empty".to_string(),
            Held::Text(Zeroizing::new(String::new())),
        );
        let room = data_room(&data).unwrap();
        let body = body_of(
            &DataBody {
                options: Options { cas: u64::MAX },
                data: &data,
            },
            room,
        )
        .unwrap();
        assert!(body.len() <= room, "the body fits the room it was given");
        assert_eq!(body.capacity(), Vec::<u8>::with_capacity(room).capacity());
    }

    #[test]
    fn an_empty_body_fits_too() {
        let data = BTreeMap::new();
        let room = data_room(&data).unwrap();
        let body = body_of(
            &DataBody {
                options: Options { cas: u64::MAX },
                data: &data,
            },
            room,
        )
        .unwrap();
        assert!(body.len() <= room);
    }
}
