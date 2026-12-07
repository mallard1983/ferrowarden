//! SSH key items (Bitwarden type 5) in the native vault: read for the SSH
//! client through `ssh_key::ssh_key`, whatever their type, and offered to
//! nothing else. Every key here is made when the test runs.

use super::*;
use crate::vault::model::ItemKind;
use crate::vault::ssh_key::test_support::{
    every_type, generate, openssh, passphrase_protected, public_line,
};
use crate::vault::ssh_key::{ssh_key, KeyClass, SshKeyError};
use russh::keys::Algorithm;

/// An SSH key item with the given texts, a note and a custom field, which
/// must stay as unreachable as the key.
fn ssh_item(id: &str, k: &SymKey, name: &str, private: &str, public: Option<&str>) -> Value {
    json!({
        "id": id, "type": 5, "reprompt": 0, "name": enc(k, name),
        "notes": enc(k, "ssh item note"),
        "sshKey": {
            "privateKey": enc(k, private),
            "publicKey": public.map(|p| enc(k, p)),
            "keyFingerprint": enc(k, "SHA256:stand-in"),
        },
        "fields": [{"name": enc(k, "memo"), "value": enc(k, "memo value"), "type": 1, "linkedId": null}],
        "login": null,
        "deletedDate": null, "archivedDate": null, "organizationId": null, "key": null
    })
}

async fn with_items(items: impl FnOnce(&Account) -> Vec<Value>) -> Harness {
    let h = harness_with(items).await;
    h.vault.unlock(pw()).await.unwrap();
    h
}

async fn read(
    h: &Harness,
    name: &str,
) -> Result<crate::vault::ssh_key::SshKeyMaterial, SshKeyError> {
    let listing = h.vault.list_credentials().await.unwrap();
    ssh_key(&h.vault, &listing.map, name).await
}

#[tokio::test]
async fn an_ssh_key_item_of_every_type_is_read_and_parsed() {
    let keys = every_type();
    let h = with_items(|a| {
        keys.iter()
            .enumerate()
            .map(|(i, (label, key))| {
                ssh_item(
                    &format!("s{i}"),
                    &a.user,
                    label,
                    &openssh(key),
                    Some(&public_line(key)),
                )
            })
            .collect()
    })
    .await;
    let listing = h.vault.list_credentials().await.unwrap();
    assert!(listing.excluded.is_none(), "nothing is left out");
    for (label, key) in &keys {
        let entries = &listing.map[*label];
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].kind, ItemKind::SshKey);
        assert_eq!(entries[0].kind.as_str(), "ssh_key");
        // No host binding, and no value an agent could name.
        assert!(entries[0].uris.is_empty());
        assert!(!entries[0].has_password && !entries[0].has_username && !entries[0].has_totp);
        let material = ssh_key(&h.vault, &listing.map, label).await.unwrap();
        assert_eq!(material.access.class(), KeyClass::Read, "{label}");
        assert_eq!(
            material.key.public_key().key_data(),
            key.public_key().key_data(),
            "{label}"
        );
    }
}

#[tokio::test]
async fn an_item_key_and_an_organisation_key_decrypt_like_any_other_item() {
    let item_key_bytes = crate::test_values::random_bytes::<64>();
    let ik = SymKey::from_slice(&item_key_bytes).unwrap();
    let key = generate(Algorithm::Ed25519);
    let h = with_items(|a| {
        let mut own = ssh_item("s1", &ik, "own", &openssh(&key), None);
        own["key"] = json!(encrypt2(&a.user, &item_key_bytes));
        let mut org = ssh_item("s2", &a.org, "org", &openssh(&key), None);
        org["organizationId"] = json!("org1");
        vec![own, org]
    })
    .await;
    for name in ["own", "org"] {
        let material = read(&h, name).await.unwrap();
        assert_eq!(
            material.key.public_key().key_data(),
            key.public_key().key_data()
        );
    }
}

#[tokio::test]
async fn the_approval_markers_make_a_write_key() {
    let key = generate(Algorithm::Ed25519);
    let h = with_items(|a| {
        let mut rw = ssh_item("s1", &a.user, "docker1_ssh_rw", &openssh(&key), None);
        rw["fields"] = json!([
            {"name": enc(&a.user, "ferrowarden_approval"), "value": enc(&a.user, "required"), "type": 0, "linkedId": null},
            {"name": enc(&a.user, "ferrowarden_approval_max_minutes"), "value": enc(&a.user, "15"), "type": 0, "linkedId": null},
        ]);
        vec![
            ssh_item("s0", &a.user, "docker1_ssh_ro", &openssh(&key), None),
            rw,
        ]
    })
    .await;
    let ro = read(&h, "docker1_ssh_ro").await.unwrap().access;
    assert_eq!(ro.class(), KeyClass::Read);
    assert_eq!(ro.max_grant_minutes(60), 60);
    let rw = read(&h, "docker1_ssh_rw").await.unwrap().access;
    assert_eq!(rw.class(), KeyClass::Write);
    assert_eq!(rw.max_grant_minutes(60), 15);
    // The markers are metadata, not fields to offer.
    let listing = h.vault.list_credentials().await.unwrap();
    assert!(listing.map["docker1_ssh_rw"][0].fields.is_empty());
}

#[tokio::test]
async fn a_passphrase_protected_or_mismatched_or_unreadable_key_is_refused() {
    let key = generate(Algorithm::Ed25519);
    let other = generate(Algorithm::Ed25519);
    let h = with_items(|a| {
        vec![
            ssh_item(
                "s1",
                &a.user,
                "protected",
                &passphrase_protected(&key),
                None,
            ),
            ssh_item(
                "s2",
                &a.user,
                "mismatch",
                &openssh(&key),
                Some(&public_line(&other)),
            ),
            ssh_item("s3", &a.user, "garbage", "not a key", None),
            json!({"id": "s4", "type": 5, "name": enc(&a.user, "nokey"), "sshKey": {}}),
            json!({"id": "s5", "type": 5, "name": enc(&a.user, "nosection")}),
        ]
    })
    .await;
    assert!(matches!(
        read(&h, "protected").await,
        Err(SshKeyError::Encrypted(_))
    ));
    assert!(matches!(
        read(&h, "mismatch").await,
        Err(SshKeyError::PublicMismatch(_))
    ));
    assert!(matches!(
        read(&h, "garbage").await,
        Err(SshKeyError::Unreadable(_))
    ));
    assert!(matches!(
        read(&h, "nokey").await,
        Err(SshKeyError::NoPrivateKey(_))
    ));
    assert!(matches!(
        read(&h, "nosection").await,
        Err(SshKeyError::NoPrivateKey(_))
    ));
}

#[tokio::test]
async fn no_value_of_an_ssh_key_item_is_readable_as_a_credential() {
    let key = generate(Algorithm::Ed25519);
    let h = with_items(|a| vec![ssh_item("s1", &a.user, "k", &openssh(&key), None)]).await;
    for b in [
        Builtin::Password,
        Builtin::Username,
        Builtin::Totp,
        Builtin::Notes,
        Builtin::Next,
    ] {
        assert!(matches!(
            h.vault.get_value(b, "s1", "k").await,
            Err(FerroError::CredentialNotFound(_))
        ));
    }
    assert!(matches!(
        h.vault.get_field("s1", "memo", "k").await,
        Err(FerroError::CredentialNotFound(_))
    ));
}

#[tokio::test]
async fn only_an_ssh_key_item_has_an_ssh_key_to_read() {
    let h = unlocked().await;
    for id in ["c1", "c3", "c7", "nope"] {
        assert!(matches!(
            h.vault.get_ssh_key(id, "x").await,
            Err(FerroError::CredentialNotFound(_))
        ));
    }
}

#[tokio::test]
async fn a_trashed_ssh_key_item_is_not_offered() {
    let key = generate(Algorithm::Ed25519);
    let h = with_items(|a| {
        let mut gone = ssh_item("s1", &a.user, "gone", &openssh(&key), None);
        gone["deletedDate"] = json!("2026-01-01T00:00:00Z");
        vec![gone]
    })
    .await;
    assert!(matches!(
        read(&h, "gone").await,
        Err(SshKeyError::NotFound(_))
    ));
    assert!(matches!(
        h.vault.get_ssh_key("s1", "gone").await,
        Err(FerroError::CredentialNotFound(_))
    ));
}

// The captured web-vault account holds one real SSH key item (`wv_ssh`),
// made in Vaultwarden's own web vault: the shape the server stores and sends.
#[tokio::test]
async fn the_ssh_key_item_the_web_vault_wrote_is_read() {
    let exp = webvault_expected();
    let v = webvault_vault().await;
    v.unlock(Zeroizing::new(
        exp["password"].as_str().unwrap().to_string(),
    ))
    .await
    .unwrap();
    let listing = v.list_credentials().await.unwrap();
    let entry = &listing.map["wv_ssh"][0];
    assert_eq!(entry.kind, ItemKind::SshKey);
    let material = ssh_key(&v, &listing.map, "wv_ssh").await.unwrap();
    // The web vault generates Ed25519 keys. The key parsed, and the public
    // key the item stores with it is the key's (checked while reading).
    assert_eq!(material.key.algorithm(), Algorithm::Ed25519);
    assert_eq!(material.access.class(), KeyClass::Read);
}

#[tokio::test]
async fn approval_added_between_listing_and_read_refuses_the_key_and_unchanged_reads_it() {
    let key = generate(Algorithm::Ed25519);
    let h = with_items(|a| vec![ssh_item("s1", &a.user, "k", &openssh(&key), None)]).await;
    let planned = h.vault.list_credentials().await.unwrap();
    // Unchanged: read, and a read key.
    let ok = ssh_key(&h.vault, &planned.map, "k").await.unwrap();
    assert_eq!(ok.access.class(), KeyClass::Read);

    // The item gets the approval marker and a sync brings it in; the caller
    // still holds the map it planned with.
    {
        let mut m = h.mock.lock().unwrap();
        m.revision += 1;
        let item = m.ciphers.iter_mut().find(|c| c["id"] == "s1").unwrap();
        item["fields"] = json!([
            {"name": enc(&h.acct.user, "ferrowarden_approval"), "value": enc(&h.acct.user, "required"), "type": 0, "linkedId": null},
        ]);
    }
    h.vault.sync().await.unwrap();
    let fresh = h.vault.list_credentials().await.unwrap();
    assert!(matches!(
        ssh_key(&h.vault, &planned.map, "k").await,
        Err(SshKeyError::AccessChanged(_))
    ));
    // Planned again, it reads, as a write key.
    assert_eq!(
        ssh_key(&h.vault, &fresh.map, "k")
            .await
            .unwrap()
            .access
            .class(),
        KeyClass::Write
    );
}

#[tokio::test]
async fn reprompt_turned_on_after_listing_refuses_the_key_before_it_is_decrypted() {
    let key = generate(Algorithm::Ed25519);
    let h = with_items(|a| vec![ssh_item("s1", &a.user, "k", &openssh(&key), None)]).await;
    let planned = h.vault.list_credentials().await.unwrap();
    assert!(ssh_key(&h.vault, &planned.map, "k").await.is_ok());

    // The operator turns re-prompt on and a sync brings it in; the caller
    // still holds the plan. The key text is made unreadable as well, so that
    // an attempt to decrypt it would fail with another error than this one.
    {
        let mut m = h.mock.lock().unwrap();
        m.revision += 1;
        let item = m.ciphers.iter_mut().find(|c| c["id"] == "s1").unwrap();
        item["reprompt"] = json!(1);
        item["sshKey"]["privateKey"] = json!("2.not|decryptable|text");
    }
    h.vault.sync().await.unwrap();
    assert!(matches!(
        ssh_key(&h.vault, &planned.map, "k").await,
        Err(SshKeyError::Reprompt(_))
    ));
    // A fresh listing refuses the item without reading it.
    let fresh = h.vault.list_credentials().await.unwrap();
    assert!(matches!(
        ssh_key(&h.vault, &fresh.map, "k").await,
        Err(SshKeyError::Reprompt(_))
    ));
}
