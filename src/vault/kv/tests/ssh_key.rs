//! SSH keys in the KV backend: a secret marked `ferrowarden_kind = ssh_key`
//! holds the private key in `private_key` (and may hold `public_key`). Read
//! for the SSH client only. Every key here is made when the test runs.

use super::*;
use crate::vault::ssh_key::test_support::{
    every_type, generate, openssh, passphrase_protected, public_line,
};
use crate::vault::ssh_key::{git_key, ssh_key, KeyClass, SshKeyError};
use russh::keys::Algorithm;

fn marked() -> Json {
    json!({ "ferrowarden_kind": "ssh_key" })
}

async fn read(r: &Rig, name: &str) -> Result<crate::vault::ssh_key::SshKeyMaterial, SshKeyError> {
    ssh_key(&r.vault, &r.listing().await.map, name).await
}

#[tokio::test]
async fn a_marked_secret_of_every_key_type_is_read_and_parsed() {
    let r = rig().await;
    let keys = every_type();
    for (label, key) in &keys {
        r.mock.put(
            &format!("agents/ssh/{label}"),
            json!({ "private_key": openssh(key), "public_key": public_line(key) }),
            marked(),
        );
    }
    let r = r.synced().await;
    let listing = r.listing().await;
    assert!(listing.excluded.is_none(), "{:?}", listing.excluded);
    for (label, key) in &keys {
        let name = format!("ssh/{label}");
        let entry = &listing.map[&name][0];
        assert_eq!(entry.kind, ItemKind::SshKey);
        assert_eq!(entry.kind.as_str(), "ssh_key");
        // Bound to no host, with no value an agent could name.
        assert!(entry.uris.is_empty() && entry.fields.is_empty());
        assert!(!entry.has_password && !entry.has_notes && !entry.has_username);
        let material = ssh_key(&r.vault, &listing.map, &name).await.unwrap();
        assert_eq!(material.access.class(), KeyClass::Read, "{label}");
        assert_eq!(
            material.key.public_key().key_data(),
            key.public_key().key_data(),
            "{label}"
        );
    }
}

#[tokio::test]
async fn the_marker_is_matched_in_any_case_and_a_binding_is_not_needed() {
    let key = generate(Algorithm::Ed25519);
    let r = rig().await;
    r.mock.put(
        "agents/k",
        json!({ "private_key": openssh(&key) }),
        json!({ "Ferrowarden_Kind": " SSH_KEY " }),
    );
    let r = r.synced().await;
    assert_eq!(r.listing().await.map["k"][0].kind, ItemKind::SshKey);
    assert!(read(&r, "k").await.is_ok());
}

#[tokio::test]
async fn an_unknown_kind_leaves_the_secret_out() {
    let r = rig().await;
    r.mock.put(
        "agents/k",
        json!({ "password": random_secret() }),
        json!({ "ferrowarden_kind": "login", "ferrowarden_uris": API }),
    );
    let r = r.synced().await;
    let listing = r.listing().await;
    assert!(listing.map.is_empty());
    assert_eq!(listing.excluded.unwrap().counts["malformed_metadata"], 1);
}

#[tokio::test]
async fn an_unmarked_secret_is_not_an_ssh_key_whatever_it_holds() {
    let key = generate(Algorithm::Ed25519);
    let r = rig().await;
    r.mock.put(
        "agents/plain",
        json!({ "private_key": openssh(&key) }),
        bound(API),
    );
    let r = r.synced().await;
    assert_eq!(r.listing().await.map["plain"][0].kind, ItemKind::Login);
    assert!(matches!(
        read(&r, "plain").await,
        Err(SshKeyError::NotSshKey(_))
    ));
    let id = r.id("plain").await;
    assert!(matches!(
        r.vault.get_ssh_key(&id, "plain").await,
        Err(FerroError::CredentialNotFound(_))
    ));
}

#[tokio::test]
async fn the_approval_markers_make_a_write_key() {
    let key = generate(Algorithm::Ed25519);
    let r = rig().await;
    r.mock.put(
        "agents/ro",
        json!({ "private_key": openssh(&key) }),
        marked(),
    );
    r.mock.put(
        "agents/rw",
        json!({ "private_key": openssh(&key) }),
        json!({
            "ferrowarden_kind": "ssh_key",
            "ferrowarden_approval": "required",
            "ferrowarden_approval_max_minutes": "20",
        }),
    );
    let r = r.synced().await;
    assert_eq!(read(&r, "ro").await.unwrap().access.class(), KeyClass::Read);
    let rw = read(&r, "rw").await.unwrap().access;
    assert_eq!(rw.class(), KeyClass::Write);
    assert_eq!(rw.max_grant_minutes(60), 20);
}

#[tokio::test]
async fn a_key_that_cannot_be_used_is_refused_by_name() {
    let key = generate(Algorithm::Ed25519);
    let other = generate(Algorithm::Ed25519);
    let r = rig().await;
    r.mock.put(
        "agents/protected",
        json!({ "private_key": passphrase_protected(&key) }),
        marked(),
    );
    r.mock.put(
        "agents/mismatch",
        json!({ "private_key": openssh(&key), "public_key": public_line(&other) }),
        marked(),
    );
    r.mock.put(
        "agents/garbage",
        json!({ "private_key": "not a key" }),
        marked(),
    );
    r.mock.put(
        "agents/nokey",
        json!({ "something": random_secret() }),
        marked(),
    );
    r.mock
        .put("agents/notext", json!({ "private_key": 7 }), marked());
    let r = r.synced().await;
    assert!(matches!(
        read(&r, "protected").await,
        Err(SshKeyError::Encrypted(_))
    ));
    assert!(matches!(
        read(&r, "mismatch").await,
        Err(SshKeyError::PublicMismatch(_))
    ));
    assert!(matches!(
        read(&r, "garbage").await,
        Err(SshKeyError::Unreadable(_))
    ));
    assert!(matches!(
        read(&r, "nokey").await,
        Err(SshKeyError::NoPrivateKey(_))
    ));
    assert!(matches!(
        read(&r, "notext").await,
        Err(SshKeyError::NoPrivateKey(_))
    ));
}

#[tokio::test]
async fn no_value_of_a_marked_secret_is_readable_as_a_credential() {
    let key = generate(Algorithm::Ed25519);
    let r = rig().await;
    r.mock.put(
        "agents/k",
        json!({
            "private_key": openssh(&key),
            "password": random_secret(),
            "notes": random_secret(),
            "memo": random_secret(),
        }),
        marked(),
    );
    let r = r.synced().await;
    let reads = r.data_reads("k");
    for b in [
        Builtin::Password,
        Builtin::Username,
        Builtin::Totp,
        Builtin::Notes,
        Builtin::Next,
    ] {
        assert!(matches!(
            r.value("k", b).await,
            Err(FerroError::CredentialNotFound(_))
        ));
    }
    for field in ["memo", "private_key", "password"] {
        assert!(matches!(
            r.field("k", field).await,
            Err(FerroError::CredentialNotFound(_))
        ));
    }
    assert_eq!(r.data_reads("k"), reads, "the secret was not even read");
    // The sync did not read its data either.
    assert_eq!(reads, 0);
    // The SSH client's read still works.
    assert!(read(&r, "k").await.is_ok());
}

#[tokio::test]
async fn a_change_of_marker_or_approval_since_the_sync_refuses_the_read() {
    let key = generate(Algorithm::Ed25519);
    let r = rig().await.unlocked().await;
    r.mock.put(
        "agents/k",
        json!({ "private_key": openssh(&key) }),
        marked(),
    );
    r.vault.sync().await.unwrap();
    let listing = r.listing().await;
    assert!(ssh_key(&r.vault, &listing.map, "k").await.is_ok());

    // Approval switched on after the sync: the checks were made against the
    // old listing, so the key is not released.
    r.mock
        .bump("agents/k", json!({ "private_key": openssh(&key) }));
    r.mock.with(|s| {
        s.secrets.get_mut("agents/k").unwrap().custom = Some(json!({
            "ferrowarden_kind": "ssh_key", "ferrowarden_approval": "required"
        }));
    });
    assert!(matches!(
        ssh_key(&r.vault, &listing.map, "k").await,
        Err(SshKeyError::Vault(FerroError::CredentialChanged(_)))
    ));
}

fn approval_marked(extra: Json) -> Json {
    let mut meta = marked();
    for (k, v) in extra.as_object().unwrap() {
        meta[k] = v.clone();
    }
    meta
}

// The listing was refreshed between the check and the read, so the vault's
// served view already says "SSH key" and the live metadata agrees. The old
// comparison (live against served) would pass; the read asked for an
// ordinary secret and must be refused.
#[tokio::test]
async fn an_ordinary_read_is_refused_when_the_secret_became_an_ssh_key_mid_read() {
    let key = generate(Algorithm::Ed25519);
    let r = rig().await;
    r.mock.put(
        "agents/k",
        json!({ "password": random_secret() }),
        bound(API),
    );
    let r = r.synced().await;
    let id = r.id("k").await;
    let path = "agents/k";
    // Stable, ordinary: fine.
    r.vault
        .inner
        .check_unchanged_synced(&id, "k", path, false)
        .await
        .unwrap();

    // The operator marks it as an SSH key and a sync publishes that.
    r.mock
        .bump("agents/k", json!({ "private_key": openssh(&key) }));
    r.mock
        .with(|s| s.secrets.get_mut("agents/k").unwrap().custom = Some(marked()));
    r.vault.sync().await.unwrap();
    assert_eq!(r.listing().await.map["k"][0].kind, ItemKind::SshKey);

    // The ordinary read that began before is refused at its final check ...
    assert!(matches!(
        r.vault
            .inner
            .check_unchanged_synced(&id, "k", path, false)
            .await,
        Err(FerroError::CredentialChanged(_))
    ));
    // ... and the SSH read of the same, stable now, goes through.
    r.vault
        .inner
        .check_unchanged_synced(&id, "k", path, true)
        .await
        .unwrap();
}

#[tokio::test]
async fn an_ssh_read_is_refused_when_the_secret_stopped_being_an_ssh_key_mid_read() {
    let key = generate(Algorithm::Ed25519);
    let r = rig().await;
    r.mock.put(
        "agents/k",
        json!({ "private_key": openssh(&key) }),
        marked(),
    );
    let r = r.synced().await;
    let id = r.id("k").await;
    r.mock
        .bump("agents/k", json!({ "password": random_secret() }));
    r.mock
        .with(|s| s.secrets.get_mut("agents/k").unwrap().custom = Some(bound(API)));
    r.vault.sync().await.unwrap();
    r.listing().await;
    assert!(matches!(
        r.vault
            .inner
            .check_unchanged_synced(&id, "k", "agents/k", true)
            .await,
        Err(FerroError::CredentialChanged(_))
    ));
    r.vault
        .inner
        .check_unchanged_synced(&id, "k", "agents/k", false)
        .await
        .unwrap();
}

#[tokio::test]
async fn a_metadata_only_edit_from_ssh_key_to_login_is_not_served_from_the_cache() {
    let key = generate(Algorithm::Ed25519);
    let r = rig().await;
    r.mock.put(
        "agents/k",
        json!({ "private_key": openssh(&key), "token": random_secret() }),
        marked(),
    );
    let r = r.synced().await;
    assert_eq!(r.data_reads("k"), 0);
    // Only the custom metadata changes: the version and update time do not.
    r.mock
        .with(|s| s.secrets.get_mut("agents/k").unwrap().custom = Some(bound(API)));
    r.vault.sync().await.unwrap();
    let entry = &r.listing().await.map["k"][0];
    assert_eq!(entry.kind, ItemKind::Login);
    assert!(
        entry.fields.iter().any(|f| f.name == "token"),
        "the data was read again and its fields are listed: {:?}",
        entry.fields
    );
}

#[tokio::test]
async fn approval_added_between_listing_and_read_refuses_the_key_and_unchanged_reads_it() {
    let key = generate(Algorithm::Ed25519);
    let r = rig().await;
    r.mock.put(
        "agents/k",
        json!({ "private_key": openssh(&key) }),
        marked(),
    );
    let r = r.synced().await;
    let planned = r.listing().await;
    // Nothing changed: the key is read, as a read key.
    let ok = ssh_key(&r.vault, &planned.map, "k").await.unwrap();
    assert_eq!(ok.access.class(), KeyClass::Read);

    // Approval is switched on and the vault's view is refreshed, but the
    // caller still holds the map it planned with.
    r.mock
        .bump("agents/k", json!({ "private_key": openssh(&key) }));
    r.mock.with(|s| {
        s.secrets.get_mut("agents/k").unwrap().custom = Some(approval_marked(
            json!({ "ferrowarden_approval": "required" }),
        ));
    });
    r.vault.sync().await.unwrap();
    let fresh = r.listing().await;
    assert!(matches!(
        ssh_key(&r.vault, &planned.map, "k").await,
        Err(SshKeyError::AccessChanged(_))
    ));
    // Planned again, it reads, and it is a write key now.
    assert_eq!(
        ssh_key(&r.vault, &fresh.map, "k")
            .await
            .unwrap()
            .access
            .class(),
        KeyClass::Write
    );

    // A changed grant cap alone is a change too.
    r.mock
        .bump("agents/k", json!({ "private_key": openssh(&key) }));
    r.mock.with(|s| {
        s.secrets.get_mut("agents/k").unwrap().custom = Some(approval_marked(json!({
            "ferrowarden_approval": "required",
            "ferrowarden_approval_max_minutes": "5",
        })));
    });
    r.vault.sync().await.unwrap();
    r.listing().await;
    assert!(matches!(
        ssh_key(&r.vault, &fresh.map, "k").await,
        Err(SshKeyError::AccessChanged(_))
    ));
}

// The served view is what the caller's plan was made from. An ordinary read
// whose live metadata matches the request but whose served view has since
// been refreshed to "SSH key only" must be refused: the value may have been
// formed before that refresh, and an SSH-only item is never sent to a host.
#[tokio::test]
async fn an_ordinary_read_is_refused_when_the_served_view_became_ssh_only_but_live_is_ordinary() {
    let key = generate(Algorithm::Ed25519);
    let r = rig().await;
    r.mock.put(
        "agents/k",
        json!({ "password": random_secret() }),
        bound(API),
    );
    let r = r.synced().await;
    let id = r.id("k").await;

    // Marked as an SSH key (the binding stays) and published by a sync.
    r.mock
        .bump("agents/k", json!({ "private_key": openssh(&key) }));
    r.mock.with(|s| {
        s.secrets.get_mut("agents/k").unwrap().custom = Some(json!({
            "ferrowarden_kind": "ssh_key", "ferrowarden_uris": API
        }))
    });
    r.vault.sync().await.unwrap();
    assert_eq!(r.listing().await.map["k"][0].kind, ItemKind::SshKey);

    // The live metadata is ordinary again, with the same binding and no
    // approval: only the kind of the served view differs from the request.
    r.mock
        .with(|s| s.secrets.get_mut("agents/k").unwrap().custom = Some(bound(API)));
    assert!(matches!(
        r.vault
            .inner
            .check_unchanged_synced(&id, "k", "agents/k", false)
            .await,
        Err(FerroError::CredentialChanged(_))
    ));
}

#[tokio::test]
async fn a_marked_secret_is_a_git_key_and_an_unmarked_one_is_not() {
    let key = generate(Algorithm::Ed25519);
    let r = rig().await;
    r.mock.put(
        "agents/git",
        json!({ "private_key": openssh(&key) }),
        marked(),
    );
    r.mock.put(
        "agents/plain",
        json!({ "private_key": openssh(&key) }),
        bound(API),
    );
    let r = r.synced().await;
    let map = r.listing().await.map;
    let text = git_key(&r.vault, &map, "git").await.unwrap();
    assert_eq!(&text[..], openssh(&key).as_bytes());
    assert!(matches!(
        git_key(&r.vault, &map, "plain").await,
        Err(SshKeyError::NotSshKey(_))
    ));
}
