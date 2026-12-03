use super::*;
use crate::test_values::random_secret;
use crate::vault::model::ManagedCollection;

fn managed() -> ManagedState {
    ManagedState::Usable(ManagedCollection {
        id: "coll-1".to_string(),
        organization_id: "org-1".to_string(),
        name: "Ferrowarden managed".to_string(),
        items: 0,
    })
}

#[test]
fn items_with_the_same_name_get_distinct_ids_and_their_own_state() {
    let v = FakeVault::default();
    v.set_managed(managed());
    let (value_a, value_b) = (random_secret(), random_secret());
    let a = v.add_managed_item("dup", &[], &value_a);
    let b = v.add_managed_item("dup", &[], &value_b);
    v.add_item("dup", &[]);
    assert_ne!(a, b);
    assert_eq!(v.password_of(&a).as_deref(), Some(value_a.as_str()));
    assert_eq!(v.password_of(&b).as_deref(), Some(value_b.as_str()));
    // A change to one is not a change to the other.
    v.edit_item(&a, |e| e.has_password = false);
    let listing = &v.items.lock().unwrap()["dup"];
    assert_eq!(listing.len(), 3);
    assert!(!listing.iter().find(|e| e.id == a).unwrap().has_password);
    assert!(listing.iter().find(|e| e.id == b).unwrap().has_password);
    // Every id this fake issues comes from one counter: seeds and created items
    // too, whatever their names.
    let ids: std::collections::HashSet<_> = listing.iter().map(|e| e.id.clone()).collect();
    assert_eq!(ids.len(), 3);
}

#[tokio::test]
async fn a_created_item_never_reuses_an_id_either() {
    let v = FakeVault::default();
    v.set_managed(managed());
    let seeded = v.add_managed_item("one", &[], &random_secret());
    let new = |name: &str| NewLogin {
        name: name.to_string(),
        username: None,
        uris: vec![],
        password: Zeroizing::new(random_secret()),
        created_by: "k".to_string(),
        approval_required: false,
        collection_id: "coll-1".to_string(),
    };
    let first = v.create_login(new("one")).await.unwrap().unwrap();
    let second = v.create_login(new("one")).await.unwrap().unwrap();
    assert_ne!(first, second);
    assert_ne!(first, seeded);
    assert_ne!(second, seeded);
}

#[tokio::test]
async fn a_created_login_keeps_the_username_it_advertises() {
    let v = FakeVault::default();
    v.set_managed(managed());
    let new = |username: Option<&str>| NewLogin {
        name: "svc".to_string(),
        username: username.map(str::to_string),
        uris: vec![],
        password: Zeroizing::new(random_secret()),
        created_by: "k".to_string(),
        approval_required: false,
        collection_id: "coll-1".to_string(),
    };
    let with = v
        .create_login(new(Some("operator")))
        .await
        .unwrap()
        .unwrap();
    let without = v.create_login(new(None)).await.unwrap().unwrap();
    let listing = v.list_credentials().await.unwrap();
    let has = |id: &str| {
        listing.map["svc"]
            .iter()
            .find(|e| e.id == id)
            .unwrap()
            .has_username
    };
    assert!(has(&with) && !has(&without));
    let got = v.get_value(Builtin::Username, &with, "svc").await.unwrap();
    assert_eq!(got.as_str(), "operator");
    assert!(v
        .get_value(Builtin::Username, &without, "svc")
        .await
        .is_err());
}

#[tokio::test]
async fn one_lock_flag_serves_lock_unlock_status_and_sync() {
    let v = FakeVault::default();
    // No account: unauthenticated, whatever the flag says.
    assert_eq!(v.status().await.unwrap().status, "unauthenticated");
    v.set_email(Some("a@b.test"));
    assert_eq!(v.status().await.unwrap().status, "unlocked");
    v.sync().await.unwrap();
    v.lock().await;
    assert_eq!(v.status().await.unwrap().status, "locked");
    assert!(matches!(v.sync().await, Err(FerroError::VaultLocked)));
    v.unlock(Zeroizing::new(random_secret())).await.unwrap();
    assert_eq!(v.status().await.unwrap().status, "unlocked");
    v.sync().await.unwrap();
    // The test hook and the trait agree.
    v.set_locked(true);
    assert_eq!(v.status().await.unwrap().status, "locked");
    v.unlock(Zeroizing::new(random_secret())).await.unwrap();
    v.sync().await.unwrap();
    v.set_email(None);
    v.lock().await;
    assert_eq!(v.status().await.unwrap().status, "unauthenticated");
}

#[tokio::test]
async fn every_built_in_value_is_served_under_its_own_key() {
    let v = FakeVault::default();
    let id = v.add_item_with("svc", |_| {});
    let (totp, notes, number) = (random_secret(), random_secret(), random_secret());
    v.set_value(&id, "totp", &totp);
    v.set_value(&id, "notes", &notes);
    v.set_value(
        &id,
        crate::vault::model::CardValue::Number.as_str(),
        &number,
    );
    let read = |which| v.get_value(which, &id, "svc");
    assert_eq!(read(Builtin::Totp).await.unwrap().as_str(), totp);
    assert_eq!(read(Builtin::Notes).await.unwrap().as_str(), notes);
    assert_eq!(
        read(Builtin::Card(crate::vault::model::CardValue::Number))
            .await
            .unwrap()
            .as_str(),
        number
    );
    // Something nobody arranged is not there.
    assert!(read(Builtin::Username).await.is_err());
}

#[tokio::test]
async fn writes_are_refused_when_locked_unusable_or_for_the_wrong_rotation() {
    let v = FakeVault::default();
    v.set_managed(managed());
    let id = v.add_managed_item("svc", &[], &random_secret());
    let next = || Zeroizing::new(random_secret());
    // An abort that names another rotation, and one with nothing pending.
    assert!(matches!(
        v.rotate_abort(&id, "svc", "no-such").await,
        Err(FerroError::NoRotationPending(_))
    ));
    let rotation = v.rotate_start(&id, "svc", next()).await.unwrap();
    assert!(matches!(
        v.rotate_abort(&id, "svc", "not-it").await,
        Err(FerroError::RotationMismatch(_))
    ));
    v.rotate_abort(&id, "svc", &rotation).await.unwrap();
    // A collection that cannot be written to refuses a rotation.
    v.set_managed(ManagedState::Unavailable {
        setting: "x".to_string(),
        problem: crate::vault::model::ManagedProblem::ReadOnly,
    });
    assert!(matches!(
        v.rotate_start(&id, "svc", next()).await,
        Err(FerroError::ManagedCollectionUnavailable(_))
    ));
    // Locked: no create either.
    v.set_locked(true);
    let new = crate::vault::model::NewLogin {
        name: "n".to_string(),
        username: None,
        uris: Vec::new(),
        password: next(),
        created_by: "k".to_string(),
        approval_required: true,
        collection_id: "coll-1".to_string(),
    };
    assert!(matches!(
        v.create_login(new).await,
        Err(FerroError::VaultLocked)
    ));
}

#[tokio::test]
async fn a_backend_that_unlocks_with_the_master_password_does_not_sign_itself_in() {
    let v = FakeVault::default();
    assert_eq!(v.self_unlock_mode(), None);
    let err = v.self_unlock().await.unwrap_err();
    assert!(
        matches!(&err, FerroError::UnlockFailed(m) if m.contains("master password")),
        "{err:?}"
    );
}
