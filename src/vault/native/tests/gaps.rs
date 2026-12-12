//! Shapes a real Vaultwarden rarely sends, and the failure paths of unlocking,
//! syncing and rotating, with the log events made visible (a subscriber is
//! installed, so the fields of each event are really built).

use super::*;

/// Install a subscriber that throws everything away: a log event's fields are
/// built only when something listens.
fn listening() -> tracing::subscriber::DefaultGuard {
    tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(std::io::sink)
            .finish(),
    )
}

// ── Unlock ────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn key_derivation_settings_that_are_missing_or_incomplete_fail_the_unlock() {
    // An unknown kind, and Argon2id without its memory and parallelism.
    for kdf in [json!({"Kdf": 9}), json!({"Kdf": 1, "KdfIterations": 3})] {
        let h = harness_full(false, account(), Some(kdf), default_ciphers).await;
        let err = h.vault.unlock(pw()).await.unwrap_err();
        assert!(
            matches!(&err, FerroError::UnlockFailed(m) if m.contains("key derivation")),
            "{err:?}"
        );
        assert_eq!(h.vault.status().await.unwrap().status, "locked");
    }
}

#[tokio::test]
async fn an_organisation_key_that_cannot_be_unwrapped_leaves_its_items_out_and_a_sync_says_so() {
    let _log = listening();
    let mut acct = account();
    acct.org_key = "4.not-a-wrapped-key".to_string();
    let h = harness_full(false, acct, None, default_ciphers).await;
    h.vault.unlock(pw()).await.unwrap();
    let names: Vec<_> = h
        .vault
        .list_credentials()
        .await
        .unwrap()
        .map
        .keys()
        .cloned()
        .collect();
    assert!(names.contains(&"plain".to_string()));
    assert!(!names.contains(&"orgitem".to_string()), "{names:?}");
    // The next sync meets the same key and keeps the items out.
    h.mock.lock().unwrap().revision += 1;
    h.vault.sync().await.unwrap();
    let names: Vec<_> = h
        .vault
        .list_credentials()
        .await
        .unwrap()
        .map
        .keys()
        .cloned()
        .collect();
    assert!(!names.contains(&"orgitem".to_string()), "{names:?}");
}

#[tokio::test]
async fn a_private_key_that_is_not_a_key_leaves_the_organisation_items_out() {
    let _log = listening();
    let mut acct = account();
    acct.private_key = super::super::enc::test_support::encrypt2(&acct.user, b"not a der key");
    let h = harness_full(false, acct, None, default_ciphers).await;
    h.vault.unlock(pw()).await.unwrap();
    let names: Vec<_> = h
        .vault
        .list_credentials()
        .await
        .unwrap()
        .map
        .keys()
        .cloned()
        .collect();
    assert!(names.contains(&"plain".to_string()));
    assert!(!names.contains(&"orgitem".to_string()), "{names:?}");
}

// ── Reads of what is not there ────────────────────────────────────────────────

#[tokio::test]
async fn a_locked_vault_and_an_unknown_id_answer_plainly() {
    let h = harness().await;
    assert!(matches!(
        h.vault.excluded_items().await,
        Err(FerroError::VaultLocked)
    ));
    h.vault.unlock(pw()).await.unwrap();
    assert!(h.vault.excluded_items().await.is_ok());
    assert!(matches!(
        h.vault.get_field("nope", "api", "x").await,
        Err(FerroError::CredentialNotFound(_))
    ));
}

fn odd_items(a: &Account) -> Vec<Value> {
    let k = &a.user;
    vec![
        // Address entries that are null, blank, or a real one; fields with no
        // name, one linked to something other than the login, and a real one.
        login_item(
            "o1",
            k,
            "odd",
            json!({
                "login": {
                    "username": enc(k, "USER"), "password": enc(k, &item_pass("odd")),
                    "uris": [
                        {"uri": null, "match": null},
                        {"uri": enc(k, "   "), "match": null},
                        {"uri": enc(k, "https://a.example"), "match": null}
                    ]
                },
                "fields": [
                    {"name": null, "value": enc(k, "x"), "type": 0, "linkedId": null},
                    {"name": enc(k, "lnk"), "value": null, "type": 3, "linkedId": 5},
                    {"name": enc(k, "api"), "value": enc(k, field_text()), "type": 1, "linkedId": null}
                ]
            }),
        ),
        // A login with a username and nothing else.
        login_item(
            "o2",
            k,
            "nopass",
            json!({"login": {"username": enc(k, "USER"),
                "uris": [{"uri": enc(k, "https://a.example"), "match": null}]}}),
        ),
        // A match type that does not fit the format.
        login_item(
            "o3",
            k,
            "badmatch",
            json!({"login": {"password": enc(k, "x"),
                "uris": [{"uri": enc(k, "https://a.example"), "match": 300}]}}),
        ),
    ]
}

#[tokio::test]
async fn items_with_gaps_in_their_fields_and_addresses_are_read_for_what_they_have() {
    let h = harness_with(odd_items).await;
    h.vault.unlock(pw()).await.unwrap();
    let listing = h.vault.list_credentials().await.unwrap();
    // Null and blank addresses are not bindings; the real one is.
    assert_eq!(listing.map["odd"][0].uris, ["https://a.example"]);
    // The match type that does not fit leaves the item out, with its reason.
    assert!(!listing.map.contains_key("badmatch"));
    assert_eq!(listing.excluded.unwrap().counts["malformed_item"], 1);

    // A field with no name is skipped; the others still answer.
    let got = h.vault.get_field("o1", "api", "odd").await.unwrap();
    assert_eq!(got.as_str(), field_text());
    // A field linked to anything but the login's own values has none.
    assert!(matches!(
        h.vault.get_field("o1", "lnk", "odd").await,
        Err(FerroError::CredentialNotFound(_))
    ));
    // No pending value, and a login with no password or code to give.
    assert!(matches!(
        h.vault.get_value(Builtin::Next, "o1", "odd").await,
        Err(FerroError::CredentialNotFound(_))
    ));
    for which in [Builtin::Password, Builtin::Totp] {
        assert!(matches!(
            h.vault.get_value(which, "o2", "nopass").await,
            Err(FerroError::CredentialNotFound(_))
        ));
    }
}

// ── Rotation ──────────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_rejected_token_during_a_rotation_read_is_replaced_once_and_the_rotation_goes_on() {
    let h = managed_harness("Ferrowarden managed").await;
    h.vault.unlock(pw()).await.unwrap();
    let logins = h.mock.lock().unwrap().logins;
    h.mock.lock().unwrap().reject_once = true;
    h.vault
        .rotate_start(
            "c3",
            "orgitem",
            Zeroizing::new(generated_value().to_string()),
        )
        .await
        .unwrap();
    assert_eq!(h.mock.lock().unwrap().logins, logins + 1);
    assert_eq!(h.mock.lock().unwrap().puts.len(), 1);
}

#[tokio::test]
async fn a_server_error_reading_the_item_is_unavailable_not_gone() {
    let h = managed_harness("Ferrowarden managed").await;
    h.vault.unlock(pw()).await.unwrap();
    h.mock.lock().unwrap().get_status = Some(500);
    let err = h
        .vault
        .rotate_start(
            "c3",
            "orgitem",
            Zeroizing::new(generated_value().to_string()),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, FerroError::VaultUnavailable), "{err:?}");
    assert!(h.mock.lock().unwrap().puts.is_empty());
}

#[tokio::test]
async fn an_item_that_became_a_re_prompt_item_is_not_rotated() {
    let h = managed_harness("Ferrowarden managed").await;
    h.vault.unlock(pw()).await.unwrap();
    for c in &mut h.mock.lock().unwrap().ciphers {
        if c["id"] == "c3" {
            c["reprompt"] = json!(1);
        }
    }
    let err = h
        .vault
        .rotate_start(
            "c3",
            "orgitem",
            Zeroizing::new(generated_value().to_string()),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, FerroError::CredentialNotRotatable(_)),
        "{err:?}"
    );
    assert!(h.mock.lock().unwrap().puts.is_empty());
}

#[tokio::test]
async fn a_field_with_no_name_does_not_stop_a_rotation() {
    let h = managed_harness("Ferrowarden managed").await;
    h.vault.unlock(pw()).await.unwrap();
    for c in &mut h.mock.lock().unwrap().ciphers {
        if c["id"] == "c3" {
            c["fields"]
                .as_array_mut()
                .unwrap()
                .push(json!({"name": null, "value": null, "type": 0, "linkedId": null}));
        }
    }
    h.vault
        .rotate_start(
            "c3",
            "orgitem",
            Zeroizing::new(generated_value().to_string()),
        )
        .await
        .unwrap();
    assert_eq!(h.mock.lock().unwrap().puts.len(), 1);
}

#[tokio::test]
async fn a_create_for_another_collection_than_the_managed_one_is_refused_before_any_request() {
    let h = managed_harness("Ferrowarden managed").await;
    h.vault.unlock(pw()).await.unwrap();
    let mut login = new_login();
    login.collection_id = COLL_OTHER.to_string();
    let err = h.vault.create_login(login).await.unwrap_err();
    assert!(matches!(err, FerroError::InvalidRequest(_)), "{err:?}");
    assert!(h.mock.lock().unwrap().created.is_empty());
}

// ── The sync event's warnings, with a subscriber listening ───────────────────

#[test]
fn what_a_sync_leaves_out_and_misspellings_are_said_in_the_log() {
    let _log = listening();
    super::refresh_fills_the_credential_map_and_reports_exclusions_in_one_event();
    super::the_sync_reports_misspelt_approval_fields_once();
    super::a_hidden_password_is_reported_in_the_sync_event_without_names_or_values();
}

#[tokio::test]
async fn a_login_the_server_cannot_answer_is_unavailable_and_a_vault_with_no_api_key_is_a_config_error(
) {
    let mut h = harness().await;
    h.mock.lock().unwrap().fail = true;
    assert!(matches!(
        h.vault.unlock(pw()).await,
        Err(FerroError::VaultUnavailable)
    ));
    h.config.vault.credentials.client_id = None;
    let err = NativeVault::new(&h.config).err().expect("refused");
    assert!(matches!(err, FerroError::Config(_)), "{err:?}");
}

/// The credential map refuses an item with re-prompt on, but a request may
/// have been checked before a sync turned it on: the value read itself
/// refuses it, by the cipher it would decrypt, before anything is decrypted.
#[tokio::test]
async fn a_value_of_an_item_that_became_a_re_prompt_item_is_not_read() {
    let h = managed_harness("Ferrowarden managed").await;
    h.vault.unlock(pw()).await.unwrap();
    assert!(h
        .vault
        .read_value(Builtin::Password, "c3", "orgitem")
        .await
        .is_ok());
    {
        let mut m = h.mock.lock().unwrap();
        for c in &mut m.ciphers {
            if c["id"] == "c3" {
                c["reprompt"] = json!(1);
            }
        }
        // The vault changed: the next sync fetches it.
        m.revision += 1;
    }
    h.vault.sync().await.unwrap();
    let err = h
        .vault
        .read_value(Builtin::Password, "c3", "orgitem")
        .await
        .unwrap_err();
    assert!(matches!(err, FerroError::RepromptRequired(_)), "{err:?}");
    let err = h
        .vault
        .read_field("c3", "any", "orgitem")
        .await
        .unwrap_err();
    assert!(matches!(err, FerroError::RepromptRequired(_)), "{err:?}");
}
