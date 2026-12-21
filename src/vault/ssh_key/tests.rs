//! Reading an SSH key out of an item's text, and what the credential map says
//! about its approval. The backends' own tests (native, KV) cover the reads;
//! the proxy and API tests cover the refusal as a placeholder.

use russh::keys::ssh_key::LineEnding;
use russh::keys::Algorithm;

use super::test_support::{every_type, generate, openssh, passphrase_protected, public_line};
use super::*;
use crate::vault::fake::FakeVault;
use crate::vault::model::{CredentialEntry, ItemKind};

fn text(key: &PrivateKey, public: Option<String>) -> SshKeyText {
    SshKeyText {
        private: Zeroizing::new(openssh(key)),
        public,
        approval_required: false,
        approval_cap: ApprovalCap::Absent,
        windows: Default::default(),
        redact: Default::default(),
    }
}

#[test]
fn every_key_type_parses_with_and_without_its_public_key() {
    for (label, key) in every_type() {
        let parsed = parse("k", &text(&key, None)).unwrap_or_else(|e| panic!("{label}: {e}"));
        assert_eq!(parsed.public_key().key_data(), key.public_key().key_data());
        let parsed = parse("k", &text(&key, Some(public_line(&key))))
            .unwrap_or_else(|e| panic!("{label}: {e}"));
        assert_eq!(parsed.algorithm(), key.algorithm(), "{label}");
    }
}

// Bitwarden's SSH key items could hold an ML-DSA key as far as Ferrowarden
// goes: the stored text is client-encrypted, so the server cannot check it,
// and the ssh-key crate reads and writes both ML-DSA types.
#[test]
fn ml_dsa_keys_round_trip_through_the_parse_path() {
    for algorithm in [Algorithm::MlDsa87P384, Algorithm::MlDsa44Ed25519] {
        let key = generate(algorithm.clone());
        let pem = openssh(&key);
        assert!(pem.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
        let parsed = parse("k", &text(&key, Some(public_line(&key)))).unwrap();
        assert_eq!(parsed.algorithm(), algorithm);
        // Same key: it signs what the original's public key verifies.
        assert_eq!(parsed.public_key().key_data(), key.public_key().key_data());
        // And back out: the parsed key writes the same text.
        assert_eq!(
            parsed.to_openssh(LineEnding::LF).unwrap().as_str(),
            pem.as_str()
        );
    }
}

#[test]
fn line_endings_and_padding_do_not_matter() {
    let key = generate(Algorithm::Ed25519);
    let crlf = format!("\r\n  {}  \r\n", openssh(&key).replace('\n', "\r\n"));
    let t = SshKeyText {
        private: Zeroizing::new(crlf),
        public: Some(format!("  {}\n", public_line(&key))),
        approval_required: false,
        approval_cap: ApprovalCap::Absent,
        windows: Default::default(),
        redact: Default::default(),
    };
    assert!(parse("k", &t).is_ok());
}

/// The normalised copy of a key is written into one buffer of the original's
/// length and never moves: a reallocation would leave an unwiped copy of the
/// key in freed memory.
#[test]
fn the_normalised_key_is_one_buffer_that_never_grows() {
    for text in [
        "",
        "a",
        "\r\n",
        "a\r\nb\r\n",
        "\r\r\n\n",
        "no line endings",
        "x\ny\r\n",
    ] {
        let normal = normalized(text);
        assert_eq!(*normal, text.replace("\r\n", "\n"));
        assert_eq!(normal.capacity(), text.len(), "sized once, up front");
    }
    let key = generate(Algorithm::Ed25519);
    let crlf = openssh(&key).replace('\n', "\r\n");
    let normal = normalized(&crlf);
    assert_eq!(*normal, openssh(&key));
    assert_eq!(normal.capacity(), crlf.len());
}

#[test]
fn a_passphrase_protected_key_is_refused_by_name() {
    let key = generate(Algorithm::Ed25519);
    let protected = passphrase_protected(&key);
    assert!(PrivateKey::from_openssh(protected.as_bytes())
        .unwrap()
        .is_encrypted());
    let err = parse("deploy", &text_of(protected)).unwrap_err();
    assert!(matches!(err, SshKeyError::Encrypted(_)), "{err}");
    let message = err.to_string();
    assert!(message.contains("deploy") && message.contains("passphrase"));
}

#[test]
fn text_that_is_not_an_openssh_key_is_refused_without_echoing_it() {
    let marker = crate::test_values::random_secret();
    for bad in [
        String::new(),
        "   \n".to_string(),
        marker.clone(),
        format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{marker}\n-----END OPENSSH PRIVATE KEY-----"),
        // Another format (PKCS#8): not what Ferrowarden reads.
        format!("-----BEGIN PRIVATE KEY-----\n{marker}\n-----END PRIVATE KEY-----"),
    ] {
        let err = parse("k", &text_of(bad)).unwrap_err();
        assert!(
            matches!(
                err,
                SshKeyError::Unreadable(_) | SshKeyError::NoPrivateKey(_)
            ),
            "{err}"
        );
        assert!(!err.to_string().contains(&marker));
    }
}

fn text_of(private: String) -> SshKeyText {
    SshKeyText {
        private: Zeroizing::new(private),
        public: None,
        approval_required: false,
        approval_cap: ApprovalCap::Absent,
        windows: Default::default(),
        redact: Default::default(),
    }
}

#[test]
fn a_public_key_that_is_not_the_private_keys_is_refused() {
    let key = generate(Algorithm::Ed25519);
    let other = generate(Algorithm::Ed25519);
    let err = parse("k", &text(&key, Some(public_line(&other)))).unwrap_err();
    assert!(matches!(err, SshKeyError::PublicMismatch(_)), "{err}");
    // A different type under the same item is a mismatch too.
    let p384 = generate(Algorithm::Ecdsa {
        curve: russh::keys::EcdsaCurve::NistP384,
    });
    let err = parse("k", &text(&key, Some(public_line(&p384)))).unwrap_err();
    assert!(matches!(err, SshKeyError::PublicMismatch(_)), "{err}");
    let err = parse("k", &text(&key, Some("not a key".to_string()))).unwrap_err();
    assert!(matches!(err, SshKeyError::PublicUnreadable(_)), "{err}");
}

#[test]
fn an_empty_stored_public_key_is_no_public_key() {
    let key = generate(Algorithm::Ed25519);
    assert!(parse("k", &text(&key, Some("  ".to_string()))).is_ok());
}

#[test]
fn debug_output_shows_no_key() {
    let key = generate(Algorithm::Ed25519);
    let t = text(&key, None);
    assert!(!format!("{t:?}").contains("OPENSSH"));
}

// ── The credential map ────────────────────────────────────────────────────────

fn map_of(entries: Vec<(&str, CredentialEntry)>) -> CredentialMap {
    let mut map = CredentialMap::new();
    for (name, entry) in entries {
        map.entry(name.to_string()).or_default().push(entry);
    }
    map
}

#[test]
fn access_is_read_without_the_approval_field_and_write_with_it() {
    let mut write = CredentialEntry::ssh_key("w");
    write.approval_required = true;
    write.approval_cap = ApprovalCap::Minutes(10);
    let map = map_of(vec![("ro", CredentialEntry::ssh_key("r")), ("rw", write)]);

    let ro = ssh_key_access(&map, "ro").unwrap();
    assert_eq!(ro.class(), KeyClass::Read);
    assert_eq!(ro.id, "r");
    assert_eq!(ro.max_grant_minutes(60), 60);

    let rw = ssh_key_access(&map, "rw").unwrap();
    assert_eq!(rw.class(), KeyClass::Write);
    assert_eq!(rw.max_grant_minutes(60), 10);
    // A cap above the global maximum means every use needs its own approval.
    assert_eq!(rw.max_grant_minutes(5), 0);
}

#[test]
fn a_key_item_that_cannot_be_used_is_refused_by_name() {
    let mut reprompt = CredentialEntry::ssh_key("p");
    reprompt.reprompt = true;
    let map = map_of(vec![
        ("login", CredentialEntry::login("l", &["https://a.example"])),
        ("card", CredentialEntry::card("c", &["https://a.example"])),
        ("reprompt", reprompt),
        ("twice", CredentialEntry::ssh_key("t1")),
        ("twice", CredentialEntry::ssh_key("t2")),
    ]);
    assert!(matches!(
        ssh_key_access(&map, "missing"),
        Err(SshKeyError::NotFound(_))
    ));
    assert!(matches!(
        ssh_key_access(&map, "login"),
        Err(SshKeyError::NotSshKey(_))
    ));
    assert!(matches!(
        ssh_key_access(&map, "card"),
        Err(SshKeyError::NotSshKey(_))
    ));
    assert!(matches!(
        ssh_key_access(&map, "reprompt"),
        Err(SshKeyError::Reprompt(_))
    ));
    assert!(matches!(
        ssh_key_access(&map, "twice"),
        Err(SshKeyError::Ambiguous(_))
    ));
}

#[tokio::test]
async fn the_key_comes_from_the_vault_with_its_access() {
    let vault = FakeVault::default();
    let key = generate(Algorithm::Ed25519);
    let id = vault.add_item_with("docker1_ssh_rw", |e| {
        e.kind = ItemKind::SshKey;
        e.uris.clear();
        e.approval_required = true;
    });
    vault.set_ssh_key(&id, &openssh(&key), Some(&public_line(&key)));
    let map = vault.list_credentials().await.unwrap().map;

    let material = ssh_key(&vault, &map, "docker1_ssh_rw").await.unwrap();
    assert_eq!(material.access.class(), KeyClass::Write);
    assert_eq!(
        material.key.public_key().key_data(),
        key.public_key().key_data()
    );
    let shown = format!("{material:?}");
    assert!(shown.contains("docker1_ssh_rw") && !shown.contains("OPENSSH"));
    // No built-in value was read to get it.
    assert_eq!(vault.value_reads(), 0);

    // An item with no key stored is named, not a vault failure.
    let map = map_of(vec![("empty", CredentialEntry::ssh_key("id2"))]);
    assert!(matches!(
        ssh_key(&vault, &map, "empty").await,
        Err(SshKeyError::NoPrivateKey(_))
    ));
}

// The access comes from the same read as the key, not from the caller's map:
// a map planned before an item became a write key does not get its key.
#[tokio::test]
async fn access_that_changed_since_the_map_was_planned_refuses_the_read() {
    let vault = FakeVault::default();
    let key = generate(Algorithm::Ed25519);
    let id = vault.add_item_with("k", |e| {
        e.kind = ItemKind::SshKey;
        e.uris.clear();
    });
    vault.set_ssh_key(&id, &openssh(&key), None);
    let planned = vault.list_credentials().await.unwrap().map;

    // Unchanged: read.
    let ok = ssh_key(&vault, &planned, "k").await.unwrap();
    assert_eq!(ok.access.class(), KeyClass::Read);

    // Approval is switched on after the plan: refused, and no key is parsed.
    vault.edit_item(&id, |e| e.approval_required = true);
    assert!(matches!(
        ssh_key(&vault, &planned, "k").await,
        Err(SshKeyError::AccessChanged(_))
    ));
    // A caller that plans again gets it, as a write key.
    let fresh = vault.list_credentials().await.unwrap().map;
    assert_eq!(
        ssh_key(&vault, &fresh, "k").await.unwrap().access.class(),
        KeyClass::Write
    );

    // A changed cap alone is a change.
    vault.edit_item(&id, |e| e.approval_cap = ApprovalCap::Minutes(5));
    assert!(matches!(
        ssh_key(&vault, &fresh, "k").await,
        Err(SshKeyError::AccessChanged(_))
    ));
}

// A key whose redaction rules cannot be used is not read, even when the plan
// and the read agree on it: its runs could not be redacted as asked.
#[tokio::test]
async fn a_key_with_unusable_redaction_rules_is_refused_in_the_plan_and_the_read() {
    let vault = FakeVault::default();
    let key = generate(Algorithm::Ed25519);
    let id = vault.add_item_with("k", |e| {
        e.kind = ItemKind::SshKey;
        e.uris.clear();
        e.redact = crate::redact::ItemRedact::Invalid;
    });
    vault.set_ssh_key(&id, &openssh(&key), None);
    let map = vault.list_credentials().await.unwrap().map;
    assert!(matches!(
        ssh_key_access(&map, "k"),
        Err(SshKeyError::RedactInvalid(_))
    ));
    assert!(matches!(
        ssh_key(&vault, &map, "k").await,
        Err(SshKeyError::RedactInvalid(_))
    ));
    // A plan made before the field broke does not read the key either.
    vault.edit_item(&id, |e| e.redact = Default::default());
    let planned = vault.list_credentials().await.unwrap().map;
    vault.edit_item(&id, |e| e.redact = crate::redact::ItemRedact::Invalid);
    assert!(matches!(
        ssh_key(&vault, &planned, "k").await,
        Err(SshKeyError::RedactInvalid(_))
    ));
}

// ── The git key ───────────────────────────────────────────────────────────────

#[tokio::test]
async fn the_git_key_is_the_items_private_key_as_openssh_text() {
    let vault = FakeVault::default();
    let key = generate(Algorithm::Ed25519);
    let id = vault.add_item_with("git_deploy", |e| {
        e.kind = ItemKind::SshKey;
        e.uris.clear();
    });
    // Line endings and padding as a writer might leave them.
    let stored = format!("\r\n  {}  \r\n", openssh(&key).replace('\n', "\r\n"));
    vault.set_ssh_key(&id, &stored, Some(&public_line(&key)));
    let map = vault.list_credentials().await.unwrap().map;

    let text = git_key(&vault, &map, "git_deploy").await.unwrap();
    assert_eq!(&text[..], openssh(&key).as_bytes());
    assert!(PrivateKey::from_openssh(&text[..]).is_ok());
    // A key, not a placeholder: no built-in value was read.
    assert_eq!(vault.value_reads(), 0);
}

#[tokio::test]
async fn an_item_that_is_not_a_usable_ssh_key_is_not_a_git_key() {
    let vault = FakeVault::default();
    let marker = crate::test_values::random_secret();
    let key = generate(Algorithm::Ed25519);
    let mut reprompt = CredentialEntry::ssh_key("p");
    reprompt.reprompt = true;
    vault.set_ssh_key("enc", &passphrase_protected(&key), None);
    vault.set_ssh_key("junk", &marker, None);
    let map = map_of(vec![
        ("login", CredentialEntry::login("l", &["https://a.example"])),
        ("reprompt", reprompt),
        ("enc", CredentialEntry::ssh_key("enc")),
        ("junk", CredentialEntry::ssh_key("junk")),
        ("empty", CredentialEntry::ssh_key("empty")),
    ]);
    assert!(matches!(
        git_key(&vault, &map, "missing").await,
        Err(SshKeyError::NotFound(_))
    ));
    assert!(matches!(
        git_key(&vault, &map, "login").await,
        Err(SshKeyError::NotSshKey(_))
    ));
    assert!(matches!(
        git_key(&vault, &map, "reprompt").await,
        Err(SshKeyError::Reprompt(_))
    ));
    assert!(matches!(
        git_key(&vault, &map, "enc").await,
        Err(SshKeyError::Encrypted(_))
    ));
    assert!(matches!(
        git_key(&vault, &map, "empty").await,
        Err(SshKeyError::NoPrivateKey(_))
    ));
    let err = git_key(&vault, &map, "junk").await.unwrap_err();
    assert!(matches!(err, SshKeyError::Unreadable(_)), "{err}");
    assert!(!err.to_string().contains(&marker));
}

#[tokio::test]
async fn a_git_key_whose_access_changed_since_the_plan_is_not_read() {
    let vault = FakeVault::default();
    let key = generate(Algorithm::Ed25519);
    let id = vault.add_item_with("git_deploy", |e| {
        e.kind = ItemKind::SshKey;
        e.uris.clear();
    });
    vault.set_ssh_key(&id, &openssh(&key), None);
    let planned = vault.list_credentials().await.unwrap().map;
    vault.edit_item(&id, |e| e.approval_required = true);
    assert!(matches!(
        git_key(&vault, &planned, "git_deploy").await,
        Err(SshKeyError::AccessChanged(_))
    ));
}
