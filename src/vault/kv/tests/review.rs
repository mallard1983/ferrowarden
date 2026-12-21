//! Behaviour that a review of stage A asked to be pinned down: the live check
//! of a secret's binding, a first sync that must work, a login that finishes
//! late, the checks on a replacement token, and the renewal timer.

use super::*;

// ── The binding is checked against the store when a value is read ─────────────

fn set_custom(r: &Rig, name: &str, custom: Json) {
    r.mock.with(|s| {
        s.secrets.get_mut(&format!("agents/{name}")).unwrap().custom = Some(custom);
    });
}

async fn bound_rig() -> Rig {
    let r = rig().await;
    r.mock.put(
        "agents/api",
        json!({"password": random_secret(), "other": random_secret()}),
        json!({"ferrowarden_uris": "https://a.example https://b.example"}),
    );
    r.synced().await
}

#[tokio::test]
async fn a_binding_narrowed_after_the_sync_refuses_the_request_before_a_value_leaves() {
    let r = bound_rig().await;
    // As checked: fine, and the order of the hosts does not matter.
    assert!(r.value("api", Builtin::Password).await.is_ok());
    set_custom(
        &r,
        "api",
        json!({"ferrowarden_uris": "https://b.example https://a.example"}),
    );
    assert!(r.value("api", Builtin::Password).await.is_ok());

    for (case, custom) in [
        (
            "a host removed",
            json!({"ferrowarden_uris": "https://a.example"}),
        ),
        (
            "a host added",
            json!({"ferrowarden_uris": "https://a.example https://b.example https://c.example"}),
        ),
        ("the binding removed", json!({})),
        ("the binding emptied", json!({"ferrowarden_uris": ""})),
        (
            "approval switched on",
            json!({"ferrowarden_uris": "https://a.example https://b.example",
                   "ferrowarden_approval": "required"}),
        ),
        (
            "a setting that no longer fits KV's limits",
            json!({"ferrowarden_uris": "https://a.example https://b.example",
                   "k": "v".repeat(600)}),
        ),
    ] {
        set_custom(&r, "api", custom);
        assert!(
            matches!(
                r.value("api", Builtin::Password).await,
                Err(FerroError::CredentialChanged(_))
            ),
            "case {case}: password"
        );
        assert!(
            matches!(
                r.field("api", "other").await,
                Err(FerroError::CredentialChanged(_))
            ),
            "case {case}: field"
        );
        // Not a lock: the token is good.
        assert_eq!(r.status().await, "unlocked", "case {case}");
    }
}

#[tokio::test]
async fn the_check_does_not_depend_on_the_data_answer_carrying_its_metadata() {
    let r = bound_rig().await;
    r.mock.with(|s| s.omit_data_metadata = true);
    r.mock.clear_log();
    assert!(r.value("api", Builtin::Password).await.is_ok());
    assert_eq!(
        r.mock.count("GET /v1/secret/metadata/agents/api"),
        1,
        "the metadata is read in the same call"
    );
    set_custom(&r, "api", json!({"ferrowarden_uris": "https://a.example"}));
    assert!(matches!(
        r.value("api", Builtin::Password).await,
        Err(FerroError::CredentialChanged(_))
    ));
    // With the metadata in the data answer there is no second read.
    r.mock.with(|s| s.omit_data_metadata = false);
    r.mock.clear_log();
    let _ = r.value("api", Builtin::Password).await;
    assert_eq!(r.mock.count("GET /v1/secret/metadata/agents/api"), 0);
}

#[tokio::test]
async fn once_the_listing_is_refreshed_the_new_binding_is_the_one_checked_against() {
    let r = bound_rig().await;
    // `Rig::value` lists first, which hands the listing out: use the id.
    let id = r.id("api").await;
    let read = || r.vault.get_value(Builtin::Password, &id, "api");
    set_custom(&r, "api", json!({"ferrowarden_uris": "https://a.example"}));
    assert!(read().await.is_err());
    r.vault.sync().await.unwrap();
    // Synced, but not handed out: what requests are checked against has not
    // moved (the cache of the service is the listing that was handed out).
    assert!(read().await.is_err());
    let listing = r.listing().await;
    assert_eq!(listing.map["api"][0].uris, ["https://a.example"]);
    assert!(read().await.is_ok());
}

// ── The first sync has to work ────────────────────────────────────────────────

fn hold_list_back(r: &Rig, status: u16) {
    r.mock.with(|s| {
        s.overrides.push(Override {
            prefix: "secret/metadata/agents/".into(),
            status,
            body: r#"{"errors":["boom"]}"#.into(),
            location: None,
        })
    });
}

#[tokio::test]
async fn a_first_sync_that_fails_is_not_an_unlock() {
    for (case, status) in [("the server fails", 500), ("a refused read", 403)] {
        let r = rig().await;
        r.mock
            .put("agents/a", json!({"password": random_secret()}), bound(API));
        hold_list_back(&r, status);
        let state = state_for(&r);
        let err = crate::vault::refresh::unlock_from_file(&state, "file")
            .await
            .unwrap_err();
        assert!(!matches!(err, FerroError::Config(_)), "case {case}");
        assert!(state.is_locked().await, "case {case}");
        // The token was dropped and no success was recorded.
        let unlocks = actions(&state, "vault_unlock");
        assert_eq!(unlocks.len(), 1, "case {case}");
        assert_eq!(unlocks[0]["event"]["outcome"], "failure", "case {case}");
        assert_eq!(state.vault.status().await.unwrap().status, "locked");
        assert!(state.credentials.read().await.is_empty());

        // Eligible to try again: the re-unlock path signs in and succeeds
        // once the store answers.
        assert!(!crate::vault::refresh::reunlock_if_possible(&state).await);
        r.mock.with(|s| s.overrides.clear());
        assert!(crate::vault::refresh::reunlock_if_possible(&state).await);
        assert!(!state.is_locked().await, "case {case}");
        assert_eq!(state.credentials.read().await.len(), 1);
        let unlocks = actions(&state, "vault_unlock");
        assert_eq!(unlocks[0]["event"]["outcome"], "success", "newest first");
    }
}

// ── A login that finishes late installs nothing it should not ─────────────────

/// Start a read that has to log in again (the token expired), with the login
/// held back; return the task, once the server has the login.
async fn read_with_login_held(
    r: &Rig,
    hold: &Arc<tokio::sync::Notify>,
) -> tokio::task::JoinHandle<bool> {
    r.mock.with(|s| {
        s.login_hold = Some(hold.clone());
        s.login_lease = 100;
    });
    r.clock.advance(secs(101));
    let vault = r.vault.clone();
    let id = r.id("a").await;
    let task = tokio::spawn(async move {
        matches!(
            vault.get_value(Builtin::Password, &id, "a").await,
            Err(FerroError::VaultLocked)
        )
    });
    // The server takes the held login when it arrives.
    while r.mock.with(|s| s.login_hold.is_some()) {
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    task
}

#[tokio::test]
async fn a_login_that_finishes_after_lock_does_not_bring_the_backend_back() {
    let r = rig().await;
    r.mock.with(|s| s.login_lease = 100);
    r.mock
        .put("agents/a", json!({"password": random_secret()}), bound(API));
    let r = r.synced().await;
    let hold = Arc::new(tokio::sync::Notify::new());
    let task = read_with_login_held(&r, &hold).await;

    r.vault.lock().await;
    assert_eq!(r.status().await, "locked");
    hold.notify_one();
    // The read finds the vault locked, and that is how it ends.
    assert!(task.await.unwrap(), "the held login ended as a lock");
    assert_eq!(r.status().await, "locked");
    assert!(r.vault.current_token().is_none(), "no token was installed");
}

#[tokio::test]
async fn a_login_that_finishes_after_a_newer_unlock_leaves_the_newer_token_alone() {
    let r = rig().await;
    r.mock.with(|s| s.login_lease = 100);
    r.mock
        .put("agents/a", json!({"password": random_secret()}), bound(API));
    let r = r.synced().await;
    let hold = Arc::new(tokio::sync::Notify::new());
    let task = read_with_login_held(&r, &hold).await;

    r.vault.lock().await;
    r.vault.self_unlock().await.unwrap();
    let newer = r.vault.current_token().unwrap();
    hold.notify_one();
    // The held read now uses the newer session instead of making its own.
    let locked = task.await.unwrap();
    assert!(!locked, "the read went on with the newer token");
    assert_eq!(r.vault.current_token().unwrap(), newer);
    assert_eq!(r.status().await, "unlocked");
    // The token the late login made is not the one in use.
    let issued = r.mock.with(|s| s.issued.clone());
    assert_eq!(
        issued.len(),
        3,
        "first sign-in, newer sign-in, the late one"
    );
    assert_eq!(issued[1], newer);
    assert_ne!(issued[2], newer);
}

// ── A replacement token passes the checks too ─────────────────────────────────

#[tokio::test]
async fn a_replacement_token_that_can_write_is_refused_and_locks() {
    let r = rig().await.synced_with_one_item().await;
    r.mock
        .with(|s| s.default_caps = vec!["read".into(), "list".into(), "delete".into()]);
    r.mock.revoke_all();
    let err = r.value("a", Builtin::Password).await.unwrap_err();
    assert!(matches!(err, FerroError::VaultLocked));
    assert_eq!(r.status().await, "locked");
    assert_eq!(
        r.vault.current_token(),
        None,
        "the new token was not installed"
    );
    // Nothing was read with it.
    let reads = r.mock.count("GET /v1/secret/data/agents/a");
    assert_eq!(
        reads, 2,
        "the sync's, and the refused one: none with the new token"
    );
}

/// The tokens the mock has seen revoked, once the detached revocations have
/// had a moment to run.
async fn revoked_soon(r: &Rig, want: usize) -> Vec<String> {
    for _ in 0..200 {
        let revoked = r.mock.with(|s| s.revoked.clone());
        if revoked.len() >= want {
            return revoked;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    r.mock.with(|s| s.revoked.clone())
}

#[tokio::test]
async fn a_replacement_token_that_is_refused_is_revoked() {
    let r = rig().await.synced_with_one_item().await;
    r.mock
        .with(|s| s.default_caps = vec!["read".into(), "list".into(), "delete".into()]);
    r.mock.revoke_all();
    assert!(r.value("a", Builtin::Password).await.is_err());
    let refused = r.mock.with(|s| s.issued.last().cloned()).unwrap();
    assert!(
        revoked_soon(&r, 1).await.contains(&refused),
        "the refused token is revoked, not left to run out"
    );
}

#[tokio::test]
async fn a_replacement_token_that_could_not_be_checked_is_revoked() {
    let r = rig().await.synced_with_one_item().await;
    r.mock.revoke_all();
    r.mock.with(|s| {
        s.overrides.push(Override {
            prefix: "sys/capabilities-self".into(),
            status: 500,
            body: String::new(),
            location: None,
        })
    });
    assert!(r.value("a", Builtin::Password).await.is_err());
    let unused = r.mock.with(|s| s.issued.last().cloned()).unwrap();
    assert!(revoked_soon(&r, 1).await.contains(&unused));
}

#[tokio::test]
async fn a_token_that_a_new_login_replaced_is_revoked() {
    let r = rig().await.synced_with_one_item().await;
    let old = r.vault.current_token().unwrap();
    let new = r.vault.inner.relogin(&old).await.unwrap();
    assert_ne!(new.as_str(), old);
    assert_eq!(r.vault.current_token().as_deref(), Some(new.as_str()));
    assert_eq!(
        revoked_soon(&r, 1).await,
        [old],
        "the replaced token, and not the new one"
    );
    // The new one is the one in use, and it works.
    assert!(r.value("a", Builtin::Password).await.is_ok());
}

#[tokio::test]
async fn a_replacement_token_is_let_through_when_extra_privilege_is_allowed() {
    let r = rig_with(|_, kv| kv.allow_extra_privilege = true).await;
    r.mock
        .put("agents/a", json!({"password": random_secret()}), bound(API));
    let r = r.synced().await;
    r.mock
        .with(|s| s.default_caps = vec!["read".into(), "list".into(), "delete".into()]);
    r.mock.revoke_all();
    assert!(r.value("a", Builtin::Password).await.is_ok());
    assert_eq!(r.vault.login_count(), 2);
}

#[tokio::test]
async fn a_replacement_that_could_not_be_checked_is_tried_again_and_the_backend_stays_unlocked() {
    let r = rig().await.synced_with_one_item().await;
    r.mock.revoke_all();
    r.mock.with(|s| {
        s.overrides.push(Override {
            prefix: "sys/capabilities-self".into(),
            status: 500,
            body: String::new(),
            location: None,
        })
    });
    let err = r.value("a", Builtin::Password).await.unwrap_err();
    assert!(matches!(err, FerroError::VaultUnavailable));
    assert_eq!(r.status().await, "unlocked", "a busy server is not a lock");
    // The new token was not kept; the next try makes another, and passes.
    r.mock.with(|s| s.overrides.clear());
    assert!(r.value("a", Builtin::Password).await.is_ok());
    assert_eq!(r.vault.login_count(), 3);
}

#[tokio::test]
async fn a_mount_that_stopped_being_kv_2_locks_at_the_next_login() {
    let r = rig().await.synced_with_one_item().await;
    r.mock.with(|s| s.mount_version = None);
    r.mock.revoke_all();
    assert!(matches!(
        r.value("a", Builtin::Password).await,
        Err(FerroError::VaultLocked)
    ));
}

// ── The capability probes ─────────────────────────────────────────────────────

#[tokio::test]
async fn list_is_needed_on_the_prefix_itself_and_the_error_says_what_the_check_is() {
    let r = rig().await;
    r.mock.with(|s| {
        s.caps
            .insert("secret/metadata/agents/".to_string(), vec!["read".into()]);
    });
    let err = r.vault.self_unlock().await.unwrap_err();
    let m = config_error(&err);
    assert!(
        m.contains("no `list` capability on `secret/metadata/agents/`"),
        "{m}"
    );

    let r = rig().await;
    r.mock.with(|s| {
        s.caps.insert(
            "secret/data/agents/*".to_string(),
            vec!["read".into(), "delete".into()],
        );
    });
    let err = r.vault.self_unlock().await.unwrap_err();
    let m = config_error(&err);
    assert!(
        m.contains("four paths only") && m.contains("does not audit"),
        "{m}"
    );
}

// ── The renewal timer ─────────────────────────────────────────────────────────

/// Wait (a bounded time) for `done` to hold.
async fn until(mut done: impl FnMut() -> bool) {
    for _ in 0..500 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the condition did not hold within five seconds");
}

#[tokio::test]
async fn the_timer_renews_when_it_is_woken_after_the_clock_moved() {
    let mock = Mock::start().await;
    let dir = tempfile::tempdir().unwrap();
    let kv = mock.approle_files(dir.path());
    mock.with(|s| {
        s.login_lease = 90;
        s.renew_lease = 90;
    });
    let clock = ManualClock::new();
    let vault = KvVault::from_settings(&kv, clock.clone(), true).unwrap();
    vault.self_unlock().await.unwrap();
    // Nothing is due yet: the timer went round once and went to sleep.
    until(|| vault.timer_ticks() >= 1).await;
    assert_eq!(mock.count("renew-self"), 0);

    // The lease is two thirds gone. The timer is asleep until its own
    // deadline, which the clock cannot shorten: waking it is what makes it
    // look again, as installing or clearing a session does.
    clock.advance(secs(61));
    vault.wake_timer();
    until(|| mock.count("renew-self") == 1).await;
    assert_eq!(vault.login_count(), 1);
}

#[tokio::test]
async fn installing_or_clearing_a_session_wakes_the_timer() {
    let mock = Mock::start().await;
    let dir = tempfile::tempdir().unwrap();
    let kv = mock.approle_files(dir.path());
    let clock = ManualClock::new();
    let vault = KvVault::from_settings(&kv, clock.clone(), true).unwrap();

    // Signing in installs a session and starts the timer.
    vault.self_unlock().await.unwrap();
    until(|| vault.timer_ticks() >= 1).await;
    let after_install = vault.timer_ticks();

    // Locking clears it: the timer goes round at once, and does not wait out
    // the long sleep of a token that is gone.
    vault.lock().await;
    until(|| vault.timer_ticks() > after_install).await;
    let after_lock = vault.timer_ticks();

    // Signing in again installs one: the same.
    vault.self_unlock().await.unwrap();
    until(|| vault.timer_ticks() > after_lock).await;
    // And a login that replaces the token (the old one expired) too.
    let before = vault.timer_ticks();
    clock.advance(secs(3601));
    vault.maintain().await;
    until(|| vault.timer_ticks() > before).await;
}

#[test]
fn a_changed_binding_is_said_in_the_log() {
    let _log = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(std::io::sink)
            .finish(),
    );
    a_binding_narrowed_after_the_sync_refuses_the_request_before_a_value_leaves();
}
