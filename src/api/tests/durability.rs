//! A save that is renamed into place but whose directory cannot be synced
//! (a disk that starts failing while the server runs) is successful and says
//! it is not confirmed: `"durability": "uncertain"` in the admin answer and in
//! the change's event, `stores_unconfirmed` in the status, and the metric.
//! The next confirmed save of the store clears the status entry.
//!
//! The directory is made unsyncable the way `keys::tests` does it: write and
//! search permission, no read, so it can be written to and cannot be opened.

use super::*;
use crate::durability::test_lock_async;

const STATUS: &str = "/v1/admin/status";

async fn unconfirmed_in_status(app: &Router) -> Vec<String> {
    let (s, j) = admin(app, "GET", STATUS, None).await;
    assert_eq!(s, StatusCode::OK);
    j["stores_unconfirmed"]
        .as_array()
        .expect("the status always lists the stores")
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect()
}

#[tokio::test]
async fn a_confirmed_save_says_nothing_and_the_status_lists_no_such_store() {
    let _serial = test_lock_async().await;
    let dir = tempfile::tempdir().unwrap();
    let (app, state) = build_with("", 1000, Some(dir.path().join("agent_keys.json")));
    let (s, created) = admin(
        &app,
        "POST",
        "/v1/admin/keys",
        Some(r#"{"name":"agent","credentials":["*"],"methods":["*"]}"#),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    assert!(created.get("durability").is_none(), "{created}");
    let id = created["id"].as_str().unwrap();

    let (s, patched) = admin(
        &app,
        "PATCH",
        &format!("/v1/admin/keys/{id}"),
        Some(r#"{"methods":["GET"]}"#),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert!(patched.get("durability").is_none(), "{patched}");

    let (s, revoked) = admin(&app, "DELETE", &format!("/v1/admin/keys/{id}"), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(revoked, json!({"status": "revoked", "id": id}));

    for action in ["key_create", "key_policy_change", "key_revoke"] {
        let events = events_of(&state, action);
        assert_eq!(events.len(), 1, "{action}");
        assert!(events[0]["ferrowarden"]["details"]["durability"].is_null());
    }
    assert!(!unconfirmed_in_status(&app)
        .await
        .contains(&"agent_keys".to_string()));
}

#[cfg(unix)]
mod unsyncable {
    use super::*;
    use crate::api::tests::ssh_targets::{body, create, ed25519};
    use crate::durability::{failure_counts, unconfirmed};
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    /// A directory that cannot be synced while this is alive, whatever
    /// happens to the test.
    struct Unsyncable(PathBuf);

    impl Unsyncable {
        fn new(dir: &Path) -> Self {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o300)).unwrap();
            Self(dir.to_path_buf())
        }

        fn mend(&self) {
            std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
    }

    impl Drop for Unsyncable {
        fn drop(&mut self) {
            self.mend();
        }
    }

    /// As root (or with CAP_DAC_OVERRIDE) mode 0300 does not stop the
    /// directory from being opened and synced: the save is confirmed, and
    /// there is no uncertain save to test.
    fn runs_as_root() -> bool {
        // SAFETY: geteuid has no preconditions and cannot fail.
        unsafe { libc::geteuid() == 0 }
    }

    fn count(store: &str) -> u64 {
        failure_counts()
            .into_iter()
            .find(|(name, _)| *name == store)
            .unwrap()
            .1
    }

    fn detail<'a>(event: &'a serde_json::Value, key: &str) -> &'a serde_json::Value {
        &event["ferrowarden"]["details"][key]
    }

    #[tokio::test]
    async fn a_revoke_whose_directory_cannot_be_synced_is_done_and_says_so() {
        if runs_as_root() {
            return;
        }
        let _serial = test_lock_async().await;
        let dir = tempfile::tempdir().unwrap();
        let place = dir.path().join("keys");
        std::fs::create_dir(&place).unwrap();
        let (app, state) = build_with("", 1000, Some(place.join("agent_keys.json")));
        let (id, token) = make_agent(&app, "agent").await;
        assert!(!unconfirmed_in_status(&app)
            .await
            .contains(&"agent_keys".to_string()));
        let before = count("agent_keys");

        let broken = Unsyncable::new(&place);
        let (s, revoked) = admin(&app, "DELETE", &format!("/v1/admin/keys/{id}"), None).await;
        // Not an error: the key is revoked, in memory and in the file.
        assert_eq!(s, StatusCode::OK);
        assert_eq!(
            revoked,
            json!({"status": "revoked", "id": id, "durability": "uncertain"})
        );
        assert!(state.agent_keys.read().await.is_empty());
        let events = events_of(&state, "key_revoke");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["event"]["outcome"], "success");
        assert_eq!(detail(&events[0], "durability"), "uncertain");
        assert!(!all_events_text(&state).contains(&token));

        assert_eq!(count("agent_keys"), before + 1);
        assert!(unconfirmed().contains(&"agent_keys"));
        assert!(unconfirmed_in_status(&app)
            .await
            .contains(&"agent_keys".to_string()));
        assert!(!unconfirmed_in_status(&app)
            .await
            .contains(&"ssh_targets".to_string()));

        // A create and a policy change say it too.
        let (s, created) = admin(
            &app,
            "POST",
            "/v1/admin/keys",
            Some(r#"{"name":"two","credentials":["*"],"methods":["*"]}"#),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED);
        assert_eq!(created["durability"], "uncertain");
        let two = created["id"].as_str().unwrap().to_string();
        assert_eq!(
            detail(&events_of(&state, "key_create")[0], "durability"),
            "uncertain"
        );
        let (s, patched) = admin(
            &app,
            "PATCH",
            &format!("/v1/admin/keys/{two}"),
            Some(r#"{"methods":["GET"]}"#),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(patched["durability"], "uncertain");
        assert_eq!(patched["id"], two.as_str());
        assert_eq!(
            detail(&events_of(&state, "key_policy_change")[0], "durability"),
            "uncertain"
        );
        assert_eq!(count("agent_keys"), before + 3);

        // The next confirmed save of the store clears the entry, and says
        // nothing.
        broken.mend();
        let (s, revoked) = admin(&app, "DELETE", &format!("/v1/admin/keys/{two}"), None).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(revoked, json!({"status": "revoked", "id": two}));
        assert!(!unconfirmed_in_status(&app)
            .await
            .contains(&"agent_keys".to_string()));
        assert_eq!(count("agent_keys"), before + 3, "a count never goes back");
        let revokes = events_of(&state, "key_revoke");
        assert_eq!(revokes.len(), 2);
        assert!(detail(&revokes[0], "durability").is_null());
    }

    #[tokio::test]
    async fn an_ssh_target_change_whose_directory_cannot_be_synced_says_so() {
        if runs_as_root() {
            return;
        }
        let _serial = test_lock_async().await;
        let dir = tempfile::tempdir().unwrap();
        let place = dir.path().join("ssh");
        std::fs::create_dir(&place).unwrap();
        let file = place.join("ssh_targets.json");
        let (app, state) = build_configured("", 1000, None, |c| {
            c.ssh.targets_file = Some(file.clone());
        });
        let key = ed25519();
        let before = count("ssh_targets");

        // The first save makes the file; make the directory unsyncable after
        // it so that the lock file exists (it is made with the file).
        let (s, made) = create(&app, &body("a", "a.lab", "agent", &key)).await;
        assert_eq!(s, StatusCode::CREATED);
        assert!(made.get("durability").is_none(), "{made}");
        assert!(!unconfirmed_in_status(&app)
            .await
            .contains(&"ssh_targets".to_string()));

        let broken = Unsyncable::new(&place);
        let (s, made) = create(&app, &body("b", "b.lab", "agent", &key)).await;
        assert_eq!(s, StatusCode::CREATED);
        assert_eq!(made["durability"], "uncertain");
        assert_eq!(made["name"], "b");
        let creates = events_of(&state, "ssh_target_create");
        assert_eq!(detail(&creates[0], "durability"), "uncertain");
        assert!(detail(&creates[1], "durability").is_null());
        assert!(unconfirmed_in_status(&app)
            .await
            .contains(&"ssh_targets".to_string()));

        let (s, changed) = admin(
            &app,
            "PATCH",
            "/v1/admin/ssh/targets/b",
            Some(r#"{"port":2222}"#),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(changed["durability"], "uncertain");
        assert_eq!(changed["port"], 2222);
        assert_eq!(
            detail(&events_of(&state, "ssh_target_change")[0], "durability"),
            "uncertain"
        );

        let (s, gone) = admin(&app, "DELETE", "/v1/admin/ssh/targets/b", None).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(
            gone,
            json!({"status": "deleted", "name": "b", "durability": "uncertain"})
        );
        assert_eq!(
            detail(&events_of(&state, "ssh_target_delete")[0], "durability"),
            "uncertain"
        );
        assert_eq!(count("ssh_targets"), before + 3);

        // A change that is refused saves nothing and does not touch the
        // status; a confirmed save clears it.
        let (s, _) = admin(&app, "DELETE", "/v1/admin/ssh/targets/nope", None).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        assert!(unconfirmed().contains(&"ssh_targets"));
        broken.mend();
        let (s, gone) = admin(&app, "DELETE", "/v1/admin/ssh/targets/a", None).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(gone, json!({"status": "deleted", "name": "a"}));
        assert!(!unconfirmed_in_status(&app)
            .await
            .contains(&"ssh_targets".to_string()));
    }
}
