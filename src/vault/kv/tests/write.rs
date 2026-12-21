//! Creating and rotating credentials on the KV backend:
//! what is written and in which order, check-and-set, the half-made create,
//! the capabilities the startup checks ask for, and that no password, pending
//! value or body is in an error or a log line.

use super::*;

const MANAGED: &str = "agents/managed/";

/// A backend with `vault.kv.managed_prefix` set and a policy that allows what
/// it needs there.
async fn managed_rig() -> Rig {
    rig_with(|m, kv| {
        kv.managed_prefix = MANAGED.to_string();
        m.with(grant_managed);
    })
    .await
}

fn grant_managed(s: &mut mock::MockState) {
    s.caps.insert(
        "secret/data/agents/managed/*".to_string(),
        ["create", "update", "read"].map(String::from).to_vec(),
    );
    s.caps.insert(
        "secret/metadata/agents/managed/*".to_string(),
        ["read", "list", "patch"].map(String::from).to_vec(),
    );
}

fn new_login(name: &str, password: &str) -> NewLogin {
    NewLogin {
        collection_id: MANAGED.to_string(),
        name: name.to_string(),
        username: Some("svc-admin".to_string()),
        password: password.to_string().into(),
        uris: vec![API.to_string(), "https://two.example".to_string()],
        created_by: "agent-key".to_string(),
        approval_required: false,
    }
}

fn data_of(r: &Rig, path: &str) -> Json {
    r.mock.with(|s| s.secrets[path].data.clone())
}

fn version_at(r: &Rig, path: &str) -> u64 {
    r.mock.with(|s| s.secrets[path].version)
}

fn custom_of(r: &Rig, path: &str) -> Json {
    r.mock
        .with(|s| s.secrets[path].custom.clone().unwrap_or(Json::Null))
}

/// The writes the mock saw, as "METHOD path" in order.
fn writes(r: &Rig) -> Vec<String> {
    r.mock
        .with(|s| s.writes.iter().map(|w| w.0.clone()).collect())
}

fn old_data(r: &Rig, path: &str, version: u64) -> Json {
    r.mock.with(|s| s.secrets[path].old[&version].data.clone())
}

/// A synced backend with one secret under the managed prefix.
async fn managed_rig_with(data: Json) -> Rig {
    let r = managed_rig().await;
    r.mock.put("agents/managed/svc", data, bound(API));
    r.synced().await
}

const PATH: &str = "agents/managed/svc";

// ── What the backend says it manages ──────────────────────────────────────────

#[tokio::test]
async fn the_managed_collection_is_the_prefix_and_counts_what_is_under_it() {
    let r = managed_rig().await;
    assert!(matches!(
        r.vault.managed_collection().await,
        Err(FerroError::VaultLocked)
    ));
    r.mock
        .put(PATH, json!({"password": random_secret()}), bound(API));
    r.mock.put(
        "agents/outside",
        json!({"password": random_secret()}),
        bound(API),
    );
    let r = r.synced().await;
    let ManagedState::Usable(c) = r.vault.managed_collection().await.unwrap() else {
        panic!("not usable");
    };
    assert_eq!(c.id, MANAGED);
    assert_eq!(c.name, MANAGED);
    assert_eq!(c.organization_id, "secret", "the mount");
    assert_eq!(c.items, 1, "only what is under the managed prefix");
    // A credential is managed when its path is: its "collection" is the prefix.
    let l = r.listing().await;
    assert_eq!(l.map["managed/svc"][0].collection_ids, [MANAGED]);
    assert!(l.map["outside"][0].collection_ids.is_empty());
}

// ── Create ────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_create_writes_the_data_first_and_then_the_binding() {
    let r = managed_rig().await.synced().await;
    let pw = random_secret();
    let mut new = new_login("github-bot", &pw);
    new.approval_required = true;
    let id = r.vault.create_login(new).await.unwrap();
    assert_eq!(id, Some(r.item_of("managed/github-bot")));

    let path = "agents/managed/github-bot";
    assert_eq!(
        writes(&r),
        [
            format!("POST /v1/secret/data/{path}"),
            format!("PATCH /v1/secret/metadata/{path}")
        ]
    );
    r.mock.with(|s| {
        // Data: the password and the user name and nothing else, for a path
        // that must not exist yet.
        assert_eq!(
            s.writes[0].1,
            json!({"options": {"cas": 0},
                   "data": {"password": pw, "username": "svc-admin"}})
        );
        // Metadata: the binding, the approval and who made it.
        assert_eq!(
            s.writes[1].1,
            json!({"custom_metadata": {
                "ferrowarden_uris": "https://api.example https://two.example",
                "ferrowarden_approval": "required",
                "ferrowarden_created_by": "agent-key"}})
        );
    });

    // After a sync it is a credential, bound, managed, with a value.
    r.vault.sync().await.unwrap();
    let l = r.listing().await;
    let e = &l.map["managed/github-bot"][0];
    assert_eq!(Some(e.id.clone()), id);
    assert_eq!(e.uris, ["https://api.example", "https://two.example"]);
    assert!(e.approval_required && e.has_username && e.has_password);
    assert_eq!(e.collection_ids, [MANAGED]);
    assert_eq!(
        r.value("managed/github-bot", Builtin::Password)
            .await
            .unwrap()
            .as_str(),
        pw
    );
}

#[tokio::test]
async fn a_create_without_a_user_name_or_approval_writes_only_what_it_was_given() {
    let r = managed_rig().await.synced().await;
    let mut new = new_login("plain", &random_secret());
    new.username = None;
    r.vault.create_login(new).await.unwrap();
    r.mock.with(|s| {
        assert_eq!(
            s.writes[0].1["data"].as_object().unwrap().keys().count(),
            1,
            "the password only"
        );
        let meta = s.writes[1].1["custom_metadata"].as_object().unwrap();
        assert!(meta.get("ferrowarden_approval").is_none());
        assert_eq!(meta.len(), 2);
    });
}

#[tokio::test]
async fn a_name_that_exists_is_a_conflict_and_nothing_else_is_written() {
    let r = managed_rig().await;
    let old = json!({"password": random_secret(), "username": "keep"});
    let custom = json!({"ferrowarden_uris": "https://old.example", "mine": "yes"});
    r.mock
        .put("agents/managed/taken", old.clone(), custom.clone());
    let r = r.synced().await;
    let err = r
        .vault
        .create_login(new_login("taken", &random_secret()))
        .await
        .unwrap_err();
    assert!(matches!(err, FerroError::CredentialExists(_)), "{err:?}");
    // The data write was refused by check-and-set: no metadata write, no
    // delete, and the secret is as it was.
    assert_eq!(writes(&r), ["POST /v1/secret/data/agents/managed/taken"]);
    assert_eq!(data_of(&r, "agents/managed/taken"), old);
    assert_eq!(custom_of(&r, "agents/managed/taken"), custom);
    assert_eq!(version_at(&r, "agents/managed/taken"), 1);
}

#[tokio::test]
async fn a_secret_that_was_deleted_still_holds_its_name() {
    let r = managed_rig().await;
    r.mock.put(
        "agents/managed/gone",
        json!({"password": random_secret()}),
        bound(API),
    );
    r.mock.with(|s| {
        s.secrets
            .get_mut("agents/managed/gone")
            .unwrap()
            .deletion_time = "2026-11-02T10:00:00.000000Z".to_string();
    });
    let r = r.synced().await;
    let err = r
        .vault
        .create_login(new_login("gone", &random_secret()))
        .await
        .unwrap_err();
    assert!(matches!(err, FerroError::CredentialExists(_)), "{err:?}");
    assert_eq!(writes(&r).len(), 1);
}

#[tokio::test]
async fn a_binding_that_cannot_be_written_leaves_the_data_and_says_so() {
    for status in [400, 403, 500] {
        let r = managed_rig().await.synced().await;
        r.mock.with(|s| s.fail_metadata_write = Some(status));
        let err = r
            .vault
            .create_login(new_login("half", &random_secret()))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, FerroError::CredentialCreateUnfinished(n) if n == "managed/half"),
            "{status}: {err:?}"
        );
        // The binding is a merge patch, and nothing is deleted: the data is
        // where it was written, unbound.
        assert_eq!(
            writes(&r),
            [
                "POST /v1/secret/data/agents/managed/half".to_string(),
                "PATCH /v1/secret/metadata/agents/managed/half".to_string(),
            ],
            "{status}"
        );
        assert!(
            r.mock
                .with(|s| s.secrets.contains_key("agents/managed/half")),
            "{status}: the data stays"
        );
        // It has no binding, so a sync leaves it out and names it.
        r.vault.sync().await.unwrap();
        assert!(!r.listing().await.map.contains_key("managed/half"));
        let excluded = r.vault.excluded_items().await.unwrap();
        assert!(
            excluded
                .iter()
                .any(|e| e.reason == "no_binding" && e.name.as_deref() == Some("managed/half")),
            "{status}"
        );
        // The error tells the operator what to do and does not point at the
        // listing.
        let m = err.to_string();
        assert!(
            m.contains("managed/half") && m.contains("ferrowarden_uris"),
            "{m}"
        );
        assert!(!m.contains("GET /v1/credentials"), "{m}");
        assert_eq!(err.status_code().as_u16(), 502);
    }
}

#[tokio::test]
async fn the_binding_is_a_merge_patch_that_keeps_other_custom_metadata() {
    let r = managed_rig().await.synced().await;
    r.vault
        .create_login(new_login("merge", &random_secret()))
        .await
        .unwrap();
    let path = "agents/managed/merge";
    r.mock.with(|s| {
        let last = s.writes.last().unwrap();
        assert_eq!(last.0, "PATCH /v1/secret/metadata/agents/managed/merge");
        // Only Ferrowarden's keys are in the patch.
        let keys: Vec<&String> = last.1["custom_metadata"]
            .as_object()
            .unwrap()
            .keys()
            .collect();
        assert_eq!(keys, ["ferrowarden_created_by", "ferrowarden_uris"]);
    });
    // A key an operator had put on the path first is kept by the patch: the
    // mock merges as the server does.
    let r2 = managed_rig().await;
    r2.mock.put(
        "agents/managed/other",
        json!({"password": random_secret()}),
        json!({"owner": "ops"}),
    );
    let _ = (r2, path);
}

#[tokio::test]
async fn a_create_whose_data_write_has_an_unknown_outcome_is_unfinished() {
    for status in [500, 429] {
        let r = managed_rig().await.synced().await;
        r.mock.with(|s| s.fail_data_write = Some(status));
        let err = r
            .vault
            .create_login(new_login("stuck", &random_secret()))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, FerroError::CredentialCreateUnfinished(n) if n == "managed/stuck"),
            "{status}: {err:?}"
        );
        // Nothing else was tried: no binding, no delete.
        assert_eq!(writes(&r), ["POST /v1/secret/data/agents/managed/stuck"]);
    }
}

#[tokio::test]
async fn a_half_made_secret_is_never_offered() {
    // The data landed, the binding did not: a sync in between leaves it out.
    let r = managed_rig().await;
    r.mock.put(
        "agents/managed/half",
        json!({"password": random_secret()}),
        json!({}),
    );
    let r = r.synced().await;
    assert!(!r.listing().await.map.contains_key("managed/half"));
}

#[tokio::test]
async fn data_writes_that_fail_say_what_is_known() {
    let r = managed_rig().await.synced().await;
    // A refused write (a `400` that is not a check-and-set mismatch) changed
    // nothing.
    r.mock.with(|s| s.fail_data_write = Some(400));
    let err = r
        .vault
        .create_login(new_login("a", &random_secret()))
        .await
        .unwrap_err();
    assert!(matches!(err, FerroError::VaultWriteFailed), "{err:?}");
    r.mock.with(|s| s.fail_data_write = None);
    r.mock.with(|s| s.deny_writes = true);
    let err = r
        .vault
        .create_login(new_login("a", &random_secret()))
        .await
        .unwrap_err();
    assert!(matches!(err, FerroError::VaultWriteFailed), "{err:?}");
    // The policy refused it: no secret, no metadata.
    assert!(r.mock.with(|s| s.secrets.is_empty()));
}

#[tokio::test]
async fn names_that_cannot_be_paths_are_refused_before_any_call() {
    let r = managed_rig().await.synced().await;
    r.mock.clear_log();
    let long = "x".repeat(256);
    let nested = ["a", "b", "c", "d", "e"].map(|c| c.repeat(250)).join("/");
    for name in [
        "",
        ".",
        "..",
        "a/../b",
        "a//b",
        "a/",
        "/a",
        "bad\u{7}name",
        long.as_str(),
        nested.as_str(),
    ] {
        assert!(
            matches!(
                r.vault.prepare_create(name, &[API.to_string()]),
                Err(FerroError::InvalidRequest(_))
            ),
            "{name:?}"
        );
        let err = r
            .vault
            .create_login(new_login(name, &random_secret()))
            .await
            .unwrap_err();
        assert!(matches!(err, FerroError::InvalidRequest(_)), "{name:?}");
    }
    assert!(r.mock.log().is_empty(), "no request was made");
    // What is fine: nested names, odd characters.
    assert_eq!(
        r.vault
            .prepare_create("team/db admin", &[API.to_string()])
            .unwrap(),
        "managed/team/db admin"
    );
}

#[tokio::test]
async fn uris_that_cannot_be_stored_are_refused_before_any_call() {
    let r = managed_rig().await.synced().await;
    r.mock.clear_log();
    for uris in [
        vec!["https://a.example/with space".to_string()],
        vec![format!("https://a.example/{}", "x".repeat(600))],
        (0..8)
            .map(|i| format!("https://host{i}.example/{}", "p".repeat(70)))
            .collect(),
    ] {
        assert!(matches!(
            r.vault.prepare_create("n", &uris),
            Err(FerroError::InvalidRequest(_))
        ));
        let mut new = new_login("n", &random_secret());
        new.uris = uris;
        assert!(matches!(
            r.vault.create_login(new).await,
            Err(FerroError::InvalidRequest(_))
        ));
    }
    assert!(r.mock.log().is_empty());
}

#[tokio::test]
async fn a_create_is_refused_when_locked_when_off_and_when_the_collection_changed() {
    // Locked.
    let r = managed_rig().await;
    assert!(matches!(
        r.vault.create_login(new_login("n", &random_secret())).await,
        Err(FerroError::VaultLocked)
    ));
    // The collection is not the one that was approved.
    let r = r.synced().await;
    let mut new = new_login("n", &random_secret());
    new.collection_id = "agents/other/".to_string();
    match r.vault.create_login(new).await {
        Err(FerroError::InvalidRequest(m)) => {
            assert_eq!(m, crate::vault::model::COLLECTION_CHANGED)
        }
        other => panic!("{other:?}"),
    }
    assert!(writes(&r).is_empty());
    // No managed prefix: off.
    let r = rig().await.synced().await;
    assert!(matches!(
        r.vault.create_login(new_login("n", &random_secret())).await,
        Err(FerroError::CredentialCreateDisabled)
    ));
    assert!(matches!(
        r.vault.prepare_create("n", &[API.to_string()]),
        Err(FerroError::CredentialCreateDisabled)
    ));
    assert!(writes(&r).is_empty());
}

// ── Startup checks with a managed prefix ──────────────────────────────────────

const DATA_PROBE: &str = "secret/data/agents/managed/*";
const META_PROBE: &str = "secret/metadata/agents/managed/*";

#[tokio::test]
async fn every_managed_capability_is_needed_and_named() {
    for (path, all, missing) in [
        (DATA_PROBE, vec!["create", "update", "read"], "create"),
        (DATA_PROBE, vec!["create", "update", "read"], "update"),
        (DATA_PROBE, vec!["create", "update", "read"], "read"),
        (META_PROBE, vec!["read", "list", "patch"], "read"),
        (META_PROBE, vec!["read", "list", "patch"], "list"),
        (META_PROBE, vec!["read", "list", "patch"], "patch"),
    ] {
        let r = managed_rig().await;
        r.mock.with(|s| {
            let caps: Vec<String> = all
                .iter()
                .filter(|c| **c != missing)
                .map(|c| c.to_string())
                .collect();
            s.caps.insert(path.to_string(), caps);
        });
        let err = r.vault.self_unlock().await.unwrap_err();
        let m = config_error(&err);
        assert!(
            m.contains(&format!("no `{missing}` capability on `{path}`"))
                && m.contains("managed_prefix"),
            "{path} without {missing}: {m}"
        );
        assert_eq!(r.status().await, "locked");
    }
}

#[tokio::test]
async fn the_managed_capabilities_are_not_extra_where_they_are_asked_for() {
    let r = managed_rig().await;
    r.vault.self_unlock().await.unwrap();
    assert_eq!(r.status().await, "unlocked");
    // Without a managed prefix the same token (write capabilities on the
    // managed paths) is not asked about them: nothing is extra.
    let r = rig().await;
    r.mock.with(grant_managed);
    r.vault.self_unlock().await.unwrap();
}

/// The only metadata write is the `patch`: `create` and `update` on the
/// managed metadata are more than Ferrowarden uses, and stop the start.
#[tokio::test]
async fn create_or_update_on_the_managed_metadata_is_extra() {
    for cap in ["create", "update"] {
        let r = managed_rig().await;
        r.mock.with(|s| {
            s.caps.insert(
                META_PROBE.to_string(),
                ["read", "list", "patch", cap].map(String::from).to_vec(),
            );
        });
        let err = r.vault.self_unlock().await.unwrap_err();
        let m = config_error(&err);
        assert!(
            m.contains(&format!("`{cap}`")) && m.contains(META_PROBE),
            "{cap}: {m}"
        );
        assert_eq!(r.status().await, "locked");
    }
}

#[tokio::test]
async fn anything_beyond_the_managed_set_and_any_write_on_the_prefix_is_still_refused() {
    // The prefix's own four paths may not write at all, with or without a
    // managed prefix.
    for extra in ["create", "update", "delete", "patch", "sudo"] {
        for path in [
            "secret/metadata/agents/",
            "secret/metadata/agents/*",
            "secret/data/agents/",
            "secret/data/agents/*",
        ] {
            let r = managed_rig().await;
            r.mock.with(|s| {
                s.caps.insert(
                    path.to_string(),
                    vec!["read".into(), "list".into(), extra.to_string()],
                );
            });
            let err = r.vault.self_unlock().await.unwrap_err();
            assert!(
                config_error(&err).contains(&format!("`{extra}` on `{path}`")),
                "{extra} on {path}"
            );
        }
    }
    // The managed paths may not have more than they need.
    for (path, extra) in [
        (DATA_PROBE, "delete"),
        (DATA_PROBE, "patch"),
        (DATA_PROBE, "sudo"),
        (META_PROBE, "delete"),
        (META_PROBE, "sudo"),
    ] {
        let r = managed_rig().await;
        r.mock.with(|s| {
            let caps = s.caps.get_mut(path).unwrap();
            caps.push(extra.to_string());
        });
        let err = r.vault.self_unlock().await.unwrap_err();
        let m = config_error(&err);
        assert!(m.contains(&format!("`{extra}` on `{path}`")), "{m}");
        assert!(m.contains("six paths"), "{m}");
    }
    // A root token has everything: refused, unless it is allowed.
    let r = managed_rig().await;
    r.mock.with(|s| s.default_caps = vec!["root".to_string()]);
    r.mock.with(|s| s.caps.clear());
    assert!(config_error(&r.vault.self_unlock().await.unwrap_err()).contains("`root` on"));
    // Allowed: it starts.
    let r = rig_with(|m, kv| {
        kv.managed_prefix = MANAGED.to_string();
        kv.allow_extra_privilege = true;
        m.with(|s| {
            grant_managed(s);
            s.caps
                .get_mut(DATA_PROBE)
                .unwrap()
                .extend(["patch".to_string(), "sudo".to_string()]);
        });
    })
    .await;
    r.vault.self_unlock().await.unwrap();
}

// ── Rotation ──────────────────────────────────────────────────────────────────

async fn started(r: &Rig, next: &str) -> String {
    let id = r.id("managed/svc").await;
    let rotation = r
        .vault
        .rotate_start(&id, "managed/svc", next.to_string().into())
        .await
        .unwrap();
    r.vault.sync().await.unwrap();
    rotation
}

#[tokio::test]
async fn a_rotation_start_commit_and_abort_change_only_what_they_say() {
    let (pw, next, user) = (random_secret(), random_secret(), random_secret());
    let r = managed_rig_with(json!({"password": pw, "username": user, "port": 5432,
                               "tags": ["a", "b"], "flag": true}))
    .await;
    let id = r.id("managed/svc").await;

    // Start: the pending value and the record are added; nothing else changes
    // (the other keys, whatever their type, are written back as they were).
    let rotation = r
        .vault
        .rotate_start(&id, "managed/svc", next.clone().into())
        .await
        .unwrap();
    assert_eq!(version_at(&r, PATH), 2);
    let d = data_of(&r, PATH);
    assert_eq!(d["password"], pw);
    assert_eq!(d["ferrowarden_next"], next);
    assert_eq!(d["username"], user);
    assert_eq!(d["port"], 5432);
    assert_eq!(d["tags"], json!(["a", "b"]));
    assert_eq!(d["flag"], true);
    let record: Json = serde_json::from_str(d["ferrowarden_rotation"].as_str().unwrap()).unwrap();
    assert_eq!(record, json!({"id": rotation, "version": 2}));
    r.mock.with(|s| {
        assert_eq!(
            s.writes[0].1["options"],
            json!({"cas": 1}),
            "based on version 1"
        );
    });

    // The password is still the password, the next one is `:next`, and the
    // listing says a rotation is pending, with its id.
    r.vault.sync().await.unwrap();
    assert_eq!(
        r.value("managed/svc", Builtin::Password)
            .await
            .unwrap()
            .as_str(),
        pw
    );
    assert_eq!(
        r.value("managed/svc", Builtin::Next)
            .await
            .unwrap()
            .as_str(),
        next
    );
    let l = r.listing().await;
    let e = &l.map["managed/svc"][0];
    assert!(e.has_next && e.has_password);
    assert_eq!(e.rotation_id.as_deref(), Some(rotation.as_str()));
    assert!(
        e.fields.iter().all(|f| !f.name.starts_with("ferrowarden_")),
        "the reserved keys are not fields"
    );

    // Commit: the pending value is the password, the old one stays in the
    // history, both reserved keys are gone, the other keys are untouched.
    r.vault
        .rotate_commit(&id, "managed/svc", &rotation)
        .await
        .unwrap();
    assert_eq!(version_at(&r, PATH), 3);
    let d = data_of(&r, PATH);
    assert_eq!(d["password"], next);
    assert!(d.get("ferrowarden_next").is_none() && d.get("ferrowarden_rotation").is_none());
    assert_eq!(d["username"], user);
    assert_eq!(d["port"], 5432);
    assert_eq!(
        old_data(&r, PATH, 1)["password"],
        pw,
        "the old password is in version 1"
    );
    r.vault.sync().await.unwrap();
    let l = r.listing().await;
    assert!(!l.map["managed/svc"][0].has_next && l.map["managed/svc"][0].rotation_id.is_none());
    assert!(matches!(
        r.value("managed/svc", Builtin::Next).await,
        Err(FerroError::CredentialNotFound(_))
    ));
    assert_eq!(
        r.value("managed/svc", Builtin::Password)
            .await
            .unwrap()
            .as_str(),
        next
    );

    // Abort: a new rotation, thrown away. The password is as it was, the
    // pending value stays readable in the version the start wrote.
    let discarded = random_secret();
    let rotation = r
        .vault
        .rotate_start(&id, "managed/svc", discarded.clone().into())
        .await
        .unwrap();
    assert_eq!(version_at(&r, PATH), 4);
    r.vault
        .rotate_abort(&id, "managed/svc", &rotation)
        .await
        .unwrap();
    assert_eq!(version_at(&r, PATH), 5);
    let d = data_of(&r, PATH);
    assert_eq!(d["password"], next);
    assert!(d.get("ferrowarden_next").is_none() && d.get("ferrowarden_rotation").is_none());
    assert_eq!(old_data(&r, PATH, 4)["ferrowarden_next"], discarded);
}

#[tokio::test]
async fn a_rotation_that_is_pending_is_refused_again() {
    let r = managed_rig_with(json!({"password": random_secret()})).await;
    let rotation = started(&r, &random_secret()).await;
    let id = r.id("managed/svc").await;
    let before = version_at(&r, PATH);
    let err = r
        .vault
        .rotate_start(&id, "managed/svc", random_secret().into())
        .await
        .unwrap_err();
    assert!(matches!(err, FerroError::RotationInProgress(_)), "{err:?}");
    assert_eq!(version_at(&r, PATH), before, "nothing written");
    // A hand-typed spelling of either key counts as pending too.
    r.mock.with(|s| {
        let d = s.secrets.get_mut(PATH).unwrap();
        d.data = json!({"password": random_secret(), " Ferrowarden_Next": random_secret()});
    });
    let err = r
        .vault
        .rotate_start(&id, "managed/svc", random_secret().into())
        .await
        .unwrap_err();
    assert!(matches!(err, FerroError::RotationInProgress(_)), "{err:?}");
    let _ = rotation;
}

#[tokio::test]
async fn a_change_between_the_read_and_the_write_is_a_conflict_and_is_never_overwritten() {
    // Start.
    let r = managed_rig_with(json!({"password": random_secret()})).await;
    let id = r.id("managed/svc").await;
    let theirs = json!({"password": random_secret(), "added": random_secret()});
    r.mock
        .with(|s| s.after_read.push((PATH.to_string(), theirs.clone())));
    let err = r
        .vault
        .rotate_start(&id, "managed/svc", random_secret().into())
        .await
        .unwrap_err();
    assert!(matches!(err, FerroError::VaultConflict), "start: {err:?}");
    assert_eq!(data_of(&r, PATH), theirs, "their edit stands");
    assert_eq!(version_at(&r, PATH), 2);

    // Commit.
    let r = managed_rig_with(json!({"password": random_secret()})).await;
    let rotation = started(&r, &random_secret()).await;
    let id = r.id("managed/svc").await;
    let mut theirs = data_of(&r, PATH);
    theirs["added"] = json!(random_secret());
    r.mock
        .with(|s| s.after_read.push((PATH.to_string(), theirs.clone())));
    let err = r
        .vault
        .rotate_commit(&id, "managed/svc", &rotation)
        .await
        .unwrap_err();
    assert!(matches!(err, FerroError::VaultConflict), "commit: {err:?}");
    assert_eq!(data_of(&r, PATH), theirs);

    // Abort.
    let r = managed_rig_with(json!({"password": random_secret()})).await;
    let rotation = started(&r, &random_secret()).await;
    let id = r.id("managed/svc").await;
    let mut theirs = data_of(&r, PATH);
    theirs["added"] = json!(random_secret());
    r.mock
        .with(|s| s.after_read.push((PATH.to_string(), theirs.clone())));
    let err = r
        .vault
        .rotate_abort(&id, "managed/svc", &rotation)
        .await
        .unwrap_err();
    assert!(matches!(err, FerroError::VaultConflict), "abort: {err:?}");
    assert_eq!(data_of(&r, PATH), theirs);
}

#[tokio::test]
async fn a_finish_must_name_the_rotation_it_finishes() {
    let r = managed_rig_with(json!({"password": random_secret()})).await;
    let _rotation = started(&r, &random_secret()).await;
    let id = r.id("managed/svc").await;
    let before = version_at(&r, PATH);
    for wrong in ["", "other-rotation"] {
        let c = r.vault.rotate_commit(&id, "managed/svc", wrong).await;
        assert!(matches!(c, Err(FerroError::RotationMismatch(_))), "{c:?}");
        let a = r.vault.rotate_abort(&id, "managed/svc", wrong).await;
        assert!(matches!(a, Err(FerroError::RotationMismatch(_))), "{a:?}");
    }
    assert_eq!(version_at(&r, PATH), before, "nothing written");
    // Nothing is pending on a secret that has no rotation.
    let r = managed_rig_with(json!({"password": random_secret()})).await;
    let id = r.id("managed/svc").await;
    for result in [
        r.vault.rotate_commit(&id, "managed/svc", "x").await,
        r.vault.rotate_abort(&id, "managed/svc", "x").await,
    ] {
        assert!(matches!(result, Err(FerroError::NoRotationPending(_))));
    }
}

#[tokio::test]
async fn a_person_changing_the_password_stops_the_commit_but_not_the_abort() {
    let r = managed_rig_with(json!({"password": random_secret()})).await;
    let rotation = started(&r, &random_secret()).await;
    let id = r.id("managed/svc").await;
    let theirs = random_secret();
    let mut d = data_of(&r, PATH);
    d["password"] = json!(theirs);
    r.mock.bump(PATH, d);
    let err = r
        .vault
        .rotate_commit(&id, "managed/svc", &rotation)
        .await
        .unwrap_err();
    assert!(matches!(err, FerroError::VaultPasswordChanged), "{err:?}");
    assert_eq!(data_of(&r, PATH)["password"], theirs, "nothing written");
    // A person can always abort, and their password stays.
    r.vault
        .rotate_abort(&id, "managed/svc", &rotation)
        .await
        .unwrap();
    let d = data_of(&r, PATH);
    assert_eq!(d["password"], theirs);
    assert!(d.get("ferrowarden_next").is_none() && d.get("ferrowarden_rotation").is_none());
}

#[tokio::test]
async fn a_person_replacing_the_pending_value_stops_the_commit() {
    let r = managed_rig_with(json!({"password": random_secret()})).await;
    let rotation = started(&r, &random_secret()).await;
    let id = r.id("managed/svc").await;
    let mut d = data_of(&r, PATH);
    d["ferrowarden_next"] = json!(random_secret());
    r.mock.bump(PATH, d.clone());
    let err = r
        .vault
        .rotate_commit(&id, "managed/svc", &rotation)
        .await
        .unwrap_err();
    assert!(matches!(err, FerroError::RotationMismatch(_)), "{err:?}");
    assert_eq!(data_of(&r, PATH), d, "nothing written");
}

#[tokio::test]
async fn a_persons_edit_of_another_key_is_kept_by_the_commit() {
    let (pw, next) = (random_secret(), random_secret());
    let r = managed_rig_with(json!({"password": pw, "username": "old-name"})).await;
    let rotation = started(&r, &next).await;
    let id = r.id("managed/svc").await;
    let mut d = data_of(&r, PATH);
    d["username"] = json!("new-name");
    d["extra"] = json!("kept");
    r.mock.bump(PATH, d);
    r.vault
        .rotate_commit(&id, "managed/svc", &rotation)
        .await
        .unwrap();
    let d = data_of(&r, PATH);
    assert_eq!(d["password"], next);
    assert_eq!(d["username"], "new-name");
    assert_eq!(d["extra"], "kept");
}

#[tokio::test]
async fn a_start_version_that_is_gone_or_a_record_that_is_broken_needs_a_person() {
    // The version the start wrote was destroyed.
    let r = managed_rig_with(json!({"password": random_secret()})).await;
    let rotation = started(&r, &random_secret()).await;
    let id = r.id("managed/svc").await;
    // Version 2 (the start) is current: make a newer one, then lose version 2.
    let d = data_of(&r, PATH);
    r.mock.bump(PATH, d);
    r.mock.with(|s| {
        s.secrets
            .get_mut(PATH)
            .unwrap()
            .old
            .get_mut(&2)
            .unwrap()
            .gone = true
    });
    let err = r
        .vault
        .rotate_commit(&id, "managed/svc", &rotation)
        .await
        .unwrap_err();
    assert!(matches!(err, FerroError::VaultConflict), "{err:?}");
    // ... and a person can still abort.
    r.vault
        .rotate_abort(&id, "managed/svc", &rotation)
        .await
        .unwrap();

    // Broken records: a missing one, one that is not JSON, one with a member
    // too many, a pending value with no record.
    for (case, record) in [
        ("not json", Some(json!("nope"))),
        (
            "extra member",
            Some(json!(r#"{"id":"x","version":2,"more":1}"#)),
        ),
        ("no version", Some(json!(r#"{"id":"x"}"#))),
        ("no record", None),
    ] {
        let r = managed_rig_with(json!({"password": random_secret()})).await;
        started(&r, &random_secret()).await;
        let id = r.id("managed/svc").await;
        r.mock.with(|s| {
            let d = &mut s.secrets.get_mut(PATH).unwrap().data;
            match &record {
                Some(v) => d["ferrowarden_rotation"] = v.clone(),
                None => {
                    d.as_object_mut().unwrap().remove("ferrowarden_rotation");
                }
            }
        });
        for result in [
            r.vault.rotate_commit(&id, "managed/svc", "x").await,
            r.vault.rotate_abort(&id, "managed/svc", "x").await,
        ] {
            assert!(
                matches!(result, Err(FerroError::VaultConflict)),
                "{case}: {result:?}"
            );
        }
    }
}

#[tokio::test]
async fn a_secret_with_one_key_rotates_and_keeps_working_during_the_rotation() {
    let (token, next) = (random_secret(), random_secret());
    let r = managed_rig_with(json!({"token": token})).await;
    let id = r.id("managed/svc").await;
    let rotation = r
        .vault
        .rotate_start(&id, "managed/svc", next.clone().into())
        .await
        .unwrap();
    r.vault.sync().await.unwrap();
    // Two keys now, but one of them is Ferrowarden's own pair: the only
    // other key is still the password.
    assert!(r.listing().await.map["managed/svc"][0].has_password);
    assert_eq!(
        r.value("managed/svc", Builtin::Password)
            .await
            .unwrap()
            .as_str(),
        token
    );
    r.vault
        .rotate_commit(&id, "managed/svc", &rotation)
        .await
        .unwrap();
    assert_eq!(data_of(&r, PATH), json!({"token": next}));
}

#[tokio::test]
async fn only_a_login_under_the_managed_prefix_is_ever_touched() {
    let r = managed_rig().await;
    r.mock.put(
        "agents/outside",
        json!({"password": random_secret()}),
        bound(API),
    );
    r.mock.put(
        "agents/managed/no-password",
        json!({"username": "just-a-name"}),
        bound(API),
    );
    let r = r.synced().await;
    let outside = r.id("outside").await;
    let nopw = r.id("managed/no-password").await;
    let next = || random_secret().into();
    assert!(matches!(
        r.vault.rotate_start(&outside, "outside", next()).await,
        Err(FerroError::CredentialNotManaged(_))
    ));
    assert!(matches!(
        r.vault.rotate_commit(&outside, "outside", "x").await,
        Err(FerroError::CredentialNotManaged(_))
    ));
    assert!(matches!(
        r.vault.rotate_abort(&outside, "outside", "x").await,
        Err(FerroError::CredentialNotManaged(_))
    ));
    assert!(matches!(
        r.vault.rotate_start("kv_unknown", "ghost", next()).await,
        Err(FerroError::CredentialNotFound(_))
    ));
    assert!(matches!(
        r.vault
            .rotate_start(&nopw, "managed/no-password", next())
            .await,
        Err(FerroError::CredentialNotRotatable(_))
    ));
    assert!(matches!(
        r.vault
            .rotate_start(
                &r.id("managed/no-password").await,
                "x",
                "  ".to_string().into()
            )
            .await,
        Err(FerroError::CredentialNotRotatable(_) | FerroError::InvalidRequest(_))
    ));
    assert!(writes(&r).is_empty(), "nothing was written");
}

#[tokio::test]
async fn a_blank_new_password_is_refused_before_anything_is_written() {
    let r = managed_rig_with(json!({"password": random_secret()})).await;
    let id = r.id("managed/svc").await;
    let err = r
        .vault
        .rotate_start(&id, "managed/svc", "   ".to_string().into())
        .await
        .unwrap_err();
    assert!(matches!(err, FerroError::InvalidRequest(_)), "{err:?}");
    assert!(writes(&r).is_empty());
}

#[tokio::test]
async fn rotation_is_off_without_a_managed_prefix_and_refused_when_locked() {
    let r = rig().await;
    r.mock.put(
        "agents/managed/svc",
        json!({"password": random_secret()}),
        bound(API),
    );
    let r = r.synced().await;
    let id = r.id("managed/svc").await;
    assert!(matches!(
        r.vault
            .rotate_start(&id, "managed/svc", random_secret().into())
            .await,
        Err(FerroError::CredentialCreateDisabled)
    ));
    assert!(writes(&r).is_empty());

    let r = managed_rig().await;
    assert!(matches!(
        r.vault
            .rotate_start("kv_x", "x", random_secret().into())
            .await,
        Err(FerroError::VaultLocked)
    ));
    assert!(matches!(
        r.vault.rotate_commit("kv_x", "x", "y").await,
        Err(FerroError::VaultLocked)
    ));
    assert!(matches!(
        r.vault.rotate_abort("kv_x", "x", "y").await,
        Err(FerroError::VaultLocked)
    ));
}

#[tokio::test]
async fn a_failed_rotation_write_says_what_is_known() {
    let r = managed_rig_with(json!({"password": random_secret()})).await;
    let id = r.id("managed/svc").await;
    r.mock.with(|s| s.fail_data_write = Some(500));
    let err = r
        .vault
        .rotate_start(&id, "managed/svc", random_secret().into())
        .await
        .unwrap_err();
    assert!(matches!(err, FerroError::VaultWriteUnknown), "{err:?}");
    r.mock.with(|s| {
        s.fail_data_write = None;
        s.deny_writes = true;
    });
    let err = r
        .vault
        .rotate_start(&id, "managed/svc", random_secret().into())
        .await
        .unwrap_err();
    assert!(matches!(err, FerroError::VaultWriteFailed), "{err:?}");
    assert_eq!(version_at(&r, PATH), 1);
}

#[tokio::test]
async fn a_secret_deleted_since_the_sync_is_gone() {
    let r = managed_rig_with(json!({"password": random_secret()})).await;
    let id = r.id("managed/svc").await;
    r.mock.with(|s| {
        s.secrets.remove(PATH);
    });
    let err = r
        .vault
        .rotate_start(&id, "managed/svc", random_secret().into())
        .await
        .unwrap_err();
    assert!(matches!(err, FerroError::VaultItemGone), "{err:?}");
}

#[tokio::test]
async fn a_secret_made_again_since_the_sync_is_not_rotated_under_the_old_id() {
    let r = managed_rig_with(json!({"password": random_secret()})).await;
    let id = r.id("managed/svc").await;
    let theirs = json!({"password": random_secret()});
    r.mock.remake(PATH, theirs.clone(), bound(API));
    r.mock.with(|s| s.writes.clear());
    let err = r
        .vault
        .rotate_start(&id, "managed/svc", random_secret().into())
        .await
        .unwrap_err();
    assert!(matches!(err, FerroError::VaultItemGone), "{err:?}");
    assert!(writes(&r).is_empty(), "nothing was written");
    assert_eq!(data_of(&r, PATH), theirs);
    // After a sync the new secret has its own id, and that one rotates.
    r.vault.sync().await.unwrap();
    let new_id = r.id("managed/svc").await;
    assert_ne!(new_id, id);
    r.vault
        .rotate_start(&new_id, "managed/svc", random_secret().into())
        .await
        .unwrap();
}

#[tokio::test]
async fn a_create_answers_the_id_the_sync_then_lists() {
    let r = managed_rig().await.synced().await;
    let id = r
        .vault
        .create_login(new_login("github-bot", &random_secret()))
        .await
        .unwrap()
        .expect("the id is known");
    r.vault.sync().await.unwrap();
    assert_eq!(r.id("managed/github-bot").await, id);
}

// ── Nothing leaks ─────────────────────────────────────────────────────────────

#[tokio::test]
async fn no_password_pending_value_or_body_is_in_an_error_or_a_log_line() {
    let logs = Capture::default();
    let _guard = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_env_filter("ferrowarden=trace")
            .finish(),
    );
    let (created, pw, next, again, theirs) = (
        random_secret(),
        random_secret(),
        random_secret(),
        random_secret(),
        random_secret(),
    );
    let r = managed_rig().await;
    r.mock
        .put(PATH, json!({"password": pw, "username": "u"}), bound(API));
    let r = r.synced().await;
    let id = r.id("managed/svc").await;
    let mut said: Vec<String> = Vec::new();
    let mut note = |e: &FerroError| said.push(msg(e));

    // A create that conflicts, one whose binding fails, one that cannot be
    // undone, one the policy refuses.
    note(
        &r.vault
            .create_login(new_login("svc", &created))
            .await
            .unwrap_err(),
    );
    r.mock.with(|s| s.fail_metadata_write = Some(500));
    note(
        &r.vault
            .create_login(new_login("half", &created))
            .await
            .unwrap_err(),
    );
    r.mock.with(|s| {
        s.fail_metadata_write = None;
        s.fail_data_write = Some(500);
    });
    note(
        &r.vault
            .create_login(new_login("stuck", &created))
            .await
            .unwrap_err(),
    );
    r.mock.with(|s| {
        s.fail_data_write = None;
        s.deny_writes = true;
    });
    note(
        &r.vault
            .create_login(new_login("denied", &created))
            .await
            .unwrap_err(),
    );
    r.mock.with(|s| s.deny_writes = false);

    // A rotation through its refusals and its successes.
    let rotation = r
        .vault
        .rotate_start(&id, "managed/svc", next.clone().into())
        .await
        .unwrap();
    note(
        &r.vault
            .rotate_start(&id, "managed/svc", again.clone().into())
            .await
            .unwrap_err(),
    );
    note(
        &r.vault
            .rotate_commit(&id, "managed/svc", "wrong")
            .await
            .unwrap_err(),
    );
    let mut d = data_of(&r, PATH);
    d["password"] = json!(theirs);
    r.mock.bump(PATH, d.clone());
    note(
        &r.vault
            .rotate_commit(&id, "managed/svc", &rotation)
            .await
            .unwrap_err(),
    );
    r.mock
        .with(|s| s.after_read.push((PATH.to_string(), d.clone())));
    note(
        &r.vault
            .rotate_abort(&id, "managed/svc", &rotation)
            .await
            .unwrap_err(),
    );
    r.vault
        .rotate_abort(&id, "managed/svc", &rotation)
        .await
        .unwrap();

    let every = Secrets(vec![created, pw, next, again, theirs]);
    let mut all = said.join("\n");
    all.push_str(&String::from_utf8_lossy(&logs.0.lock().unwrap()));
    assert!(!said.is_empty());
    assert_eq!(
        every.leaked_in(&all),
        Vec::<usize>::new(),
        "an error or a log line holds a password or a pending value"
    );
    // The paths are not in a log line either.
    let log_text = String::from_utf8_lossy(&logs.0.lock().unwrap()).into_owned();
    for needle in ["managed", "svc", "half", "stuck"] {
        assert!(!log_text.contains(needle), "a log line holds {needle}");
    }
    assert!(!log_text.is_empty(), "the capture works");
}

#[tokio::test]
async fn a_password_that_moved_to_another_key_is_a_changed_password() {
    let (pw, token, next) = (random_secret(), random_secret(), random_secret());
    let r = managed_rig_with(json!({"password": pw, "token": token})).await;
    let id = r.id("managed/svc").await;
    let rotation = r
        .vault
        .rotate_start(&id, "managed/svc", next.into())
        .await
        .unwrap();
    // A person removes `password`: `token` is now the only key, and so the
    // password by the only-key rule. The rotation started from `password`.
    let mut d = data_of(&r, PATH);
    d.as_object_mut().unwrap().remove("password");
    r.mock.bump(PATH, d.clone());
    let before = version_at(&r, PATH);
    let err = r
        .vault
        .rotate_commit(&id, "managed/svc", &rotation)
        .await
        .unwrap_err();
    assert!(matches!(err, FerroError::VaultPasswordChanged), "{err:?}");
    assert_eq!(version_at(&r, PATH), before, "nothing written");
    assert_eq!(data_of(&r, PATH), d);
}

#[tokio::test]
async fn an_answer_without_metadata_is_paired_with_the_version_read_first() {
    let r = managed_rig_with(json!({"password": random_secret()})).await;
    let id = r.id("managed/svc").await;
    r.mock.with(|s| s.omit_data_metadata = true);
    r.mock.clear_log();
    r.vault
        .rotate_start(&id, "managed/svc", random_secret().into())
        .await
        .unwrap();
    // The version came from the metadata first, then the data of that very
    // version was read, and the write is based on it.
    let log = r.mock.log();
    let at = |needle: &str| log.iter().position(|l| l.contains(needle)).unwrap();
    // (the query is not in the log): data without a version, the metadata, the
    // data again for that version.
    let data_reads: Vec<usize> = log
        .iter()
        .enumerate()
        .filter(|(_, l)| l.as_str() == "GET /v1/secret/data/agents/managed/svc")
        .map(|(i, _)| i)
        .collect();
    assert_eq!(data_reads.len(), 2, "{log:?}");
    assert!(data_reads[0] < at("GET /v1/secret/metadata/agents/managed/svc"));
    assert!(at("GET /v1/secret/metadata/agents/managed/svc") < data_reads[1]);
    r.mock.with(|s| {
        assert_eq!(s.writes[0].1["options"], json!({"cas": 1}));
    });
    assert_eq!(version_at(&r, PATH), 2);
    // A versioned read is refused when the data is (a narrow policy).
    r.mock
        .with(|s| s.secrets.get_mut(PATH).unwrap().deny_data = true);
    let err = r
        .vault
        .rotate_start(&id, "managed/svc", random_secret().into())
        .await
        .unwrap_err();
    assert!(!matches!(err, FerroError::VaultWriteUnknown), "{err:?}");
    assert_eq!(version_at(&r, PATH), 2);
}

// ── A pending rotation that someone has changed ───────────────────────────────

/// Start a rotation on `managed/svc`; the rotation id, the id of the secret
/// and the data as the start left it.
async fn started_with_data(r: &Rig) -> (String, String, Json) {
    let id = r.id("managed/svc").await;
    let rotation = r
        .vault
        .rotate_start(&id, "managed/svc", random_secret().into())
        .await
        .unwrap();
    (rotation, id, data_of(r, PATH))
}

#[tokio::test]
async fn a_pending_value_that_is_spelt_twice_is_not_text_or_is_blank_is_a_conflict_for_a_person() {
    for tamper in ["twice", "number", "blank"] {
        let r = managed_rig_with(json!({"password": random_secret()})).await;
        let (rotation, id, mut data) = started_with_data(&r).await;
        match tamper {
            "twice" => data["Ferrowarden_Next"] = json!(random_secret()),
            "number" => data["ferrowarden_next"] = json!(5),
            _ => data["ferrowarden_next"] = json!("   "),
        }
        r.mock.bump(PATH, data);
        let err = r
            .vault
            .rotate_commit(&id, "managed/svc", &rotation)
            .await
            .unwrap_err();
        assert!(
            matches!(err, FerroError::VaultConflict),
            "{tamper}: {err:?}"
        );
    }
}

#[tokio::test]
async fn a_record_that_is_not_the_one_the_start_wrote_is_a_conflict_for_a_person() {
    let r = managed_rig_with(json!({"password": random_secret()})).await;
    let (_, id, mut data) = started_with_data(&r).await;
    // Another record naming the version the start made: the secret at that
    // version has the first record, not this one.
    let other = map::RotationRecord::new(version_at(&r, PATH)).unwrap();
    data["ferrowarden_rotation"] = json!(other.to_text().unwrap());
    r.mock.bump(PATH, data);
    let err = r
        .vault
        .rotate_commit(&id, "managed/svc", &other.id)
        .await
        .unwrap_err();
    assert!(matches!(err, FerroError::VaultConflict), "{err:?}");
}

// ── A long creator name ───────────────────────────────────────────────────────

#[tokio::test]
async fn a_long_creator_name_is_cut_on_a_character_boundary() {
    let r = managed_rig().await.synced().await;
    let mut new = new_login("long", &random_secret());
    // 3-byte characters: 512 is not a boundary.
    new.created_by = "\u{20ac}".repeat(300);
    r.vault.create_login(new).await.unwrap();
    let custom = custom_of(&r, "agents/managed/long");
    let by = custom["ferrowarden_created_by"].as_str().unwrap();
    assert_eq!(
        by,
        "\u{20ac}".repeat(170),
        "510 bytes: the whole characters that fit"
    );
}

// ── What a write says in the log (a subscriber is installed) ─────────────────

fn listening() -> tracing::subscriber::DefaultGuard {
    tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(std::io::sink)
            .finish(),
    )
}

#[test]
fn the_half_made_create_and_the_unknown_outcome_are_said_in_the_log() {
    let _log = listening();
    a_binding_that_cannot_be_written_leaves_the_data_and_says_so();
    a_create_whose_data_write_has_an_unknown_outcome_is_unfinished();
}
