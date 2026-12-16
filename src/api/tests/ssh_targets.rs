//! `/v1/admin/ssh/targets` through the real router: who may call it, the
//! happy paths, every refusal with its status and code, the events (one for
//! each change, naming who made it, with fingerprints and never a key), the
//! targets of the configuration file, and the file in the data volume.

use super::*;
use crate::config::SshConfig;
use crate::ssh::targets::TargetSpec;
use crate::tls::Profile;
use russh::keys::{Algorithm, EcdsaCurve, HashAlg, PrivateKey, PublicKey};

const LIST: &str = "/v1/admin/ssh/targets";

fn key_of(algorithm: Algorithm) -> PublicKey {
    PrivateKey::random(&mut rand::rng(), algorithm)
        .unwrap()
        .public_key()
        .clone()
}

pub(super) fn ed25519() -> PublicKey {
    key_of(Algorithm::Ed25519)
}

fn p384() -> PublicKey {
    key_of(Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP384,
    })
}

/// A pin the way an operator pastes it, with a comment.
fn line(key: &PublicKey) -> String {
    format!("{} operator@laptop", key.to_openssh().unwrap())
}

fn fingerprint(key: &PublicKey) -> String {
    key.fingerprint(HashAlg::Sha256).to_string()
}

pub(super) fn body(name: &str, host: &str, user: &str, pin: &PublicKey) -> serde_json::Value {
    json!({
        "name": name,
        "host": host,
        "user": user,
        "key": "docker1_ssh",
        "host_keys": [line(pin)],
    })
}

pub(super) async fn create(app: &Router, b: &serde_json::Value) -> (StatusCode, serde_json::Value) {
    admin(app, "POST", LIST, Some(&b.to_string())).await
}

fn details(event: &serde_json::Value) -> &serde_json::Value {
    &event["ferrowarden"]["details"]
}

// ── Who may call ──────────────────────────────────────────────────────────────

#[tokio::test]
async fn every_route_needs_the_admin_key_before_it_looks_at_the_body() {
    let (app, state) = app_with_state("");
    let key = ed25519();
    let valid = body("t", "t.lab", "agent", &key).to_string();
    for (method, path, payload) in [
        ("GET", LIST, None),
        ("POST", LIST, Some(valid.as_str())),
        ("POST", LIST, Some("{not json")),
        ("PATCH", "/v1/admin/ssh/targets/t", Some(r#"{"port":2}"#)),
        ("DELETE", "/v1/admin/ssh/targets/t", None),
    ] {
        let (status, _, j) = call(&app, method, path, &[], payload).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
        assert_eq!(j["error"], "Missing or invalid agent API key");
        let (status, _, _) = call(&app, method, path, &[("x-admin-key", "wrong")], payload).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
    }
    // Nothing was made, and no change event was recorded.
    assert_eq!(admin(&app, "GET", LIST, None).await.1, json!([]));
    for action in [
        "ssh_target_create",
        "ssh_target_change",
        "ssh_target_delete",
    ] {
        assert!(events_of(&state, action).is_empty(), "{action}");
    }
    assert!(!events_of(&state, "admin_auth").is_empty());
}

#[tokio::test]
async fn admin_and_agent_answers_are_not_for_a_shared_cache_to_keep() {
    let app = app("");
    for (path, headers) in [
        (LIST, &ADMIN[..]),
        ("/v1/admin/keys", &ADMIN[..]),
        // Refused, but the refusal is not stored either.
        (LIST, &[][..]),
    ] {
        let (_, h, _) = call(&app, "GET", path, headers, None).await;
        assert_eq!(h["cache-control"], "no-store", "{path}");
    }
}

// ── Create and list ───────────────────────────────────────────────────────────

#[tokio::test]
async fn a_target_is_made_listed_and_recorded() {
    let (app, state) = app_with_state("");
    let key = ed25519();
    let (status, made) = create(&app, &body("docker1-ro", "Docker1.Lab", "agent-ro", &key)).await;
    assert_eq!(status, StatusCode::CREATED, "{made}");
    assert_eq!(made["name"], "docker1-ro");
    assert_eq!(made["host"], "docker1.lab", "stored in one form");
    assert_eq!(made["port"], 22, "the default");
    assert_eq!(made["user"], "agent-ro");
    assert_eq!(made["key"], "docker1_ssh");
    assert_eq!(made["host_keys"], json!([key.to_openssh().unwrap()]));
    assert_eq!(made["host_key_fingerprints"], json!([fingerprint(&key)]));
    assert_eq!(made["profile"], serde_json::Value::Null);
    assert_eq!(made["effective_profile"], "compatible");
    assert_eq!(made["source"], "api");
    assert!(made["created_at"].is_string());
    // The vault is locked, so nothing is known of the key item.
    assert_eq!(made["key_state"], "unknown");
    assert_eq!(made["class"], serde_json::Value::Null);

    let (status, list) = admin(&app, "GET", LIST, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["name"], "docker1-ro");

    let events = events_of(&state, "ssh_target_create");
    assert_eq!(events.len(), 1, "one event for the change");
    let e = &events[0];
    assert_eq!(e["event"]["outcome"], "success");
    assert_eq!(e["event"]["category"], json!(["iam"]));
    assert_eq!(e["event"]["type"], json!(["creation"]));
    assert_eq!(e["http"]["response"]["status_code"], 201);
    let d = details(e);
    assert_eq!(d["via"], "api");
    assert_eq!(d["by"], "admin_api");
    assert_eq!(d["target"], "docker1-ro");
    assert_eq!(d["effective_profile"], "compatible");
    assert_eq!(d["after"]["host"], "docker1.lab");
    assert_eq!(d["after"]["user"], "agent-ro");
    assert_eq!(d["after"]["key"], "docker1_ssh");
    assert_eq!(d["after"]["host_keys"], json!([fingerprint(&key)]));
    assert!(e["ferrowarden"]["request_id"].is_string());
    // A fingerprint, never the key.
    let text = all_events_text(&state);
    assert!(!text.contains(key.to_openssh().unwrap().split(' ').nth(1).unwrap()));
    assert!(!text.contains("operator@laptop"));
}

#[tokio::test]
async fn the_list_is_by_name_and_reading_it_is_not_an_event() {
    let (app, state) = app_with_state("");
    for (name, host) in [("b", "b.lab"), ("a", "a.lab"), ("c", "c.lab")] {
        let (s, _) = create(&app, &body(name, host, "agent", &ed25519())).await;
        assert_eq!(s, StatusCode::CREATED);
    }
    let before = state.events.recent(1000).len();
    let (_, list) = admin(&app, "GET", LIST, None).await;
    let names: Vec<_> = list
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["a", "b", "c"]);
    assert_eq!(state.events.recent(1000).len(), before);
}

#[tokio::test]
async fn a_port_and_a_profile_and_more_than_one_pin_are_taken() {
    let (app, state) = app_with_state("");
    let (a, b) = (p384(), p384());
    let mut payload = body("t", "t.lab", "agent", &a);
    payload["port"] = json!(2222);
    payload["profile"] = json!("cnsa1");
    payload["host_keys"] = json!([line(&a), line(&b)]);
    let (status, made) = create(&app, &payload).await;
    assert_eq!(status, StatusCode::CREATED, "{made}");
    assert_eq!(made["port"], 2222);
    assert_eq!(made["profile"], "cnsa1");
    assert_eq!(made["effective_profile"], "cnsa1");
    assert_eq!(made["host_keys"].as_array().unwrap().len(), 2);
    let e = &events_of(&state, "ssh_target_create")[0];
    assert_eq!(details(e)["after"]["profile"], "cnsa1");
    assert_eq!(details(e)["effective_profile"], "cnsa1");
}

// ── Refusals ──────────────────────────────────────────────────────────────────

/// A refused create: the status and code, and a failure event naming the
/// target and no key.
async fn refused_create(
    app: &Router,
    state: &AppState,
    b: &serde_json::Value,
    status: StatusCode,
) -> serde_json::Value {
    let before = events_of(state, "ssh_target_create").len();
    let (s, j) = create(app, b).await;
    assert_eq!(s, status, "{j}");
    let events = events_of(state, "ssh_target_create");
    assert_eq!(events.len(), before + 1, "a failure is recorded too");
    let e = &events[0];
    assert_eq!(e["event"]["outcome"], "failure");
    assert_eq!(details(e)["by"], "admin_api");
    assert_eq!(e["http"]["response"]["status_code"], status.as_u16());
    j
}

#[tokio::test]
async fn what_the_rules_refuse_is_a_400_that_says_why() {
    let (app, state) = app_with_state("");
    let key = ed25519();
    let mut cases: Vec<(serde_json::Value, &str)> = vec![
        (body("t", "t.lab", "root", &key), "never logs in as root"),
        (body("t", "t.lab", "a b", &key), "user"),
        (body("a b", "t.lab", "agent", &key), "name"),
        (body("t", "bad host", "agent", &key), "host"),
        (body("t", "0.0.0.0", "agent", &key), "host"),
    ];
    let mut bad = body("t", "t.lab", "agent", &key);
    bad["port"] = json!(0);
    cases.push((bad, "port"));
    let mut bad = body("t", "t.lab", "agent", &key);
    bad["host_keys"] = json!(["not a key"]);
    cases.push((bad, "host_keys[0] is not an OpenSSH public key line"));
    let mut bad = body("t", "t.lab", "agent", &key);
    bad["host_keys"] = json!([]);
    cases.push((bad, "at least one"));
    let mut bad = body("t", "t.lab", "agent", &key);
    bad["key"] = json!("");
    cases.push((bad, "key"));
    for (payload, why) in cases {
        let j = refused_create(&app, &state, &payload, StatusCode::BAD_REQUEST).await;
        assert!(j["error"].as_str().unwrap().contains(why), "{why}: {j}");
        assert!(j.get("code").is_none());
    }
    assert_eq!(admin(&app, "GET", LIST, None).await.1, json!([]));
    // A name that is not one is not put in the event.
    let events = events_of(&state, "ssh_target_create");
    assert!(events.iter().any(|e| details(e)["target"] == "invalid"));
    assert!(!all_events_text(&state).contains("a b"));
}

#[tokio::test]
async fn a_pin_the_profile_does_not_allow_is_refused_with_its_fingerprint_and_the_profile() {
    let (app, state) = app_with_state("");
    let ed = ed25519();
    // The target asks for cnsa1 on a compatible class: an Ed25519 pin fails.
    let mut payload = body("t", "t.lab", "agent", &ed);
    payload["profile"] = json!("cnsa1");
    let j = refused_create(&app, &state, &payload, StatusCode::BAD_REQUEST).await;
    let msg = j["error"].as_str().unwrap();
    assert!(
        msg.contains(&fingerprint(&ed)) && msg.contains("cnsa1"),
        "{msg}"
    );

    // The class is cnsa1: the same pin fails without the target saying so.
    let (app, state) = build_configured("", 1000, None, |c| {
        c.crypto.ssh = Some(Profile::Cnsa1);
    });
    let j = refused_create(
        &app,
        &state,
        &body("t", "t.lab", "agent", &ed),
        StatusCode::BAD_REQUEST,
    )
    .await;
    let msg = j["error"].as_str().unwrap();
    assert!(
        msg.contains(&fingerprint(&ed)) && msg.contains("cnsa1"),
        "{msg}"
    );
    // And a P-384 pin passes.
    let (s, made) = create(&app, &body("t", "t.lab", "agent", &p384())).await;
    assert_eq!(s, StatusCode::CREATED, "{made}");
    assert_eq!(made["effective_profile"], "cnsa1");
}

#[tokio::test]
async fn a_profile_lower_than_the_class_is_refused() {
    let (app, state) = build_configured("", 1000, None, |c| {
        c.crypto.ssh = Some(Profile::Cnsa1);
    });
    let mut payload = body("t", "t.lab", "agent", &p384());
    payload["profile"] = json!("compatible");
    let j = refused_create(&app, &state, &payload, StatusCode::BAD_REQUEST).await;
    let msg = j["error"].as_str().unwrap();
    assert!(
        msg.contains("lower") && msg.contains("compatible") && msg.contains("cnsa1"),
        "{msg}"
    );
}

#[tokio::test]
async fn a_second_target_with_the_same_name_or_host_and_user_is_a_409() {
    let (app, state) = app_with_state("");
    let (a, b) = (ed25519(), ed25519());
    assert_eq!(
        create(&app, &body("one", "one.lab", "agent", &a)).await.0,
        StatusCode::CREATED
    );
    let j = refused_create(
        &app,
        &state,
        &body("ONE", "two.lab", "agent", &b),
        StatusCode::CONFLICT,
    )
    .await;
    assert_eq!(j["code"], "ssh_target_conflict");
    assert!(j["error"].as_str().unwrap().contains("exists already"));
    let j = refused_create(
        &app,
        &state,
        &body("two", "ONE.lab", "agent", &b),
        StatusCode::CONFLICT,
    )
    .await;
    assert_eq!(j["code"], "ssh_target_conflict");
    assert!(j["error"].as_str().unwrap().contains("one target"));
    let e = &events_of(&state, "ssh_target_create")[0];
    assert_eq!(e["event"]["reason"], "ssh_target_conflict");
    assert_eq!(
        admin(&app, "GET", LIST, None)
            .await
            .1
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn the_body_is_strict_json() {
    let (app, state) = app_with_state("");
    let key = ed25519();
    let valid = body("t", "t.lab", "agent", &key);
    let mut with_extra = valid.clone();
    with_extra["extra"] = json!(1);
    let mut null_profile = valid.clone();
    null_profile["profile"] = json!(null);
    let mut wrong_port = valid.clone();
    wrong_port["port"] = json!("22");
    let mut big_port = valid.clone();
    big_port["port"] = json!(70000);
    let mut unknown_profile = valid.clone();
    unknown_profile["profile"] = json!("strict");
    let duplicate = valid.to_string().replacen("{", "{\"name\":\"x\",", 1);
    let mut missing = valid.clone();
    missing.as_object_mut().unwrap().remove("host_keys");
    for (what, text) in [
        ("an unknown field", with_extra.to_string()),
        ("a null profile", null_profile.to_string()),
        ("a port as text", wrong_port.to_string()),
        ("a port out of range", big_port.to_string()),
        ("an unknown profile", unknown_profile.to_string()),
        ("a duplicate key", duplicate),
        ("a missing field", missing.to_string()),
        ("not an object", "[]".to_string()),
        ("not JSON", "{".to_string()),
    ] {
        let (s, j) = admin(&app, "POST", LIST, Some(&text)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{what}: {j}");
    }
    assert_eq!(admin(&app, "GET", LIST, None).await.1, json!([]));
    assert!(!events_of(&state, "request_rejected").is_empty());
}

// ── Change ────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_change_replaces_only_the_fields_sent_and_is_recorded() {
    let (app, state) = app_with_state("");
    let (a, b) = (ed25519(), p384());
    create(&app, &body("t", "t.lab", "agent", &a)).await;
    let path = "/v1/admin/ssh/targets/t";

    let patch =
        json!({"host": "T2.lab", "port": 2200, "host_keys": [line(&b)], "profile": "cnsa1"});
    let (s, j) = admin(&app, "PATCH", path, Some(&patch.to_string())).await;
    assert_eq!(s, StatusCode::OK, "{j}");
    assert_eq!(j["host"], "t2.lab");
    assert_eq!(j["port"], 2200);
    assert_eq!(j["user"], "agent", "unchanged");
    assert_eq!(j["key"], "docker1_ssh", "unchanged");
    assert_eq!(j["host_keys"], json!([b.to_openssh().unwrap()]));
    assert_eq!(j["profile"], "cnsa1");
    assert_eq!(j["source"], "api");

    let events = events_of(&state, "ssh_target_change");
    assert_eq!(events.len(), 1);
    let e = &events[0];
    assert_eq!(e["event"]["type"], json!(["change"]));
    let d = details(e);
    assert_eq!(d["by"], "admin_api");
    assert_eq!(d["via"], "api");
    assert_eq!(d["target"], "t");
    assert_eq!(
        d["changed"],
        json!(["host", "port", "host_keys", "profile"])
    );
    assert_eq!(d["before"]["host"], "t.lab");
    assert_eq!(d["before"]["host_keys"], json!([fingerprint(&a)]));
    assert_eq!(d["after"]["host"], "t2.lab");
    assert_eq!(d["after"]["host_keys"], json!([fingerprint(&b)]));
    assert_eq!(d["after"]["profile"], "cnsa1");
    assert_eq!(d["effective_profile"], "cnsa1");

    // `null` for the profile removes it; it is the one field where it means
    // something.
    let (s, j) = admin(&app, "PATCH", path, Some(r#"{"profile":null}"#)).await;
    assert_eq!(s, StatusCode::OK, "{j}");
    assert_eq!(j["profile"], serde_json::Value::Null);
    assert_eq!(j["port"], 2200);
    let e = &events_of(&state, "ssh_target_change")[0];
    assert_eq!(details(e)["changed"], json!(["profile"]));
}

#[tokio::test]
async fn a_change_that_is_refused_is_recorded_and_changes_nothing() {
    let (app, state) = app_with_state("");
    let (a, b) = (ed25519(), ed25519());
    create(&app, &body("one", "one.lab", "agent", &a)).await;
    create(&app, &body("two", "two.lab", "agent", &b)).await;
    let before = admin(&app, "GET", LIST, None).await.1;
    let path = "/v1/admin/ssh/targets/one";

    for (patch, status, why) in [
        (json!({"user": "root"}), 400, "root"),
        (json!({"port": 0}), 400, "port"),
        (json!({"host_keys": ["x"]}), 400, "host_keys[0]"),
        (json!({"profile": "cnsa2"}), 400, "cnsa2"),
        (json!({"host": "two.lab"}), 409, "one target"),
    ] {
        let (s, j) = admin(&app, "PATCH", path, Some(&patch.to_string())).await;
        assert_eq!(s.as_u16(), status, "{patch}: {j}");
        assert!(j["error"].as_str().unwrap().contains(why), "{patch}: {j}");
    }
    assert_eq!(admin(&app, "GET", LIST, None).await.1, before);
    let events = events_of(&state, "ssh_target_change");
    assert_eq!(events.len(), 5);
    assert!(events.iter().all(|e| e["event"]["outcome"] == "failure"));
    assert!(events.iter().all(|e| details(e)["target"] == "one"));
}

#[tokio::test]
async fn a_change_body_is_strict_and_must_change_something() {
    let (app, state) = app_with_state("");
    create(&app, &body("t", "t.lab", "agent", &ed25519())).await;
    let path = "/v1/admin/ssh/targets/t";
    for (what, text) in [
        ("empty", "{}"),
        ("an unknown field", r#"{"name":"u"}"#),
        ("null host", r#"{"host":null}"#),
        ("null port", r#"{"port":null}"#),
        ("null host_keys", r#"{"host_keys":null}"#),
        ("a port as text", r#"{"port":"1"}"#),
        ("a duplicate key", r#"{"port":1,"port":2}"#),
        ("not an object", "[]"),
    ] {
        let (s, j) = admin(&app, "PATCH", path, Some(text)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{what}: {j}");
    }
    let (_, j) = admin(&app, "PATCH", path, Some("{}")).await;
    assert!(j["error"].as_str().unwrap().contains("nothing to change"));
    assert!(events_of(&state, "ssh_target_change").is_empty());
    assert!(!events_of(&state, "request_rejected").is_empty());
}

#[tokio::test]
async fn an_unknown_target_is_a_404_and_the_name_in_the_event_is_safe() {
    let (app, state) = app_with_state("");
    let (s, j) = admin(
        &app,
        "PATCH",
        "/v1/admin/ssh/targets/nope",
        Some(r#"{"port":2}"#),
    )
    .await;
    assert_eq!(
        (s, j["code"].as_str()),
        (StatusCode::NOT_FOUND, Some("ssh_target_not_found"))
    );
    let (s, j) = admin(&app, "DELETE", "/v1/admin/ssh/targets/nope", None).await;
    assert_eq!(
        (s, j["code"].as_str()),
        (StatusCode::NOT_FOUND, Some("ssh_target_not_found"))
    );
    // Whatever was typed in the path, only a valid name reaches an event.
    let (s, _) = admin(&app, "DELETE", "/v1/admin/ssh/targets/bad%20name%0A", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let events = events_of(&state, "ssh_target_delete");
    assert_eq!(events.len(), 2);
    assert_eq!(details(&events[0])["target"], "invalid");
    assert_eq!(details(&events[1])["target"], "nope");
    assert_eq!(events[0]["event"]["reason"], "ssh_target_not_found");
    assert!(!all_events_text(&state).contains("bad name"));
}

// ── Delete ────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_target_is_deleted_and_recorded() {
    let (app, state) = app_with_state("");
    let key = ed25519();
    create(&app, &body("t", "t.lab", "agent", &key)).await;
    let (s, j) = admin(&app, "DELETE", "/v1/admin/ssh/targets/t", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(j, json!({"status": "deleted", "name": "t"}));
    assert_eq!(admin(&app, "GET", LIST, None).await.1, json!([]));
    let events = events_of(&state, "ssh_target_delete");
    assert_eq!(events.len(), 1);
    let e = &events[0];
    assert_eq!(e["event"]["type"], json!(["deletion"]));
    assert_eq!(details(e)["by"], "admin_api");
    assert_eq!(details(e)["target"], "t");
    assert_eq!(
        details(e)["before"]["host_keys"],
        json!([fingerprint(&key)])
    );
    // The name and the host and user are free again.
    assert_eq!(
        create(&app, &body("t", "t.lab", "agent", &ed25519()))
            .await
            .0,
        StatusCode::CREATED
    );
}

#[tokio::test]
async fn base_changes_or_deletes_only_the_version_that_was_read() {
    let (app, state) = app_with_state("");
    let key = ed25519();
    let (_, made) = create(&app, &body("t", "t.lab", "agent", &key)).await;
    let first = made["version"].as_str().unwrap().to_string();
    assert!(first.starts_with("sha384:"), "{first}");
    let path = "/v1/admin/ssh/targets/t";

    // The version read: the change is made, and the target has a new one.
    let change = json!({"port": 2222, "base": first}).to_string();
    let (s, changed) = admin(&app, "PATCH", path, Some(&change)).await;
    assert_eq!(s, StatusCode::OK);
    let second = changed["version"].as_str().unwrap().to_string();
    assert_ne!(first, second);
    assert_eq!(admin(&app, "GET", LIST, None).await.1[0]["version"], second);

    // The same request again (a retry after a lost answer) is refused, as is
    // a delete based on the old version; nothing changes.
    let again = json!({"port": 2200, "base": first}).to_string();
    let (s, j) = admin(&app, "PATCH", path, Some(&again)).await;
    assert_eq!(
        (s, j["code"].as_str()),
        (StatusCode::CONFLICT, Some("ssh_target_changed"))
    );
    let stale = format!("{path}?base={first}");
    let (s, j) = admin(&app, "DELETE", &stale, None).await;
    assert_eq!(
        (s, j["code"].as_str()),
        (StatusCode::CONFLICT, Some("ssh_target_changed"))
    );
    assert_eq!(admin(&app, "GET", LIST, None).await.1[0]["port"], 2222);
    for action in ["ssh_target_change", "ssh_target_delete"] {
        let failed: Vec<_> = events_of(&state, action)
            .into_iter()
            .filter(|e| e["event"]["outcome"] == "failure")
            .collect();
        assert_eq!(failed.len(), 1, "{action}");
        assert_eq!(failed[0]["event"]["reason"], "ssh_target_changed");
    }

    // Deleted and made again under the same name, with the same fields: a
    // request based on the old target does not touch the new one.
    let (s, _) = admin(&app, "DELETE", &format!("{path}?base={second}"), None).await;
    assert_eq!(s, StatusCode::OK);
    let (_, remade) = create(&app, &body("t", "t.lab", "agent", &key)).await;
    let third = remade["version"].as_str().unwrap().to_string();
    assert_ne!(third, first);
    let (s, _) = admin(&app, "DELETE", &format!("{path}?base={second}"), None).await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (s, _) = admin(&app, "DELETE", &format!("{path}?base={third}"), None).await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn a_change_that_is_undone_does_not_bring_the_old_version_back() {
    let (app, _) = app_with_state("");
    let (_, made) = create(&app, &body("t", "t.lab", "agent", &ed25519())).await;
    let first = made["version"].as_str().unwrap().to_string();
    let path = "/v1/admin/ssh/targets/t";
    for port in [2222, 22] {
        let change = json!({ "port": port }).to_string();
        assert_eq!(
            admin(&app, "PATCH", path, Some(&change)).await.0,
            StatusCode::OK
        );
    }
    let (_, list) = admin(&app, "GET", LIST, None).await;
    assert_eq!(list[0]["port"], 22);
    assert_ne!(list[0]["version"], first);
    let (s, j) = admin(&app, "DELETE", &format!("{path}?base={first}"), None).await;
    assert_eq!(
        (s, j["code"].as_str()),
        (StatusCode::CONFLICT, Some("ssh_target_changed"))
    );
}

#[tokio::test]
async fn base_is_a_string_and_the_only_query_of_a_delete() {
    let (app, _) = app_with_state("");
    create(&app, &body("t", "t.lab", "agent", &ed25519())).await;
    let path = "/v1/admin/ssh/targets/t";
    for patch in [r#"{"port":2,"base":null}"#, r#"{"base":"sha384:00"}"#] {
        let (s, _) = admin(&app, "PATCH", path, Some(patch)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{patch}");
    }
    for query in ["?bse=x", "?base=a&base=b", "?base=a&x=1"] {
        let (s, _) = admin(&app, "DELETE", &format!("{path}{query}"), None).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{query}");
    }
    assert_eq!(admin(&app, "GET", LIST, None).await.1[0]["name"], "t");
}

// The store is held across the awaits on purpose: that is the stall.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread")]
async fn a_change_whose_request_is_cancelled_is_still_recorded() {
    let (app, state) = app_with_state("");
    let held = state.ssh_targets.stall();
    let request = {
        let app = app.clone();
        let b = body("t", "t.lab", "agent", &ed25519());
        tokio::spawn(async move { create(&app, &b).await })
    };
    // The request reaches the store's blocking task and waits there on the
    // held store; then it is cancelled, as when the client goes away.
    for _ in 0..200 {
        if state.ssh_targets.admin_calls_in() == 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(
        state.ssh_targets.admin_calls_in(),
        1,
        "the request never reached the store"
    );
    request.abort();
    assert!(request.await.unwrap_err().is_cancelled());
    assert!(events_of(&state, "ssh_target_create").is_empty());

    // The store task still runs to its end, and it records what it did.
    drop(held);
    let mut recorded = Vec::new();
    for _ in 0..50 {
        recorded = events_of(&state, "ssh_target_create");
        if !recorded.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0]["event"]["outcome"], "success");
    assert_eq!(details(&recorded[0])["target"], "t");
    assert_eq!(admin(&app, "GET", LIST, None).await.1[0]["name"], "t");
}

/// Two changes of the targets that overlap are settled one after the other,
/// in the order they were committed: the second one's change does not start
/// before the first one's settlement is done. Were it otherwise, the settlement
/// of an earlier version could run after that of a later one and make a
/// version live again that the later one had retired.
#[tokio::test(flavor = "multi_thread")]
async fn overlapping_changes_are_settled_in_the_order_they_were_committed() {
    use crate::api::ssh_targets::change_and_record;
    use crate::durability::Durability;
    use crate::events::{Action, SecurityEvent};
    use std::sync::mpsc;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    let (_app, state) = app_with_state("");
    let log: Arc<Mutex<Vec<&'static str>>> = Arc::default();
    let (entered_tx, entered_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let first = {
        let (state, log) = (state.clone(), log.clone());
        tokio::spawn(async move {
            let (op_log, settle_log) = (log.clone(), log);
            change_and_record(
                &state,
                SecurityEvent::new(Action::SshTargetChange),
                crate::journal::Effect::Widens,
                "t",
                move |_| {
                    op_log.lock().unwrap().push("change 1");
                    Ok(((), Durability::Confirmed))
                },
                |event, (), _| event,
                move |_, ()| {
                    // The settlement of the first change is slow.
                    entered_tx.send(()).unwrap();
                    release_rx.recv_timeout(Duration::from_secs(20)).unwrap();
                    settle_log.lock().unwrap().push("settle 1");
                },
            )
            .await
        })
    };
    tokio::task::block_in_place(|| entered_rx.recv_timeout(Duration::from_secs(20)).unwrap());
    let second = {
        let (state, log) = (state.clone(), log.clone());
        tokio::spawn(async move {
            let (op_log, settle_log) = (log.clone(), log);
            change_and_record(
                &state,
                SecurityEvent::new(Action::SshTargetChange),
                crate::journal::Effect::Widens,
                "t",
                move |_| {
                    op_log.lock().unwrap().push("change 2");
                    Ok(((), Durability::Confirmed))
                },
                |event, (), _| event,
                move |_, ()| settle_log.lock().unwrap().push("settle 2"),
            )
            .await
        })
    };
    // The second change is at the mutation-order lock (it says so before it
    // waits), while the first one's settlement is still held. Were the lock
    // not taken, the second would never say it, and this fails.
    assert!(
        state
            .ssh_targets
            .wait_for_mutation_attempts(2, Duration::from_secs(10))
            .await,
        "the second change never reached the mutation-order lock"
    );
    release_tx.send(()).unwrap();
    let _ = first.await.unwrap().unwrap();
    let _ = second.await.unwrap().unwrap();
    assert_eq!(
        *log.lock().unwrap(),
        ["change 1", "settle 1", "change 2", "settle 2"]
    );
}

/// While a change is being made (after the target store changed, before the
/// settlement), a request for the target at any version is turned away; a
/// change that fails leaves the old version working.
#[tokio::test(flavor = "multi_thread")]
async fn a_target_being_changed_refuses_every_version_and_a_failed_change_restores() {
    use crate::approvals::{ssh_target_changed, ClearCause, Stale};
    use crate::durability::Durability;
    use crate::events::{Action, SecurityEvent};
    use crate::ssh::targets::StoreError;

    use crate::api::ssh_targets::change_and_record;
    let (_app, state) = app_with_state("");
    state.approvals.ssh_target_changed("t", None, Some("v1"));
    let gens = state.approvals.generations("k1");
    let now = chrono::Utc::now();
    // What a request woken at `version` meets (`Ok`: not stale).
    let at = |version: &str| {
        state
            .approvals
            .consume_woken("k1", gens, "fp", Some(("t", version)), now)
            .map(|_| ())
    };
    assert!(at("v1").is_ok());

    // A change that succeeds: both versions are refused until it is settled.
    let during = {
        let state = state.clone();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let out = seen.clone();
        let inner = state.clone();
        let _ = change_and_record(
            &state,
            SecurityEvent::new(Action::SshTargetChange),
            crate::journal::Effect::Widens,
            "t",
            |_| Ok(((), Durability::Confirmed)),
            |event, (), _| event,
            move |s, ()| {
                let now = chrono::Utc::now();
                let gens = s.approvals.generations("k1");
                for v in ["v1", "v2"] {
                    out.lock().unwrap().push(
                        s.approvals
                            .consume_woken("k1", gens, "fp", Some(("t", v)), now)
                            .is_err(),
                    );
                }
                ssh_target_changed(
                    &inner,
                    "t",
                    Some("v1"),
                    Some("v2"),
                    ClearCause::SshTargetChange,
                );
            },
        )
        .await
        .unwrap();
        let got = seen.lock().unwrap().clone();
        got
    };
    assert_eq!(during, [true, true], "both versions were refused");
    assert!(at("v2").is_ok(), "v2 is live once settled");
    assert!(matches!(at("v1"), Err(Stale::Target)));

    // A change that fails: the live version is as it was.
    let failed = change_and_record(
        &state,
        SecurityEvent::new(Action::SshTargetChange),
        crate::journal::Effect::Widens,
        "t",
        |_| Err::<((), Durability), _>(StoreError::Busy),
        |event, (), _| event,
        |_, ()| unreachable!("a failed change is not settled"),
    )
    .await;
    assert!(failed.is_err());
    assert!(at("v2").is_ok(), "the old version still works");
}

// ── The key item ──────────────────────────────────────────────────────────────

#[tokio::test]
async fn the_class_is_read_from_the_key_item_when_it_is_asked_for() {
    use crate::vault::model::{ApprovalCap, CredentialEntry};
    let (app, state) = app_with_state("");
    let mut payload = body("ro", "ro.lab", "agent-ro", &ed25519());
    payload["key"] = json!("ro_key");
    create(&app, &payload).await;
    for (name, host, key) in [
        ("rw", "rw.lab", "rw_key"),
        ("gone", "gone.lab", "missing_key"),
        ("login", "login.lab", "a_login"),
        ("two", "two.lab", "dup_key"),
    ] {
        let mut payload = body(name, host, "agent", &ed25519());
        payload["key"] = json!(key);
        create(&app, &payload).await;
    }
    {
        let mut creds = state.credentials.write().await;
        creds.insert("ro_key".into(), vec![CredentialEntry::ssh_key("k1")]);
        let mut rw = CredentialEntry::ssh_key("k2");
        rw.approval_required = true;
        rw.approval_cap = ApprovalCap::Absent;
        creds.insert("rw_key".into(), vec![rw]);
        creds.insert("a_login".into(), vec![CredentialEntry::login("l1", &[])]);
        creds.insert(
            "dup_key".into(),
            vec![
                CredentialEntry::ssh_key("d1"),
                CredentialEntry::ssh_key("d2"),
            ],
        );
    }

    // Locked: nothing is known.
    let (_, list) = admin(&app, "GET", LIST, None).await;
    assert!(list
        .as_array()
        .unwrap()
        .iter()
        .all(|t| t["key_state"] == "unknown" && t["class"].is_null()));

    state.set_unlocked().await;
    let (_, list) = admin(&app, "GET", LIST, None).await;
    let of = |name: &str| {
        list.as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == name)
            .unwrap()
            .clone()
    };
    assert_eq!(
        (of("ro")["key_state"].clone(), of("ro")["class"].clone()),
        (json!("ssh_key"), json!("read"))
    );
    assert_eq!(
        (of("rw")["key_state"].clone(), of("rw")["class"].clone()),
        (json!("ssh_key"), json!("write"))
    );
    assert_eq!(
        (of("gone")["key_state"].clone(), of("gone")["class"].clone()),
        (json!("not_found"), json!(null))
    );
    assert_eq!(
        (
            of("login")["key_state"].clone(),
            of("login")["class"].clone()
        ),
        (json!("not_ssh_key"), json!(null))
    );
    assert_eq!(
        (of("two")["key_state"].clone(), of("two")["class"].clone()),
        (json!("ambiguous"), json!(null))
    );
}

// ── The configuration file's targets ──────────────────────────────────────────

fn configured(key: &PublicKey) -> impl FnOnce(&mut Config) {
    let spec = TargetSpec {
        name: "from-toml".into(),
        host: "toml.lab".into(),
        port: 22,
        user: "agent".into(),
        key: "toml_key".into(),
        host_keys: vec![line(key)],
        profile: None,
        rules: vec![],
        protected_paths: vec![],
        write_paths: Vec::new(),
        profiles: Default::default(),
    };
    move |c: &mut Config| {
        c.ssh = SshConfig {
            targets_file: None,
            targets: vec![spec],
            install_key_file: None,
            written_file: None,
        };
    }
}

#[tokio::test]
async fn targets_of_the_configuration_file_are_listed_and_cannot_be_changed() {
    let key = ed25519();
    let (app, state) = build_configured("", 1000, None, configured(&key));
    let (s, list) = admin(&app, "GET", LIST, None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(list[0]["name"], "from-toml");
    assert_eq!(list[0]["source"], "config");
    assert_eq!(list[0]["created_at"], serde_json::Value::Null);
    assert_eq!(list[0]["host_key_fingerprints"], json!([fingerprint(&key)]));

    let path = "/v1/admin/ssh/targets/from-toml";
    let (s, j) = admin(&app, "PATCH", path, Some(r#"{"port":2}"#)).await;
    assert_eq!(
        (s, j["code"].as_str()),
        (StatusCode::CONFLICT, Some("ssh_target_read_only"))
    );
    assert!(j["error"].as_str().unwrap().contains("[[ssh.targets]]"));
    let (s, j) = admin(&app, "DELETE", path, None).await;
    assert_eq!(
        (s, j["code"].as_str()),
        (StatusCode::CONFLICT, Some("ssh_target_read_only"))
    );
    assert_eq!(admin(&app, "GET", LIST, None).await.1[0]["port"], 22);
    for action in ["ssh_target_change", "ssh_target_delete"] {
        let e = &events_of(&state, action)[0];
        assert_eq!(e["event"]["outcome"], "failure");
        assert_eq!(e["event"]["reason"], "ssh_target_conflict");
        assert_eq!(e["http"]["response"]["status_code"], 409);
    }

    // A create that clashes with one is a 409 too; another is fine.
    let (s, j) = create(&app, &body("from-toml", "x.lab", "agent", &ed25519())).await;
    assert_eq!(
        (s, j["code"].as_str()),
        (StatusCode::CONFLICT, Some("ssh_target_conflict"))
    );
    let (s, _) = create(&app, &body("api", "toml.lab", "agent", &ed25519())).await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (s, _) = create(&app, &body("api", "api.lab", "agent", &ed25519())).await;
    assert_eq!(s, StatusCode::CREATED);
    let (_, list) = admin(&app, "GET", LIST, None).await;
    assert_eq!(list.as_array().unwrap().len(), 2);
}

// ── The file ──────────────────────────────────────────────────────────────────

#[tokio::test]
async fn targets_are_kept_beside_the_key_file_and_read_back() {
    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("agent_keys.json");
    let key = ed25519();
    {
        let (app, _state) = build_with("", 1000, Some(keys.clone()));
        let (s, _) = create(&app, &body("t", "t.lab", "agent", &key)).await;
        assert_eq!(s, StatusCode::CREATED);
    }
    let file = dir.path().join("ssh_targets.json");
    let written: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    assert_eq!(written[0]["name"], "t");
    assert_eq!(written[0]["host_keys"], json!([key.to_openssh().unwrap()]));

    // A new process (a new state) with the same files has the target.
    let (app, state) = build_with("", 1000, Some(keys));
    assert_eq!(state.ssh_targets.check(), Ok(()));
    let (_, list) = admin(&app, "GET", LIST, None).await;
    assert_eq!(list[0]["name"], "t");
    let (s, _) = admin(&app, "DELETE", "/v1/admin/ssh/targets/t", None).await;
    assert_eq!(s, StatusCode::OK);
    let written: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    assert_eq!(written, json!([]));
}

#[tokio::test]
async fn a_store_that_cannot_be_read_is_a_500_that_says_nothing_of_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let broken = dir.path().to_path_buf();
    let (app, state) = build_configured("", 1000, None, |c| {
        c.ssh.targets_file = Some(broken);
    });
    for (method, path, payload) in [
        ("GET", LIST, None),
        (
            "POST",
            LIST,
            Some(body("t", "t.lab", "agent", &ed25519()).to_string()),
        ),
    ] {
        let (s, j) = admin(&app, method, path, payload.as_deref()).await;
        assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR, "{method}");
        assert_eq!(j["error"], "Internal server error");
    }
    assert!(state.ssh_targets.check().is_err());
}

// ── Rules and protected paths ─────────────────────────────────────────────────

#[tokio::test]
async fn rules_and_protected_paths_are_made_listed_changed_and_recorded() {
    let (app, state) = app_with_state("");
    let key = ed25519();
    let mut b = body("t", "t.lab", "agent", &key);
    b["rules"] = json!([
        { "allow": "ls **", "kind": "read", "reads": ["/srv"] },
        { "allow": "tee /var/log/x", "stdin": true },
        { "allow": "df -h" },
    ]);
    b["protected_paths"] = json!(["/opt/stacks/*/.env"]);
    let (status, made) = create(&app, &b).await;
    assert_eq!(status, StatusCode::CREATED, "{made}");
    // The kind is written out, and a stdin that is false is not.
    assert_eq!(
        made["rules"],
        json!([
            { "allow": "ls **", "kind": "read", "reads": ["/srv"] },
            { "allow": "tee /var/log/x", "kind": "write", "stdin": true },
            { "allow": "df -h", "kind": "write" },
        ])
    );
    assert_eq!(made["protected_paths"], json!(["/opt/stacks/*/.env"]));
    let listed = admin(&app, "GET", LIST, None).await.1;
    assert_eq!(listed[0]["rules"], made["rules"]);
    assert_eq!(listed[0]["protected_paths"], made["protected_paths"]);
    let e = &events_of(&state, "ssh_target_create")[0];
    assert_eq!(details(e)["after"]["rules"], made["rules"]);
    assert_eq!(
        details(e)["after"]["protected_paths"],
        made["protected_paths"]
    );

    // A target made without them shows empty lists.
    let (_, plain) = create(&app, &body("p", "p.lab", "agent", &ed25519())).await;
    assert_eq!(plain["rules"], json!([]));
    assert_eq!(plain["protected_paths"], json!([]));

    // A change replaces the whole list; the version moves with it.
    let path = "/v1/admin/ssh/targets/t";
    let patch = json!({ "rules": [{ "allow": "uptime" }], "protected_paths": ["/srv/**/secrets"] });
    let (s, j) = admin(&app, "PATCH", path, Some(&patch.to_string())).await;
    assert_eq!(s, StatusCode::OK, "{j}");
    assert_eq!(j["rules"], json!([{ "allow": "uptime", "kind": "write" }]));
    assert_eq!(j["protected_paths"], json!(["/srv/**/secrets"]));
    assert_ne!(j["version"], made["version"]);
    let e = &events_of(&state, "ssh_target_change")[0];
    assert_eq!(details(e)["changed"], json!(["rules", "protected_paths"]));
    assert_eq!(details(e)["before"]["rules"], made["rules"]);
    assert_eq!(
        details(e)["after"]["rules"],
        json!([{ "allow": "uptime", "kind": "write" }])
    );
    // Another field leaves them alone; an empty list removes them.
    let (_, j) = admin(&app, "PATCH", path, Some(r#"{"port":2200}"#)).await;
    assert_eq!(j["rules"], json!([{ "allow": "uptime", "kind": "write" }]));
    let (s, j) = admin(
        &app,
        "PATCH",
        path,
        Some(r#"{"rules":[],"protected_paths":[]}"#),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{j}");
    assert_eq!(j["rules"], json!([]));
    assert_eq!(j["protected_paths"], json!([]));
}

#[tokio::test]
async fn a_rule_or_pattern_that_is_refused_is_a_400_that_names_the_entry_and_changes_nothing() {
    let (app, state) = app_with_state("");
    let key = ed25519();
    create(&app, &body("one", "one.lab", "agent", &key)).await;
    let before = admin(&app, "GET", LIST, None).await.1;
    for (field, value, why) in [
        (
            "rules",
            json!([{ "allow": "ls" }, { "allow": "ls | wc" }]),
            "rules[1]: rules are argv, not shell",
        ),
        (
            "rules",
            json!([{ "allow": "sudo id" }]),
            "rules[0]: this rule would allow a command Ferrowarden never allows",
        ),
        (
            "rules",
            json!([{ "allow": "docker exec ferrowarden **" }]),
            "rules[0]: this rule would allow a command Ferrowarden never allows: it would reach inside a protected container",
        ),
        (
            "rules",
            json!([{ "allow": "bash -c id" }]),
            "shell or interpreter",
        ),
        (
            "rules",
            json!([{ "allow": "ls", "kind": "admin" }]),
            "Invalid JSON",
        ),
        (
            "rules",
            json!([{ "allow": "ls", "colour": "x" }]),
            "Invalid JSON",
        ),
        (
            "rules",
            json!([{ "allow": "ls", "kind": null }]),
            "Invalid JSON",
        ),
        ("rules", json!([{ "kind": "read", "reads": ["/srv"] }]), "Invalid JSON"),
        ("rules", json!("ls"), "Invalid JSON"),
        (
            "protected_paths",
            json!(["/ok", "no"]),
            "protected_paths[1]",
        ),
        ("protected_paths", json!(["/a/../b"]), "'..'"),
        ("protected_paths", json!([1]), "Invalid JSON"),
    ] {
        let mut b = body("new", "new.lab", "agent", &ed25519());
        b[field] = value.clone();
        let (s, j) = create(&app, &b).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{field} {value}: {j}");
        assert!(
            j["error"].as_str().unwrap().contains(why),
            "{field} {value}: {j}"
        );
        let (s, j) = admin(
            &app,
            "PATCH",
            "/v1/admin/ssh/targets/one",
            Some(&json!({ field: value }).to_string()),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{field} {value}: {j}");
    }
    for text in [r#"{"rules":null}"#, r#"{"protected_paths":null}"#] {
        let (s, _) = admin(&app, "PATCH", "/v1/admin/ssh/targets/one", Some(text)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{text}");
    }
    assert_eq!(admin(&app, "GET", LIST, None).await.1, before);
    assert!(!events_of(&state, "ssh_target_create").is_empty());
}

#[tokio::test]
async fn rules_survive_a_restart_through_the_targets_file() {
    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("agent_keys.json");
    let key = ed25519();
    let rules = json!([{ "allow": "ls **", "kind": "read", "reads": ["/srv"] }]);
    {
        let (app, _state) = build_with("", 1000, Some(keys.clone()));
        let mut b = body("t", "t.lab", "agent", &key);
        b["rules"] = rules.clone();
        b["protected_paths"] = json!(["/opt/x"]);
        assert_eq!(create(&app, &b).await.0, StatusCode::CREATED);
    }
    let (app, state) = build_with("", 1000, Some(keys));
    assert_eq!(state.ssh_targets.check(), Ok(()));
    let (_, listed) = admin(&app, "GET", LIST, None).await;
    assert_eq!(listed[0]["rules"], rules);
    assert_eq!(listed[0]["protected_paths"], json!(["/opt/x"]));
}

/// The change event of a target whose policy is as large as one may be (as
/// an event writes it: rules of quotes, which double when escaped, each with
/// `stdin`), with the most pins, still fits one UDP syslog datagram (65,507
/// bytes) after the syslog header, which is under 512 bytes.
#[tokio::test]
async fn the_change_event_of_the_largest_policy_fits_one_datagram() {
    let quoted = format!("ls '{}'", "\"".repeat(43));
    let pins: Vec<String> = (0..crate::ssh::targets::MAX_PINS)
        .map(|_| line(&ed25519()))
        .collect();
    let name = "n".repeat(64);
    let body_of = |n: usize| {
        let rules: Vec<serde_json::Value> = (0..n)
            .map(|_| json!({"allow": quoted, "stdin": true}))
            .collect();
        json!({
            "name": name,
            "host": "t.lab",
            "user": "agent",
            "key": "docker1_ssh",
            "host_keys": pins,
            "rules": rules,
        })
    };
    // The most such rules a target may have.
    let largest = (1..=crate::ssh::rules::MAX_RULES)
        .take_while(|&n| {
            let spec: TargetSpec = serde_json::from_value(body_of(n)).unwrap();
            crate::ssh::targets::Target::from_spec(
                &spec,
                Profile::Compatible,
                crate::ssh::targets::Source::Api,
                None,
            )
            .is_ok()
        })
        .last()
        .unwrap();
    assert!(largest < crate::ssh::rules::MAX_RULES, "{largest}");

    let (app, state) = app_with_state("");
    let (s, j) = create(&app, &body_of(largest)).await;
    assert_eq!(s, StatusCode::CREATED, "{j}");
    let (s, j) = admin(
        &app,
        "PATCH",
        &format!("{LIST}/{name}"),
        Some(r#"{"port":2222}"#),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{j}");
    let events = events_of(&state, "ssh_target_change");
    let event = events[0].to_string();
    assert!(event.len() + 512 <= 65_507, "{}", event.len());
}

/// At start each target of the configuration file is reported once, with
/// its policy and version, so an `ssh_exec` event's `target_version` can be
/// matched with the policy that decided after the file has changed. A
/// target the API made is not: it has its own change events.
#[tokio::test]
async fn targets_of_the_configuration_file_are_reported_at_start_with_their_policy() {
    let key = ed25519();
    let (app, state) = build_configured("", 1000, None, |c: &mut Config| {
        configured(&key)(c);
        c.ssh.targets[0].rules = vec![serde_json::from_value(json!({"allow": "uptime"})).unwrap()];
        c.ssh.targets[0].protected_paths = vec!["/srv/app/.env".into()];
    });
    let (s, _) = create(&app, &body("made", "made.lab", "agent", &ed25519())).await;
    assert_eq!(s, StatusCode::CREATED);

    assert_eq!(
        crate::api::ssh_targets::report_config_targets_at_startup(&state),
        1
    );
    let events = events_of(&state, "ssh_target_loaded");
    assert_eq!(events.len(), 1);
    let e = &events[0];
    assert_eq!(e["event"]["type"], json!(["info"]));
    let d = details(e);
    assert_eq!(d["by"], "config");
    assert_eq!(d["target"], "from-toml");
    assert_eq!(d["after"]["rules"][0]["allow"], "uptime");
    assert_eq!(d["after"]["protected_paths"], json!(["/srv/app/.env"]));
    assert_eq!(
        d["after"]["version"],
        state
            .ssh_targets
            .get("from-toml")
            .unwrap()
            .version()
            .as_str()
    );
    assert_eq!(d["after"]["host_keys"], json!([fingerprint(&key)]));
}

// ── Profiles ──────────────────────────────────────────────────────────────────

fn profiles_body(pin: &PublicKey) -> serde_json::Value {
    let mut b = body("t", "t.lab", "agent", pin);
    b["profiles"] = json!({
        "tf-read": {
            "env": { "VAULT_TOKEN": "{{vault:vault_ro}}", "TF_IN_AUTOMATION": "1" },
            "cwd": "/srv/iac/sgc",
            "pin_env": { "set": { "TF_LOG": "" }, "unset": ["ANSIBLE_DEBUG"] },
        },
        "bare": {},
    });
    b["rules"] = json!([
        { "allow": "terraform plan", "kind": "read", "reads": ["/srv"], "profile": "tf-read" },
        { "allow": "uptime" },
    ]);
    b["protected_paths"] = json!(["/srv/iac/sgc/secrets"]);
    b
}

#[tokio::test]
async fn profiles_are_made_listed_changed_and_recorded() {
    let (app, state) = app_with_state("");
    let (status, made) = create(&app, &profiles_body(&ed25519())).await;
    assert_eq!(status, StatusCode::CREATED, "{made}");
    // The rule's profile is written back; a rule without one shows none.
    assert_eq!(
        made["rules"],
        json!([
            { "allow": "terraform plan", "kind": "read", "reads": ["/srv"], "profile": "tf-read" },
            { "allow": "uptime", "kind": "write" },
        ])
    );
    assert_eq!(
        made["profiles"],
        json!({
            "bare": {},
            "tf-read": {
                "env": { "TF_IN_AUTOMATION": "1", "VAULT_TOKEN": "{{vault:vault_ro}}" },
                "cwd": "/srv/iac/sgc",
                "pin_env": { "set": { "TF_LOG": "" }, "unset": ["ANSIBLE_DEBUG"] },
            },
        })
    );
    let listed = admin(&app, "GET", LIST, None).await.1;
    assert_eq!(listed[0]["profiles"], made["profiles"]);
    // The change event records the profiles in full, as written.
    let e = &events_of(&state, "ssh_target_create")[0];
    assert_eq!(details(e)["after"]["profiles"], made["profiles"]);
    assert_eq!(details(e)["after"]["rules"], made["rules"]);

    // A target made without them shows an empty map.
    let (_, plain) = create(&app, &body("p", "p.lab", "agent", &ed25519())).await;
    assert_eq!(plain["profiles"], json!({}));

    // A change replaces the whole map; the version moves with it, and the
    // event names the field and holds both sides.
    let path = "/v1/admin/ssh/targets/t";
    let patch = json!({
        "profiles": { "tf-read": { "env": { "VAULT_TOKEN": "{{vault:vault_rw}}" } } }
    });
    let (s, j) = admin(&app, "PATCH", path, Some(&patch.to_string())).await;
    assert_eq!(s, StatusCode::OK, "{j}");
    assert_eq!(
        j["profiles"], patch["profiles"],
        "the whole map is replaced"
    );
    assert_ne!(j["version"], made["version"]);
    let e = &events_of(&state, "ssh_target_change")[0];
    assert_eq!(details(e)["changed"], json!(["profiles"]));
    assert_eq!(details(e)["before"]["profiles"], made["profiles"]);
    assert_eq!(details(e)["after"]["profiles"], patch["profiles"]);

    // Another field leaves them alone.
    let (_, j) = admin(&app, "PATCH", path, Some(r#"{"port":2200}"#)).await;
    assert_eq!(j["profiles"], patch["profiles"]);
    // `{}` removes them, once no rule names one.
    let (s, j) = admin(
        &app,
        "PATCH",
        path,
        Some(r#"{"profiles":{},"rules":[{"allow":"uptime"}]}"#),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{j}");
    assert_eq!(j["profiles"], json!({}));
}

#[tokio::test]
async fn a_profile_or_a_rule_naming_one_that_is_refused_is_a_400_that_changes_nothing() {
    let (app, state) = app_with_state("");
    create(&app, &profiles_body(&ed25519())).await;
    let before = admin(&app, "GET", LIST, None).await.1;
    let secret = crate::test_values::random_secret();
    let profile = |p: serde_json::Value| json!({ "profiles": { "p": p } });
    for (patch, why) in [
        (
            profile(json!({ "env": { "LD_PRELOAD": secret } })),
            "env may not set LD_PRELOAD",
        ),
        (
            profile(json!({ "env": { "GIT_CONFIG_COUNT": "1" } })),
            "GIT_CONFIG_COUNT",
        ),
        (
            profile(json!({ "pin_env": { "set": { "PATH": secret } } })),
            "pin_env.set may not set PATH",
        ),
        (
            profile(json!({ "env": { "A": "{{session:login}}" } })),
            "session",
        ),
        (profile(json!({ "env": { "A": "{{vault:" } })), "malformed"),
        (
            profile(json!({ "pin_env": { "set": { "A": "{{vault:x}}" } } })),
            "pin_env is literal",
        ),
        (
            profile(json!({ "env": { "A": "1" }, "pin_env": { "unset": ["A"] } })),
            "variable A is named twice",
        ),
        (profile(json!({ "cwd": "relative" })), "absolute"),
        (profile(json!({ "cwd": "/srv/../etc" })), "'..'"),
        (
            profile(json!({ "cwd": "/srv/iac/sgc/secrets/x" })),
            "protected path",
        ),
        (profile(json!({ "cwd": null })), "Invalid JSON"),
        (profile(json!({ "colour": 1 })), "Invalid JSON"),
        (profile(json!({ "pin_env": { "x": 1 } })), "Invalid JSON"),
        (json!({ "profiles": { "a b": {} } }), "profile name"),
        // The rules still name `tf-read`.
        (
            json!({ "profiles": {} }),
            "rules[0]: profile tf-read is not a profile of target t",
        ),
        (
            json!({ "rules": [{ "allow": "ls", "profile": "nope" }] }),
            "rules[0]: profile nope is not a profile of target t",
        ),
        (
            json!({ "rules": [{ "allow": "ls", "profile": "a b" }] }),
            "profile is the name of a profile",
        ),
        (
            json!({ "rules": [{ "allow": "ls", "profile": null }] }),
            "Invalid JSON",
        ),
    ] {
        let (s, j) = admin(
            &app,
            "PATCH",
            "/v1/admin/ssh/targets/t",
            Some(&patch.to_string()),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{patch}: {j}");
        let message = j["error"].as_str().unwrap();
        assert!(message.contains(why), "{patch}: {j}");
        assert!(!message.contains(&secret), "a value in an error: {j}");
        // The same through a create.
        let mut b = profiles_body(&ed25519());
        b["name"] = json!("new");
        b["host"] = json!("new.lab");
        for (k, v) in patch.as_object().unwrap() {
            b[k] = v.clone();
        }
        let (s, j) = create(&app, &b).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{patch}: {j}");
    }
    let (s, _) = admin(
        &app,
        "PATCH",
        "/v1/admin/ssh/targets/t",
        Some(r#"{"profiles":null}"#),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(admin(&app, "GET", LIST, None).await.1, before);
    // The refused values reached no event: a failed change records only that
    // it failed.
    assert!(!all_events_text(&state).contains(&secret));
}

#[tokio::test]
async fn profiles_survive_a_restart_through_the_targets_file() {
    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("agent_keys.json");
    let b = profiles_body(&ed25519());
    let shown;
    {
        let (app, _state) = build_with("", 1000, Some(keys.clone()));
        let (s, made) = create(&app, &b).await;
        assert_eq!(s, StatusCode::CREATED, "{made}");
        shown = made;
    }
    let (app, state) = build_with("", 1000, Some(keys));
    assert_eq!(state.ssh_targets.check(), Ok(()));
    let (_, listed) = admin(&app, "GET", LIST, None).await;
    assert_eq!(listed[0]["profiles"], shown["profiles"]);
    assert_eq!(listed[0]["rules"], shown["rules"]);
    assert_eq!(listed[0]["version"], shown["version"]);
}

/// The profiles count toward the same bound as the rules, and the change
/// event of the largest policy there is (rules and profiles that fill the
/// bound together, profile values of quotes, which double when escaped) still
/// fits one UDP syslog datagram.
#[tokio::test]
async fn the_change_event_of_the_largest_policy_with_profiles_fits_one_datagram() {
    let quoted = format!("ls '{}'", "\"".repeat(43));
    let pins: Vec<String> = (0..crate::ssh::targets::MAX_PINS)
        .map(|_| line(&ed25519()))
        .collect();
    let name = "n".repeat(64);
    let body_of = |vars: usize| {
        let rules: Vec<serde_json::Value> = (0..40)
            .map(|_| json!({"allow": quoted, "stdin": true, "profile": "p"}))
            .collect();
        let env: serde_json::Map<String, serde_json::Value> = (0..vars)
            .map(|i| (format!("V{i:02}"), json!("\"".repeat(400))))
            .collect();
        json!({
            "name": name,
            "host": "t.lab",
            "user": "agent",
            "key": "docker1_ssh",
            "host_keys": pins,
            "rules": rules,
            "protected_paths": ["/opt/x"],
            "profiles": { "p": { "env": env, "cwd": "/srv" } },
        })
    };
    let fits = |vars: usize| {
        let spec: TargetSpec = serde_json::from_value(body_of(vars)).unwrap();
        crate::ssh::targets::Target::from_spec(
            &spec,
            Profile::Compatible,
            crate::ssh::targets::Source::Api,
            None,
        )
    };
    // Profiles push a target over the bound that its rules alone fit.
    assert!(fits(0).is_ok());
    let largest = (0..=64).take_while(|&n| fits(n).is_ok()).last().unwrap();
    assert!(largest > 0 && largest < 64, "{largest}");
    let e = fits(largest + 1).unwrap_err();
    assert!(
        e.contains("rules, protected_paths, profiles and write_paths take")
            && e.contains("more than a target may"),
        "{e}"
    );

    let (app, state) = app_with_state("");
    let (s, j) = create(&app, &body_of(largest)).await;
    assert_eq!(s, StatusCode::CREATED, "{j}");
    let (s, j) = admin(
        &app,
        "PATCH",
        &format!("{LIST}/{name}"),
        Some(r#"{"port":2222}"#),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{j}");
    let events = events_of(&state, "ssh_target_change");
    let event = events[0].to_string();
    assert!(event.len() + 512 <= 65_507, "{}", event.len());
    // Both sides hold the profiles in full.
    assert_eq!(
        details(&events[0])["before"]["profiles"],
        details(&events[0])["after"]["profiles"]
    );
}

#[tokio::test]
async fn profiles_of_the_configuration_file_are_reported_at_start_in_full() {
    let key = ed25519();
    let (app, state) = build_configured("", 1000, None, |c: &mut Config| {
        configured(&key)(c);
        c.ssh.targets[0].profiles = serde_json::from_value(json!({
            "p": { "env": { "TOKEN": "{{vault:t}}" }, "cwd": "/srv" }
        }))
        .unwrap();
        c.ssh.targets[0].rules =
            vec![serde_json::from_value(json!({"allow": "uptime", "profile": "p"})).unwrap()];
    });
    assert_eq!(
        crate::api::ssh_targets::report_config_targets_at_startup(&state),
        1
    );
    let e = &events_of(&state, "ssh_target_loaded")[0];
    assert_eq!(
        details(e)["after"]["profiles"],
        json!({ "p": { "env": { "TOKEN": "{{vault:t}}" }, "cwd": "/srv" } })
    );
    assert_eq!(details(e)["after"]["rules"][0]["profile"], "p");
    let (_, listed) = admin(&app, "GET", LIST, None).await;
    assert_eq!(listed[0]["profiles"], details(e)["after"]["profiles"]);
}

// ── A target whose policy this build refuses ──────────────────────────────────

/// A target of the configuration file with a rule that a fixed list refuses
/// (as one stored by an earlier build might be), beside one that is fine.
fn with_a_refused_rule(key: &PublicKey) -> impl FnOnce(&mut Config) {
    let mut refused = TargetSpec {
        name: "old".into(),
        host: "old.lab".into(),
        port: 22,
        user: "agent".into(),
        key: "old_key".into(),
        host_keys: vec![line(key)],
        profile: None,
        rules: vec![],
        protected_paths: vec![],
        write_paths: Vec::new(),
        profiles: Default::default(),
    };
    refused.rules = vec![
        serde_json::from_value(json!({"allow": "uptime"})).unwrap(),
        serde_json::from_value(json!({"allow": "docker run --volumes-from ferrowarden **"}))
            .unwrap(),
    ];
    let mut fine = refused.clone();
    fine.name = "fine".into();
    fine.host = "fine.lab".into();
    fine.rules = vec![serde_json::from_value(json!({"allow": "uptime"})).unwrap()];
    move |c: &mut Config| {
        c.ssh = SshConfig {
            targets_file: None,
            targets: vec![refused, fine],
            install_key_file: None,
            written_file: None,
        };
    }
}

#[tokio::test]
async fn a_disabled_target_says_so_in_the_admin_answers_the_status_the_startup_event_and_the_log() {
    let key = ed25519();
    let (app, state) = build_configured("", 1000, None, with_a_refused_rule(&key));
    state.set_unlocked().await;
    // The start's check passes.
    state.ssh_targets.check().unwrap();

    let (s, list) = admin(&app, "GET", LIST, None).await;
    assert_eq!(s, StatusCode::OK, "{list}");
    let of = |name: &str| {
        list.as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == name)
            .unwrap()
            .clone()
    };
    let why = of("old")["disabled"].as_str().unwrap().to_string();
    assert!(
        why.starts_with("rules[1]: this rule would allow a command Ferrowarden never allows:"),
        "{why}"
    );
    assert!(of("fine").get("disabled").is_none());
    // Its policy is shown as written.
    assert_eq!(
        of("old")["rules"][1]["allow"],
        "docker run --volumes-from ferrowarden **"
    );
    // The version does not hold the disabled mark: the same target without it
    // has the same version.
    let mut plain = state.ssh_targets.get("old").unwrap();
    let version = plain.version();
    plain.disabled = None;
    assert_eq!(plain.version(), version);

    // The status lists it, and lists none when there are none.
    let (s, status) = admin(&app, "GET", "/v1/admin/status", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(status["ssh_targets_disabled"], json!(["old"]));
    let (clean, clean_state) = build_configured("", 1000, None, |_| {});
    let _ = clean_state;
    let (_, status) = admin(&clean, "GET", "/v1/admin/status", None).await;
    assert_eq!(status["ssh_targets_disabled"], json!([]));

    // The startup event of the configured target says it is disabled, with
    // the sentence and nothing of a request; the other one does not.
    assert_eq!(
        crate::api::ssh_targets::report_config_targets_at_startup(&state),
        2
    );
    let events = events_of(&state, "ssh_target_loaded");
    let loaded = |name: &str| {
        events
            .iter()
            .find(|e| details(e)["target"] == name)
            .map(|e| details(e).clone())
            .unwrap()
    };
    assert_eq!(loaded("old")["disabled"], true);
    // An event's text member is cut to a bounded length.
    let reason = loaded("old")["disabled_reason"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(!reason.is_empty() && why.starts_with(&reason), "{reason}");
    assert!(loaded("fine").get("disabled").is_none());
    assert_eq!(crate::api::ssh_targets::warn_disabled_at_startup(&state), 1);
}

#[tokio::test]
async fn a_change_that_keeps_the_refused_rule_is_a_400_and_one_that_replaces_it_works() {
    let key = ed25519();
    // An API target holding a refused rule, as a file written by an earlier
    // build would: written by hand to the store's file.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ssh_targets.json");
    let store = crate::ssh::targets::TargetStore::new(
        Some(path.clone()),
        crate::tls::Profile::Compatible,
        &[],
    );
    let mut entry = json!({
        "name": "old", "host": "old.lab", "port": 22, "user": "agent", "key": "k",
        "host_keys": [key.to_openssh().unwrap()], "created_at": "2026-12-01T00:00:00Z",
        "rules": [{ "allow": "uptime" }, { "allow": "bash -c **" }],
    });
    std::fs::write(&path, json!([entry.clone()]).to_string()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert!(store.get("old").unwrap().disabled.is_some());
    // Through the API's own store: the same file.
    let (app2, state2) = build_configured("", 1000, None, |c: &mut Config| {
        c.ssh.targets_file = Some(path.clone());
    });
    state2.set_unlocked().await;
    let (s, list) = admin(&app2, "GET", LIST, None).await;
    assert_eq!(s, StatusCode::OK, "{list}");
    assert!(list[0]["disabled"]
        .as_str()
        .unwrap()
        .starts_with("rules[1]:"));

    let (s, j) = admin(
        &app2,
        "PATCH",
        &format!("{LIST}/old"),
        Some(&json!({ "user": "other" }).to_string()),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{j}");
    let message = j["error"].as_str().unwrap();
    assert!(
        message.contains("rules[1]") && message.contains("never allows"),
        "{message}"
    );

    let (s, j) = admin(
        &app2,
        "PATCH",
        &format!("{LIST}/old"),
        Some(&json!({ "rules": [{ "allow": "uptime" }] }).to_string()),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{j}");
    assert!(j.get("disabled").is_none(), "{j}");
    let (_, status) = admin(&app2, "GET", "/v1/admin/status", None).await;
    assert_eq!(status["ssh_targets_disabled"], json!([]));

    // A disabled target can be deleted.
    entry["rules"] = json!([{ "allow": "uptime" }, { "allow": "bash -c **" }]);
    std::fs::write(&path, json!([entry]).to_string()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let (s, j) = admin(&app2, "DELETE", &format!("{LIST}/old"), None).await;
    assert_eq!(s, StatusCode::OK, "{j}");
    let (_, list) = admin(&app2, "GET", LIST, None).await;
    assert_eq!(list, json!([]));
}
