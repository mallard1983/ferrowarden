//! An SSH key item through the real router: listed, marked `ssh_key`, and
//! refused as a `{{vault:NAME}}` placeholder however it is named, with no
//! value read and nothing sent. (The MCP server reaches the vault only through
//! `/v1/forward`, so this is its path too.)

use super::*;
use crate::vault::fake::FakeVault;
use crate::vault::model::{FieldInfo, FieldKind, ItemKind};

fn fake(state: &AppState) -> &FakeVault {
    match &*state.vault {
        crate::vault::ActiveVault::Fake(f) => f,
        _ => unreachable!("the test state uses the fake vault"),
    }
}

struct Setup {
    app: Router,
    state: Arc<AppState>,
    up: Upstream,
    token: String,
    key_id: String,
}

/// An SSH key item that shows every value an item can have (a password, a
/// user name, notes, a field, a host binding), so that only its kind can be
/// what refuses it.
async fn setup() -> Setup {
    let up = upstream(|_, _| http(200, &[], r#"{"ok":true}"#)).await;
    let (app, state) = local_app(|c| c.allow_http_credentials = true).await;
    let (key_id, token) = make_agent(&app, "agent-a").await;
    let mut ssh = CredentialEntry::ssh_key("k1");
    ssh.uris = vec![up.base()];
    ssh.has_password = true;
    ssh.has_username = true;
    ssh.has_notes = true;
    ssh.fields = vec![FieldInfo {
        name: "memo".into(),
        kind: FieldKind::Hidden,
    }];
    {
        let mut creds = state.credentials.write().await;
        creds.insert("docker1_ssh".into(), vec![ssh]);
        creds.insert(
            "ordinary".into(),
            vec![CredentialEntry::login("o1", &[&up.base()])],
        );
    }
    fake(&state).set_password("k1", "x");
    fake(&state).set_value("k1", "notes", "x");
    Setup {
        app,
        state,
        up,
        token,
        key_id,
    }
}

const SELECTORS: [&str; 6] = [
    "",
    ":password",
    ":username",
    ":notes",
    ":field:memo",
    ":next",
];

#[tokio::test]
async fn an_ssh_key_is_refused_as_a_placeholder_in_every_part_of_a_request() {
    let s = setup().await;
    let base = s.up.base();
    for sel in SELECTORS {
        let p = format!("{{{{vault:docker1_ssh{sel}}}}}");
        for payload in [
            json!({"request": {"method": "GET", "url": format!("{base}/x"), "headers": {"X-K": p}}}),
            json!({"request": {"method": "POST", "url": format!("{base}/x"), "body": {"k": p}}}),
            json!({"request": {"method": "GET", "url": format!("{base}/x?k={p}")}}),
        ] {
            let (st, resp) = fwd(&s.app, &s.token, payload).await;
            assert_eq!(st, StatusCode::FORBIDDEN, "{sel}: {resp}");
            let message = resp["error"].as_str().unwrap();
            assert!(
                message.contains("SSH key") && message.contains("docker1_ssh"),
                "{sel}: {message}"
            );
        }
    }
    assert_eq!(s.up.hits(), 0, "nothing was sent");
    assert_eq!(fake(&s.state).value_reads(), 0, "no value was read");
}

#[tokio::test]
async fn one_ssh_key_placeholder_refuses_the_whole_request() {
    let s = setup().await;
    let base = s.up.base();
    let (st, _) = fwd(
        &s.app,
        &s.token,
        json!({"request": {"method": "GET", "url": format!("{base}/x"),
            "headers": {"A": "{{vault:ordinary}}", "B": "{{vault:docker1_ssh}}"}}}),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(s.up.hits(), 0);
    assert_eq!(fake(&s.state).value_reads(), 0);
}

#[tokio::test]
async fn the_policy_preview_says_the_same() {
    let s = setup().await;
    let base = s.up.base();
    let body = json!({"request": {"method": "GET", "url": format!("{base}/x"),
        "headers": {"A": "{{vault:docker1_ssh}}"}}})
    .to_string();
    let (st, resp) = admin(
        &s.app,
        "POST",
        &format!("/v1/admin/keys/{}/preview", s.key_id),
        Some(&body),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{resp}");
    assert_eq!(resp["request_check"]["allowed"], false);
    assert_eq!(resp["request_check"]["status"], 403);
}

#[tokio::test]
async fn the_listing_shows_the_key_as_unusable_with_no_placeholder() {
    let s = setup().await;
    let (st, _, resp) = call(
        &s.app,
        "GET",
        "/v1/credentials?detail=true",
        &[("x-agent-key", &s.token)],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let item = resp
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "docker1_ssh")
        .expect("the key item is listed");
    assert_eq!(item["type"], "ssh_key");
    assert!(item["unavailable"].as_str().unwrap().contains("SSH key"));
    for member in [
        "placeholder",
        "username",
        "notes",
        "fields",
        "totp",
        "next",
        "card",
        "bound_to",
    ] {
        assert!(
            item.get(member).is_none()
                || item[member].is_null()
                || item[member].as_object().is_some_and(|o| o.is_empty()),
            "{member}: {item}"
        );
    }
    assert!(!item.to_string().contains("{{vault:docker1_ssh"));
    // The plain listing has only the name.
    let (_, _, names) = call(
        &s.app,
        "GET",
        "/v1/credentials",
        &[("x-agent-key", &s.token)],
        None,
    )
    .await;
    assert!(names.as_array().unwrap().contains(&json!("docker1_ssh")));
}

#[tokio::test]
async fn the_kind_survives_in_the_cache_as_an_ssh_key() {
    let s = setup().await;
    let creds = s.state.credentials.read().await;
    assert_eq!(creds["docker1_ssh"][0].kind, ItemKind::SshKey);
}
