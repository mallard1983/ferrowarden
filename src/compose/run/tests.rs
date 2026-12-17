//! The parts of a call that need no Docker. The whole of it is tested with
//! the real binary, Compose and Docker by `scripts/compose-helper-test.sh`.

use super::*;

fn args(words: &[&str]) -> Result<Call, &'static str> {
    let words: Vec<String> = words.iter().map(|w| (*w).to_owned()).collect();
    Call::parse(&words).map_err(|r| r.0)
}

#[test]
fn the_arguments_are_a_project_and_one_word() {
    assert_eq!(args(&["app", "status"]), Ok(Call::Status("app".into())));
    assert_eq!(
        args(&["app", "up"]),
        Ok(Call::Change("app".into(), Action::Up))
    );
    assert_eq!(args(&["--recheck"]), Ok(Call::Recheck));
    for bad in [
        &[][..],
        &["app"],
        &["app", "recheck"],
        &["app", "logs"],
        &["app", "config"],
        &["app", "up", "--build"],
        &["../app", "up"],
        &["app_x", "up"],
        &["--recheck", "app"],
        &["-p", "up"],
    ] {
        assert_eq!(args(bad), Err(reason::USAGE), "{bad:?}");
    }
}

#[test]
fn an_answer_repeats_only_plain_words() {
    let line = |service: &str| Line::Service {
        service: service.into(),
        state: "running".into(),
        health: "healthy".into(),
        exit_code: None,
    };
    let ok = answer(&Outcome {
        lines: vec![
            line("web"),
            line("a b\nservice forged"),
            Line::Removed {
                project: "app".into(),
                service: "db".into(),
            },
        ],
        refused: None,
    });
    assert_eq!(
        ok,
        "ok\nservice web running healthy -\nservice ? running healthy -\nremoved app db\n"
    );
    assert_eq!(
        answer(&Outcome {
            lines: vec![Line::Removed {
                project: "app".into(),
                service: "web".into(),
            }],
            refused: Some(Refusal(crate::install::reason::LOCK_BUSY)),
        }),
        "refused lock_busy\nremoved app web\n"
    );
}

#[test]
fn a_service_is_labelled_and_cannot_make_devices() {
    let mut s = serde_json::json!({ "image": "x" });
    harden(&mut s, "g1").unwrap();
    assert_eq!(s["labels"][GENERATION_LABEL], "g1");
    assert_eq!(s["cap_drop"], serde_json::json!(["MKNOD"]));
    let mut s = serde_json::json!({ "labels": {"a": "b"}, "cap_drop": ["ALL"] });
    harden(&mut s, "g1").unwrap();
    assert_eq!(s["labels"]["a"], "b");
    assert_eq!(s["cap_drop"], serde_json::json!(["ALL", "MKNOD"]));
    for label in [
        GENERATION_LABEL,
        NETWORK_LABEL,
        "com.docker.compose.project",
    ] {
        let mut s = serde_json::json!({ "labels": { label: "x" } });
        assert_eq!(
            harden(&mut s, "g1").err().map(|r| r.0),
            Some(reason::LABEL_RESERVED)
        );
    }
}

#[test]
fn the_users_of_a_protected_env_file_are_found() {
    let named = serde_json::json!({ "services": {
        "a": { "env_file": [{ "path": "/srv/app/x.env", "format": "raw" }] },
        "b": { "env_file": [{ "path": "/srv/app/y.env" }] },
        "c": {},
    }});
    let found = env_file_users(&named, &BTreeSet::from(["/srv/app/x.env"])).unwrap();
    assert_eq!(found, BTreeSet::from(["a".to_owned()]));
    for bad in [
        serde_json::json!({}),
        serde_json::json!({ "services": { "a": { "env_file": "x" } } }),
        serde_json::json!({ "services": { "a": { "env_file": [{ "file": "x" }] } } }),
    ] {
        assert!(env_file_users(&bad, &BTreeSet::new()).is_err());
    }
}

#[test]
fn a_network_of_the_project_is_labelled_and_an_external_one_is_not() {
    let label = |mut n: Value| label_network(&mut n).map(|()| n["labels"][NETWORK_LABEL].clone());
    for own in [
        Value::Null,
        serde_json::json!({"name": "app_default"}),
        serde_json::json!({"external": false, "labels": {"a": "b"}}),
    ] {
        assert_eq!(label(own), Ok(Value::String("1".into())));
    }
    assert_eq!(
        label(serde_json::json!({"name": "x", "external": true})),
        Ok(Value::Null)
    );
    let taken = serde_json::json!({"labels": {NETWORK_LABEL: "1"}});
    assert_eq!(label(taken), Err(Refusal(reason::LABEL_RESERVED)));
}
