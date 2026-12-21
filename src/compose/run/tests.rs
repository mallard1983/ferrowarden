//! The parts of a call that need no Docker. The whole of it is tested with
//! the real binary, Compose and Docker by `scripts/compose-helper-test.sh`.

use super::*;

/// The wrapper's judgement of an answer, included as it is, so what the
/// helper prints is held to what the wrapper takes (`src/exec_wrapper`).
#[path = "../../exec_wrapper/answer.rs"]
mod wrapper_answer;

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
fn an_env_or_label_file_that_is_not_an_input_is_refused() {
    let inputs = BTreeSet::from(["/srv/app/x.env", "/srv/app/.env"]);
    let refused = |named: Value| service_files_are_inputs(&named, &inputs).err().map(|r| r.0);
    let ok = serde_json::json!({ "services": {
        "a": { "env_file": [{ "path": "/srv/app/x.env" }, "/srv/app/.env"] },
        "b": { "label_file": ["/srv/app/x.env"] },
        "c": { "label_file": "/srv/app/x.env" },
        "d": {},
    }});
    assert_eq!(refused(ok), None);
    for named in [
        serde_json::json!({ "services": { "a": { "env_file": [{ "path": "/usr/lib/os-release" }] } } }),
        serde_json::json!({ "services": { "a": { "env_file": ["/srv/app/y.env"] } } }),
        serde_json::json!({ "services": { "a": { "label_file": ["/usr/lib/os-release"] } } }),
        serde_json::json!({ "services": { "a": { "label_file": "/usr/lib/os-release" } } }),
    ] {
        assert_eq!(refused(named), Some(reason::FILE_NOT_REGISTERED));
    }
    for bad in [
        serde_json::json!({}),
        serde_json::json!({ "services": { "a": { "env_file": "/srv/app/x.env" } } }),
        serde_json::json!({ "services": { "a": { "label_file": [{ "file": "x" }] } } }),
    ] {
        assert_eq!(refused(bad), Some(docker::reason::RENDER_FAILED));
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
    let external =
        serde_json::json!({"external": true, "labels": {"com.docker.compose.project": "x"}});
    assert_eq!(label(external), Err(Refusal(reason::LABEL_RESERVED)));
}

/// A reserved label is refused wherever a project can set one: on a service,
/// in its `deploy`, on a network and on a volume.
#[test]
fn a_reserved_label_is_refused_everywhere() {
    for key in [
        "com.docker.compose.project",
        "dev.ferrowarden.compose.generation",
    ] {
        let labels = serde_json::json!({ key: "x" });
        let mut s = serde_json::json!({ "deploy": { "labels": labels } });
        assert_eq!(harden(&mut s, "g1"), Err(Refusal(reason::LABEL_RESERVED)));
        let volume = serde_json::json!({ "labels": labels });
        assert_eq!(
            no_reserved_label(&volume),
            Err(Refusal(reason::LABEL_RESERVED))
        );
    }
    let mut s = serde_json::json!({ "deploy": { "labels": { "a": "b" } } });
    assert!(harden(&mut s, "g1").is_ok());
    for fine in [
        Value::Null,
        serde_json::json!({}),
        serde_json::json!({ "labels": { "a": "b" } }),
    ] {
        assert_eq!(no_reserved_label(&fine), Ok(()));
    }
}

/// What the helper prints, the wrapper relays: every shape of answer passes
/// its grammar, with the exit code `main` gives it (0 for `ok`, 1 for a
/// refusal).
#[test]
fn every_answer_the_helper_prints_passes_the_wrappers_grammar() {
    let service = |name: &str, state: &str, health: &str, exit_code| Line::Service {
        service: name.into(),
        state: state.into(),
        health: health.into(),
        exit_code,
    };
    let removed = |project: &str, name: &str| Line::Removed {
        project: project.into(),
        service: name.into(),
    };
    let long = "a".repeat(300);
    let lines = || {
        vec![
            removed("app", "db"),
            removed("a b", &long),
            service("web", "running", "healthy", None),
            service("a.b_c-D", "exited", "none", Some(137)),
            service("x", "dead", "unhealthy", Some(-1)),
            service("a b\nservice forged", &long, "", Some(i64::MIN)),
            service("web", "running", "healthy", Some(i64::MAX)),
        ]
    };
    for refused in std::iter::once(None).chain(
        policy::reason::ALL
            .iter()
            .copied()
            .chain([
                reason::INTERNAL,
                reason::LIST_NOT_ADOPTED,
                reason::RECHECK_INCOMPLETE,
                reason::USAGE,
            ])
            .map(|code| Some(Refusal(code))),
    ) {
        // A refusal says what a recheck removed, and no service.
        let shown: Vec<Line> = lines()
            .into_iter()
            .filter(|l| refused.is_none() || matches!(l, Line::Removed { .. }))
            .collect();
        for lines in [Vec::new(), shown] {
            let outcome = Outcome { lines, refused };
            let text = answer(&outcome);
            let exit = if refused.is_none() { 0 } else { 1 };
            assert_eq!(
                wrapper_answer::validate(text.as_bytes(), Some(exit)),
                Some(refused.is_none()),
                "{text:?}"
            );
            // And not with the other exit code.
            assert_eq!(
                wrapper_answer::validate(text.as_bytes(), Some(1 - exit)),
                None
            );
        }
    }
}

#[test]
fn a_file_counts_as_written_only_for_the_tickets_host() {
    let record = |path: &str, target: &str, byte: u8| written::Written {
        path: path.into(),
        target: target.into(),
        port: 22,
        sha384: [byte; 48],
    };
    let records = [
        record("/srv/app/.env", "app.example.net", 1),
        record("/srv/app/key", "other.example.net", 2),
    ];
    let wrote_on =
        |written: &[written::Written], host: &str, path: &str, sha: Option<&[u8; 48]>| {
            wrote_on(written, host, 22, path, sha)
        };
    // The same host on another port is another machine.
    assert!(!super::wrote_on(
        &records,
        "app.example.net",
        2222,
        "/srv/app/.env",
        None
    ));
    // Written by a ticket for the ticket's host, with that content.
    assert!(wrote_on(
        &records,
        "app.example.net",
        "/srv/app/.env",
        Some(&[1; 48])
    ));
    // The generation-reuse check asks about the path only.
    assert!(wrote_on(&records, "app.example.net", "/srv/app/.env", None));
    // Written for another host: not here.
    assert!(!wrote_on(&records, "app.example.net", "/srv/app/key", None));
    assert!(!wrote_on(
        &records,
        "app.example.net",
        "/srv/app/key",
        Some(&[2; 48])
    ));
    // Other content, other path, and a host that only differs in case or
    // spelling: the match is exact, as the installer's is.
    assert!(!wrote_on(
        &records,
        "app.example.net",
        "/srv/app/.env",
        Some(&[9; 48])
    ));
    assert!(!wrote_on(
        &records,
        "app.example.net",
        "/srv/app/other",
        None
    ));
    assert!(!wrote_on(
        &records,
        "App.example.net",
        "/srv/app/.env",
        None
    ));
    // A target's name is not a host.
    assert!(!wrote_on(&records, "app-host", "/srv/app/.env", None));
}

#[test]
fn a_generation_is_judged_by_the_records_of_its_own_host() {
    use std::collections::BTreeSet;
    let record = |host: &str| Record {
        project: "app".into(),
        registration: String::new(),
        host: host.into(),
        port: 22,
        protected: BTreeSet::from(["/srv/app/.env".to_owned()]),
        verdict: Default::default(),
    };
    let written = [written::Written {
        path: "/srv/app/.env".into(),
        target: "a.lab".into(),
        port: 22,
        sha384: [1; 48],
    }];
    let inputs = || ["/srv/app/.env", "/srv/app/plain"].into_iter();
    let protected = |p: &str| Ok::<_, ()>(p == "/srv/app/.env");
    // Started through a.lab, which has the record; the call that rechecks
    // names another host, which is not looked at.
    assert_eq!(
        inputs_still_ours(&written, &record("a.lab"), inputs(), &protected),
        Ok(true)
    );
    // The generation's own host has no record of the file.
    assert_eq!(
        inputs_still_ours(&written, &record("b.lab"), inputs(), &protected),
        Ok(false)
    );
    // Protected now but not when the generation was made.
    let mut not_then = record("a.lab");
    not_then.protected.clear();
    assert_eq!(
        inputs_still_ours(&written, &not_then, inputs(), &protected),
        Ok(false)
    );
    // The generation's host on another port has no record of it either.
    let mut other_port = record("a.lab");
    other_port.port = 2222;
    assert_eq!(
        inputs_still_ours(&written, &other_port, inputs(), &protected),
        Ok(false)
    );
    // Not protected now: nothing to say.
    assert_eq!(
        inputs_still_ours(&written, &record("b.lab"), inputs(), &|_| Ok::<_, ()>(
            false
        )),
        Ok(true)
    );
    // A path that cannot be judged is not passed over.
    assert_eq!(
        inputs_still_ours(&written, &record("a.lab"), inputs(), &|_| Err(())),
        Err(())
    );
}
