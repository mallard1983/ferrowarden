//! The plan store: what it records, what it ignores, what it forgets.

use super::*;
use crate::ssh::exec::Stream;
use crate::ssh::rules::{Kind, RuleSpec};
use crate::ssh::targets::{Source, TargetSpec};
use crate::tls::Profile;
use russh::keys::{Algorithm, PrivateKey};

fn target_on(name: &str, host: &str, port: u16, allow: &str) -> Target {
    let pin = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let spec = TargetSpec {
        name: name.into(),
        host: host.into(),
        port,
        user: "agent".into(),
        key: "k_ssh".into(),
        host_keys: vec![pin.public_key().to_openssh().unwrap()],
        profile: None,
        rules: vec![RuleSpec {
            allow: allow.into(),
            kind: None,
            stdin: false,
            profile: None,
            reads: None,
            prepare: Vec::new(),
            bind_file: None,
            makes_bind_file: Some("/plans/x".into()),
            windows: Vec::new(),
        }],
        protected_paths: vec![],
        write_paths: Vec::new(),
        profiles: Default::default(),
    };
    Target::from_spec(&spec, Profile::Compatible, Source::Api, None).unwrap()
}

fn target(name: &str) -> Target {
    target_on(name, "t.lab", 22, "tf plan -out=/plans/x")
}

fn rule(path: Option<&str>) -> RuleMatch {
    RuleMatch {
        index: 0,
        allow: "tf plan -out=/plans/x".into(),
        kind: Kind::Write,
        program: "tf".into(),
        profile: None,
        bind_file: None,
        makes_bind_file: path.map(String::from),
        compose: None,
        root_read: None,
    }
}

fn outcome(stdout: Stream, hash: Option<u8>) -> ExecOutcome {
    ExecOutcome {
        exit: None,
        stdout,
        stderr: Stream {
            body: "stderr text".into(),
            base64: false,
        },
        truncated: false,
        withheld: false,
        timed_out: false,
        ended_cleanly: true,
        bind_file_sha384: hash.map(|b| [b; SHA384_LEN]),
        definition_sha384: None,
        failed_prepare: None,
        duration: std::time::Duration::ZERO,
        bytes_in: 0,
        bytes_out: 0,
        negotiated: crate::ssh::Negotiated {
            kex: "k",
            host_key_alg: "h",
            cipher_c2s: "c",
            cipher_s2c: "c",
            strict_kex: true,
        },
    }
}

fn text(body: &str) -> Stream {
    Stream {
        body: body.into(),
        base64: false,
    }
}

fn maker() -> MadeWith {
    MadeWith {
        key_id: "key-1".into(),
        key_name: "agent-a".into(),
    }
}

fn at(secs: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(1_700_000_000 + secs, 0).unwrap()
}

fn live(t: &Target) -> impl Fn(&str) -> Option<String> + '_ {
    move |name| (name == t.name).then(|| t.version())
}

#[test]
fn a_finished_plan_run_is_recorded_under_host_port_and_path() {
    let store = PlanStore::default();
    let t = target("ro");
    store.record(
        &t,
        &rule(Some("/plans/x")),
        &outcome(text("plan out"), Some(7)),
        &maker(),
        at(0),
    );
    let got = store.latest("t.lab", 22, "/plans/x", live(&t)).unwrap();
    assert_eq!(got.sha384, [7; SHA384_LEN]);
    assert_eq!((got.target.as_str(), got.made_at), ("ro", at(0)));
    assert_eq!(got.target_version, t.version());
    assert_eq!(got.made_with, maker());
    assert_eq!(
        got.output,
        PlanOutput::Text {
            text: "plan out".into(),
            cut: false
        }
    );
    // Another path, port or host has none.
    assert!(store.latest("t.lab", 22, "/plans/y", live(&t)).is_none());
    assert!(store.latest("t.lab", 2222, "/plans/x", live(&t)).is_none());
    assert!(store.latest("u.lab", 22, "/plans/x", live(&t)).is_none());
}

#[test]
fn a_plan_made_on_one_target_is_found_for_another_of_the_same_host() {
    let store = PlanStore::default();
    let ro = target("ro");
    store.record(
        &ro,
        &rule(Some("/plans/x")),
        &outcome(text("p"), Some(1)),
        &maker(),
        at(0),
    );
    // The lookup is by host, port and path; the target that made it is what must still be live.
    assert!(store.latest("t.lab", 22, "/plans/x", live(&ro)).is_some());
}

#[test]
fn a_later_run_replaces_the_record() {
    let store = PlanStore::default();
    let t = target("ro");
    let r = rule(Some("/plans/x"));
    store.record(&t, &r, &outcome(text("one"), Some(1)), &maker(), at(0));
    store.record(&t, &r, &outcome(text("two"), Some(2)), &maker(), at(5));
    assert_eq!(store.len(), 1);
    let got = store.latest("t.lab", 22, "/plans/x", live(&t)).unwrap();
    assert_eq!(got.sha384, [2; SHA384_LEN]);
    assert_eq!(got.made_at, at(5));
}

#[test]
fn nothing_is_recorded_without_a_hash_or_without_makes_bind_file() {
    let store = PlanStore::default();
    let t = target("ro");
    store.record(
        &t,
        &rule(Some("/plans/x")),
        &outcome(text("p"), None),
        &maker(),
        at(0),
    );
    store.record(
        &t,
        &rule(None),
        &outcome(text("p"), Some(1)),
        &maker(),
        at(0),
    );
    let mut applies = rule(None);
    applies.bind_file = Some("/plans/x".into());
    store.record(&t, &applies, &outcome(text("p"), Some(1)), &maker(), at(0));
    assert_eq!(store.len(), 0);
}

#[test]
fn a_failed_record_does_not_remove_the_earlier_one() {
    let store = PlanStore::default();
    let t = target("ro");
    let r = rule(Some("/plans/x"));
    store.record(&t, &r, &outcome(text("one"), Some(1)), &maker(), at(0));
    store.record(&t, &r, &outcome(text("two"), None), &maker(), at(1));
    let got = store.latest("t.lab", 22, "/plans/x", live(&t)).unwrap();
    assert_eq!(got.sha384, [1; SHA384_LEN]);
}

#[test]
fn binary_and_empty_output_keep_no_text() {
    let store = PlanStore::default();
    let t = target("ro");
    let r = rule(Some("/plans/x"));
    let binary = Stream {
        body: "AAEC".into(),
        base64: true,
    };
    store.record(&t, &r, &outcome(binary, Some(1)), &maker(), at(0));
    let got = store.latest("t.lab", 22, "/plans/x", live(&t)).unwrap();
    assert_eq!(got.output, PlanOutput::Binary);
    store.record(&t, &r, &outcome(text(""), Some(2)), &maker(), at(1));
    let got = store.latest("t.lab", 22, "/plans/x", live(&t)).unwrap();
    assert_eq!(got.output, PlanOutput::Empty);
}

#[test]
fn the_output_is_cut_at_64_kib_on_a_character_boundary() {
    let exact = "a".repeat(MAX_PLAN_OUTPUT);
    assert_eq!(
        PlanOutput::of(&text(&exact), false),
        PlanOutput::Text {
            text: exact.clone(),
            cut: false
        }
    );
    let over = format!("{exact}b");
    assert_eq!(
        PlanOutput::of(&text(&over), false),
        PlanOutput::Text {
            text: exact,
            cut: true
        }
    );
    // A three-byte character straddling the limit is dropped whole.
    let straddle = format!("{}€{}", "a".repeat(MAX_PLAN_OUTPUT - 1), "z".repeat(10));
    let PlanOutput::Text { text: kept, cut } = PlanOutput::of(&text(&straddle), false) else {
        panic!("text expected");
    };
    assert!(cut);
    assert_eq!(kept, "a".repeat(MAX_PLAN_OUTPUT - 1));
    // Every cut of a multi-byte text stays valid and within the cap.
    let wide = "€".repeat(MAX_PLAN_OUTPUT);
    let PlanOutput::Text { text: kept, cut } = PlanOutput::of(&text(&wide), false) else {
        panic!("text expected");
    };
    assert!(cut && kept.len() <= MAX_PLAN_OUTPUT && kept.len() % 3 == 0);
}

#[test]
fn only_stdout_is_kept() {
    let store = PlanStore::default();
    let t = target("ro");
    store.record(
        &t,
        &rule(Some("/plans/x")),
        &outcome(text("out"), Some(1)),
        &maker(),
        at(0),
    );
    let got = store.latest("t.lab", 22, "/plans/x", live(&t)).unwrap();
    assert!(!format!("{got:?}").contains("stderr text"));
    assert_eq!(
        got.output.clone(),
        PlanOutput::Text {
            text: "out".into(),
            cut: false
        }
    );
}

#[test]
fn the_oldest_record_is_evicted_past_the_cap() {
    let store = PlanStore::default();
    let t = target("ro");
    for i in 0..=MAX_PLANS {
        let path = format!("/plans/{i}");
        let mut r = rule(Some(&path));
        r.makes_bind_file = Some(path);
        store.record(&t, &r, &outcome(text("p"), Some(1)), &maker(), at(i as i64));
    }
    assert_eq!(store.len(), MAX_PLANS);
    assert!(store.latest("t.lab", 22, "/plans/0", live(&t)).is_none());
    assert!(store.latest("t.lab", 22, "/plans/1", live(&t)).is_some());
    assert!(store
        .latest("t.lab", 22, &format!("/plans/{MAX_PLANS}"), live(&t))
        .is_some());
}

#[test]
fn a_record_of_a_changed_target_is_ignored_and_dropped() {
    let store = PlanStore::default();
    let old = target_on("ro", "t.lab", 22, "tf plan -out=/plans/x");
    store.record(
        &old,
        &rule(Some("/plans/x")),
        &outcome(text("p"), Some(1)),
        &maker(),
        at(0),
    );
    // The same name with another policy has another version.
    let changed = target_on("ro", "t.lab", 22, "tf plan --other -out=/plans/x");
    assert_ne!(old.version(), changed.version());
    assert!(store
        .latest("t.lab", 22, "/plans/x", live(&changed))
        .is_none());
    assert_eq!(store.len(), 0);
}

#[test]
fn a_record_of_a_deleted_target_is_ignored() {
    let store = PlanStore::default();
    let t = target("ro");
    store.record(
        &t,
        &rule(Some("/plans/x")),
        &outcome(text("p"), Some(1)),
        &maker(),
        at(0),
    );
    assert!(store.latest("t.lab", 22, "/plans/x", |_| None).is_none());
    // Another target under another name does not stand in for it.
    let other = target("rw");
    assert!(store
        .latest("t.lab", 22, "/plans/x", live(&other))
        .is_none());
    assert_eq!(store.len(), 0);
}

#[test]
fn debug_shows_the_length_of_the_output_and_not_the_text() {
    let store = PlanStore::default();
    let t = target("ro");
    store.record(
        &t,
        &rule(Some("/plans/x")),
        &outcome(text("the secret-looking plan"), Some(1)),
        &maker(),
        at(0),
    );
    let got = store.latest("t.lab", 22, "/plans/x", live(&t)).unwrap();
    let shown = format!("{got:?} {store:?}");
    assert!(!shown.contains("secret-looking"), "{shown}");
    assert!(shown.contains("len: 23"), "{shown}");
}

#[test]
fn output_the_run_already_cut_is_marked_cut() {
    let PlanOutput::Text { cut, .. } = PlanOutput::of(&text("short"), true) else {
        panic!("not text");
    };
    assert!(cut);
}

#[test]
fn the_record_names_the_key_whose_run_made_it_and_the_next_one_replaces_it() {
    let store = PlanStore::default();
    let t = target("ro");
    let r = rule(Some("/plans/x"));
    store.record(&t, &r, &outcome(text("one"), Some(1)), &maker(), at(0));
    let other = MadeWith {
        key_id: "key-2".into(),
        key_name: "agent-b".into(),
    };
    // Another key's plan of the same file is recorded, not refused, and the
    // record says whose it is.
    store.record(&t, &r, &outcome(text("two"), Some(2)), &other, at(1));
    let got = store.latest("t.lab", 22, "/plans/x", live(&t)).unwrap();
    assert_eq!(got.sha384, [2; SHA384_LEN]);
    assert_eq!(got.made_with, other);
    // Debug output names the key, as events do.
    assert!(format!("{got:?}").contains("agent-b"));
}
