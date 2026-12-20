//! The approval decision: every cell of the matrix, as a pure function.

use super::*;
use serde_json::json;

fn policy(approval: &[&str]) -> KeyPolicy {
    KeyPolicy {
        credentials: vec!["*".to_string()],
        methods: vec!["*".to_string()],
        approval: approval.iter().map(|a| a.to_string()).collect(),
        ..KeyPolicy::default()
    }
}

/// `decide` for a request with no card.
fn decide(kind: Kind, policy: &KeyPolicy, vault_field: &BTreeMap<String, bool>) -> Decision {
    super::decide(kind, policy, vault_field, &BTreeSet::new())
}

fn fields(items: &[(&str, bool)]) -> BTreeMap<String, bool> {
    items.iter().map(|(i, f)| (i.to_string(), *f)).collect()
}

#[test]
fn a_read_rule_with_read_credentials_is_not_held() {
    let d = decide(
        Kind::Read,
        &policy(&[]),
        &fields(&[("key", false), ("token", false)]),
    );
    assert!(!d.write_rule && d.needs.is_empty() && !d.required());
    assert_eq!(d.needs_json(usize::MAX), (vec![], 0));
}

#[test]
fn a_write_rule_is_held_whatever_its_credentials_say() {
    let d = decide(Kind::Write, &policy(&[]), &fields(&[("key", false)]));
    assert!(d.write_rule && d.needs.is_empty());
    assert!(d.required());
    // Even with nothing to look up.
    assert!(decide(Kind::Write, &policy(&[]), &fields(&[])).required());
}

#[test]
fn a_read_rule_on_a_write_target_is_held_through_the_key_item() {
    let d = decide(
        Kind::Read,
        &policy(&[]),
        &fields(&[("docker1_rw", true), ("token", false)]),
    );
    assert!(!d.write_rule && d.required());
    assert_eq!(
        d.needs_json(usize::MAX).0,
        [json!({ "credential": "docker1_rw", "reasons": ["vault_field"] })]
    );
}

#[test]
fn the_key_policy_holds_a_read_rule_for_any_credential_it_names() {
    let d = decide(
        Kind::Read,
        &policy(&["vault_*"]),
        &fields(&[("key", false), ("vault_token", false)]),
    );
    assert!(d.required());
    assert_eq!(
        d.needs_json(usize::MAX).0,
        [json!({ "credential": "vault_token", "reasons": ["key_policy"] })]
    );
    // Both sources on one item: both reasons, neither exempts the other.
    let d = decide(Kind::Read, &policy(&["key"]), &fields(&[("key", true)]));
    assert_eq!(
        d.needs_json(usize::MAX).0,
        [json!({ "credential": "key", "reasons": ["vault_field", "key_policy"] })]
    );
}

#[test]
fn needs_are_sorted_by_item_name() {
    let d = decide(
        Kind::Read,
        &policy(&[]),
        &fields(&[("zz", true), ("aa", true), ("mm", false)]),
    );
    let names: Vec<&str> = d.needs.iter().map(|n| n.item.as_str()).collect();
    assert_eq!(names, ["aa", "zz"]);
}

#[test]
fn the_event_list_is_bounded_and_says_how_many_it_left_out() {
    // 100 items that need approval, one with a name past the field limit:
    // the event shows 64, each name cut, and counts the other 36. The
    // decision itself is of all of them.
    let long = "x".repeat(500);
    let mut items: Vec<(String, bool)> = (0..99).map(|i| (format!("item{i:03}"), true)).collect();
    items.push((long.clone(), true));
    let map: BTreeMap<String, bool> = items.into_iter().collect();
    let d = decide(Kind::Read, &policy(&[]), &map);
    assert_eq!(d.needs.len(), 100);
    assert!(d.required());
    let (shown, omitted) = d.needs_json(usize::MAX);
    assert_eq!((shown.len(), omitted), (MAX_CREDENTIAL_LABELS, 36));
    for v in &shown {
        assert!(v["credential"].as_str().unwrap().chars().count() <= MAX_FIELD_CHARS);
    }
    // Sorted by name, so the long one (`x...`) is past the cut; cut on its own.
    let one = decide(Kind::Read, &policy(&[]), &fields(&[(long.as_str(), true)]));
    let (shown, omitted) = one.needs_json(usize::MAX);
    assert_eq!(omitted, 0);
    assert_eq!(
        shown[0]["credential"].as_str().unwrap(),
        truncate(&long, MAX_FIELD_CHARS)
    );
}

#[test]
fn the_event_list_stops_at_its_byte_budget() {
    // Names of 128 four-byte characters: 64 of them pass the count limit,
    // but not a budget of 4 KiB. Entries are taken in order while they fit,
    // and the rest are counted.
    let items: Vec<(String, bool)> = (0..64)
        .map(|i| (format!("{i:03}{}", "\u{1F511}".repeat(125)), true))
        .collect();
    let map: BTreeMap<String, bool> = items.into_iter().collect();
    let d = decide(Kind::Read, &policy(&[]), &map);
    let (shown, omitted) = d.needs_json(4096);
    assert!(!shown.is_empty() && shown.len() < 64);
    assert_eq!(shown.len() + omitted, 64);
    assert!(Value::Array(shown.clone()).to_string().len() <= 4096);
    // One more entry would not have fitted.
    let (all, _) = d.needs_json(usize::MAX);
    assert!(Value::Array(all[..=shown.len()].to_vec()).to_string().len() > 4096);
    // No budget: nothing listed, everything counted, the decision unchanged.
    assert_eq!(d.needs_json(0), (vec![], 64));
    assert!(d.required());
}

// ── What the human decides on, and the fingerprint of a one-shot ──────────────

fn rule(index: usize, kind: Kind, profile: Option<&str>) -> RuleMatch {
    RuleMatch {
        index,
        allow: "docker ps **".to_string(),
        kind,
        program: "docker".to_string(),
        profile: profile.map(str::to_string),
        bind_file: None,
        makes_bind_file: None,
        compose: None,
        root_read: None,
    }
}

fn argv(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|p| p.to_string()).collect()
}

fn target() -> Target {
    use crate::ssh::targets::TargetSpec;
    let pin =
        russh::keys::PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519).unwrap();
    let spec: TargetSpec = serde_json::from_value(json!({
        "name": "docker1",
        "host": "Docker1.lab",
        "port": 2222,
        "user": "agent-ro",
        "key": "docker1_ssh",
        "host_keys": [pin.public_key().to_openssh().unwrap()],
        "rules": [{ "allow": "docker ps **", "kind": "read", "reads": ["/srv"] }],
    }))
    .unwrap();
    Target::from_spec(
        &spec,
        crate::tls::Profile::default(),
        crate::ssh::targets::Source::Config,
        None,
    )
    .unwrap()
}

#[test]
fn the_detail_names_the_rule_and_shows_the_argv_of_a_one_shot_only() {
    let t = target();
    let sent = argv(&["/usr/bin/docker", "ps", "-a"]);
    let one = detail(
        &t,
        &rule(2, Kind::Write, Some("free")),
        &sent,
        Some("abc"),
        true,
        None,
    );
    assert_eq!(one.target, "docker1");
    assert_eq!(
        (one.host.as_str(), one.port, one.user.as_str()),
        ("docker1.lab", 2222, "agent-ro")
    );
    assert_eq!(one.rule_index, 2);
    assert!(one.write_rule);
    // The program is the rule's, not `argv[0]` as sent.
    assert_eq!(one.program, "docker");
    assert_eq!(one.profile.as_deref(), Some("free"));
    assert_eq!((one.arg_count, one.stdin_bytes), (2, 3));
    assert_eq!(one.argv.as_ref().unwrap().args, sent);
    assert_eq!(one.stdin.as_ref().unwrap().text, "abc");
    let stdin = Some("abc");
    let grant = detail(&t, &rule(2, Kind::Read, None), &sent, stdin, false, None);
    assert!(grant.argv.is_none() && grant.stdin.is_none() && !grant.write_rule);
    assert_eq!(grant.stdin_bytes, 3);
    // What a grant keeps of a one-shot's detail has neither.
    let kept = one.without_argv();
    assert!(kept.argv.is_none() && kept.stdin.is_none());
    assert_eq!(
        grant.scope(),
        crate::approvals::Scope::Ssh {
            target: "docker1".into(),
            target_version: t.version(),
            profile: None
        }
    );
}

fn base<'a>(
    credentials: &'a [String],
    items: &'a BTreeMap<String, String>,
    sent: &'a [String],
) -> FingerprintOf<'a> {
    FingerprintOf {
        key: "key-1",
        target: "docker1",
        target_version: "v1",
        rule: 2,
        profile: Some("free"),
        argv: sent,
        stdin: Some("in {{vault:a}}"),
        timeout_secs: 120,
        credentials,
        items,
        bind_file_sha384: None,
    }
}

#[test]
fn every_field_changes_the_fingerprint_and_the_same_request_gives_the_same_one() {
    let credentials = argv(&["docker1_ssh", "a"]);
    let items: BTreeMap<String, String> = [("a", "i1"), ("docker1_ssh", "i2")]
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect();
    let sent = argv(&["docker", "ps"]);
    let reference = fingerprint(&base(&credentials, &items, &sent)).unwrap();
    assert_eq!(reference.len(), 96, "SHA-384, hex");
    assert_eq!(
        reference,
        fingerprint(&base(&credentials, &items, &sent)).unwrap()
    );
    // The order of the names does not matter, a repeat does not either.
    let shuffled = argv(&["a", "docker1_ssh", "a"]);
    assert_eq!(
        reference,
        fingerprint(&base(&shuffled, &items, &sent)).unwrap()
    );

    let other_args = argv(&["docker", "ps", "-a"]);
    let other_split = argv(&["docker", "p s"]);
    let other_creds = argv(&["docker1_ssh", "b"]);
    let other_items: BTreeMap<String, String> = [("a", "i9"), ("docker1_ssh", "i2")]
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect();
    let variants: Vec<(&str, FingerprintOf<'_>)> = vec![
        (
            "key",
            FingerprintOf {
                key: "key-2",
                ..base(&credentials, &items, &sent)
            },
        ),
        (
            "target",
            FingerprintOf {
                target: "docker2",
                ..base(&credentials, &items, &sent)
            },
        ),
        (
            "version",
            FingerprintOf {
                target_version: "v2",
                ..base(&credentials, &items, &sent)
            },
        ),
        (
            "rule",
            FingerprintOf {
                rule: 3,
                ..base(&credentials, &items, &sent)
            },
        ),
        (
            "profile",
            FingerprintOf {
                profile: Some("held"),
                ..base(&credentials, &items, &sent)
            },
        ),
        (
            "no profile",
            FingerprintOf {
                profile: None,
                ..base(&credentials, &items, &sent)
            },
        ),
        (
            "timeout",
            FingerprintOf {
                timeout_secs: 3600,
                ..base(&credentials, &items, &sent)
            },
        ),
        ("argv", base(&credentials, &items, &other_args)),
        ("argv split", base(&credentials, &items, &other_split)),
        (
            "stdin",
            FingerprintOf {
                stdin: Some("in {{vault:b}}"),
                ..base(&credentials, &items, &sent)
            },
        ),
        (
            "no stdin",
            FingerprintOf {
                stdin: None,
                ..base(&credentials, &items, &sent)
            },
        ),
        (
            "empty stdin",
            FingerprintOf {
                stdin: Some(""),
                ..base(&credentials, &items, &sent)
            },
        ),
        ("credentials", base(&other_creds, &items, &sent)),
        ("item id", base(&credentials, &other_items, &sent)),
    ];
    let mut seen = vec![reference];
    for (what, v) in &variants {
        let f = fingerprint(v).unwrap();
        assert!(!seen.contains(&f), "{what} must change the fingerprint");
        seen.push(f);
    }
}

#[test]
fn the_fingerprint_is_kept_apart_from_a_forward_ones_and_holds_no_text() {
    let credentials = argv(&["k"]);
    let items = BTreeMap::new();
    let sent = argv(&["docker", "ARGV_MARKER_123"]);
    let f = fingerprint(&base(&credentials, &items, &sent)).unwrap();
    assert!(!f.contains("ARGV_MARKER_123"));
    assert!(f.chars().all(|c| c.is_ascii_hexdigit()));
}

#[test]
fn a_request_without_a_plan_has_the_fingerprint_it_had_before_plans() {
    // The shape of the fingerprint before the plan's hash was added to it.
    #[derive(Serialize)]
    struct Before<'a> {
        kind: &'static str,
        key: &'a str,
        target: &'a str,
        target_version: &'a str,
        rule: usize,
        profile: Option<&'a str>,
        argv: &'a [String],
        stdin: Option<&'a str>,
        timeout_secs: u64,
        credentials: &'a [String],
        items: &'a BTreeMap<String, String>,
    }
    let credentials = argv(&["a", "docker1_ssh"]);
    let items: BTreeMap<String, String> = [("a", "i1"), ("docker1_ssh", "i2")]
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect();
    let sent = argv(&["docker", "ps"]);
    let before = crate::card_use::digest_of(&Before {
        kind: "ssh_exec",
        key: "key-1",
        target: "docker1",
        target_version: "v1",
        rule: 2,
        profile: Some("free"),
        argv: &sent,
        stdin: Some("in {{vault:a}}"),
        timeout_secs: 120,
        credentials: &credentials,
        items: &items,
    })
    .unwrap();
    assert_eq!(
        before,
        fingerprint(&base(&credentials, &items, &sent)).unwrap()
    );
}

#[test]
fn the_hash_of_the_plan_is_part_of_the_fingerprint() {
    let credentials = argv(&["docker1_ssh"]);
    let items = BTreeMap::new();
    let sent = argv(&["tf", "apply", "/plans/x"]);
    let of = |hash: Option<&str>| {
        fingerprint(&FingerprintOf {
            bind_file_sha384: hash,
            ..base(&credentials, &items, &sent)
        })
        .unwrap()
    };
    let (a, b) = ("aa".repeat(48), "bb".repeat(48));
    assert_eq!(of(Some(&a)), of(Some(&a)));
    assert_ne!(of(Some(&a)), of(Some(&b)), "a new plan asks again");
    assert_ne!(of(Some(&a)), of(None), "a plan is not no plan");
    assert!(
        !of(Some(&a)).contains(&a),
        "a hash of the hash, not the hash"
    );
}

#[test]
fn the_plan_is_shown_with_the_argv_of_a_one_shot_and_a_grant_keeps_neither() {
    use crate::ssh::plans::{PlanOutput, PlanRecord};
    let t = target();
    let sent = argv(&["tf", "apply", "/plans/x"]);
    let record = PlanRecord {
        sha384: [0xab; crate::ssh::frame::SHA384_LEN],
        target: "docker1-ro".into(),
        target_version: "v9".into(),
        made_with: crate::ssh::plans::MadeWith {
            key_id: "key-plan-1".into(),
            key_name: "plan-maker".into(),
        },
        made_at: chrono::Utc::now(),
        output: PlanOutput::Text {
            text: "plan text".into(),
            cut: true,
        },
    };
    let mut apply = rule(2, Kind::Write, None);
    apply.bind_file = Some("/plans/x".into());
    let one = detail(&t, &apply, &sent, None, true, Some(&record));
    let plan = one.plan.as_ref().expect("the plan is shown");
    assert_eq!(plan.path, "/plans/x");
    assert_eq!(plan.sha384, "ab".repeat(48));
    assert_eq!(plan.made_by, "docker1-ro");
    assert_eq!(plan.made_with, record.made_with);
    assert_eq!(plan.output, record.output);
    let json = one.to_json();
    assert_eq!(json["plan"]["made_with_key"]["id"], "key-plan-1");
    assert_eq!(json["plan"]["made_with_key"]["name"], "plan-maker");
    assert_eq!(json["plan"]["sha384"], "ab".repeat(48).as_str());
    assert_eq!(json["plan"]["output"]["kind"], "text");
    assert_eq!(json["plan"]["output"]["cut"], true);
    // Not for a request that is not a one-shot, and not for a rule that
    // names no bind file; a grant's detail drops it.
    assert!(detail(&t, &apply, &sent, None, false, Some(&record))
        .plan
        .is_none());
    let plain = rule(2, Kind::Write, None);
    assert!(detail(&t, &plain, &sent, None, true, Some(&record))
        .plan
        .is_none());
    assert!(one.without_argv().plan.is_none());
    assert!(detail(&t, &plain, &sent, None, true, None)
        .to_json()
        .get("plan")
        .is_none());
}

#[test]
fn a_card_in_a_read_rule_needs_approval_on_every_use() {
    let cards: BTreeSet<String> = ["visa".to_string()].into();
    let d = super::decide(
        Kind::Read,
        &policy(&[]),
        &fields(&[("key", false), ("visa", false)]),
        &cards,
    );
    assert!(!d.write_rule && d.required());
    assert_eq!(
        d.needs_json(usize::MAX).0,
        [json!({ "credential": "visa", "reasons": ["every_use"] })]
    );
}

#[test]
fn a_card_keeps_its_other_reasons_beside_every_use() {
    let cards: BTreeSet<String> = ["visa".to_string()].into();
    let d = super::decide(
        Kind::Read,
        &policy(&["visa"]),
        &fields(&[("visa", true)]),
        &cards,
    );
    assert_eq!(
        d.needs_json(usize::MAX).0,
        [json!({ "credential": "visa", "reasons": ["vault_field", "key_policy", "every_use"] })]
    );
}
