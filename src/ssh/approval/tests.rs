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
    let grant = detail(&t, &rule(2, Kind::Read, None), &sent, None, false);
    assert!(grant.argv.is_none() && !grant.write_rule);
    assert_eq!(grant.stdin_bytes, 0);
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
