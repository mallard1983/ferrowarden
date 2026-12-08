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
    assert_eq!(d.needs_json(), (vec![], 0));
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
        d.needs_json().0,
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
        d.needs_json().0,
        [json!({ "credential": "vault_token", "reasons": ["key_policy"] })]
    );
    // Both sources on one item: both reasons, neither exempts the other.
    let d = decide(Kind::Read, &policy(&["key"]), &fields(&[("key", true)]));
    assert_eq!(
        d.needs_json().0,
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
    let (shown, omitted) = d.needs_json();
    assert_eq!((shown.len(), omitted), (MAX_CREDENTIAL_LABELS, 36));
    for v in &shown {
        assert!(v["credential"].as_str().unwrap().chars().count() <= MAX_FIELD_CHARS);
    }
    // Sorted by name, so the long one (`x...`) is past the cut; cut on its own.
    let one = decide(Kind::Read, &policy(&[]), &fields(&[(long.as_str(), true)]));
    let (shown, omitted) = one.needs_json();
    assert_eq!(omitted, 0);
    assert_eq!(
        shown[0]["credential"].as_str().unwrap(),
        truncate(&long, MAX_FIELD_CHARS)
    );
}
