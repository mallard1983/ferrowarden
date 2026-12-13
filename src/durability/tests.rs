use super::*;

#[test]
fn the_store_names_are_the_fixed_label_values() {
    let names: Vec<&str> = Store::ALL.iter().map(|s| s.name()).collect();
    assert_eq!(
        names,
        [
            "agent_keys",
            "approvers",
            "ui_accounts",
            "ssh_targets",
            "reminders",
            "kv_keys",
            "ssh_written"
        ]
    );
    // The index of each store is its place in the list.
    for (i, s) in Store::ALL.iter().enumerate() {
        assert_eq!(s.index(), i);
    }
}

#[test]
fn an_uncertain_save_is_counted_and_listed_until_the_next_confirmed_one() {
    let _serial = test_lock();
    let count = || {
        failure_counts()
            .into_iter()
            .find(|(n, _)| *n == "kv_keys")
            .unwrap()
            .1
    };
    let before = count();
    let (a, b) = (Path::new("a/kv_id_key"), Path::new("b/kv_id_key"));
    record(Store::KvKeys, a, Durability::Uncertain);
    record(Store::KvKeys, a, Durability::Uncertain);
    assert_eq!(count(), before + 2);
    assert!(unconfirmed().contains(&"kv_keys"));
    // Another file of the store does not clear it, the same file does.
    record(Store::KvKeys, b, Durability::Confirmed);
    assert!(unconfirmed().contains(&"kv_keys"));
    record(Store::KvKeys, a, Durability::Confirmed);
    assert!(!unconfirmed().contains(&"kv_keys"));
    assert_eq!(count(), before + 2);
    assert_eq!(failure_counts().len(), Store::ALL.len());
}

#[test]
fn an_uncertain_save_is_said_in_an_answer_and_an_event_and_a_confirmed_one_is_not() {
    use Durability::{Confirmed, Uncertain};
    let mut body = serde_json::json!({ "status": "revoked" });
    Confirmed.tag(&mut body);
    assert_eq!(body, serde_json::json!({ "status": "revoked" }));
    Uncertain.tag(&mut body);
    assert_eq!(body["durability"], "uncertain");
    let event = || crate::events::SecurityEvent::new(crate::events::Action::KeyRevoke);
    let json = |e: crate::events::SecurityEvent| serde_json::to_value(&e).unwrap();
    assert!(json(Confirmed.on_event(event()))["ferrowarden"]["details"].is_null());
    assert_eq!(
        json(Uncertain.on_event(event()))["ferrowarden"]["details"]["durability"],
        "uncertain"
    );
    assert_eq!(Confirmed.uncertain_label(), None);
    assert_eq!(Uncertain.uncertain_label(), Some("uncertain"));
}

#[test]
fn a_synced_directory_confirms_the_saves_in_it_only() {
    let _serial = test_lock();
    let dir = tempfile::tempdir().unwrap();
    let here = dir.path().join("here");
    let there = dir.path().join("there");
    std::fs::create_dir(&here).unwrap();
    std::fs::create_dir(&there).unwrap();
    let before = failure_counts();
    record(
        Store::KvKeys,
        &here.join("kv_id.key"),
        Durability::Uncertain,
    );
    record(
        Store::Reminders,
        &there.join("reminders.json"),
        Durability::Uncertain,
    );
    confirm_dir(&here);
    let now = unconfirmed();
    assert!(!now.contains(&"kv_keys"), "{now:?}");
    assert!(now.contains(&"reminders"), "{now:?}");
    // The counts are history: confirming does not take them back.
    let count = |list: &[(&str, u64)], name: &str| list.iter().find(|(n, _)| *n == name).unwrap().1;
    assert_eq!(
        count(&failure_counts(), "kv_keys"),
        count(&before, "kv_keys") + 1
    );
    record(
        Store::Reminders,
        &there.join("reminders.json"),
        Durability::Confirmed,
    );
}
