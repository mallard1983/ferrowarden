use super::*;
use crate::ssh::rules::RuleSpec;
use crate::ssh::targets::{Source, TargetSpec};
use crate::tls::Profile;
use chrono::Duration;
use russh::keys::{Algorithm, PrivateKey};

fn rule(allow: &str) -> RuleSpec {
    serde_json::from_value(json!({ "allow": allow })).unwrap()
}

fn spec(name: &str, host: &str, protected: &[&str]) -> TargetSpec {
    let pin = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    TargetSpec {
        name: name.into(),
        host: host.into(),
        port: 22,
        user: "agent".into(),
        key: "t_ssh".into(),
        host_keys: vec![pin.public_key().to_openssh().unwrap()],
        profile: None,
        rules: vec![rule("ferrowarden-compose app up")],
        protected_paths: protected.iter().map(|p| p.to_string()).collect(),
        write_paths: Vec::new(),
        profiles: Default::default(),
    }
}

fn target(name: &str) -> Target {
    let spec = spec(name, "t.lab", &["/srv/a"]);
    Target::from_spec(&spec, Profile::Compatible, Source::Api, None).unwrap()
}

fn what(byte: u8) -> Checked {
    Checked {
        host: "t.lab".into(),
        port: 22,
        sha384: [byte; 48],
    }
}

#[test]
fn an_answer_is_read_and_anything_else_is_none() {
    let ok = Answer::parse("ok\nservice web running healthy -\n").unwrap();
    assert_eq!(ok.refused, None);
    assert!(ok.removed.is_empty());

    let removed = Answer::parse("ok\nremoved app web\nremoved app db\n").unwrap();
    assert_eq!(removed.removed, ["app/web", "app/db"]);

    let refused = Answer::parse("refused list_not_adopted\nremoved a b\n").unwrap();
    assert_eq!(refused.refused.as_deref(), Some("list_not_adopted"));
    assert_eq!(refused.removed, ["a/b"]);

    for bad in [
        "",
        "\n",
        "okay\n",
        "ok now\n",
        "refused\n",
        "refused \n",
        "refused two words\n",
        "removed a b\nok\n",
    ] {
        assert_eq!(Answer::parse(bad), None, "{bad:?}");
    }
    // A name that is not one is left out, never passed on.
    let odd = Answer::parse("ok\nremoved a <b>\nremoved a\nremoved a b c\n").unwrap();
    assert!(odd.removed.is_empty());
}

#[test]
fn a_recheck_is_due_once_and_after_a_failure_with_a_growing_wait() {
    let lists = HostLists::default();
    let now = Utc::now();
    assert!(lists.due("t", &what(1), 0, now));
    lists.confirmed("t", what(1), 0, lists.sending("t", &what(1)));
    assert!(!lists.due("t", &what(1), 0, now + Duration::days(1)));
    // Another list, or another host under the same name.
    assert!(lists.due("t", &what(2), 0, now));
    let moved = Checked {
        host: "other.lab".into(),
        ..what(1)
    };
    assert!(lists.due("t", &moved, 0, now));

    for (failures, wait) in [(1, 60), (2, 120), (3, 240), (4, 480), (5, 960), (6, 1920)] {
        lists.failed("t", what(2), 0, "ssh_failed");
        let at = Utc::now();
        assert!(
            !lists.due("t", &what(2), 0, at + Duration::seconds(wait - 5)),
            "{failures}"
        );
        assert!(
            lists.due("t", &what(2), 0, at + Duration::seconds(wait + 5)),
            "{failures}"
        );
    }
    for _ in 0..80 {
        lists.failed("t", what(2), 0, "ssh_failed");
    }
    assert!(lists.due("t", &what(2), 0, Utc::now() + Duration::seconds(3605)));
    // A reason on this side does not make the wait grow.
    lists.blocked("t", what(2), 0, "vault_locked");
    assert!(lists.due("t", &what(2), 0, Utc::now() + Duration::seconds(61)));
}

#[test]
fn a_failure_is_news_once_for_each_reason_and_list() {
    let lists = HostLists::default();
    assert!(lists.failed("t", what(1), 0, "a"));
    assert!(!lists.failed("t", what(1), 0, "a"));
    assert!(lists.failed("t", what(1), 0, "b"));
    assert!(lists.failed("t", what(2), 0, "b"));
    lists.confirmed("t", what(2), 0, lists.sending("t", &what(2)));
    assert!(lists.failed("t", what(2), 0, "b"));
}

#[test]
fn the_view_is_pending_until_the_latest_change_was_looked_at() {
    let lists = HostLists::default();
    let t = target("t");
    assert_eq!(lists.view(&t).unwrap()["state"], "pending");
    let send = lists.sending("t", &what(1));
    lists.confirmed("t", what(1), lists.change(), send);
    assert_eq!(lists.view(&t).unwrap()["state"], "done");
    // A change somewhere: pending until the recheck's loop has looked.
    lists.targets_changed();
    assert_eq!(lists.view(&t).unwrap()["state"], "pending");
    assert!(!lists.due("t", &what(1), lists.change(), Utc::now()));
    assert_eq!(lists.view(&t).unwrap()["state"], "done");
    lists.failed("t", what(1), lists.change(), "ssh_failed");
    let view = lists.view(&t).unwrap();
    assert_eq!(
        (view["state"].as_str(), view["reason"].as_str()),
        (Some("failed"), Some("ssh_failed"))
    );
    lists.keep_rechecks(&[], lists.change());
    assert_eq!(lists.view(&t).unwrap()["state"], "pending");
}

#[test]
fn only_a_rule_that_changes_a_project_means_the_helper_is_there() {
    assert!(has_helper(&target("t")));
    for allow in ["ferrowarden-compose app status", "ls /srv"] {
        let mut spec = spec("t", "t.lab", &[]);
        spec.rules = vec![rule(allow)];
        let t = Target::from_spec(&spec, Profile::Compatible, Source::Api, None).unwrap();
        assert!(!has_helper(&t), "{allow}");
        assert!(HostLists::default().view(&t).is_none());
    }
}

#[test]
fn a_list_sent_without_an_answer_makes_the_last_success_stale() {
    let lists = HostLists::default();
    lists.confirmed("t", what(1), 0, lists.sending("t", &what(1)));
    assert!(!lists.due("t", &what(1), 0, Utc::now()));
    // The same list again changes nothing; another one may now be the host's.
    lists.sending("t", &what(1));
    assert!(!lists.due("t", &what(1), 0, Utc::now()));
    lists.sending("t", &what(2));
    assert!(lists.due("t", &what(1), 0, Utc::now()));
}

#[test]
fn a_retired_target_is_wanted_until_its_host_holds_the_list_of_now() {
    let lists = HostLists::default();
    let mut spec = spec("t", "t.lab", &[]);
    spec.rules = vec![rule("ls /srv")];
    let t = Target::from_spec(&spec, Profile::Compatible, Source::Api, None).unwrap();
    assert!(!lists.wanted(&t));
    lists.retire("t");
    lists.targets_changed();
    assert!(lists.wanted(&t));
    // No recheck went through yet.
    lists.done_with(&t, &what(1), lists.change());
    assert!(lists.wanted(&t));
    // One went through, but another change came while it ran: still owed.
    let during = lists.change();
    lists.confirmed("t", what(1), during, lists.sending("t", &what(1)));
    lists.targets_changed();
    lists.done_with(&t, &what(1), during);
    assert!(lists.wanted(&t));
    // The next look finds the list unchanged: the host holds it, done.
    let now = lists.change();
    assert!(!lists.due("t", &what(1), now, Utc::now()));
    lists.done_with(&t, &what(1), now);
    assert!(!lists.wanted(&t));
    // Retired again: a success for another list does not clear it.
    lists.confirmed("t", what(1), now, lists.sending("t", &what(1)));
    lists.retire("t");
    lists.targets_changed();
    lists.done_with(&t, &what(2), lists.change());
    assert!(lists.wanted(&t));
}

#[test]
fn a_recheck_owed_since_a_look_began_is_not_pruned_by_it() {
    let lists = HostLists::default();
    let seen = lists.change();
    // Recorded while the look ran, for a target it did not list.
    lists.retire("new");
    lists.keep_rechecks(&[], seen);
    let mut spec = spec("new", "t.lab", &[]);
    spec.rules = vec![rule("ls /srv")];
    let t = Target::from_spec(&spec, Profile::Compatible, Source::Api, None).unwrap();
    assert!(lists.wanted(&t));
    // One the look should have seen, for a target that is gone, is pruned.
    lists.targets_changed();
    lists.keep_rechecks(&[], lists.change());
    assert!(!lists.wanted(&t));
}

#[test]
fn a_success_of_a_call_sent_before_another_list_is_not_counted() {
    let lists = HostLists::default();
    let first = lists.sending("t", &what(1));
    let second = lists.sending("t", &what(2));
    // The answer for the first list comes last: the host may hold the second.
    assert!(!lists.confirmed("t", what(1), 0, first));
    assert!(lists.due("t", &what(1), 0, Utc::now()));
    assert!(lists.confirmed("t", what(2), 0, second));
    assert!(!lists.due("t", &what(2), 0, Utc::now()));
}

#[test]
fn a_retirement_recorded_while_a_recheck_ran_stays() {
    let lists = HostLists::default();
    let mut spec = spec("t", "t.lab", &[]);
    spec.rules = vec![rule("ls /srv")];
    let t = Target::from_spec(&spec, Profile::Compatible, Source::Api, None).unwrap();
    let change = lists.change();
    let send = lists.sending("t", &what(1));
    assert!(lists.confirmed("t", what(1), change, send));
    // Retired again at the same count, before the change is counted.
    lists.retire("t");
    lists.done_with(&t, &what(1), change);
    assert!(lists.wanted(&t));
}

#[test]
fn a_ticket_carries_the_targets_host_as_write_file_does() {
    use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING};
    let k = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).unwrap();
    let t = target("app-host");
    let list = HostList {
        json: b"{}".to_vec(),
        sha384: [3; 48],
        rev: 1,
    };
    let call = signed_call(&t, Action::Recheck, None, None, list, &k);
    let public = k.public_key().as_ref().to_vec();
    let ticket = ComposeTicket::verify(
        &call.ticket,
        &public,
        u64::try_from(Utc::now().timestamp()).unwrap(),
    )
    .unwrap();
    assert_eq!(ticket.target, "app-host");
    assert_eq!(ticket.host, t.host);
    assert_eq!(ticket.host, "t.lab");
    assert_eq!(ticket.port, t.port);
}

#[test]
fn a_status_ticket_names_the_project_and_no_approval() {
    use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING};
    let k = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).unwrap();
    let t = target("app-host");
    let list = HostList {
        json: b"{}".to_vec(),
        sha384: crate::digest::sha384(b"{}"),
        rev: 1,
    };
    let call = signed_call(&t, Action::Status, Some("app"), None, list, &k);
    assert_eq!(call.action, "status");
    assert_eq!(call.project.as_deref(), Some("app"));
    assert_eq!(call.list, b"{}");
    let public = k.public_key().as_ref().to_vec();
    let now = u64::try_from(Utc::now().timestamp()).unwrap();
    let ticket = ComposeTicket::verify(&call.ticket, &public, now).unwrap();
    assert_eq!(ticket.action, Action::Status);
    assert_eq!(ticket.project.as_deref(), Some("app"));
    assert_eq!(ticket.approval_id, None);
    assert_eq!(
        (ticket.host.as_str(), ticket.port),
        (t.host.as_str(), t.port)
    );
    assert_eq!(ticket.list_sha384, crate::digest::sha384(b"{}"));
}

/// The longest host target validation accepts: 3 labels of 63 and one of 61.
fn longest_host() -> String {
    let h = format!("{0}.{0}.{0}.{1}", "x".repeat(63), "x".repeat(61));
    assert_eq!(h.len(), crate::ssh::ticket::MAX_HOST);
    h
}

#[test]
fn a_target_with_the_longest_host_can_make_a_compose_ticket_and_an_install_ticket() {
    use crate::ssh::ticket::Ticket;
    use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING};
    let k = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).unwrap();
    let public = k.public_key().as_ref().to_vec();
    let now = u64::try_from(Utc::now().timestamp()).unwrap();
    let host = longest_host();
    let s = spec("app-host", &host, &["/srv/a"]);
    let t = Target::from_spec(&s, Profile::Compatible, Source::Api, None).unwrap();
    assert_eq!(t.host.len(), crate::ssh::ticket::MAX_HOST);

    let list = HostList {
        json: b"{}".to_vec(),
        sha384: [3; 48],
        rev: 1,
    };
    let call = signed_call(&t, Action::Recheck, None, None, list, &k);
    let ticket = ComposeTicket::verify(&call.ticket, &public, now).unwrap();
    assert_eq!(ticket.host, t.host);

    // What write-file puts in an install ticket's `target` and `port`.
    let install = Ticket {
        target: t.host.clone(),
        port: t.port,
        path: "/srv/a/.env".to_string(),
        group: None,
        sha384: [4; 48],
        size: 1,
        ticket_id: [5; 16],
        not_before: now,
        expires: now + 60,
        approval_id: "a1".to_string(),
    }
    .encode_signed(&k);
    assert_eq!(
        Ticket::verify(&install, &public, now).unwrap().target,
        t.host
    );
}
