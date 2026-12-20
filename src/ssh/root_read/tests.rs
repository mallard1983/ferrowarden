use super::*;
use crate::ssh::install_key::InstallKey;
use crate::ssh::targets::{Source, TargetSpec};
use crate::tls::Profile;
use russh::keys::{Algorithm, PrivateKey};

/// The values of the `pub const NAME: &str = "value";` lines of `text`.
fn constants(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|l| l.trim_start().starts_with("pub const ") && l.contains(": &str = \""))
        .filter_map(|l| l.split('"').nth(1))
        .collect()
}

#[test]
fn the_reasons_are_those_of_the_helper() {
    let mut want: Vec<&str> = constants(include_str!("../../read/mod.rs"));
    assert!(want.len() > 20, "the reasons were not found");
    for e in [
        crate::ssh::read_ticket::TicketError::Malformed,
        crate::ssh::read_ticket::TicketError::BadSignature,
        crate::ssh::read_ticket::TicketError::Expired,
        crate::ssh::read_ticket::TicketError::NotYetValid,
    ] {
        want.push(e.reason());
    }
    want.push("lock_busy");
    want.sort_unstable();
    want.dedup();
    let mut have = REASONS.to_vec();
    have.sort_unstable();
    assert_eq!(have, want);
    assert!(REASONS.contains(&NOT_ADOPTED));
}

#[test]
fn a_call_is_a_ticket_the_helper_takes_with_the_list_it_names() {
    let pin = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let spec = TargetSpec {
        name: "web".into(),
        host: "t.lab".into(),
        port: 2222,
        user: "agent".into(),
        key: "t_ssh".into(),
        host_keys: vec![pin.public_key().to_openssh().unwrap()],
        profile: None,
        rules: Vec::new(),
        protected_paths: Vec::new(),
        write_paths: Vec::new(),
        profiles: Default::default(),
    };
    let target = Target::from_spec(&spec, Profile::Compatible, Source::Api, None).unwrap();
    let key = InstallKey::generate().unwrap().0;
    let json = br#"{"protected":["/srv/a"]}"#.to_vec();
    let list = || HostList {
        sha384: crate::digest::sha384(&json),
        json: json.clone(),
        rev: 7,
    };
    let choices = ["200".to_string(), "error.log".to_string()];
    let now = || u64::try_from(Utc::now().timestamp()).unwrap();
    let made = |approval: Option<&str>| {
        let call = signed_call(
            &target,
            "nginx-log",
            &choices,
            approval.map(str::to_string),
            list(),
            key.pair(),
        );
        assert_eq!(call.list, json);
        ReadTicket::verify(&call.ticket, key.public_raw(), now()).unwrap()
    };
    let t = made(Some("a-1"));
    assert_eq!((t.target.as_str(), t.host.as_str()), ("web", "t.lab"));
    assert_eq!((t.port, t.name.as_str()), (2222, "nginx-log"));
    assert_eq!(t.choices, choices);
    assert_eq!(t.list_sha384, crate::digest::sha384(&json));
    assert_eq!((t.list_size, t.list_rev), (json.len() as u64, 7));
    assert_eq!(t.expires - t.not_before, TICKET_SECS);
    assert_eq!(t.approval_id.as_deref(), Some("a-1"));
    let free = made(None);
    assert_eq!(free.approval_id, None);
    assert_ne!(free.ticket_id, t.ticket_id, "each call has its own ticket");
}
