//! The request of a run: what goes on the wire, and what the output is
//! scrubbed of. No network and no vault: the rule and the profile are
//! compiled from specs, the values are made here.

use std::collections::BTreeMap;

use super::*;
use crate::proxy::substitute::Resolved;
use crate::ssh::profiles::{PinEnv, ProfileSpec};
use crate::ssh::rules::RuleSpec;
use crate::ssh::targets::{Source, Target, TargetSpec};
use crate::test_values::random_secret;
use crate::tls::Profile;
use russh::keys::{Algorithm, PrivateKey};

fn rule_spec(allow: &str, kind: Kind) -> RuleSpec {
    RuleSpec {
        allow: allow.into(),
        kind: Some(kind),
        stdin: false,
        profile: Some("p".into()),
        reads: None,
        prepare: Vec::new(),
        bind_file: None,
        makes_bind_file: None,
        windows: Vec::new(),
    }
}

fn profile_spec(env: &[(&str, &str)], cwd: Option<&str>) -> ProfileSpec {
    ProfileSpec {
        env: env
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        cwd: cwd.map(String::from),
        git_key: None,
        pin_env: PinEnv::default(),
        windows: Vec::new(),
        redact: Default::default(),
    }
}

/// A target with `rule` and, as profile `p`, `profile`.
fn target_with(rule: RuleSpec, profile: ProfileSpec) -> Target {
    let pin = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let spec = TargetSpec {
        name: "lab".into(),
        host: "lab.example".into(),
        port: 22,
        user: "agent".into(),
        key: "lab_ssh".into(),
        host_keys: vec![pin.public_key().to_openssh().unwrap()],
        profile: None,
        rules: vec![rule],
        protected_paths: vec![],
        write_paths: Vec::new(),
        profiles: BTreeMap::from([("p".to_string(), profile)]),
    };
    Target::from_spec(&spec, Profile::Compatible, Source::Api, None).unwrap()
}

fn resolved(placeholders: &str, value: &str, scrub: bool) -> ResolvedValues {
    let mut used = Collected::default();
    placeholder::collect(placeholders, &mut used).unwrap();
    used.vault
        .into_iter()
        .map(|p| {
            (
                p,
                Resolved {
                    value: Zeroizing::new(value.to_string()),
                    scrub,
                    card_number: false,
                },
            )
        })
        .collect()
}

fn inputs<'a>(target: &'a Target, values: &'a ResolvedValues) -> RunInputs<'a> {
    RunInputs {
        argv: vec![b"tool".to_vec(), b"--flag".to_vec()],
        stdin: (Zeroizing::new(b"in".to_vec()), Vec::new()),
        rule: &target.rules[0],
        profile: target.profiles.get("p"),
        // The key that suits the rule.
        class: match target.rules[0].kind {
            Kind::Read => KeyClass::Read,
            Kind::Write => KeyClass::Write,
        },
        values,
        plan_sha384: None,
        git_key: None,
        // A test's own budget, which it never reaches; leaked, as the
        // inputs borrow it for as long as the test holds them.
        budget: Box::leak(Box::new(crate::ssh::exec::run_budget())),
    }
}

fn env_of(request: &ExecRequest) -> Vec<(String, String)> {
    request
        .env
        .iter()
        .map(|e| {
            (
                String::from_utf8(e.name.clone()).unwrap(),
                String::from_utf8(e.value.to_vec()).unwrap(),
            )
        })
        .collect()
}

#[test]
fn env_placeholders_are_replaced_and_their_values_listed_for_scrubbing() {
    let token = random_secret();
    let target = target_with(
        rule_spec("tool --flag", Kind::Write),
        profile_spec(
            &[
                ("API_TOKEN", "Bearer {{vault:svc_token}}"),
                ("PLAIN", "plain"),
            ],
            None,
        ),
    );
    let values = resolved("{{vault:svc_token}}", &token, true);
    let (request, scrub) = build(inputs(&target, &values)).unwrap();
    assert_eq!(
        env_of(&request),
        vec![
            ("API_TOKEN".to_string(), format!("Bearer {token}")),
            ("PLAIN".to_string(), "plain".to_string()),
        ]
    );
    assert_eq!(scrub.len(), 1);
    assert_eq!(scrub[0].as_str(), token);
    assert_eq!(request.argv, vec![b"tool".to_vec(), b"--flag".to_vec()]);
    assert_eq!(&request.stdin[..], b"in");
}

#[test]
fn a_value_that_is_not_scrubbed_for_a_forward_is_not_scrubbed_here() {
    let user = random_secret();
    let target = target_with(
        rule_spec("tool --flag", Kind::Write),
        profile_spec(&[("USER_NAME", "{{vault:svc:username}}")], None),
    );
    let values = resolved("{{vault:svc:username}}", &user, false);
    let (request, scrub) = build(inputs(&target, &values)).unwrap();
    assert_eq!(env_of(&request), vec![("USER_NAME".into(), user)]);
    assert!(scrub.is_empty());
}

#[test]
fn the_scrub_list_holds_stdins_values_and_the_environments_without_repeats() {
    let (in_secret, env_secret) = (random_secret(), random_secret());
    let target = target_with(
        rule_spec("tool --flag", Kind::Write),
        profile_spec(
            &[
                ("A", "{{vault:one}}"),
                ("B", "{{vault:one}}"),
                ("C", "{{vault:two}}"),
            ],
            None,
        ),
    );
    let mut values = resolved("{{vault:one}}", &env_secret, true);
    values.extend(resolved("{{vault:two}}", &env_secret, true));
    let mut input = inputs(&target, &values);
    input.stdin = (
        Zeroizing::new(in_secret.clone().into_bytes()),
        vec![Zeroizing::new(in_secret.clone())],
    );
    let (_, scrub) = build(input).unwrap();
    let texts: Vec<&str> = scrub.iter().map(|s| s.as_str()).collect();
    assert_eq!(texts, vec![in_secret.as_str(), env_secret.as_str()]);
}

#[test]
fn pin_env_set_literals_follow_the_env_and_are_not_scrubbed() {
    let literal = random_secret();
    let mut profile = profile_spec(&[("FROM_VAULT", "{{vault:svc_token}}")], None);
    profile.pin_env = PinEnv {
        set: BTreeMap::from([("PINNED".to_string(), literal.clone())]),
        unset: vec!["UNWANTED".to_string()],
    };
    let target = target_with(rule_spec("tool --flag", Kind::Write), profile);
    let token = random_secret();
    let values = resolved("{{vault:svc_token}}", &token, true);
    let (request, scrub) = build(inputs(&target, &values)).unwrap();
    assert_eq!(
        env_of(&request),
        vec![
            ("FROM_VAULT".to_string(), token.clone()),
            ("PINNED".to_string(), literal.clone()),
        ]
    );
    // The wrapper starts from an empty environment, so an `unset` name is
    // never sent, and a literal is not a secret.
    assert!(request.env.iter().all(|e| e.name != b"UNWANTED"));
    assert_eq!(scrub.len(), 1);
    assert_eq!(scrub[0].as_str(), token);
}

#[test]
fn a_rule_with_no_profile_runs_with_no_environment_and_no_cwd() {
    let mut rule = rule_spec("tool --flag", Kind::Write);
    rule.profile = None;
    let target = target_with(rule, profile_spec(&[], None));
    let values = ResolvedValues::new();
    let mut input = inputs(&target, &values);
    input.profile = None;
    let (request, scrub) = build(input).unwrap();
    assert!(request.env.is_empty() && request.cwd.is_none() && scrub.is_empty());
}

#[test]
fn a_placeholder_with_no_value_is_refused_by_name_and_never_sent() {
    let target = target_with(
        rule_spec("tool --flag", Kind::Write),
        profile_spec(&[("API_TOKEN", "{{vault:svc_token}}")], None),
    );
    let values = ResolvedValues::new();
    let err = build(inputs(&target, &values)).err().unwrap();
    assert!(matches!(err, FerroError::CredentialNotFound(ref n) if n == "svc_token"));
}

#[test]
fn the_profiles_cwd_is_sent_and_stands_for_the_reads_of_a_read_rule_with_none() {
    let target = target_with(
        rule_spec("tool --flag", Kind::Read),
        profile_spec(&[], Some("/srv/app")),
    );
    let values = ResolvedValues::new();
    let (request, _) = build(inputs(&target, &values)).unwrap();
    assert_eq!(request.cwd.as_deref(), Some(&b"/srv/app"[..]));
    assert_eq!(request.reads, vec![b"/srv/app".to_vec()]);
}

#[test]
fn a_read_rules_own_reads_take_the_place_of_the_cwd() {
    let mut rule = rule_spec("tool --flag", Kind::Read);
    rule.reads = Some(vec!["/etc/app".into(), "/srv/data".into()]);
    let target = target_with(rule, profile_spec(&[], Some("/srv/app")));
    let values = ResolvedValues::new();
    let (request, _) = build(inputs(&target, &values)).unwrap();
    assert_eq!(
        request.reads,
        vec![b"/etc/app".to_vec(), b"/srv/data".to_vec()]
    );
    assert_eq!(request.cwd.as_deref(), Some(&b"/srv/app"[..]));
}

#[test]
fn a_write_rule_lists_no_reads() {
    let target = target_with(
        rule_spec("tool --flag", Kind::Write),
        profile_spec(&[], Some("/srv/app")),
    );
    let values = ResolvedValues::new();
    let (request, _) = build(inputs(&target, &values)).unwrap();
    assert!(request.reads.is_empty());
    assert_eq!(request.cwd.as_deref(), Some(&b"/srv/app"[..]));
}

#[test]
fn a_read_rule_on_a_write_key_lists_no_reads_as_the_wire_format_wants() {
    let mut rule = rule_spec("tool --flag", Kind::Read);
    rule.reads = Some(vec!["/etc/app".into()]);
    let target = target_with(rule, profile_spec(&[], Some("/srv/app")));
    let values = ResolvedValues::new();
    let mut given = inputs(&target, &values);
    given.class = KeyClass::Write;
    let (request, _) = build(given).unwrap();
    assert!(request.reads.is_empty());
}

#[test]
fn a_write_rule_on_a_read_key_is_an_internal_error_the_handler_refuses_first() {
    let target = target_with(
        rule_spec("tool --flag", Kind::Write),
        profile_spec(&[], Some("/srv/app")),
    );
    let values = ResolvedValues::new();
    let mut given = inputs(&target, &values);
    given.class = KeyClass::Read;
    let err = build(given).err().unwrap();
    assert!(matches!(err, FerroError::Internal(_)), "{err:?}");
}

#[test]
fn prepare_commands_are_sent_in_order_with_their_connect_flag() {
    let mut rule = rule_spec("tool --flag", Kind::Write);
    rule.prepare = vec![
        "terraform init -get=false -plugin-dir=/opt/plugins".to_string(),
        "ls -l".to_string(),
    ];
    let target = target_with(rule, profile_spec(&[], None));
    let values = ResolvedValues::new();
    let (request, _) = build(inputs(&target, &values)).unwrap();
    let compiled = &target.rules[0].prepare;
    assert_eq!(request.prepare.len(), 2);
    for (sent, rule) in request.prepare.iter().zip(compiled) {
        let words: Vec<Vec<u8>> = rule.argv.iter().map(|a| a.as_bytes().to_vec()).collect();
        assert_eq!(sent.argv, words);
        assert_eq!(sent.may_connect, rule.may_connect);
    }
    assert!(request.prepare[0].may_connect && !request.prepare[1].may_connect);
    assert_eq!(request.prepare[1].argv[0], b"ls".to_vec());
}

#[test]
fn the_bound_plans_hash_is_sent_with_the_rules_path() {
    let mut rule = rule_spec("tool apply /plans/x", Kind::Write);
    rule.bind_file = Some("/plans/x".into());
    let target = target_with(rule, profile_spec(&[], None));
    let values = ResolvedValues::new();
    let mut input = inputs(&target, &values);
    input.plan_sha384 = Some([7; SHA384_LEN]);
    let (request, _) = build(input).unwrap();
    let bound = request.bind_file.unwrap();
    assert_eq!(bound.path, b"/plans/x".to_vec());
    assert_eq!(bound.sha384, [7; SHA384_LEN]);
    assert!(request.makes_bind_file.is_none());
}

#[test]
fn a_bind_file_rule_with_no_bound_plan_is_never_built() {
    let mut rule = rule_spec("tool apply /plans/x", Kind::Write);
    rule.bind_file = Some("/plans/x".into());
    let target = target_with(rule, profile_spec(&[], None));
    let values = ResolvedValues::new();
    let err = build(inputs(&target, &values)).err().unwrap();
    assert!(matches!(err, FerroError::Internal(_)));
}

#[test]
fn a_plan_hash_with_no_bind_file_rule_is_not_sent() {
    let target = target_with(
        rule_spec("tool --flag", Kind::Write),
        profile_spec(&[], None),
    );
    let values = ResolvedValues::new();
    let mut input = inputs(&target, &values);
    input.plan_sha384 = Some([7; SHA384_LEN]);
    let (request, _) = build(input).unwrap();
    assert!(request.bind_file.is_none());
}

#[test]
fn a_rule_that_makes_a_plan_sends_its_path() {
    let mut rule = rule_spec("tool plan -out=/plans/x", Kind::Write);
    rule.makes_bind_file = Some("/plans/x".into());
    let target = target_with(rule, profile_spec(&[], None));
    let values = ResolvedValues::new();
    let (request, _) = build(inputs(&target, &values)).unwrap();
    assert_eq!(request.makes_bind_file, Some(b"/plans/x".to_vec()));
}

#[test]
fn the_git_key_is_passed_through_untouched() {
    let target = target_with(
        rule_spec("tool --flag", Kind::Write),
        profile_spec(&[], None),
    );
    let values = ResolvedValues::new();
    let key = random_secret();
    let mut input = inputs(&target, &values);
    input.git_key = Some(Zeroizing::new(key.clone().into_bytes()));
    let (request, _) = build(input).unwrap();
    assert_eq!(&request.git_key.unwrap()[..], key.as_bytes());
}

// The environment's values are secrets: the request, as the frame prints it,
// shows names and lengths only.
#[test]
fn nothing_secret_is_in_the_debug_output_of_the_wire_request() {
    let (token, key) = (random_secret(), random_secret());
    let target = target_with(
        rule_spec("tool --flag", Kind::Write),
        profile_spec(&[("API_TOKEN", "{{vault:svc_token}}")], None),
    );
    let values = resolved("{{vault:svc_token}}", &token, true);
    let mut input = inputs(&target, &values);
    input.git_key = Some(Zeroizing::new(key.clone().into_bytes()));
    let (request, _) = build(input).unwrap();
    let wire = crate::ssh::frame::Request {
        argv: request.argv,
        cwd: request.cwd,
        env: request.env,
        stdin: request.stdin,
        timeout_ms: 1000,
        kind: crate::ssh::frame::TargetKind::Write,
        protected: Vec::new(),
        reads: request.reads,
        prepare: request.prepare,
        bind_file: request.bind_file,
        makes_bind_file: request.makes_bind_file,
        git_key: request.git_key,
        install: None,
        compose: None,
        root_read: None,
    };
    let shown = format!("{wire:?}");
    assert!(shown.contains("API_TOKEN"), "{shown}");
    assert!(!shown.contains(&token) && !shown.contains(&key), "{shown}");
}
