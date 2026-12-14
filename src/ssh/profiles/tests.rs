//! Profiles: every limit, every refused name, and what an error says.

use super::*;
use crate::ssh::rules::parse_protected;

fn env(pairs: &[(&str, &str)]) -> ProfileSpec {
    ProfileSpec {
        env: pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        ..ProfileSpec::default()
    }
}

fn one(spec: ProfileSpec) -> BTreeMap<String, ProfileSpec> {
    BTreeMap::from([("p".to_string(), spec)])
}

fn compiled(spec: ProfileSpec) -> Result<ExecProfile, String> {
    compile_all("t", &one(spec), &[]).map(|mut m| m.remove("p").unwrap())
}

fn refused(spec: ProfileSpec) -> String {
    compiled(spec).expect_err("the profile should be refused")
}

fn with_cwd(cwd: &str) -> ProfileSpec {
    ProfileSpec {
        cwd: Some(cwd.to_string()),
        ..ProfileSpec::default()
    }
}

#[test]
fn an_empty_profile_is_fine_and_so_is_none() {
    assert!(compile_all("t", &BTreeMap::new(), &[]).unwrap().is_empty());
    let p = compiled(ProfileSpec::default()).unwrap();
    assert!(p.placeholders().is_empty());
    assert_eq!(p.cwd(), None);
    assert_eq!(p.to_spec(), ProfileSpec::default());
}

#[test]
fn a_profile_is_kept_as_written_and_its_placeholders_are_listed_once() {
    let spec = ProfileSpec {
        env: BTreeMap::from([
            ("VAULT_TOKEN".to_string(), "{{vault:vault_ro}}".to_string()),
            (
                "MIXED".to_string(),
                "a-{{vault:vault_ro}}-{{vault:other.field}}".to_string(),
            ),
            ("PLAIN".to_string(), "text".to_string()),
        ]),
        cwd: Some("/srv/iac/sgc".to_string()),
        git_key: Some("git deploy key".to_string()),
        pin_env: PinEnv {
            set: BTreeMap::from([("TF_LOG".to_string(), "".to_string())]),
            unset: vec!["ANSIBLE_DEBUG".to_string()],
        },
        windows: Vec::new(),
        redact: Default::default(),
    };
    let p = compiled(spec.clone()).unwrap();
    assert_eq!(p.to_spec(), spec);
    assert_eq!(p.cwd(), Some("/srv/iac/sgc"));
    assert_eq!(p.git_key(), Some("git deploy key"));
    let labels: Vec<String> = p.placeholders().iter().map(Placeholder::label).collect();
    // `vault_ro` is used twice and listed once; `other.field` is one item
    // name (a dot is part of a name), not an item and a field.
    assert_eq!(labels, ["other.field", "vault_ro"]);
}

#[test]
fn profile_names_follow_the_rule_of_target_names() {
    for good in ["a", "tf-sgc-read", "tf_sgc.read", &"n".repeat(64)] {
        let m = BTreeMap::from([(good.to_string(), ProfileSpec::default())]);
        assert!(compile_all("t", &m, &[]).is_ok(), "{good}");
    }
    for bad in ["", "a b", "a/b", "é", &"n".repeat(65)] {
        let m = BTreeMap::from([(bad.to_string(), ProfileSpec::default())]);
        let e = compile_all("t", &m, &[]).unwrap_err();
        assert!(e.contains("target t") && e.contains("profile name"), "{e}");
    }
}

#[test]
fn a_target_has_at_most_64_profiles() {
    let many = |n: usize| -> BTreeMap<String, ProfileSpec> {
        (0..n)
            .map(|i| (format!("p{i}"), ProfileSpec::default()))
            .collect()
    };
    assert_eq!(compile_all("t", &many(64), &[]).unwrap().len(), 64);
    let e = compile_all("t", &many(65), &[]).unwrap_err();
    assert!(e.contains("more than 64") && e.contains("target t"), "{e}");
}

#[test]
fn variable_names_have_a_shape_and_a_length() {
    for good in ["A", "_a", "TF_LOG", "a1", &"N".repeat(128)] {
        assert!(compiled(env(&[(good, "v")])).is_ok(), "{good}");
    }
    for bad in [
        "",
        "1A",
        "A-B",
        "A B",
        "A=B",
        "A.B",
        "é",
        "A\0B",
        &"N".repeat(129),
    ] {
        let e = refused(env(&[(bad, "v")]));
        assert!(e.contains("variable name"), "{bad:?}: {e}");
        assert!(e.contains("profile p of target t"), "{e}");
    }
    // The same for `pin_env`.
    let mut s = ProfileSpec::default();
    s.pin_env.set.insert("A-B".to_string(), "v".to_string());
    assert!(refused(s).contains("pin_env.set"));
    let mut s = ProfileSpec::default();
    s.pin_env.unset.push("A B".to_string());
    assert!(refused(s).contains("pin_env.unset"));
}

#[test]
fn a_value_is_at_most_4096_bytes_and_has_no_nul() {
    assert!(compiled(env(&[("A", &"x".repeat(4096))])).is_ok());
    let e = refused(env(&[("A", &"x".repeat(4097))]));
    assert!(e.contains("4096"), "{e}");
    let e = refused(env(&[("A", "a\0b")]));
    assert!(e.contains("NUL"), "{e}");
    // The same for a pinned value.
    let mut s = ProfileSpec::default();
    s.pin_env.set.insert("A".into(), "x".repeat(4097));
    assert!(refused(s).contains("4096"));
    // A newline is a legitimate value (a certificate).
    assert!(compiled(env(&[("CERT", "-----\nabc\n-----")])).is_ok());
}

#[test]
fn a_profile_holds_at_most_64_names_across_env_set_and_unset() {
    let mut s = ProfileSpec::default();
    for i in 0..30 {
        s.env.insert(format!("E{i}"), "v".into());
        s.pin_env.set.insert(format!("S{i}"), "v".into());
    }
    s.pin_env.unset = vec!["U0".into(), "U1".into(), "U2".into(), "U3".into()];
    assert!(compiled(s.clone()).is_ok(), "30 + 30 + 4 = 64");
    s.pin_env.unset.push("U4".into());
    let e = refused(s);
    assert!(e.contains("65 names") && e.contains("64"), "{e}");
}

#[test]
fn the_refused_names_are_pinned() {
    // The list is the contract: a change to it is a change to this test.
    assert_eq!(
        REFUSED_NAMES,
        [
            "BASH_ENV",
            "ENV",
            "SHELLOPTS",
            "BASHOPTS",
            "PS4",
            "PROMPT_COMMAND",
            "IFS",
            "PATH",
            "PYTHONSTARTUP",
            "PYTHONPATH",
            "PYTHONHOME",
            "PYTHONINSPECT",
            "PERL5OPT",
            "PERL5LIB",
            "PERLLIB",
            "PERL5DB",
            "RUBYOPT",
            "RUBYLIB",
            "NODE_OPTIONS",
            "NODE_PATH",
            "GIT_SSH",
            "GIT_SSH_COMMAND",
            "GIT_EXEC_PATH",
            "GIT_ASKPASS",
            "SSH_ASKPASS",
            "GIT_EXTERNAL_DIFF",
            "GIT_PAGER",
            "GIT_EDITOR",
            "PAGER",
            "EDITOR",
            "VISUAL",
            "LESSOPEN",
            "LESSCLOSE",
            "SSH_AUTH_SOCK",
            "HOME",
            "TMPDIR",
            "TF_DATA_DIR",
            "USER",
            "LOGNAME",
            "DOCKER_HOST",
            "DOCKER_CONTEXT",
            "CONTAINER_HOST",
            "CONTAINER_CONNECTION",
            "CONTAINERD_ADDRESS",
        ]
    );
    assert_eq!(
        REFUSED_PREFIXES,
        ["LD_", "DYLD_", "BASH_FUNC_", "GIT_CONFIG", "TF_CLI_ARGS"]
    );
}

#[test]
fn every_refused_name_is_refused_in_env_and_in_pin_env_set() {
    let mut names: Vec<String> = REFUSED_NAMES.iter().map(|n| n.to_string()).collect();
    names.extend(
        [
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
            "LD_FOO",
            "LD_",
            "DYLD_INSERT_LIBRARIES",
            "BASH_FUNC_x%%",
            "BASH_FUNC_foo",
            "GIT_CONFIG",
            "GIT_CONFIG_COUNT",
            "GIT_CONFIG_KEY_0",
            "GIT_CONFIG_VALUE_0",
            "GIT_CONFIG_GLOBAL",
            "GIT_CONFIG_SYSTEM",
            "TF_CLI_ARGS",
            "TF_CLI_ARGS_init",
            "tf_cli_args_plan",
        ]
        .map(String::from),
    );
    for name in &names {
        assert!(is_refused(name), "{name}");
        let e = refused(env(&[(name, "v")]));
        assert!(e.contains("env may not set"), "{name}: {e}");
        assert!(e.contains("profile p of target t"), "{e}");
        let mut s = ProfileSpec::default();
        s.pin_env.set.insert(name.clone(), "v".into());
        let e = refused(s);
        assert!(e.contains("pin_env.set may not set"), "{name}: {e}");
        // Removing one is fine.
        let mut s = ProfileSpec::default();
        s.pin_env.unset.push(name.clone());
        // (BASH_FUNC_x%% is not a name at all, so it cannot even be unset.)
        if name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            assert!(compiled(s).is_ok(), "unset {name}");
        }
    }
}

#[test]
fn the_refusal_ignores_letter_case_and_only_refuses_whole_names() {
    for name in ["path", "Path", "ld_preload", "Home", "git_config_count"] {
        assert!(is_refused(name), "{name}");
        assert!(compiled(env(&[(name, "v")])).is_err(), "{name}");
    }
    // Names that only look like one are fine.
    for name in [
        "PATHS",
        "MY_PATH",
        "LDAP_URI",
        "GIT_TERMINAL_PROMPT",
        "GIT_CONFIGURED",
        "HOME_DIR",
        "TF_LOG",
        "VAULT_TOKEN",
        "ANSIBLE_DEBUG",
        "CURL_HOME",
    ] {
        // GIT_CONFIGURED starts with GIT_CONFIG, which is refused as a prefix.
        let refused_by_prefix = name == "GIT_CONFIGURED";
        assert_eq!(is_refused(name), refused_by_prefix, "{name}");
    }
}

#[test]
fn an_error_never_holds_a_value() {
    let secret = crate::test_values::random_secret();
    for spec in [
        env(&[("PATH", &secret)]),
        env(&[("A B", &secret)]),
        env(&[("A", &format!("{secret}{{{{vault:"))]),
        env(&[("A", &format!("{secret}{{{{session:x}}}}"))]),
        env(&[("A", &format!("{secret}\0"))]),
        env(&[("A", &format!("{}{secret}", "x".repeat(5000)))]),
        {
            let mut s = ProfileSpec::default();
            s.pin_env
                .set
                .insert("A".into(), format!("{secret}{{{{vault:x}}}}"));
            s
        },
        {
            let mut s = ProfileSpec::default();
            s.pin_env.set.insert(format!("{secret}!"), "v".into());
            s
        },
    ] {
        let e = refused(spec);
        assert!(!e.contains(&secret), "{e}");
    }
}

#[test]
fn env_placeholders_are_checked_and_pin_env_takes_none() {
    // `{{vault:NAME}}` and the field form.
    assert!(compiled(env(&[("T", "{{vault:a}}"), ("U", "{{vault:a:username}}")])).is_ok());
    assert!(compiled(env(&[("T", "{{vault:a:field:'x y'}}")])).is_ok());
    let e = refused(env(&[("T", "{{session:login}}")]));
    assert!(e.contains("session") && e.contains("HTTP"), "{e}");
    for bad in ["{{vault:", "{{vault:}}", "{{vault:a:b:c:d}}"] {
        let e = refused(env(&[("T", bad)]));
        assert!(e.contains("malformed"), "{bad}: {e}");
    }
    for value in ["{{vault:a}}", "x{{session:s}}", "{{vault:"] {
        let mut s = ProfileSpec::default();
        s.pin_env.set.insert("T".into(), value.into());
        let e = refused(s);
        assert!(
            e.contains("pin_env.set T holds a placeholder") && e.contains("env"),
            "{value}: {e}"
        );
    }
}

#[test]
fn a_name_may_appear_in_only_one_of_env_set_and_unset() {
    let both_env_and_set = {
        let mut s = env(&[("A", "x")]);
        s.pin_env.set.insert("A".into(), "y".into());
        s
    };
    let both_env_and_unset = {
        let mut s = env(&[("A", "x")]);
        s.pin_env.unset.push("A".into());
        s
    };
    let both_set_and_unset = {
        let mut s = ProfileSpec::default();
        s.pin_env.set.insert("A".into(), "y".into());
        s.pin_env.unset.push("A".into());
        s
    };
    let twice_unset = {
        let mut s = ProfileSpec::default();
        s.pin_env.unset = vec!["A".into(), "A".into()];
        s
    };
    for s in [
        both_env_and_set,
        both_env_and_unset,
        both_set_and_unset,
        twice_unset,
    ] {
        let e = refused(s);
        assert!(e.contains("variable A is named twice"), "{e}");
    }
    // Different names, and names that differ in case, are different.
    let mut s = env(&[("A", "x"), ("a", "x")]);
    s.pin_env.set.insert("B".into(), "y".into());
    s.pin_env.unset.push("C".into());
    assert!(compiled(s).is_ok());
}

#[test]
fn a_cwd_is_an_absolute_path_without_dots_or_empty_parts() {
    for good in [
        "/",
        "/srv",
        "/srv/iac/sgc",
        "/srv/a.b/.hidden",
        "/srv/a b",
        &format!("/{}", "a".repeat(4095)),
    ] {
        assert!(compiled(with_cwd(good)).is_ok(), "{good}");
    }
    for bad in [
        "",
        "srv",
        "./srv",
        "~/x",
        "/srv/.",
        "/srv/..",
        "/srv/../etc",
        "/./srv",
        "/srv//iac",
        "//srv",
        "/srv/",
        "/srv\0",
    ] {
        let e = refused(with_cwd(bad));
        assert!(e.contains("cwd"), "{bad:?}: {e}");
        assert!(e.contains("profile p of target t"), "{e}");
    }
    let e = refused(with_cwd(&format!("/{}", "a".repeat(4096))));
    assert!(e.contains("4096"), "{e}");
}

#[test]
fn a_cwd_may_not_be_a_protected_path_or_under_one() {
    let protected =
        parse_protected(&["/opt/stacks/*/.env".to_string(), "/srv/secrets".to_string()]).unwrap();
    let check = |cwd: &str| compile_all("t", &one(with_cwd(cwd)), &protected).map(|_| ());
    for bad in [
        "/srv/secrets",
        "/srv/secrets/deep/er",
        "/opt/stacks/app/.env",
        "/opt/stacks/app/.env/x",
    ] {
        let e = check(bad).unwrap_err();
        assert!(
            e.contains("protected path") && e.contains("profile p of target t"),
            "{bad}: {e}"
        );
    }
    // Neighbours, and a parent of a protected path, are not protected.
    for good in [
        "/srv",
        "/srv/secretsx",
        "/opt/stacks/app",
        "/opt/stacks",
        "/",
    ] {
        assert!(check(good).is_ok(), "{good}");
    }
}

#[test]
fn the_serialised_form_leaves_out_what_is_empty() {
    assert_eq!(
        serde_json::to_value(ProfileSpec::default()).unwrap(),
        serde_json::json!({})
    );
    let mut s = env(&[("A", "{{vault:x}}")]);
    s.cwd = Some("/srv".into());
    s.pin_env.unset.push("B".into());
    assert_eq!(
        serde_json::to_value(&s).unwrap(),
        serde_json::json!({
            "env": { "A": "{{vault:x}}" },
            "cwd": "/srv",
            "pin_env": { "unset": ["B"] },
        })
    );
}

#[test]
fn a_profile_is_read_as_strictly_as_a_request() {
    let parse = |v: serde_json::Value| serde_json::from_value::<ProfileSpec>(v);
    assert!(parse(serde_json::json!({ "env": { "A": "b" } })).is_ok());
    assert!(parse(serde_json::json!({ "colour": 1 })).is_err());
    assert!(parse(serde_json::json!({ "cwd": null })).is_err());
    assert!(parse(serde_json::json!({ "env": null })).is_err());
    assert!(parse(serde_json::json!({ "pin_env": { "x": 1 } })).is_err());
    assert!(parse(serde_json::json!({ "env": { "A": 1 } })).is_err());
}

/// The wrapper (`ferrowarden-exec`) refuses these names again on its side. It
/// cannot import this module, so it keeps its own copy of the lists, in a file
/// that is included here to compare them: a name added to one and not the
/// other fails this test.
#[path = "../../exec_wrapper/names.rs"]
mod wrapper_names;

#[test]
fn the_wrapper_refuses_exactly_the_names_profiles_refuse() {
    assert_eq!(wrapper_names::REFUSED_NAMES, REFUSED_NAMES);
    assert_eq!(wrapper_names::REFUSED_PREFIXES, REFUSED_PREFIXES);
    // Whatever a profile may not set, the wrapper does not accept, in any case.
    for name in REFUSED_NAMES {
        assert!(wrapper_names::is_refused_name(name.as_bytes()), "{name}");
        assert!(
            wrapper_names::is_refused_name(name.to_ascii_lowercase().as_bytes()),
            "{name}"
        );
    }
    for prefix in REFUSED_PREFIXES {
        let name = format!("{prefix}X");
        assert!(wrapper_names::is_refused_name(name.as_bytes()), "{name}");
    }
    // The names the wrapper sets are its own: refused in a request, so a
    // profile must refuse them too, or it would be saved and fail at run time.
    let extra: Vec<&str> = wrapper_names::WRAPPER_SET
        .iter()
        .copied()
        .filter(|n| !is_refused(n))
        .collect();
    assert!(extra.is_empty(), "{extra:?}");
}

#[test]
fn a_git_key_is_a_vault_item_name_and_not_a_placeholder() {
    let with_key = |k: &str| ProfileSpec {
        git_key: Some(k.to_string()),
        ..ProfileSpec::default()
    };
    for good in ["deploy-key", "git deploy.key", &"k".repeat(128)] {
        let p = compiled(with_key(good)).unwrap();
        assert_eq!(p.git_key(), Some(good));
        // A name, not a placeholder: it is not among the env placeholders.
        assert!(p.placeholders().is_empty());
    }
    assert_eq!(compiled(ProfileSpec::default()).unwrap().git_key(), None);
    for bad in ["", " lead", "trail ", "a\nb", &"k".repeat(129)] {
        let e = refused(with_key(bad));
        assert!(e.contains("git_key"), "{bad:?}: {e}");
    }
}

#[test]
fn a_git_key_serializes_like_cwd_and_null_is_refused() {
    let spec = ProfileSpec {
        git_key: Some("deploy".to_string()),
        ..ProfileSpec::default()
    };
    let json = serde_json::to_string(&spec).unwrap();
    assert_eq!(json, r#"{"git_key":"deploy"}"#);
    assert_eq!(serde_json::from_str::<ProfileSpec>(&json).unwrap(), spec);
    assert_eq!(
        serde_json::to_string(&ProfileSpec::default()).unwrap(),
        "{}"
    );
    assert!(serde_json::from_str::<ProfileSpec>(r#"{"git_key":null}"#).is_err());
}
