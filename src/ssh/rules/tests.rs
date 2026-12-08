//! The rule engine: the tokenizer, the matcher, the hard-coded refusals, the
//! protected paths and `match_rule` as a whole.

use super::forbidden::{
    self, AWK_PROGRAMS, CONTAINER_RUNTIMES, CONTAINER_VERBS, FIND_ACTIONS, GIT_LONG_OPTIONS,
    GIT_UPLOAD_PACK_COMMANDS, INTERPRETERS, INTERPRETER_PREFIXES, PRIVILEGE_PROGRAMS,
    RUNNER_PROGRAMS, SHELLS,
};
use super::lang::{self, Tok, MAX_ALLOW_BYTES, MAX_TOKENS};
use super::paths::{self, PathPattern, MAX_PATTERNS, MAX_PATTERN_BYTES};
use super::*;
use crate::ssh::targets::{Source, TargetSpec};
use crate::tls::Profile;
use russh::keys::{Algorithm, PrivateKey};

fn argv(words: &[&str]) -> Vec<String> {
    words.iter().map(|w| w.to_string()).collect()
}

fn spec(allow: &str) -> RuleSpec {
    RuleSpec {
        allow: allow.into(),
        kind: None,
        stdin: false,
    }
}

fn rule(allow: &str) -> Rule {
    Rule::compile(&spec(allow)).unwrap_or_else(|e| panic!("{allow}: {e}"))
}

fn refused(allow: &str) -> String {
    Rule::compile(&spec(allow)).expect_err(allow)
}

fn target_with(rules: &[RuleSpec], protected: &[&str]) -> Target {
    let pin = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let spec = TargetSpec {
        name: "t".into(),
        host: "t.lab".into(),
        port: 22,
        user: "agent".into(),
        key: "t_ssh".into(),
        host_keys: vec![pin.public_key().to_openssh().unwrap()],
        profile: None,
        rules: rules.to_vec(),
        protected_paths: protected.iter().map(|p| p.to_string()).collect(),
    };
    Target::from_spec(&spec, Profile::Compatible, Source::Api, None).unwrap()
}

fn target(allows: &[&str], protected: &[&str]) -> Target {
    let rules: Vec<RuleSpec> = allows.iter().map(|a| spec(a)).collect();
    target_with(&rules, protected)
}

fn lit(s: &str) -> Tok {
    Tok::Lit(s.to_string())
}

// ── The tokenizer ─────────────────────────────────────────────────────────────

#[test]
fn words_are_split_on_ascii_white_space() {
    assert_eq!(
        lang::tokenize("  ls\t-l \n /srv  ").unwrap(),
        vec![lit("ls"), lit("-l"), lit("/srv")]
    );
}

#[test]
fn single_quotes_are_literal_and_have_no_escapes() {
    assert_eq!(
        lang::tokenize(r"echo 'a b' 'x\y' '\'").unwrap(),
        vec![lit("echo"), lit("a b"), lit(r"x\y"), lit(r"\")]
    );
    // Double quotes inside single quotes are text.
    assert_eq!(
        lang::tokenize(r#"echo '"q"'"#).unwrap(),
        vec![lit("echo"), lit("\"q\"")]
    );
}

#[test]
fn double_quotes_allow_only_two_escapes() {
    assert_eq!(
        lang::tokenize(r#"echo "a \"b\" \\ c""#).unwrap(),
        vec![lit("echo"), lit(r#"a "b" \ c"#)]
    );
    for bad in [
        r#"echo "a\nb""#,
        r#"echo "a\$b""#,
        r#"echo "a\'b""#,
        r#"echo "a\"#,
    ] {
        assert!(lang::tokenize(bad).is_err(), "{bad}");
    }
    // Single quotes inside double quotes are text.
    assert_eq!(
        lang::tokenize(r#"echo "it's""#).unwrap(),
        vec![lit("echo"), lit("it's")]
    );
}

#[test]
fn quotes_join_with_the_text_next_to_them() {
    assert_eq!(
        lang::tokenize(r#"tool --x="a b" -y='c d'e"f g"h"#).unwrap(),
        vec![lit("tool"), lit("--x=a b"), lit("-y=c def gh")]
    );
}

#[test]
fn an_empty_quoted_word_is_an_empty_argument() {
    assert_eq!(
        lang::tokenize(r#"tool "" ''"#).unwrap(),
        vec![lit("tool"), lit(""), lit("")]
    );
}

#[test]
fn shell_syntax_outside_quotes_is_refused_and_inside_quotes_is_text() {
    for c in [';', '|', '&', '<', '>', '$', '`', '(', ')', '{', '}'] {
        for text in [
            format!("ls {c}"),
            format!("ls a{c}b"),
            format!("ls{c}id"),
            format!("{c}ls"),
        ] {
            let e = lang::tokenize(&text).unwrap_err();
            assert!(e.contains("argv, not shell"), "{text}: {e}");
        }
        assert_eq!(
            lang::tokenize(&format!("ls 'a{c}b' \"{c}\"")).unwrap(),
            vec![lit("ls"), lit(&format!("a{c}b")), lit(&c.to_string())]
        );
    }
}

#[test]
fn a_backslash_outside_double_quotes_is_refused() {
    for bad in [r"ls a\ b", r"ls \n", r"ls \\", r"ls a\"] {
        let e = lang::tokenize(bad).unwrap_err();
        assert!(e.contains("argv, not shell"), "{bad}: {e}");
    }
}

#[test]
fn an_unterminated_quote_is_refused() {
    for bad in ["ls 'a", "ls \"a", "ls '", "ls \"", "ls 'a\"", "ls \"a'"] {
        assert!(
            lang::tokenize(bad).unwrap_err().contains("never closed"),
            "{bad}"
        );
    }
}

#[test]
fn control_characters_and_nul_are_refused_quoted_or_not() {
    for bad in [
        "ls \0",
        "ls '\0'",
        "ls \"\0\"",
        "ls \x07",
        "ls '\x1b[0m'",
        "ls \x0b",
        "ls 'a\tb'",
        "ls \"a\nb\"",
        "ls \u{85}",
    ] {
        let e = lang::tokenize(bad).unwrap_err();
        assert!(e.contains("control character"), "{bad:?}: {e}");
    }
}

#[test]
fn an_empty_rule_is_refused() {
    for bad in ["", "   ", "\t\n"] {
        assert!(lang::tokenize(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn wildcards_are_unquoted_and_alone() {
    assert_eq!(
        lang::tokenize("ls * **").unwrap(),
        vec![lit("ls"), Tok::One, Tok::Rest]
    );
    // Quoted, joined, or inside a word: a literal.
    assert_eq!(
        lang::tokenize(r#"ls "*" '*' "**" /a/*/b a* *a --x=* ***"#).unwrap(),
        vec![
            lit("ls"),
            lit("*"),
            lit("*"),
            lit("**"),
            lit("/a/*/b"),
            lit("a*"),
            lit("*a"),
            lit("--x=*"),
            lit("***"),
        ]
    );
    assert_eq!(
        lang::tokenize(r#"ls *"" "#).unwrap(),
        vec![lit("ls"), lit("*")]
    );
}

#[test]
fn a_double_star_is_allowed_only_as_the_last_word() {
    assert!(lang::tokenize("ls ** -l")
        .unwrap_err()
        .contains("last word"));
    assert!(lang::tokenize("ls ** **")
        .unwrap_err()
        .contains("last word"));
    assert!(lang::tokenize("ls **").is_ok());
    assert!(lang::tokenize("ls * **").is_ok());
    assert!(lang::tokenize("ls \"**\" -l").is_ok());
}

#[test]
fn the_program_is_written_out() {
    for bad in ["*", "**", "* ls", "\"\" ls", "'' x"] {
        assert!(
            lang::tokenize(bad)
                .unwrap_err()
                .contains("must be written out"),
            "{bad}"
        );
    }
    assert!(lang::tokenize("\"*\" a").is_ok(), "a quoted * is a name");
}

#[test]
fn the_limits_on_words_and_bytes() {
    let words = |n: usize| (0..n).map(|_| "a").collect::<Vec<_>>().join(" ");
    assert_eq!(
        lang::tokenize(&words(MAX_TOKENS)).unwrap().len(),
        MAX_TOKENS
    );
    assert!(lang::tokenize(&words(MAX_TOKENS + 1)).is_err());
    let long = |n: usize| format!("ls {}", "x".repeat(n - 3));
    assert!(lang::tokenize(&long(MAX_ALLOW_BYTES)).is_ok());
    assert!(lang::tokenize(&long(MAX_ALLOW_BYTES + 1)).is_err());
}

// ── The matcher ───────────────────────────────────────────────────────────────

#[test]
fn a_literal_rule_matches_exactly_that_argv() {
    let r = rule("terraform plan -out=/x");
    assert!(r.matches(&argv(&["terraform", "plan", "-out=/x"]), false));
    for other in [
        argv(&["terraform", "plan"]),
        argv(&["terraform", "plan", "-out=/x", "extra"]),
        argv(&["terraform", "plan", "-out=/y"]),
        argv(&["Terraform", "plan", "-out=/x"]),
        argv(&["/usr/bin/terraform", "plan", "-out=/x"]),
        argv(&["terraform"]),
        argv(&[]),
    ] {
        assert!(!r.matches(&other, false), "{other:?}");
    }
}

#[test]
fn a_quoted_rule_compares_the_unquoted_text() {
    let r = rule(r#"echo "a b" 'c"d'"#);
    assert!(r.matches(&argv(&["echo", "a b", "c\"d"]), false));
    assert!(!r.matches(&argv(&["echo", "a", "b", "c\"d"]), false));
    assert!(!r.matches(&argv(&["echo", "\"a b\"", "c\"d"]), false));
}

#[test]
fn a_star_is_exactly_one_argument() {
    let r = rule("git log * --oneline");
    assert!(r.matches(&argv(&["git", "log", "main", "--oneline"]), false));
    assert!(r.matches(&argv(&["git", "log", "", "--oneline"]), false));
    assert!(r.matches(&argv(&["git", "log", "--oneline", "--oneline"]), false));
    assert!(!r.matches(&argv(&["git", "log", "--oneline"]), false));
    assert!(!r.matches(&argv(&["git", "log", "a", "b", "--oneline"]), false));
}

#[test]
fn a_final_double_star_is_the_rest_and_may_be_nothing() {
    let r = rule("ls **");
    assert!(r.matches(&argv(&["ls"]), false), "zero arguments");
    assert!(r.matches(&argv(&["ls", "-l"]), false));
    assert!(r.matches(&argv(&["ls", "-l", "/a", "/b"]), false));
    assert!(
        !r.matches(&argv(&["cat"]), false),
        "the program is a literal"
    );
    assert!(!r.matches(&argv(&[]), false));
    let after = rule("ls -l **");
    assert!(after.matches(&argv(&["ls", "-l"]), false));
    assert!(!after.matches(&argv(&["ls"]), false));
    let one_then_rest = rule("ls * **");
    assert!(one_then_rest.matches(&argv(&["ls", "a"]), false));
    assert!(!one_then_rest.matches(&argv(&["ls"]), false));
}

#[test]
fn a_quoted_star_is_a_literal_star() {
    let r = rule(r#"ls "*""#);
    assert!(r.matches(&argv(&["ls", "*"]), false));
    assert!(!r.matches(&argv(&["ls", "a"]), false));
    let inside = rule("ls /a/*/b");
    assert!(inside.matches(&argv(&["ls", "/a/*/b"]), false));
    assert!(!inside.matches(&argv(&["ls", "/a/x/b"]), false));
    let double = rule(r#"ls "**""#);
    assert!(double.matches(&argv(&["ls", "**"]), false));
    assert!(!double.matches(&argv(&["ls"]), false));
    assert!(!double.matches(&argv(&["ls", "a", "b"]), false));
}

#[test]
fn a_request_with_stdin_matches_only_a_rule_that_takes_stdin() {
    let plain = rule("tee /var/log/x");
    let takes = Rule::compile(&RuleSpec {
        allow: "tee /var/log/x".into(),
        kind: None,
        stdin: true,
    })
    .unwrap();
    let a = argv(&["tee", "/var/log/x"]);
    assert!(plain.matches(&a, false));
    assert!(!plain.matches(&a, true));
    assert!(takes.matches(&a, true));
    assert!(
        takes.matches(&a, false),
        "a rule that takes stdin does not insist on it"
    );
}

#[test]
fn a_rule_is_a_write_unless_marked_read() {
    assert_eq!(rule("ls").kind, Kind::Write);
    let read = Rule::compile(&RuleSpec {
        allow: "ls".into(),
        kind: Some(Kind::Read),
        stdin: false,
    })
    .unwrap();
    assert_eq!(read.kind, Kind::Read);
    assert_eq!(read.to_spec().kind, Some(Kind::Read));
    assert_eq!(rule("ls").to_spec().kind, Some(Kind::Write));
}

#[test]
fn a_rule_spec_reads_and_writes_json_and_rejects_unknown_members() {
    let s: RuleSpec = serde_json::from_str(r#"{"allow":"ls","kind":"read","stdin":true}"#).unwrap();
    assert_eq!(s.kind, Some(Kind::Read));
    assert!(s.stdin);
    let s: RuleSpec = serde_json::from_str(r#"{"allow":"ls"}"#).unwrap();
    assert_eq!(s, spec("ls"));
    assert_eq!(serde_json::to_string(&s).unwrap(), r#"{"allow":"ls"}"#);
    for bad in [
        r#"{"allow":"ls","colour":"red"}"#,
        r#"{"allow":"ls","kind":"admin"}"#,
        r#"{"allow":"ls","kind":null}"#,
        r#"{"allow":"ls","stdin":null}"#,
        r#"{"kind":"read"}"#,
        r#"{"allow":null}"#,
    ] {
        assert!(serde_json::from_str::<RuleSpec>(bad).is_err(), "{bad}");
    }
}

#[test]
fn the_program_is_what_the_rule_names() {
    assert_eq!(
        rule("/usr/bin/terraform plan").program(),
        "/usr/bin/terraform"
    );
    assert_eq!(rule(r#""my tool" a"#).program(), "my tool");
}

#[test]
fn too_many_rules_are_refused_and_the_error_names_the_entry() {
    let ok: Vec<RuleSpec> = (0..MAX_RULES).map(|_| spec("ls")).collect();
    assert_eq!(compile_all(&ok).unwrap().len(), MAX_RULES);
    let mut many = ok.clone();
    many.push(spec("ls"));
    assert!(compile_all(&many).unwrap_err().contains("more than 256"));
    let e = compile_all(&[spec("ls"), spec("ls;id")]).unwrap_err();
    assert!(e.starts_with("rules[1]: "), "{e}");
}

// ── The hard-coded lists, pinned ──────────────────────────────────────────────

#[test]
fn the_lists_are_what_the_documentation_says() {
    assert_eq!(
        PRIVILEGE_PROGRAMS,
        ["sudo", "doas", "su", "runuser", "pkexec"]
    );
    assert_eq!(
        RUNNER_PROGRAMS,
        [
            "env",
            "xargs",
            "nsenter",
            "chroot",
            "unshare",
            "setpriv",
            "setsid",
            "nohup",
            "timeout",
            "nice",
            "ionice",
            "stdbuf",
            "taskset",
            "flock",
            "watch",
            "script",
            "strace",
            "ltrace",
            "gdb",
            "busybox",
            "toybox",
            "parallel",
            "time",
            "command",
            "exec",
            "eval",
            "builtin",
            "systemd-run",
            "machinectl",
            "ssh",
        ]
    );
    assert_eq!(AWK_PROGRAMS, ["awk", "gawk", "mawk", "nawk"]);
    assert_eq!(
        SHELLS,
        ["sh", "bash", "dash", "zsh", "ksh", "mksh", "fish", "csh", "tcsh", "ash"]
    );
    assert_eq!(
        INTERPRETERS,
        [
            "node",
            "nodejs",
            "deno",
            "bun",
            "wish",
            "Rscript",
            "R",
            "osascript",
            "pwsh",
            "powershell"
        ]
    );
    assert_eq!(
        INTERPRETER_PREFIXES,
        ["python", "pypy", "perl", "ruby", "php", "lua", "luajit", "tclsh"]
    );
    assert_eq!(
        FIND_ACTIONS,
        [
            "-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf",
            "-fls"
        ]
    );
    assert_eq!(
        CONTAINER_RUNTIMES,
        [
            "docker", "podman", "nerdctl", "kubectl", "crictl", "ctr", "lxc", "incus", "pct",
            "runc", "crun"
        ]
    );
    assert_eq!(CONTAINER_VERBS, ["exec", "attach", "debug", "cp"]);
    assert_eq!(
        GIT_LONG_OPTIONS,
        [
            "--config-env",
            "--exec-path",
            "--upload-pack",
            "--receive-pack"
        ]
    );
    assert_eq!(
        GIT_UPLOAD_PACK_COMMANDS,
        ["clone", "fetch", "pull", "ls-remote"]
    );
}

// ── The hard-coded refusals: programs ─────────────────────────────────────────

/// Both layers refuse `program` (with `args` after it): the rule when it is
/// saved, and the request, also under a path and with a wildcard in the
/// rule's place.
fn assert_refused_everywhere(program: &str, args: &[&str]) {
    let line = |p: &str| {
        let mut l = p.to_string();
        for a in args {
            l.push(' ');
            l.push_str(a);
        }
        l
    };
    for p in [
        program.to_string(),
        format!("/usr/bin/{program}"),
        format!("./{program}"),
    ] {
        let e = refused(&line(&p));
        assert!(e.contains("never allows"), "{p}: {e}");
        let mut request = vec![p.clone()];
        request.extend(args.iter().map(|a| a.to_string()));
        assert!(
            forbidden::check_request(&request, false).is_err(),
            "{request:?}"
        );
    }
}

#[test]
fn privilege_programs_are_refused_as_rules_and_as_requests() {
    for p in PRIVILEGE_PROGRAMS {
        assert_refused_everywhere(p, &[]);
        assert_refused_everywhere(p, &["-l"]);
        let reason = forbidden::check_request(&argv(&[p, "id"]), false).unwrap_err();
        assert!(reason.contains("sudo"), "{reason}");
    }
}

#[test]
fn program_runners_are_refused_as_rules_and_as_requests() {
    for p in RUNNER_PROGRAMS {
        assert_refused_everywhere(p, &[]);
        assert_refused_everywhere(p, &["id"]);
        assert_refused_everywhere(p, &["*"]);
    }
}

#[test]
fn awk_is_refused_outright() {
    for p in AWK_PROGRAMS {
        assert_refused_everywhere(p, &[]);
        // There is no script-file form to allow.
        assert_refused_everywhere(p, &["/opt/x.awk"]);
        assert_refused_everywhere(p, &["-f", "/opt/x.awk"]);
    }
}

#[test]
fn a_wildcard_cannot_fill_in_a_forbidden_program_but_a_literal_name_is_all_there_is() {
    // The program is a literal, so only the argv decides.
    let t = target(&["ls **"], &[]);
    for program in ["sudo", "env", "/bin/sh", "awk", "xargs"] {
        let r = match_rule(&t, &argv(&[program, "-c", "ls"]), false).unwrap_err();
        assert!(matches!(r, Refusal::Forbidden(_)), "{program}");
    }
}

#[test]
fn a_program_that_only_looks_like_a_listed_one_is_not_refused() {
    for p in [
        "sudoedit", "environ", "sshd", "timeouts", "bashful", "tool-su",
    ] {
        rule(&format!("{p} /opt/x"));
    }
    // The interpreter families are a plain prefix, on purpose.
    for p in ["pythonic", "perldoc", "rubyx"] {
        refused(p);
        rule(&format!("{p} /opt/x"));
    }
}

// ── The hard-coded refusals: shells and interpreters ─────────────────────────

fn interpreter_names() -> Vec<String> {
    let mut names: Vec<String> = SHELLS.iter().map(|s| s.to_string()).collect();
    names.extend(INTERPRETERS.iter().map(|s| s.to_string()));
    for p in INTERPRETER_PREFIXES {
        names.push(p.to_string());
        for suffix in ["3", "3.12", "5.38.2", "8.3", "5.4"] {
            names.push(format!("{p}{suffix}"));
        }
    }
    names
}

#[test]
fn an_interpreter_may_be_allowed_only_with_an_absolute_script() {
    for name in interpreter_names() {
        for full in [name.clone(), format!("/usr/bin/{name}")] {
            let ok = rule(&format!("{full} /opt/jobs/run.sh"));
            assert!(ok.matches(&argv(&[&full, "/opt/jobs/run.sh"]), false));
            rule(&format!("{full} /opt/jobs/run.sh **"));
            rule(&format!("{full} /opt/jobs/run.sh * --flag"));
            for bad in [
                full.clone(),
                format!("{full} -c id"),
                format!("{full} -e id"),
                format!("{full} -"),
                format!("{full} *"),
                format!("{full} **"),
                format!("{full} run.sh"),
                format!("{full} ./run.sh"),
                format!("{full} \"-c\" id"),
                format!("{full} -c **"),
                format!("{full} '' x"),
            ] {
                let e = refused(&bad);
                assert!(e.contains("never allows"), "{bad}: {e}");
            }
        }
    }
}

#[test]
fn an_interpreter_rule_never_takes_stdin() {
    for name in interpreter_names() {
        let e = Rule::compile(&RuleSpec {
            allow: format!("{name} /opt/jobs/run.sh"),
            kind: None,
            stdin: true,
        })
        .unwrap_err();
        assert!(e.contains("never allows"), "{name}: {e}");
    }
}

#[test]
fn an_interpreter_request_must_name_a_script_and_carry_no_stdin() {
    for name in interpreter_names() {
        for full in [name.clone(), format!("/bin/{name}")] {
            for bad in [
                argv(&[&full]),
                argv(&[&full, "-c", "id"]),
                argv(&[&full, "-e", "id"]),
                argv(&[&full, "-"]),
                argv(&[&full, "--version"]),
                argv(&[&full, ""]),
                argv(&[&full, "-c"]),
            ] {
                assert!(forbidden::check_request(&bad, false).is_err(), "{bad:?}");
            }
            let ok = argv(&[&full, "/opt/jobs/run.sh", "-c", "x"]);
            assert!(forbidden::check_request(&ok, false).is_ok(), "{ok:?}");
            assert!(
                forbidden::check_request(&ok, true).is_err(),
                "stdin could be the program: {ok:?}"
            );
        }
    }
}

#[test]
fn the_shell_with_c_example_has_a_reason_that_says_so() {
    let reason = forbidden::check_request(&argv(&["/bin/sh", "-c", "id"]), false).unwrap_err();
    assert!(reason.contains("shell or interpreter"), "{reason}");
    assert!(reason.contains("-c"), "{reason}");
}

// ── The hard-coded refusals: forms of other programs ─────────────────────────

#[test]
fn find_with_an_action_that_runs_or_writes_is_refused() {
    for action in FIND_ACTIONS {
        let e = refused(&format!("find /srv {action} x"));
        assert!(e.contains("find"), "{action}: {e}");
        let e = refused(&format!("/usr/bin/find {action}"));
        assert!(e.contains("find"), "{action}: {e}");
        for request in [
            argv(&["find", "/srv", action, "id"]),
            argv(&["/usr/bin/find", action]),
            argv(&["find", "/srv", "-name", "x", action, ";"]),
        ] {
            assert!(
                forbidden::check_request(&request, false).is_err(),
                "{request:?}"
            );
        }
        // A rule with a wildcard compiles, and the request is what is refused.
        rule("find /srv **");
        let t = target(&["find /srv **"], &[]);
        assert!(matches!(
            match_rule(&t, &argv(&["find", "/srv", action]), false),
            Err(Refusal::Forbidden(_))
        ));
    }
    rule("find /srv -name * -type f");
    assert!(forbidden::check_request(&argv(&["find", "/srv", "-name", "-exec"]), false).is_err());
    assert!(forbidden::check_request(&argv(&["find", "/srv", "-name", "a"]), false).is_ok());
    // `-executable` and `-okay` are not the actions.
    assert!(forbidden::check_request(&argv(&["find", "-executable"]), false).is_ok());
}

#[test]
fn container_runtimes_with_exec_attach_debug_or_cp_are_refused() {
    for runtime in CONTAINER_RUNTIMES {
        for verb in CONTAINER_VERBS {
            let e = refused(&format!("{runtime} {verb} web sh"));
            assert!(e.contains("container"), "{runtime} {verb}: {e}");
            refused(&format!("/usr/bin/{runtime} -n x {verb}"));
            refused(&format!("{runtime} compose {verb} web"));
            for request in [
                argv(&[runtime, verb, "web", "sh"]),
                argv(&[&format!("/usr/local/bin/{runtime}"), "compose", verb]),
                argv(&[runtime, "-H", "x", verb]),
            ] {
                assert!(
                    forbidden::check_request(&request, false).is_err(),
                    "{request:?}"
                );
            }
            let t = target(&[&format!("{runtime} **")], &[]);
            assert!(matches!(
                match_rule(&t, &argv(&[runtime, verb]), false),
                Err(Refusal::Forbidden(_))
            ));
        }
        rule(&format!("{runtime} ps -a"));
        rule(&format!("{runtime} logs *"));
        assert!(forbidden::check_request(&argv(&[runtime, "ps"]), false).is_ok());
    }
}

#[test]
fn git_options_that_run_a_program_are_refused() {
    for bad in [
        "git -c core.pager=sh log",
        "git log -c",
        "git --config-env=a=B log",
        "git --exec-path=/tmp log",
        "git --exec-path log",
        "git fetch --upload-pack=/tmp/x origin",
        "git fetch --upload-pack /tmp/x origin",
        "git push --receive-pack=/tmp/x origin",
        "/usr/bin/git -c x=y status",
        "git clone -u /tmp/x a b",
        "git fetch -u/tmp/x o",
        "git pull -u x",
        "git ls-remote -u x o",
    ] {
        let e = refused(bad);
        assert!(e.contains("git"), "{bad}: {e}");
        let words: Vec<String> = bad.split(' ').map(String::from).collect();
        assert!(forbidden::check_request(&words, false).is_err(), "{bad}");
    }
    // Abbreviations git would accept.
    for abbrev in [
        "--upload-p=x",
        "--upload",
        "--receive-p",
        "--rec",
        "--exec",
        "--config-e=a",
    ] {
        assert!(
            forbidden::check_request(&argv(&["git", "fetch", abbrev]), false).is_err(),
            "{abbrev}"
        );
    }
    // The wildcard cannot fill them in.
    let t = target(&["git **"], &[]);
    for request in [
        argv(&["git", "-c", "core.pager=sh", "log"]),
        argv(&["git", "fetch", "--upload-pack=x"]),
    ] {
        assert!(matches!(
            match_rule(&t, &request, false),
            Err(Refusal::Forbidden(_))
        ));
    }
    // Ordinary git is fine, `push -u` and a `-u` the pull-like commands do
    // not have included.
    for ok in [
        argv(&["git", "status"]),
        argv(&["git", "log", "--oneline", "-n", "5"]),
        argv(&["git", "push", "-u", "origin", "main"]),
        argv(&["git", "diff", "--cached", "--color"]),
    ] {
        assert!(forbidden::check_request(&ok, false).is_ok(), "{ok:?}");
    }
}

#[test]
fn ordinary_commands_pass_the_hard_coded_checks() {
    for ok in [
        argv(&["ls", "-l", "/srv"]),
        argv(&["docker", "ps", "-a"]),
        argv(&["terraform", "plan"]),
        argv(&["/opt/tools/backup", "--now"]),
        argv(&["bash", "/opt/jobs/run.sh"]),
        argv(&["python3.12", "/opt/jobs/run.py", "-c", "x"]),
    ] {
        assert!(forbidden::check_request(&ok, false).is_ok(), "{ok:?}");
    }
}

#[test]
fn a_refusal_never_holds_any_of_the_request() {
    let secret = "s3cr3t-token-value";
    let t = target(&["ls **"], &["/opt/x"]);
    let refusals = [
        match_rule(&t, &argv(&["sh", "-c", secret]), false).unwrap_err(),
        match_rule(&t, &argv(&["ls", &format!("/opt/x/{secret}")]), false).unwrap_err(),
        match_rule(&t, &argv(&["cat", secret]), false).unwrap_err(),
    ];
    for r in refusals {
        let e = r.into_error(&t);
        let text = format!("{e} {e:?}");
        assert!(!text.contains(secret), "{text}");
    }
}

// ── Protected paths ───────────────────────────────────────────────────────────

fn protected(patterns: &[&str]) -> Vec<PathPattern> {
    paths::parse_all(&patterns.iter().map(|p| p.to_string()).collect::<Vec<_>>()).unwrap()
}

/// Does a command with these arguments name a protected path?
fn hits(patterns: &[&str], args: &[&str]) -> bool {
    let mut v = vec!["cat".to_string()];
    v.extend(args.iter().map(|a| a.to_string()));
    paths::names_protected_path(&protected(patterns), &v)
}

#[test]
fn patterns_are_checked() {
    for ok in [
        "/opt/x",
        "/opt/stacks/*/.env",
        "/srv/**/secrets/**",
        "/**/secrets",
        "/a/b/",
        "//a//b",
        "/opt/a b/c",
        "/opt/a?",
    ] {
        PathPattern::parse(ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
    }
    for (bad, why) in [
        ("", "empty"),
        ("opt/x", "absolute"),
        ("./x", "absolute"),
        ("/opt/./x", "'.'"),
        ("/opt/../x", "'..'"),
        ("/opt/x/..", "'..'"),
        ("/opt/*.env", "components of their own"),
        ("/opt/a*", "components of their own"),
        ("/opt/***", "components of their own"),
        ("/", "whole file system"),
        ("/**", "whole file system"),
        ("/**/**", "whole file system"),
        ("/opt/\0", "control"),
        ("/opt/\n", "control"),
    ] {
        let e = PathPattern::parse(bad).unwrap_err();
        assert!(e.contains(why), "{bad:?}: {e}");
    }
    assert!(PathPattern::parse(&format!("/{}", "a".repeat(MAX_PATTERN_BYTES - 1))).is_ok());
    assert!(PathPattern::parse(&format!("/{}", "a".repeat(MAX_PATTERN_BYTES))).is_err());
}

#[test]
fn the_list_of_patterns_is_limited_and_the_error_names_the_entry() {
    let many: Vec<String> = (0..=MAX_PATTERNS).map(|i| format!("/p{i}")).collect();
    assert!(paths::parse_all(&many[..MAX_PATTERNS]).is_ok());
    assert!(paths::parse_all(&many).is_err());
    let e = paths::parse_all(&["/ok".to_string(), "bad".to_string()]).unwrap_err();
    assert!(e.starts_with("protected_paths[1]: "), "{e}");
}

#[test]
fn a_pattern_keeps_the_text_it_was_written_as() {
    assert_eq!(
        PathPattern::parse("/srv/**/secrets/**").unwrap().as_str(),
        "/srv/**/secrets/**"
    );
}

#[test]
fn a_protected_path_is_refused_as_an_argument_in_every_form() {
    let p = ["/opt/stacks/*/.env"];
    for arg in [
        "/opt/stacks/a/.env",
        "--file=/opt/stacks/a/.env",
        "-f/opt/stacks/a/.env",
        "--env-file=/opt/stacks/a/.env",
        "if=/opt/stacks/a/.env",
        "host:/opt/stacks/a/.env",
        "a,b=/opt/stacks/a/.env",
        "x=y:z,/opt/stacks/a/.env",
        "/opt/stacks/a/.env,/tmp/other",
        "/tmp/other,/opt/stacks/a/.env",
        "-v/opt/stacks/a/.env:/x",
        "/opt/stacks/a/../b/.env",
        "//opt///stacks/a/./.env",
        "/opt/stacks/a/b/../.env",
        "/../opt/stacks/a/.env",
        "/opt/stacks/a/.env/",
        "/opt/stacks/.hidden/.env",
    ] {
        assert!(hits(&p, &[arg]), "{arg}");
    }
    // Several arguments: any one is enough.
    assert!(hits(&p, &["-n", "5", "/opt/stacks/a/.env"]));
}

#[test]
fn neighbours_and_other_paths_are_not_protected() {
    let p = ["/opt/stacks/*/.env"];
    for arg in [
        "/opt/stacks/a/.envrc",
        "/opt/stacks/a/.env.example",
        "/opt/stacks/.env",
        "/opt/stacks/a/b/.env",
        "/opt/stack/a/.env",
        "/opt/stacks/a",
        "/opt/stacks",
        "/opt",
        "/",
        "",
        "-la",
        "--format={{.Names}}",
        "status",
        "plan",
        "key=value",
        "/tmp/x",
        "/opt/stacks/a/x/../.envrc",
    ] {
        assert!(!hits(&p, &[arg]), "{arg}");
    }
}

#[test]
fn a_pattern_protects_everything_under_it_and_its_parents_are_free() {
    let p = ["/srv/app/secrets"];
    for arg in [
        "/srv/app/secrets",
        "/srv/app/secrets/",
        "/srv/app/secrets/a",
        "/srv/app/secrets/a/b/c.pem",
        "--key=/srv/app/secrets/k",
    ] {
        assert!(hits(&p, &[arg]), "{arg}");
    }
    for arg in [
        "/srv/app",
        "/srv",
        "/srv/app/secret",
        "/srv/app/secretsx",
        "/srv/application/secrets",
    ] {
        assert!(!hits(&p, &[arg]), "{arg}");
    }
}

#[test]
fn double_star_components_match_any_depth_including_none() {
    let p = ["/srv/**/secrets/**"];
    for arg in [
        "/srv/secrets",
        "/srv/secrets/x",
        "/srv/a/secrets",
        "/srv/a/b/c/secrets/x/y",
        "/srv/a/../secrets/k",
    ] {
        assert!(hits(&p, &[arg]), "{arg}");
    }
    for arg in [
        "/srv",
        "/srv/a/b",
        "/srv/a/secretsx",
        "/other/secrets",
        "/srv/secret",
    ] {
        assert!(!hits(&p, &[arg]), "{arg}");
    }
    let middle = ["/a/**/b/**/c"];
    assert!(hits(&middle, &["/a/b/c"]));
    assert!(hits(&middle, &["/a/x/y/b/z/c/d"]));
    assert!(!hits(&middle, &["/a/c/b"]));
    // Several `**` stay cheap.
    let deep = format!("/**{}", "/**/x".repeat(100));
    let arg = format!("/{}", "x/".repeat(2000));
    assert!(hits(&[deep.as_str()], &[&arg]));
}

#[test]
fn a_star_component_is_one_name_of_any_kind() {
    let p = ["/home/*/.ssh"];
    for arg in ["/home/a/.ssh", "/home/.hidden/.ssh/id", "/home/a/.ssh/"] {
        assert!(hits(&p, &[arg]), "{arg}");
    }
    for arg in ["/home/.ssh", "/home/a/b/.ssh", "/home/a/.ssh2"] {
        assert!(!hits(&p, &[arg]), "{arg}");
    }
}

#[test]
fn a_relative_path_is_placed_against_the_tail_of_a_pattern() {
    let p = ["/opt/stacks/*/.env", "/srv/**/secrets/**"];
    for arg in [
        ".env",
        "./.env",
        "app/.env",
        "stacks/app/.env",
        "./secrets/x",
        "secrets",
        "a/b/secrets/k",
        "a/../.env",
        "--file=.env",
        "-f.env",
        "x:.env",
    ] {
        // `-f.env` has no '/', so it is only the text `-f.env`.
        let expect = arg != "-f.env";
        assert_eq!(hits(&p, &[arg]), expect, "{arg}");
    }
    for arg in [".envrc", "env", "app/.env.bak", "secretsx", "x/y", "a/b/c"] {
        assert!(!hits(&p, &[arg]), "{arg}");
    }
}

#[test]
fn a_relative_path_that_climbs_above_its_start_is_refused() {
    let p = ["/opt/x"];
    for arg in [
        "../x",
        "..",
        "../../a/b",
        "a/../../b",
        "--f=../x",
        "x:..",
        "./..",
    ] {
        assert!(hits(&p, &[arg]), "{arg}");
    }
    for arg in ["a/..", "a/../b", "a/b/../c", "a/./b"] {
        assert!(!hits(&p, &[arg]), "{arg}");
    }
}

#[test]
fn a_pattern_ending_in_a_star_refuses_every_one_word_relative_argument() {
    // Documented over-refusal: the tail of the pattern is `*`.
    let p = ["/srv/app/*"];
    assert!(hits(&p, &["status"]));
    assert!(hits(&p, &["/srv/app/a"]));
    assert!(!hits(&p, &["/srv/other/a"]));
}

#[test]
fn no_patterns_means_no_path_check_at_all() {
    assert!(!hits(&[], &["../x", "/etc/shadow", ".env"]));
}

#[test]
fn the_program_is_not_a_path_argument() {
    let p = protected(&["/opt/stacks/*/.env"]);
    assert!(!paths::names_protected_path(
        &p,
        &argv(&["/opt/stacks/a/.env"])
    ));
}

#[test]
fn candidates_that_cannot_be_paths_are_not_looked_at_and_cost_stays_bounded() {
    let p = protected(&["/opt/stacks/*/.env"]);
    // An argument far longer than a path, with a separator in every other
    // byte: it is looked at without a blow-up and finds nothing.
    let long = "=:".repeat(100_000);
    assert!(!paths::names_protected_path(&p, &argv(&["cat", &long])));
    // The path at the end of a long argument is still found.
    let tail = format!("{}=/opt/stacks/a/.env", "a=".repeat(30));
    assert!(paths::names_protected_path(&p, &argv(&["cat", &tail])));
    // Many separators before the path, more than the suffix limit: the pieces
    // between separators are still checked.
    let many = format!("{}/opt/stacks/a/.env", "=".repeat(500));
    assert!(paths::names_protected_path(&p, &argv(&["cat", &many])));
}

// ── match_rule ────────────────────────────────────────────────────────────────

#[test]
fn a_target_without_rules_allows_nothing() {
    let t = target(&[], &[]);
    for request in [argv(&["ls"]), argv(&["true"]), argv(&["terraform", "plan"])] {
        assert_eq!(
            match_rule(&t, &request, false).unwrap_err(),
            Refusal::NoRule
        );
    }
}

#[test]
fn the_first_matching_rule_decides_and_carries_what_the_event_records() {
    let t = target_with(
        &[
            spec("ls -l"),
            RuleSpec {
                allow: "ls **".into(),
                kind: Some(Kind::Read),
                stdin: false,
            },
            spec("ls /srv"),
        ],
        &[],
    );
    let m = match_rule(&t, &argv(&["ls", "-l"]), false).unwrap();
    assert_eq!(
        m,
        RuleMatch {
            index: 0,
            allow: "ls -l".into(),
            kind: Kind::Write,
            program: "ls".into()
        }
    );
    let m = match_rule(&t, &argv(&["ls", "/srv"]), false).unwrap();
    assert_eq!((m.index, m.kind), (1, Kind::Read));
    assert_eq!(
        match_rule(&t, &argv(&["cat", "/srv"]), false).unwrap_err(),
        Refusal::NoRule
    );
}

#[test]
fn the_order_is_hard_coded_then_protected_then_rules() {
    // `sh -c` is forbidden even though a rule would match it and a path in
    // it is protected: the first thing wrong is what is reported.
    let t = target(&["cat **"], &["/opt/x"]);
    assert!(matches!(
        match_rule(&t, &argv(&["sh", "-c", "/opt/x"]), false),
        Err(Refusal::Forbidden(_))
    ));
    // A protected path is refused even though a rule matches.
    assert_eq!(
        match_rule(&t, &argv(&["cat", "/opt/x/y"]), false).unwrap_err(),
        Refusal::Protected
    );
    // And a command no rule allows with a protected path is `Protected`, not
    // `NoRule`: the path is the first thing wrong.
    assert_eq!(
        match_rule(&t, &argv(&["wc", "/opt/x/y"]), false).unwrap_err(),
        Refusal::Protected
    );
    assert!(match_rule(&t, &argv(&["cat", "/opt/y"]), false).is_ok());
}

#[test]
fn protected_paths_apply_to_every_rule_of_the_target() {
    let t = target(&["cat **", "head -n 5 *", "tail *"], &["/srv/secrets"]);
    for request in [
        argv(&["cat", "/srv/secrets/a"]),
        argv(&["head", "-n", "5", "/srv/secrets/a"]),
        argv(&["tail", "--file=/srv/secrets/a"]),
    ] {
        assert_eq!(
            match_rule(&t, &request, false).unwrap_err(),
            Refusal::Protected
        );
    }
}

#[test]
fn an_interpreter_rule_matches_and_stdin_is_refused_for_it() {
    let t = target(&["bash /opt/jobs/run.sh **"], &[]);
    assert!(match_rule(&t, &argv(&["bash", "/opt/jobs/run.sh", "a"]), false).is_ok());
    assert!(matches!(
        match_rule(&t, &argv(&["bash", "/opt/jobs/run.sh", "a"]), true),
        Err(Refusal::Forbidden(_))
    ));
    assert_eq!(
        match_rule(&t, &argv(&["bash", "/opt/jobs/other.sh"]), false).unwrap_err(),
        Refusal::NoRule
    );
}

#[test]
fn a_request_with_stdin_needs_a_rule_that_takes_it() {
    let t = target_with(
        &[
            spec("tee /x"),
            RuleSpec {
                allow: "tee /y".into(),
                kind: None,
                stdin: true,
            },
        ],
        &[],
    );
    assert_eq!(
        match_rule(&t, &argv(&["tee", "/x"]), true).unwrap_err(),
        Refusal::NoRule
    );
    assert!(match_rule(&t, &argv(&["tee", "/y"]), true).is_ok());
    assert!(match_rule(&t, &argv(&["tee", "/x"]), false).is_ok());
}

#[test]
fn refusals_become_the_documented_errors() {
    let t = target(&[], &[]);
    let e = Refusal::Forbidden("a shell with -c").into_error(&t);
    assert!(matches!(
        e,
        FerroError::SshCommandForbidden("a shell with -c")
    ));
    assert!(e.to_string().contains("a shell with -c"));
    assert!(matches!(
        Refusal::Protected.into_error(&t),
        FerroError::SshPathProtected
    ));
    let e = Refusal::NoRule.into_error(&t);
    assert!(e.to_string().contains("rule of SSH target t "), "{e}");
    for (refusal, code) in [
        (Refusal::Forbidden("x"), "ssh_command_forbidden"),
        (Refusal::Protected, "ssh_path_protected"),
        (Refusal::NoRule, "ssh_no_rule"),
    ] {
        let e = refusal.into_error(&t);
        assert_eq!(e.status_code(), axum::http::StatusCode::FORBIDDEN);
        assert_eq!(e.approval_code().or_else(|| e.create_code()), Some(code));
    }
}
