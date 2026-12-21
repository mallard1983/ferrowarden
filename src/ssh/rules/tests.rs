//! The rule engine: the tokenizer, the matcher, the hard-coded refusals, the
//! protected paths and `match_rule` as a whole.

use super::forbidden::{
    self, COMMAND_LANGUAGE_PROGRAMS, CONTAINER_RUNTIMES, CONTAINER_VERBS, EDITOR_PROGRAMS,
    FIND_ACTIONS, GIT_CODE_SUBCOMMANDS, GIT_COMPANIONS, GIT_LONG_OPTIONS, GIT_REPOSITORY_OPTIONS,
    GIT_SUBCOMMAND_OPTIONS, INTERPRETERS, INTERPRETER_PREFIXES, OPTION_RUNNERS, PRIVILEGE_PROGRAMS,
    PROGRAM_ARG_PROGRAMS, RSYNC_LONG_OPTIONS, RUNNER_PREFIXES, RUNNER_PROGRAMS, SCP_SFTP_LETTERS,
    SFTP_BATCH_LETTERS, SHELLS, TAR_LONG_OPTIONS, ZIP_LONG_OPTIONS,
};
use super::lang::{self, Tok, MAX_ALLOW_BYTES, MAX_TOKENS};
use super::paths::{self, PathPattern, MAX_PATTERNS, MAX_PATTERN_BYTES};
use super::*;
use crate::ssh::targets::{Source, TargetSpec};
use crate::tls::Profile;
use russh::keys::{Algorithm, PrivateKey};

/// `match_rule` with only the fixed protected names (the container gate's
/// tests, which give a host too, are in `containers/tests.rs`).
fn match_rule(target: &Target, argv: &[String], has_stdin: bool) -> Result<RuleMatch, Refusal> {
    super::match_rule(target, argv, has_stdin, &ProtectedNames::fixed())
}

fn argv(words: &[&str]) -> Vec<String> {
    words.iter().map(|w| w.to_string()).collect()
}

fn spec(allow: &str) -> RuleSpec {
    RuleSpec {
        allow: allow.into(),
        kind: None,
        stdin: false,
        profile: None,
        reads: None,
        prepare: Vec::new(),
        bind_file: None,
        makes_bind_file: None,
        windows: Vec::new(),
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
        write_paths: Vec::new(),
        profiles: Default::default(),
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
        profile: None,
        reads: None,
        prepare: Vec::new(),
        bind_file: None,
        makes_bind_file: None,
        windows: Vec::new(),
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
        profile: None,
        reads: None,
        prepare: Vec::new(),
        bind_file: None,
        makes_bind_file: None,
        windows: Vec::new(),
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
            "prlimit",
            "chrt",
            "uclampset",
            "choom",
            "numactl",
            "setarch",
            "linux32",
            "linux64",
            "uname26",
            "i386",
            "i486",
            "i586",
            "i686",
            "x86_64",
            "cgexec",
            "cpulimit",
            "sg",
            "newgrp",
            "runcon",
            "aa-exec",
            "capsh",
            "gosu",
            "su-exec",
            "setuidgid",
            "chpst",
            "run0",
            "bwrap",
            "firejail",
            "fakeroot",
            "proot",
            "systemd-nspawn",
            "start-stop-daemon",
            "daemonize",
            "tini",
            "dumb-init",
            "catatonit",
            "dbus-run-session",
            "dbus-launch",
            "systemd-inhibit",
            "systemd-cat",
            "systemd-socket-activate",
            "screen",
            "tmux",
            "dtach",
            "expect",
            "unbuffer",
            "rlwrap",
            "ssh-agent",
            "sshpass",
            "autossh",
            "slogin",
            "proxychains",
            "proxychains4",
            "torsocks",
            "socat",
            "run-parts",
            "run-one",
            "sem",
            "entr",
            "gdbserver",
            "lldb",
            "perf",
            "valgrind",
            "bpftrace",
            "ld.so",
            "at",
            "batch",
            "crontab",
        ]
    );
    assert_eq!(RUNNER_PREFIXES, ["ld-linux", "ld-musl"]);
    let option_runners: &[(&[&str], &[char], &[&str])] = &[
        (&["sort"], &[], &["--compress-program"]),
        (&["split"], &[], &["--filter"]),
        (&["rg"], &[], &["--pre", "--hostname-bin"]),
        (&["fd", "fdfind"], &['x', 'X'], &["--exec", "--exec-batch"]),
        (&["tcpdump"], &['z'], &[]),
        (
            &["nc", "ncat", "netcat"],
            &['e', 'c'],
            &["--exec", "--sh-exec", "--lua-exec"],
        ),
        (
            &[
                "systemctl",
                "loginctl",
                "hostnamectl",
                "timedatectl",
                "localectl",
                "busctl",
                "systemd-analyze",
            ],
            &['H', 'M'],
            &["--host", "--machine"],
        ),
        (
            &["wget"],
            &['e'],
            &["--use-askpass", "--execute", "--config"],
        ),
        (
            &["rpm"],
            &['E', 'D'],
            &[
                "--eval",
                "--define",
                "--predefine",
                "--macros",
                "--rcfile",
                "--load",
                "--specfile",
                "--pipe",
            ],
        ),
        (&["nmap"], &[], &["--script", "--datadir", "--interactive"]),
        (&["ssh-keygen"], &['D', 'w'], &[]),
        (&["ssh-add"], &['s', 'S'], &[]),
    ];
    assert_eq!(OPTION_RUNNERS, option_runners);
    assert_eq!(PROGRAM_ARG_PROGRAMS, ["awk", "gawk", "mawk", "nawk", "sed"]);
    assert_eq!(
        EDITOR_PROGRAMS,
        [
            "vi",
            "vim",
            "nvim",
            "view",
            "ex",
            "ed",
            "emacs",
            "less",
            "more",
            "man",
            "rvim",
            "rview",
            "vimdiff",
            "gvim",
            "vim.tiny",
            "vim.basic",
            "vim.nox",
            "nano",
            "pico",
            "joe",
            "jed",
            "mg",
            "micro",
            "most",
            "pg"
        ]
    );
    assert_eq!(
        COMMAND_LANGUAGE_PROGRAMS,
        [
            "psql",
            "mysql",
            "mariadb",
            "mysqlsh",
            "sqlite3",
            "sqlite",
            "mongo",
            "mongosh",
            "dc",
            "bc",
            "gnuplot",
            "octave",
            "octave-cli",
            "jshell",
            "ghc",
            "ghci",
            "runghc",
            "runhaskell",
            "ipython",
            "ipython3",
            "m4",
            "ftp",
            "pftp",
            "tnftp",
            "lftp",
            "ncftp",
            "smbclient",
            "telnet",
            "mail",
            "mailx",
            "s-nail",
            "make",
            "gmake",
            "bmake",
            "rpmbuild",
            "rpmspec"
        ]
    );
    let of_git: &[(&str, &[char], &[&str])] = &[
        ("clone", &['u'], &["--template"]),
        ("init", &[], &["--template"]),
        ("init-db", &[], &["--template"]),
        ("fetch", &['u'], &[]),
        ("pull", &['u'], &[]),
        ("ls-remote", &['u'], &[]),
        ("grep", &['O'], &[]),
        ("rebase", &['x'], &[]),
        ("difftool", &['x', 't'], &["--extcmd", "--tool"]),
        ("mergetool", &['x', 't'], &["--extcmd", "--tool"]),
        ("daemon", &[], &["--access-hook"]),
        ("svn", &[], &["--authors-prog"]),
    ];
    assert_eq!(GIT_SUBCOMMAND_OPTIONS, of_git);
    assert_eq!(
        GIT_CODE_SUBCOMMANDS,
        [
            "filter-branch",
            "filter-repo",
            "config",
            "send-email",
            "remote-ext",
            "merge-index",
            "instaweb",
            "web--browse",
            "bisect--helper",
            "submodule--helper",
        ]
    );
    assert_eq!(
        GIT_COMPANIONS,
        [
            ("bisect", "run"),
            ("bisect", "visualize"),
            ("bisect", "view"),
            ("submodule", "foreach"),
        ]
    );
    assert_eq!(
        GIT_REPOSITORY_OPTIONS,
        ["-C", "--git-dir", "--work-tree", "--bare"]
    );
    assert_eq!(
        TAR_LONG_OPTIONS,
        [
            "--to-command",
            "--checkpoint-action",
            "--use-compress-program",
            "--info-script",
            "--new-volume-script",
            "--rsh-command"
        ]
    );
    assert_eq!(RSYNC_LONG_OPTIONS, ["--rsh", "--rsync-path"]);
    assert_eq!(SCP_SFTP_LETTERS, ['S', 'o', 'F', 'D']);
    assert_eq!(SFTP_BATCH_LETTERS, ['b']);
    assert_eq!(ZIP_LONG_OPTIONS, ["--unzip-command"]);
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
            "powershell",
            "julia",
            "irb"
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
    assert_eq!(
        CONTAINER_VERBS,
        ["exec", "attach", "debug", "cp", "unshare", "runlabel"]
    );
    assert_eq!(
        GIT_LONG_OPTIONS,
        [
            "--config-env",
            "--exec-path",
            "--upload-pack",
            "--receive-pack",
            "--exec",
            "--open-files-in-pager"
        ]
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
fn awk_and_sed_are_refused_outright() {
    for p in PROGRAM_ARG_PROGRAMS {
        assert_refused_everywhere(p, &[]);
        // There is no script-file form to allow.
        assert_refused_everywhere(p, &["/opt/x.awk"]);
        assert_refused_everywhere(p, &["-f", "/opt/x.awk"]);
    }
}

#[test]
fn editors_and_pagers_are_refused_as_programs() {
    for p in EDITOR_PROGRAMS {
        assert_refused_everywhere(p, &[]);
        assert_refused_everywhere(p, &["/etc/hosts"]);
    }
}

#[test]
fn programs_whose_commands_run_a_shell_are_refused_outright() {
    for p in COMMAND_LANGUAGE_PROGRAMS {
        assert_refused_everywhere(p, &[]);
        assert_refused_everywhere(p, &["/srv/db"]);
        assert_refused_everywhere(p, &["-c", "select 1"]);
        let reason = forbidden::check_request(&argv(&[p, "x"]), false).unwrap_err();
        assert!(reason.contains("shell command"), "{reason}");
    }
}

#[test]
fn programs_that_run_a_command_later_are_refused() {
    for p in ["at", "batch", "crontab"] {
        assert_refused_everywhere(p, &[]);
        assert_refused_everywhere(p, &["-l"]);
        assert_refused_everywhere(p, &["/srv/jobs"]);
    }
}

#[test]
fn wget_rpm_nmap_and_the_ssh_key_tools_with_an_option_that_runs_code_are_refused() {
    for bad in [
        "wget --use-askpass=/tmp/x https://h/",
        "wget --use-a=/tmp/x https://h/",
        "wget -e use_askpass=/tmp/x https://h/",
        "wget -qe use_askpass=/tmp/x https://h/",
        "wget --execute=use_askpass=/tmp/x https://h/",
        "wget --config=/tmp/rc https://h/",
        "rpm --eval x",
        "rpm -E x",
        "rpm -qa --define=x_y",
        "rpm -D x -qa",
        "rpm --predefine=x -qa",
        "rpm --macros=/tmp/m -qa",
        "rpm --rcfile=/tmp/r -qa",
        "rpm --load=/tmp/m -qa",
        "rpm -q --specfile /tmp/x.spec",
        "rpm -qa --pipe=sh",
        "nmap --script=/tmp/x.nse h",
        "nmap --datadir=/tmp h",
        "nmap --interactive",
        "ssh-keygen -D /tmp/p.so",
        "ssh-keygen -w /tmp/p.so -t ecdsa-sk",
        "ssh-add -s /tmp/p.so",
        "ssh-add -S /tmp/p.so",
    ] {
        assert_words_refused(bad);
    }
    for ok in [
        "wget -q https://h/",
        "wget --content-disposition https://h/",
        "rpm -qa",
        "rpm -qi bash",
        "nmap -sT h",
        "ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub",
        "ssh-add -l",
    ] {
        assert_words_allowed(ok);
    }
}

#[test]
fn sftp_with_a_batch_file_or_stdin_is_refused() {
    for bad in ["sftp -b /tmp/cmds h", "sftp -b - h", "sftp -qb /tmp/cmds h"] {
        assert_words_refused(bad);
    }
    // Stdin is read as its commands, for a rule and for a request.
    let mut with_stdin = spec("sftp h");
    with_stdin.stdin = true;
    assert!(Rule::compile(&with_stdin)
        .expect_err("sftp with stdin")
        .contains("never allows"));
    assert!(forbidden::check_request(&argv(&["sftp", "h"]), true).is_err());
    assert_words_allowed("sftp h:/srv/a /tmp/a");
}

#[test]
fn julia_and_irb_run_only_a_script_path() {
    for p in ["julia", "irb"] {
        rule(&format!("{p} /opt/x"));
        assert!(refused(&format!("{p} -e x")).contains("never allows"));
        assert!(forbidden::check_request(&argv(&[p, "-e", "x"]), false).is_err());
        assert!(forbidden::check_request(&argv(&[p, "/opt/x"]), false).is_ok());
    }
}

/// Both layers: the rule with these literals is refused when saved, and the
/// same words as a request are refused too.
fn assert_words_refused(line: &str) {
    let e = refused(line);
    assert!(e.contains("never allows"), "{line}: {e}");
    let words: Vec<String> = line.split(' ').map(String::from).collect();
    assert!(forbidden::check_request(&words, false).is_err(), "{line}");
}

fn assert_words_allowed(line: &str) {
    rule(line);
    let words: Vec<String> = line.split(' ').map(String::from).collect();
    assert!(forbidden::check_request(&words, false).is_ok(), "{line}");
}

#[test]
fn git_subcommands_and_options_that_run_code_are_refused() {
    for bad in [
        "git rebase -x id main",
        "git rebase -xid main",
        "git rebase --exec id main",
        "git rebase --ex=id main",
        "git bisect run ./t.sh",
        "git submodule foreach id",
        "git filter-branch --tree-filter x",
        "git filter-repo --path x",
        "git config core.pager sh",
        "git config --global alias.x !id",
        "git -cfoo=bar log",
        "git log -cc",
        "git difftool -x id",
        "git difftool --extcmd=id",
        "git mergetool --tool=x",
        "git mergetool --tool x",
        "git difftool -t x",
        "git mergetool -tx",
        "/usr/bin/git rebase -x id",
        // Bundled with another short option, the value glued on.
        "git rebase -ixid main",
        "git rebase -ix id main",
        "git difftool -yxid",
        "git mergetool -yt x",
        "git clone -qu /tmp/x src dst",
        "git grep -Oid x",
        "git grep -nOid x",
        "git grep -O x",
        "git grep --open-files-in-pager=id x",
        "git grep --open=id x",
        "git push --exec=/tmp/x origin",
        "git push --exe /tmp/x origin",
        "git ls-remote --exec=/tmp/x origin",
        "git archive --remote=host:repo --exec=/tmp/x HEAD",
        "git fetch-pack --exec=/tmp/x host:repo",
        "git send-pack --exec=/tmp/x host:repo",
        "git send-email --sendmail-cmd=id x.patch",
        "git send-email -sendmail-cmd=id x.patch",
        "git send-email --smtp-server=/tmp/x x.patch",
        "git init --template=/tmp/x",
        "git init --templ /tmp/x dir",
        "git clone --template=/tmp/x src dst",
        "git remote-ext origin /tmp/x",
        "git merge-index /tmp/x -a",
        "git instaweb --httpd=/tmp/x",
        "git web--browse --browser=x /srv/a.html",
        "git daemon --access-hook=/tmp/x",
        "git svn fetch --authors-prog=/tmp/x",
        "git bisect visualize tig",
        "git bisect view gitk",
        "git submodule--helper foreach id",
        "git bisect--helper run id",
    ] {
        assert_words_refused(bad);
    }
    for ok in [
        "git rebase main",
        "git rebase -i main",
        "git log --author=bob",
        "git grep -n -i needle",
        "git diff -O/srv/order",
        "git commit --template=/srv/message",
        "git push origin main",
        "git archive -o /srv/a.tar HEAD",
        "git -C /srv/site pull --ff-only",
        "git --git-dir=/srv/site/.git log",
        "git bisect start",
        "git bisect good",
        "git submodule update",
        "git difftool main",
        "git log --oneline",
        "git diff --stat",
        "git status --porcelain",
    ] {
        assert_words_allowed(ok);
    }
    // A wildcard cannot fill them in.
    let t = target(&["git **"], &[]);
    for request in [
        argv(&["git", "rebase", "-x", "id"]),
        argv(&["git", "config", "core.pager", "sh"]),
        argv(&["git", "bisect", "run", "x"]),
        argv(&["git", "rebase", "-ixid", "main"]),
    ] {
        assert!(matches!(
            match_rule(&t, &request, false),
            Err(Refusal::Forbidden(_))
        ));
    }
}

/// Which repository git works on is in the rule or it is not the agent's to
/// say: its configuration and hooks name programs.
#[test]
fn a_wildcard_does_not_choose_the_repository_of_git() {
    let ok = |rules: &[&str], words: &str| {
        let words: Vec<String> = words.split(' ').map(String::from).collect();
        match match_rule(&target(rules, &[]), &words, false) {
            Ok(_) => true,
            Err(Refusal::Forbidden(why)) => {
                assert!(why.contains("repository"), "{words:?}: {why}");
                false
            }
            Err(other) => panic!("{words:?}: {other:?}"),
        }
    };
    for rule in ["git **", "/usr/bin/git **", "git --no-pager **"] {
        let head = rule.trim_end_matches("**");
        for tail in [
            "-C /tmp/x status",
            "--git-dir=/tmp/x status",
            "--git-dir /tmp/x status",
            "--work-tree=/tmp/x status",
            "--bare status",
            "--no-pager -C /tmp/x status",
        ] {
            assert!(!ok(&[rule], &format!("{head}{tail}")), "{rule}: {tail}");
        }
        assert!(ok(&[rule], &format!("{head}status -s")), "{rule}");
    }
    assert!(!ok(&["git * * status"], "git -C /tmp/x status"));
    // A `*` that is an option with a value takes the word after it.
    assert!(!ok(
        &["git * status **"],
        "git --namespace status -C /tmp/x status"
    ));
    assert!(ok(&["git * status **"], "git --no-pager status -s"));
    // So does `--shallow-file`, given by a `*` or written out.
    assert!(!ok(
        &["git * status **"],
        "git --shallow-file status -C /tmp/x status"
    ));
    assert!(!ok(
        &["git --shallow-file status **"],
        "git --shallow-file status -C /tmp/x status"
    ));
    assert!(!ok(&["git -C /srv/a **"], "git -C /srv/a -C /tmp/x status"));
    // Written out it is the operator's, also next to a rule that does not
    // take it, and whichever comes first.
    assert!(ok(&["git -C /srv/a **"], "git -C /srv/a log -p"));
    assert!(ok(&["git -C /srv/a status"], "git -C /srv/a status"));
    assert!(ok(&["git -C * status"], "git -C /srv/a status"));
    assert!(ok(
        &["git **", "git -C /srv/a status"],
        "git -C /srv/a status"
    ));
    // After a subcommand the rule writes out these are its own options.
    assert!(ok(&["git log **"], "git log -C"));
    assert!(ok(&["git -C /srv/a log **"], "git -C /srv/a log -C"));
    assert!(ok(&["git rev-parse *"], "git rev-parse --git-dir"));
    // Another program's `-C` is nothing to this.
    assert!(ok(&["tar **"], "tar -C /srv/a"));
}

#[test]
fn options_of_other_programs_that_run_one_are_refused() {
    for bad in [
        "sort --compress-program=id a",
        "sort --comp id a",
        "split --filter=id a",
        "rg --pre id x",
        "rg --pre=id x",
        "rg --hostname-bin=id x",
        "fd -x id",
        "fd -Hx id",
        "fdfind . -X id",
        "fd --exec id",
        "fd --exec-batch id",
        "tcpdump -i eth0 -z id",
        "systemctl status --host=evil",
        "systemctl --ho evil status",
        "systemctl -lHevil status",
        "loginctl -M box list-sessions",
        "systemd-analyze -H evil blame",
        "ncat -e /bin/id host 1",
        "ncat --sh-exec id host 1",
        "nc -lc id",
        "ip netns exec a id",
        "ip net e a id",
        "ip -all netns exec id",
        "ip vrf exec a id",
        "ip v ex a id",
        "ip -batch /tmp/x",
        "ip -b -",
        "ip --ba /tmp/x",
        "/usr/sbin/ip netns exec a id",
        "/lib64/ld-linux-x86-64.so.2 /usr/bin/id",
        "/lib/ld-musl-x86_64.so.1 /usr/bin/id",
    ] {
        assert_words_refused(bad);
    }
    for ok in [
        "sort -u -k 2 a",
        "split -l 10 a",
        "rg -n --pretty x",
        "rg --pre-glob=*.gz x",
        "fd -H name /srv",
        "tcpdump -c 1 -i eth0",
        "systemctl status --no-pager -- sshd",
        "systemctl status --lines=5 sshd",
        "nc -z -w 1 host 22",
        "ip netns list",
        "ip -br addr",
        "ip vrf show",
    ] {
        assert_words_allowed(ok);
    }
}

#[test]
fn tar_options_that_run_a_program_are_refused() {
    for bad in [
        "tar xf a.tar --to-command=id",
        "tar xf a.tar --to-comm=id",
        "tar cf a.tar x --checkpoint-action=exec=id",
        "tar cf a.tar x --checkpoint-a=exec=id",
        "tar cf a.tar x --use-compress-program=id",
        "tar cf a.tar x --use-c=id",
        "tar cf a.tar x --info-script=id",
        "tar cf a.tar x --new-volume-script=id",
        "tar cf a.tar x --rsh-command=id",
        "tar -I prog -cf a.tar x",
        "tar -Iprog -cf a.tar x",
        "tar -cIf prog a.tar x",
        "tar -F prog -cf a.tar x",
        "tar -xvF prog",
        "tar cIf prog out dir",
        "tar cFf prog out dir",
    ] {
        assert_words_refused(bad);
    }
    for ok in [
        "tar xf a.tar",
        "tar -xzf a.tar -C /srv",
        "tar tf a.tar",
        "tar cf a.tar dir",
    ] {
        assert_words_allowed(ok);
    }
}

#[test]
fn rsync_scp_sftp_and_zip_options_that_run_a_program_are_refused() {
    for bad in [
        "rsync --rsh=ssh a b",
        "rsync --rsh ssh a b",
        "rsync --rs=x a b",
        "rsync --rsync-path=x a b",
        "rsync --rsync-p=x a b",
        "rsync -e ssh a b",
        "rsync -essh a b",
        "rsync -ave ssh a b",
        "scp -S prog a b",
        "scp -o ProxyCommand=id a b",
        "scp -oProxyCommand=id a b",
        "scp -F cfg a b",
        "scp -rS prog a b",
        "sftp -S prog h",
        "sftp -o x=y h",
        "sftp -F c h",
        "sftp -D x h",
        "zip -TT id a.zip x",
        "zip -T -TT id a.zip x",
        "zip -TTid a.zip x",
        "zip --unzip-command=id a.zip x",
        "zip --unzip-c=id a.zip x",
    ] {
        assert_words_refused(bad);
    }
    for ok in [
        "rsync -av a b",
        "rsync --delete a b",
        "scp -r a h:b",
        "scp -P 22 a h:b",
        "sftp -P 22 h",
        "zip -r a.zip x",
        "zip -T a.zip",
    ] {
        assert_words_allowed(ok);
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
            profile: None,
            reads: None,
            prepare: Vec::new(),
            bind_file: None,
            makes_bind_file: None,
            windows: Vec::new(),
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
fn container_runtimes_with_exec_attach_debug_cp_unshare_or_runlabel_are_refused() {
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
            let got = match_rule(&t, &argv(&[runtime, verb]), false);
            // The container gate comes first, and refuses Podman's
            // `unshare` and `runlabel` itself.
            if *runtime == "podman" && ["unshare", "runlabel"].contains(verb) {
                assert!(matches!(got, Err(Refusal::ProtectedContainer)));
            } else {
                assert!(matches!(got, Err(Refusal::Forbidden(_))));
            }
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
fn a_protected_path_curl_would_read_is_refused() {
    let p = ["/opt/stacks/*/.env"];
    for arg in [
        "@/opt/stacks/a/.env",
        "-d@/opt/stacks/a/.env",
        "--data=@/opt/stacks/a/.env",
        "name@/opt/stacks/a/.env",
        "a/b@/opt/stacks/a/.env",
        "f=@/opt/stacks/a/.env",
        "f=</opt/stacks/a/.env",
        "f=@/opt/stacks/a/.env;type=text/plain",
        r#"f=@"/opt/stacks/a;b/.env";type=text/plain"#,
        r#"f=@"/opt/stacks/a\";b/.env";type=text/plain"#,
        r#"f=@"/opt/stacks/a\\b/.env""#,
        "f=@\"/opt/stacks/a/.env\"",
        "f=@\"/opt/stacks/a/.env\";filename=x",
        "f=@/tmp/x,/opt/stacks/a/.env;type=text/plain",
        "f=@/tmp/x,\"/opt/stacks/a/.env\"",
        "@.env",
        "-d@.env",
        "-Ff=<.env;type=text/plain",
        "@../x",
        "@~/x",
    ] {
        assert!(hits(&p, &[arg]), "{arg}");
    }
    for arg in [
        "@-",
        "@/tmp/body.json",
        "f=@/opt/stacks/a/.envrc;type=text/plain",
        "user@1000.service",
        "git@example.com:a/b.git",
        "HEAD@{1}",
        "/srv/a@b/x",
        // A backslash in quotes that is no escape `curl` knows (jq's `\(...)`).
        r#""\(.name) x""#,
    ] {
        assert!(!hits(&p, &[arg]), "{arg}");
    }
    // A name `curl` reads with an escape in it is refused, whatever it names.
    assert!(hits(&["/srv/a\\b/key"], &[r#"f=@"/srv/a\\b/key""#]));
    assert!(hits(&p, &[r#"f=@"/tmp/report\"2026.txt""#]));
    // A path that holds an `@` is read whole too.
    assert!(hits(&["/srv/a@b/key"], &["/srv/a@b/key"]));
    assert!(hits(&["/srv/a@b/key"], &["@/srv/a@b/key"]));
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
fn an_argument_past_the_limits_is_refused_not_skipped() {
    let p = protected(&["/opt/stacks/*/.env"]);
    // A protected path padded past the length of any path.
    let padded = format!("/opt/stacks/a/{}.env", "./".repeat(3000));
    assert!(padded.len() > 4096);
    assert!(paths::names_protected_path(&p, &argv(&["cat", &padded])));
    let option = format!("--file={padded}");
    assert!(paths::names_protected_path(&p, &argv(&["cat", &option])));
    // Any long argument is refused when the target has patterns, even one
    // that names nothing.
    let long = "x".repeat(5000);
    assert!(paths::names_protected_path(&p, &argv(&["cat", &long])));
    // More than 64 separators, with the path stuck after them all.
    let many = format!("{}/opt/stacks/a/.env", "=".repeat(65));
    assert!(paths::names_protected_path(&p, &argv(&["cat", &many])));
    let many_but_clean = "a,".repeat(65);
    assert!(paths::names_protected_path(
        &p,
        &argv(&["cat", &many_but_clean])
    ));
    // At the limits it is looked at as before.
    let at_limit = "a,".repeat(32);
    assert!(!paths::names_protected_path(&p, &argv(&["cat", &at_limit])));
    let ok_len = "x".repeat(4096);
    assert!(!paths::names_protected_path(&p, &argv(&["cat", &ok_len])));
    // No patterns: no check, so no refusal for length.
    assert!(!paths::names_protected_path(&[], &argv(&["cat", &long])));
    // The path at the end of a long argument is still found, and costs stay
    // bounded for an argument that is all separators.
    let tail = format!("{}=/opt/stacks/a/.env", "a=".repeat(30));
    assert!(paths::names_protected_path(&p, &argv(&["cat", &tail])));
    let all_separators = "=:".repeat(100_000);
    assert!(paths::names_protected_path(
        &p,
        &argv(&["cat", &all_separators])
    ));
}

#[test]
fn a_home_relative_path_is_refused_like_a_leading_dotdot() {
    let p = ["/opt/x"];
    for arg in [
        "~/x/.env",
        "~user/.env",
        "~",
        "~x",
        "--f=~/a",
        "host:~/a",
        "./~x",
    ] {
        assert!(hits(&p, &[arg]), "{arg}");
    }
    // Only a first component, and not for an absolute path.
    for arg in ["a/~/b", "/srv/~/b", "x~y"] {
        assert!(!hits(&p, &[arg]), "{arg}");
    }
    assert!(!hits(&[], &["~/x"]));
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
                profile: None,
                reads: Some(vec!["/srv".into()]),
                prepare: Vec::new(),
                bind_file: None,
                makes_bind_file: None,
                windows: Vec::new(),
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
            program: "ls".into(),
            profile: None,
            bind_file: None,
            makes_bind_file: None,
            compose: None,
            root_read: None,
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
                profile: None,
                reads: None,
                prepare: Vec::new(),
                bind_file: None,
                makes_bind_file: None,
                windows: Vec::new(),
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

/// A request whose matching work would pass the budget is refused at once,
/// as naming a protected path (the closed side), without matching: each
/// limit on argv and patterns holds, but their product does not.
#[test]
fn a_request_past_the_matching_budget_is_refused_at_once() {
    let patterns: Vec<String> = (0..16).map(|i| format!("/srv/p{i}/secrets")).collect();
    let refs: Vec<&str> = patterns.iter().map(String::as_str).collect();
    let p = protected(&refs);
    let long = format!("{}{}", "=".repeat(64), "/a".repeat(1900));
    let mut words = vec!["cat".to_string()];
    words.extend(std::iter::repeat_n(long, 63));
    let started = std::time::Instant::now();
    assert!(paths::names_protected_path(&p, &words));
    assert!(
        started.elapsed() < std::time::Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
    // A match deep in a path is still found.
    assert!(paths::names_protected_path(
        &p,
        &argv(&["cat", "/srv/p15/secrets/a/b/c"])
    ));
}

/// Within the budget, a path that leaves every pattern early is given up at
/// once, and a match deep in a long path is still found.
#[test]
fn a_long_path_within_the_budget_is_matched_or_given_up() {
    let p = protected(&["/srv/app/secrets"]);
    let long = format!("/a{}", "/b".repeat(2000));
    assert!(!paths::names_protected_path(&p, &argv(&["cat", &long])));
    let deep = format!("/srv/app/secrets{}", "/b".repeat(2000));
    assert!(paths::names_protected_path(&p, &argv(&["cat", &deep])));
}

/// A rule is policy, recorded in full in change events: it may not hold a
/// placeholder, quoted or not.
#[test]
fn a_rule_may_not_hold_a_placeholder() {
    for allow in [
        "curl -H {{vault:token}} https://x",
        "curl -H '{{vault:token}}' https://x",
        "echo \"{{session:a}}\"",
    ] {
        assert!(refused(allow).contains("a rule may not hold"), "{allow}");
    }
    rule("echo '{' '}'");
}

// ── Profiles ──────────────────────────────────────────────────────────────────

#[test]
fn a_rule_may_name_a_profile_and_the_match_carries_it() {
    let mut spec_with = spec("ls **");
    spec_with.profile = Some("tf-read".into());
    let r = Rule::compile(&spec_with).unwrap();
    assert_eq!(r.profile.as_deref(), Some("tf-read"));
    assert_eq!(r.to_spec().profile.as_deref(), Some("tf-read"));
    assert_eq!(rule("ls **").profile, None);
    assert_eq!(rule("ls **").to_spec().profile, None);

    // `target_with` has no profiles, so build the match on the rule itself:
    // the first match's profile is the rule's.
    let pin = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let t = Target::from_spec(
        &TargetSpec {
            name: "t".into(),
            host: "t.lab".into(),
            port: 22,
            user: "agent".into(),
            key: "t_ssh".into(),
            host_keys: vec![pin.public_key().to_openssh().unwrap()],
            profile: None,
            rules: vec![
                RuleSpec {
                    profile: Some("p".into()),
                    ..spec("ls **")
                },
                spec("cat **"),
            ],
            protected_paths: vec![],
            write_paths: Vec::new(),
            profiles: std::collections::BTreeMap::from([("p".to_string(), Default::default())]),
        },
        Profile::Compatible,
        Source::Api,
        None,
    )
    .unwrap();
    let m = match_rule(&t, &argv(&["ls", "-l"]), false).unwrap();
    assert_eq!((m.index, m.profile.as_deref()), (0, Some("p")));
    let m = match_rule(&t, &argv(&["cat", "x"]), false).unwrap();
    assert_eq!((m.index, m.profile), (1, None));
}

#[test]
fn a_profile_name_that_cannot_be_one_is_refused_and_null_is_rejected() {
    for bad in ["", "a b", "a/b", &"n".repeat(65)] {
        let mut s = spec("ls");
        s.profile = Some(bad.to_string());
        let e = Rule::compile(&s).unwrap_err();
        assert!(e.contains("profile is the name of a profile"), "{bad}: {e}");
    }
    assert!(serde_json::from_str::<RuleSpec>(r#"{"allow":"ls","profile":null}"#).is_err());
    let ok: RuleSpec = serde_json::from_str(r#"{"allow":"ls","profile":"p"}"#).unwrap();
    assert_eq!(ok.profile.as_deref(), Some("p"));
    // Left out, none, and not written out.
    let none: RuleSpec = serde_json::from_str(r#"{"allow":"ls"}"#).unwrap();
    assert_eq!(none.profile, None);
    assert!(serde_json::to_value(&none)
        .unwrap()
        .get("profile")
        .is_none());
}

#[test]
fn a_protected_cwd_is_the_path_or_under_it_and_nothing_else() {
    let patterns = parse_protected(&[
        "/opt/stacks/*/.env".to_string(),
        "/srv/**/secrets".to_string(),
    ])
    .unwrap();
    for cwd in [
        "/opt/stacks/a/.env",
        "/opt/stacks/a/.env/sub",
        "/srv/secrets",
        "/srv/x/y/secrets/z",
    ] {
        assert!(cwd_is_protected(&patterns, cwd), "{cwd}");
    }
    for cwd in [
        "/",
        "/opt",
        "/opt/stacks",
        "/opt/stacks/a",
        "/opt/stacks/a/.envrc",
        "/srv",
        "/srv/secretsx",
    ] {
        assert!(!cwd_is_protected(&patterns, cwd), "{cwd}");
    }
    assert!(!cwd_is_protected(&[], "/anything"));
}

/// The wrapper (`ferrowarden-exec`) reads the same patterns on the host, with
/// a parser of its own in a file that is included here to compare the two: a
/// pattern one accepts and the other refuses, or reads as other components,
/// fails this test.
#[path = "../../exec_wrapper/pattern.rs"]
mod wrapper_pattern;

#[test]
fn the_wrapper_reads_protected_patterns_as_ferrowarden_does() {
    use rand::rngs::StdRng;
    use rand::{RngExt, SeedableRng};
    use wrapper_pattern::Comp;

    let check = |text: &str| {
        let ours = PathPattern::parse(text);
        let theirs = wrapper_pattern::parse(text.as_bytes());
        assert_eq!(ours.is_ok(), theirs.is_some(), "{text:?}");
        if let Some(p) = theirs {
            // The components the wrapper walks are the ones the text names,
            // with empty ones and trailing `**` dropped.
            let mut expect: Vec<&str> = text.split('/').filter(|c| !c.is_empty()).collect();
            while expect.last() == Some(&"**") {
                expect.pop();
            }
            let got: Vec<&str> = p
                .comps()
                .iter()
                .map(|c| match c {
                    Comp::Lit(s) => s.as_str(),
                    Comp::One => "*",
                    Comp::Any => "**",
                })
                .collect();
            assert_eq!(got, expect, "{text:?}");
        }
    };
    for text in [
        "/opt/x",
        "/opt/stacks/*/.env",
        "/srv/**/secrets/**",
        "/**/secrets",
        "/a/b/",
        "//a//b",
        "/opt/a b/c",
        "/opt/a?",
        "",
        "opt/x",
        "./x",
        "/opt/./x",
        "/opt/../x",
        "/opt/x/..",
        "/opt/*.env",
        "/opt/a*",
        "/opt/***",
        "/",
        "/**",
        "/**/**",
        "/opt/\0",
        "/opt/\n",
        "/opt/\u{7f}",
        "/opt/\u{85}",
        "/caf\u{e9}/x",
    ] {
        check(text);
    }
    check(&format!("/{}", "a".repeat(MAX_PATTERN_BYTES - 1)));
    check(&format!("/{}", "a".repeat(MAX_PATTERN_BYTES)));
    assert_eq!(wrapper_pattern::MAX_PATTERN_BYTES, MAX_PATTERN_BYTES);
    // Text built from the characters that matter, at random.
    let alphabet = ["/", "*", ".", "a", "b", " ", "\n", "\0", "\u{e9}", "?"];
    let mut rng = StdRng::seed_from_u64(98);
    for _ in 0..20_000 {
        let len = rng.random_range(0..12);
        let text: String = (0..len)
            .map(|_| alphabet[rng.random_range(0..alphabet.len())])
            .collect();
        check(&text);
    }
}

// ── `reads` and `prepare` (#98 part 2b) ───────────────────────────────────────

fn read_spec(allow: &str, reads: Option<&[&str]>) -> RuleSpec {
    RuleSpec {
        kind: Some(Kind::Read),
        reads: reads.map(|r| r.iter().map(|p| p.to_string()).collect()),
        ..spec(allow)
    }
}

fn with_prepare(allow: &str, lines: &[&str]) -> RuleSpec {
    RuleSpec {
        prepare: lines.iter().map(|l| l.to_string()).collect(),
        ..spec(allow)
    }
}

#[test]
fn only_a_read_rule_may_have_reads() {
    let ok = Rule::compile(&read_spec("ls **", Some(&["/srv/app", "/opt/x/y"]))).unwrap();
    assert_eq!(
        ok.reads.as_deref(),
        Some(&["/srv/app".to_string(), "/opt/x/y".to_string()][..])
    );
    assert_eq!(ok.to_spec().reads, ok.reads);
    // Left out: none, and nothing here asks for a cwd (the target does).
    assert_eq!(Rule::compile(&read_spec("ls", None)).unwrap().reads, None);

    // A write rule, marked or not.
    for kind in [None, Some(Kind::Write)] {
        let e = Rule::compile(&RuleSpec {
            kind,
            reads: Some(vec!["/srv".into()]),
            ..spec("ls")
        })
        .unwrap_err();
        assert_eq!(
            e,
            "reads is for read rules: a write rule's runs are held for approval"
        );
    }
}

#[test]
fn reads_has_one_to_256_valid_paths_and_no_placeholder() {
    let many = |n: usize| -> Vec<String> { (0..n).map(|i| format!("/srv/d{i}")).collect() };
    for n in [1, 256] {
        let mut s = read_spec("ls", None);
        s.reads = Some(many(n));
        assert_eq!(Rule::compile(&s).unwrap().reads.unwrap().len(), n);
    }
    for n in [0, 257] {
        let mut s = read_spec("ls", None);
        s.reads = Some(many(n));
        let e = Rule::compile(&s).unwrap_err();
        assert!(e.contains("reads has 1 to 256 entries"), "{n}: {e}");
    }
    let long = format!("/{}", "a".repeat(super::super::frame::MAX_PROTECTED_LEN));
    for bad in [
        "",
        "srv",
        "./srv",
        "/",
        "//",
        "/srv/",
        "/srv//x",
        "/srv/./x",
        "/srv/..",
        "/srv/../x",
        "/srv/a\0b",
        long.as_str(),
    ] {
        let e = Rule::compile(&read_spec("ls", Some(&["/ok", bad]))).unwrap_err();
        assert!(
            e.starts_with("reads[1] must be an absolute path"),
            "{bad:?}: {e}"
        );
        // The path itself is not in the sentence.
        assert!(bad.len() < 3 || !e.contains(bad), "{bad:?}: {e}");
    }
    let e = Rule::compile(&read_spec("ls", Some(&["/srv/{{vault:x}}"]))).unwrap_err();
    assert!(e.starts_with("reads[0] may not hold `{{`"), "{e}");
    // A path of exactly the longest length is fine.
    let exact = format!(
        "/{}",
        "a".repeat(super::super::frame::MAX_PROTECTED_LEN - 1)
    );
    Rule::compile(&read_spec("ls", Some(&[exact.as_str()]))).unwrap();
}

#[test]
fn every_path_reads_accepts_the_wire_format_accepts() {
    // The same check in both places: what a rule keeps is never refused on
    // the wire for its shape.
    for p in ["/a", "/a/b", "/a.b/..c/d..", "/caf\u{e9}", "/a b/c"] {
        let r = Rule::compile(&read_spec("ls", Some(&[p]))).unwrap();
        crate::ssh::frame::validate_read_path(r.reads.unwrap()[0].as_bytes()).unwrap();
    }
}

#[test]
fn prepare_has_up_to_eight_literal_commands() {
    assert!(rule("ls").prepare.is_empty());
    let ok = Rule::compile(&with_prepare(
        "terraform plan",
        &["terraform init -get=false", "mytool 'gen *'", "\"*\" x"],
    ))
    .unwrap();
    assert_eq!(ok.prepare.len(), 3);
    assert_eq!(ok.prepare[0].line, "terraform init -get=false");
    assert_eq!(ok.prepare[0].argv, ["terraform", "init", "-get=false"]);
    // Quotes are removed; a quoted `*` is a literal, as in `allow`.
    assert_eq!(ok.prepare[1].argv, ["mytool", "gen *"]);
    assert_eq!(ok.prepare[2].argv, ["*", "x"]);
    assert_eq!(
        ok.to_spec().prepare,
        ["terraform init -get=false", "mytool 'gen *'", "\"*\" x"]
    );

    let eight: Vec<&str> = vec!["true"; 8];
    assert_eq!(
        Rule::compile(&with_prepare("ls", &eight))
            .unwrap()
            .prepare
            .len(),
        8
    );
    let nine: Vec<&str> = vec!["true"; 9];
    let e = Rule::compile(&with_prepare("ls", &nine)).unwrap_err();
    assert_eq!(e, "prepare has more than 8 entries");

    // A prepare list is allowed on a write rule too.
    Rule::compile(&with_prepare("ls", &["true"])).unwrap();
}

#[test]
fn a_prepare_command_has_no_wildcard_no_placeholder_and_a_valid_line() {
    for line in ["mytool *", "mytool **", "mytool a * b"] {
        let e = Rule::compile(&with_prepare("ls", &["true", line])).unwrap_err();
        assert!(
            e.starts_with("prepare[1] may not use a wildcard"),
            "{line}: {e}"
        );
    }
    let e = Rule::compile(&with_prepare("ls", &["mytool {{vault:x}}"])).unwrap_err();
    assert!(e.starts_with("prepare[0] may not hold `{{`"), "{e}");
    for line in [
        "",
        "   ",
        "* x",
        "mytool |",
        "mytool; id",
        "mytool 'unterminated",
    ] {
        let e = Rule::compile(&with_prepare("ls", &[line])).unwrap_err();
        assert!(e.starts_with("prepare[0]: "), "{line:?}: {e}");
    }
}

#[test]
fn a_prepare_command_passes_the_fixed_lists_like_allow_does() {
    for line in [
        "bash -c id",
        "sudo ls",
        "python3 -c x",
        "docker exec ferrowarden sh",
        "docker run --volumes-from ferrowarden x",
    ] {
        // The same line as an `allow` is refused with the same reason.
        let as_allow = Rule::compile(&spec(line)).unwrap_err();
        let why = as_allow
            .strip_prefix("this rule would allow a command Ferrowarden never allows: ")
            .unwrap();
        let e = Rule::compile(&with_prepare("ls", &["true", line])).unwrap_err();
        assert_eq!(
            e,
            format!("this rule would run a command Ferrowarden never allows (prepare[1]): {why}"),
            "{line}"
        );
        // A load keeps the rule and gives the sentence second, as for `allow`.
        let (kept, second) = Rule::compile_for_load(&with_prepare("ls", &["true", line])).unwrap();
        assert_eq!(second.as_deref(), Some(e.as_str()));
        assert_eq!(kept.prepare.len(), 2);
    }
    // Other errors still fail a load.
    assert!(Rule::compile_for_load(&with_prepare("ls", &["mytool *"])).is_err());
    assert!(Rule::compile_for_load(&with_prepare("ls", &["true"; 9])).is_err());
    // A prepare stdin never opens a door that `allow` shut: a shell with no
    // `-c` is fine here as it is in an allow without stdin.
    Rule::compile(&with_prepare("ls", &["sh script.sh"])).ok();
    // With `allow` refused too, the allow's sentence comes first.
    let (_, second) = Rule::compile_for_load(&with_prepare("bash -c id", &["sudo ls"])).unwrap();
    assert!(second.unwrap().contains("never allows: "), "allow first");
    let (_, second) = Rule::compile_for_load(&with_prepare("bash -c id", &["sudo ls"])).unwrap();
    assert!(!second.unwrap().contains("(prepare[0])"));
}

#[test]
fn a_prepare_command_may_connect_only_in_the_one_terraform_init_form() {
    let connects = |line: &str| -> bool {
        Rule::compile(&with_prepare("ls", &[line])).unwrap().prepare[0].may_connect
    };
    for yes in [
        "terraform init -get=false -plugin-dir=/opt/providers",
        "terraform init -plugin-dir=/opt/providers -get=false",
        "terraform -chdir=/srv/iac init -get=false -plugin-dir=/p",
        "terraform -chdir=/a -chdir=/b init -get=false -plugin-dir=/p -input=false",
        "terraform init -input=false -no-color -reconfigure -lockfile=readonly -get=false -plugin-dir=/p",
        "terraform init -get=false -plugin-dir=/p -plugin-dir=/q",
    ] {
        assert!(connects(yes), "{yes}");
    }
    for no in [
        "terraform init",
        "terraform init -get=false",
        "terraform init -plugin-dir=/p",
        "terraform init -get=true -plugin-dir=/p",
        "terraform init -get=false -plugin-dir=",
        "terraform init -get=false -plugin-dir=/p -upgrade",
        "terraform init -get=false -plugin-dir=/p -from-module=git::x",
        "terraform init -get=false -plugin-dir=/p -backend-config=x",
        "terraform init -get=false -plugin-dir=/p -backend=false",
        "terraform init -get=false -plugin-dir=/p -migrate-state",
        "terraform init -get=false -plugin-dir=/p extra",
        "terraform init init -get=false -plugin-dir=/p",
        "terraform init -get=false -plugin-dir=/p init",
        "terraform -chdir= init -get=false -plugin-dir=/p",
        "terraform -chdir init -get=false -plugin-dir=/p",
        "terraform init -chdir=/x -get=false -plugin-dir=/p",
        "terraform -get=false -plugin-dir=/p init",
        "terraform plan -get=false -plugin-dir=/p",
        "terraform -chdir=/x",
        "terraform",
        "/usr/bin/terraform init -get=false -plugin-dir=/p",
        "tofu init -get=false -plugin-dir=/p",
        "mytool init -get=false -plugin-dir=/p",
        "terraform  init -GET=false -plugin-dir=/p",
    ] {
        assert!(!connects(no), "{no}");
    }
    // The `allow` of a rule has no say: only `prepare` carries the flag.
    assert!(!rule("terraform init -get=false -plugin-dir=/p")
        .prepare
        .iter()
        .any(|p| p.may_connect));
}

#[test]
fn a_rule_spec_with_reads_and_prepare_round_trips_as_json() {
    let full = RuleSpec {
        kind: Some(Kind::Read),
        reads: Some(vec!["/srv/a".into(), "/srv/b".into()]),
        prepare: vec![
            "terraform init -get=false -plugin-dir=/p".into(),
            "true".into(),
        ],
        ..spec("terraform plan")
    };
    let json = serde_json::to_value(&full).unwrap();
    assert_eq!(
        json,
        serde_json::json!({
            "allow": "terraform plan",
            "kind": "read",
            "reads": ["/srv/a", "/srv/b"],
            "prepare": ["terraform init -get=false -plugin-dir=/p", "true"],
        })
    );
    let back: RuleSpec = serde_json::from_value(json).unwrap();
    assert_eq!(back, full);
    // Through a compiled rule.
    let rule = Rule::compile(&full).unwrap();
    assert_eq!(rule.to_spec(), full);

    // Left out, and empty, they are not written.
    let plain = serde_json::to_value(spec("ls")).unwrap();
    assert_eq!(plain, serde_json::json!({ "allow": "ls" }));
    let none: RuleSpec = serde_json::from_value(serde_json::json!({ "allow": "ls" })).unwrap();
    assert_eq!((none.reads, none.prepare), (None, Vec::new()));
    let empty: RuleSpec =
        serde_json::from_value(serde_json::json!({ "allow": "ls", "prepare": [] })).unwrap();
    assert!(empty.prepare.is_empty());
    // An empty reads is kept (and refused when compiled), not dropped.
    let kept: RuleSpec =
        serde_json::from_value(serde_json::json!({ "allow": "ls", "kind": "read", "reads": [] }))
            .unwrap();
    assert_eq!(kept.reads, Some(Vec::new()));
    assert!(Rule::compile(&kept).is_err());
}

#[test]
fn reads_and_prepare_reject_null_wrong_types_and_unknown_members() {
    for bad in [
        serde_json::json!({ "allow": "ls", "reads": null }),
        serde_json::json!({ "allow": "ls", "reads": "/srv" }),
        serde_json::json!({ "allow": "ls", "reads": [1] }),
        serde_json::json!({ "allow": "ls", "prepare": null }),
        serde_json::json!({ "allow": "ls", "prepare": "true" }),
        serde_json::json!({ "allow": "ls", "prepare": [["true"]] }),
        serde_json::json!({ "allow": "ls", "prepared": [] }),
    ] {
        assert!(
            serde_json::from_value::<RuleSpec>(bad.clone()).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn compile_all_names_the_entry_of_a_bad_reads_or_prepare() {
    let e = compile_all(&[spec("ls"), read_spec("ls", Some(&["srv"]))]).unwrap_err();
    assert!(e.starts_with("rules[1]: reads[0]"), "{e}");
    let e = compile_all(&[with_prepare("ls", &["make *"])]).unwrap_err();
    assert!(e.starts_with("rules[0]: prepare[0]"), "{e}");
    let (_, refused) =
        compile_all_for_load(&[spec("ls"), with_prepare("ls", &["bash -c id"])]).unwrap();
    assert!(refused.unwrap().starts_with("rules[1]: "));
}

// ── `bind_file` and `makes_bind_file` (#99) ───────────────────────────────────

fn bind_spec(allow: &str, bind: Option<&str>, makes: Option<&str>) -> RuleSpec {
    RuleSpec {
        bind_file: bind.map(String::from),
        makes_bind_file: makes.map(String::from),
        windows: Vec::new(),
        ..spec(allow)
    }
}

#[test]
fn a_rule_may_apply_or_make_a_plan_file_it_names_in_allow() {
    let apply = Rule::compile(&bind_spec(
        "terraform apply /plans/x.tfplan",
        Some("/plans/x.tfplan"),
        None,
    ))
    .unwrap();
    assert_eq!(apply.bind_file.as_deref(), Some("/plans/x.tfplan"));
    assert_eq!(apply.makes_bind_file, None);
    assert_eq!(apply.kind, Kind::Write);
    let make = Rule::compile(&bind_spec(
        "terraform plan -out=/plans/x.tfplan",
        None,
        Some("/plans/x.tfplan"),
    ))
    .unwrap();
    assert_eq!(make.makes_bind_file.as_deref(), Some("/plans/x.tfplan"));
    // A make rule may also be a read rule: it only writes the plan.
    Rule::compile(&RuleSpec {
        kind: Some(Kind::Read),
        reads: Some(vec!["/srv".into()]),
        ..bind_spec("terraform plan -out=/p/x", None, Some("/p/x"))
    })
    .unwrap();
}

#[test]
fn bind_file_and_makes_bind_file_are_not_both_allowed() {
    let e = refused_spec(&bind_spec("tf /p/x", Some("/p/x"), Some("/p/x")));
    assert!(e.contains("not both"), "{e}");
}

#[test]
fn a_plan_file_must_be_a_valid_absolute_path() {
    for bad in ["p/x", "/", "/p/", "/p//x", "/p/./x", "/p/../x", "/p/x\0"] {
        for (bind, makes) in [(Some(bad), None), (None, Some(bad))] {
            let e = refused_spec(&bind_spec(
                &format!("tf {}", bad.replace('\0', "")),
                bind,
                makes,
            ));
            assert!(
                e.starts_with("bind_file") || e.starts_with("makes_bind_file"),
                "{bad:?}: {e}"
            );
            assert!(!e.contains("/p/"), "the path is not echoed: {e}");
        }
    }
}

#[test]
fn a_plan_file_is_a_literal_word_after_the_program_or_after_an_equals_sign() {
    for allow in [
        "tf apply /p/x",
        "tf apply -plan=/p/x",
        "tf -a=/p/x ls",
        "tf apply /p/x **",
    ] {
        Rule::compile(&bind_spec(allow, Some("/p/x"), None))
            .unwrap_or_else(|e| panic!("{allow}: {e}"));
    }
    for allow in [
        "tf apply",
        "tf apply *",
        "tf apply **",
        "tf apply /p/y",
        "tf apply /p/x/more",
        "tf apply -plan=/p/y",
        "tf apply a=b=/p/x",
        "/p/x apply",
        "/p/x",
    ] {
        let e = refused_spec(&bind_spec(allow, Some("/p/x"), None));
        assert!(
            e.starts_with("bind_file must appear in allow"),
            "{allow}: {e}"
        );
        assert!(!e.contains("/p/x"), "the path is not echoed: {e}");
    }
    let e = refused_spec(&bind_spec("tf plan *", None, Some("/p/x")));
    assert!(e.starts_with("makes_bind_file must appear in allow"), "{e}");
}

#[test]
fn a_rule_with_bind_file_is_a_write_rule() {
    let e = refused_spec(&RuleSpec {
        kind: Some(Kind::Read),
        reads: Some(vec!["/srv".into()]),
        ..bind_spec("tf apply /p/x", Some("/p/x"), None)
    });
    assert!(
        e.contains("it is a write rule, held for a one-shot approval"),
        "{e}"
    );
    let e = refused_spec(&RuleSpec {
        kind: Some(Kind::Read),
        reads: Some(vec!["/srv".into()]),
        ..bind_spec("tf apply /p/x", Some("/p/x"), None)
    });
    assert!(!e.contains("/p/x"), "{e}");
}

fn refused_spec(spec: &RuleSpec) -> String {
    Rule::compile(spec).expect_err(&spec.allow)
}

#[test]
fn the_plan_files_round_trip_through_the_spec_and_json() {
    let apply = bind_spec("tf apply /p/x", Some("/p/x"), None);
    let make = bind_spec("tf plan -out=/p/x", None, Some("/p/x"));
    for s in [&apply, &make] {
        let rule = Rule::compile(s).unwrap();
        assert_eq!(
            &rule.to_spec(),
            &RuleSpec {
                kind: Some(Kind::Write),
                ..s.clone()
            }
        );
        let json = serde_json::to_value(s).unwrap();
        assert_eq!(serde_json::from_value::<RuleSpec>(json).unwrap(), *s);
    }
    assert_eq!(
        serde_json::to_value(&apply).unwrap(),
        serde_json::json!({ "allow": "tf apply /p/x", "bind_file": "/p/x" })
    );
    assert_eq!(
        serde_json::to_value(&make).unwrap(),
        serde_json::json!({ "allow": "tf plan -out=/p/x", "makes_bind_file": "/p/x" })
    );
    for bad in [
        serde_json::json!({ "allow": "ls", "bind_file": null }),
        serde_json::json!({ "allow": "ls", "makes_bind_file": null }),
        serde_json::json!({ "allow": "ls", "bind_file": 1 }),
        serde_json::json!({ "allow": "ls", "makes_bind_file": ["/p"] }),
    ] {
        assert!(
            serde_json::from_value::<RuleSpec>(bad.clone()).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn a_match_carries_the_plan_files_of_its_rule() {
    let t = target_with(
        &[
            bind_spec("tf apply /p/x", Some("/p/x"), None),
            bind_spec("tf plan -out=/p/x", None, Some("/p/x")),
            spec("ls"),
        ],
        &[],
    );
    let m = match_rule(&t, &argv(&["tf", "apply", "/p/x"]), false).unwrap();
    assert_eq!(m.bind_file.as_deref(), Some("/p/x"));
    assert_eq!(m.makes_bind_file, None);
    let m = match_rule(&t, &argv(&["tf", "plan", "-out=/p/x"]), false).unwrap();
    assert_eq!(m.bind_file, None);
    assert_eq!(m.makes_bind_file.as_deref(), Some("/p/x"));
    let m = match_rule(&t, &argv(&["ls"]), false).unwrap();
    assert_eq!((m.bind_file, m.makes_bind_file), (None, None));
}

#[test]
fn compile_all_names_the_entry_of_a_bad_plan_file() {
    let e = compile_all(&[spec("ls"), bind_spec("tf apply", Some("/p/x"), None)]).unwrap_err();
    assert!(e.starts_with("rules[1]: bind_file"), "{e}");
}

// ── ferrowarden-compose (#98) ─────────────────────────────────────────────────

#[test]
fn a_compose_rule_is_one_exact_call() {
    for action in ["up", "down", "pull", "start", "stop", "restart"] {
        let allow = format!("ferrowarden-compose app-1 {action}");
        let call = rule(&allow).compose.expect("a compose rule");
        assert_eq!((call.project.as_str(), call.action()), ("app-1", action));
        assert!(call.change.is_some());
    }
    let status = rule("ferrowarden-compose app status").compose.unwrap();
    assert_eq!((status.change, status.action()), (None, "status"));
    assert_eq!(rule("ls /srv").compose, None);

    for allow in [
        "ferrowarden-compose",
        "ferrowarden-compose app",
        "ferrowarden-compose app up now",
        "ferrowarden-compose * up",
        "ferrowarden-compose app *",
        "ferrowarden-compose **",
        "ferrowarden-compose app recheck",
        "ferrowarden-compose --recheck",
        "ferrowarden-compose app exec",
        "ferrowarden-compose App up",
        "ferrowarden-compose my-vault up",
        "ferrowarden-compose ferrowarden up",
        "/usr/local/bin/ferrowarden-compose app up",
        "./ferrowarden-compose app up",
        "sudo ferrowarden-compose app up",
    ] {
        refused(allow);
    }
}

#[test]
fn a_compose_rule_takes_nothing_else_and_changes_are_writes() {
    let up = || spec("ferrowarden-compose app up");
    let with: Vec<(&str, RuleSpec)> = vec![
        (
            "stdin",
            RuleSpec {
                stdin: true,
                ..up()
            },
        ),
        (
            "profile",
            RuleSpec {
                profile: Some("p".into()),
                ..up()
            },
        ),
        (
            "reads",
            RuleSpec {
                reads: Some(vec!["/srv".into()]),
                ..up()
            },
        ),
        (
            "prepare",
            RuleSpec {
                prepare: vec!["ls /srv".into()],
                ..up()
            },
        ),
        (
            "bind_file",
            RuleSpec {
                bind_file: Some("/srv/a".into()),
                ..up()
            },
        ),
        (
            "makes_bind_file",
            RuleSpec {
                makes_bind_file: Some("/srv/a".into()),
                ..up()
            },
        ),
        (
            "read",
            RuleSpec {
                kind: Some(Kind::Read),
                ..up()
            },
        ),
    ];
    for (what, spec) in with {
        assert!(Rule::compile(&spec).is_err(), "{what}");
    }
    let status = RuleSpec {
        kind: Some(Kind::Read),
        ..spec("ferrowarden-compose app status")
    };
    assert_eq!(Rule::compile(&status).unwrap().kind, Kind::Read);
    // A read rule for status needs no `reads` on its target.
    target_with(&[status], &[]);
    let windowed = RuleSpec {
        windows: vec!["Mon-Fri 08:00-18:00".into()],
        ..up()
    };
    if let Err(why) = Rule::compile(&windowed) {
        panic!("{why}");
    }
    let prepared = RuleSpec {
        prepare: vec!["ferrowarden-compose app up".into()],
        ..spec("ls /srv")
    };
    assert!(Rule::compile(&prepared).is_err());
}

#[test]
fn a_compose_call_matches_only_its_own_words() {
    let t = target(&["ferrowarden-compose app up"], &[]);
    let m = match_rule(&t, &argv(&["ferrowarden-compose", "app", "up"]), false).unwrap();
    assert_eq!(m.compose.unwrap().action(), "up");
    for words in [
        &["ferrowarden-compose", "app", "down"][..],
        &["ferrowarden-compose", "other", "up"],
        &["ferrowarden-compose", "app", "up", "x"],
        &["/usr/local/bin/ferrowarden-compose", "app", "up"],
    ] {
        assert_eq!(
            match_rule(&t, &argv(words), false).unwrap_err(),
            Refusal::NoRule,
            "{words:?}"
        );
    }
}

// ── ferrowarden-read (#106) ───────────────────────────────────────────────────

fn root_read_spec(allow: &str) -> RuleSpec {
    RuleSpec {
        kind: Some(Kind::Read),
        ..spec(allow)
    }
}

#[test]
fn a_root_read_rule_names_the_read_and_a_word_for_each_choice() {
    for (allow, name) in [
        ("ferrowarden-read kernel-log", "kernel-log"),
        ("ferrowarden-read nginx-log * error.log", "nginx-log"),
        ("ferrowarden-read a 200 /var/log/x", "a"),
    ] {
        let rule = Rule::compile(&root_read_spec(allow)).unwrap();
        assert_eq!(rule.root_read.as_deref(), Some(name), "{allow}");
    }
    assert_eq!(rule("ls /srv").root_read, None);

    let many = format!("ferrowarden-read a{}", " *".repeat(17));
    let long = format!("ferrowarden-read {}", "a".repeat(64));
    for allow in [
        "ferrowarden-read",
        "ferrowarden-read *",
        "ferrowarden-read **",
        "ferrowarden-read a **",
        "ferrowarden-read A",
        "ferrowarden-read -a",
        "ferrowarden-read ../a",
        "ferrowarden-read a.conf",
        "ferrowarden-read a 'two words'",
        "ferrowarden-read a '*'",
        "ferrowarden-read a ''",
        "/usr/local/sbin/ferrowarden-read a",
        "./ferrowarden-read a",
        "sudo ferrowarden-read a",
        "sudo -n /usr/local/sbin/ferrowarden-read",
        &many,
        &long,
    ] {
        assert!(Rule::compile(&root_read_spec(allow)).is_err(), "{allow}");
    }
}

#[test]
fn a_root_read_rule_is_a_read_and_takes_nothing_else() {
    let base = || root_read_spec("ferrowarden-read a *");
    // A read rule for it needs no `reads` on its target.
    target_with(&[base()], &[]);
    let path = || Some("/srv/a".to_string());
    let with = |change: &dyn Fn(&mut RuleSpec)| {
        let mut spec = base();
        change(&mut spec);
        Rule::compile(&spec).is_err()
    };
    assert!(!with(&|_| {}));
    assert!(with(&|s| s.kind = None));
    assert!(with(&|s| s.kind = Some(Kind::Write)));
    assert!(with(&|s| s.stdin = true));
    assert!(with(&|s| s.profile = Some("p".into())));
    assert!(with(&|s| s.reads = Some(vec!["/srv".into()])));
    assert!(with(&|s| s.prepare = vec!["ls /srv".into()]));
    assert!(with(&|s| s.bind_file = path()));
    assert!(with(&|s| s.makes_bind_file = path()));
    // Nor is it a prepare command of another rule.
    let mut other = spec("ls /srv");
    other.prepare = vec!["ls /tmp".into()];
    assert!(Rule::compile(&other).is_ok());
    other.prepare = vec!["ferrowarden-read a".into()];
    assert!(Rule::compile(&other).is_err());
}

#[test]
fn a_star_of_a_root_read_rule_is_one_choice_a_ticket_can_carry() {
    let t = target_with(&[root_read_spec("ferrowarden-read a * x")], &[]);
    let m = |words: &[&str]| match_rule(&t, &argv(words), false);
    let hit = m(&["ferrowarden-read", "a", "5", "x"]).unwrap();
    assert_eq!(hit.root_read.as_deref(), Some("a"));
    assert_eq!(hit.kind, Kind::Read);
    let long = "a".repeat(129);
    for choice in ["", "a b", "{x}", "#", "*", "\u{e9}", "a\nb", &long] {
        assert_eq!(
            m(&["ferrowarden-read", "a", choice, "x"]).unwrap_err(),
            Refusal::NoRule,
            "{choice:?}"
        );
    }
}
