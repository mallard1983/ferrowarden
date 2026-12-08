//! The commands no rule can allow.
//!
//! These are not settings. A rule that would allow one is refused when it is
//! saved ([`check_rule`], on the words it writes out), and the concrete argv
//! of every request is checked again before any rule is looked at
//! ([`check_request`]), so a `*` or `**` in a rule cannot fill in a forbidden
//! form (`rule: "git **"`, request: `git -c core.pager=sh log`).
//!
//! Why a fixed list at all: a rule says which program may run with which
//! arguments, and each entry below is a program (or a form of one) that runs
//! *another* program or *code the arguments hold*, so allowing it allows
//! whatever it is told to run. The list is conservative on purpose: a form
//! that is refused wrongly costs the operator a more specific rule, a form
//! that is allowed wrongly costs a command nobody approved. It is also not
//! the whole defence: the container gate (#97) and the wrapper on the target
//! (#98) hold whatever is listed here.
//!
//! A program is compared by its **base name** (`/usr/bin/bash` is `bash`), so
//! a path cannot dodge the list. Only the file name is compared, so a link
//! under another name is something the host layer (#98) has to hold.
//!
//! The reasons are fixed text: they say which entry matched and never hold
//! any of the request.

use super::lang::Tok;

/// Why a command is refused: which hard-coded rule it broke.
pub type Reason = &'static str;

/// Programs that run as another user. v0.5.0 has no sudo rules (#106): the
/// only ways to a higher privilege are the two helpers of the wrapper, which
/// are not commands an agent names.
pub const PRIVILEGE_PROGRAMS: &[&str] = &["sudo", "doas", "su", "runuser", "pkexec"];

/// Programs whose job is to run another program named in their arguments
/// (the arguments after them are a command no rule looked at), or to attach
/// to or watch another one. Each lets an allowed command start any command.
pub const RUNNER_PROGRAMS: &[&str] = &[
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
];

/// The awk family takes its program as the first operand, so a rule cannot
/// tell the program from the data (`awk 'BEGIN{system("id")}'`). Refused
/// outright, with no script-file form.
pub const AWK_PROGRAMS: &[&str] = &["awk", "gawk", "mawk", "nawk"];

/// Shells. Allowed only as `shell /absolute/script [arguments]`: `-c` and a
/// script on stdin would run text the rule never saw.
pub const SHELLS: &[&str] = &[
    "sh", "bash", "dash", "zsh", "ksh", "mksh", "fish", "csh", "tcsh", "ash",
];

/// Interpreters whose name is exact. Allowed only as `interpreter
/// /absolute/script [arguments]`, like the shells (`-e`, `-c` and `-` run
/// text from the command line or from stdin).
pub const INTERPRETERS: &[&str] = &[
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
];

/// Interpreter families named by prefix, because distributions version them
/// (`python3.12`, `pypy3`, `perl5.38.2`, `php8.3`, `lua5.4`, `tclsh8.6`). The
/// same script-path form as [`INTERPRETERS`]. The match is a plain prefix, so
/// it also catches names such as `perldoc`: refusing too much here is the safe
/// side.
pub const INTERPRETER_PREFIXES: &[&str] = &[
    "python", "pypy", "perl", "ruby", "php", "lua", "luajit", "tclsh",
];

/// `find` actions that run a program or write or delete files.
pub const FIND_ACTIONS: &[&str] = &[
    "-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf", "-fls",
];

/// Container runtimes and the command line tools of container hosts. The
/// verbs below run a command in, attach to, debug or copy files in and out of
/// a container, and so reach into one without any rule naming what is
/// there. Refused when any argument is one of them: conservative (a container
/// that is called `exec` makes the same refusal). The real container gate,
/// which knows which containers are protected, is #97.
pub const CONTAINER_RUNTIMES: &[&str] = &[
    "docker", "podman", "nerdctl", "kubectl", "crictl", "ctr", "lxc", "incus", "pct", "runc",
    "crun",
];

/// The verbs of [`CONTAINER_RUNTIMES`] that are refused wherever they stand
/// in the arguments.
pub const CONTAINER_VERBS: &[&str] = &["exec", "attach", "debug", "cp"];

/// `git` options that make git run a program the argument names: `-c` (any
/// config value, `core.sshCommand`, `core.pager`, ...), `--config-env`,
/// `--exec-path`, `--upload-pack` and `--receive-pack`. Refused wherever they
/// stand in argv, and by unambiguous abbreviation (git accepts `--upload-p`),
/// which here means any option of three or more characters that begins like
/// one of the long names.
pub const GIT_LONG_OPTIONS: &[&str] = &[
    "--config-env",
    "--exec-path",
    "--upload-pack",
    "--receive-pack",
];

/// The `git` subcommands whose `-u` is the short form of `--upload-pack`.
pub const GIT_UPLOAD_PACK_COMMANDS: &[&str] = &["clone", "fetch", "pull", "ls-remote"];

const PRIVILEGE: Reason = "a program that runs as another user (sudo, doas, su, runuser, pkexec): there are no sudo rules in v0.5.0";
const RUNNER: Reason = "a program that runs another program from its arguments (env, xargs, timeout, nohup, ssh and the like)";
const AWK: Reason = "awk, which takes its program as an argument";
const INTERPRETER: Reason = "a shell or interpreter that is not run as `interpreter /absolute/script`: -c, -e, - or a script on stdin would run text no rule saw";
const FIND: Reason = "find with an action that runs a program or writes files (-exec, -execdir, -ok, -okdir, -delete, -fprint, -fprint0, -fprintf, -fls)";
const CONTAINER: Reason =
    "a container runtime with exec, attach, debug or cp (the container gate is #97)";
const GIT: Reason =
    "git with -c, --config-env, --exec-path, --upload-pack or --receive-pack, which run a program";

/// One word of what is being checked: a rule's literal, or what a wildcard of
/// the rule could stand for.
#[derive(Clone, Copy)]
enum Arg<'a> {
    Lit(&'a str),
    Wild,
}

/// What is being checked.
#[derive(Clone, Copy)]
enum Mode {
    /// The words of a saved rule, and whether the rule takes stdin.
    Rule { stdin: bool },
    /// The argv of a request, and whether it carries stdin.
    Request { stdin: bool },
}

/// The last component of a path, so that a path does not dodge the list.
pub fn base_name(program: &str) -> &str {
    let trimmed = program.trim_end_matches('/');
    trimmed.rsplit('/').next().unwrap_or(trimmed)
}

fn is_interpreter(base: &str) -> bool {
    SHELLS.contains(&base)
        || INTERPRETERS.contains(&base)
        || INTERPRETER_PREFIXES.iter().any(|p| base.starts_with(p))
}

/// Is `option` (a git argument) one of [`GIT_LONG_OPTIONS`], or an
/// abbreviation git would read as one?
fn is_git_long_option(option: &str) -> bool {
    // `--upload-pack=x`: the name is what stands before the `=`.
    let name = option.split('=').next().unwrap_or(option);
    name.len() >= 3
        && name.starts_with("--")
        && GIT_LONG_OPTIONS.iter().any(|long| long.starts_with(name))
}

fn check(args: &[Arg<'_>], mode: Mode) -> Result<(), Reason> {
    // A request always has a program (the handler checked); a rule's is a
    // literal (the tokenizer checked).
    let Some(Arg::Lit(program)) = args.first() else {
        return Ok(());
    };
    let base = base_name(program);
    let literals: Vec<&str> = args
        .iter()
        .skip(1)
        .filter_map(|a| match a {
            Arg::Lit(text) => Some(*text),
            Arg::Wild => None,
        })
        .collect();
    if PRIVILEGE_PROGRAMS.contains(&base) {
        return Err(PRIVILEGE);
    }
    if RUNNER_PROGRAMS.contains(&base) {
        return Err(RUNNER);
    }
    if AWK_PROGRAMS.contains(&base) {
        return Err(AWK);
    }
    if is_interpreter(base) {
        let script_ok = match mode {
            // The rule names the script: a literal absolute path, no stdin.
            Mode::Rule { stdin } => {
                !stdin && matches!(args.get(1), Some(Arg::Lit(p)) if p.starts_with('/'))
            }
            // The request gives one: not `-` (stdin), not an option, not
            // missing, and no stdin to be taken for the program.
            Mode::Request { stdin } => {
                !stdin
                    && matches!(args.get(1), Some(Arg::Lit(p)) if !p.is_empty() && !p.starts_with('-'))
            }
        };
        if !script_ok {
            return Err(INTERPRETER);
        }
    }
    if base == "find" && literals.iter().any(|a| FIND_ACTIONS.contains(a)) {
        return Err(FIND);
    }
    if CONTAINER_RUNTIMES.contains(&base) && literals.iter().any(|a| CONTAINER_VERBS.contains(a)) {
        return Err(CONTAINER);
    }
    if base == "git" {
        let upload_pack_short = literals.iter().any(|a| a.starts_with("-u"))
            && literals
                .iter()
                .any(|a| GIT_UPLOAD_PACK_COMMANDS.contains(a));
        if upload_pack_short || literals.iter().any(|a| *a == "-c" || is_git_long_option(a)) {
            return Err(GIT);
        }
    }
    Ok(())
}

/// Check the words of a rule being saved. `*` and `**` stand for anything, so
/// they are not looked into here: [`check_request`] decides what they were
/// filled with.
pub fn check_rule(pattern: &[Tok], stdin: bool) -> Result<(), Reason> {
    let args: Vec<Arg<'_>> = pattern
        .iter()
        .map(|t| match t {
            Tok::Lit(text) => Arg::Lit(text),
            Tok::One | Tok::Rest => Arg::Wild,
        })
        .collect();
    check(&args, Mode::Rule { stdin })
}

/// Check the argv of a request, before any rule is matched. `stdin` is
/// whether the request carries any.
pub fn check_request(argv: &[String], stdin: bool) -> Result<(), Reason> {
    let args: Vec<Arg<'_>> = argv.iter().map(|a| Arg::Lit(a)).collect();
    check(&args, Mode::Request { stdin })
}
