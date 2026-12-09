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
//! the whole defence: the container gate ([`super::containers`], #97) and the
//! wrapper on the target (#98) hold whatever is listed here.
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

/// Programs that take their program text as an argument, so a rule cannot
/// tell the program from the data: the awk family (`awk 'BEGIN{system("id")}'`)
/// and `sed` (GNU sed's `e` command and `s///e` run commands, `w` writes
/// files). Refused outright, with no script-file form.
pub const PROGRAM_ARG_PROGRAMS: &[&str] = &["awk", "gawk", "mawk", "nawk", "sed"];

/// Editors and pagers. Each runs commands from its arguments or its input
/// (`vim -c '!id'`, `less` and `man` shell escapes, `ed` and `ex` `!`), so
/// none can be allowed, not even for a "read".
pub const EDITOR_PROGRAMS: &[&str] = &[
    "vi", "vim", "nvim", "view", "ex", "ed", "emacs", "less", "more", "man",
];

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
/// that is called `exec` makes the same refusal). The container gate
/// ([`super::containers`], #97) is checked before this list and refuses, by
/// name, what reaches a protected container in other ways too (`run` with its
/// volumes or namespaces, `export`, `commit`); this list stays, so that no
/// rule can run a command inside any container, protected or not: the program
/// that runs there is one no rule looked at.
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

/// Long options of `git rebase` (`--exec`), `git difftool` and `git mergetool`
/// (`--extcmd`, `--tool`) that run a program. Refused with the subcommand
/// anywhere in argv, by abbreviation like [`GIT_LONG_OPTIONS`]. The short
/// forms are `-x` (rebase, difftool, mergetool: any argument starting `-x`)
/// and `-t` (difftool, mergetool: any argument starting `-t`).
pub const GIT_EXEC_OPTIONS: &[&str] = &["--exec", "--extcmd", "--tool"];

/// `git` subcommands that run code or write configuration that later runs
/// code, refused wherever one stands in argv: `filter-branch` and
/// `filter-repo` run commands per commit, and `config` can write
/// `core.pager`, `core.sshCommand` or `alias.*` for a later run, so it is
/// refused whole. Others are refused only with a companion word (see
/// [`GIT_COMPANIONS`]).
pub const GIT_CODE_SUBCOMMANDS: &[&str] = &["filter-branch", "filter-repo", "config"];

/// `git` subcommand and the word that makes it run a program, both anywhere
/// in argv: `bisect run`, `submodule foreach`.
pub const GIT_COMPANIONS: &[(&str, &str)] = &[("bisect", "run"), ("submodule", "foreach")];

/// `tar` long options that run a program. Refused by abbreviation (GNU tar
/// accepts any unambiguous prefix). Also refused: any single-dash bundle
/// holding `I` (`--use-compress-program`) or `F` (`--info-script`), and an
/// old-style first argument without a dash holding either (`tar cIf prog`).
/// Conservative: a bundle such as `-xF` or an argument like `-File` is refused
/// too.
pub const TAR_LONG_OPTIONS: &[&str] = &[
    "--to-command",
    "--checkpoint-action",
    "--use-compress-program",
    "--info-script",
    "--new-volume-script",
    "--rsh-command",
];

/// `rsync` long options that run a program, refused by abbreviation, and any
/// single-dash bundle holding `e` (`-e`, `-essh`, `-ave`), which is
/// `--rsh`. Conservative: `-e` anywhere in a bundle is refused, whatever else
/// it means.
pub const RSYNC_LONG_OPTIONS: &[&str] = &["--rsh", "--rsync-path"];

/// Letters that, in a single-dash bundle of `scp` or `sftp`, name a program or
/// configuration to use (`-S` the ssh program, `-o` any ssh option such as
/// `ProxyCommand`, `-F` a config file, `-D` the sftp server). Neither has a
/// long option for them.
pub const SCP_SFTP_LETTERS: &[char] = &['S', 'o', 'F', 'D'];

/// `zip` long option that runs a program (the unzip command of `-TT`),
/// refused by abbreviation, together with any argument that starts `-TT`.
pub const ZIP_LONG_OPTIONS: &[&str] = &["--unzip-command"];

/// The `git` subcommands whose `-u` is the short form of `--upload-pack`.
pub const GIT_UPLOAD_PACK_COMMANDS: &[&str] = &["clone", "fetch", "pull", "ls-remote"];

const PRIVILEGE: Reason = "a program that runs as another user (sudo, doas, su, runuser, pkexec): there are no sudo rules in v0.5.0";
const RUNNER: Reason = "a program that runs another program from its arguments (env, xargs, timeout, nohup, ssh and the like)";
const PROGRAM_ARG: Reason =
    "awk or sed, which take their program as an argument (and can run commands)";
const EDITOR: Reason = "an editor or pager (vi, vim, less, man and the like), which runs commands from its arguments or input";
const TAR: Reason = "tar with an option that runs a program (--to-command, --checkpoint-action, --use-compress-program, --info-script, ... or -I, -F)";
const RSYNC: Reason = "rsync with --rsh or --rsync-path, or -e, which run a program";
const SCP_SFTP: Reason =
    "scp or sftp with -S, -o, -F or -D, which name a program or ssh configuration to use";
const ZIP: Reason = "zip with -TT or --unzip-command, which run a program";
const INTERPRETER: Reason = "a shell or interpreter that is not run as `interpreter /absolute/script`: -c, -e, - or a script on stdin would run text no rule saw";
const FIND: Reason = "find with an action that runs a program or writes files (-exec, -execdir, -ok, -okdir, -delete, -fprint, -fprint0, -fprintf, -fls)";
const CONTAINER: Reason =
    "a container runtime with exec, attach, debug or cp, which run a command no rule saw inside a container";
const GIT: Reason =
    "git with an option or subcommand that runs a program (-c, config, --exec-path, --upload-pack, rebase --exec, bisect run, submodule foreach, filter-branch, difftool --extcmd, ...)";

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

/// Is `arg` one of the long options in `longs`, or an abbreviation a program
/// would read as one? Many programs (GNU getopt_long, git's parse-options)
/// accept any unambiguous prefix, so any name of three or more characters
/// (`--` and at least one letter) that is a prefix of a listed option counts.
fn is_long_option(arg: &str, longs: &[&str]) -> bool {
    // `--upload-pack=x`: the name is what stands before the `=`.
    let name = arg.split('=').next().unwrap_or(arg);
    name.len() >= 3 && name.starts_with("--") && longs.iter().any(|long| long.starts_with(name))
}

/// Is `arg` a single-dash bundle (`-xvf`, not `--long`) holding one of
/// `letters`?
fn bundle_has(arg: &str, letters: &[char]) -> bool {
    arg.starts_with('-')
        && !arg.starts_with("--")
        && arg.chars().skip(1).any(|c| letters.contains(&c))
}

/// Does a `git` command line, as these literals, run a program?
fn git_runs_code(lits: &[&str]) -> bool {
    let has = |word: &str| lits.contains(&word);
    // `-c` is git's `-c name=value`; git takes it alone, but a glued
    // `-cname=value` is refused to be safe.
    let short = |prefix: &str| {
        lits.iter()
            .any(|a| a.starts_with(prefix) && !a.starts_with("--"))
    };
    // A short option of a subcommand may be bundled with others and carry
    // its value glued on (`git rebase -ixid main` is `-i -x id`), so a letter
    // anywhere in a single-dash word counts, wherever the bundle starts.
    let bundled = |letter: char| lits.iter().any(|a| bundle_has(a, &[letter]));
    let upload_pack_short = bundled('u') && GIT_UPLOAD_PACK_COMMANDS.iter().any(|c| has(c));
    upload_pack_short
        || short("-c")
        || lits.iter().any(|a| is_long_option(a, GIT_LONG_OPTIONS))
        || GIT_CODE_SUBCOMMANDS.iter().any(|c| has(c))
        || GIT_COMPANIONS.iter().any(|(a, b)| has(a) && has(b))
        || (has("rebase") && (bundled('x') || lits.iter().any(|a| is_long_option(a, &["--exec"]))))
        || ((has("difftool") || has("mergetool"))
            && (bundled('x')
                || bundled('t')
                || lits.iter().any(|a| is_long_option(a, GIT_EXEC_OPTIONS))))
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
    if PROGRAM_ARG_PROGRAMS.contains(&base) {
        return Err(PROGRAM_ARG);
    }
    if EDITOR_PROGRAMS.contains(&base) {
        return Err(EDITOR);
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
    if base == "git" && git_runs_code(&literals) {
        return Err(GIT);
    }
    if base == "tar" {
        let old_style = literals
            .first()
            .is_some_and(|a| !a.starts_with('-') && a.contains(['I', 'F']));
        if old_style
            || literals
                .iter()
                .any(|a| bundle_has(a, &['I', 'F']) || is_long_option(a, TAR_LONG_OPTIONS))
        {
            return Err(TAR);
        }
    }
    if base == "rsync"
        && literals
            .iter()
            .any(|a| bundle_has(a, &['e']) || is_long_option(a, RSYNC_LONG_OPTIONS))
    {
        return Err(RSYNC);
    }
    if (base == "scp" || base == "sftp") && literals.iter().any(|a| bundle_has(a, SCP_SFTP_LETTERS))
    {
        return Err(SCP_SFTP);
    }
    if base == "zip"
        && literals
            .iter()
            .any(|a| a.starts_with("-TT") || is_long_option(a, ZIP_LONG_OPTIONS))
    {
        return Err(ZIP);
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
