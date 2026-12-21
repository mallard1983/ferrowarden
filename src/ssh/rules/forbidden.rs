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

/// Programs that run as another user. The only ways to a higher privilege are
/// the root helpers, which the wrapper starts and which take a ticket.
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
    // Limits, scheduling, CPUs and the architecture a program is told it has
    // (`setarch` and the names it is installed under).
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
    // Another group, user, label, capability set or sandbox.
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
    // Services, sessions and terminals.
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
    // Run many, or run on a change.
    "run-parts",
    "run-one",
    "sem",
    "entr",
    // Debuggers and profilers.
    "gdbserver",
    "lldb",
    "perf",
    "valgrind",
    "bpftrace",
    // The dynamic loader, started by name: it runs the program after it.
    "ld.so",
    // Run a command later, outside the run: `at` and `batch` take it on
    // stdin or from a file, `crontab` installs a table of them.
    "at",
    "batch",
    "crontab",
];

/// The dynamic loader under the names it is installed as
/// (`ld-linux-x86-64.so.2`, `ld-musl-aarch64.so.1`), a runner like those in
/// [`RUNNER_PROGRAMS`].
pub const RUNNER_PREFIXES: &[&str] = &["ld-linux", "ld-musl"];

/// Programs with an option that runs a program or a command line: their
/// names, the letters of the option in a single-dash bundle (conservative: a
/// bundle such as fd's `-exml` is refused for its `x`), and its long names,
/// refused by abbreviation.
pub const OPTION_RUNNERS: &[(&[&str], &[char], &[&str])] = &[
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
    // Another host's systemd is reached by starting `ssh`, a container's by
    // starting a program in it.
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
    // `wget -e use_askpass=PROG` and `--use-askpass` start a program, and a
    // configuration file can say the same.
    (
        &["wget"],
        &['e'],
        &["--use-askpass", "--execute", "--config"],
    ),
    // A macro `%(cmd)` runs a shell command when it is expanded, and these
    // options name macros or a spec file to expand; `--pipe` sends the output
    // to a shell command.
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
    // NSE scripts are Lua with `os.execute`: `--script` names them, and
    // `--datadir` the directory the default ones are read from.
    (&["nmap"], &[], &["--script", "--datadir", "--interactive"]),
    // A PKCS#11 or FIDO provider is a shared library the program loads.
    (&["ssh-keygen"], &['D', 'w'], &[]),
    (&["ssh-add"], &['s', 'S'], &[]),
];

/// Programs that take their program text as an argument, so a rule cannot
/// tell the program from the data: the awk family (`awk 'BEGIN{system("id")}'`)
/// and `sed` (GNU sed's `e` command and `s///e` run commands, `w` writes
/// files). Refused outright, with no script-file form.
pub const PROGRAM_ARG_PROGRAMS: &[&str] = &["awk", "gawk", "mawk", "nawk", "sed"];

/// Editors and pagers. Each runs commands from its arguments or its input
/// (`vim -c '!id'`, `less` and `man` shell escapes, `ed` and `ex` `!`, `pg`
/// `!`, nano's and joe's commands that run a program), so none can be
/// allowed, not even for a "read".
pub const EDITOR_PROGRAMS: &[&str] = &[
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
    "pg",
];

/// Programs with a command language of their own that runs a shell command
/// or a program, from their arguments, a file they are given or their input:
/// database clients (`psql` `\!`, `mysql` and `mariadb` `system`, `sqlite3`
/// `.shell` and `.system`, also through `-cmd`, the Mongo shells' `run` and
/// `require`), calculators (`dc` `!`, `bc` `!` in the BSD and other builds),
/// `gnuplot` and `octave` `system`, the REPLs `jshell`, `ghci` and `ipython`
/// (`ghc -e`, `ipython`'s `!`), `m4` `syscmd`, file-transfer and terminal
/// clients (`ftp`, `lftp`, `ncftp` and `smbclient` `!`, `telnet` `!`), `mail`
/// and `mailx` `~!`, and build tools, whose recipes are shell commands
/// (`make --eval`, `$(shell)`, an `rpmbuild` spec). Refused outright: none
/// has a form a rule could tell from one that runs a command.
pub const COMMAND_LANGUAGE_PROGRAMS: &[&str] = &[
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
    "rpmspec",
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
    "julia",
    "irb",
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
/// a container that runs already, or run a command beside the containers
/// (`podman unshare` in their user namespace, `podman runlabel` as an image's
/// label says), and so reach into one without any rule naming what is there.
/// Refused when any argument is one of them: conservative (a container that
/// is called `exec` makes the same refusal). The container gate
/// ([`super::containers`], #97) is checked before this list and refuses, by
/// name, what reaches a protected container in other ways too (`run`,
/// `create` and a swarm service with its volumes, namespaces or pod,
/// `export`, `commit`). This list keeps a rule from running a command inside
/// a container that runs already, protected or not. It does not keep one
/// from starting a new container: `docker run IMAGE CMD` runs the command
/// the rule's words give (a `*` may stand for it) in a container made for
/// it, and the host's checks of the runtimes the run user can reach are what
/// hold there.
pub const CONTAINER_RUNTIMES: &[&str] = &[
    "docker", "podman", "nerdctl", "kubectl", "crictl", "ctr", "lxc", "incus", "pct", "runc",
    "crun",
];

/// The verbs of [`CONTAINER_RUNTIMES`] that are refused wherever they stand
/// in the arguments.
pub const CONTAINER_VERBS: &[&str] = &["exec", "attach", "debug", "cp", "unshare", "runlabel"];

/// `git` options that make git run a program the argument names: `-c` (any
/// config value, `core.sshCommand`, `core.pager`, ...), `--config-env`,
/// `--exec-path`, `--upload-pack`, `--receive-pack`, `--exec` (of `push`,
/// `ls-remote`, `archive`, `fetch-pack`, `send-pack` and `rebase`) and
/// `--open-files-in-pager` (of `grep`). Refused wherever they
/// stand in argv, and by unambiguous abbreviation (git accepts `--upload-p`),
/// which here means any option of three or more characters that begins like
/// one of the long names.
pub const GIT_LONG_OPTIONS: &[&str] = &[
    "--config-env",
    "--exec-path",
    "--upload-pack",
    "--receive-pack",
    "--exec",
    "--open-files-in-pager",
];

/// Options of one `git` subcommand that run a program, refused with the
/// subcommand anywhere in argv: the subcommand, the letters of the short forms
/// in a single-dash bundle, and the long forms, by abbreviation like
/// [`GIT_LONG_OPTIONS`]. `--template` names a directory whose hooks the new
/// repository gets and runs. (`-u` of `clone`, `fetch`, `pull` and `ls-remote`
/// is `--upload-pack`, and `-x` of `rebase` is `--exec`.)
pub const GIT_SUBCOMMAND_OPTIONS: &[(&str, &[char], &[&str])] = &[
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

/// `git` subcommands that run code or write configuration that later runs
/// code, refused wherever one stands in argv: `filter-branch` and
/// `filter-repo` run commands per commit, and `config` can write
/// `core.pager`, `core.sshCommand` or `alias.*` for a later run, so it is
/// refused whole. So are `send-email`, whose many program options (`--to-cmd`,
/// `--sendmail-cmd`, a path as `--smtp-server`) its parser also takes with one
/// dash and in any case; `remote-ext` and `merge-index`, which run the command
/// that is their argument; `instaweb` and `web--browse`, which start a server
/// or a browser by name; and the helpers behind `bisect` and `submodule`.
/// Others are refused only with a companion word (see [`GIT_COMPANIONS`]).
pub const GIT_CODE_SUBCOMMANDS: &[&str] = &[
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
];

/// `git` subcommand and the word that makes it run a program, both anywhere
/// in argv: `bisect run`, `bisect visualize` (and `view`), which takes the
/// name of a viewer, and `submodule foreach`.
pub const GIT_COMPANIONS: &[(&str, &str)] = &[
    ("bisect", "run"),
    ("bisect", "visualize"),
    ("bisect", "view"),
    ("submodule", "foreach"),
];

/// The options before the subcommand that say which repository `git` works
/// on. Its configuration and hooks name programs that git runs, so which one
/// it is is the operator's to say: a rule may write one out
/// (`git -C /srv/site pull`), but a wildcard that could stand before the
/// subcommand (`git **`) does not take one ([`check_filled`]).
pub const GIT_REPOSITORY_OPTIONS: &[&str] = &["-C", "--git-dir", "--work-tree", "--bare"];

/// The options before the subcommand whose value is the next word, so that
/// the value is not taken for the subcommand.
const GIT_VALUE_OPTIONS: &[&str] = &[
    "-C",
    "--git-dir",
    "--work-tree",
    "--namespace",
    "--super-prefix",
    "--attr-source",
    "--shallow-file",
];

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

/// The letter that, in a single-dash bundle of `sftp`, names a batch file of
/// its commands (`-b`, `-b -` for stdin). sftp's `!` runs a shell command,
/// so `sftp` is refused with it, and with stdin, where its commands are read
/// from too.
pub const SFTP_BATCH_LETTERS: &[char] = &['b'];

/// `zip` long option that runs a program (the unzip command of `-TT`),
/// refused by abbreviation, together with any argument that starts `-TT`.
pub const ZIP_LONG_OPTIONS: &[&str] = &["--unzip-command"];

const PRIVILEGE: Reason = "a program that runs as another user (sudo, doas, su, runuser, pkexec): there are no sudo rules, and a read as root goes through ferrowarden-read";
const RUNNER: Reason = "a program that runs another program from its arguments or later (env, xargs, timeout, nohup, ssh, at, crontab and the like)";
const OPTION_RUNNER: Reason = "an option that runs a program (sort --compress-program, split --filter, rg --pre, fd -x, tcpdump -z, nc -e, systemctl --host, wget -e, rpm --eval, nmap --script, ssh-keygen -D and the like)";
const IP: Reason =
    "ip with netns exec or vrf exec, which run a program, or -batch, whose commands no rule saw";
const PROGRAM_ARG: Reason =
    "awk or sed, which take their program as an argument (and can run commands)";
const EDITOR: Reason = "an editor or pager (vi, vim, less, man and the like), which runs commands from its arguments or input";
const COMMAND_LANGUAGE: Reason = "a program whose commands can run a shell command (psql, mysql, sqlite3, dc, bc, gnuplot, ftp, telnet, mail, make and the like)";
const SFTP_BATCH: Reason =
    "sftp with -b or stdin, whose commands no rule saw (sftp's ! runs a shell command)";
const TAR: Reason = "tar with an option that runs a program (--to-command, --checkpoint-action, --use-compress-program, --info-script, ... or -I, -F)";
const RSYNC: Reason = "rsync with --rsh or --rsync-path, or -e, which run a program";
const SCP_SFTP: Reason =
    "scp or sftp with -S, -o, -F or -D, which name a program or ssh configuration to use";
const ZIP: Reason = "zip with -TT or --unzip-command, which run a program";
const INTERPRETER: Reason = "a shell or interpreter that is not run as `interpreter /absolute/script`: -c, -e, - or a script on stdin would run text no rule saw";
const FIND: Reason = "find with an action that runs a program or writes files (-exec, -execdir, -ok, -okdir, -delete, -fprint, -fprint0, -fprintf, -fls)";
const CONTAINER: Reason =
    "a container runtime with exec, attach, debug, cp, unshare or runlabel, which run a command no rule saw inside a container or beside them";
const GIT: Reason =
    "git with an option or subcommand that runs a program (-c, config, --exec-path, --upload-pack, --exec, grep -O, init --template, bisect run, submodule foreach, filter-branch, send-email, difftool --extcmd, ...)";
const GIT_REPOSITORY: Reason = "git with -C, --git-dir, --work-tree or --bare where the rule has a wildcard: they choose the repository, whose configuration and hooks name programs, so the rule must write them out";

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

/// Is one of `lits` a short option of `letters`, alone or in a bundle, or a
/// long one of `longs`, abbreviated or not?
fn has_option(lits: &[&str], letters: &[char], longs: &[&str]) -> bool {
    lits.iter()
        .any(|a| bundle_has(a, letters) || is_long_option(a, longs))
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
    let of_subcommand = GIT_SUBCOMMAND_OPTIONS
        .iter()
        .any(|(sub, letters, longs)| has(sub) && has_option(lits, letters, longs));
    of_subcommand
        || short("-c")
        || lits.iter().any(|a| is_long_option(a, GIT_LONG_OPTIONS))
        || GIT_CODE_SUBCOMMANDS.iter().any(|c| has(c))
        || GIT_COMPANIONS.iter().any(|(a, b)| has(a) && has(b))
}

/// Does an `ip` command line, as these literals, run a program, or commands
/// from a file? `ip` takes any beginning of a word of its own (`ip net e` is
/// `ip netns exec`), and an option with one dash or two.
fn ip_runs_code(lits: &[&str]) -> bool {
    let has = |word: &str| lits.iter().any(|a| !a.is_empty() && word.starts_with(a));
    let batch = |a: &&str| {
        a.strip_prefix("--")
            .or(a.strip_prefix('-'))
            .is_some_and(|name| !name.is_empty() && "batch".starts_with(name))
    };
    (has("exec") && (has("netns") || has("vrf"))) || lits.iter().any(batch)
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
    if RUNNER_PROGRAMS.contains(&base) || RUNNER_PREFIXES.iter().any(|p| base.starts_with(p)) {
        return Err(RUNNER);
    }
    if OPTION_RUNNERS.iter().any(|(names, letters, longs)| {
        names.contains(&base) && has_option(&literals, letters, longs)
    }) {
        return Err(OPTION_RUNNER);
    }
    if base == "ip" && ip_runs_code(&literals) {
        return Err(IP);
    }
    if PROGRAM_ARG_PROGRAMS.contains(&base) {
        return Err(PROGRAM_ARG);
    }
    if EDITOR_PROGRAMS.contains(&base) {
        return Err(EDITOR);
    }
    if COMMAND_LANGUAGE_PROGRAMS.contains(&base) {
        return Err(COMMAND_LANGUAGE);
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
    let stdin = match mode {
        Mode::Rule { stdin } | Mode::Request { stdin } => stdin,
    };
    if base == "sftp" && (stdin || literals.iter().any(|a| bundle_has(a, SFTP_BATCH_LETTERS))) {
        return Err(SFTP_BATCH);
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

/// Check what the wildcards of a rule stand for in `argv`, which the rule
/// matches. What is refused here may be in a rule when it is written out, so
/// neither [`check_rule`] nor [`check_request`] can tell: only `git`'s choice
/// of a repository, [`GIT_REPOSITORY_OPTIONS`].
///
/// A `*` that stands for an option taking a value makes the next word its
/// value, also a word the rule writes out.
///
/// A wildcard after a subcommand the rule writes out is not looked at: there
/// `-C` is an option of the subcommand (`git log -C`), and so is `--git-dir`
/// (`git rev-parse --git-dir`). With no subcommand written out, one of them
/// anywhere in what the wildcards stand for is refused.
pub fn check_filled(pattern: &[Tok], argv: &[String]) -> Result<(), Reason> {
    if argv
        .first()
        .is_none_or(|program| base_name(program) != "git")
    {
        return Ok(());
    }
    let mut value = false;
    for (i, tok) in pattern.iter().enumerate().skip(1) {
        let filled = match tok {
            Tok::Lit(word) => {
                if !value && !word.starts_with('-') {
                    // The subcommand.
                    return Ok(());
                }
                value = !value && GIT_VALUE_OPTIONS.contains(&word.as_str());
                continue;
            }
            // The directory of a `-C` the rule writes out: any one, if the
            // rule says so.
            Tok::One if value => {
                value = false;
                continue;
            }
            Tok::One => argv.get(i..=i),
            Tok::Rest => argv.get(i..),
        };
        let chooses = |arg: &String| {
            let name = arg.split('=').next().unwrap_or(arg);
            GIT_REPOSITORY_OPTIONS.contains(&name)
        };
        let filled = filled.unwrap_or_default();
        if filled.iter().any(chooses) {
            return Err(GIT_REPOSITORY);
        }
        // An option a `*` stands for can take the next word as its value, so
        // a word the rule writes out after it is not the subcommand
        // (`git * status **` with `git --namespace status -C /x status`).
        if let [word] = filled {
            value = GIT_VALUE_OPTIONS.contains(&word.as_str());
        }
    }
    Ok(())
}
