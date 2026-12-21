//! The container gate, layer 1 (#97): a command that would get inside
//! Ferrowarden, the vault or a container of their deployment, or reach their
//! data, is refused whatever the rules, the profiles, the approvals or the
//! configuration say.
//!
//! Like [`super::forbidden`], this is fixed in source and not configurable,
//! and it is checked twice: on the words of a rule when it is saved
//! ([`check_rule`]: a rule whose literal words already name a protected
//! container is refused), and on the concrete argv of every request
//! ([`check_request`]), **first of all**, ahead of the hard-coded list, the
//! protected paths and every rule, so that `allow = "docker **"` and an
//! approver's yes cannot pass it. The reasons are fixed text and never hold
//! any of the request.
//!
//! # What is refused
//!
//! A program is recognised by its **base name** (`/usr/bin/docker` is
//! `docker`): [`RUNTIMES`] and the group forms [`GROUP_VERBS`]
//! (`docker compose`, `docker container`, `podman container`, `nerdctl
//! compose`, `docker service`, ...). The global options before the verb are skipped, in any
//! order, with their values (`--opt value`, `--opt=value`, `-H value`,
//! `-Hvalue`). Each runtime has a fixed table of the global options that take
//! a value; boolean ones pass. **An option the table does not know before the
//! verb refuses the request** (fail closed): it could take a value, and the
//! word after it could then be the verb or a container.
//!
//! * [`ENTER_VERBS`] (`exec`, `attach`, `cp`, `export`, `commit`, `debug`)
//!   get inside a container. The container is the first operand after the
//!   verb, skipping the verb's own options (a fixed table for each verb; an
//!   unknown option before the operand refuses). `cp` has two operands, and
//!   the container is the part before the `:` of the one that has one. For
//!   `docker compose exec`, `cp`, `attach`, `export` and `commit` the operand
//!   is a service name.
//! * [`CREATE_VERBS`] (`run`, `create`, and `compose run`), and `service
//!   create` and `service update` of Docker's swarm, make a new container
//!   that can share a protected one. Every word after the verb is read, so an
//!   option cannot hide behind another one's value: refused is
//!   `--volumes-from X`, a `-v`/`--volume` whose source (the part before the
//!   first `:`) or a `--mount` or `--mount-add` whose `source=` or `src=`
//!   names a protected volume, a [`NAMESPACE_OPTIONS`] value of
//!   `container:X` with a protected X, and Podman's `--pod X` (the pod's
//!   containers share namespaces) with a protected X. `compose run SERVICE`
//!   is refused for a protected service, since it starts a new container with
//!   that service's volumes.
//! * [`SHELL_VERBS`] of Podman (`unshare`, `runlabel`), whatever follows:
//!   `podman unshare CMD` runs a command in the user namespace of the run
//!   user's rootless containers, where every one of their files is open, and
//!   `runlabel` runs the command an image's label holds, on the host.
//! * `nsenter` with any `-t` or `--target` (any form, abbreviations and
//!   bundles included, and wherever it stands): Ferrowarden cannot map a PID
//!   to a container, so it cannot tell which one is meant. The wrapper on the
//!   host can (#98). `nsenter` is also refused by [`super::forbidden`] as a
//!   program that runs programs, so this only decides which reason the agent
//!   gets.
//!
//! # What is protected
//!
//! A container, volume or service name is protected when, compared in lower
//! case, it **contains** one of [`PROTECTED_WORDS`] anywhere (a *substring*:
//! `myvault` and `vault-ui` are protected, and so is `stack-vaultwarden-1`
//! that Compose makes), or holds, as whole `-`/`_`/`.`-separated words, one
//! of [`DEPLOYMENT_NAMES`] (every service, `container_name` and volume of the
//! compose files in this repository: a test keeps the list in step) or the
//! vault endpoint's host ([`ProtectedNames::from_urls`], which the handler
//! fills from the configuration: the Vaultwarden URL and the KV address).
//! The substring rule over-refuses on purpose: a benign name that is refused
//! costs the operator a rename, a protected one that is allowed costs the
//! vault. The same test is applied to the part before the first `:` of a
//! volume source, so a bind mount of a path that holds one of the words
//! (`/srv/ferrowarden/data`) is refused as well.
//!
//! # What this layer cannot do
//!
//! It reads names, so **a container ID or an ID prefix is not resolved**:
//! `docker exec 3fa2c1` names no word and passes. Ferrowarden does not guess
//! at hex strings. Resolving an ID, a PID or a symlink to a container is the
//! second layer's job: the wrapper on the target (#98) asks the runtime, and
//! refuses to run at all when its run user can reach a runtime that runs a
//! protected container.

use super::forbidden::base_name;
use super::lang::Tok;

/// Why a command is refused. Fixed text; never any of the request.
pub type Reason = &'static str;

const PROTECTED: Reason = "it would reach inside a protected container or its data (exec, attach, cp, export, commit or debug on one, run, create or a swarm service sharing its volumes, namespaces or pod, podman unshare or runlabel, nsenter), or it is a container runtime command line that cannot be read with certainty (an option the gate does not know before the verb)";

/// Container runtimes and compose front ends, by base name.
pub const RUNTIMES: &[&str] = &[
    "docker",
    "podman",
    "nerdctl",
    "podman-compose",
    "docker-compose",
];

/// The word after `docker`, `podman` or `nerdctl` that starts a group of
/// verbs (`docker compose exec`, `podman container exec`, `docker service
/// create`).
pub const GROUP_VERBS: &[&str] = &["compose", "container", "service"];

/// Verbs of `podman` (and `podman container`) refused whatever follows: they
/// run a command no rule looked at, with the rootless containers' files open
/// (`unshare`) or as an image's label says (`runlabel`).
pub const SHELL_VERBS: &[&str] = &["unshare", "runlabel"];

/// Verbs that get inside a container (or, for `compose`, a service's).
pub const ENTER_VERBS: &[&str] = &["exec", "attach", "cp", "export", "commit", "debug"];

/// Verbs that make a container, which can share a protected one's volumes
/// or namespaces.
pub const CREATE_VERBS: &[&str] = &["run", "create"];

/// The options whose value `container:X` shares the namespace of container X
/// (`--pid container:X`, `--network=container:X`).
pub const NAMESPACE_OPTIONS: &[&str] = &["pid", "ipc", "network", "net", "uts", "userns"];

/// Words that make a name protected, anywhere in it (a substring, lower case).
pub const PROTECTED_WORDS: &[&str] = &["ferrowarden", "vaultwarden", "openbao", "bao", "vault"];

/// Every service, `container_name` and named volume of the compose files in
/// this repository (`docker-compose.yml`, `docker-compose.test.yml`,
/// `docker-compose.test-tls.yml`), which are the containers of Ferrowarden's
/// own deployment. A name holding one of them as whole `-`/`_`/`.`-separated
/// words is protected. A test parses the three files and fails when one of
/// their names is missing here.
pub const DEPLOYMENT_NAMES: &[&str] = &[
    // Services.
    "ferrowarden",
    "ferrowarden-cards",
    "ferrowarden-hidden",
    "ferrowarden-kv",
    "vaultwarden",
    "traefik",
    "internal-certs",
    "kv-server",
    "kv-seed-prep",
    "kv-setup",
    "kv-overpriv",
    "mock-api",
    "notify-sink",
    "vault-setup",
    "vault-seeder",
    "vault-reader",
    // The SSH target of the end-to-end suite (docker/ssh-target.Dockerfile).
    "ssh-target",
    // Makes the key pair of the target's install tickets (#18).
    "install-key-gen",
    // The audit archive's store and its tooling (#35): the S3 gateway that
    // holds the archived journal, the one-shot that makes its bucket, the AWS
    // CLI and the age tools that read it back.
    "seaweedfs",
    "archive-setup",
    "archive-aws",
    "archive-keygen",
    "archive-review",
    "age-tools",
    // Volumes.
    "vaultwarden-data",
    "vaultwarden-test-data",
    "vaultwarden-tls",
    "ferrowarden-keys",
    "ferrowarden-cards-keys",
    "ferrowarden-hidden-keys",
    "ferrowarden-kv-keys",
    "internal-pki",
    "internal-ca-public",
    "kv-server-data",
    "kv-seed",
    "seaweedfs-data",
];

/// The names that are protected besides the fixed ones: the host of the
/// vault endpoint, which the handler reads from the configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProtectedNames {
    /// Lower case; the whole host and its first label.
    extra: Vec<String>,
}

impl ProtectedNames {
    /// The fixed names only.
    pub fn fixed() -> Self {
        Self::default()
    }

    /// The fixed names and the host of each URL given (the Vaultwarden URL
    /// and the KV address): the whole host and its first label. An IP
    /// address, `localhost` and a URL that cannot be read add nothing: they
    /// name no container, and a label such as `192` would refuse harmless
    /// words.
    pub fn from_urls<'a>(urls: impl IntoIterator<Item = &'a str>) -> Self {
        let mut extra: Vec<String> = Vec::new();
        for url in urls {
            let Ok(parsed) = reqwest::Url::parse(url) else {
                continue;
            };
            let Some(host) = parsed.host_str() else {
                continue;
            };
            let host = host.trim_matches(['[', ']']).to_ascii_lowercase();
            if host == "localhost" || host.parse::<std::net::IpAddr>().is_ok() {
                continue;
            }
            let first = host.split('.').next().unwrap_or("").to_string();
            for name in [host, first] {
                if name.len() >= 2 && !extra.contains(&name) {
                    extra.push(name);
                }
            }
        }
        Self { extra }
    }

    /// Does `name` (a container, volume or service) name something protected?
    pub fn is_protected(&self, name: &str) -> bool {
        let name = name.to_ascii_lowercase();
        PROTECTED_WORDS.iter().any(|w| name.contains(w))
            || DEPLOYMENT_NAMES.iter().any(|n| has_whole(&name, n))
            || self.extra.iter().any(|n| has_whole(&name, n))
    }
}

/// Does `hay` hold `needle` as a whole word: the characters on each side, if
/// any, are not letters or digits (`stack-traefik-1` holds `traefik`;
/// `traefiker` does not). Every occurrence is tried, overlapping ones
/// included: a needle such as `a-a` that fails at one place can still stand
/// whole one character later (`xa-a-a`).
fn has_whole(hay: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let bytes = hay.as_bytes();
    let mut from = 0;
    while let Some(found) = hay.get(from..).and_then(|rest| rest.find(needle)) {
        let start = from + found;
        let before = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
        let after = bytes
            .get(start + needle.len())
            .is_none_or(|b| !b.is_ascii_alphanumeric());
        if before && after {
            return true;
        }
        // The next character boundary after `start`.
        from = start + hay[start..].chars().next().map_or(1, char::len_utf8);
    }
    false
}

/// One word of what is checked: a request's argument, or a rule's literal.
#[derive(Clone, Copy)]
enum Arg<'a> {
    Lit(&'a str),
    /// A wildcard of a rule: the request will say what it was.
    Wild,
}

/// How a walk over the words ended early.
enum Stop {
    /// The command is refused.
    Refuse,
    /// A wildcard of a rule stands where the meaning of the words is needed:
    /// nothing more can be said here, the request is checked when it comes.
    GiveUp,
}

type Walk<T> = Result<T, Stop>;

/// Where the walk is in the words.
struct Cursor<'a, 'b> {
    args: &'b [Arg<'a>],
    pos: usize,
}

impl<'a> Cursor<'a, '_> {
    /// The next word, without taking it. `None` at the end.
    fn peek(&self) -> Walk<Option<&'a str>> {
        match self.args.get(self.pos) {
            None => Ok(None),
            Some(Arg::Lit(w)) => Ok(Some(*w)),
            Some(Arg::Wild) => Err(Stop::GiveUp),
        }
    }

    fn take(&mut self) -> Walk<Option<&'a str>> {
        let word = self.peek()?;
        if word.is_some() {
            self.pos += 1;
        }
        Ok(word)
    }

    /// Take the value word of an option, whatever it is (a wildcard is fine:
    /// it is a value).
    fn skip_value(&mut self) {
        if self.pos < self.args.len() {
            self.pos += 1;
        }
    }

    /// The value of an option: inline if it has one, else the next word.
    fn value(&mut self, inline: Option<&'a str>) -> Walk<Option<&'a str>> {
        match inline {
            Some(v) => Ok(Some(v)),
            None => self.take(),
        }
    }
}

/// The options a program takes: which letters and names are booleans and
/// which take a value.
struct Opts {
    short_bool: &'static str,
    short_val: &'static str,
    long_bool: &'static [&'static str],
    long_val: &'static [&'static str],
}

const DOCKER_GLOBALS: Opts = Opts {
    short_bool: "Dvh",
    short_val: "Hcl",
    long_bool: &["debug", "tls", "tlsverify", "version", "help"],
    long_val: &[
        "host",
        "context",
        "config",
        "log-level",
        "tlscacert",
        "tlscert",
        "tlskey",
    ],
};

const PODMAN_GLOBALS: Opts = Opts {
    short_bool: "hvr",
    short_val: "c",
    long_bool: &["help", "version", "remote", "syslog", "transient-store"],
    long_val: &[
        "connection",
        "url",
        "identity",
        "root",
        "runroot",
        "storage-driver",
        "storage-opt",
        "cgroup-manager",
        "log-level",
        "module",
        "conmon",
        "events-backend",
        "hooks-dir",
        "network-backend",
        "network-cmd-path",
        "network-config-dir",
        "imagestore",
        "runtime",
        "runtime-flag",
        "tmpdir",
        "ssh",
        "cdi-spec-dir",
        "db-backend",
        "namespace",
    ],
};

const NERDCTL_GLOBALS: Opts = Opts {
    short_bool: "hv",
    short_val: "Han",
    long_bool: &[
        "debug",
        "debug-full",
        "insecure-registry",
        "experimental",
        "help",
        "version",
        "kube-hide-dupe",
    ],
    long_val: &[
        "host",
        "address",
        "namespace",
        "snapshotter",
        "storage-driver",
        "cni-path",
        "cni-netconfpath",
        "data-root",
        "cgroup-manager",
        "hosts-dir",
        "bridge-ip",
        "userns-remap",
        "cdi-spec-dirs",
        "global-dns",
    ],
};

/// The options before the verb of `docker compose`, `nerdctl compose`,
/// `docker-compose` and `podman-compose`.
const COMPOSE_GLOBALS: Opts = Opts {
    short_bool: "hv",
    short_val: "fpt",
    long_bool: &[
        "help",
        "version",
        "compatibility",
        "dry-run",
        "verbose",
        "no-ansi",
        "no-cleanup",
        "all-resources",
    ],
    long_val: &[
        "file",
        "project-name",
        "project-directory",
        "env-file",
        "profile",
        "ansi",
        "parallel",
        "progress",
        "podman-path",
        "podman-args",
        "podman-pull-args",
        "podman-push-args",
        "podman-build-args",
        "podman-inspect-args",
        "podman-run-args",
        "podman-start-args",
        "podman-stop-args",
        "podman-rm-args",
        "podman-volume-args",
        "in-pod",
        "pod-args",
        "transform_policy",
    ],
};

/// What can stand between `docker container` and its verb.
const GROUP_OPTIONS: Opts = Opts {
    short_bool: "h",
    short_val: "",
    long_bool: &["help"],
    long_val: &[],
};

const EXEC_OPTIONS: Opts = Opts {
    short_bool: "ditT",
    short_val: "euw",
    long_bool: &[
        "detach",
        "interactive",
        "privileged",
        "tty",
        "no-TTY",
        "help",
    ],
    long_val: &[
        "detach-keys",
        "env",
        "env-file",
        "user",
        "workdir",
        "index",
        "preserve-fd",
        "preserve-fds",
    ],
};

const ATTACH_OPTIONS: Opts = Opts {
    short_bool: "",
    short_val: "",
    long_bool: &["no-stdin", "sig-proxy", "help"],
    long_val: &["detach-keys", "index"],
};

const CP_OPTIONS: Opts = Opts {
    short_bool: "aLq",
    short_val: "",
    long_bool: &[
        "archive",
        "follow-link",
        "quiet",
        "overwrite",
        "pause",
        "all",
        "help",
    ],
    long_val: &["index"],
};

const EXPORT_OPTIONS: Opts = Opts {
    short_bool: "",
    short_val: "o",
    long_bool: &["help"],
    long_val: &["output", "index"],
};

const COMMIT_OPTIONS: Opts = Opts {
    short_bool: "pq",
    short_val: "acmf",
    long_bool: &[
        "pause",
        "quiet",
        "squash",
        "include-volumes",
        "no-pause",
        "help",
    ],
    long_val: &[
        "author", "change", "message", "format", "iidfile", "config", "index",
    ],
};

const DEBUG_OPTIONS: Opts = Opts {
    short_bool: "",
    short_val: "ceuw",
    long_bool: &["privileged", "help"],
    long_val: &[
        "shell", "host", "command", "env", "user", "workdir", "password",
    ],
};

/// The options of `docker compose run` that stand before the service.
const COMPOSE_RUN_OPTIONS: Opts = Opts {
    short_bool: "dTPiqt",
    short_val: "eluwvp",
    long_bool: &[
        "detach",
        "no-TTY",
        "rm",
        "service-ports",
        "build",
        "no-deps",
        "quiet-pull",
        "quiet-build",
        "use-aliases",
        "interactive",
        "tty",
        "quiet",
        "help",
    ],
    long_val: &[
        "entrypoint",
        "env",
        "env-from-file",
        "label",
        "name",
        "publish",
        "user",
        "volume",
        "workdir",
        "cap-add",
        "cap-drop",
        "pull",
        "volumes-from",
        "mount",
    ],
};

/// Short options of `run` and `create` that take a value (`-v` is read on its
/// own): the walk stops reading a bundle at one, since the rest is its value.
const CREATE_SHORT_VALUES: &str = "acehlmpuwv";

/// Is `word` an option (it starts with `-` and is more than a lone `-`)?
fn is_option(word: &str) -> bool {
    word.len() > 1 && word.starts_with('-')
}

/// Take the option `word` (already taken) and its value, if `opts` says it
/// has one. An option `opts` does not know refuses: it might take a value.
fn option(cur: &mut Cursor<'_, '_>, word: &str, opts: &Opts) -> Walk<()> {
    if let Some(long) = word.strip_prefix("--") {
        let (name, inline) = match long.split_once('=') {
            Some((n, _)) => (n, true),
            None => (long, false),
        };
        if opts.long_val.contains(&name) {
            if !inline {
                cur.skip_value();
            }
            return Ok(());
        }
        if opts.long_bool.contains(&name) {
            return Ok(());
        }
        return Err(Stop::Refuse);
    }
    let letters = &word[1..];
    for (at, letter) in letters.char_indices() {
        if opts.short_val.contains(letter) {
            if at + letter.len_utf8() == letters.len() {
                cur.skip_value();
            }
            return Ok(());
        }
        if !opts.short_bool.contains(letter) {
            return Err(Stop::Refuse);
        }
    }
    Ok(())
}

/// Skip the options before a verb and take the verb. `None`: the line ends
/// first (`docker --version`).
fn verb<'a>(cur: &mut Cursor<'a, '_>, opts: &Opts) -> Walk<Option<&'a str>> {
    while let Some(word) = cur.peek()? {
        if !is_option(word) {
            break;
        }
        cur.pos += 1;
        option(cur, word, opts)?;
    }
    cur.take()
}

/// [`verb`] for Compose, which also refuses a project name (`-p`,
/// `--project-name`) that names something protected: Compose prefixes every
/// container and volume of a project with its name, so `-p vaultwarden run`
/// starts a service that mounts the vault's volumes.
fn compose_verb<'a>(cur: &mut Cursor<'a, '_>, names: &ProtectedNames) -> Walk<Option<&'a str>> {
    while let Some(word) = cur.peek()? {
        if !is_option(word) {
            break;
        }
        cur.pos += 1;
        match project_name(cur, word) {
            Some(Some(project)) if names.is_protected(project) => return Err(Stop::Refuse),
            Some(_) => {}
            None => option(cur, word, &COMPOSE_GLOBALS)?,
        }
    }
    cur.take()
}

/// When `word` is Compose's project option, its value: `Some(None)` for a
/// wildcard (a rule's `*`, decided when a request fills it) or a line that
/// ends first. `None` when `word` is another option, which [`option`] reads.
fn project_name<'a>(cur: &mut Cursor<'a, '_>, word: &'a str) -> Option<Option<&'a str>> {
    let mut next = || match cur.args.get(cur.pos) {
        Some(Arg::Lit(w)) => {
            cur.pos += 1;
            Some(*w)
        }
        Some(Arg::Wild) => {
            cur.pos += 1;
            None
        }
        None => None,
    };
    if let Some(long) = word.strip_prefix("--") {
        return match long.split_once('=') {
            Some(("project-name", value)) => Some(Some(value)),
            None if long == "project-name" => Some(next()),
            _ => None,
        };
    }
    // `-p NAME`, `-pNAME`, and after boolean letters (`-vp NAME`).
    let letters = &word[1..];
    for (at, letter) in letters.char_indices() {
        if letter == 'p' {
            let rest = &letters[at + 1..];
            return Some(if rest.is_empty() { next() } else { Some(rest) });
        }
        if !COMPOSE_GLOBALS.short_bool.contains(letter) {
            return None;
        }
    }
    None
}

/// Who runs the command line being read.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Family {
    Docker,
    Podman,
    Nerdctl,
    /// `docker-compose` and `podman-compose`: the verbs are compose's.
    Compose,
}

fn globals(family: Family) -> &'static Opts {
    match family {
        Family::Docker => &DOCKER_GLOBALS,
        Family::Podman => &PODMAN_GLOBALS,
        Family::Nerdctl => &NERDCTL_GLOBALS,
        Family::Compose => &COMPOSE_GLOBALS,
    }
}

/// The name a container operand gives: the leading `/` of a name as the
/// runtime prints it is not part of it.
fn container_of(operand: &str) -> &str {
    operand.trim_start_matches('/')
}

/// The container a `cp` operand names, if it names one: `NAME:path` does, a
/// local path (absolute, or without a `:`) does not.
fn cp_container(operand: &str) -> Option<&str> {
    if operand.starts_with('/') {
        return None;
    }
    operand.split_once(':').map(|(name, _)| container_of(name))
}

/// Read the operands of an enter verb, refusing a protected container.
fn enter(cur: &mut Cursor<'_, '_>, verb: &str, names: &ProtectedNames) -> Walk<()> {
    let opts = match verb {
        "exec" => &EXEC_OPTIONS,
        "attach" => &ATTACH_OPTIONS,
        "cp" => &CP_OPTIONS,
        "export" => &EXPORT_OPTIONS,
        "commit" => &COMMIT_OPTIONS,
        _ => &DEBUG_OPTIONS,
    };
    // `cp` names a container at either end; the others, one.
    let wanted = if verb == "cp" { 2 } else { 1 };
    let mut found = 0;
    let mut options_end = false;
    while found < wanted {
        // A wildcard of a rule where `cp` would have an operand or an option
        // is one word of unknown meaning: the words around it are still read.
        if verb == "cp" && matches!(cur.args.get(cur.pos), Some(Arg::Wild)) {
            cur.pos += 1;
            continue;
        }
        let Some(word) = cur.take()? else {
            return Ok(());
        };
        if !options_end && word == "--" {
            options_end = true;
            continue;
        }
        if !options_end && is_option(word) {
            option(cur, word, opts)?;
            continue;
        }
        found += 1;
        let container = if verb == "cp" {
            cp_container(word)
        } else {
            Some(container_of(word))
        };
        if container.is_some_and(|name| names.is_protected(name)) {
            return Err(Stop::Refuse);
        }
    }
    Ok(())
}

/// A volume source (`NAME:/path:ro`, a path, or a lone anonymous path).
fn volume_source(spec: &str) -> &str {
    spec.split(':').next().unwrap_or(spec)
}

/// The fields of a `--mount` value as the runtimes read it: one CSV record
/// (Go's `encoding/csv`, which Docker uses). A field that starts with `"` is
/// quoted, ends at the next lone `"` and may hold `,` and `""` (one quote);
/// any other field ends at the next `,`. `None` for what that reader would
/// refuse (a quote inside an unquoted field, text after a closing quote, a
/// quote that is never closed): a value that cannot be read with certainty is
/// refused, not guessed at.
fn mount_fields(value: &str) -> Option<Vec<String>> {
    let mut fields = Vec::new();
    let mut chars = value.chars().peekable();
    loop {
        let mut field = String::new();
        if chars.peek() == Some(&'"') {
            chars.next();
            loop {
                match chars.next()? {
                    '"' if chars.peek() == Some(&'"') => {
                        chars.next();
                        field.push('"');
                    }
                    '"' => break,
                    c => field.push(c),
                }
            }
            match chars.next() {
                None => {
                    fields.push(field);
                    return Some(fields);
                }
                Some(',') => {}
                Some(_) => return None,
            }
        } else {
            loop {
                match chars.next() {
                    None => {
                        fields.push(field);
                        return Some(fields);
                    }
                    Some(',') => break,
                    Some('"') => return None,
                    Some(c) => field.push(c),
                }
            }
        }
        fields.push(field);
    }
}

/// Does a `--mount` value (`type=volume,source=x,target=/y`, its fields
/// quoted or not) name a protected source? One that cannot be read as the
/// runtime reads it counts as naming one.
fn mount_names_protected(value: &str, names: &ProtectedNames) -> bool {
    let Some(fields) = mount_fields(value) else {
        return true;
    };
    fields.iter().any(|field| {
        field.split_once('=').is_some_and(|(key, v)| {
            matches!(key.trim().to_ascii_lowercase().as_str(), "source" | "src")
                && names.is_protected(volume_source(v))
        })
    })
}

/// The words of a `run`, `create` or `compose run`, all of them: an option
/// cannot hide behind the value of another when every word is read.
fn create(cur: &mut Cursor<'_, '_>, names: &ProtectedNames) -> Walk<()> {
    let protected = |name: &str| names.is_protected(container_of(name));
    while let Some(word) = cur.take()? {
        if word == "--" {
            continue;
        }
        if let Some(long) = word.strip_prefix("--") {
            let (name, inline) = match long.split_once('=') {
                Some((n, v)) => (n, Some(v)),
                None => (long, None),
            };
            let tracked = name == "volumes-from"
                || name == "volume"
                || name == "mount"
                || name == "mount-add"
                || name == "pod"
                || NAMESPACE_OPTIONS.contains(&name);
            if !tracked {
                continue;
            }
            let Some(value) = cur.value(inline)? else {
                continue;
            };
            let refused = match name {
                "volumes-from" => protected(volume_source(value)),
                "volume" => names.is_protected(volume_source(value)),
                "mount" | "mount-add" => mount_names_protected(value, names),
                "pod" => protected(value),
                _ => value.strip_prefix("container:").is_some_and(protected),
            };
            if refused {
                return Err(Stop::Refuse);
            }
        } else if is_option(word) {
            for (at, letter) in word[1..].char_indices() {
                if letter == 'v' {
                    let rest = &word[1 + at + 1..];
                    let inline = (!rest.is_empty()).then(|| rest.strip_prefix('=').unwrap_or(rest));
                    if let Some(value) = cur.value(inline)? {
                        if names.is_protected(volume_source(value)) {
                            return Err(Stop::Refuse);
                        }
                    }
                    break;
                }
                if CREATE_SHORT_VALUES.contains(letter) {
                    break;
                }
            }
        }
    }
    Ok(())
}

/// The service a `compose run` starts: the first word that is not an option
/// or a value of one. Refused when protected, since the new container has the
/// service's volumes.
fn compose_run_service(cur: &mut Cursor<'_, '_>, names: &ProtectedNames) -> Walk<()> {
    let mut options_end = false;
    while let Some(word) = cur.take()? {
        if !options_end && word == "--" {
            options_end = true;
            continue;
        }
        if !options_end && is_option(word) {
            option(cur, word, &COMPOSE_RUN_OPTIONS)?;
            continue;
        }
        return if names.is_protected(word) {
            Err(Stop::Refuse)
        } else {
            Ok(())
        };
    }
    Ok(())
}

/// Act on the verb of a container runtime. `group`: the group word
/// (`compose`, `container`, `service`) already taken, if any.
fn dispatch(
    cur: &mut Cursor<'_, '_>,
    family: Family,
    name: &str,
    names: &ProtectedNames,
    group: Option<&str>,
) -> Walk<()> {
    match name {
        g if GROUP_VERBS.contains(&g) && group.is_none() && family != Family::Compose => {
            let group = g;
            let (opts, family) = if group == "compose" {
                (&COMPOSE_GLOBALS, Family::Compose)
            } else {
                (&GROUP_OPTIONS, family)
            };
            let next = if family == Family::Compose {
                compose_verb(cur, names)?
            } else {
                verb(cur, opts)?
            };
            let Some(next) = next else {
                return Ok(());
            };
            dispatch(cur, family, next, names, Some(group))
        }
        // A swarm service is a container made with the options of `run`.
        "create" | "update" if group == Some("service") => create(cur, names),
        _ if group == Some("service") => Ok(()),
        v if SHELL_VERBS.contains(&v) && family == Family::Podman => Err(Stop::Refuse),
        v if ENTER_VERBS.contains(&v) => enter(cur, v, names),
        "run" if family == Family::Compose => {
            // Two readings of the same words: every option, and the service.
            // A wildcard that ends one still lets the other say no.
            let start = cur.pos;
            let options = create(cur, names);
            cur.pos = start;
            let service = compose_run_service(cur, names);
            match (options, service) {
                (Err(Stop::Refuse), _) | (_, Err(Stop::Refuse)) => Err(Stop::Refuse),
                _ => Ok(()),
            }
        }
        v if CREATE_VERBS.contains(&v) && family != Family::Compose => create(cur, names),
        _ => Ok(()),
    }
}

/// `nsenter` with a target, in any form.
fn nsenter(cur: &mut Cursor<'_, '_>) -> Walk<()> {
    while let Some(word) = cur.take()? {
        if word == "--" {
            return Ok(());
        }
        if let Some(long) = word.strip_prefix("--") {
            let name = long.split('=').next().unwrap_or(long);
            // `--t` is the start of `--target` and of `--time`: refused.
            if (!name.is_empty() && "target".starts_with(name)) || name.starts_with("target") {
                return Err(Stop::Refuse);
            }
        } else if is_option(word) && word[1..].contains('t') {
            return Err(Stop::Refuse);
        }
    }
    Ok(())
}

fn check(args: &[Arg<'_>], names: &ProtectedNames) -> Result<(), Reason> {
    let Some(Arg::Lit(program)) = args.first() else {
        return Ok(());
    };
    let base = base_name(program);
    let mut cur = Cursor { args, pos: 1 };
    let walked = if base == "nsenter" {
        nsenter(&mut cur)
    } else {
        let family = match base {
            _ if !RUNTIMES.contains(&base) => return Ok(()),
            "docker" => Family::Docker,
            "podman" => Family::Podman,
            "nerdctl" => Family::Nerdctl,
            _ => Family::Compose,
        };
        let taken = if family == Family::Compose {
            compose_verb(&mut cur, names)
        } else {
            verb(&mut cur, globals(family))
        };
        taken.and_then(|v| match v {
            Some(v) => dispatch(&mut cur, family, v, names, None),
            None => Ok(()),
        })
    };
    match walked {
        Err(Stop::Refuse) => Err(PROTECTED),
        Ok(()) | Err(Stop::GiveUp) => Ok(()),
    }
}

/// Check the words of a rule being saved. A literal that already names a
/// protected container refuses the rule (`docker exec ferrowarden **`); a
/// `*` or `**` where a name would be is allowed, and [`check_request`]
/// decides what it was filled with. Only the fixed names are known here: the
/// vault endpoint's host is added when a request is checked.
pub fn check_rule(pattern: &[Tok]) -> Result<(), Reason> {
    let args: Vec<Arg<'_>> = pattern
        .iter()
        .map(|t| match t {
            Tok::Lit(text) => Arg::Lit(text),
            Tok::One | Tok::Rest => Arg::Wild,
        })
        .collect();
    check(&args, &ProtectedNames::fixed())
}

/// Check the argv of a request, before anything else is looked at.
pub fn check_request(argv: &[String], names: &ProtectedNames) -> Result<(), Reason> {
    let args: Vec<Arg<'_>> = argv.iter().map(|a| Arg::Lit(a)).collect();
    check(&args, names)
}

#[cfg(test)]
mod tests;
