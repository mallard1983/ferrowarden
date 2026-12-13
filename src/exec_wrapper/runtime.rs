//! Which container runtimes the run user can reach, and what they run
//! (#98, part 2a; docs/design/ssh-v0.5.0.md, "The hard gate").
//!
//! Anyone who can reach a container runtime's API controls every container
//! on the host, so before every run the wrapper looks for each runtime
//! socket the run user can connect to ([`reachable`]), asks the Docker-style
//! ones what they hold ([`holds_protected`]), and checks that the host's
//! Docker and Podman daemons serve only local unix sockets
//! ([`daemons_local_only`]). What to do with the answers is `mod.rs`'s
//! decision, not this module's.
//!
//! Fail closed: anything this module cannot finish (an errno it was not told
//! to expect, data it cannot parse, a bound hit, a deadline) is
//! [`Incomplete`], never "fine". Nothing from the host goes into an error
//! value, and `Incomplete` has no `Display`: refusal texts are fixed and
//! chosen by `mod.rs`.
//!
//! Every path read from the host comes in as a parameter so tests can point
//! at made-up trees.

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
#[cfg(test)]
use std::io::Write;
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::sockets::{
    daemon_json_hosts, parse_net_unix, podman_service, scan_dockerd_args, DockerdArg, JsonHosts,
    NET_UNIX_MAX_BYTES, NET_UNIX_MAX_LINES,
};
use super::unix_http::{self, connect_unix, peer_uid, remaining, Incomplete, Response};
#[cfg(test)]
use super::unix_http::{decode_chunked, parse_response};

use serde::Deserialize;

/// Who serves a socket the run user could connect to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Owner {
    /// The server's `SO_PEERCRED` uid is the run user's own.
    Own,
    /// Anyone else (root, usually).
    Other,
}

/// What can be asked over a reachable socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Api {
    /// The Docker Engine API (Docker, and Podman's compatible API).
    Docker,
    /// A runtime socket whose contents this module cannot list (containerd,
    /// CRI-O, BuildKit, cri-dockerd speak gRPC). Reaching one is enough for
    /// `mod.rs` to decide; [`holds_protected`] refuses to guess.
    Unlistable,
}

/// One runtime socket the run user can connect to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Runtime {
    pub path: PathBuf,
    pub owner: Owner,
    pub api: Api,
    /// The uid `SO_PEERCRED` gave for the listener: every later connection
    /// to `path` must show the same, so what is listed is what was judged.
    pub peer: u32,
}

/// Well-known socket paths. `{uid}` is the run user's uid; [`candidates`]
/// fills it in.
pub(super) const SOCKET_CANDIDATES: &[&str] = &[
    "/run/docker.sock",
    "/var/run/docker.sock",
    "/run/podman/podman.sock",
    "/run/containerd/containerd.sock",
    "/run/k3s/containerd/containerd.sock",
    "/run/crio/crio.sock",
    "/run/buildkit/buildkitd.sock",
    "/run/cri-dockerd.sock",
    "/run/user/{uid}/docker.sock",
    "/run/user/{uid}/podman/podman.sock",
    "/run/user/{uid}/buildkit/buildkitd.sock",
    "/run/user/{uid}/containerd/containerd.sock",
];

/// [`SOCKET_CANDIDATES`] for one run user.
pub(super) fn candidates(uid: u32) -> Vec<PathBuf> {
    let uid = uid.to_string();
    SOCKET_CANDIDATES
        .iter()
        .map(|c| PathBuf::from(c.replace("{uid}", &uid)))
        .collect()
}

/// Most bytes of an API response read (headers and body). A host with so
/// many containers that the list is larger is not one we can judge.
pub(super) const RESPONSE_CAP: usize = 16 * 1024 * 1024;
/// Most bytes of `daemon.json` read.
pub(super) const DAEMON_JSON_MAX: usize = 1024 * 1024;
/// Most entries of the process directory looked at.
pub(super) const PROC_MAX_ENTRIES: usize = 100_000;
/// Most bytes of one `cmdline` read.
pub(super) const CMDLINE_MAX: usize = 1024 * 1024;
/// Most bytes of one `comm` read (the kernel keeps 16).
const COMM_MAX: usize = 4096;
/// The most of a process's `/proc/<pid>/status` or `environ` read.
const PROC_FILE_MAX: usize = 1024 * 1024;

/// Image repositories of the secrets stores whose containers must never sit
/// on a host the run user can reach a runtime on, as registry-less,
/// tag-less paths (see [`normalise_image`]). A `*/` entry matches that last
/// path component in any namespace (so a fork or a private registry's copy of
/// Ferrowarden counts).
pub(super) const PROTECTED_IMAGES: &[&str] = &[
    "vaultwarden/server",
    "openbao/openbao",
    "hashicorp/vault",
    "library/vault",
    "*/ferrowarden",
];

/// Label that marks a container or volume as protected by its owner.
const LABEL_PROTECTED: &str = "ferrowarden.protected";
/// The label Compose puts on every container and volume of a project, with
/// the project's name. A project named like a secrets store (`vault`,
/// `vaultwarden`) is protected as a whole: its volumes keep the label after
/// its containers are gone, and an explicit `name:` or a project called
/// `vault` (whose volumes are `vault_data`, which no name pattern matches)
/// would otherwise leave them unprotected.
const LABEL_COMPOSE_PROJECT: &str = "com.docker.compose.project";

// ---------------------------------------------------------------------------
// Sockets
// ---------------------------------------------------------------------------

/// Reads a file whole, failing if it is longer than `max`. A too-long file
/// is an `InvalidData` error with no OS errno, so callers can tell it from
/// a missing file.
fn read_capped(path: &Path, max: usize) -> io::Result<Vec<u8>> {
    // Non-blocking, so a FIFO put where a file is expected cannot hold the
    // wrapper (and the run user's lock) in `open`; then only a regular file
    // is read. (`/proc` files are regular files.)
    let file = super::sys::open_read_nonblocking(path)?;
    if !file.metadata()?.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let mut data = Vec::new();
    file.take(max as u64 + 1).read_to_end(&mut data)?;
    if data.len() > max {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "too long"));
    }
    Ok(data)
}

// ---------------------------------------------------------------------------
// reachable
// ---------------------------------------------------------------------------

fn api_of(path: &Path) -> Api {
    match path.file_name().and_then(OsStr::to_str) {
        Some("docker.sock" | "podman.sock") => Api::Docker,
        _ => Api::Unlistable,
    }
}

/// Every container-runtime socket the user `uid` can connect to: the
/// `candidates` plus the listening runtime-named sockets in `net_unix` (the
/// text of `/proc/net/unix`). `timeout` bounds the whole call: connections
/// get what is left of it, and past it the answer is `Incomplete`.
pub(super) fn reachable(
    uid: u32,
    candidates: &[PathBuf],
    net_unix: &Path,
    timeout: Duration,
) -> Result<Vec<Runtime>, Incomplete> {
    let deadline = Instant::now() + timeout;
    let data = read_capped(net_unix, NET_UNIX_MAX_BYTES).map_err(|_| Incomplete)?;
    let listed = parse_net_unix(&data, NET_UNIX_MAX_LINES)?;

    let mut seen = HashSet::new();
    let mut paths = Vec::new();
    for p in candidates.iter().cloned().chain(listed) {
        if seen.insert(p.clone()) {
            paths.push(p);
        }
    }

    let mut out = Vec::new();
    for path in paths {
        let Some(fd) = connect_unix(&path, remaining(deadline)?)? else {
            continue;
        };
        let peer = peer_uid(&fd)?;
        let owner = if peer == uid {
            Owner::Own
        } else {
            Owner::Other
        };
        // `fd` closes here: `holds_protected` opens its own connections, and
        // checks that each one is served by the same uid.
        let api = api_of(&path);
        out.push(Runtime {
            path,
            owner,
            api,
            peer,
        });
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// holds_protected
// ---------------------------------------------------------------------------

/// One `GET` over the runtime's socket; a listener served by another uid
/// than the one [`reachable`] judged (the socket was replaced since) is
/// `Incomplete`.
fn http_get(
    rt: &Runtime,
    target: &str,
    deadline: Instant,
    cap: usize,
) -> Result<Response, Incomplete> {
    unix_http::http_get(&rt.path, rt.peer, target, deadline, cap)
}
/// `GET target`, which must answer 200 with JSON of type `T`.
fn get_json<T: serde::de::DeserializeOwned>(
    rt: &Runtime,
    target: &str,
    deadline: Instant,
    cap: usize,
) -> Result<T, Incomplete> {
    let resp = http_get(rt, target, deadline, cap)?;
    if resp.status != 200 {
        return Err(Incomplete);
    }
    serde_json::from_slice(&resp.body).map_err(|_| Incomplete)
}

type Labels = Option<HashMap<String, String>>;

#[derive(Deserialize, Default)]
#[serde(default)]
struct ContainerEntry {
    #[serde(rename = "Image")]
    image: Option<String>,
    #[serde(rename = "ImageID")]
    image_id: Option<String>,
    #[serde(rename = "Labels")]
    labels: Labels,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ImageInspect {
    #[serde(rename = "RepoTags")]
    repo_tags: Option<Vec<String>>,
    #[serde(rename = "RepoDigests")]
    repo_digests: Option<Vec<String>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct VolumeList {
    #[serde(rename = "Volumes")]
    volumes: Option<Vec<VolumeEntry>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct VolumeEntry {
    #[serde(rename = "Name")]
    name: Option<String>,
    #[serde(rename = "Labels")]
    labels: Labels,
}

/// An image reference reduced to its repository path: no `@digest`, no
/// `:tag`, no registry, and `library/` in front of a single component.
/// Lower-cased (Docker's own names are, so a differently-cased reference is
/// no reason to look away).
pub(super) fn normalise_image(reference: &str) -> String {
    let lower = reference.to_ascii_lowercase();
    let mut s = lower.split('@').next().unwrap_or("");
    // A ':' after the last '/' is a tag; one before it is a registry port.
    let last_slash = s.rfind('/').map_or(0, |i| i + 1);
    if let Some(colon) = s[last_slash..].find(':') {
        s = &s[..last_slash + colon];
    }
    let mut parts: Vec<&str> = s.split('/').collect();
    if parts.len() > 1 {
        let first = parts[0];
        if first.contains('.') || first.contains(':') || first == "localhost" {
            parts.remove(0);
        }
    }
    if parts.len() == 1 {
        parts.insert(0, "library");
    }
    parts.join("/")
}

/// Whether an image reference names a protected image.
pub(super) fn is_protected_image(reference: &str) -> bool {
    let repo = normalise_image(reference);
    let last = repo.rsplit('/').next().unwrap_or("");
    PROTECTED_IMAGES.iter().any(|p| match p.strip_prefix("*/") {
        Some(component) => last == component,
        None => repo == *p,
    })
}

/// Whether a name is an image id (`sha256:<hex>` or bare 12 to 64 hex
/// digits) rather than a name.
fn is_image_id(s: &str) -> bool {
    let hex = s.strip_prefix("sha256:").unwrap_or(s);
    (12..=64).contains(&hex.len()) && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

fn label_protected(labels: &Labels) -> bool {
    let Some(labels) = labels.as_ref() else {
        return false;
    };
    labels.get(LABEL_PROTECTED).is_some_and(|v| v == "true")
        || labels
            .get(LABEL_COMPOSE_PROJECT)
            .is_some_and(|p| volume_name_protected(p))
}

/// The fixed volume-name patterns of secrets stores.
pub(super) fn volume_name_protected(name: &str) -> bool {
    name.starts_with("ferrowarden")
        || name.starts_with("vaultwarden")
        || name.starts_with("openbao")
        || name == "vault"
        || name.starts_with("vault-")
        || name.ends_with("-vault")
        || name.ends_with("_vault")
}

/// The image names behind a container whose `Image` is an id: the tags and
/// digests of that image. An image the daemon no longer knows (404) has no
/// names, so only labels decide for its containers.
fn image_names(
    rt: &Runtime,
    id: &str,
    deadline: Instant,
    cap: usize,
) -> Result<Vec<String>, Incomplete> {
    let resp = http_get(rt, &format!("/images/{id}/json"), deadline, cap)?;
    match resp.status {
        404 => Ok(Vec::new()),
        200 => {
            let inspect: ImageInspect =
                serde_json::from_slice(&resp.body).map_err(|_| Incomplete)?;
            Ok(inspect
                .repo_tags
                .unwrap_or_default()
                .into_iter()
                .chain(inspect.repo_digests.unwrap_or_default())
                .collect())
        }
        _ => Err(Incomplete),
    }
}

/// Whether the runtime runs or holds anything protected: a container of a
/// protected image or label, or a volume of a protected label or name. Only
/// for [`Api::Docker`]; any other runtime is `Incomplete` (we cannot list
/// it). `timeout` bounds the whole call.
///
/// The compose-project rule (a container or volume in the compose project of
/// a protected container is protected) needs no code of its own: such a
/// project exists only if a container is already protected, which already
/// answers `true`, so the function returns at the first protected container.
/// A project whose own name matches the fixed name patterns is protected by
/// its label, containers and volumes alike, whether or not a container of
/// it is left.
pub(super) fn holds_protected(rt: &Runtime, timeout: Duration) -> Result<bool, Incomplete> {
    holds_protected_with(rt, Instant::now() + timeout, RESPONSE_CAP)
}

fn holds_protected_with(rt: &Runtime, deadline: Instant, cap: usize) -> Result<bool, Incomplete> {
    if rt.api != Api::Docker {
        return Err(Incomplete);
    }
    let containers: Option<Vec<ContainerEntry>> =
        get_json(rt, "/containers/json?all=1", deadline, cap)?;
    // Whether each image id is protected, worked out once for all the
    // containers that use it.
    let mut image_cache: HashMap<String, bool> = HashMap::new();
    for c in containers.unwrap_or_default() {
        remaining(deadline)?;
        if label_protected(&c.labels) {
            return Ok(true);
        }
        let image = c.image.as_deref().unwrap_or("");
        if !is_image_id(image) {
            if is_protected_image(image) {
                return Ok(true);
            }
            continue;
        }
        // The daemon gave an id, not a name: ask which names the image has.
        // The id goes into a request path, so only an id-shaped value is
        // allowed there.
        let id = match c.image_id.as_deref() {
            Some(i) if is_image_id(i) => i,
            _ => image,
        };
        let protected = match image_cache.get(id) {
            Some(p) => *p,
            None => {
                let names = image_names(rt, id, deadline, cap)?;
                let p = names.iter().any(|n| is_protected_image(n));
                image_cache.insert(id.to_owned(), p);
                p
            }
        };
        if protected {
            return Ok(true);
        }
    }

    // `Volumes` is `null` for none; a body without the member at all is not
    // an answer to this question.
    let volumes: serde_json::Value = get_json(rt, "/volumes", deadline, cap)?;
    let member = volumes
        .as_object()
        .and_then(|o| o.get("Volumes"))
        .ok_or(Incomplete)?;
    let volumes: VolumeList =
        serde_json::from_value(serde_json::json!({ "Volumes": member })).map_err(|_| Incomplete)?;
    for v in volumes.volumes.unwrap_or_default() {
        if label_protected(&v.labels) || volume_name_protected(v.name.as_deref().unwrap_or("")) {
            return Ok(true);
        }
    }
    Ok(false)
}

// ---------------------------------------------------------------------------
// daemons_local_only
// ---------------------------------------------------------------------------

/// A host the daemon listens on that stays on this machine.
///
/// `fd://` is a socket systemd handed over, which may as well be TCP: a host
/// that uses one sets `uses_fd`, and the socket unit is checked after.
fn local_host(h: &str, uses_fd: &mut bool) -> bool {
    if h.starts_with("fd://") {
        *uses_fd = true;
    }
    h.starts_with("unix://") || h.starts_with("fd://")
}

/// Whether the daemon's `hosts` in `daemon.json` are all local. A missing
/// file says nothing; one that is there must be an object whose `hosts`
/// (if present) is an array of local host strings.
///
/// `missing_ok`: the default file may be absent (the daemon then has no
/// configuration file); a `--config-file` a running daemon names may not,
/// since the daemon read its hosts from it and they cannot be seen now.
fn daemon_json_local(
    path: &Path,
    missing_ok: bool,
    uses_fd: &mut bool,
) -> Result<bool, Incomplete> {
    let data = match read_capped(path, DAEMON_JSON_MAX) {
        Ok(d) => d,
        Err(e) if missing_ok && e.raw_os_error() == Some(libc::ENOENT) => return Ok(true),
        Err(_) => return Err(Incomplete),
    };
    Ok(match daemon_json_hosts(&data)? {
        JsonHosts::Absent => true,
        JsonHosts::NotAList => false,
        JsonHosts::List(hosts) => hosts
            .iter()
            .all(|h| h.as_deref().is_some_and(|h| local_host(h, uses_fd))),
    })
}

/// Whether `dockerd`'s command line gives only local `-H`/`--host` values.
/// `named_config` is set when it names a `--config-file`, which the daemon
/// then reads in place of its default one.
fn dockerd_args_local(
    args: &[&[u8]],
    uses_fd: &mut bool,
    named_config: &mut bool,
) -> Result<bool, Incomplete> {
    scan_dockerd_args(args, &mut |arg| match arg {
        // Another configuration file than the default one: its `hosts` count
        // as much as the command line's.
        DockerdArg::ConfigFile(config) => {
            *named_config = true;
            // Relative to the daemon's working directory, which is not ours
            // to know.
            if config.first() != Some(&b'/') {
                return Err(Incomplete);
            }
            daemon_json_local(Path::new(OsStr::from_bytes(config)), false, uses_fd)
        }
        DockerdArg::Host(host) => {
            if host.starts_with(b"fd://") {
                *uses_fd = true;
            }
            Ok(host.starts_with(b"unix://") || host.starts_with(b"fd://"))
        }
    })
}

/// The value of `name` in a NUL-separated environment block.
fn environ_var<'a>(environ: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    environ.split(|b| *b == 0).find_map(|e| {
        e.strip_prefix(name)
            .and_then(|rest| rest.strip_prefix(b"="))
    })
}

/// The default configuration file of the `dockerd` in `/proc` entry `dir`
/// that names no `--config-file`, when it is not the system one: a daemon
/// under RootlessKit (`ROOTLESSKIT_STATE_DIR` in its environment) reads
/// `$XDG_CONFIG_HOME/docker/daemon.json`, or `$HOME/.config/docker/...`.
/// A root daemon reads the system file, which is judged on its own.
///
/// Another user's process does not show its environment: such a daemon's
/// configuration cannot be seen, and the check is `Incomplete`. `Ok(None)`
/// when the process has exited meanwhile, or reads the system file.
fn rootless_daemon_json(dir: &Path) -> Result<Option<PathBuf>, Incomplete> {
    let vanished = |e: &io::Error| matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ESRCH));
    let status = match read_capped(&dir.join("status"), PROC_FILE_MAX) {
        Ok(s) => s,
        Err(e) if vanished(&e) => return Ok(None),
        Err(_) => return Err(Incomplete),
    };
    let status = std::str::from_utf8(&status).map_err(|_| Incomplete)?;
    // `Uid:` real, effective, saved, filesystem.
    let real_uid = status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .and_then(|v| v.split_whitespace().next())
        .ok_or(Incomplete)?;
    if real_uid == "0" {
        return Ok(None);
    }
    let environ = match read_capped(&dir.join("environ"), PROC_FILE_MAX) {
        Ok(e) => e,
        Err(e) if vanished(&e) => return Ok(None),
        Err(_) => return Err(Incomplete),
    };
    if environ_var(&environ, b"ROOTLESSKIT_STATE_DIR").is_none() {
        return Ok(None);
    }
    let base = match environ_var(&environ, b"XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        Some(x) => PathBuf::from(std::ffi::OsStr::from_bytes(x)),
        None => {
            let home = environ_var(&environ, b"HOME")
                .filter(|v| !v.is_empty())
                .ok_or(Incomplete)?;
            Path::new(std::ffi::OsStr::from_bytes(home)).join(".config")
        }
    };
    if !base.is_absolute() {
        return Err(Incomplete);
    }
    Ok(Some(base.join("docker/daemon.json")))
}

/// Whether a `podman system service` command line is free of a TCP listener.
fn podman_args_local(args: &[&[u8]]) -> bool {
    !podman_service(args) || !args.iter().any(|a| a.starts_with(b"tcp:"))
}

/// Whether every API endpoint the host's Docker and Podman daemons serve is
/// a local unix socket: no `tcp://` in `daemon_json`, in the `-H`/`--host`
/// of a running `dockerd`, or in the arguments of a running
/// `podman system service` (found by scanning `proc_root`, normally
/// `/proc`). A TCP endpoint is a runtime the socket checks cannot see.
///
/// A rootless `dockerd` (under RootlessKit) that names no `--config-file`
/// reads its user's own file instead ([`rootless_daemon_json`]), which is
/// judged too; one whose environment cannot be read is `Incomplete`.
///
/// `daemon_json` is judged even when every running `dockerd` names another
/// file: a `dockerd` started later (by systemd on the first connection to
/// its socket, or by hand) reads it unless told otherwise, so a TCP host in
/// it is an API the host can serve.
///
/// A process that exits during the scan is skipped. A `/proc` mounted with
/// `hidepid=invisible` (2) hides every other user's process, a root `dockerd`
/// included, so a scan of it would find nothing and pass: such a `/proc` is
/// recognised by pid 1 being absent, and the check is `Incomplete`. With
/// `hidepid=noaccess` (1) the entries show but cannot be read, which is
/// `Incomplete` below.
pub(super) fn daemons_local_only(
    proc_root: &Path,
    daemon_json: &Path,
    systemd: &Systemd,
    gone: &dyn Fn() -> bool,
) -> Result<bool, Incomplete> {
    let mut uses_fd = false;
    if !daemon_json_local(daemon_json, true, &mut uses_fd)? {
        return Ok(false);
    }
    match std::fs::symlink_metadata(proc_root.join("1")) {
        Ok(_) => {}
        Err(_) => return Err(Incomplete),
    }
    let entries = std::fs::read_dir(proc_root).map_err(|_| Incomplete)?;
    let vanished = |e: &io::Error| matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ESRCH));
    for (n, entry) in entries.enumerate() {
        if n >= PROC_MAX_ENTRIES {
            return Err(Incomplete);
        }
        let entry = entry.map_err(|_| Incomplete)?;
        let name = entry.file_name();
        let bytes = name.as_bytes();
        if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
            continue;
        }
        let dir = entry.path();
        let comm = match read_capped(&dir.join("comm"), COMM_MAX) {
            Ok(c) => c,
            Err(e) if vanished(&e) => continue,
            Err(_) => return Err(Incomplete),
        };
        let comm = comm.strip_suffix(b"\n").unwrap_or(&comm);
        if comm != b"dockerd" && comm != b"podman" {
            continue;
        }
        let cmdline = match read_capped(&dir.join("cmdline"), CMDLINE_MAX) {
            Ok(c) => c,
            Err(e) if vanished(&e) => continue,
            Err(_) => return Err(Incomplete),
        };
        let mut args: Vec<&[u8]> = cmdline.split(|b| *b == 0).collect();
        // The line ends with a NUL, which leaves one empty piece.
        if args.last().is_some_and(|a| a.is_empty()) {
            args.pop();
        }
        let local = if comm == b"dockerd" {
            let mut named_config = false;
            dockerd_args_local(&args, &mut uses_fd, &mut named_config)?
                && (named_config
                    || match rootless_daemon_json(&dir)? {
                        Some(own) => daemon_json_local(&own, true, &mut uses_fd)?,
                        None => true,
                    })
        } else {
            podman_args_local(&args)
        };
        if !local {
            return Ok(false);
        }
    }
    // The sockets systemd opens for the runtimes. Whether or not the daemon
    // runs now: systemd listens itself and starts the daemon on the first
    // connection, so a TCP `ListenStream=` is an API whatever the daemon's
    // own `hosts` say.
    socket_units_local(systemd, uses_fd, gone)
}
/// How to ask systemd about its socket units.
#[derive(Debug, Clone)]
pub(crate) struct Systemd {
    /// Present when systemd is the init system (`sd_booted(3)`):
    /// `/run/systemd/system`.
    pub booted: PathBuf,
    /// Where `systemctl` may be, first found is used.
    pub systemctl: Vec<PathBuf>,
    /// Where `busctl` may be, first found is used.
    pub busctl: Vec<PathBuf>,
    /// Bounds the whole scan: every call it makes.
    pub timeout: Duration,
}

impl Systemd {
    pub(super) fn host(timeout: Duration) -> Self {
        Self {
            booted: PathBuf::from("/run/systemd/system"),
            systemctl: vec![
                PathBuf::from("/usr/bin/systemctl"),
                PathBuf::from("/bin/systemctl"),
            ],
            busctl: vec![
                PathBuf::from("/usr/bin/busctl"),
                PathBuf::from("/bin/busctl"),
            ],
            timeout,
        }
    }
}

/// The services of the runtimes themselves.
const RUNTIME_SERVICES: &[&str] = &["docker.service", "podman.service"];

/// The programs that serve a runtime's API.
const RUNTIME_PROGRAMS: &[&str] = &["dockerd", "podman"];

/// Most bytes read from one tool.
const TOOL_MAX: usize = 4 * 1024 * 1024;

/// The instance name used to ask about a template service.
const TEMPLATE_PROBE: &str = "ferrowarden-exec-check";

/// Runs the first of `candidates` that exists with `args` and returns what
/// it printed. The environment is cleared, so no variable of the run user's
/// (`DBUS_SYSTEM_BUS_ADDRESS`, `SYSTEMD_*`) can point it at another bus or
/// change its output. `deadline` bounds both the process and its output: a
/// descendant still holding the pipe does not hold the wrapper. `gone` is
/// asked while it waits: once the caller has hung up, the tool is stopped
/// and the answer is `Incomplete` (the caller tells the two apart).
fn run_tool(
    candidates: &[PathBuf],
    args: &[&str],
    deadline: Instant,
    gone: &dyn Fn() -> bool,
) -> Result<Vec<u8>, Incomplete> {
    use std::process::{Command, Stdio};
    let program = candidates.iter().find(|p| p.is_file()).ok_or(Incomplete)?;
    remaining(deadline)?;
    let mut child = Command::new(program)
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| Incomplete)?;
    let mut stdout = child.stdout.take().ok_or(Incomplete)?;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut data = Vec::new();
        let r = (&mut stdout)
            .take(TOOL_MAX as u64 + 1)
            .read_to_end(&mut data)
            .map(|_| data);
        let _ = tx.send(r);
    });
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline && !gone() => {
                std::thread::sleep(Duration::from_millis(5));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Incomplete);
            }
        }
    };
    // The output, in short waits, so a hangup is seen here too (a
    // descendant may hold the pipe after the tool itself has exited).
    let data = loop {
        let left = remaining(deadline)?;
        match rx.recv_timeout(left.min(Duration::from_millis(5))) {
            Ok(r) => break r.map_err(|_| Incomplete)?,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) if !gone() => {}
            Err(_) => return Err(Incomplete),
        }
    };
    if !status.success() || data.len() > TOOL_MAX {
        return Err(Incomplete);
    }
    Ok(data)
}

/// `systemctl show --property=Id,Listen,Triggers -- *.socket`: one map of
/// property to values per loaded socket unit. Only these properties are
/// asked for, since their values (addresses and unit names) cannot hold a
/// line break, so every line is one `key=value`; anything else is
/// `Incomplete`.
fn socket_records(
    systemd: &Systemd,
    deadline: Instant,
    gone: &dyn Fn() -> bool,
) -> Result<Vec<HashMap<String, Vec<String>>>, Incomplete> {
    let data = run_tool(
        &systemd.systemctl,
        &[
            "show",
            "--no-pager",
            "--property=Id,Listen,Triggers",
            "--",
            "*.socket",
        ],
        deadline,
        gone,
    )?;
    let text = std::str::from_utf8(&data).map_err(|_| Incomplete)?;
    let mut records = Vec::new();
    let mut record: HashMap<String, Vec<String>> = HashMap::new();
    for line in text.lines() {
        if line.is_empty() {
            if !record.is_empty() {
                records.push(std::mem::take(&mut record));
            }
            continue;
        }
        let (k, v) = line.split_once('=').ok_or(Incomplete)?;
        record.entry(k.to_owned()).or_default().push(v.to_owned());
    }
    if !record.is_empty() {
        records.push(record);
    }
    Ok(records)
}

/// A unit's D-Bus object path: its name with every byte that is not an
/// ASCII letter or digit (and a leading digit) written `_xx` in hex, as
/// systemd does (`sd_bus_path_encode`).
pub(super) fn unit_object_path(name: &str) -> String {
    let mut out = String::from("/org/freedesktop/systemd1/unit/");
    for (i, b) in name.bytes().enumerate() {
        if b.is_ascii_alphabetic() || (b.is_ascii_digit() && i > 0) {
            out.push(b as char);
        } else {
            out.push_str(&format!("_{b:02x}"));
        }
    }
    out
}

/// The `ExecStart` property of a service, as `busctl --json=short` gives
/// it: `{"type":"a(sasbttttuii)","data":[[path, argv, ...], ...]}`.
#[derive(Deserialize)]
struct ExecStartProperty {
    #[serde(rename = "type")]
    kind: String,
    data: Vec<Vec<serde_json::Value>>,
}

/// Whether service `name` runs a runtime: one of [`RUNTIME_SERVICES`], or
/// one whose `ExecStart` program is one of [`RUNTIME_PROGRAMS`]. The program
/// paths come from systemd over D-Bus as JSON, exactly as systemd resolved
/// them (no display text to split). A service systemd does not know has no
/// program to run.
fn runtime_service(
    systemd: &Systemd,
    name: &str,
    deadline: Instant,
    gone: &dyn Fn() -> bool,
) -> Result<bool, Incomplete> {
    if RUNTIME_SERVICES.contains(&name) {
        return Ok(true);
    }
    let path = unit_object_path(name);
    let data = run_tool(
        &systemd.busctl,
        &[
            "--system",
            "--json=short",
            "get-property",
            "org.freedesktop.systemd1",
            &path,
            "org.freedesktop.systemd1.Service",
            "ExecStart",
        ],
        deadline,
        gone,
    )?;
    let prop: ExecStartProperty = serde_json::from_slice(&data).map_err(|_| Incomplete)?;
    if !prop.kind.starts_with("a(sasb") {
        return Err(Incomplete);
    }
    let mut runs = false;
    for entry in &prop.data {
        // The first member of each entry is the program's path.
        let program = entry
            .first()
            .and_then(serde_json::Value::as_str)
            .ok_or(Incomplete)?;
        runs |= RUNTIME_PROGRAMS.contains(&program.rsplit('/').next().unwrap_or(""));
    }
    Ok(runs)
}

/// Whether a `Listen=` address is a local socket: a path (a unix socket,
/// FIFO or special file) or an abstract socket. A port, an IP address,
/// `vsock:` or a netlink family is not.
fn local_listener(value: &str) -> bool {
    value.starts_with('/') || value.starts_with('@')
}

/// One loaded socket unit: what it listens on and which services it starts.
struct SocketUnit {
    listens: Option<Vec<String>>,
    services: Vec<String>,
}

/// Whether every socket that systemd holds for a runtime listens only
/// locally. systemd is asked for every loaded socket unit (`systemctl
/// show`), with what it listens on and which service it starts: its
/// effective configuration, with every unit directory, generator, drop-in,
/// template instance and specifier applied, rather than a reading of the
/// files. A socket serves a runtime when the service it starts (its
/// `Triggers`; for an `Accept=yes` socket, an instance of `<name>@.service`)
/// is `docker.service` or `podman.service`, or runs `dockerd` or `podman`
/// ([`runtime_service`], asked only where it matters: a socket that
/// listens beyond a local socket, or a daemon told `fd://` with no runtime
/// socket found by name). Sockets of other services (an `ssh.socket` on
/// port 22) are not judged; a runtime socket whose listeners are not
/// reported cannot be.
///
/// On a host not booted with systemd there are no such sockets, but then a
/// daemon told `fd://` has listeners this cannot see. On one booted with it,
/// a tool that cannot be asked (no system bus) is `Incomplete`.
fn socket_units_local(
    systemd: &Systemd,
    uses_fd: bool,
    gone: &dyn Fn() -> bool,
) -> Result<bool, Incomplete> {
    match std::fs::symlink_metadata(&systemd.booted) {
        Ok(_) => {}
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
            return if uses_fd { Err(Incomplete) } else { Ok(true) };
        }
        Err(_) => return Err(Incomplete),
    }
    // One deadline for the whole scan, however many services it asks about.
    let deadline = Instant::now() + systemd.timeout;
    let mut sockets = Vec::new();
    for record in socket_records(systemd, deadline, gone)? {
        let id = record.get("Id").and_then(|v| v.first()).ok_or(Incomplete)?;
        let mut services: Vec<String> = record
            .get("Triggers")
            .into_iter()
            .flatten()
            .flat_map(|v| v.split_whitespace())
            .map(str::to_owned)
            .collect();
        if services.is_empty() {
            let stem = id.strip_suffix(".socket").ok_or(Incomplete)?;
            services.push(format!("{stem}@{TEMPLATE_PROBE}.service"));
        }
        let listens = record.get("Listen").map(|v| {
            v.iter()
                .map(|l| {
                    l.rsplit_once(" (")
                        .map_or(l.as_str(), |(a, _)| a)
                        .to_owned()
                })
                .collect()
        });
        sockets.push(SocketUnit { listens, services });
    }
    let by_name = |u: &SocketUnit| {
        u.services
            .iter()
            .any(|s| RUNTIME_SERVICES.contains(&s.as_str()))
    };
    let remote = |u: &SocketUnit| {
        u.listens
            .as_ref()
            .is_none_or(|l| l.iter().any(|a| !local_listener(a)))
    };
    let fd_unresolved = uses_fd && !sockets.iter().any(by_name);
    let mut classified: HashMap<String, bool> = HashMap::new();
    let mut found = false;
    for unit in &sockets {
        let runtime = if by_name(unit) {
            true
        } else if remote(unit) || fd_unresolved {
            let mut any = false;
            for s in &unit.services {
                let r = match classified.get(s) {
                    Some(r) => *r,
                    None => {
                        let r = runtime_service(systemd, s, deadline, gone)?;
                        classified.insert(s.clone(), r);
                        r
                    }
                };
                any |= r;
            }
            any
        } else {
            false
        };
        if !runtime {
            continue;
        }
        found = true;
        let Some(listens) = &unit.listens else {
            return Err(Incomplete);
        };
        if listens.iter().any(|a| !local_listener(a)) {
            return Ok(false);
        }
    }
    if uses_fd && !found {
        return Err(Incomplete);
    }
    Ok(true)
}

#[cfg(test)]
mod tests;
