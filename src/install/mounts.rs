//! The container mount check: the installer refuses to write a path that any
//! container's mount covers, running or stopped (docs/design/ssh-v0.5.0.md,
//! "Protected paths"). A running container could read the file before a
//! recheck stopped it, and a stopped one with a restart policy starts again
//! when the daemon restarts.
//!
//! For each runtime socket that exists: a Docker-API one (Docker, Podman) is
//! asked, as root, for `GET /containers/json?all=1`, and every container's
//! `Mounts[].Source` is compared with the path: a source that is the path or
//! any directory above it (`/` included) covers it, and so is one that shows
//! the path under another name: a directory of the host can be mounted in two
//! places ([`super::mountinfo`]). A socket that exists but
//! cannot be asked, and one that speaks gRPC only (containerd, CRI-O,
//! BuildKit, cri-dockerd), cannot be listed, so the answer is "unknown" and
//! the write is refused, unless the operator has said in `install.conf` that
//! it runs only what a Docker-API runtime lists (`runtime-via-docker <path>`:
//! Docker's own containerd): then it is passed over, provided at least one
//! Docker-API socket was successfully asked in the same call. Containers
//! started on such a runtime directly (`ctr`, `nerdctl`) are not seen.
//!
//! A container's *named volume* is asked about too (`GET /volumes/<name>`): a
//! `local` volume made with the `bind` option or `type=none` is a host
//! directory (its `device` option) and is compared like a bind source; a
//! volume of any other driver can map host paths the installer cannot see, so
//! it is "unknown"; a plain `local` volume is the runtime's own storage under
//! its data directory, outside every allow root, and passes. A volume that
//! cannot be inspected is "unknown".
//!
//! The sockets are the fixed list ([`fixed_sockets`]), every listening
//! socket in `/proc/net/unix` whose file name is a runtime's
//! (`RUNTIME_SOCKET_NAMES`, shared with the wrapper): a runtime can be put
//! anywhere, and every unix socket a running `dockerd` or
//! `podman system service`, or the default `daemon.json`, names
//! ([`super::daemons`]), whatever its file name; those are Docker-API ones. A discovered socket is judged by who serves it. Served by root
//! it is treated like a fixed one. Served by anyone else it is a rootless
//! runtime of that user, whose containers cannot read a file only root can:
//! it is skipped for a file the installer makes `root:root` `0600`. A file
//! made `root:<group>` `0640` can be read by a user in the group, so for that
//! one such a runtime is asked all the same (a Docker-API one) or is
//! "unknown" (a gRPC one). A `/proc/net/unix` that cannot be read or parsed
//! is "unknown" too.
//!
//! A socket a daemon names is a Docker-API one whatever its file name, so the
//! name-based passes yield to the declared set. A runtime that holds
//! containers by its own state on disk ([`super::stores`]) and has no
//! Docker-API socket that answered, as that runtime (`GET /version`), in the
//! same call is "unknown": Podman needs no API service to run containers.
//!
//! The whole check has one deadline, started before anything is looked for
//! and checked again before success: each runtime gets what is left of it.

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::Deserialize;

use super::daemons::{self, Declared};
use super::fsx::{leads_to, Fs};
use super::mountinfo::{self, Mounts};
use super::reason;
use super::stores::{self, Stores};
use crate::sockets::{parse_net_unix, NET_UNIX_MAX_BYTES, NET_UNIX_MAX_LINES};
use crate::unix_http::{connect_unix, http_get, peer_uid, remaining, Incomplete};

/// The most bytes of the container list read.
pub(super) const RESPONSE_CAP: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Api {
    /// The Docker Engine API.
    Docker,
    /// A runtime socket whose contents cannot be listed here.
    Grpc,
}

#[derive(Debug, Clone)]
pub struct Socket {
    pub path: PathBuf,
    pub api: Api,
}

/// The sockets of the host's own (not a user's rootless) runtimes. The
/// gRPC ones are the entries of `SOCKET_CANDIDATES` in
/// `src/exec_wrapper/runtime.rs` that are not under `/run/user/`; a test
/// below keeps the two lists together.
pub(super) fn fixed_sockets() -> Vec<Socket> {
    let docker = [
        "/run/docker.sock",
        "/var/run/docker.sock",
        "/run/podman/podman.sock",
    ];
    let grpc = [
        "/run/containerd/containerd.sock",
        "/run/k3s/containerd/containerd.sock",
        "/run/crio/crio.sock",
        "/run/buildkit/buildkitd.sock",
        "/run/cri-dockerd.sock",
    ];
    docker
        .iter()
        .map(|p| Socket {
            path: PathBuf::from(p),
            api: Api::Docker,
        })
        .chain(grpc.iter().map(|p| Socket {
            path: PathBuf::from(p),
            api: Api::Grpc,
        }))
        .collect()
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Container {
    #[serde(rename = "Mounts")]
    mounts: Option<Vec<Mount>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Mount {
    #[serde(rename = "Source")]
    source: Option<String>,
    #[serde(rename = "Type")]
    kind: Option<String>,
    #[serde(rename = "Name")]
    name: Option<String>,
}

/// `GET /volumes/<name>`.
#[derive(Deserialize, Default)]
#[serde(default)]
struct Volume {
    #[serde(rename = "Driver")]
    driver: Option<String>,
    #[serde(rename = "Options")]
    options: Option<HashMap<String, String>>,
}

/// `GET /version`: enough to tell Podman's Docker-compatible API from
/// Docker's.
#[derive(Deserialize, Default)]
#[serde(default)]
struct Version {
    #[serde(rename = "Components")]
    components: Option<Vec<Component>>,
    #[serde(rename = "Platform")]
    platform: Option<Component>,
}

/// What `GET /info` says, as far as this needs.
#[derive(Deserialize, Default)]
#[serde(default)]
struct Info {
    #[serde(rename = "DockerRootDir")]
    root: Option<String>,
}

/// A `Name` in `GET /version`.
#[derive(Deserialize, Default)]
#[serde(default)]
struct Component {
    #[serde(rename = "Name")]
    name: Option<String>,
}

/// Who answers on a Docker-API socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Engine {
    Docker,
    Podman,
}

/// The components of an absolute path with `.`, `..` and empty ones
/// resolved lexically.
fn normal(path: &str) -> Vec<&str> {
    let mut out = Vec::new();
    for c in path.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            c => out.push(c),
        }
    }
    out
}

/// Whether `source` is `dest` or a directory above it.
fn lexically_covers(source: &str, dest: &str) -> bool {
    if !source.starts_with('/') {
        // A named volume's name or the like: not a place on the host.
        return false;
    }
    let (s, d) = (normal(source), normal(dest));
    s.len() <= d.len() && s.iter().zip(&d).all(|(a, b)| a == b)
}

/// Whether a container that has `source` mounted can see `dest`: by the name
/// of `source`, by where it really leads (a symlink for a directory above the
/// path is still that directory), and by any other name either has in the
/// mount table. What cannot be told is "unknown".
fn covers(mounts: &Mounts, source: &str, dest: &str) -> Result<bool, &'static str> {
    if !source.starts_with('/') || lexically_covers(source, dest) {
        return Ok(source.starts_with('/'));
    }
    let named = format!("/{}", normal(source).join("/"));
    // One that cannot be followed is judged by its name.
    let real = leads_to(Path::new(source)).ok();
    for at in std::iter::once(named).chain(real) {
        if mounts.holds(&at, dest).ok_or(reason::MOUNTS_UNKNOWN)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The mount table of this process. One that cannot be read or is not
/// understood is "unknown".
fn mount_table(fs: &Fs, path: &Path) -> Result<Mounts, &'static str> {
    fs.read_plain(path, mountinfo::MAX_BYTES)
        .ok()
        .flatten()
        .and_then(|text| Mounts::parse(&text).ok())
        .ok_or(reason::MOUNTS_UNKNOWN)
}

fn exists(path: &Path) -> bool {
    match std::fs::symlink_metadata(path) {
        Ok(_) => true,
        Err(e) => !matches!(
            e.kind(),
            std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
        ),
    }
}

/// A volume name as one path segment of a request: everything but the
/// unreserved characters percent-encoded.
fn encode_segment(name: &str) -> String {
    use std::fmt::Write as _;
    name.bytes().fold(String::new(), |mut s, b| {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            s.push(b as char);
        } else {
            let _ = write!(s, "%{b:02X}");
        }
        s
    })
}

/// One named volume of a container: is it a host directory that covers
/// `dest`? See the module comment.
fn check_volume(
    mounts: &Mounts,
    socket: &Path,
    name: &str,
    dest: &str,
    peer: u32,
    deadline: Instant,
) -> Result<(), &'static str> {
    let unknown = reason::MOUNTS_UNKNOWN;
    let target = format!("/volumes/{}", encode_segment(name));
    let resp = http_get(socket, peer, &target, deadline, RESPONSE_CAP).map_err(|_| unknown)?;
    if resp.status != 200 {
        return Err(unknown);
    }
    let volume: Volume = serde_json::from_slice(&resp.body).map_err(|_| unknown)?;
    if volume.driver.as_deref() != Some("local") {
        return Err(unknown);
    }
    let options = volume.options.unwrap_or_default();
    let bind = options
        .get("o")
        .is_some_and(|o| o.split(',').any(|f| matches!(f.trim(), "bind" | "rbind")));
    let none = options.get("type").is_some_and(|t| t == "none");
    if !(bind || none) {
        return Ok(());
    }
    // A bind-backed volume: its `device` is the host directory.
    match options.get("device") {
        Some(device) if device.starts_with('/') => {
            if covers(mounts, device, dest)? {
                return Err(reason::PATH_IN_CONTAINER_MOUNT);
            }
            Ok(())
        }
        _ => Err(unknown),
    }
}

/// Which runtime answers on the socket (`GET /version`): Podman says so in
/// a component (`Podman Engine`) or in its platform; anything else that
/// speaks the Docker API is Docker. An answer that cannot be read is
/// "unknown".
fn engine_of(socket: &Path, peer: u32, deadline: Instant) -> Result<Engine, &'static str> {
    let unknown = reason::MOUNTS_UNKNOWN;
    let resp = http_get(socket, peer, "/version", deadline, RESPONSE_CAP).map_err(|_| unknown)?;
    if resp.status != 200 {
        return Err(unknown);
    }
    let version: Version = serde_json::from_slice(&resp.body).map_err(|_| unknown)?;
    let says_podman = |c: &Component| {
        c.name
            .as_deref()
            .is_some_and(|n| n.to_ascii_lowercase().contains("podman"))
    };
    if version.components.iter().flatten().any(says_podman)
        || version.platform.as_ref().is_some_and(says_podman)
    {
        Ok(Engine::Podman)
    } else {
        Ok(Engine::Docker)
    }
}

/// The directory the runtime on the socket keeps its state in
/// (`DockerRootDir` of `GET /info`; Podman answers with its graph root). An
/// answer without one, or that is not an absolute path, is "unknown".
fn root_of(socket: &Path, peer: u32, deadline: Instant) -> Result<PathBuf, &'static str> {
    let unknown = reason::MOUNTS_UNKNOWN;
    let resp = http_get(socket, peer, "/info", deadline, RESPONSE_CAP).map_err(|_| unknown)?;
    if resp.status != 200 {
        return Err(unknown);
    }
    let info: Info = serde_json::from_slice(&resp.body).map_err(|_| unknown)?;
    match info.root {
        Some(root) if root.starts_with('/') => Ok(PathBuf::from(root)),
        _ => Err(unknown),
    }
}

fn check_docker(
    mounts: &Mounts,
    socket: &Path,
    dest: &str,
    peer: u32,
    deadline: Instant,
) -> Result<(), &'static str> {
    let unknown = |_: Incomplete| reason::MOUNTS_UNKNOWN;
    let resp = http_get(
        socket,
        peer,
        "/containers/json?all=1",
        deadline,
        RESPONSE_CAP,
    )
    .map_err(unknown)?;
    if resp.status != 200 {
        return Err(reason::MOUNTS_UNKNOWN);
    }
    let containers: Option<Vec<Container>> =
        serde_json::from_slice(&resp.body).map_err(|_| reason::MOUNTS_UNKNOWN)?;
    let mut volumes: Vec<String> = Vec::new();
    for c in containers.unwrap_or_default() {
        for m in c.mounts.unwrap_or_default() {
            if let Some(source) = m.source {
                if covers(mounts, &source, dest)? {
                    return Err(reason::PATH_IN_CONTAINER_MOUNT);
                }
            }
            if m.kind.as_deref() == Some("volume") {
                // A volume without a name cannot be looked at.
                let name = m.name.ok_or(reason::MOUNTS_UNKNOWN)?;
                if !volumes.contains(&name) {
                    volumes.push(name);
                }
            }
        }
    }
    for name in &volumes {
        check_volume(mounts, socket, name, dest, peer, deadline)?;
    }
    Ok(())
}

/// The bytes of `/proc/net/unix` (`net_unix`, under the tree `fs` is for). A
/// table that cannot be read is "unknown".
pub(super) fn read_table(fs: &Fs, net_unix: &Path) -> Result<Vec<u8>, &'static str> {
    let unknown = reason::MOUNTS_UNKNOWN;
    fs.read_plain(net_unix, NET_UNIX_MAX_BYTES)
        .map_err(|_| unknown)?
        .ok_or(unknown)
}

/// The listening runtime-named sockets of `/proc/net/unix`. A table that
/// cannot be read or parsed is "unknown".
#[cfg(test)]
pub(super) fn discover(fs: &Fs, net_unix: &Path) -> Result<Vec<PathBuf>, &'static str> {
    parse_net_unix(&read_table(fs, net_unix)?, NET_UNIX_MAX_LINES)
        .map_err(|_| reason::MOUNTS_UNKNOWN)
}

/// What a call has learned so far.
#[derive(Default)]
struct Progress {
    /// The Docker-API sockets that were asked and answered, with the uid
    /// that serves each.
    asked: Vec<(PathBuf, u32)>,
    /// A gRPC socket the operator declared `runtime-via-docker` was passed
    /// over, on the condition that a Docker-API one is asked.
    waiting_on_docker: bool,
}

/// The question a Docker-API socket is asked: its path, the uid that serves
/// it, and until when. A refusal of it is the answer of the whole search.
pub(crate) type Ask<'a> = dyn FnMut(&Path, u32, Instant) -> Result<(), &'static str> + 'a;

/// Whose runtimes are asked besides root's.
#[derive(Clone, Copy)]
pub(crate) struct Others<'a> {
    /// Any other user's: for a file that more than root can read.
    pub asked: bool,
    /// The uids whose runtimes are never asked: those of the run users and
    /// their containers, which reach nothing the run user cannot reach
    /// itself.
    pub never: &'a dyn Fn(u32) -> bool,
}

impl Others<'_> {
    /// Whether a runtime served by `uid` is asked, when `trusted` is root.
    fn ask(&self, uid: u32, trusted: u32) -> bool {
        uid == trusted || (self.asked && !(self.never)(uid))
    }
}

/// One socket found in `/proc/net/unix` or named by a daemon (see the module
/// comment). `others`: whose sockets are asked besides those `trusted`
/// serves. `docker`: it is a Docker-API socket whatever its name is.
/// `via`: the operator said it runs only what a Docker-API runtime lists.
#[allow(clippy::too_many_arguments)]
fn check_found(
    path: &Path,
    ask: &mut Ask<'_>,
    trusted: u32,
    others: Others<'_>,
    deadline: Instant,
    docker: bool,
    via: bool,
    progress: &mut Progress,
) -> Result<(), &'static str> {
    let unknown = |_: Incomplete| reason::MOUNTS_UNKNOWN;
    let fd = connect_unix(path, remaining(deadline).map_err(unknown)?)
        .map_err(unknown)?
        .ok_or(reason::MOUNTS_UNKNOWN)?;
    let served_by = peer_uid(&fd).map_err(unknown)?;
    // The query connects again and checks that the same uid serves it.
    drop(fd);
    let docker = docker
        || matches!(
            path.file_name().and_then(OsStr::to_str),
            Some("docker.sock" | "podman.sock")
        );
    if !others.ask(served_by, trusted) {
        // A rootless runtime of that user: its containers cannot read a file
        // that only root can, or nothing that user cannot reach itself.
        return Ok(());
    }
    if docker {
        ask(path, served_by, deadline)?;
        progress.asked.push((path.to_path_buf(), served_by));
        Ok(())
    } else if via {
        progress.waiting_on_docker = true;
        Ok(())
    } else {
        Err(reason::MOUNTS_UNKNOWN)
    }
}

/// Checks `dest` against every runtime socket there is: `sockets` that
/// exist, `found` (see [`discover`]) and `declared` (see [`daemons::find`])
/// that are not among them. `via_docker` are the gRPC sockets the operator
/// declared to run only what a Docker-API runtime lists. `peer` is the uid
/// every host runtime must be served by (root). `limit` is for all of it
/// together.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn check_all(
    sockets: &[Socket],
    found: &[PathBuf],
    declared: &[Declared],
    via_docker: &[PathBuf],
    dest: &str,
    peer: u32,
    group_install: bool,
    limit: Duration,
) -> Result<(), &'static str> {
    let mounts = Mounts::parse(b"1 0 8:1 / / rw - ext4 x rw\n").unwrap();
    check_sockets(
        Instant::now() + limit,
        Stores::default(),
        sockets,
        found,
        declared,
        via_docker,
        &mut |socket, by, until| check_docker(&mounts, socket, dest, by, until),
        peer,
        Others {
            asked: group_install,
            never: &|_| false,
        },
    )
}

/// Asks every runtime socket there is (see [`check_all`]) up to `deadline`,
/// which the caller started before it looked for anything, and with `stores`: which runtimes hold containers by what
/// they keep on disk. A runtime that holds containers and has no Docker-API
/// socket that answered in this call (Podman runs containers with no API
/// service at all) cannot be seen: "unknown".
#[allow(clippy::too_many_arguments)]
fn check_sockets(
    deadline: Instant,
    stores: Stores,
    sockets: &[Socket],
    found: &[PathBuf],
    declared: &[Declared],
    via_docker: &[PathBuf],
    ask: &mut Ask<'_>,
    peer: u32,
    others: Others<'_>,
) -> Result<(), &'static str> {
    let mut progress = Progress::default();
    let via = |p: &Path| via_docker.iter().any(|v| v == p);
    // A socket a daemon is told to serve speaks the Docker API whatever its
    // file name is, so what the names say yields to this.
    let named: HashSet<&Path> = declared.iter().map(|d| d.path.as_path()).collect();
    // Only sockets that were there, and so were judged.
    let mut seen: HashSet<&Path> = HashSet::new();
    for s in sockets.iter().filter(|s| exists(&s.path)) {
        seen.insert(s.path.as_path());
        let api = if named.contains(s.path.as_path()) {
            Api::Docker
        } else {
            s.api
        };
        match api {
            Api::Grpc if via(&s.path) => progress.waiting_on_docker = true,
            Api::Grpc => return Err(reason::MOUNTS_UNKNOWN),
            Api::Docker => {
                ask(&s.path, peer, deadline)?;
                progress.asked.push((s.path.clone(), peer));
            }
        }
    }
    for path in found {
        if named.contains(path.as_path()) {
            continue;
        }
        if exists(path) && seen.insert(path.as_path()) {
            check_found(
                path,
                ask,
                peer,
                others,
                deadline,
                false,
                via(path),
                &mut progress,
            )?;
        }
    }
    for d in declared {
        if !exists(&d.path) {
            if d.must_exist {
                return Err(reason::MOUNTS_UNKNOWN);
            }
            continue;
        }
        if seen.insert(d.path.as_path()) {
            check_found(
                &d.path,
                ask,
                peer,
                others,
                deadline,
                true,
                false,
                &mut progress,
            )?;
        }
    }
    if progress.waiting_on_docker && progress.asked.is_empty() {
        return Err(reason::MOUNTS_UNKNOWN);
    }
    if stores.any() {
        // The stores looked at are root's: only a socket root serves lists
        // their containers. A rootless runtime asked for a group install
        // answers for its own user's containers, not for these. And a
        // runtime lists the containers of the one store it runs from, so
        // each store needs a socket of its runtime that says it is that
        // store (`DockerRootDir` of `GET /info`).
        let mut answered: Vec<(Engine, PathBuf)> = Vec::new();
        for (path, served_by) in progress.asked.iter().filter(|(_, by)| *by == peer) {
            answered.push((
                engine_of(path, *served_by, deadline)?,
                root_of(path, *served_by, deadline)?,
            ));
        }
        let listed = |engine: Engine, store: &stores::Store| {
            answered
                .iter()
                .any(|(e, root)| *e == engine && store.is(root))
        };
        if stores
            .docker
            .as_ref()
            .is_some_and(|s| !listed(Engine::Docker, s))
            || stores.podman.iter().any(|s| !listed(Engine::Podman, s))
        {
            return Err(reason::MOUNTS_UNKNOWN);
        }
    }
    // Past the deadline nothing that was learned is relied on.
    remaining(deadline).map_err(|_| reason::MOUNTS_UNKNOWN)?;
    Ok(())
}

/// [`check_all`] with no declared sockets and no `runtime-via-docker`.
#[cfg(test)]
pub(super) fn check_with(
    sockets: &[Socket],
    found: &[PathBuf],
    dest: &str,
    peer: u32,
    group_install: bool,
    limit: Duration,
) -> Result<(), &'static str> {
    check_all(sockets, found, &[], &[], dest, peer, group_install, limit)
}

/// Where the installer looks for runtimes besides the fixed list.
pub(super) struct Places<'a> {
    pub net_unix: &'a Path,
    pub mountinfo: &'a Path,
    pub proc_root: &'a Path,
    pub daemon_json: &'a Path,
    /// Docker's data root when `daemon.json` sets none.
    pub docker_root: &'a Path,
    /// Podman's `storage.conf` files and drop-in directories.
    pub storage_confs: &'a [PathBuf],
    pub storage_conf_dirs: &'a [PathBuf],
    /// Podman's graph root when `storage.conf` sets none.
    pub podman_root: &'a Path,
    pub max_entries: usize,
    /// The `runtime-via-docker` sockets.
    pub via_docker: &'a [PathBuf],
}

/// Asks every runtime socket of the host: [`check_sockets`] with the sockets
/// found in `/proc/net/unix` (which must be read) and those the daemons name,
/// and with the runtimes' state looked at. Everything must end by `deadline`,
/// which is checked again before the answer is given.
pub(super) fn ask_all(
    fs: &Fs,
    places: &Places<'_>,
    sockets: &[Socket],
    ask: &mut Ask<'_>,
    peer: u32,
    others: Others<'_>,
    deadline: Instant,
) -> Result<(), &'static str> {
    let table = read_table(fs, places.net_unix)?;
    let found = parse_net_unix(&table, NET_UNIX_MAX_LINES).map_err(|_| reason::MOUNTS_UNKNOWN)?;
    let declared = daemons::find(
        fs,
        places.proc_root,
        places.daemon_json,
        &table,
        places.max_entries,
        // Root's, as a socket root serves: a process any of whose uids is
        // root's. Another user's as its sockets are.
        &|uids| uids.contains(&peer) || (others.asked && !uids.iter().all(|u| (others.never)(*u))),
    )?;
    let stores = stores::find(
        fs,
        &stores::Places {
            daemon_json: places.daemon_json,
            docker_root: places.docker_root,
            storage_confs: places.storage_confs,
            storage_conf_dirs: places.storage_conf_dirs,
            podman_root: places.podman_root,
            max_entries: places.max_entries,
        },
    )?;
    remaining(deadline).map_err(|_| reason::MOUNTS_UNKNOWN)?;
    check_sockets(
        deadline,
        stores,
        sockets,
        &found,
        &declared,
        places.via_docker,
        ask,
        peer,
        others,
    )
}

/// Whether a mount of any container covers `dest`: [`check_docker`] for every
/// runtime of the host, all of it within `limit`.
pub(super) fn check(
    fs: &Fs,
    places: &Places<'_>,
    sockets: &[Socket],
    dest: &str,
    peer: u32,
    group_install: bool,
    limit: Duration,
) -> Result<(), &'static str> {
    let deadline = Instant::now() + limit;
    let mounts = mount_table(fs, places.mountinfo)?;
    ask_all(
        fs,
        places,
        sockets,
        &mut |socket, by, until| check_docker(&mounts, socket, dest, by, until),
        peer,
        Others {
            asked: group_install,
            never: &|_| false,
        },
        deadline,
    )
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    use super::*;

    const T: Duration = Duration::from_secs(5);

    /// The fixed sockets only, as a non-group install.
    fn check(
        sockets: &[Socket],
        dest: &str,
        peer: u32,
        timeout: Duration,
    ) -> Result<(), &'static str> {
        check_with(sockets, &[], dest, peer, false, timeout)
    }

    fn uid() -> u32 {
        // SAFETY: no arguments, cannot fail.
        unsafe { libc::geteuid() }
    }

    /// A fake API on a socket, on its own thread. It answers the first `n`
    /// connections that send a request (a connection that sends none, like
    /// the one that finds out who serves the socket, is not counted) with
    /// `route(request line)`, recording the request lines.
    ///
    /// It never waits for ever: `join` tells it the check is over, it takes
    /// what is still queued and ends, and it gives up on its own after 30
    /// seconds, so a check that does not come cannot hang a test.
    struct Server {
        stop: Arc<AtomicBool>,
        handle: std::thread::JoinHandle<Vec<String>>,
    }

    impl Server {
        fn join(self) -> std::thread::Result<Vec<String>> {
            self.stop.store(true, Ordering::SeqCst);
            self.handle.join()
        }
    }

    fn serve_routes(
        path: &Path,
        n: usize,
        route: impl Fn(&str) -> String + Send + 'static,
    ) -> Server {
        let listener = UnixListener::bind(path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let handle = std::thread::spawn(move || {
            let mut lines = Vec::new();
            let give_up = Instant::now() + Duration::from_secs(30);
            while lines.len() < n && Instant::now() < give_up {
                match listener.accept() {
                    Ok((mut conn, _)) => {
                        conn.set_nonblocking(false).unwrap();
                        conn.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                        let mut buf = [0u8; 4096];
                        let got = conn.read(&mut buf).unwrap_or(0);
                        if got == 0 {
                            continue;
                        }
                        let text = String::from_utf8_lossy(&buf[..got]).into_owned();
                        let line = text.lines().next().unwrap_or("").to_owned();
                        let _ = conn.write_all(route(&line).as_bytes());
                        lines.push(line);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if flag.load(Ordering::SeqCst) {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
            lines
        });
        Server { stop, handle }
    }

    /// Answers the first `n` requests with `response`.
    fn serve(path: &Path, n: usize, response: String) -> Server {
        serve_routes(path, n, move |_| response.clone())
    }

    fn ok(body: &str) -> String {
        format!(
            "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    }

    fn run(body: String, dest: &str) -> (Result<(), &'static str>, Vec<String>) {
        let d = tempfile::tempdir().unwrap();
        let sock = d.path().join("docker.sock");
        let server = serve(&sock, 1, body);
        let r = check(
            &[Socket {
                path: sock,
                api: Api::Docker,
            }],
            dest,
            uid(),
            T,
        );
        (r, server.join().unwrap())
    }

    fn containers(sources: &[(&str, &[&str])]) -> String {
        let items: Vec<String> = sources
            .iter()
            .map(|(state, srcs)| {
                let mounts: Vec<String> = srcs
                    .iter()
                    .map(|s| format!(r#"{{"Type":"bind","Source":"{s}","Destination":"/x"}}"#))
                    .collect();
                format!(
                    r#"{{"Id":"abc","State":"{state}","Mounts":[{}]}}"#,
                    mounts.join(",")
                )
            })
            .collect();
        ok(&format!("[{}]", items.join(",")))
    }

    #[test]
    fn asks_for_all_containers() {
        let (r, lines) = run(ok("[]"), "/srv/app/f");
        assert_eq!(r, Ok(()));
        assert_eq!(lines, ["GET /containers/json?all=1 HTTP/1.0"]);
    }

    #[test]
    fn no_mount_that_covers_the_path_is_fine() {
        let body = containers(&[("running", &["/srv/other", "/srv/app2", "/srv/app/f/deeper"])]);
        assert_eq!(run(body, "/srv/app/f").0, Ok(()));
        assert_eq!(run(ok("null"), "/srv/app/f").0, Ok(()));
        let no_mounts = ok(
            r#"[{"Id":"a","Mounts":null},{"Id":"b"},{"Id":"c","Mounts":[{"Type":"tmpfs","Destination":"/t"}]}]"#,
        );
        assert_eq!(run(no_mounts, "/srv/app/f").0, Ok(()));
    }

    #[test]
    fn a_mount_of_the_path_or_a_directory_above_it_is_refused() {
        for source in [
            "/srv/app/f",
            "/srv/app",
            "/srv",
            "/",
            "/srv/app/",
            "/srv/./app",
            "//",
        ] {
            let body = containers(&[("running", &["/unrelated", source])]);
            assert_eq!(
                run(body, "/srv/app/f").0,
                Err(reason::PATH_IN_CONTAINER_MOUNT),
                "{source}"
            );
        }
    }

    #[test]
    fn a_stopped_container_counts_and_so_does_the_second_one() {
        let body = containers(&[("running", &["/srv/other"]), ("exited", &["/srv/app"])]);
        assert_eq!(
            run(body, "/srv/app/f").0,
            Err(reason::PATH_IN_CONTAINER_MOUNT)
        );
    }

    #[test]
    fn a_source_that_is_a_symlink_to_a_directory_above_counts() {
        let d = tempfile::tempdir().unwrap();
        let real = std::fs::canonicalize(d.path()).unwrap();
        std::fs::create_dir_all(real.join("data/app")).unwrap();
        std::os::unix::fs::symlink(real.join("data"), real.join("link")).unwrap();
        let dest = format!("{}/data/app/f", real.display());
        let source = format!("{}/link", real.display());
        let mounts = Mounts::parse(b"1 0 8:1 / / rw - ext4 x rw\n").unwrap();
        assert_eq!(covers(&mounts, &source, &dest), Ok(true));
        assert_eq!(covers(&mounts, &source, "/elsewhere/f"), Ok(false));
    }

    #[test]
    fn a_source_that_shows_the_path_under_another_name_counts() {
        let table = |lines: &str| {
            Mounts::parse(format!("1 0 8:1 / / rw - ext4 x rw\n{lines}").as_bytes()).unwrap()
        };
        let dest = "/srv/app/f";
        // The directory bound to another place.
        let mounts = table("2 1 8:1 /srv/app /mnt/w rw - ext4 x rw\n");
        for source in ["/mnt/w", "/mnt/w/", "/mnt", "/mnt/w/f", "/x/../mnt/w"] {
            assert_eq!(covers(&mounts, source, dest), Ok(true), "{source}");
        }
        for source in ["/mnt/w/other", "/mnt/w2", "/srv/other", "a-volume", ""] {
            assert_eq!(covers(&mounts, source, dest), Ok(false), "{source}");
        }
        // The other way round: it is the path that is in the second place.
        let mounts = table("2 1 8:1 /data/app /srv/app rw - ext4 x rw\n");
        assert_eq!(covers(&mounts, "/data", dest), Ok(true));
        assert_eq!(covers(&mounts, "/data/app2", dest), Ok(false));
        // The same path on another file system.
        let mounts = table("2 1 8:2 /srv/app /mnt/w rw - ext4 y rw\n");
        assert_eq!(covers(&mounts, "/mnt/w", dest), Ok(false));
        // No one root: nothing can be told.
        let mounts = Mounts::parse(b"1 0 8:1 / /srv rw - ext4 x rw\n").unwrap();
        assert_eq!(covers(&mounts, "/mnt/w", dest), Err(reason::MOUNTS_UNKNOWN));
        // The device of a volume is judged the same way.
        let d = tempfile::tempdir().unwrap();
        let sock = d.path().join("docker.sock");
        let options = r#"{"type":"none","o":"bind","device":"/mnt/w"}"#;
        let server = serve(&sock, 1, volume("local", options));
        let mounts = table("2 1 8:1 /srv/app /mnt/w rw - ext4 x rw\n");
        assert_eq!(
            check_volume(&mounts, &sock, "v", dest, uid(), Instant::now() + T),
            Err(reason::PATH_IN_CONTAINER_MOUNT)
        );
        server.join().unwrap();
    }

    #[test]
    fn a_socket_that_cannot_be_asked_is_unknown() {
        // A stale socket file nobody listens on.
        let d = tempfile::tempdir().unwrap();
        let sock = d.path().join("docker.sock");
        drop(UnixListener::bind(&sock).unwrap());
        let docker = |p: &Path| Socket {
            path: p.to_path_buf(),
            api: Api::Docker,
        };
        assert_eq!(
            check(&[docker(&sock)], "/srv/a/f", uid(), T),
            Err(reason::MOUNTS_UNKNOWN)
        );
        // A regular file in the socket's place.
        let file = d.path().join("file.sock");
        std::fs::write(&file, b"x").unwrap();
        assert_eq!(
            check(&[docker(&file)], "/srv/a/f", uid(), T),
            Err(reason::MOUNTS_UNKNOWN)
        );
        // An answer that is not 200, not JSON, or served by another user.
        let bad = [
            "HTTP/1.0 500 Internal Server Error\r\nContent-Length: 2\r\n\r\n[]".to_string(),
            ok("not json"),
            ok(r#"{"message":"an object"}"#),
            "garbage".to_string(),
        ];
        for body in bad {
            assert_eq!(
                run(body.clone(), "/srv/a/f").0,
                Err(reason::MOUNTS_UNKNOWN),
                "{body}"
            );
        }
        let d2 = tempfile::tempdir().unwrap();
        let sock2 = d2.path().join("docker.sock");
        let server = serve(&sock2, 1, ok("[]"));
        assert_eq!(
            check(&[docker(&sock2)], "/srv/a/f", uid().wrapping_add(1), T),
            Err(reason::MOUNTS_UNKNOWN)
        );
        // The server may or may not have been asked; let it finish.
        drop(std::os::unix::net::UnixStream::connect(&sock2));
        let _ = server.join();
    }

    #[test]
    fn a_silent_socket_times_out_as_unknown() {
        let d = tempfile::tempdir().unwrap();
        let sock = d.path().join("docker.sock");
        let _listener = UnixListener::bind(&sock).unwrap();
        let started = Instant::now();
        let r = check(
            &[Socket {
                path: sock,
                api: Api::Docker,
            }],
            "/srv/a/f",
            uid(),
            Duration::from_millis(300),
        );
        assert_eq!(r, Err(reason::MOUNTS_UNKNOWN));
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn a_grpc_socket_that_exists_is_unknown_and_one_that_does_not_is_ignored() {
        let d = tempfile::tempdir().unwrap();
        let sock = d.path().join("containerd.sock");
        let missing = Socket {
            path: d.path().join("absent.sock"),
            api: Api::Grpc,
        };
        assert_eq!(
            check(std::slice::from_ref(&missing), "/srv/a/f", uid(), T),
            Ok(())
        );
        let _listener = UnixListener::bind(&sock).unwrap();
        let present = Socket {
            path: sock,
            api: Api::Grpc,
        };
        assert_eq!(
            check(&[missing, present], "/srv/a/f", uid(), T),
            Err(reason::MOUNTS_UNKNOWN)
        );
    }

    /// A found socket named `name` in a new directory, served by this test
    /// (so by `uid()`), with the answer `response` to one question.
    fn found(name: &str, response: Option<String>) -> (tempfile::TempDir, PathBuf, Option<Server>) {
        let d = tempfile::tempdir().unwrap();
        let sock = d.path().join(name);
        let server = response.map(|r| serve(&sock, 1, r));
        if server.is_none() {
            // Listening, never asked: connections wait in its backlog.
            std::mem::forget(UnixListener::bind(&sock).unwrap());
        }
        (d, sock, server)
    }

    fn covered() -> String {
        containers(&[("running", &["/srv"])])
    }

    fn clear() -> String {
        containers(&[("running", &["/srv/other"])])
    }

    #[test]
    fn a_found_runtime_served_by_root_is_asked_like_a_fixed_one() {
        for group in [false, true] {
            let (_d, sock, server) = found("docker.sock", Some(covered()));
            assert_eq!(
                check_with(&[], &[sock], "/srv/app/f", uid(), group, T),
                Err(reason::PATH_IN_CONTAINER_MOUNT)
            );
            assert_eq!(
                server.unwrap().join().unwrap(),
                ["GET /containers/json?all=1 HTTP/1.0"]
            );
            let (_d, sock, server) = found("podman.sock", Some(clear()));
            assert_eq!(
                check_with(&[], &[sock], "/srv/app/f", uid(), group, T),
                Ok(())
            );
            server.unwrap().join().unwrap();
        }
        // A runtime that speaks gRPC cannot be listed.
        let (_d, sock, _) = found("containerd.sock", None);
        assert_eq!(
            check_with(&[], &[sock], "/srv/app/f", uid(), false, T),
            Err(reason::MOUNTS_UNKNOWN)
        );
    }

    #[test]
    fn a_found_runtime_of_another_user_matters_only_for_a_group_install() {
        // The test serves these as `uid()`; root is "someone else" here.
        let root = uid().wrapping_add(1);
        // Not a group install: skipped, never asked, whatever it would say.
        let (_d, sock, _) = found("docker.sock", None);
        assert_eq!(
            check_with(&[], &[sock], "/srv/app/f", root, false, T),
            Ok(())
        );
        let (_d, sock, _) = found("containerd.sock", None);
        assert_eq!(
            check_with(&[], &[sock], "/srv/app/f", root, false, T),
            Ok(())
        );
        // A group install: a Docker-API one is asked, as the user who
        // serves it, and a gRPC one cannot be.
        let (_d, sock, server) = found("docker.sock", Some(covered()));
        assert_eq!(
            check_with(&[], &[sock], "/srv/app/f", root, true, T),
            Err(reason::PATH_IN_CONTAINER_MOUNT)
        );
        server.unwrap().join().unwrap();
        let (_d, sock, server) = found("docker.sock", Some(clear()));
        assert_eq!(
            check_with(&[], &[sock], "/srv/app/f", root, true, T),
            Ok(())
        );
        server.unwrap().join().unwrap();
        let (_d, sock, _) = found("crio.sock", None);
        assert_eq!(
            check_with(&[], &[sock], "/srv/app/f", root, true, T),
            Err(reason::MOUNTS_UNKNOWN)
        );
    }

    #[test]
    fn a_found_socket_that_is_not_there_is_ignored_and_one_listed_twice_is_asked_once() {
        let d = tempfile::tempdir().unwrap();
        let gone = d.path().join("docker.sock");
        assert_eq!(
            check_with(&[], &[gone], "/srv/app/f", uid(), true, T),
            Ok(())
        );
        // The fixed list and the table name the same socket, twice over:
        // the fake answers one connection only, and a second would hang.
        let (_d, sock, server) = found("docker.sock", Some(clear()));
        let fixed = [Socket {
            path: sock.clone(),
            api: Api::Docker,
        }];
        assert_eq!(
            check_with(&fixed, &[sock.clone(), sock], "/srv/app/f", uid(), true, T),
            Ok(())
        );
        assert_eq!(server.unwrap().join().unwrap().len(), 1);
    }

    #[test]
    fn a_found_socket_that_exists_but_cannot_be_asked_is_unknown() {
        // A file where the socket is said to be.
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join("docker.sock");
        std::fs::write(&file, b"x").unwrap();
        assert_eq!(
            check_with(&[], &[file], "/srv/app/f", uid(), false, T),
            Err(reason::MOUNTS_UNKNOWN)
        );
        // One that does not answer, within the one deadline.
        let (_d, sock, _) = found("docker.sock", None);
        let began = Instant::now();
        assert_eq!(
            check_with(
                &[],
                &[sock],
                "/srv/app/f",
                uid(),
                false,
                Duration::from_millis(300)
            ),
            Err(reason::MOUNTS_UNKNOWN)
        );
        assert!(began.elapsed() < Duration::from_secs(5));
    }

    fn net_unix_text(paths: &[&Path]) -> String {
        let mut t = String::from("Num       RefCount Protocol Flags    Type St Inode Path\n");
        for (i, p) in paths.iter().enumerate() {
            t += &format!(
                "0000000000000000: 00000002 00000000 00010000 0001 01 {} {}\n",
                1000 + i,
                p.display()
            );
        }
        t
    }

    /// Places with a `/proc` that is not there, so no daemon declares anything:
    /// the daemons' part has its own tests. (A missing `/proc` is "unknown",
    /// so the tests that go through `check` give one that is empty.)
    fn places(net_unix: &str) -> Places<'_> {
        Places {
            net_unix: Path::new(net_unix),
            mountinfo: Path::new("/proc/self/mountinfo"),
            proc_root: Path::new("/proc"),
            daemon_json: Path::new("/daemon.json"),
            docker_root: Path::new("/var/lib/docker"),
            // Leaked: a few paths per test, so that `Places` can be 'static.
            storage_confs: Box::leak(
                vec![
                    PathBuf::from("/etc/containers/storage.conf"),
                    PathBuf::from("/usr/share/containers/storage.conf"),
                ]
                .into_boxed_slice(),
            ),
            storage_conf_dirs: Box::leak(
                vec![
                    PathBuf::from("/etc/containers/storage.conf.d"),
                    PathBuf::from("/usr/share/containers/storage.conf.d"),
                ]
                .into_boxed_slice(),
            ),
            podman_root: Path::new("/var/lib/containers/storage"),
            max_entries: 1000,
            via_docker: &[],
        }
    }

    fn fs_with(file: &str, text: &str) -> (tempfile::TempDir, Fs) {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(d.path()).unwrap();
        std::fs::write(root.join(file), text).unwrap();
        std::fs::set_permissions(root.join(file), std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::create_dir_all(root.join("proc/self")).unwrap();
        let table = "1 0 8:1 / / rw - ext4 x rw\n";
        std::fs::write(root.join("proc/self/mountinfo"), table).unwrap();
        (d, Fs::new(root, uid()))
    }

    #[test]
    fn the_table_is_read_and_runtime_names_are_taken_from_it() {
        let d = tempfile::tempdir().unwrap();
        let sock = d.path().join("docker.sock");
        let other = d.path().join("app.sock");
        let table = net_unix_text(&[&sock, &other]);
        let (_t, fs) = fs_with("net_unix", &table);
        assert_eq!(
            discover(&fs, Path::new("/net_unix")).unwrap(),
            std::slice::from_ref(&sock)
        );
        // The whole of it, through `check`.
        let server = serve(&sock, 1, covered());
        assert_eq!(
            super::check(
                &fs,
                &places("/net_unix"),
                &[],
                "/srv/app/f",
                uid(),
                false,
                T
            ),
            Err(reason::PATH_IN_CONTAINER_MOUNT)
        );
        server.join().unwrap();
    }

    #[test]
    fn a_table_that_cannot_be_read_is_unknown() {
        let (t, fs) = fs_with("net_unix", "not a table\n");
        for path in ["/net_unix", "/missing"] {
            assert_eq!(
                super::check(&fs, &places(path), &[], "/srv/a/f", uid(), false, T),
                Err(reason::MOUNTS_UNKNOWN),
                "{path}"
            );
        }
        // A FIFO in its place is not waited for.
        let fifo =
            std::ffi::CString::new(t.path().join("fifo").as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o644) }, 0);
        let began = Instant::now();
        assert_eq!(
            super::check(&fs, &places("/fifo"), &[], "/srv/a/f", uid(), false, T),
            Err(reason::MOUNTS_UNKNOWN)
        );
        assert!(began.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn no_sockets_is_fine() {
        assert_eq!(check(&[], "/srv/a/f", uid(), T), Ok(()));
    }

    #[test]
    fn the_fixed_grpc_sockets_are_the_wrappers() {
        let wrapper = include_str!("../exec_wrapper/runtime.rs");
        let start = wrapper.find("SOCKET_CANDIDATES").unwrap();
        let list = &wrapper[start..wrapper[start..].find("];").unwrap() + start];
        let listed: Vec<&str> = list
            .lines()
            .filter_map(|l| l.trim().strip_prefix('"')?.strip_suffix("\","))
            .filter(|p| !p.starts_with("/run/user/"))
            .collect();
        let mut ours: Vec<String> = fixed_sockets()
            .iter()
            .map(|s| s.path.to_string_lossy().into_owned())
            .collect();
        let mut theirs: Vec<String> = listed.iter().map(|s| (*s).to_owned()).collect();
        ours.sort();
        theirs.sort();
        assert_eq!(ours, theirs);
    }

    // ---- named volumes ----

    fn with_volumes(names: &[&str]) -> String {
        let mounts: Vec<String> = names
            .iter()
            .map(|n| format!(r#"{{"Type":"volume","Name":"{n}","Source":"/var/lib/docker/volumes/{n}/_data"}}"#))
            .collect();
        ok(&format!(
            r#"[{{"Id":"a","Mounts":[{}]}}]"#,
            mounts.join(",")
        ))
    }

    fn volume(driver: &str, options: &str) -> String {
        ok(&format!(
            r#"{{"Name":"v","Driver":"{driver}","Options":{options}}}"#
        ))
    }

    /// A fake API with the container list `list` and these volume answers
    /// (by request target), asked as the docker socket of a fixed list.
    fn run_volumes(
        list: String,
        volumes: Vec<(&'static str, String)>,
        dest: &str,
    ) -> (Result<(), &'static str>, Vec<String>) {
        let d = tempfile::tempdir().unwrap();
        let sock = d.path().join("docker.sock");
        let server = serve_routes(&sock, 1 + volumes.len(), move |line| {
            if line.starts_with("GET /containers/json") {
                return list.clone();
            }
            volumes
                .iter()
                .find(|(t, _)| line == format!("GET {t} HTTP/1.0"))
                .map_or_else(
                    || "HTTP/1.0 404 Not Found\r\nContent-Length: 2\r\n\r\n{}".to_owned(),
                    |(_, r)| r.clone(),
                )
        });
        let r = check(
            &[Socket {
                path: sock,
                api: Api::Docker,
            }],
            dest,
            uid(),
            T,
        );
        (r, server.join().unwrap())
    }

    #[test]
    fn a_volume_bound_to_a_host_directory_that_covers_the_path_is_refused() {
        for options in [
            r#"{"type":"none","o":"bind","device":"/srv"}"#,
            r#"{"o":"bind","device":"/srv/app"}"#,
            r#"{"o":"rw,bind","device":"/srv/app/f"}"#,
            r#"{"o":"rbind","device":"/"}"#,
            r#"{"type":"none","device":"/srv"}"#,
        ] {
            let (r, lines) = run_volumes(
                with_volumes(&["v"]),
                vec![("/volumes/v", volume("local", options))],
                "/srv/app/f",
            );
            assert_eq!(r, Err(reason::PATH_IN_CONTAINER_MOUNT), "{options}");
            assert_eq!(lines[1], "GET /volumes/v HTTP/1.0");
        }
    }

    #[test]
    fn a_volume_that_does_not_cover_the_path_passes() {
        for options in [
            "null",
            "{}",
            r#"{"type":"tmpfs","device":"tmpfs","o":"size=1m"}"#,
            r#"{"type":"nfs","o":"addr=10.0.0.1","device":":/export"}"#,
            r#"{"o":"bind","device":"/srv/other"}"#,
            r#"{"type":"none","o":"bind","device":"/srv/app/f/deeper"}"#,
            r#"{"o":"nobind","device":"/srv"}"#,
        ] {
            let (r, _) = run_volumes(
                with_volumes(&["v"]),
                vec![("/volumes/v", volume("local", options))],
                "/srv/app/f",
            );
            assert_eq!(r, Ok(()), "{options}");
        }
    }

    #[test]
    fn a_volume_that_cannot_be_judged_is_unknown() {
        let covered = r#"{"o":"bind","device":"/srv"}"#;
        for (what, answer) in [
            ("a plugin driver", volume("rexray", "null")),
            ("a plugin with bind options", volume("rexray", covered)),
            ("no driver", ok(r#"{"Name":"v"}"#)),
            ("a bind with no device", volume("local", r#"{"o":"bind"}"#)),
            (
                "a bind with a relative device",
                volume("local", r#"{"o":"bind","device":"srv"}"#),
            ),
            (
                "not found",
                "HTTP/1.0 404 Not Found\r\nContent-Length: 2\r\n\r\n{}".to_owned(),
            ),
            ("not json", ok("nope")),
        ] {
            let (r, _) = run_volumes(
                with_volumes(&["v"]),
                vec![("/volumes/v", answer)],
                "/srv/app/f",
            );
            assert_eq!(r, Err(reason::MOUNTS_UNKNOWN), "{what}");
        }
        // A volume mount with no name.
        let nameless = ok(r#"[{"Id":"a","Mounts":[{"Type":"volume","Source":"/var/lib/x"}]}]"#);
        let (r, _) = run_volumes(nameless, vec![], "/srv/app/f");
        assert_eq!(r, Err(reason::MOUNTS_UNKNOWN));
    }

    #[test]
    fn a_volume_name_is_encoded_and_asked_once() {
        let (r, lines) = run_volumes(
            with_volumes(&["a b/c", "a b/c", "plain-1.x_y"]),
            vec![
                ("/volumes/a%20b%2Fc", volume("local", "null")),
                ("/volumes/plain-1.x_y", volume("local", "null")),
            ],
            "/srv/app/f",
        );
        assert_eq!(r, Ok(()));
        assert_eq!(
            lines,
            [
                "GET /containers/json?all=1 HTTP/1.0",
                "GET /volumes/a%20b%2Fc HTTP/1.0",
                "GET /volumes/plain-1.x_y HTTP/1.0"
            ]
        );
        assert_eq!(encode_segment("a/b c%"), "a%2Fb%20c%25");
    }

    #[test]
    fn a_bind_mount_is_judged_before_any_volume_is_asked() {
        let list =
            ok(r#"[{"Mounts":[{"Type":"volume","Name":"v"},{"Type":"bind","Source":"/srv"}]}]"#);
        let (r, lines) = run_volumes(list, vec![], "/srv/app/f");
        assert_eq!(r, Err(reason::PATH_IN_CONTAINER_MOUNT));
        assert_eq!(lines.len(), 1);
    }

    // ---- runtimes the operator says run behind a Docker-API one ----

    fn grpc(path: &Path) -> Socket {
        Socket {
            path: path.to_path_buf(),
            api: Api::Grpc,
        }
    }

    #[test]
    fn a_declared_grpc_runtime_passes_when_a_docker_runtime_was_asked() {
        let d = tempfile::tempdir().unwrap();
        let docker = d.path().join("docker.sock");
        let containerd = d.path().join("containerd.sock");
        let server = serve(&docker, 2, clear());
        let _l = UnixListener::bind(&containerd).unwrap();
        let sockets = [
            // The gRPC one first: the condition is about the whole call.
            grpc(&containerd),
            Socket {
                path: docker.clone(),
                api: Api::Docker,
            },
        ];
        let via = [containerd.clone()];
        let go = |via: &[PathBuf], sockets: &[Socket]| {
            check_all(sockets, &[], &[], via, "/srv/app/f", uid(), false, T)
        };
        assert_eq!(go(&via, &sockets), Ok(()));
        // Without the line, the same sockets are unknown.
        assert_eq!(go(&[], &sockets), Err(reason::MOUNTS_UNKNOWN));
        // With the line but nothing Docker-API asked: unknown.
        assert_eq!(go(&via, &sockets[..1]), Err(reason::MOUNTS_UNKNOWN));
        // A Docker-API socket that is not there is not asked either.
        let absent = Socket {
            path: d.path().join("absent.sock"),
            api: Api::Docker,
        };
        assert_eq!(
            go(&via, &[grpc(&containerd), absent]),
            Err(reason::MOUNTS_UNKNOWN)
        );
        // Another gRPC socket the line does not name still refuses.
        let crio = d.path().join("crio.sock");
        let _c = UnixListener::bind(&crio).unwrap();
        let mut more = sockets.to_vec();
        more.push(grpc(&crio));
        assert_eq!(go(&via, &more), Err(reason::MOUNTS_UNKNOWN));
        let _ = server.join();
    }

    #[test]
    fn a_declared_runtime_found_by_name_is_passed_over_the_same_way() {
        let (_d, containerd, _) = found("containerd.sock", None);
        let (_dd, docker, server) = found("docker.sock", Some(clear()));
        let via = [containerd.clone()];
        let run = |via: &[PathBuf], found: &[PathBuf]| {
            check_all(&[], found, &[], via, "/srv/app/f", uid(), false, T)
        };
        assert_eq!(run(&via, &[containerd.clone(), docker.clone()]), Ok(()));
        assert_eq!(
            run(&via, std::slice::from_ref(&containerd)),
            Err(reason::MOUNTS_UNKNOWN)
        );
        assert_eq!(run(&[], &[containerd, docker]), Err(reason::MOUNTS_UNKNOWN));
        let _ = server.unwrap().join();
    }

    #[test]
    fn a_docker_runtime_that_refuses_still_refuses_with_the_line() {
        let d = tempfile::tempdir().unwrap();
        let docker = d.path().join("docker.sock");
        let containerd = d.path().join("containerd.sock");
        let server = serve(&docker, 1, covered());
        let _l = UnixListener::bind(&containerd).unwrap();
        let sockets = [
            grpc(&containerd),
            Socket {
                path: docker,
                api: Api::Docker,
            },
        ];
        assert_eq!(
            check_all(
                &sockets,
                &[],
                &[],
                &[containerd],
                "/srv/app/f",
                uid(),
                false,
                T
            ),
            Err(reason::PATH_IN_CONTAINER_MOUNT)
        );
        let _ = server.join();
    }

    // ---- sockets the daemons name ----

    fn declared(path: &Path, must_exist: bool) -> Declared {
        Declared {
            path: path.to_path_buf(),
            must_exist,
        }
    }

    #[test]
    fn a_socket_a_daemon_names_is_asked_as_docker_whatever_its_name() {
        let (_d, sock, server) = found("my-daemon.sock", Some(covered()));
        assert_eq!(
            check_all(
                &[],
                &[],
                &[declared(&sock, true)],
                &[],
                "/srv/app/f",
                uid(),
                false,
                T
            ),
            Err(reason::PATH_IN_CONTAINER_MOUNT)
        );
        assert_eq!(
            server.unwrap().join().unwrap(),
            ["GET /containers/json?all=1 HTTP/1.0"]
        );
        let (_d, sock, server) = found("my-daemon.sock", Some(clear()));
        assert_eq!(
            check_all(
                &[],
                &[],
                &[declared(&sock, false)],
                &[],
                "/srv/app/f",
                uid(),
                false,
                T
            ),
            Ok(())
        );
        server.unwrap().join().unwrap();
    }

    #[test]
    fn a_named_socket_that_is_not_there_is_unknown_only_when_a_process_names_it() {
        let d = tempfile::tempdir().unwrap();
        let gone = d.path().join("gone.sock");
        let go = |must| {
            check_all(
                &[],
                &[],
                &[declared(&gone, must)],
                &[],
                "/srv/a/f",
                uid(),
                false,
                T,
            )
        };
        assert_eq!(go(false), Ok(()));
        assert_eq!(go(true), Err(reason::MOUNTS_UNKNOWN));
    }

    #[test]
    fn a_named_socket_of_another_user_matters_only_for_a_group_install() {
        let root = uid().wrapping_add(1);
        let (_d, sock, _) = found("my-daemon.sock", None);
        let go = |group| {
            check_all(
                &[],
                &[],
                &[declared(&sock, true)],
                &[],
                "/srv/a/f",
                root,
                group,
                Duration::from_millis(300),
            )
        };
        assert_eq!(go(false), Ok(()));
        // Asked as the user who serves it: this one never answers.
        assert_eq!(go(true), Err(reason::MOUNTS_UNKNOWN));
    }

    #[test]
    fn a_named_socket_that_is_also_in_the_fixed_list_is_asked_once() {
        let (_d, sock, server) = found("docker.sock", Some(clear()));
        let fixed = [Socket {
            path: sock.clone(),
            api: Api::Docker,
        }];
        assert_eq!(
            check_all(
                &fixed,
                &[],
                &[declared(&sock, true)],
                &[],
                "/srv/a/f",
                uid(),
                true,
                T
            ),
            Ok(())
        );
        assert_eq!(server.unwrap().join().unwrap().len(), 1);
    }

    #[test]
    fn a_declared_socket_is_docker_even_when_its_name_is_a_grpc_runtime_s() {
        // dockerd is told to listen on a socket named like containerd's.
        let (_d, sock, server) = found("containerd.sock", Some(clear()));
        assert_eq!(
            check_all(
                &[],
                std::slice::from_ref(&sock),
                &[declared(&sock, true)],
                &[],
                "/srv/app/f",
                uid(),
                false,
                T
            ),
            Ok(())
        );
        assert_eq!(
            server.unwrap().join().unwrap(),
            ["GET /containers/json?all=1 HTTP/1.0"]
        );
        // The same where the socket is one of the fixed gRPC ones.
        let (_d, sock, server) = found("crio.sock", Some(covered()));
        assert_eq!(
            check_all(
                &[grpc(&sock)],
                &[],
                &[declared(&sock, true)],
                &[],
                "/srv/app/f",
                uid(),
                false,
                T
            ),
            Err(reason::PATH_IN_CONTAINER_MOUNT)
        );
        server.unwrap().join().unwrap();
        // Not declared by a daemon, the name decides: gRPC, unknown.
        let (_d, sock, _) = found("containerd.sock", None);
        assert_eq!(
            check_all(&[], &[sock], &[], &[], "/srv/app/f", uid(), false, T),
            Err(reason::MOUNTS_UNKNOWN)
        );
    }

    #[test]
    fn a_fixed_socket_that_is_not_there_does_not_hide_a_declared_one() {
        let d = tempfile::tempdir().unwrap();
        let gone = d.path().join("docker.sock");
        let fixed = [Socket {
            path: gone.clone(),
            api: Api::Docker,
        }];
        // Not there, and a daemon that runs names it: unknown, as ever.
        assert_eq!(
            check_all(
                &fixed,
                &[],
                &[declared(&gone, true)],
                &[],
                "/srv/a/f",
                uid(),
                false,
                T
            ),
            Err(reason::MOUNTS_UNKNOWN)
        );
        // Not there, named only by the file: passed over; and another that is
        // there is asked.
        let (_e, other, server) = found("other.sock", Some(covered()));
        assert_eq!(
            check_all(
                &fixed,
                &[],
                &[declared(&gone, false), declared(&other, false)],
                &[],
                "/srv/app/f",
                uid(),
                false,
                T
            ),
            Err(reason::PATH_IN_CONTAINER_MOUNT)
        );
        server.unwrap().join().unwrap();
    }

    #[test]
    fn a_check_past_its_deadline_is_unknown() {
        // Nothing to ask, and no time: what the discovery found is not relied on.
        assert_eq!(
            check_all(&[], &[], &[], &[], "/srv/a/f", uid(), false, Duration::ZERO),
            Err(reason::MOUNTS_UNKNOWN)
        );
        let (_t, fs) = fs_with("net_unix", &net_unix_text(&[]));
        assert_eq!(
            super::check(
                &fs,
                &places("/net_unix"),
                &[],
                "/srv/a/f",
                uid(),
                false,
                Duration::ZERO
            ),
            Err(reason::MOUNTS_UNKNOWN)
        );
        assert_eq!(
            super::check(&fs, &places("/net_unix"), &[], "/srv/a/f", uid(), false, T),
            Ok(())
        );
    }

    const DOCKER_VERSION: &str =
        r#"{"Platform":{"Name":"Docker Engine - Community"},"Components":[{"Name":"Engine"}]}"#;
    const PODMAN_VERSION: &str =
        r#"{"Platform":{"Name":"linux/amd64/debian-12"},"Components":[{"Name":"Podman Engine"}]}"#;

    /// A Docker-API socket that answers `/version` with `version`, `/info`
    /// with the default store of that engine, and the list of containers
    /// with `list`.
    fn engine(path: &Path, version: &'static str, list: String) -> Server {
        let root = if version == PODMAN_VERSION {
            "/var/lib/containers/storage"
        } else {
            "/var/lib/docker"
        };
        engine_at(path, version, root, list)
    }

    /// [`engine`], with the store it says it runs from.
    fn engine_at(path: &Path, version: &'static str, root: &str, list: String) -> Server {
        let info = format!(r#"{{"DockerRootDir":"{root}"}}"#);
        serve_routes(path, 3, move |line| {
            if line.contains("/version") {
                ok(version)
            } else if line.contains("/info") {
                ok(&info)
            } else {
                list.clone()
            }
        })
    }

    /// A host tree with a table that lists `socks`, and `files` in it.
    fn host_with(socks: &[&Path], files: &[(&str, &str)]) -> (tempfile::TempDir, Fs) {
        let (d, fs) = fs_with("net_unix", &net_unix_text(socks));
        for (rel, text) in files {
            let path = fs.root().join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        (d, fs)
    }

    fn go(fs: &Fs) -> Result<(), &'static str> {
        super::check(fs, &places("/net_unix"), &[], "/srv/app/f", uid(), false, T)
    }

    #[test]
    fn docker_containers_and_no_docker_socket_that_answered_are_unknown() {
        let files = [("var/lib/docker/containers/abc/config.v2.json", "{}")];
        let (_t, fs) = host_with(&[], &files);
        assert_eq!(go(&fs), Err(reason::MOUNTS_UNKNOWN));
        // No containers directory entries, nothing to see.
        let (_t, fs) = host_with(&[], &[]);
        std::fs::create_dir_all(fs.root().join("var/lib/docker/containers")).unwrap();
        assert_eq!(go(&fs), Ok(()));
        // A Docker socket that answered: the containers are seen.
        let d = tempfile::tempdir().unwrap();
        let sock = d.path().join("docker.sock");
        let server = engine(&sock, DOCKER_VERSION, clear());
        let (_t, fs) = host_with(&[&sock], &files);
        assert_eq!(go(&fs), Ok(()));
        assert_eq!(
            server.join().unwrap(),
            [
                "GET /containers/json?all=1 HTTP/1.0",
                "GET /version HTTP/1.0",
                "GET /info HTTP/1.0"
            ]
        );
        // A Podman socket does not stand for Docker.
        let sock = d.path().join("podman.sock");
        let server = engine(&sock, PODMAN_VERSION, clear());
        let (_t, fs) = host_with(&[&sock], &files);
        assert_eq!(go(&fs), Err(reason::MOUNTS_UNKNOWN));
        server.join().unwrap();
    }

    #[test]
    fn the_docker_data_root_of_daemon_json_is_where_the_containers_are_looked_for() {
        let files = [
            ("etc/docker/daemon.json", r#"{"data-root":"/data/dk"}"#),
            ("data/dk/containers/abc/config.v2.json", "{}"),
        ];
        let (_t, fs) = host_with(&[], &files);
        let mut p = places("/net_unix");
        p.daemon_json = Path::new("/etc/docker/daemon.json");
        assert_eq!(
            super::check(&fs, &p, &[], "/srv/app/f", uid(), false, T),
            Err(reason::MOUNTS_UNKNOWN)
        );
    }

    #[test]
    fn podman_containers_and_only_a_docker_socket_are_unknown() {
        let list = "var/lib/containers/storage/overlay-containers/containers.json";
        let d = tempfile::tempdir().unwrap();
        let sock = d.path().join("docker.sock");
        // Podman holds a container; the only socket is Docker's.
        let server = engine(&sock, DOCKER_VERSION, clear());
        let (_t, fs) = host_with(&[&sock], &[(list, r#"[{"id":"a"}]"#)]);
        assert_eq!(go(&fs), Err(reason::MOUNTS_UNKNOWN));
        server.join().unwrap();
        // No socket at all.
        let (_t, fs) = host_with(&[], &[(list, r#"[{"id":"a"}]"#)]);
        assert_eq!(go(&fs), Err(reason::MOUNTS_UNKNOWN));
        // An empty list: nothing there.
        let (_t, fs) = host_with(&[], &[(list, "[]")]);
        assert_eq!(go(&fs), Ok(()));
        // A garbled one.
        let (_t, fs) = host_with(&[], &[(list, "{garbled")]);
        assert_eq!(go(&fs), Err(reason::MOUNTS_UNKNOWN));
        // Podman's own socket answered: its containers are seen.
        let sock = d.path().join("podman.sock");
        let server = engine(&sock, PODMAN_VERSION, covered());
        let (_t, fs) = host_with(&[&sock], &[(list, r#"[{"id":"a"}]"#)]);
        assert_eq!(go(&fs), Err(reason::PATH_IN_CONTAINER_MOUNT));
        server.join().unwrap();
    }

    #[test]
    fn each_store_needs_a_socket_that_runs_from_it() {
        // Podman holds containers in its default store and in a second one a
        // drop-in names; the only Podman socket runs from the default one.
        let files = [
            (
                "var/lib/containers/storage/overlay-containers/containers.json",
                "[1]",
            ),
            (
                "etc/containers/storage.conf.d/10-data.conf",
                "[storage]\ngraphroot = \"/data/pm\"\n",
            ),
            ("data/pm/overlay-containers/containers.json", "[1]"),
        ];
        let d = tempfile::tempdir().unwrap();
        let a = d.path().join("podman.sock");
        let server = engine(&a, PODMAN_VERSION, clear());
        let (_t, fs) = host_with(&[&a], &files);
        assert_eq!(go(&fs), Err(reason::MOUNTS_UNKNOWN));
        server.join().unwrap();
        // A second Podman socket that runs from the other store: both seen.
        let a2 = d.path().join("a2").join("podman.sock");
        let b = d.path().join("b").join("podman.sock");
        std::fs::create_dir_all(a2.parent().unwrap()).unwrap();
        std::fs::create_dir_all(b.parent().unwrap()).unwrap();
        let (sa, sb) = (
            engine(&a2, PODMAN_VERSION, clear()),
            engine_at(&b, PODMAN_VERSION, "/data/pm", clear()),
        );
        let (_t, fs) = host_with(&[&a2, &b], &files);
        assert_eq!(go(&fs), Ok(()));
        sa.join().unwrap();
        sb.join().unwrap();
        // A Docker socket whose data root is elsewhere does not stand for
        // the default one, nor does an answer with no root.
        let docker = [("var/lib/docker/containers/abc/config.v2.json", "{}")];
        let c = d.path().join("docker.sock");
        let server = engine_at(&c, DOCKER_VERSION, "/srv/other", clear());
        let (_t, fs) = host_with(&[&c], &docker);
        assert_eq!(go(&fs), Err(reason::MOUNTS_UNKNOWN));
        server.join().unwrap();
        let c = d.path().join("c2").join("docker.sock");
        std::fs::create_dir_all(c.parent().unwrap()).unwrap();
        let server = serve_routes(&c, 3, |line| {
            if line.contains("/version") {
                ok(DOCKER_VERSION)
            } else if line.contains("/info") {
                ok("{}")
            } else {
                clear()
            }
        });
        let (_t, fs) = host_with(&[&c], &docker);
        assert_eq!(go(&fs), Err(reason::MOUNTS_UNKNOWN));
        server.join().unwrap();
    }

    #[test]
    fn a_rootless_socket_does_not_stand_for_roots_store() {
        // Root's Podman store holds a container. For a group install the
        // only Podman socket, served by another user (the test serves as
        // `uid()`, so root is someone else here), is asked about its own
        // containers, but it does not list root's.
        let list = "var/lib/containers/storage/overlay-containers/containers.json";
        let root = uid().wrapping_add(1);
        let d = tempfile::tempdir().unwrap();
        let sock = d.path().join("podman.sock");
        let server = engine(&sock, PODMAN_VERSION, clear());
        let (_t, fs) = host_with(&[&sock], &[(list, "[1]")]);
        assert_eq!(
            super::check(&fs, &places("/net_unix"), &[], "/srv/app/f", root, true, T),
            Err(reason::MOUNTS_UNKNOWN)
        );
        server.join().unwrap();
    }

    #[test]
    fn both_runtimes_holding_containers_each_need_their_own_socket() {
        let docker_files = ("var/lib/docker/containers/abc/config.v2.json", "{}");
        let list = (
            "var/lib/containers/storage/overlay-containers/containers.json",
            "[1]",
        );
        let d = tempfile::tempdir().unwrap();
        let (a, b) = (d.path().join("docker.sock"), d.path().join("podman.sock"));
        let (sa, sb) = (
            engine(&a, DOCKER_VERSION, clear()),
            engine(&b, PODMAN_VERSION, clear()),
        );
        let (_t, fs) = host_with(&[&a, &b], &[docker_files, list]);
        assert_eq!(go(&fs), Ok(()));
        sa.join().unwrap();
        sb.join().unwrap();
        // A socket that cannot say which it is cannot stand for either.
        let c = d.path().join("other.sock");
        let sc = serve_routes(&c, 2, |line| {
            if line.contains("/version") {
                "HTTP/1.0 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n".to_string()
            } else {
                clear()
            }
        });
        let (_t, fs) = host_with(&[&c], &[docker_files]);
        let fixed = [Socket {
            path: c,
            api: Api::Docker,
        }];
        assert_eq!(
            super::check(
                &fs,
                &places("/net_unix"),
                &fixed,
                "/srv/app/f",
                uid(),
                false,
                T
            ),
            Err(reason::MOUNTS_UNKNOWN)
        );
        sc.join().unwrap();
    }
}
