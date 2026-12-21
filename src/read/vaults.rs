//! What no read may show on a host that runs Ferrowarden or a vault
//! (docs/design/root-reads-v0.6.0.md, "On the host that runs Ferrowarden or
//! the vault").
//!
//! * **In a container.** Every container runtime of the host is asked, before
//!   every call, which containers and volumes it has. The bind mounts and
//!   volumes of a secrets store's containers, and of the others of its
//!   Compose project, may not be shown. One runtime that cannot be asked
//!   refuses the call (`containers_unknown`). A container counts as a secrets
//!   store's by its image and labels ([`crate::store_names`]) or because a
//!   program of [`PROGRAMS`] runs in it.
//! * **Outside one.** The helper sees that such a program runs but not where
//!   its data is, so root says so in `/etc/ferrowarden-exec/reads.conf`
//!   ([`HostReads`]). With fewer `service` lines than services that run, the
//!   call is refused (`vault_not_named`).
//!
//! A process of a run user does not count, nor does the runtime of one: every
//! one of its uids a run user's. What a run user's process holds, the run
//! user can read without the helper, and a run user (the agent, through a
//! run) could otherwise stop every read with a program called `vault`. A
//! process of any other account counts, whoever it is: a vault can run as a
//! service account or as a person's own login, and no rule tells those from
//! a program that only has the name.
//!
//! A container that root's own runtimes do not list (a user's rootless one,
//! or one in another container host such as LXC) counts as outside one. What
//! a user's runtime says can add to what is protected, and takes nothing
//! away: that user could make it say anything.

use std::collections::{BTreeSet, HashSet};
use std::ffi::OsStr;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Deserializer};

use super::files::led_to;
use super::{reason, refuse, Layer, Layers, Refusal};
use crate::install::fsx::{self, Fs};
use crate::install::hostconf::related;
use crate::mountinfo::{at_or_under, Mounts};
use crate::store_names::{
    is_image_id, is_protected_image, label_protected, volume_name_protected, Labels,
    LABEL_COMPOSE_PROJECT,
};
use crate::ticket::valid_path;
use crate::unix_http::http_get;

/// The names of programs that hold secrets. A renamed one is not found.
pub(crate) const PROGRAMS: &[&str] = &["ferrowarden", "vaultwarden", "vault", "bao"];
/// The most bytes of `reads.conf`.
pub(crate) const MAX_CONF: usize = 64 * 1024;
/// All container runtimes together must have answered within this.
pub(crate) const ASK_TIME: Duration = Duration::from_secs(10);
/// The most bytes of one answer of a runtime.
const MAX_ANSWER: usize = 16 * 1024 * 1024;
const MAX_PROCESSES: usize = 1_000_000;
/// The most bytes of a file of `/proc` that says something about a process.
const MAX_PROC_FILE: usize = 1024 * 1024;

const UNKNOWN: &str = reason::CONTAINERS_UNKNOWN;

// ---- reads.conf ----

/// `/etc/ferrowarden-exec/reads.conf`, what root says about the whole host:
///
/// ```text
/// service <program> <data directory>   (a program of PROGRAMS that runs
///                                       outside a container)
/// never <path>                         (nothing at or under it is shown)
/// ```
///
/// Comments and everything unknown are as in `install.conf`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct HostReads {
    services: Vec<(String, String)>,
    never: Vec<String>,
}

impl HostReads {
    pub(crate) fn parse(text: &str) -> Result<Self, ()> {
        let mut out = Self::default();
        for raw in text.lines() {
            if raw.trim_start().starts_with('#') {
                continue;
            }
            if raw.contains('#') {
                return Err(());
            }
            let words: Vec<&str> = raw.split_whitespace().collect();
            match words.as_slice() {
                [] => {}
                ["service", program, dir] => {
                    // Two services do not share a directory, so a second line
                    // for one of them must not count for another.
                    if !PROGRAMS.contains(program)
                        || !valid_path(dir)
                        || out.services.iter().any(|(_, d)| related(d, dir))
                    {
                        return Err(());
                    }
                    out.services
                        .push(((*program).to_owned(), (*dir).to_owned()));
                }
                ["never", path] => {
                    if !valid_path(path) || out.never.iter().any(|n| n == path) {
                        return Err(());
                    }
                    out.never.push((*path).to_owned());
                }
                _ => return Err(()),
            }
        }
        Ok(out)
    }

    /// How many services of `program` have a line whose directory is there.
    /// The line must give the directory's own name: whoever can change a link
    /// could make it lead to another directory than the service's. One that
    /// shows what another line's directory has, or a part of it, is not
    /// counted again.
    fn named(&self, program: &str, mounts: &Mounts) -> Result<usize, Refusal> {
        let mut dirs = Vec::new();
        for (of, dir) in &self.services {
            let own = std::fs::canonicalize(dir).is_ok_and(|real| real == Path::new(dir));
            let Some(md) = std::fs::metadata(dir).ok().filter(|md| own && md.is_dir()) else {
                continue;
            };
            let names = mounts.names(dir).ok_or(Refusal(reason::HOST_UNREADABLE))?;
            dirs.push((of, dir, (md.dev(), md.ino()), names));
        }
        Ok(dirs
            .iter()
            .enumerate()
            .filter(|(n, (of, dir, inode, _))| {
                *of == program
                    && !dirs[..*n].iter().any(|(_, _, i, _)| i == inode)
                    && !dirs.iter().any(|(_, _, i, names)| {
                        i != inode && names.iter().any(|name| at_or_under(dir, name))
                    })
            })
            .count())
    }
}

// ---- what a runtime says ----

/// A member that must be there. `null` is an empty list.
fn list<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Vec<T>, D::Error> {
    Ok(Option::deserialize(d)?.unwrap_or_default())
}

#[derive(Deserialize)]
struct Container {
    #[serde(rename = "Id")]
    id: String,
    #[serde(rename = "Image", default)]
    image: Option<String>,
    #[serde(rename = "ImageID", default)]
    image_id: Option<String>,
    #[serde(rename = "Labels", default)]
    labels: Labels,
}

#[derive(Deserialize)]
struct Inspected {
    #[serde(rename = "Mounts", deserialize_with = "list")]
    mounts: Vec<Mount>,
}

/// What a container was made from.
#[derive(Deserialize)]
struct Made {
    #[serde(rename = "Config")]
    config: Config,
}

#[derive(Deserialize)]
struct Config {
    #[serde(rename = "Image")]
    image: String,
}

/// The first process of a container, 0 when it does not run.
#[derive(Deserialize)]
struct First {
    #[serde(rename = "State")]
    state: State,
}

#[derive(Deserialize)]
struct State {
    #[serde(rename = "Pid")]
    pid: u32,
}

#[derive(Deserialize)]
struct Mount {
    #[serde(rename = "Type", default)]
    kind: String,
    #[serde(rename = "Name", default)]
    name: Option<String>,
    #[serde(rename = "Source", default)]
    source: Option<String>,
}

#[derive(Deserialize)]
struct Volumes {
    #[serde(rename = "Volumes", deserialize_with = "list")]
    volumes: Vec<Volume>,
}

#[derive(Deserialize)]
struct Volume {
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "Driver", default)]
    driver: String,
    #[serde(rename = "Mountpoint", default)]
    mountpoint: String,
    #[serde(rename = "Labels", default)]
    labels: Labels,
    #[serde(rename = "Options", default)]
    options: Labels,
}

#[derive(Deserialize)]
struct Image {
    #[serde(rename = "RepoTags", default)]
    tags: Option<Vec<String>>,
    #[serde(rename = "RepoDigests", default)]
    digests: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct Info {
    #[serde(rename = "DockerRootDir")]
    root: String,
}

fn project(labels: &Labels) -> Option<&str> {
    labels
        .as_ref()?
        .get(LABEL_COMPOSE_PROJECT)
        .map(String::as_str)
}

/// One runtime, as it answered.
struct Runtime {
    socket: PathBuf,
    /// Who serves the socket.
    uid: u32,
    containers: Vec<Container>,
    /// The containers that are a secrets store's by image or label.
    stores: HashSet<String>,
    volumes: Vec<Volume>,
}

/// One question, answered with 200 or 404 (`None`).
fn get<T: serde::de::DeserializeOwned>(
    socket: &Path,
    uid: u32,
    target: &str,
    until: Instant,
) -> Result<Option<T>, &'static str> {
    let resp = http_get(socket, uid, target, until, MAX_ANSWER).map_err(|_| UNKNOWN)?;
    match resp.status {
        200 => serde_json::from_slice(&resp.body)
            .map(Some)
            .map_err(|_| UNKNOWN),
        404 => Ok(None),
        _ => Err(UNKNOWN),
    }
}

/// A container's id as the runtimes print one: it goes into a request, and is
/// looked for in the names of control groups.
fn is_id(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl Runtime {
    /// Asks the runtime what it has, and adds where it keeps it to `places`.
    fn ask(
        socket: &Path,
        uid: u32,
        until: Instant,
        places: &mut Vec<String>,
    ) -> Result<Self, &'static str> {
        let info: Info = get(socket, uid, "/info", until)?.ok_or(UNKNOWN)?;
        if !info.root.starts_with('/') {
            return Err(UNKNOWN);
        }
        places.push(info.root);
        let containers: Option<Vec<Container>> =
            get(socket, uid, "/containers/json?all=1", until)?.ok_or(UNKNOWN)?;
        let containers = containers.unwrap_or_default();
        let mut stores = HashSet::new();
        for c in &containers {
            if !is_id(&c.id) {
                return Err(UNKNOWN);
            }
            if label_protected(&c.labels) || image_protected(socket, uid, c, until)? {
                stores.insert(c.id.clone());
            }
        }
        let volumes: Volumes = get(socket, uid, "/volumes", until)?.ok_or(UNKNOWN)?;
        Ok(Self {
            socket: socket.to_path_buf(),
            uid,
            containers,
            stores,
            volumes: volumes.volumes,
        })
    }

    /// The control group of a container that runs, as the runtime's word for
    /// its first process and the kernel's for that process have it.
    fn group(&self, fs: &Fs, id: &str, until: Instant) -> Result<Option<String>, Refusal> {
        let first: Option<First> = get(
            &self.socket,
            self.uid,
            &format!("/containers/{id}/json"),
            until,
        )
        .map_err(Refusal)?;
        let Some(pid) = first.map(|f| f.state.pid).filter(|pid| *pid > 0) else {
            return Ok(None);
        };
        let groups = proc_file(fs, &pid.to_string(), "cgroup")?;
        Ok(groups.and_then(|g| group_of(&g, id)))
    }

    /// The container `r` runs in, if it is one of this runtime's. The name of
    /// the control group alone does not say so: a user may have a part of the
    /// control groups to name as they like.
    fn container_of(&self, fs: &Fs, r: &Running, until: Instant) -> Result<Option<&str>, Refusal> {
        for c in &self.containers {
            let Some(group) = group_of(&r.cgroup, &c.id) else {
                continue;
            };
            if self.group(fs, &c.id, until)? == Some(group) {
                return Ok(Some(&c.id));
            }
        }
        Ok(None)
    }

    /// Adds where the data of the secrets stores' containers is to `places`.
    /// `within` is the containers in which one of [`PROGRAMS`] runs.
    fn protect(
        &self,
        within: &HashSet<String>,
        mounts: &Mounts,
        until: Instant,
        places: &mut Vec<String>,
    ) -> Result<(), &'static str> {
        let store = |c: &&Container| self.stores.contains(&c.id) || within.contains(&c.id);
        // A project is one deployment: its other containers may hold a copy.
        let projects: HashSet<&str> = self
            .containers
            .iter()
            .filter(store)
            .filter_map(|c| project(&c.labels))
            .collect();
        let of_project = |labels: &Labels| project(labels).is_some_and(|p| projects.contains(p));
        let mut used: HashSet<String> = HashSet::new();
        for c in self
            .containers
            .iter()
            .filter(|c| store(c) || of_project(&c.labels))
        {
            // Removed just now: what it had mounted cannot be told any more.
            let inspected: Inspected = get(
                &self.socket,
                self.uid,
                &format!("/containers/{}/json", c.id),
                until,
            )?
            .ok_or(UNKNOWN)?;
            for m in inspected.mounts {
                let source = m.source.filter(|s| s.starts_with('/'));
                match m.kind.as_str() {
                    "tmpfs" => {}
                    "volume" => {
                        used.insert(m.name.ok_or(UNKNOWN)?);
                        places.extend(source);
                    }
                    _ => places.push(source.ok_or(UNKNOWN)?),
                }
            }
        }
        for v in &self.volumes {
            let theirs = used.remove(&v.name)
                || label_protected(&v.labels)
                || volume_name_protected(&v.name)
                || of_project(&v.labels);
            if theirs {
                v.places(mounts, places)?;
            }
        }
        // One that is used but not listed.
        if !used.is_empty() {
            return Err(UNKNOWN);
        }
        Ok(())
    }
}

/// Whether the container's image is a secrets store's. A runtime gives an id in
/// place of a name once the name has gone to a newer image. Then the name the
/// container was made with decides, and the names that image still has.
fn image_protected(
    socket: &Path,
    uid: u32,
    c: &Container,
    until: Instant,
) -> Result<bool, &'static str> {
    let image = c.image.as_deref().unwrap_or("");
    if !image.is_empty() && !is_image_id(image) {
        return Ok(is_protected_image(image));
    }
    // With neither a name nor an id nobody knows what it is.
    let id = c
        .image_id
        .as_deref()
        .into_iter()
        .chain([image])
        .find(|id| is_image_id(id))
        .ok_or(UNKNOWN)?;
    let made: Made =
        get(socket, uid, &format!("/containers/{}/json", c.id), until)?.ok_or(UNKNOWN)?;
    if is_protected_image(&made.config.image) {
        return Ok(true);
    }
    let image: Option<Image> = get(socket, uid, &format!("/images/{id}/json"), until)?;
    Ok(image.is_some_and(|i| {
        let names = i.tags.into_iter().chain(i.digests).flatten();
        names.into_iter().any(|n| is_protected_image(&n))
    }))
}

impl Volume {
    /// Adds where the volume's files are on the host to `places`. Where that
    /// cannot be told it is an error.
    fn places(&self, mounts: &Mounts, places: &mut Vec<String>) -> Result<(), &'static str> {
        let at = self.mountpoint.as_str();
        if at.starts_with('/') {
            places.push(at.to_owned());
        }
        let option = |name: &str| self.options.as_ref().and_then(|o| o.get(name));
        let kind = option("type").map_or("", String::as_str);
        let bind = kind == "none"
            || option("o")
                .is_some_and(|o| o.split(',').any(|f| matches!(f.trim(), "bind" | "rbind")));
        if self.driver == "local" {
            if bind {
                // A directory of the host under another name.
                let device = option("device").filter(|d| d.starts_with('/'));
                places.push(device.ok_or(UNKNOWN)?.clone());
                return Ok(());
            }
            // A directory of the runtime's own, or nothing on a disk.
            if (kind.is_empty() && option("device").is_none() && at.starts_with('/'))
                || kind == "tmpfs"
            {
                return Ok(());
            }
        }
        // Another file system. The mount table tells its other names, but
        // only while it is mounted.
        if at.starts_with('/') && mounts.is_point(at) {
            Ok(())
        } else {
            Err(UNKNOWN)
        }
    }
}

// ---- what runs ----

/// A process of one of [`PROGRAMS`].
#[derive(Debug, Clone, PartialEq, Eq)]
struct Running {
    pid: u32,
    program: &'static str,
    /// The control groups it is in, as `/proc/<pid>/cgroup` has them.
    cgroup: String,
}

/// The line of `/proc/<pid>/cgroup` whose group has the container's id in its
/// name, up to that name: what is below it is the container's own.
fn group_of(groups: &str, id: &str) -> Option<String> {
    groups.lines().find_map(|line| {
        let name = line.find(id)?;
        let end = line[name..].find('/').map_or(line.len(), |n| name + n);
        Some(line[..end].to_owned())
    })
}

fn unreadable<E>(_: E) -> Refusal {
    Refusal(reason::HOST_UNREADABLE)
}

fn proc_file(fs: &Fs, pid: &str, name: &str) -> Result<Option<String>, Refusal> {
    let path = Path::new("/proc").join(pid).join(name);
    Ok(fs
        .read_plain(&path, MAX_PROC_FILE)
        .map_err(unreadable)?
        .map(|b| String::from_utf8_lossy(&b).into_owned()))
}

/// Every process of one of [`PROGRAMS`], in a container or outside one: by
/// the name of its file, or else the name the kernel shows for it. A process
/// all of whose uids are a run user's (`run_user`) is passed over (see the
/// module comment).
fn running(fs: &Fs, run_user: &dyn Fn(u32) -> bool) -> Result<Vec<Running>, Refusal> {
    let known = |name: &OsStr| PROGRAMS.iter().copied().find(|p| name == *p);
    let mut out = Vec::new();
    for entry in fs
        .list_plain(Path::new("/proc"), MAX_PROCESSES)
        .map_err(unreadable)?
    {
        let Some(name) = fsx::numbered(&entry) else {
            continue;
        };
        // A kernel thread has no program, and a process may have ended.
        let exe = fs
            .read_link_plain(&Path::new("/proc").join(name).join("exe"))
            .map_err(unreadable)?;
        let by_file = exe.and_then(|exe| {
            let text = exe.to_string_lossy();
            let plain = text.strip_suffix(" (deleted)").unwrap_or(&text);
            known(Path::new(plain).file_name()?)
        });
        let Some(comm) = proc_file(fs, name, "comm")? else {
            continue;
        };
        let by_name = known(OsStr::new(comm.trim_end_matches('\n')));
        let Some(program) = by_file.or(by_name) else {
            continue;
        };
        let dir = Path::new("/proc").join(name);
        match crate::install::uids_of(fs, &dir).map_err(unreadable)? {
            Some(uids) if uids.iter().all(|u| run_user(*u)) => continue,
            Some(_) => {}
            // Ended since it was found.
            None => continue,
        }
        out.push(Running {
            pid: name.parse().map_err(unreadable)?,
            program,
            // Without one it is in no container that could be told.
            cgroup: proc_file(fs, name, "cgroup")?.unwrap_or_default(),
        });
    }
    Ok(out)
}

/// The parent of a process; `None` when it has ended.
fn parent(fs: &Fs, pid: u32) -> Result<Option<u32>, Refusal> {
    let Some(status) = proc_file(fs, &pid.to_string(), "status")? else {
        return Ok(None);
    };
    let parent = status
        .lines()
        .find_map(|l| l.strip_prefix("PPid:"))
        .and_then(|v| v.trim().parse().ok());
    parent.map(Some).ok_or(Refusal(reason::HOST_UNREADABLE))
}

/// Refuses when more services run outside a container than root has named.
/// What a service started itself, at any depth, is part of it.
fn all_named(
    outside: &[Running],
    conf: &HostReads,
    mounts: &Mounts,
    parent: &dyn Fn(u32) -> Result<Option<u32>, Refusal>,
) -> Result<(), Refusal> {
    for program in PROGRAMS {
        let pids: BTreeSet<u32> = outside
            .iter()
            .filter(|r| r.program == *program)
            .map(|r| r.pid)
            .collect();
        let mut services = 0;
        for pid in &pids {
            let mut up = *pid;
            let mut seen = HashSet::from([up]);
            let started = loop {
                match parent(up)? {
                    Some(p) if pids.contains(&p) && p != *pid => break true,
                    // The ids change under this walk, so it could go round.
                    Some(p) if p > 0 && seen.insert(p) => up = p,
                    _ => break false,
                }
            };
            services += usize::from(!started);
        }
        if services > conf.named(program, mounts)? {
            return refuse(reason::VAULT_NOT_NAMED);
        }
    }
    Ok(())
}

/// The time zone, which many containers have mounted. It is no secret, and
/// programs in the view show wrong times without it.
fn is_time_zone(path: &str) -> bool {
    matches!(path, "/etc/localtime" | "/etc/timezone") || at_or_under(path, super::files::ZONES)
}

/// Every path nothing at or under which may be shown, on top of the protected
/// files, or a refusal. `mounts` is the host's mount table.
/// `run_user` says whether a uid is one of the host's run users' (or of
/// their containers'): their processes and runtimes do not count.
pub(crate) fn places(
    fs: &Fs,
    conf: &HostReads,
    via_docker: &[String],
    run_user: &dyn Fn(u32) -> bool,
    mounts: &Mounts,
    layers: &Layers,
) -> Result<Vec<String>, Refusal> {
    let until = Instant::now() + ASK_TIME;
    let mut places = Vec::new();
    let mut runtimes = Vec::new();
    crate::install::ask_runtimes(
        fs,
        via_docker,
        run_user,
        until,
        &mut |socket, uid, until| {
            runtimes.push(Runtime::ask(socket, uid, until, &mut places)?);
            Ok(())
        },
    )
    // The search itself has the installer's word for the same thing.
    .map_err(|_| Refusal(UNKNOWN))?;
    // After the containers: a container that is started between the two is not
    // on the list, so what runs in it counts as outside one.
    let mut within = HashSet::new();
    let mut outside = Vec::new();
    for r in running(fs, run_user)? {
        let mut container = None;
        for rt in runtimes.iter().filter(|rt| rt.uid == 0) {
            container = container.or(rt.container_of(fs, &r, until)?);
        }
        match container {
            Some(id) => {
                within.insert(id.to_owned());
            }
            None => outside.push(r),
        }
    }
    all_named(&outside, conf, mounts, &|pid| parent(fs, pid))?;
    for rt in &runtimes {
        rt.protect(&within, mounts, until, &mut places)
            .map_err(Refusal)?;
    }
    places.retain(|p| !is_time_zone(p));
    places.extend(conf.services.iter().map(|(_, dir)| dir.clone()));
    places.extend(conf.never.iter().cloned());
    if layers.on(Layer::Aliases) {
        places = with_other_names(places, mounts)?;
    }
    Ok(places)
}

/// Adds the other names each place, what is mounted below it, and their parts
/// have now. A volume can be unmounted before the files are looked at, and then
/// nothing tells any more that another mount shows the same files.
fn with_other_names(mut places: Vec<String>, mounts: &Mounts) -> Result<Vec<String>, Refusal> {
    // Where a link leads is another name, and the one that is mounted.
    places.append(&mut led_to(&places)?);
    let mut names = Vec::new();
    for place in &places {
        names.extend(
            mounts
                .names(place)
                .ok_or(Refusal(reason::HOST_UNREADABLE))?,
        );
    }
    places.append(&mut names);
    places.sort_unstable();
    places.dedup();
    Ok(places)
}

#[cfg(test)]
mod tests;
