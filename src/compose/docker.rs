//! Running Docker Compose and asking Docker what it runs.
//!
//! Compose is started as its plugin file itself, not through `docker`, so no
//! other plugin and no setting of the `docker` client has a say. It gets a
//! clean environment, an empty stdin, and one fixed socket. What it prints
//! may hold values of the project, so it goes to a file only root can read,
//! or into memory that is wiped, and never to the caller.

use std::fs::File;
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::Deserialize;
use zeroize::Zeroizing;

use super::landlock::{start_of, Domain, Start};
use super::Refusal;
use crate::unix_http::{http, http_get};

pub(crate) mod reason {
    /// Docker or its Compose plugin is not there, is not root's, or is older
    /// than [`super::MIN_COMPOSE`].
    pub const COMPOSE_UNUSABLE: &str = "compose_unusable";
    /// The kernel cannot confine the render.
    pub const NO_LANDLOCK: &str = "no_landlock";
    /// Compose did not accept the project, or it named a file that is not
    /// registered. Compose's words are in the log.
    pub const RENDER_FAILED: &str = "render_failed";
    /// Docker did not answer, or answered something that was not understood.
    pub const DOCKER_UNAVAILABLE: &str = "docker_unavailable";
    /// Compose started and reported a failure. Its words are in the log.
    pub const COMPOSE_FAILED: &str = "compose_failed";
}

/// The oldest Compose the helper runs: `config --no-env-resolution` is in it.
pub(crate) const MIN_COMPOSE: (u32, u32) = (2, 40);
/// Where Docker's packages put the plugin, in the order `docker` looks.
pub(crate) const PLUGINS: &[&str] = &[
    "/usr/local/lib/docker/cli-plugins/docker-compose",
    "/usr/local/libexec/docker/cli-plugins/docker-compose",
    "/usr/lib/docker/cli-plugins/docker-compose",
    "/usr/libexec/docker/cli-plugins/docker-compose",
];
/// The label that says which `up` made a container.
pub(crate) const GENERATION_LABEL: &str = "dev.ferrowarden.compose.generation";
/// On every network that an `up` makes. It is the same each time: Compose
/// makes a network anew when its labels change.
pub(crate) const NETWORK_LABEL: &str = "dev.ferrowarden.compose.network";
/// The most bytes of a rendered project, and of what Docker answers.
const MAX_OUTPUT: usize = 16 * 1024 * 1024;
/// The longest a render may take.
const RENDER_TIME: Duration = Duration::from_secs(30);
/// The longest Docker may take to answer one question.
const API_TIME: Duration = Duration::from_secs(15);
/// The longest Docker may take to remove a container.
const REMOVE_TIME: Duration = Duration::from_secs(30);
const TICK: Duration = Duration::from_millis(20);

fn refuse<T>(code: &'static str) -> Result<T, Refusal> {
    Err(Refusal(code))
}

/// How Compose and Docker are reached.
#[derive(Clone)]
pub(crate) struct Docker {
    pub compose: PathBuf,
    pub socket: PathBuf,
    /// Who must serve the socket: root, outside the tests.
    pub trusted_uid: u32,
    /// `DOCKER_CONFIG` of `pull` and `up`: the registry logins of the host's
    /// operator, in a directory only root can change.
    pub config_dir: PathBuf,
    /// Where Compose's own words go.
    pub log: PathBuf,
}

/// One container, as Docker lists it.
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct Container {
    #[serde(rename = "Id")]
    pub id: String,
    #[serde(rename = "Labels", default)]
    labels: Option<std::collections::BTreeMap<String, String>>,
    #[serde(rename = "Mounts", default)]
    mounts: Option<Vec<MountPoint>>,
}

#[derive(Debug, Clone, Deserialize)]
struct MountPoint {
    #[serde(rename = "Type", default)]
    kind: String,
    #[serde(rename = "Name", default)]
    name: Option<String>,
}

impl Container {
    fn label(&self, name: &str) -> Option<&str> {
        self.labels.as_ref()?.get(name).map(String::as_str)
    }

    pub(crate) fn project(&self) -> Option<&str> {
        self.label("com.docker.compose.project")
    }

    pub(crate) fn service(&self) -> Option<&str> {
        self.label("com.docker.compose.service")
    }

    pub(crate) fn generation(&self) -> Option<&str> {
        self.label(GENERATION_LABEL)
    }

    /// The named volumes it mounts.
    pub(crate) fn volumes(&self) -> impl Iterator<Item = &str> {
        self.mounts
            .iter()
            .flatten()
            .filter(|m| m.kind == "volume")
            .filter_map(|m| m.name.as_deref())
    }
}

/// How a container is doing, as of one look at it: its state, its health if it
/// has a check, and its exit code once it has ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Health {
    pub state: String,
    pub health: String,
    pub exit_code: Option<i64>,
}

#[derive(Deserialize)]
struct Inspect {
    #[serde(rename = "State")]
    state: InspectState,
}

#[derive(Deserialize)]
struct InspectState {
    #[serde(rename = "Status", default)]
    status: String,
    #[serde(rename = "ExitCode", default)]
    exit_code: i64,
    #[serde(rename = "Health", default)]
    health: Option<InspectHealth>,
}

#[derive(Deserialize)]
struct InspectHealth {
    #[serde(rename = "Status", default)]
    status: String,
}

/// A container id as Docker prints one: nothing else goes into a request or
/// an argument.
fn is_id(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl Docker {
    fn get(&self, target: &str) -> Result<Option<Vec<u8>>, Refusal> {
        let deadline = Instant::now() + API_TIME;
        let resp = http_get(&self.socket, self.trusted_uid, target, deadline, MAX_OUTPUT)
            .or(refuse(reason::DOCKER_UNAVAILABLE))?;
        match resp.status {
            200 => Ok(Some(resp.body)),
            404 => Ok(None),
            _ => refuse(reason::DOCKER_UNAVAILABLE),
        }
    }

    /// Every container of the host, running or not.
    pub(crate) fn containers(&self) -> Result<Vec<Container>, Refusal> {
        let body = self
            .get("/containers/json?all=1")?
            .ok_or(Refusal(reason::DOCKER_UNAVAILABLE))?;
        let list: Vec<Container> =
            serde_json::from_slice(&body).or(refuse(reason::DOCKER_UNAVAILABLE))?;
        if list.iter().any(|c| !is_id(&c.id)) {
            return refuse(reason::DOCKER_UNAVAILABLE);
        }
        Ok(list)
    }

    /// The logging driver of a container that names none.
    pub(crate) fn default_logging(&self) -> Result<String, Refusal> {
        #[derive(serde::Deserialize)]
        struct Info {
            #[serde(rename = "LoggingDriver")]
            driver: String,
        }
        let body = self
            .get("/info")?
            .ok_or(Refusal(reason::DOCKER_UNAVAILABLE))?;
        let info: Info = serde_json::from_slice(&body).or(refuse(reason::DOCKER_UNAVAILABLE))?;
        Ok(info.driver)
    }

    /// The ids of the networks an `up` of the helper made for the project.
    pub(crate) fn networks(&self, project: &str) -> Result<Vec<String>, Refusal> {
        #[derive(serde::Deserialize)]
        struct Network {
            #[serde(rename = "Id")]
            id: String,
            #[serde(rename = "Labels", default)]
            labels: Option<std::collections::BTreeMap<String, String>>,
        }
        let body = self
            .get("/networks")?
            .ok_or(Refusal(reason::DOCKER_UNAVAILABLE))?;
        let all: Vec<Network> =
            serde_json::from_slice(&body).or(refuse(reason::DOCKER_UNAVAILABLE))?;
        let ids: Vec<String> = all
            .into_iter()
            .filter(|n| {
                let label = |name: &str| n.labels.as_ref().and_then(|l| l.get(name));
                label(NETWORK_LABEL).is_some()
                    && label("com.docker.compose.project").is_some_and(|p| p == project)
            })
            .map(|n| n.id)
            .collect();
        if ids.iter().any(|id| !is_id(id)) {
            return refuse(reason::DOCKER_UNAVAILABLE);
        }
        Ok(ids)
    }

    /// Removes a network by its id. One that has gone already is fine, and one
    /// that a container is attached to stays.
    pub(crate) fn remove_network(&self, id: &str) -> Result<(), Refusal> {
        match self.delete(&format!("/networks/{id}"))? {
            204 | 403 | 404 => Ok(()),
            _ => refuse(reason::DOCKER_UNAVAILABLE),
        }
    }

    /// Whether Docker has a volume of this name. One with a name that does not
    /// go into a request as it is counts as there.
    pub(crate) fn has_volume(&self, name: &str) -> Result<bool, Refusal> {
        let plain = !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        Ok(!plain || self.get(&format!("/volumes/{name}"))?.is_some())
    }

    /// `None` when the container has gone meanwhile.
    pub(crate) fn health(&self, c: &Container) -> Result<Option<Health>, Refusal> {
        let Some(body) = self.get(&format!("/containers/{}/json", c.id))? else {
            return Ok(None);
        };
        let i: Inspect = serde_json::from_slice(&body).or(refuse(reason::DOCKER_UNAVAILABLE))?;
        let ended = matches!(i.state.status.as_str(), "exited" | "dead");
        Ok(Some(Health {
            health: i.state.health.map_or_else(|| "none".into(), |h| h.status),
            exit_code: ended.then_some(i.state.exit_code),
            state: i.state.status,
        }))
    }

    /// Stops and removes one container. One that has gone already is fine.
    pub(crate) fn remove(&self, c: &Container) -> Result<(), Refusal> {
        match self.delete(&format!("/containers/{}?force=true", c.id))? {
            204 | 404 => Ok(()),
            _ => refuse(reason::DOCKER_UNAVAILABLE),
        }
    }

    /// The status of the answer to a `DELETE`.
    fn delete(&self, target: &str) -> Result<u16, Refusal> {
        let deadline = Instant::now() + REMOVE_TIME;
        http(
            &self.socket,
            self.trusted_uid,
            "DELETE",
            target,
            deadline,
            MAX_OUTPUT,
        )
        .map(|resp| resp.status)
        .or(refuse(reason::DOCKER_UNAVAILABLE))
    }

    /// The command every run of Compose starts from.
    fn command(&self) -> Command {
        let mut cmd = Command::new(&self.compose);
        cmd.env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            // Not there: nothing is read from a home.
            .env("HOME", "/nonexistent")
            .env("DOCKER_CONFIG", "/nonexistent")
            .env("COMPOSE_EXPERIMENTAL_GIT_REMOTE", "false")
            .env("COMPOSE_EXPERIMENTAL_OCI_REMOTE", "false")
            .env("COMPOSE_DISABLE_ENV_FILE", "false")
            .current_dir("/")
            .stdin(Stdio::null());
        cmd
    }

    /// What the Compose program needs to start. One that is no ELF program
    /// (a script, say) would need more than the domain gives it.
    fn start(&self) -> Result<Start, Refusal> {
        start_of(&self.compose).or(refuse(reason::COMPOSE_UNUSABLE))
    }

    /// Whether the Compose that is there is new enough.
    pub(crate) fn check_version(&self) -> Result<(), Refusal> {
        let bad = Refusal(reason::COMPOSE_UNUSABLE);
        let domain =
            Domain::reading(&[], &self.compose, self.start()?).or(refuse(reason::NO_LANDLOCK))?;
        let mut cmd = self.command();
        cmd.args(["version", "--short"]);
        let out = self.confined(cmd, domain).map_err(|_| bad)?;
        let text = std::str::from_utf8(&out).map_err(|_| bad)?;
        match version(text) {
            Some(v) if v >= MIN_COMPOSE => Ok(()),
            _ => Err(bad),
        }
    }

    /// Renders with `compose config`, confined to reading `files`, and returns
    /// the JSON.
    pub(crate) fn render(
        &self,
        project: &str,
        directory: &Path,
        file: &Path,
        env_file: Option<&Path>,
        files: &[&Path],
        resolve_env: bool,
    ) -> Result<Zeroizing<Vec<u8>>, Refusal> {
        let domain =
            Domain::reading(files, &self.compose, self.start()?).or(refuse(reason::NO_LANDLOCK))?;
        let mut cmd = self.command();
        cmd.arg("--project-name")
            .arg(project)
            .arg("--project-directory")
            .arg(directory)
            .arg("--file")
            .arg(file)
            .arg("--env-file")
            .arg(env_file.unwrap_or(Path::new("/dev/null")))
            // Every profile is checked, so none can hide a service.
            .args(["--profile", "*", "config", "--format", "json"]);
        if !resolve_env {
            cmd.arg("--no-env-resolution");
        }
        self.confined(cmd, domain)
    }

    /// Runs `cmd` in `domain` and returns its stdout. Its stderr goes to the
    /// log. A failure, a time-out or too much output is `render_failed`.
    fn confined(&self, mut cmd: Command, domain: Domain) -> Result<Zeroizing<Vec<u8>>, Refusal> {
        let failed = Refusal(reason::RENDER_FAILED);
        cmd.stdout(Stdio::piped()).stderr(self.log_file()?);
        let helper = std::process::id();
        // SAFETY: the closure makes a few raw system calls and touches no
        // memory but the errno, so it is safe between `fork` and `execve`.
        unsafe {
            cmd.pre_exec(move || {
                die_with_parent(helper)?;
                domain.enter().map_err(std::io::Error::from_raw_os_error)
            });
        }
        let mut child = cmd.spawn().map_err(|_| failed)?;
        let stdout = child.stdout.take().ok_or(failed)?;
        // Read in a thread, so a child that neither writes nor ends is still
        // ended in time.
        let reader = std::thread::spawn(move || {
            let mut out = Zeroizing::new(Vec::with_capacity(1024 * 1024));
            let read = stdout.take(MAX_OUTPUT as u64 + 1).read_to_end(&mut out);
            read.ok().filter(|n| *n <= MAX_OUTPUT).map(|_| out)
        });
        let until = Instant::now() + RENDER_TIME;
        let status = loop {
            match child.try_wait() {
                Ok(Some(s)) => break Some(s),
                Ok(None) if Instant::now() < until => std::thread::sleep(TICK),
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
            }
        };
        let out = reader.join().ok().flatten().ok_or(failed)?;
        match status {
            Some(s) if s.success() => Ok(out),
            _ => Err(failed),
        }
    }

    /// The log, opened to append. `run` empties it when a call starts.
    fn log_file(&self) -> Result<File, Refusal> {
        // data-inventory: compose-helper-log
        std::fs::OpenOptions::new()
            .append(true)
            .open(&self.log)
            .or(refuse(super::reason::HOST_NOT_PREPARED))
    }

    /// Runs a Compose subcommand on a rendered file, with Docker, and waits for
    /// it to end. Everything it prints goes to the log.
    pub(crate) fn compose(
        &self,
        project: &str,
        rendered: &Path,
        args: &[&str],
    ) -> Result<(), Refusal> {
        let directory = rendered.parent().ok_or(Refusal(reason::COMPOSE_FAILED))?;
        let mut host = std::ffi::OsString::from("unix://");
        host.push(&self.socket);
        let mut cmd = self.command();
        cmd.env("DOCKER_HOST", host)
            .env("DOCKER_CONFIG", &self.config_dir)
            .arg("--project-name")
            .arg(project)
            .arg("--project-directory")
            .arg(directory)
            .arg("--file")
            .arg(rendered)
            .args(["--env-file", "/dev/null"])
            .args(args)
            .stdout(self.log_file()?)
            .stderr(self.log_file()?);
        let helper = std::process::id();
        // SAFETY: two raw system calls, as above.
        unsafe {
            cmd.pre_exec(move || die_with_parent(helper));
        }
        match cmd.status() {
            Ok(s) if s.success() => Ok(()),
            _ => refuse(reason::COMPOSE_FAILED),
        }
    }
}

/// Ends the child when the helper (the process `parent`) ends, whatever ends
/// it, so no Compose goes on after the locks are released.
fn die_with_parent(parent: u32) -> std::io::Result<()> {
    // SAFETY: a plain call with integers.
    if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // A helper that ended before that sends no signal: the child has another
    // parent by now.
    // SAFETY: a plain call that cannot fail.
    if u32::try_from(unsafe { libc::getppid() }) != Ok(parent) {
        return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
    }
    Ok(())
}

/// Major and minor of `v2.40.3`, `5.8.1` or `2.40.3-desktop.1`.
fn version(text: &str) -> Option<(u32, u32)> {
    let mut parts = text.trim().trim_start_matches('v').split('.');
    Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_child_of_another_parent_does_not_start() {
        let spawn = |parent: u32| {
            let mut cmd = Command::new("true");
            // SAFETY: as in `confined`.
            unsafe {
                cmd.pre_exec(move || die_with_parent(parent));
            }
            cmd.status().map(|s| s.success()).ok()
        };
        assert_eq!(spawn(std::process::id()), Some(true));
        assert_eq!(spawn(std::process::id() + 1), None);
    }

    #[test]
    fn versions() {
        assert_eq!(version("2.40.3\n"), Some((2, 40)));
        assert_eq!(version("v5.8.1"), Some((5, 8)));
        assert_eq!(version("2.40.3-desktop.1\n"), Some((2, 40)));
        for bad in ["", "dev", "2", "2.x"] {
            assert_eq!(version(bad), None, "{bad:?}");
        }
        assert!((2, 33) < MIN_COMPOSE && (5, 0) > MIN_COMPOSE);
    }

    #[test]
    fn ids() {
        assert!(is_id(&"0a".repeat(32)));
        assert!(!is_id(&"0a".repeat(31)));
        assert!(!is_id(&"0A".repeat(32)));
        assert!(!is_id("../../info"));
    }
}
