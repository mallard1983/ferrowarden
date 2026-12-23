//! One call of `ferrowarden-compose`, from its arguments to its answer.
//!
//! The order, each failure being its reason:
//!
//! 1. the arguments, that it runs as root, and that the host's own files and
//!    directories are root's (`usage`, `not_root`, `host_not_prepared`);
//! 2. the ticket and the list on stdin, for every call (`bad_input`, the
//!    ticket's own reasons, `list_mismatch`, `ticket_mismatch`), and that the
//!    ticket's host and port are one of the installer's `target` lines and
//!    its target one the registration serves (`wrong_target`). A `status`
//!    ends here: it says what the project's containers are doing, and takes
//!    no lock, does not spend its ticket and does not take its list;
//! 3. the locks: the helper's own, so one call runs at a time, then the
//!    host's protected-file lock, shared, so no protected file is being
//!    written (`lock_busy`);
//! 4. the clock floor, and the ticket is spent (`ticket_expired`,
//!    `ticket_spent`);
//! 5. the ticket's list becomes the target's list;
//! 6. every generation of every project is checked against the lists as they
//!    are now, and the containers of one that no longer passes are removed;
//! 7. the action.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::Value;
use sha2::{Digest, Sha384};
use zeroize::Zeroizing;

use super::conf::{self, InputKind, Registration};
use super::docker::{self, Container, Docker, GENERATION_LABEL, NETWORK_LABEL};
use super::generation::{self, Generation, Record};
use super::hostfs::{self, Captured, HostFs};
use super::list::{self, ProtectedList};
use super::mountinfo::{self, Mounts};
use super::policy::{self, Verdict};
use super::{reason, Refusal};
use crate::compose_ticket::{self, Action, ComposeTicket};
use crate::install::accounts::{self, Accounts, RunIds};
use crate::install::helper::{lock_and_spend, read_part, Places, Stop};
use crate::install::hostconf::{self, HostConf};
use crate::install::{fsx, written};

/// The longest one call lives, in seconds. An `up` may have images to pull.
pub(crate) const CALL_MAX_SECS: u64 = 1800;
/// All of stdin must arrive within this.
const INPUT_TIME: Duration = Duration::from_secs(30);
/// Both locks must be taken within this.
const LOCK_TIME: Duration = Duration::from_secs(30);
/// The shortest value that is searched for: the scrubber's.
const MIN_SECRET: usize = 4;
/// The most processes, and the most tasks, that are looked at.
const MAX_TASKS: usize = 200_000;
/// The most bytes of the record of a project's volumes.
const MAX_HELD: usize = 1024 * 1024;
/// The most bytes of a registration.
const MAX_REGISTRATION: usize = 64 * 1024;

/// The fixed places of the host. The binary uses [`Config::fixed`] and
/// nothing can change it; tests build their own.
#[derive(Clone)]
pub(crate) struct Config {
    pub trusted_uid: u32,
    pub public_key: PathBuf,
    /// The installer's configuration: its `target` lines are the hosts and
    /// ports this host serves.
    pub install_conf: PathBuf,
    pub conf_dir: PathBuf,
    pub state_dir: PathBuf,
    pub written_dir: PathBuf,
    pub lock_dir: PathBuf,
    pub protected_lock: PathBuf,
    pub passwd: PathBuf,
    pub group: PathBuf,
    pub subuid: PathBuf,
    pub subgid: PathBuf,
    pub mountinfo: PathBuf,
    pub plugins: Vec<PathBuf>,
    pub socket: PathBuf,
    pub docker_config: PathBuf,
}

impl Config {
    pub(crate) fn fixed() -> Self {
        Self {
            trusted_uid: 0,
            public_key: "/etc/ferrowarden-exec/install.pub".into(),
            install_conf: "/etc/ferrowarden-exec/install.conf".into(),
            conf_dir: "/etc/ferrowarden-exec/compose".into(),
            state_dir: STATE_DIR.into(),
            written_dir: "/var/lib/ferrowarden-install/written".into(),
            lock_dir: "/run/ferrowarden-exec".into(),
            protected_lock: "/run/ferrowarden-exec/protected.lock".into(),
            passwd: "/etc/passwd".into(),
            group: "/etc/group".into(),
            subuid: "/etc/subuid".into(),
            subgid: "/etc/subgid".into(),
            mountinfo: "/proc/self/mountinfo".into(),
            plugins: docker::PLUGINS.iter().map(PathBuf::from).collect(),
            socket: "/run/docker.sock".into(),
            docker_config: "/etc/ferrowarden-exec/compose-docker".into(),
        }
    }
}

const STATE_DIR: &str = "/var/lib/ferrowarden-compose";
/// Directories no container may see, besides the system's.
const OWN_DIRS: &[&str] = &[
    STATE_DIR,
    "/var/lib/ferrowarden-install",
    "/etc/ferrowarden-exec",
];

/// What the program was asked to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Call {
    Status(String),
    Change(String, Action),
    Recheck,
}

impl Call {
    /// `--recheck`, or a project and what to do with it.
    pub(crate) fn parse(args: &[String]) -> Result<Self, Refusal> {
        let usage = Refusal(reason::USAGE);
        match args {
            [flag] if flag == "--recheck" => Ok(Self::Recheck),
            [project, what] if compose_ticket::valid_project(project) => match what.as_str() {
                "status" => Ok(Self::Status(project.clone())),
                word => match Action::parse(word) {
                    Some(Action::Recheck) | None => Err(usage),
                    Some(action) => Ok(Self::Change(project.clone(), action)),
                },
            },
            _ => Err(usage),
        }
    }
}

/// One line of an answer: what became of a service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Line {
    Service {
        service: String,
        state: String,
        health: String,
        exit_code: Option<i64>,
    },
    /// A container was removed because its mounts no longer pass.
    Removed { project: String, service: String },
}

/// A word of an answer: what is not plain is not repeated.
fn word(text: &str) -> &str {
    let plain = !text.is_empty()
        && text.len() <= 128
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if plain {
        text
    } else {
        "?"
    }
}

impl std::fmt::Display for Line {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Service {
                service,
                state,
                health,
                exit_code,
            } => {
                write!(
                    f,
                    "service {} {} {} ",
                    word(service),
                    word(state),
                    word(health)
                )?;
                match exit_code {
                    Some(n) => write!(f, "{n}"),
                    None => f.write_str("-"),
                }
            }
            Self::Removed { project, service } => {
                write!(f, "removed {} {}", word(project), word(service))
            }
        }
    }
}

fn refuse<T>(code: &'static str) -> Result<T, Refusal> {
    Err(Refusal(code))
}

fn not_prepared<T, E>(_: E) -> Result<T, Refusal> {
    refuse(reason::HOST_NOT_PREPARED)
}

/// The ticket and the list, as they arrive on stdin:
/// `ticket_len u32 || ticket || list_len u32 || list`.
struct Input {
    ticket: Vec<u8>,
    list: Vec<u8>,
}

fn read_input(fd: RawFd) -> Result<Input, Refusal> {
    let deadline = Instant::now() + INPUT_TIME;
    let part = |max| read_part(fd, max, deadline).map_err(|()| Refusal(reason::BAD_INPUT));
    Ok(Input {
        ticket: part(compose_ticket::MAX_TICKET)?,
        list: part(compose_ticket::MAX_LIST as usize)?,
    })
}

/// The host as this call found it.
struct Host {
    /// The host the call's ticket names, exactly as `write-file` puts it in
    /// an install ticket's `target`, so as the installer records a file it
    /// wrote under it.
    name: String,
    /// The SSH port the call's ticket names, as the install ticket's `port`.
    port: u16,
    accounts: Accounts,
    users: Vec<RunIds>,
    mounts: Mounts,
    lists: Vec<ProtectedList>,
    written: Vec<written::Written>,
    written_paths: Vec<String>,
}

impl Host {
    /// Whether the installer wrote `path` on this host, by a ticket for this
    /// host and port (the record's target is the ticket's host, byte for
    /// byte, and its port the ticket's), and, if `sha384` is given, with that
    /// content.
    fn wrote(&self, path: &str, sha384: Option<&[u8; 48]>) -> bool {
        wrote_on(&self.written, &self.name, self.port, path, sha384)
    }
}

/// See [`Host::wrote`]: the match, on the records alone.
fn wrote_on(
    written: &[written::Written],
    host: &str,
    port: u16,
    path: &str,
    sha384: Option<&[u8; 48]>,
) -> bool {
    written.iter().any(|w| {
        w.path == path
            && w.target == host
            && w.port == port
            && sha384.is_none_or(|h| w.sha384 == *h)
    })
}

/// Whether every input of a generation that is protected now was protected
/// when it was made and is one the installer wrote for the host the
/// generation was checked against (the record's, not the calling ticket's).
fn inputs_still_ours<'p, E>(
    written: &[written::Written],
    record: &Record,
    inputs: impl Iterator<Item = &'p str>,
    protected_now: &dyn Fn(&str) -> Result<bool, E>,
) -> Result<bool, E> {
    for path in inputs {
        if protected_now(path)?
            && !(record.protected.contains(path)
                && wrote_on(written, &record.host, record.port, path, None))
        {
            return Ok(false);
        }
    }
    Ok(true)
}

struct Helper<'a> {
    cfg: &'a Config,
    fs: fsx::Fs,
    state: OwnedFd,
    docker: Docker,
}

fn now_unix() -> Result<u64, Refusal> {
    crate::install::helper::now_unix().or_else(not_prepared)
}

/// What came of a call. A refused one may have removed containers before it
/// was refused, and whoever made it must hear of that.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Outcome {
    pub lines: Vec<Line>,
    pub refused: Option<Refusal>,
}

/// One call. `input` is the descriptor of stdin.
pub(crate) fn run(cfg: &Config, args: &[String], input: RawFd) -> Outcome {
    let mut removed = Vec::new();
    match call(cfg, args, input, &mut removed) {
        Ok(services) => {
            removed.extend(services);
            Outcome {
                lines: removed,
                refused: None,
            }
        }
        Err(refusal) => Outcome {
            lines: removed,
            refused: Some(refusal),
        },
    }
}

/// The call itself: the services' lines. What a recheck removes is put in
/// `removed` as it goes.
fn call(
    cfg: &Config,
    args: &[String],
    input: RawFd,
    removed: &mut Vec<Line>,
) -> Result<Vec<Line>, Refusal> {
    let call = Call::parse(args)?;
    // SAFETY: no arguments, cannot fail.
    if unsafe { libc::geteuid() } != cfg.trusted_uid {
        return refuse(reason::NOT_ROOT);
    }
    let helper = Helper::new(cfg)?;

    let key = helper
        .fs
        .read_file(&cfg.public_key, crate::ticket::PUBLIC_KEY_LEN + 1)
        .or_else(not_prepared)?;
    let served = helper.served()?;
    let input = read_input(input)?;
    let ticket =
        ComposeTicket::verify(&input.ticket, &key, now_unix()?).map_err(|e| Refusal(e.reason()))?;
    if input.list.len() as u64 != ticket.list_size
        || Sha384::digest(&input.list).as_slice() != ticket.list_sha384
    {
        return refuse(reason::LIST_MISMATCH);
    }
    let sent = ProtectedList::parse(&input.list).map_err(|_| Refusal(reason::BAD_INPUT))?;
    let asked = match &call {
        Call::Change(project, action) => (Some(project.as_str()), *action),
        Call::Status(project) => (Some(project.as_str()), Action::Status),
        Call::Recheck => (None, Action::Recheck),
    };
    if (ticket.project.as_deref(), ticket.action) != asked {
        return refuse(reason::TICKET_MISMATCH);
    }
    // The ticket is for this machine: its host and its port are those of one
    // of the installer's `target` lines. Two machines behind one host name on
    // different ports do not take each other's tickets.
    if !served.serves(&ticket.host, ticket.port) {
        return refuse(reason::WRONG_TARGET);
    }
    let registration = match &call {
        Call::Change(project, _) | Call::Status(project) => Some(helper.registration(project)?),
        Call::Recheck => None,
    };
    // A recheck is for any target this host serves. A registration that cannot
    // be read is the recheck's to report, after it has looked at the others.
    let serves = match &registration {
        Some((reg, _)) => reg.serves(&ticket.target),
        None => helper
            .registered()?
            .iter()
            .filter_map(|project| helper.registration(project).ok())
            .any(|(reg, _)| reg.serves(&ticket.target)),
    };
    if !serves {
        return refuse(reason::WRONG_TARGET);
    }
    // `status` changes nothing: no lock, and its ticket is not spent (using it
    // again within its few minutes shows only what it already lets one see).
    // Its list is not taken either: a list reaches the host with a change or
    // a recheck, which check the projects against it.
    if let Call::Status(project) = &call {
        return helper.status(project);
    }

    // The helper's own lock, held to the end, so one call runs at a time;
    // then the shared one; the clock floor; and the ticket is spent.
    let at = Places {
        state_dir: &cfg.state_dir,
        state: &helper.state,
        lock_dir: &cfg.lock_dir,
        protected_lock: &cfg.protected_lock,
        owner: cfg.trusted_uid,
    };
    let held = lock_and_spend(
        &helper.fs,
        &at,
        Instant::now() + LOCK_TIME,
        &ticket.ticket_id,
        ticket.expires,
    )
    .map_err(|stop| {
        Refusal(match stop {
            Stop::Lock(code) => code,
            Stop::NotPrepared => reason::HOST_NOT_PREPARED,
            Stop::Expired => reason::TICKET_EXPIRED,
            Stop::Spent => reason::TICKET_SPENT,
            Stop::StateFailed => reason::STATE_FAILED,
        })
    })?;
    let (_own, shared) = (held.own, held.shared);
    helper.start_log()?;

    let lists = helper.state_subdir("lists")?;
    // A list older than the one held, and not the same in content, is not
    // taken: the call must not go on as if it had been, so the sender hears
    // that the host works from another list. (An older revision with the same
    // content is nothing the sender lacks.)
    match list::adopt(&lists, &ticket.target, ticket.list_rev, &sent) {
        Ok(list::Adopted::Older) | Err(()) => return refuse(reason::LIST_NOT_ADOPTED),
        Ok(_) => {}
    }
    let mut host = helper.host(&lists, &ticket.host, ticket.port)?;

    let called = registration.as_ref().map(|(reg, _)| reg.project.as_str());
    let gone = helper.recheck(&host, called, removed)?;
    if let (Some((reg, text)), Call::Change(_, action)) = (&registration, &call) {
        helper.docker.check_version()?;
        if matches!(action, Action::Up | Action::Pull) {
            // Only here, where it is asked who can read a file: a run user
            // can make this fail (with many processes), and that must not
            // stop a recheck.
            host.accounts
                .add_live_groups(&helper.fs, Path::new("/proc"), MAX_TASKS, &mut host.users)
                .or_else(not_prepared)?;
        }
        return helper.change(&host, reg, text, *action, gone, shared);
    }
    Ok(Vec::new())
}

impl<'a> Helper<'a> {
    fn new(cfg: &'a Config) -> Result<Self, Refusal> {
        let fs = fsx::Fs::new(PathBuf::from("/"), cfg.trusted_uid);
        fs.open_dir(&cfg.conf_dir).or_else(not_prepared)?;
        let state = fs.open_dir(&cfg.state_dir).or_else(not_prepared)?;
        let compose = cfg
            .plugins
            .iter()
            .find(|p| p.exists())
            .ok_or(Refusal(docker::reason::COMPOSE_UNUSABLE))?;
        // The plugin runs as root, so it must be root's, as every directory
        // above it.
        let safe = compose
            .parent()
            .zip(compose.file_name())
            .and_then(|(dir, name)| {
                let dir = fs.open_dir(dir).ok()?;
                let fd = fsx::openat(
                    dir.as_raw_fd(),
                    name,
                    libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    0,
                )
                .ok()?;
                let st = fsx::fstat(fd.as_raw_fd()).ok()?;
                Some(
                    st.st_mode & libc::S_IFMT == libc::S_IFREG
                        && st.st_uid == cfg.trusted_uid
                        && st.st_mode & 0o022 == 0,
                )
            });
        if safe != Some(true) {
            return refuse(docker::reason::COMPOSE_UNUSABLE);
        }
        // The registry logins are optional; a directory that is there must be
        // root's, since its settings can name programs to run.
        let config_dir = match fs.open_dir(&cfg.docker_config) {
            Ok(_) => {
                let file = cfg.docker_config.join("config.json");
                match fs.read_file(&file, accounts::MAX_FILE) {
                    Ok(_) | Err(fsx::WalkError::Missing) => cfg.docker_config.clone(),
                    Err(_) => return refuse(reason::HOST_NOT_PREPARED),
                }
            }
            Err(fsx::WalkError::Missing) => PathBuf::from("/nonexistent"),
            Err(_) => return refuse(reason::HOST_NOT_PREPARED),
        };
        Ok(Self {
            docker: Docker {
                compose: compose.clone(),
                socket: cfg.socket.clone(),
                trusted_uid: cfg.trusted_uid,
                config_dir,
                log: cfg.state_dir.join("compose.log"),
            },
            cfg,
            fs,
            state,
        })
    }

    fn state_subdir(&self, name: &str) -> Result<OwnedFd, Refusal> {
        self.fs
            // data-inventory: compose-helper-list, compose-helper-volumes
            .open_private_dir(&self.cfg.state_dir.join(name), true)
            .or_else(not_prepared)
    }

    /// An empty log that only root can read: it may hold values.
    fn start_log(&self) -> Result<(), Refusal> {
        // data-inventory: compose-helper-log
        match std::fs::remove_file(&self.docker.log) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return not_prepared(e),
        }
        generation::write_new(&self.docker.log, b"", 0o600)
    }

    fn base(&self) -> PathBuf {
        self.cfg.state_dir.join("generations")
    }

    fn registration(&self, project: &str) -> Result<(Registration, String), Refusal> {
        let path = self.cfg.conf_dir.join(format!("{project}.conf"));
        let bytes = match self.fs.read_file(&path, MAX_REGISTRATION) {
            Ok(b) => b,
            Err(fsx::WalkError::Missing) => return refuse(reason::NOT_REGISTERED),
            Err(_) => return refuse(reason::HOST_NOT_PREPARED),
        };
        let text = String::from_utf8(bytes).or(refuse(reason::REGISTRATION_INVALID))?;
        let reg =
            conf::Registration::parse(project, &text).or(refuse(reason::REGISTRATION_INVALID))?;
        Ok((reg, text))
    }

    /// The installer's configuration, for its `target` lines. A host without
    /// one, or with one that is not valid, is not prepared.
    fn served(&self) -> Result<HostConf, Refusal> {
        let bytes = self
            .fs
            .read_file(&self.cfg.install_conf, hostconf::MAX_CONF)
            .or_else(not_prepared)?;
        std::str::from_utf8(&bytes)
            .or_else(not_prepared)
            .and_then(|text| hostconf::parse(text).or_else(not_prepared))
    }

    fn registrations(&self) -> Result<Vec<(Registration, String)>, Refusal> {
        self.registered()?
            .iter()
            .map(|project| self.registration(project))
            .collect()
    }

    /// The names of the registered projects.
    fn registered(&self) -> Result<Vec<String>, Refusal> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(&self.cfg.conf_dir).or_else(not_prepared)? {
            let name = entry.or_else(not_prepared)?.file_name();
            if let Some(project) = name.to_str().and_then(|n| n.strip_suffix(".conf")) {
                out.push(project.to_owned());
            }
        }
        Ok(out)
    }

    fn host(&self, lists: &OwnedFd, name: &str, port: u16) -> Result<Host, Refusal> {
        let text = |p: &Path| -> Result<String, Refusal> {
            let bytes = self
                .fs
                .read_plain(p, accounts::MAX_FILE)
                .or_else(not_prepared)?;
            String::from_utf8(bytes.unwrap_or_default()).or_else(not_prepared)
        };
        let passwd = text(&self.cfg.passwd)?;
        if passwd.is_empty() {
            return refuse(reason::HOST_NOT_PREPARED);
        }
        let accounts = Accounts::parse(
            &passwd,
            &text(&self.cfg.group)?,
            &text(&self.cfg.subgid)?,
            &text(&self.cfg.subuid)?,
            crate::install::RUN_SHELL,
        )
        .or_else(not_prepared)?;
        let mounts = self
            .fs
            .read_plain(&self.cfg.mountinfo, mountinfo::MAX_BYTES)
            .or_else(not_prepared)?
            .ok_or(Refusal(reason::HOST_NOT_PREPARED))?;
        let written = match self.fs.open_private_dir(&self.cfg.written_dir, false) {
            Ok(dir) => written::all(&dir).or_else(not_prepared)?,
            // Nothing was written yet.
            Err(fsx::DirError::Missing) => Vec::new(),
            Err(_) => return refuse(reason::HOST_NOT_PREPARED),
        };
        Ok(Host {
            name: name.to_owned(),
            port,
            users: accounts.run_ids(),
            accounts,
            mounts: Mounts::parse(&mounts).or_else(not_prepared)?,
            lists: list::load_all(lists)
                .or_else(not_prepared)?
                .into_iter()
                .map(|s| s.list)
                .collect(),
            written_paths: written.iter().map(|w| w.path.clone()).collect(),
            written,
        })
    }

    fn host_fs<'h>(
        &self,
        host: &'h Host,
        reg: &'h Registration,
        running: bool,
    ) -> Result<HostFs<'h>, Refusal> {
        let write_uid = match &reg.write_user {
            None => None,
            // It must be an account of the host that only runs the wrapper.
            Some(name) => Some(
                host.users
                    .iter()
                    .find(|u| &u.name == name)
                    .ok_or(Refusal(reason::REGISTRATION_INVALID))?
                    .uid,
            ),
        };
        Ok(HostFs {
            fs_root: Path::new("/"),
            trusted_uid: self.cfg.trusted_uid,
            reg,
            write_uid,
            users: &host.users,
            lists: &host.lists,
            written: &host.written_paths,
            own_dirs: OWN_DIRS,
            mounts: &host.mounts,
            deadline: Instant::now() + hostfs::CHECK_TIME,
            entries: std::cell::Cell::new(0),
            running,
        })
    }

    /// Checks every generation that has containers, and removes the
    /// containers of each one that no longer passes. One that cannot be
    /// checked is left as it is and does not keep the others from being
    /// checked; the first such fault is the answer, once all are done. `Some`
    /// is why the containers of the project `called` were removed.
    fn recheck(
        &self,
        host: &Host,
        called: Option<&str>,
        removed: &mut Vec<Line>,
    ) -> Result<Option<Refusal>, Refusal> {
        let base = self.base();
        let projects = generation::projects(&base)?;
        if projects.is_empty() {
            return Ok(None);
        }
        let containers = self.docker.containers()?;
        let mut first_fault = Ok(());
        let mut gone = None;
        for project in projects {
            let found = generation::list(&base, &project).unwrap_or_else(|e| {
                first_fault = first_fault.and(Err(e));
                Vec::new()
            });
            for g in found {
                let mut mine: Vec<&Container> = containers
                    .iter()
                    .filter(|c| c.generation() == Some(g.id.as_str()))
                    .collect();
                mine.sort_by_key(|c| c.service());
                if mine.is_empty() {
                    // No call can name a project that is not registered, so
                    // nothing else would ever clean up after it.
                    if matches!(
                        self.registration(&project),
                        Err(Refusal(reason::NOT_REGISTERED))
                    ) {
                        first_fault = first_fault.and(g.remove());
                    }
                    continue;
                }
                match self.fails(host, &g) {
                    Ok(None) => continue,
                    Ok(why) if called == Some(project.as_str()) => gone = why,
                    Ok(_) => {}
                    Err(e) => {
                        first_fault = first_fault.and(Err(e));
                        continue;
                    }
                }
                for c in mine {
                    match self.docker.remove(c) {
                        Ok(()) => removed.push(Line::Removed {
                            project: project.clone(),
                            service: c.service().unwrap_or("?").to_owned(),
                        }),
                        Err(e) => first_fault = first_fault.and(Err(e)),
                    }
                }
            }
        }
        first_fault.map(|()| gone)
    }

    /// Why a generation's mounts and files no longer pass, `None` when they
    /// do. `Err` is a check that could not be made: nothing is removed on a
    /// guess, and the call ends without doing anything else.
    fn fails(&self, host: &Host, g: &Generation) -> Result<Option<Refusal>, Refusal> {
        let record = g.record()?;
        let then = conf::Registration::parse(&record.project, &record.registration)
            .or(refuse(reason::STATE_FAILED))?;
        let reg = match self.registration(&record.project) {
            Ok((reg, _)) => reg,
            Err(Refusal(reason::NOT_REGISTERED)) => then.clone(),
            Err(e) => return Err(e),
        };
        let fs = self.host_fs(host, &reg, true)?;
        // A file the generation was made from and that is protected now must
        // have been so when it was made. The values in one that was not are
        // unknown to Ferrowarden, whatever it wrote there since, and the
        // services that have them were not checked as ones that hold a
        // secret. And it must still be one that `write-file` wrote on the
        // host the generation's `up` named, not the host this call's ticket
        // names: one machine may be listed under two host names.
        let ours = inputs_still_ours(
            &host.written,
            &record,
            then.inputs().map(|(_, path)| path),
            &|path| fs.protected(path),
        );
        match ours {
            Ok(true) => {}
            Ok(false) => return Ok(Some(Refusal(reason::INPUT_NOT_WRITTEN_HERE))),
            Err(Refusal(hostfs::reason::HOST_UNREADABLE)) => {
                return refuse(reason::RECHECK_INCOMPLETE)
            }
            Err(e) => return Err(e),
        }
        match policy::recheck(&record.verdict, &fs) {
            Ok(()) => Ok(None),
            Err(Refusal(hostfs::reason::HOST_UNREADABLE | hostfs::reason::MOUNT_TREE_TOO_BIG)) => {
                refuse(reason::RECHECK_INCOMPLETE)
            }
            Err(why) => Ok(Some(why)),
        }
    }

    /// The action itself. `gone` is why the recheck of this call removed the
    /// project's containers, if it did.
    fn change(
        &self,
        host: &Host,
        reg: &Registration,
        text: &str,
        action: Action,
        gone: Option<Refusal>,
        shared: OwnedFd,
    ) -> Result<Vec<Line>, Refusal> {
        let project = reg.project.as_str();
        match action {
            Action::Up => {
                let (g, verdict) = self.prepare(host, reg, text)?;
                let ready = self
                    .no_stranger(project, &verdict)
                    // Before anything can be written there.
                    .and_then(|()| self.remember_held_volumes(project, &verdict));
                if let Err(e) = ready {
                    // It never ran.
                    g.remove()?;
                    return Err(e);
                }
                let started = self.docker.compose(
                    project,
                    &g.rendered(),
                    &["up", "--detach", "--remove-orphans", "--no-build"],
                );
                // Whatever came of it, a generation without a container goes.
                self.sweep(project)?;
                started?;
            }
            Action::Pull => {
                let (g, _) = self.prepare(host, reg, text)?;
                // What is pulled is pinned by digest in a file of root's own,
                // and a pull reads no protected file: `write-file` need not
                // wait for it.
                drop(shared);
                let pulled = self.docker.compose(project, &g.rendered(), &["pull"]);
                g.remove()?;
                pulled?;
            }
            Action::Down | Action::Start | Action::Stop | Action::Restart => {
                // What was brought up is what has containers, stopped ones
                // included: the newest, but an upgrade that was cut short
                // can leave containers of an older one too.
                let mut in_use = self.in_use(project)?;
                for g in &in_use {
                    self.no_stranger(project, &g.record()?.verdict)?;
                }
                let mut g = in_use.pop();
                if action == Action::Down {
                    // One whose containers a recheck removed will do, and so
                    // will a network that is left.
                    self.no_stranger(project, &Verdict::default())?;
                    g = match g {
                        None => generation::list(&self.base(), project)?.pop(),
                        g => g,
                    };
                    if g.is_none() && self.docker.networks(project)?.is_empty() {
                        return refuse(reason::NOT_UP);
                    }
                } else if g.is_none() {
                    // What was to be started is gone: say what to change.
                    return Err(gone
                        .filter(|_| matches!(action, Action::Start | Action::Restart))
                        .unwrap_or(Refusal(reason::NOT_UP)));
                }
                let args: &[&str] = match action {
                    Action::Down => &["down", "--remove-orphans"],
                    Action::Start => &["start"],
                    Action::Stop => &["stop"],
                    _ => &["restart"],
                };
                let done = g.map_or(Ok(()), |g| {
                    self.docker.compose(project, &g.rendered(), args)
                });
                self.sweep(project)?;
                done?;
                if action == Action::Down {
                    // Compose removed those of one generation. Others are left
                    // when an earlier version had them, or when a container
                    // from elsewhere was attached at the time.
                    for id in self.docker.networks(project)? {
                        self.docker.remove_network(&id)?;
                    }
                }
            }
            Action::Recheck | Action::Status => return refuse(reason::INTERNAL),
        }
        self.status(project)
    }

    /// The generations of a project that have containers, oldest first.
    fn in_use(&self, project: &str) -> Result<Vec<Generation>, Refusal> {
        let containers = self.docker.containers()?;
        let used: BTreeSet<&str> = containers
            .iter()
            .filter_map(Container::generation)
            .collect();
        let mut found = generation::list(&self.base(), project)?;
        found.retain(|g| used.contains(g.id.as_str()));
        Ok(found)
    }

    /// The record of the project's volumes that a service holding a secret has
    /// had.
    fn recorded_volumes(&self, project: &str) -> Result<BTreeSet<String>, Refusal> {
        let dir = self.state_subdir("volumes")?;
        let name = OsString::from(project);
        let Some(bytes) = fsx::read_record(&dir, &name, self.cfg.trusted_uid, MAX_HELD)
            .or(refuse(reason::STATE_FAILED))?
        else {
            return Ok(BTreeSet::new());
        };
        serde_json::from_slice(&bytes).or(refuse(reason::STATE_FAILED))
    }

    /// Those of them that Docker still has: what was in another went with it.
    fn held_volumes(&self, project: &str) -> Result<BTreeSet<String>, Refusal> {
        let mut held = BTreeSet::new();
        for volume in self.recorded_volumes(project)? {
            if self.docker.has_volume(&volume)? {
                held.insert(volume);
            }
        }
        Ok(held)
    }

    fn remember_held_volumes(&self, project: &str, verdict: &Verdict) -> Result<(), Refusal> {
        let mut held = self.held_volumes(project)?;
        held.extend(verdict.held_volumes.iter().cloned());
        // One that is gone leaves the record too: the project may be about to
        // make a new one of that name.
        if held == self.recorded_volumes(project)? {
            return Ok(());
        }
        let bytes = serde_json::to_vec(&held).or(refuse(reason::INTERNAL))?;
        if bytes.len() > MAX_HELD {
            return refuse(reason::STATE_FAILED);
        }
        let dir = self.state_subdir("volumes")?;
        // data-inventory: compose-helper-volumes
        fsx::write_atomic(&dir, OsStr::new(project), ".new-", &bytes)
            .or(refuse(reason::STATE_FAILED))
    }

    /// Removes the generations of a project that no container is from.
    fn sweep(&self, project: &str) -> Result<(), Refusal> {
        let containers = self.docker.containers()?;
        let used: BTreeSet<&str> = containers
            .iter()
            .filter_map(Container::generation)
            .collect();
        generation::sweep(&self.base(), project, &|id| used.contains(id))
    }

    /// Refuses when a container that is not from a generation of this project
    /// carries the project's name or mounts one of its volumes: Compose would
    /// take the first for its own, and the second could read what a service
    /// that holds a secret wrote.
    fn no_stranger(&self, project: &str, verdict: &Verdict) -> Result<(), Refusal> {
        let ids: BTreeSet<String> = generation::list(&self.base(), project)?
            .into_iter()
            .map(|g| g.id)
            .collect();
        for c in self.docker.containers()? {
            let ours =
                c.project() == Some(project) && c.generation().is_some_and(|g| ids.contains(g));
            if ours {
                continue;
            }
            if c.project() == Some(project) {
                return refuse(reason::FOREIGN_CONTAINER);
            }
            if c.volumes()
                .any(|v| verdict.volumes.iter().any(|own| own == v))
            {
                return refuse(reason::VOLUME_IN_USE);
            }
        }
        Ok(())
    }

    /// Renders the project, checks it, and stores it as a new generation.
    fn prepare(
        &self,
        host: &Host,
        reg: &Registration,
        text: &str,
    ) -> Result<(Generation, Verdict), Refusal> {
        let fs = self.host_fs(host, reg, false)?;
        fs.written_have_one_name()?;

        // 1. The inputs as they are now.
        let capture = || -> Result<BTreeMap<&str, (InputKind, Captured)>, Refusal> {
            reg.inputs()
                .map(|(kind, path)| Ok((path, (kind, fs.read_input(path)?))))
                .collect()
        };
        let before = capture()?;

        // 2. A protected input must be one Ferrowarden wrote, as it wrote it,
        // on this host, by a ticket for the host the call's ticket names:
        // then it knows the values and scrubs them. (The registration
        // already serves the ticket's target.)
        let mut all_hold = false;
        let mut files: BTreeMap<String, bool> = BTreeMap::new();
        let mut protected_env: BTreeSet<&str> = BTreeSet::new();
        for (path, (kind, captured)) in &before {
            let protected = fs.protected(path)?;
            if protected && !host.wrote(path, Some(&captured.sha384)) {
                return refuse(reason::INPUT_NOT_WRITTEN_HERE);
            }
            match kind {
                InputKind::File => {
                    files.insert((*path).to_owned(), protected);
                }
                InputKind::Env if protected => {
                    protected_env.insert(path);
                }
                InputKind::Env => {}
                // It may have a secret anywhere in it.
                InputKind::Compose | InputKind::Include => all_hold |= protected,
            }
        }

        // 3. The render, and once more with the env files left as names.
        let readable: Vec<&Path> = before
            .iter()
            .filter(|(_, (kind, _))| *kind != InputKind::File)
            .map(|(path, _)| Path::new(*path))
            .collect();
        let directory = Path::new(&reg.directory);
        // Compose reads the `.env` of the project directory when it is
        // registered. One that is there and is not registered is a mistake
        // the operator should hear of, not a file to leave out in silence.
        let dotenv = directory.join(".env");
        let has_dotenv = before.contains_key(dotenv.to_str().unwrap_or_default());
        if !has_dotenv && dotenv.symlink_metadata().is_ok() {
            return refuse(reason::DOTENV_NOT_REGISTERED);
        }
        let render = |resolve: bool| {
            self.docker.render(
                &reg.project,
                directory,
                Path::new(&reg.compose),
                has_dotenv.then_some(dotenv.as_path()),
                &readable,
                resolve,
            )
        };
        let json = render(true)?;
        let mut rendered: Value =
            serde_json::from_slice(&json).or(refuse(docker::reason::RENDER_FAILED))?;
        let named = render(false)?;
        let named: Value =
            serde_json::from_slice(&named).or(refuse(docker::reason::RENDER_FAILED))?;

        // Every file Compose read for a service must be a registered input,
        // not just a file the domain happens to let it open.
        let env_inputs: BTreeSet<&str> = before
            .iter()
            .filter(|(_, (kind, _))| *kind == InputKind::Env)
            .map(|(path, _)| *path)
            .collect();
        service_files_are_inputs(&named, &env_inputs)?;

        let g = Generation::create(&self.base(), &reg.project)?;
        let made = self.fill(
            host,
            reg,
            text,
            &fs,
            &g,
            Found {
                before: &before,
                dotenv: before
                    .get(dotenv.to_str().unwrap_or_default())
                    .map(|(_, c)| c),
                protected_env,
                files,
                all_hold,
                rendered: &mut rendered,
                named: &named,
            },
        );
        let made = made.and_then(|verdict| {
            // The inputs are still what was rendered. The lock keeps
            // `write-file` out; this sees everyone else.
            let after = capture()?;
            let same = before
                .iter()
                .all(|(path, (_, c))| after.get(path).is_some_and(|(_, a)| c.same(a)));
            if same {
                Ok(verdict)
            } else {
                refuse(reason::INPUTS_CHANGED)
            }
        });
        match made {
            Ok(verdict) => Ok((g, verdict)),
            Err(e) => {
                // What was refused leaves nothing behind.
                let _ = g.remove();
                Err(e)
            }
        }
    }

    /// Checks the rendered project and writes it as the generation `g`.
    fn fill(
        &self,
        host: &Host,
        reg: &Registration,
        text: &str,
        fs: &HostFs<'_>,
        g: &Generation,
        found: Found<'_>,
    ) -> Result<Verdict, Refusal> {
        // 4. The values of the protected env files, as Compose reads them.
        let mut secrets: Vec<Zeroizing<String>> = Vec::new();
        let mut all_hold = found.all_hold;
        for path in &found.protected_env {
            let content = &found.before[path].1.content;
            let (values, all_known) = self.env_values(g, content, found.dotenv)?;
            all_hold |= !all_known;
            for value in values {
                if value.is_empty() {
                    continue;
                }
                // Too short to look for, or one that Compose takes apart when
                // it splits a `command` written as one string into words: it
                // may be anywhere.
                all_hold |= value.len() < MIN_SECRET
                    || value
                        .contains(|c: char| c.is_whitespace() || matches!(c, '\'' | '"' | '\\'));
                if value.len() >= MIN_SECRET {
                    secrets.push(value);
                }
            }
        }
        let mut known_holders = env_file_users(found.named, &found.protected_env)?;
        // A new container takes over the anonymous volumes of the one it
        // replaces, so only those that have containers matter.
        for earlier in self.in_use(&reg.project)? {
            known_holders.extend(earlier.record()?.verdict.holders);
        }

        // 5. The checks.
        let verdict = policy::check(
            found.rendered,
            &policy::Inputs {
                project: &reg.project,
                secrets: &secrets,
                all_hold,
                known_holders: &known_holders,
                held_volumes: &self.held_volumes(&reg.project)?,
                default_logging: &self.docker.default_logging()?,
                files: &found.files,
            },
            fs,
        )?;
        self.no_writable_mount_in_the_way(host, reg, &verdict)?;

        // 6. What is run: the checked file with the handed files replaced by
        // copies, so nothing that changes later reaches a container.
        let mut copies = 0;
        for section in ["secrets", "configs"] {
            let Some(Value::Object(entries)) = found.rendered.get_mut(section) else {
                continue;
            };
            for entry in entries.values_mut() {
                let Some(file) = entry.get_mut("file") else {
                    continue;
                };
                let (_, captured) = file
                    .as_str()
                    .and_then(|f| found.before.get(f))
                    .ok_or(Refusal(reason::INTERNAL))?;
                let copy = g.file(copies);
                copies += 1;
                // Readable by whatever user the container runs as. The
                // directory it is in is closed to every user of the host.
                generation::write_new(&copy, &captured.content, 0o444)?;
                let copy = copy.to_str().ok_or(Refusal(reason::INTERNAL))?;
                *file = Value::String(copy.to_owned());
            }
        }
        let Some(Value::Object(services)) = found.rendered.get_mut("services") else {
            return refuse(reason::INTERNAL);
        };
        for service in services.values_mut() {
            harden(service, &g.id)?;
        }
        if let Some(Value::Object(networks)) = found.rendered.get_mut("networks") {
            for network in networks.values_mut() {
                label_network(network)?;
            }
        }
        if let Some(Value::Object(volumes)) = found.rendered.get("volumes") {
            for volume in volumes.values() {
                no_reserved_label(volume)?;
            }
        }
        let run = Zeroizing::new(serde_json::to_vec(found.rendered).or(refuse(reason::INTERNAL))?);
        g.save(
            &run,
            &Record {
                project: reg.project.clone(),
                registration: text.to_owned(),
                host: host.name.clone(),
                port: host.port,
                protected: found
                    .before
                    .keys()
                    .filter_map(|p| match fs.protected(p) {
                        Ok(true) => Some(Ok((*p).to_owned())),
                        Ok(false) => None,
                        Err(e) => Some(Err(e)),
                    })
                    .collect::<Result<_, _>>()?,
                verdict: verdict.clone(),
            },
        )?;
        Ok(verdict)
    }

    /// The values of one env file, read by Compose itself: a project of one
    /// service that is given the file, rendered in both formats an `env_file`
    /// can be read in. `dotenv` is what the project's own `.env` says, since a
    /// line may refer to it. The second answer is whether the file could be read
    /// in the default format. One that no service reads so need not be valid in
    /// it (if one did, the project itself would not have rendered).
    fn env_values(
        &self,
        g: &Generation,
        content: &[u8],
        dotenv: Option<&Captured>,
    ) -> Result<(Vec<Zeroizing<String>>, bool), Refusal> {
        let at = |name: &str| g.dir.join(name);
        let (env, project_env, file) = (at("read.env"), at("project.env"), at("read.json"));
        generation::write_new(&env, content, 0o600)?;
        generation::write_new(&project_env, dotenv.map_or(b"", |c| &c.content), 0o600)?;
        let mut out = Vec::new();
        let mut all_known = true;
        for raw in [false, true] {
            let mut entry = serde_json::json!({ "path": env });
            if raw {
                entry["format"] = "raw".into();
            }
            let project = serde_json::json!({
                "services": { "read": { "image": "read", "env_file": [entry] } }
            });
            let project = serde_json::to_vec(&project).or(refuse(reason::INTERNAL))?;
            generation::write_new(&file, &project, 0o600)?;
            let json = self.docker.render(
                "read",
                &g.dir,
                &file,
                Some(&project_env),
                &[&env, &project_env, &file],
                true,
            );
            // data-inventory: compose-helper-generation
            std::fs::remove_file(&file).or(refuse(reason::STATE_FAILED))?;
            if !raw && json.is_err() {
                all_known = false;
                continue;
            }
            let json = json?;
            let json: Value =
                serde_json::from_slice(&json).or(refuse(docker::reason::RENDER_FAILED))?;
            match &json["services"]["read"]["environment"] {
                Value::Null => {}
                Value::Object(vars) => {
                    for value in vars.values() {
                        match value {
                            Value::Null => {}
                            // Compose writes `$` as `$$`.
                            Value::String(v) => out.push(Zeroizing::new(v.replace("$$", "$"))),
                            _ => return refuse(docker::reason::RENDER_FAILED),
                        }
                    }
                }
                _ => return refuse(docker::reason::RENDER_FAILED),
            }
        }
        for path in [env, project_env] {
            // data-inventory: compose-helper-generation
            std::fs::remove_file(path).or(refuse(reason::STATE_FAILED))?;
        }
        Ok((out, all_known))
    }

    /// Refuses what a root process in a container could turn against a project
    /// or the host, through a directory it can write to.
    ///
    /// * A bind source inside that directory: the process could put a link in
    ///   its place, and Docker would follow it at the next start, to any file
    ///   of the host.
    /// * An input of any registered project in it: the process could change
    ///   what that project runs.
    ///
    /// The containers that count are those of every generation that still has
    /// some, this project's own included: those of the version that runs now
    /// run on while the next one is checked and until Compose has replaced
    /// them, and those of one whose `up` was cut short can still be there. A
    /// version that keeps the directories of the last one passes.
    fn no_writable_mount_in_the_way(
        &self,
        host: &Host,
        reg: &Registration,
        verdict: &Verdict,
    ) -> Result<(), Refusal> {
        // A stopped container counts: it can be started again.
        let containers = self.docker.containers()?;
        let used: BTreeSet<&str> = containers
            .iter()
            .filter_map(Container::generation)
            .collect();
        let mut earlier: Vec<Verdict> = Vec::new();
        let base = self.base();
        for project in generation::projects(&base)? {
            for g in generation::list(&base, &project)? {
                if used.contains(g.id.as_str()) {
                    earlier.push(g.record()?.verdict);
                }
            }
        }
        let all: Vec<&policy::Bind> = earlier
            .iter()
            .chain([verdict])
            .flat_map(|v| v.binds.iter())
            .collect();
        let shows_input_of = |binds: &[policy::Bind], of: &Registration| {
            binds.iter().filter(|b| !b.read_only).any(|b| {
                of.inputs()
                    .any(|(_, input)| host.mounts.shows(&b.source, input))
            })
        };
        let ours_in_theirs = earlier.iter().any(|v| shows_input_of(&v.binds, reg));
        // One that cannot be read may name any file, so it is not passed over.
        let registered = self.registrations().map_err(|r| match r {
            Refusal(reason::REGISTRATION_INVALID | reason::NOT_REGISTERED) => {
                Refusal(reason::OTHER_REGISTRATION_INVALID)
            }
            other => other,
        })?;
        let theirs_in_ours = registered
            .iter()
            .any(|(of, _)| shows_input_of(&verdict.binds, of));
        if ours_in_theirs || theirs_in_ours {
            return refuse(policy::reason::MOUNT_COVERS_INPUT);
        }
        for writable in all.iter().filter(|b| !b.read_only) {
            for bind in &all {
                let same_or_above = mountinfo::at_or_under(&writable.source, &bind.source);
                if !same_or_above && host.mounts.shows(&writable.source, &bind.source) {
                    return refuse(reason::MOUNT_IN_WRITABLE_MOUNT);
                }
            }
        }
        Ok(())
    }

    /// What the project's containers are doing.
    fn status(&self, project: &str) -> Result<Vec<Line>, Refusal> {
        let mut lines = Vec::new();
        for c in self.docker.containers()? {
            if c.project() != Some(project) || c.generation().is_none() {
                continue;
            }
            let Some(health) = self.docker.health(&c)? else {
                continue;
            };
            lines.push(Line::Service {
                service: c.service().unwrap_or("?").to_owned(),
                state: health.state,
                health: health.health,
                exit_code: health.exit_code,
            });
        }
        lines.sort_by_key(ToString::to_string);
        Ok(lines)
    }
}

/// What the render and the inputs gave.
struct Found<'a> {
    before: &'a BTreeMap<&'a str, (InputKind, Captured)>,
    dotenv: Option<&'a Captured>,
    protected_env: BTreeSet<&'a str>,
    files: BTreeMap<String, bool>,
    all_hold: bool,
    rendered: &'a mut Value,
    named: &'a Value,
}

/// The services whose `env_file` is one of `protected`, from the render that
/// left the names in.
fn env_file_users(named: &Value, protected: &BTreeSet<&str>) -> Result<BTreeSet<String>, Refusal> {
    let bad = Refusal(docker::reason::RENDER_FAILED);
    let services = named
        .get("services")
        .and_then(Value::as_object)
        .ok_or(bad)?;
    let mut out = BTreeSet::new();
    for (name, service) in services {
        match service.get("env_file") {
            None | Some(Value::Null) => {}
            Some(Value::Array(files)) => {
                for file in files {
                    let path = file
                        .get("path")
                        .or(Some(file))
                        .and_then(Value::as_str)
                        .ok_or(bad)?;
                    if protected.contains(path) {
                        out.insert(name.clone());
                    }
                }
            }
            Some(_) => return Err(bad),
        }
    }
    Ok(out)
}

/// Refuses a project one of whose services has an `env_file` or a
/// `label_file` that is not one of the registered `env` inputs, from the
/// render that left the names in. The render's domain also lets Compose read
/// the system's program directories, and a file there would be rendered (as
/// root) into the project without being an input that is checked.
fn service_files_are_inputs(named: &Value, env_inputs: &BTreeSet<&str>) -> Result<(), Refusal> {
    let bad = Refusal(docker::reason::RENDER_FAILED);
    let services = named
        .get("services")
        .and_then(Value::as_object)
        .ok_or(bad)?;
    for service in services.values() {
        for key in ["env_file", "label_file"] {
            let paths: Vec<&Value> = match service.get(key) {
                None | Some(Value::Null) => continue,
                Some(Value::Array(files)) => files.iter().collect(),
                // `label_file` may be one path.
                Some(one @ Value::String(_)) if key == "label_file" => vec![one],
                Some(_) => return Err(bad),
            };
            for file in paths {
                let path = file
                    .get("path")
                    .or(Some(file))
                    .and_then(Value::as_str)
                    .ok_or(bad)?;
                if !env_inputs.contains(path) {
                    return refuse(reason::FILE_NOT_REGISTERED);
                }
            }
        }
    }
    Ok(())
}

/// Labels a service with its generation, and takes from it the right to make
/// device files: a disk's device made in a bind mount, with a mode that lets
/// everyone read it, would hand the whole disk to a run user of the host.
fn harden(service: &mut Value, generation: &str) -> Result<(), Refusal> {
    if let Some(deploy) = service.get("deploy") {
        no_reserved_label(deploy)?;
    }
    let service = service.as_object_mut().ok_or(Refusal(reason::INTERNAL))?;
    add_label(service, GENERATION_LABEL, generation)?;
    let drop = service.entry("cap_drop").or_insert(Value::Null);
    if drop.is_null() {
        *drop = serde_json::json!([]);
    }
    drop.as_array_mut()
        .ok_or(Refusal(reason::INTERNAL))?
        .push("MKNOD".into());
    Ok(())
}

/// Labels a network that Compose will make, so `down` knows it. One that is
/// `external` is someone else's.
fn label_network(network: &mut Value) -> Result<(), Refusal> {
    if network.is_null() {
        *network = serde_json::json!({});
    }
    if network.get("external") == Some(&Value::Bool(true)) {
        return no_reserved_label(network);
    }
    let network = network.as_object_mut().ok_or(Refusal(reason::INTERNAL))?;
    add_label(network, NETWORK_LABEL, "1")
}

/// Refuses a label of `of` (a service, its `deploy`, a network or a volume)
/// that only the helper and Compose may set: these say which containers,
/// networks and volumes are whose. Compose has turned every list of labels
/// into a map.
fn no_reserved_label(of: &Value) -> Result<(), Refusal> {
    match of {
        Value::Object(of) => reserved_labels(of),
        Value::Null => Ok(()),
        _ => refuse(reason::INTERNAL),
    }
}

fn reserved_labels(of: &serde_json::Map<String, Value>) -> Result<(), Refusal> {
    let labels = match of.get("labels") {
        None | Some(Value::Null) => return Ok(()),
        Some(Value::Object(labels)) => labels,
        Some(_) => return refuse(reason::INTERNAL),
    };
    if labels
        .keys()
        .any(|k| k.starts_with("dev.ferrowarden.") || k.starts_with("com.docker.compose."))
    {
        return refuse(reason::LABEL_RESERVED);
    }
    Ok(())
}

fn add_label(
    of: &mut serde_json::Map<String, Value>,
    name: &str,
    value: &str,
) -> Result<(), Refusal> {
    reserved_labels(of)?;
    let labels = of.entry("labels").or_insert(Value::Null);
    if labels.is_null() {
        *labels = serde_json::json!({});
    }
    let labels = labels.as_object_mut().ok_or(Refusal(reason::INTERNAL))?;
    labels.insert(name.into(), value.into());
    Ok(())
}

/// The answer: `ok` or `refused <reason>`, a line for each container that a
/// recheck removed, and after `ok` one for each service.
pub(crate) fn answer(outcome: &Outcome) -> String {
    let mut out = match &outcome.refused {
        None => String::from("ok\n"),
        Some(Refusal(code)) => format!("refused {code}\n"),
    };
    for line in &outcome.lines {
        out.push_str(&line.to_string());
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod e2e;
