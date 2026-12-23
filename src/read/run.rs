//! One call of `ferrowarden-read`, from its input to the command's output.
//!
//! **Input**, on stdin: `ticket_len u32 || ticket || list_len u32 || list`,
//! big-endian, all of it within 30 seconds. The ticket
//! ([`crate::read_ticket`]) names the read and its choices; there are no
//! arguments.
//!
//! **Output**: one line on stdout, `ok <sha384 of the definition, in hex>` or
//! `refused <reason>`. After `ok` come the command's own stdout and stderr,
//! each on the helper's, and the exit status is the command's (128 and the
//! signal's number when a signal ended it). A refusal exits with 1, and
//! means that no command ran. When the output was cut short, by the time
//! limit or because nobody took it, the helper ends by a signal instead
//! ([`super::end_cut_short`]).
//!
//! The order, each failure being its reason:
//!
//! 1. that it runs as root, called by a run user, on a host whose own files
//!    are root's (`usage`, `not_root`, `not_run_user`, `host_not_prepared`);
//! 2. the ticket and the list (`bad_input`, the ticket's own reasons,
//!    `list_mismatch`), that the ticket is for this host (`wrong_target`),
//!    and the definition (`not_defined`, `definition_invalid`,
//!    `wrong_target`, `choice_not_offered`);
//! 3. the locks: the helper's own while it changes its state, and the host's
//!    protected-file lock, shared, until the command has ended, so no
//!    protected file is put anywhere meanwhile (`lock_busy`);
//! 4. the clock floor, the ticket is spent, and its list becomes the
//!    target's (`ticket_expired`, `ticket_spent`, `list_not_adopted`);
//! 5. where Ferrowarden and the vaults of this host keep their data
//!    ([`super::vaults`]: `containers_unknown`, `vault_not_named`);
//! 6. for the power `firewall`, the host's rules ([`super::firewall`]:
//!    `firewall_changing`, `firewall_not_copied`);
//! 7. the view ([`super::files`], [`super::view`]), and the command.

use std::os::fd::{OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha384};

use super::defn::{self, Definition, Power};
use super::files::{self, Guard, Walk};
use super::firewall::{self, Rules};
use super::vaults::{self, HostReads};
use super::view::{self, View};
use super::{reason, refuse, Ended, Layers, Refusal};
use crate::compose_list::{self, ProtectedList};
use crate::install::accounts::{self, Accounts, RunIds};
use crate::install::helper::{self, Places, Stop};
use crate::install::{fsx, hostconf, written};
use crate::mountinfo::{self, Mounts};
use crate::read_ticket::{self, ReadTicket};

/// The longest one call lives, in seconds: the alarm the program arms first.
/// It is above the sum of the limits of its parts.
pub(crate) const CALL_MAX_SECS: u64 = 190;
/// All of stdin must arrive within this.
const INPUT_TIME: Duration = Duration::from_secs(30);
/// Both locks must be taken within this.
const LOCK_TIME: Duration = Duration::from_secs(30);
const _: () = assert!(
    INPUT_TIME.as_secs()
        + LOCK_TIME.as_secs()
        + vaults::ASK_TIME.as_secs()
        + files::WALK_TIME.as_secs()
        // Read once, and copied once.
        + 2 * firewall::COPY_TIME.as_secs()
        + view::COMMAND_TIME.as_secs()
        < CALL_MAX_SECS
);

/// The fixed places of the host. The binary uses [`Config::fixed`] and
/// nothing can change it.
pub(crate) struct Config {
    public_key: PathBuf,
    /// The installer's configuration: its `target` lines are the hosts and
    /// ports this host serves.
    install_conf: PathBuf,
    reads: PathBuf,
    /// What root says about every read of this host.
    host_reads: PathBuf,
    state: PathBuf,
    written: PathBuf,
    lock_dir: PathBuf,
    protected_lock: PathBuf,
    /// The longest the command runs.
    pub command_time: Duration,
    pub layers: Layers,
}

impl Config {
    pub(crate) fn fixed() -> Self {
        Self {
            public_key: "/etc/ferrowarden-exec/install.pub".into(),
            install_conf: "/etc/ferrowarden-exec/install.conf".into(),
            reads: "/etc/ferrowarden-exec/reads".into(),
            host_reads: "/etc/ferrowarden-exec/reads.conf".into(),
            state: "/var/lib/ferrowarden-read".into(),
            written: "/var/lib/ferrowarden-install/written".into(),
            lock_dir: "/run/ferrowarden-exec".into(),
            protected_lock: "/run/ferrowarden-exec/protected.lock".into(),
            command_time: view::COMMAND_TIME,
            layers: Layers::default(),
        }
    }
}

/// Who called, and the descriptors it gave.
pub(crate) struct Caller {
    /// The uid `sudo` says the caller has.
    pub uid: Option<u32>,
    pub arguments: usize,
    pub input: RawFd,
    pub out: RawFd,
    pub err: RawFd,
}

fn not_prepared<E>(_: E) -> Refusal {
    Refusal(reason::HOST_NOT_PREPARED)
}

/// The ticket and the list, as they arrive on stdin.
fn read_input(fd: RawFd) -> Result<(Vec<u8>, Vec<u8>), Refusal> {
    let deadline = Instant::now() + INPUT_TIME;
    let part = |max| helper::read_part(fd, max, deadline).map_err(|()| Refusal(reason::BAD_INPUT));
    Ok((
        part(read_ticket::MAX_TICKET)?,
        part(read_ticket::MAX_LIST as usize)?,
    ))
}

/// One call.
pub(crate) fn run(cfg: &Config, caller: &Caller) -> Result<Ended, Refusal> {
    if caller.arguments > 0 {
        return refuse(reason::USAGE);
    }
    if fsx::effective_uid() != 0 {
        return refuse(reason::NOT_ROOT);
    }
    let fs = fsx::Fs::new(PathBuf::from("/"), 0);
    let (user, run_users) = run_user(&fs, caller.uid)?;
    let state = fs
        .open_private_dir(&cfg.state, false)
        .map_err(not_prepared)?;
    let key = fs
        .read_file(&cfg.public_key, read_ticket::PUBLIC_KEY_LEN + 1)
        .map_err(not_prepared)?;
    let conf = fs
        .read_file(&cfg.install_conf, hostconf::MAX_CONF)
        .map_err(not_prepared)?;
    let conf = std::str::from_utf8(&conf).map_err(not_prepared)?;
    let served = hostconf::parse(conf).map_err(not_prepared)?;
    let host_reads = match fs.read_file(&cfg.host_reads, vaults::MAX_CONF) {
        Ok(text) => std::str::from_utf8(&text)
            .map_err(not_prepared)
            .and_then(|text| HostReads::parse(text).map_err(not_prepared))?,
        Err(fsx::WalkError::Missing) => HostReads::default(),
        Err(e) => return Err(not_prepared(e)),
    };

    let (ticket, list) = read_input(caller.input)?;
    let now = helper::now_unix().map_err(not_prepared)?;
    let ticket = ReadTicket::verify(&ticket, &key, now).map_err(|e| Refusal(e.reason()))?;
    if list.len() as u64 != ticket.list_size
        || Sha384::digest(&list).as_slice() != ticket.list_sha384
    {
        return refuse(reason::LIST_MISMATCH);
    }
    let list = ProtectedList::parse(&list).map_err(|()| Refusal(reason::BAD_INPUT))?;
    if !served.serves(&ticket.host, ticket.port) {
        return refuse(reason::WRONG_TARGET);
    }
    let (definition, sha384) = definition(cfg, &fs, &ticket.name)?;
    if !definition.serves(&ticket.target) {
        return refuse(reason::WRONG_TARGET);
    }
    let argv = definition
        .argv(&ticket.choices)
        .map_err(|()| Refusal(reason::CHOICE_NOT_OFFERED))?;

    let (_shared, lists) = settle(cfg, &fs, &state, &ticket, &list)?;
    // Under the lock: what is recorded as written now stays so until the
    // command has ended.
    let written: Vec<String> = match fs.open_private_dir(&cfg.written, false) {
        Ok(dir) => written::all(&dir)
            .map_err(not_prepared)?
            .into_iter()
            .map(|w| w.path)
            .collect(),
        // Nothing was written yet.
        Err(fsx::DirError::Missing) => Vec::new(),
        Err(e) => return Err(not_prepared(e)),
    };
    // As late as can be, but before this process leaves the host's network:
    // the runtimes' sockets are looked for there.
    let places = vaults::places(
        &fs,
        &host_reads,
        &served.via_docker,
        &|uid| run_users.iter().any(|u| u.owns(uid)),
        &mounts(&fs)?,
        &cfg.layers,
    )?;
    let base = cfg.state.join("view");
    // data-inventory: read-helper-view
    fs.open_private_dir(&base, true).map_err(not_prepared)?;

    // In the host's network, where this process may list and change them. It
    // only lists, and the command is given a copy.
    let (rules, note) = match definition.power {
        Some(Power::Firewall) => {
            let until = Instant::now() + firewall::COPY_TIME;
            let older = firewall::older_rules();
            (
                Some(Rules::of_this_network(until)?),
                if older { firewall::OLDER_RULES } else { "" },
            )
        }
        _ => (None, ""),
    };

    view::enter_namespaces(&cfg.layers, definition.power)?;
    // The mounts as this process has them now: they change no more.
    let mounts = mounts(&fs)?;
    let guard = Guard::new(&lists, &written, &places, &mounts, &cfg.layers)?;
    let mut view = View::new(&base, &cfg.layers, definition.power)?;
    let mut walk = Walk {
        guard: &guard,
        fs: &fs,
        user: &user,
        show: &mut view,
        deadline: Instant::now() + files::WALK_TIME,
        files: 0,
        entries: 0,
    };
    // The first to show a file says whether it may run. So the program and
    // the libraries come before an `allow` line that holds them too; every
    // file under one is still checked by its rules.
    walk.program(definition.program())?;
    walk.libraries()?;
    for path in &definition.allows {
        walk.allowed(path)?;
    }
    walk.in_time()?;

    let started = format!("ok {}\n", fsx::hex(&sha384));
    view::run(
        view,
        &argv,
        rules.as_ref(),
        cfg.command_time,
        [
            (started.as_bytes(), caller.out),
            (note.as_bytes(), caller.err),
        ],
    )
}

/// The mount table as this process has it now.
fn mounts(fs: &fsx::Fs) -> Result<Mounts, Refusal> {
    fs.read_plain(Path::new("/proc/self/mountinfo"), mountinfo::MAX_BYTES)
        .ok()
        .flatten()
        .and_then(|text| Mounts::parse(&text).ok())
        .ok_or(Refusal(reason::HOST_UNREADABLE))
}

/// The run user that called, and every run user of the host.
fn run_user(fs: &fsx::Fs, uid: Option<u32>) -> Result<(RunIds, Vec<RunIds>), Refusal> {
    let text = |path: &str| -> Result<String, Refusal> {
        let bytes = fs
            .read_plain(Path::new(path), accounts::MAX_FILE)
            .map_err(not_prepared)?;
        String::from_utf8(bytes.unwrap_or_default()).map_err(not_prepared)
    };
    let accounts = Accounts::parse(
        &text("/etc/passwd")?,
        &text("/etc/group")?,
        &text("/etc/subgid")?,
        &text("/etc/subuid")?,
        crate::install::RUN_SHELL,
    )
    .map_err(not_prepared)?;
    let all = accounts.run_ids();
    let caller = all
        .iter()
        .find(|u| Some(u.uid) == uid && u.uid != 0)
        .cloned()
        .ok_or(Refusal(reason::NOT_RUN_USER))?;
    Ok((caller, all))
}

/// The definition of the read, and the hash of its text.
fn definition(cfg: &Config, fs: &fsx::Fs, name: &str) -> Result<(Definition, [u8; 48]), Refusal> {
    // The ticket's check made sure of it; it becomes a file name here.
    if !read_ticket::valid_name(name) {
        return refuse(reason::NOT_DEFINED);
    }
    let path = cfg.reads.join(format!("{name}.conf"));
    let bytes = match fs.read_file(&path, defn::MAX_DEFN) {
        Ok(bytes) => bytes,
        Err(fsx::WalkError::Missing) => return refuse(reason::NOT_DEFINED),
        Err(fsx::WalkError::TooLong) => return refuse(reason::DEFINITION_INVALID),
        Err(e) => return Err(not_prepared(e)),
    };
    let invalid = Refusal(reason::DEFINITION_INVALID);
    let text = std::str::from_utf8(&bytes).map_err(|_| invalid)?;
    let definition = Definition::parse(text).map_err(|()| invalid)?;
    Ok((definition, Sha384::digest(&bytes).into()))
}

/// Takes the locks, spends the ticket and takes its list. Returns the shared
/// protected-file lock, and the lists of every target of this host. Those
/// are the lists this call goes by: one that a later call brings does not
/// change a read that is under way, as if that had ended before.
fn settle(
    cfg: &Config,
    fs: &fsx::Fs,
    state: &OwnedFd,
    ticket: &ReadTicket,
    list: &ProtectedList,
) -> Result<(OwnedFd, Vec<ProtectedList>), Refusal> {
    // The helper's own lock is released at the end of this function: reads
    // may run side by side.
    let at = Places {
        state_dir: &cfg.state,
        state,
        lock_dir: &cfg.lock_dir,
        protected_lock: &cfg.protected_lock,
        owner: 0,
    };
    let held = helper::lock_and_spend(
        fs,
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
    let lists = fs
        // data-inventory: read-helper-list
        .open_private_dir(&cfg.state.join("lists"), true)
        .map_err(not_prepared)?;
    // An older list than the one held is not taken, as `ferrowarden-compose`
    // does it: the sender hears that the host works from another.
    match compose_list::adopt(&lists, &ticket.target, ticket.list_rev, list) {
        Ok(compose_list::Adopted::Older) | Err(()) => return refuse(reason::LIST_NOT_ADOPTED),
        Ok(_) => {}
    }
    let lists = compose_list::load_all(&lists)
        .map_err(not_prepared)?
        .into_iter()
        .map(|s| s.list)
        .collect();
    Ok((held.shared, lists))
}
