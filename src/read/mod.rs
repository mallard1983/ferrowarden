//! The core of `ferrowarden-read`, the root helper that runs a read root
//! defined on the host, in a view of its own (#106;
//! docs/design/root-reads-v0.6.0.md). Only the `ferrowarden-read` binary
//! compiles this directory; the Ferrowarden server does not.
//!
//! * [`run`]: one call, in order.
//! * [`defn`]: the definition of a read.
//! * [`files`]: which files of the host the view shows.
//! * [`vaults`]: what no read may show where Ferrowarden or a vault runs.
//! * [`firewall`]: the host's firewall rules, and a copy of them.
//! * [`view`]: the view, and the command in it.
//! * [`seccomp`]: the system calls the command may make.

pub(crate) mod defn;
pub(crate) mod files;
pub(crate) mod firewall;
pub(crate) mod run;
pub(crate) mod seccomp;
pub(crate) mod sys;
pub(crate) mod vaults;
pub(crate) mod view;

#[cfg(test)]
mod e2e;

/// Why a call was refused: one fixed code, with nothing of the definition,
/// its files or the host in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Refusal(pub &'static str);

pub(crate) fn refuse<T>(code: &'static str) -> Result<T, Refusal> {
    Err(Refusal(code))
}

/// How a command that started ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ended {
    /// By itself, with this exit status, and all its output is handed on.
    Status(i32),
    /// Its time was up, or its output could not be handed on: what there is
    /// of the output may stop anywhere, in the middle of a secret too.
    CutShort,
}

/// Ends the helper the way that says [`Ended::CutShort`]: by a signal. An
/// exit status cannot say it, because the command picks its own. `sudo` ends
/// itself with the signal that ended its program, so the wrapper sees it.
pub(crate) fn end_cut_short() -> ! {
    // SAFETY: plain calls with constant arguments. `arm_deadline` has made
    // sure that the signal ends the process; the second call is for a caller
    // that has not.
    unsafe {
        libc::signal(libc::SIGALRM, libc::SIG_DFL);
        libc::raise(libc::SIGALRM);
    }
    std::process::abort()
}

/// The reasons of a refusal. Those of a ticket are beside the ticket, and
/// `lock_busy` is the installer's.
pub(crate) mod reason {
    pub const USAGE: &str = "usage";
    pub const NOT_ROOT: &str = "not_root";
    /// The caller is not one of the host's run users.
    pub const NOT_RUN_USER: &str = "not_run_user";
    pub const HOST_NOT_PREPARED: &str = "host_not_prepared";
    pub const BAD_INPUT: &str = "bad_input";
    pub const LIST_MISMATCH: &str = "list_mismatch";
    pub const WRONG_TARGET: &str = "wrong_target";
    pub const NOT_DEFINED: &str = "not_defined";
    pub const DEFINITION_INVALID: &str = "definition_invalid";
    /// The ticket's choices are not ones the definition offers.
    pub const CHOICE_NOT_OFFERED: &str = "choice_not_offered";
    /// A container runtime of the host cannot say what its containers have
    /// mounted, so a vault's data could be anywhere.
    pub const CONTAINERS_UNKNOWN: &str = "containers_unknown";
    /// Ferrowarden or a vault runs outside a container, and `reads.conf` does
    /// not name the data directory of each one.
    pub const VAULT_NOT_NAMED: &str = "vault_not_named";
    pub const TICKET_EXPIRED: &str = "ticket_expired";
    pub const TICKET_SPENT: &str = "ticket_spent";
    pub const LIST_NOT_ADOPTED: &str = "list_not_adopted";
    pub const STATE_FAILED: &str = "state_failed";
    /// The program is missing, is not a plain file, or is not root's alone to
    /// change.
    pub const PROGRAM_UNSAFE: &str = "program_unsafe";
    /// An `allow` line names a place no read may have.
    pub const ALLOW_FORBIDDEN: &str = "allow_forbidden";
    /// An `allow` path is missing, or a part of it is a link.
    pub const ALLOW_UNUSABLE: &str = "allow_unusable";
    /// A file the view would show is protected, under this name or another.
    pub const FILE_PROTECTED: &str = "file_protected";
    /// A file the view would show has another name somewhere.
    pub const FILE_LINKED: &str = "file_linked";
    /// A file the view would show is not the run user's, and the run user
    /// can change a directory it is in, so it could have been moved there.
    pub const FILE_MOVABLE: &str = "file_movable";
    pub const TREE_TOO_BIG: &str = "tree_too_big";
    /// Something on the host could not be read or understood.
    pub const HOST_UNREADABLE: &str = "host_unreadable";
    /// The host's firewall rules kept changing while they were read.
    pub const FIREWALL_CHANGING: &str = "firewall_changing";
    /// Some of the host's firewall rules cannot be read or copied, so no part
    /// of them is shown.
    pub const FIREWALL_NOT_COPIED: &str = "firewall_not_copied";
    /// A layer of the view could not be made.
    pub const VIEW_FAILED: &str = "view_failed";
    pub const COMMAND_NOT_STARTED: &str = "command_not_started";
    pub const INTERNAL: &str = "internal";
}

/// One protection. The tests switch some off, to show that the attack each
/// is there for works without it; the binary has no such switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Layer {
    /// The new root, with nothing in it but what was shown.
    Root,
    Pid,
    Net,
    /// With the power `firewall`: the command's capabilities are those of a
    /// user namespace of its own, and reach nothing that belongs to the host.
    User,
    Ipc,
    Landlock,
    Seccomp,
    Capabilities,
    Descriptors,
    ReadOnly,
    /// A file with a second name is refused.
    Links,
    /// The other names of a file are found in the mount table.
    Aliases,
    /// A file is compared with the protected ones by its inode.
    Inodes,
    /// A file that is not the run user's, in a directory the run user can
    /// change, is refused.
    Movable,
    /// What is mounted below an allowed directory is left out.
    MountsBelow,
    /// Program files are opened as the run user.
    AsRunUser,
    /// Program files that someone else can change are left out.
    ProgramOwner,
}

/// Which layers are off: none, outside the tests.
#[derive(Debug, Clone, Default)]
pub(crate) struct Layers {
    #[cfg(test)]
    pub off: Vec<Layer>,
}

impl Layers {
    #[cfg(not(test))]
    pub(crate) fn on(&self, _: Layer) -> bool {
        true
    }

    #[cfg(test)]
    pub(crate) fn on(&self, layer: Layer) -> bool {
        !self.off.contains(&layer)
    }
}
