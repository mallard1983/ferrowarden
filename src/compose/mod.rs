//! The core of `ferrowarden-compose`, the root helper that runs Docker
//! Compose projects on a host that holds protected files (#98;
//! docs/design/ssh-v0.5.0.md, "Runtime access is root on its host"). Only the
//! `ferrowarden-compose` binary compiles this directory; the Ferrowarden
//! server does not.
//!
//! * [`run`]: one call, in order.
//! * [`conf`]: the registration of a project.
//! * [`list`]: the operator's protected paths, as a ticket brings them.
//! * [`docker`], [`landlock`]: Compose, confined while it renders, and
//!   Docker's answers.
//! * [`policy`]: what a rendered project may contain.
//! * [`hostfs`], [`mountinfo`]: what the host says about its files.
//! * [`generation`]: what each `up` ran.

pub(crate) mod conf;
pub(crate) mod docker;
pub(crate) mod generation;
pub(crate) mod hostfs;
pub(crate) mod landlock;
pub(crate) mod list;
pub(crate) use crate::install::mountinfo;
pub(crate) mod policy;
pub(crate) mod run;

/// Why a call was refused: one fixed code, with nothing of the project, its
/// files or the host in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Refusal(pub &'static str);

/// The reasons of the call itself. Those of a check are beside the check.
pub(crate) mod reason {
    pub const USAGE: &str = "usage";
    pub const NOT_ROOT: &str = "not_root";
    pub const HOST_NOT_PREPARED: &str = "host_not_prepared";
    pub const BAD_INPUT: &str = "bad_input";
    pub const LIST_MISMATCH: &str = "list_mismatch";
    /// The ticket is for another project or another action.
    pub const TICKET_MISMATCH: &str = "ticket_mismatch";
    pub const WRONG_TARGET: &str = "wrong_target";
    pub const TICKET_EXPIRED: &str = "ticket_expired";
    pub const TICKET_SPENT: &str = "ticket_spent";
    pub const LIST_NOT_ADOPTED: &str = "list_not_adopted";
    pub const NOT_REGISTERED: &str = "not_registered";
    pub const REGISTRATION_INVALID: &str = "registration_invalid";
    /// The registration of some other project: what it protects is unknown.
    pub const OTHER_REGISTRATION_INVALID: &str = "other_registration_invalid";
    /// A protected input that Ferrowarden did not write, or that changed
    /// since it did.
    pub const INPUT_NOT_WRITTEN_HERE: &str = "input_not_written_here";
    pub const DOTENV_NOT_REGISTERED: &str = "dotenv_not_registered";
    /// An `env_file` or `label_file` that is not a registered `env` input.
    pub const FILE_NOT_REGISTERED: &str = "file_not_registered";
    pub const INPUTS_CHANGED: &str = "inputs_changed";
    pub const MOUNT_IN_WRITABLE_MOUNT: &str = "mount_in_writable_mount";
    pub const LABEL_RESERVED: &str = "label_reserved";
    /// A container of the project's name that this helper did not start.
    pub const FOREIGN_CONTAINER: &str = "foreign_container";
    pub const VOLUME_IN_USE: &str = "volume_in_use";
    /// No `up` is recorded, or its containers were removed.
    pub const NOT_UP: &str = "not_up";
    pub const RECHECK_INCOMPLETE: &str = "recheck_incomplete";
    pub const STATE_FAILED: &str = "state_failed";
    pub const INTERNAL: &str = "internal";
}
