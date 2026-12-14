//! Profiles of an SSH target: what a matched rule runs with
//! (docs/design/ssh-v0.5.0.md, "Rules and profiles"), issue #19.
//!
//! A target has named profiles and a rule names one of them
//! ([`super::rules::RuleSpec::profile`]); the agent never picks one. A
//! profile is
//!
//! * `env`: variables to set. A value is literal text that may hold
//!   `{{vault:NAME}}` placeholders (and `{{vault:NAME:field:FIELD}}` for a
//!   custom field),
//!   which are filled from the vault when a run is made, never here. The
//!   items they name are credentials of the request (the key policy must
//!   allow them, and they count for the approval decision);
//! * `cwd`: the working directory, an absolute path that is not one of the
//!   target's protected paths;
//! * `git_key`: the name of a vault item holding an SSH private key. The
//!   wrapper loads it into a private `ssh-agent` for the main command only
//!   (a `git` or `terraform` run that clones over SSH). It is a credential
//!   of the request like the target's own key: the key policy must allow it
//!   and it counts for the approval decision;
//! * `pin_env`: variables that are always set to a literal (`set`: no
//!   placeholder, a secret goes in `env`) or always removed (`unset`).
//!
//! A rule with no profile runs with an empty environment and no `cwd`.
//!
//! **Some names are refused whatever the operator writes** ([`REFUSED_NAMES`],
//! [`REFUSED_PREFIXES`]): a variable that makes a program run other code or
//! change what it loads. A profile that could set one would undo the
//! hard-coded list of forbidden commands ([`super::rules`]): a rule for
//! `ls` is not harmless when `LD_PRELOAD` names a library. The check is by
//! name, without regard to letter case, and applies to `env` and `pin_env.set`
//! (removing such a variable with `pin_env.unset` is allowed: that only
//! makes a run safer).
//!
//! Every error names the target, the profile and what is wrong, and never a
//! value: a value of `env` may be a literal an operator pasted by mistake.
//! (The change events do record the profiles in full, values as written,
//! like rules: they are policy, and docs/security.md says so.)

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::redact::{RedactSet, RedactSpec};
use crate::windows::WindowSet;

use super::rules::PathPattern;
use crate::proxy::placeholder::{self, Collected, Placeholder};

/// The most profiles a target has.
pub const MAX_PROFILES: usize = 64;
/// The most variable names a profile holds: `env`, `pin_env.set` and
/// `pin_env.unset` together.
pub const MAX_NAMES: usize = 64;
/// The longest variable name, in bytes.
pub const MAX_NAME_BYTES: usize = 128;
/// The longest value of a variable (as written, placeholders unexpanded), in
/// bytes.
pub const MAX_VALUE_BYTES: usize = 4096;
/// The longest `cwd`, in bytes: the longest path the kernel opens.
pub const MAX_CWD_BYTES: usize = 4096;

/// Variables no profile sets, compared by whole name without regard to case.
/// Each lets a variable make a program run other code or change what it
/// loads, which would undo the forbidden-command list ([`super::rules`]);
/// `SSH_AUTH_SOCK` is set by the wrapper for a run that uses a key (design,
/// "Targets"), and `HOME`, `TMPDIR` and `TF_DATA_DIR` belong to the run's private directory.
pub const REFUSED_NAMES: &[&str] = &[
    "BASH_ENV",
    "ENV",
    "SHELLOPTS",
    "BASHOPTS",
    "PS4",
    "PROMPT_COMMAND",
    "IFS",
    "PATH",
    "PYTHONSTARTUP",
    "PYTHONPATH",
    "PYTHONHOME",
    "PYTHONINSPECT",
    "PERL5OPT",
    "PERL5LIB",
    "PERLLIB",
    "PERL5DB",
    "RUBYOPT",
    "RUBYLIB",
    "NODE_OPTIONS",
    "NODE_PATH",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_EXEC_PATH",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
    "GIT_EXTERNAL_DIFF",
    "GIT_PAGER",
    "GIT_EDITOR",
    "PAGER",
    "EDITOR",
    "VISUAL",
    "LESSOPEN",
    "LESSCLOSE",
    "SSH_AUTH_SOCK",
    "HOME",
    "TMPDIR",
    "TF_DATA_DIR",
    "USER",
    "LOGNAME",
    // A container runtime's address: the wrapper checks the runtimes the run
    // user can reach at their fixed sockets, so a run must not be pointed at
    // another one (docs/design/ssh-v0.5.0.md, "The hard gate").
    "DOCKER_HOST",
    "DOCKER_CONTEXT",
    "CONTAINER_HOST",
    "CONTAINER_CONNECTION",
    "CONTAINERD_ADDRESS",
];

/// Prefixes of variables no profile sets (the same rule as
/// [`REFUSED_NAMES`], and the same reason): the dynamic linker's `LD_*` and
/// `DYLD_*`, exported shell functions `BASH_FUNC_*`, and every `GIT_CONFIG*`
/// (`GIT_CONFIG_COUNT`, `GIT_CONFIG_KEY_n` and `GIT_CONFIG_VALUE_n` set any
/// Git configuration, hooks and `core.fsmonitor` included), and Terraform's
/// `TF_CLI_ARGS` and `TF_CLI_ARGS_<command>`, which add arguments to every
/// `terraform` command: `-from-module=` or `-get=true` would turn the one
/// `prepare` form that may connect out ([`super::rules`]) into a download.
pub const REFUSED_PREFIXES: &[&str] = &["LD_", "DYLD_", "BASH_FUNC_", "GIT_CONFIG", "TF_CLI_ARGS"];

/// Variables a profile always sets or always removes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinEnv {
    /// Always set to this literal text (no placeholder: a secret goes in
    /// `env`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub set: BTreeMap<String, String>,
    /// Always removed, whatever the run's environment would hold.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unset: Vec<String>,
}

impl PinEnv {
    fn is_empty(&self) -> bool {
        self.set.is_empty() && self.unset.is_empty()
    }
}

/// A profile as someone writes it: a member of `profiles` of a target, in the
/// configuration file, the admin API and the targets file. Nothing here is
/// trusted until [`compile_all`] has checked it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileSpec {
    /// Variables to set; a value may hold `{{vault:...}}` placeholders.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    /// The working directory: absolute. `null` is rejected.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::policy::some_not_null"
    )]
    pub cwd: Option<String>,
    /// The name of a vault item holding an SSH key, which the wrapper loads
    /// into a private `ssh-agent` for the main command. A name, not a
    /// secret. `null` is rejected.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::policy::some_not_null"
    )]
    pub git_key: Option<String>,
    #[serde(default, skip_serializing_if = "PinEnv::is_empty")]
    pub pin_env: PinEnv,
    /// The windows a run with this profile may happen in
    /// (`"Mon-Fri 02:00-05:00"`, at most 16: see [`crate::windows`]), in the
    /// time zone `approval.time_zone`. Left out, no limit. Only part of the
    /// target's `version` when there are some.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub windows: Vec<String>,
    /// Extra rules for what is removed from the output of a run with this
    /// profile (`json_fields` and `patterns`, at most 16 together: see
    /// [`crate::redact`]). Left out, none. Only part of the target's `version`
    /// when there are some.
    #[serde(default, skip_serializing_if = "RedactSpec::is_empty")]
    pub redact: RedactSpec,
}

/// A profile that passed every check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecProfile {
    spec: ProfileSpec,
    /// The profile's windows, read.
    windows: WindowSet,
    /// The profile's redaction rules, compiled.
    redact: RedactSet,
    /// The distinct vault placeholders of `env`, in a fixed order.
    items: Vec<Placeholder>,
}

impl ExecProfile {
    /// The placeholders the profile's `env` holds, each once: the
    /// credentials a run with this profile uses.
    pub fn placeholders(&self) -> &[Placeholder] {
        &self.items
    }

    /// The profile as it was written, for the API, the file and the version.
    pub fn to_spec(&self) -> ProfileSpec {
        self.spec.clone()
    }

    /// The working directory of a run with this profile, if it names one.
    pub fn cwd(&self) -> Option<&str> {
        self.spec.cwd.as_deref()
    }

    /// The variables to set, by name: each value is a template that may hold
    /// `{{vault:...}}` placeholders ([`Self::placeholders`] lists them).
    pub fn env(&self) -> &BTreeMap<String, String> {
        &self.spec.env
    }

    /// The variables that are always set to a literal.
    pub fn pin_env_set(&self) -> &BTreeMap<String, String> {
        &self.spec.pin_env.set
    }

    /// The windows a run with this profile may happen in (empty: no limit).
    pub fn windows(&self) -> WindowSet {
        self.windows
    }

    /// The rules for the output of a run with this profile (empty: none).
    pub fn redact(&self) -> &RedactSet {
        &self.redact
    }

    /// The name of the vault item holding the profile's git key, if any.
    pub fn git_key(&self) -> Option<&str> {
        self.spec.git_key.as_deref()
    }
}

/// Check a target's profiles. `target` and the profile's name are in every
/// error; `protected` are the target's protected paths, which no `cwd` may
/// be (or be under).
pub fn compile_all(
    target: &str,
    specs: &BTreeMap<String, ProfileSpec>,
    protected: &[PathPattern],
) -> Result<BTreeMap<String, ExecProfile>, String> {
    let mut refusals = Refusals::strict();
    compile_with(target, specs, protected, &mut refusals)
}

/// [`compile_all`] for profiles that are **loaded**: a variable name the
/// refused list ([`REFUSED_NAMES`], [`REFUSED_PREFIXES`]) holds is not an
/// error but the second member, the sentence a save would have been refused
/// with (for the first such name), and the caller treats the target as
/// disabled. A later build may add a name to the list, and a profile stored
/// by an earlier one must not stop Ferrowarden from starting. Every other
/// error is one, as for a save.
pub fn compile_all_for_load(
    target: &str,
    specs: &BTreeMap<String, ProfileSpec>,
    protected: &[PathPattern],
) -> Result<(BTreeMap<String, ExecProfile>, Option<String>), String> {
    let mut refusals = Refusals::lenient();
    let profiles = compile_with(target, specs, protected, &mut refusals)?;
    Ok((profiles, refusals.first))
}

/// What to do with a refused variable name: fail (a save), or note the first
/// and go on (a load).
struct Refusals {
    lenient: bool,
    first: Option<String>,
}

impl Refusals {
    fn strict() -> Self {
        Self {
            lenient: false,
            first: None,
        }
    }

    fn lenient() -> Self {
        Self {
            lenient: true,
            first: None,
        }
    }

    fn note(&mut self, why: String) -> Result<(), String> {
        if self.lenient {
            self.first.get_or_insert(why);
            Ok(())
        } else {
            Err(why)
        }
    }
}

fn compile_with(
    target: &str,
    specs: &BTreeMap<String, ProfileSpec>,
    protected: &[PathPattern],
    refusals: &mut Refusals,
) -> Result<BTreeMap<String, ExecProfile>, String> {
    if specs.len() > MAX_PROFILES {
        return Err(format!(
            "target {target}: profiles has more than {MAX_PROFILES} entries"
        ));
    }
    let mut out = BTreeMap::new();
    for (name, spec) in specs {
        if !super::targets::valid_name(name) {
            return Err(format!(
                "target {target}: a profile name is 1 to 64 letters, digits, '-', '_' or '.'"
            ));
        }
        let before = refusals.first.is_some();
        let profile = compile(spec, protected, refusals)
            .map_err(|why| format!("profile {name} of target {target}: {why}"))?;
        if !before {
            if let Some(why) = refusals.first.take() {
                // Said with the profile it is in, as an error would be.
                refusals.first = Some(format!("profile {name}: {why}"));
            }
        }
        out.insert(name.clone(), profile);
    }
    Ok(out)
}

fn compile(
    spec: &ProfileSpec,
    protected: &[PathPattern],
    refusals: &mut Refusals,
) -> Result<ExecProfile, String> {
    let names = spec.env.len() + spec.pin_env.set.len() + spec.pin_env.unset.len();
    if names > MAX_NAMES {
        return Err(format!(
            "env, pin_env.set and pin_env.unset hold {names} names, more than a profile may ({MAX_NAMES})"
        ));
    }
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut collected = Collected::default();
    for (name, value) in &spec.env {
        claim(&mut seen, name, "env", refusals)?;
        check_value(name, value)?;
        let mut found = Collected::default();
        if placeholder::collect(value, &mut found).is_err() {
            return Err(format!(
                "env {name} holds a malformed {{{{vault:...}}}} placeholder"
            ));
        }
        if !found.sessions.is_empty() {
            return Err(format!(
                "env {name} holds a {{{{session:...}}}} placeholder: sessions are for HTTP forwards, a profile takes {{{{vault:...}}}} placeholders only"
            ));
        }
        collected.vault.extend(found.vault);
    }
    for (name, value) in &spec.pin_env.set {
        claim(&mut seen, name, "pin_env.set", refusals)?;
        check_value(name, value)?;
        let mut found = Collected::default();
        let malformed = placeholder::collect(value, &mut found).is_err();
        if malformed || !found.vault.is_empty() || !found.sessions.is_empty() {
            return Err(format!(
                "pin_env.set {name} holds a placeholder: pin_env is literal text only, a secret goes in env"
            ));
        }
    }
    for name in &spec.pin_env.unset {
        // Removing a refused variable is allowed: it only makes a run safer.
        check_shape(name, "pin_env.unset")?;
        once(&mut seen, name)?;
    }
    if let Some(cwd) = &spec.cwd {
        check_cwd(cwd)?;
        if super::rules::cwd_is_protected(protected, cwd) {
            return Err("cwd is a protected path of the target, or is under one".to_string());
        }
    }
    if let Some(git_key) = &spec.git_key {
        super::targets::check_item_name("git_key", git_key)?;
    }
    let windows = WindowSet::parse_entries(&spec.windows).map_err(|e| format!("windows: {e}"))?;
    let redact = spec.redact.compile().map_err(|e| format!("redact: {e}"))?;
    Ok(ExecProfile {
        spec: spec.clone(),
        windows,
        redact,
        items: collected.vault.into_iter().collect(),
    })
}

/// A name in two places (or twice in `unset`) would leave a run's environment
/// to depend on an order nobody wrote down.
fn once<'a>(seen: &mut BTreeSet<&'a str>, name: &'a str) -> Result<(), String> {
    if !seen.insert(name) {
        return Err(format!(
            "variable {} is named twice (a name appears once in env, pin_env.set and pin_env.unset together)",
            printable(name)
        ));
    }
    Ok(())
}

/// A name that is set: refused names and bad shapes are errors, and it may
/// not have been named already.
fn claim<'a>(
    seen: &mut BTreeSet<&'a str>,
    name: &'a str,
    place: &str,
    refusals: &mut Refusals,
) -> Result<(), String> {
    check_name(name, place, refusals)?;
    once(seen, name)
}

/// Is `name` one of the variables no profile sets?
pub fn is_refused(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    REFUSED_NAMES.contains(&upper.as_str()) || REFUSED_PREFIXES.iter().any(|p| upper.starts_with(p))
}

/// The shape of a variable name: `[A-Za-z_][A-Za-z0-9_]*`, at most
/// [`MAX_NAME_BYTES`].
fn check_shape(name: &str, place: &str) -> Result<(), String> {
    let mut chars = name.bytes();
    let first_ok = chars
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_');
    if !first_ok
        || name.len() > MAX_NAME_BYTES
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(format!(
            "a variable name of {place} is letters, digits and '_', not starting with a digit, at most {MAX_NAME_BYTES} bytes"
        ));
    }
    Ok(())
}

/// The shape of a name that is set, and that it is not one of the refused.
/// The refused list is read first, so a name such as `BASH_FUNC_x%%` is
/// reported as what it is.
fn check_name(name: &str, place: &str, refusals: &mut Refusals) -> Result<(), String> {
    if is_refused(name) {
        refusals.note(format!(
            "{place} may not set {}: a variable like it makes a program run other code or change what it loads (LD_*, DYLD_*, BASH_FUNC_*, GIT_CONFIG*, TF_CLI_ARGS*, PATH, HOME and the like are never set by a profile)",
            printable(name)
        ))?;
    }
    check_shape(name, place)
}

/// A name for a message: the name when it has the shape of one and is short,
/// else a fixed word, so that nothing odd is echoed.
fn printable(name: &str) -> String {
    if name.len() <= MAX_NAME_BYTES
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'%'))
    {
        name.to_string()
    } else {
        "that name".to_string()
    }
}

fn check_value(name: &str, value: &str) -> Result<(), String> {
    if value.len() > MAX_VALUE_BYTES {
        return Err(format!(
            "the value of {name} is longer than {MAX_VALUE_BYTES} bytes"
        ));
    }
    if value.contains('\0') {
        return Err(format!(
            "the value of {name} holds a NUL byte, which an environment cannot carry"
        ));
    }
    Ok(())
}

/// A working directory: absolute, without an empty (`//`, a trailing `/`),
/// `.` or `..` component, without NUL, within [`MAX_CWD_BYTES`]. `/` alone is
/// the root.
fn check_cwd(cwd: &str) -> Result<(), String> {
    if cwd.len() > MAX_CWD_BYTES {
        return Err(format!("cwd is longer than {MAX_CWD_BYTES} bytes"));
    }
    if cwd.contains('\0') {
        return Err("cwd holds a NUL byte".to_string());
    }
    let Some(rest) = cwd.strip_prefix('/') else {
        return Err("cwd must be an absolute path (it starts with '/')".to_string());
    };
    if rest.is_empty() {
        return Ok(());
    }
    if rest
        .split('/')
        .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return Err(
            "cwd must not hold an empty, '.' or '..' component (write the path out, without '//', a trailing '/' or dots)"
                .to_string(),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests;
