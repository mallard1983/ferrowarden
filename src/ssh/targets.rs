//! SSH targets: the hosts an agent can run commands on (docs/design/
//! ssh-v0.5.0.md, "Targets"). An agent only ever names a target; everything
//! about it is the operator's.
//!
//! A target is a name, the host, port and user, the vault item that holds the
//! SSH key, one or more **pinned host keys**, optionally a crypto profile
//! stricter than the `ssh` class of `[crypto]`, and the **rules** that say what
//! an agent may run on it, the **protected paths** no command may name
//! ([`super::rules`], #19) and the **profiles** a rule runs with (environment
//! and working directory, [`super::profiles`]). A target with no rules allows
//! nothing.
//!
//! * **A host key is never learned.** The pins are typed in by the operator
//!   (`ssh-ed25519 AAAA…`, the line of `ssh-keyscan` or of
//!   `/etc/ssh/ssh_host_ed25519_key.pub`, checked out of band). There is no
//!   call that fetches a server's key, and a connection whose host key is not
//!   a pin fails closed ([`super::connect`]). Comments on a pin are dropped.
//! * **The profile can only go up.** The effective profile of a target is the
//!   stricter of the class (`[crypto] ssh`, which follows `profile`) and the
//!   target's own. A target that names a lower one is refused: a target cannot
//!   weaken what the operator set for every SSH connection. Every pin must be
//!   a key type the effective profile allows, checked when the target is
//!   saved and again whenever the store is read, so that raising `[crypto]
//!   ssh` later cannot leave a pin the client would refuse at every run.
//! * **Never root.** `user = "root"` is refused. A user name that is another
//!   name for uid 0 cannot be known here (it depends on the host's
//!   `/etc/passwd`); `ferrowarden-exec` refuses to run as uid 0 on the host
//!   (#98), which is the check that holds whatever the name is.
//! * **One run user belongs to one target.** A second target with the same
//!   host and user (host compared without case) is refused, and so is a second
//!   with the same name (names compared without case).
//! * **Read or write is not stored.** It is the approval marker of the key
//!   item ([`crate::vault::ssh_key::ssh_key_access`]), read when a target is
//!   used, so the vault stays the one place that says which key needs a
//!   person's yes.
//!
//! # Where targets come from
//!
//! * **`[[ssh.targets]]` in the configuration file**, read at start, for an
//!   operator who deploys from code (Ansible, say). Targets from there are
//!   **read only** through the admin API (changing or deleting one is a `409`),
//!   and they are the file's to change.
//! * **The admin API** (`/v1/admin/ssh/targets`), kept in the targets file: a
//!   JSON array in the data volume next to the agent key file
//!   (`ssh.targets_file`, `FERROWARDEN_SSH__TARGETS_FILE`; by default
//!   `ssh_targets.json` beside `keys_file`, or `ssh_targets_store.json` when
//!   the key file is itself called `ssh_targets.json`; with neither, in memory until the
//!   next start). It is written atomically with mode 0600
//!   ([`crate::keys::write_atomic`]), read again for every use under a `flock`
//!   on a sidecar file, so two writers cannot lose each other's change, and
//!   parsed as strictly as a request (an unknown field or a duplicate key is
//!   an error). It holds nothing secret: names, hosts, key item names and
//!   public keys.
//!
//! The two sets are one namespace. A name or a host and user in both fails the
//! start, and a create that clashes with a target of the configuration file
//! is a `409`.
//!
//! Rules, protected paths and profiles are checked when a target is saved and
//! again whenever the store is read (a rule the hard-coded list forbids, or a
//! profile that sets a refused variable, fails the load, as a pin the crypto
//! profile refuses does). The `PATCH` of any of them replaces the whole
//! list (for `profiles`, the whole map).
//!
//! Commands run on a target through `POST /v1/ssh/exec`
//! ([`crate::api::ssh_exec`]).

use std::collections::BTreeMap;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use russh::keys::{HashAlg, PublicKey};
use serde::{Deserialize, Serialize};

use crate::durability::{Durability, Store};
use crate::net::host_key;
use crate::tls::Profile;

use super::profiles::{self, ExecProfile, ProfileSpec};
use super::rules::{self, PathPattern, Rule, RuleSpec};

/// The most targets the store holds (the configuration file's and the
/// API's together).
pub const MAX_TARGETS: usize = 256;
/// The most pinned host keys one target has.
pub const MAX_PINS: usize = 16;
/// The longest vault item name a target names as its key.
const MAX_KEY_ITEM_LEN: usize = 128;
/// The longest line of a pinned host key. A real one is a few hundred bytes;
/// RSA 16384 is about 3 KiB.
const MAX_PIN_LEN: usize = 8192;
/// The port a target has when none is given.
pub const DEFAULT_PORT: u16 = 22;
/// The most `write_paths` entries a target has.
pub const MAX_WRITE_PATHS: usize = 16;

fn default_port() -> u16 {
    DEFAULT_PORT
}

// ── Profiles ──────────────────────────────────────────────────────────────────

/// How strict a profile is: `compatible` < `cnsa1` < `cnsa2`.
pub fn strictness(profile: Profile) -> u8 {
    match profile {
        Profile::Compatible => 0,
        Profile::Cnsa1 => 1,
        Profile::Cnsa2 => 2,
    }
}

/// The profile a target connects with: the stricter of the class's and the
/// target's own.
pub fn effective_profile(class: Profile, target: Option<Profile>) -> Profile {
    match target {
        Some(own) if strictness(own) > strictness(class) => own,
        _ => class,
    }
}

// ── The target ────────────────────────────────────────────────────────────────

/// Where a target is defined.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// `[[ssh.targets]]` in the configuration file: read only through the API.
    Config,
    /// The admin API, kept in the targets file.
    Api,
}

impl Source {
    pub fn name(self) -> &'static str {
        match self {
            Source::Config => "config",
            Source::Api => "api",
        }
    }
}

/// One directory a target lets `POST /v1/ssh/write-file` write under (#18),
/// and the group the files there are given. The host's `install.conf` has
/// the same entry, and checks it again.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WritePath {
    /// An absolute path: the directory a request may write strictly under
    /// (never at the path itself). The same rules as a ticket's path
    /// ([`super::ticket::valid_path`]), and no `*`.
    pub path: String,
    /// Left out, the file is `root:root` 0600; with a group, `root:<group>`
    /// 0640. `null` is rejected.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::policy::some_not_null"
    )]
    pub group: Option<String>,
}

/// Check a list of `write_paths`, naming the entry of one that fails.
pub fn check_write_paths(list: &[WritePath]) -> Result<(), String> {
    if list.len() > MAX_WRITE_PATHS {
        return Err(format!(
            "write_paths has more than {MAX_WRITE_PATHS} entries"
        ));
    }
    for (i, w) in list.iter().enumerate() {
        // A `*` (or anything a protected-path pattern reads otherwise) could
        // never allow a write: a request's path must be literal.
        if !super::ticket::valid_path(&w.path)
            || w.path.contains('*')
            || w.path.chars().any(char::is_control)
            || check_literal_path(&w.path).is_err()
        {
            return Err(format!(
                "write_paths[{i}]: path must be an absolute path with no empty, '.' or '..' component, no '*', no control character, and not '/'"
            ));
        }
        if let Some(group) = &w.group {
            if !valid_group(group) {
                return Err(format!(
                    "write_paths[{i}]: group is a group name of at most {} characters: lower-case letters, digits, '_' and '-', not starting with a digit or '-'",
                    super::ticket::MAX_GROUP
                ));
            }
        }
        if list[..i].iter().any(|other| other.path == w.path) {
            return Err(format!(
                "write_paths[{i}]: repeats the path of an earlier entry"
            ));
        }
    }
    Ok(())
}

/// A group name in the portable form: `[a-z_][a-z0-9_-]*`, at most
/// [`super::ticket::MAX_GROUP`] bytes.
fn valid_group(name: &str) -> bool {
    let mut bytes = name.bytes();
    let first_ok = bytes
        .next()
        .is_some_and(|b| b.is_ascii_lowercase() || b == b'_');
    first_ok
        && name.len() <= super::ticket::MAX_GROUP
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

/// Whether `path` can be a protected path as it is written: a pattern that
/// reads as exactly itself ([`Target::with_written`]).
pub fn check_literal_path(path: &str) -> Result<(), String> {
    PathPattern::parse(path).map(|_| ())
}

/// Does the directory `base` cover `path`: `path` lies strictly below it, by
/// whole components (`/srv/a` covers neither `/srv/a` nor `/srv/ab`)?
fn covers(base: &str, path: &str) -> bool {
    // Strictly under: the installer writes files in an allowed directory,
    // never the directory itself, and picks the entry the same way.
    path.strip_prefix(base)
        .is_some_and(|rest| rest.len() > 1 && rest.starts_with('/'))
}

/// A target as someone writes it: `[[ssh.targets]]`, the body of
/// `POST /v1/admin/ssh/targets`, an entry of the targets file. Nothing here
/// is trusted until [`Target::from_spec`] has checked it.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TargetSpec {
    pub name: String,
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    pub user: String,
    /// The vault item that holds the SSH key.
    pub key: String,
    /// Pinned host public keys, OpenSSH one-line form.
    pub host_keys: Vec<String>,
    /// A crypto profile at least as strict as `[crypto] ssh`. Left out, the
    /// class's; `null` is rejected.
    #[serde(default, deserialize_with = "crate::policy::some_not_null")]
    pub profile: Option<Profile>,
    /// What an agent may run here, `[[ssh.targets.rules]]` (see
    /// [`super::rules`]). Left out, none: a target allows nothing until a rule
    /// allows it.
    #[serde(default)]
    pub rules: Vec<RuleSpec>,
    /// Absolute path patterns no command may name as an argument. Left out,
    /// none.
    #[serde(default)]
    pub protected_paths: Vec<String>,
    /// What a rule runs with, by name (`[ssh.targets.profiles.NAME]`): see
    /// [`super::profiles`]. Left out, none: every rule runs with an empty
    /// environment. (Not to be confused with `profile`, the crypto profile.)
    #[serde(default)]
    pub profiles: BTreeMap<String, ProfileSpec>,
    /// Where `POST /v1/ssh/write-file` may write on this target, and with
    /// which group. Left out, none: write-file is refused for the target.
    #[serde(default)]
    pub write_paths: Vec<WritePath>,
}

/// A target that passed every check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub name: String,
    /// Lower case, without brackets or a trailing dot ([`host_key`]).
    pub host: String,
    pub port: u16,
    pub user: String,
    pub key: String,
    /// The pinned host keys, comments dropped.
    pub pins: Vec<PublicKey>,
    pub profile: Option<Profile>,
    /// The rules, in the order the operator wrote them; the first that
    /// matches decides. Empty allows nothing. Shared, not copied, when a
    /// target is cloned (every lookup clones the configured targets).
    pub rules: Arc<[Rule]>,
    /// The protected path patterns, with the text they were written as.
    pub protected: Arc<[PathPattern]>,
    /// The profiles rules run with, by name. Every profile a rule names is
    /// here. Shared, as the rules are.
    pub profiles: Arc<BTreeMap<String, ExecProfile>>,
    /// Where write-file may write, and with which group. Shared, as the
    /// rules are.
    pub write_paths: Arc<[WritePath]>,
    /// The paths write-file has put secrets in on this target's host, as
    /// literal protected patterns ([`Target::with_written`]). **Not the
    /// operator's policy**: empty until a lookup for a request fills it, and
    /// never part of [`Self::version`] or of what the API shows.
    pub written: Arc<[PathPattern]>,
    pub source: Source,
    /// When the API made it; `None` for the configuration file's.
    pub created_at: Option<DateTime<Utc>>,
    /// How many times the API has changed it since it was made (0 for the
    /// configuration file's). Part of [`Self::version`], so a change that is
    /// undone later does not bring an old version back.
    pub revision: u64,
    /// Why this build refuses to use the target: `None` normally. Set only
    /// when the target was **loaded** ([`Target::from_spec_for_load`]) with a
    /// rule or a profile that a fixed list of this build refuses (a later
    /// build added an entry to one of them, after the policy was saved). The
    /// target is kept as written, so that it can be listed, changed (the
    /// change must replace what is refused) and deleted, but no request is
    /// allowed on it ([`rules::match_rule`], and the handler before that).
    /// A sentence for the operator that names the entry; never any text of a
    /// request. Not part of [`Self::version`]: it follows from the policy
    /// and the build.
    pub disabled: Option<String>,
}

/// The most a target's policy may take as an event writes it: the JSON of its
/// `rules` (every member, escaping included), `protected_paths` and
/// `profiles` (`policy_json_len`). The change event of a target records all
/// three, before and after, and an event goes to UDP syslog as one datagram (at
/// most 65,507 bytes): two of these, the rest of the target (at most
/// [`MAX_PINS`] fingerprints) and the event's envelope stay inside one.
pub const MAX_POLICY_BYTES: usize = 24 * 1024;

impl Target {
    /// Check `spec` and make a target of it. `class` is `[crypto] ssh`. The
    /// error is a sentence for the operator; it names fingerprints and
    /// profiles, never a key's text (a pasted private key must not reach a
    /// response, an event or a log).
    pub fn from_spec(
        spec: &TargetSpec,
        class: Profile,
        source: Source,
        created_at: Option<DateTime<Utc>>,
    ) -> Result<Self, String> {
        Self::build(spec, class, source, created_at, false)
    }

    /// [`Self::from_spec`] for a target that is **loaded** (the targets file,
    /// the configuration file), and for those only: a save keeps the strict
    /// [`Self::from_spec`]. A rule or a profile that the fixed lists of this
    /// build refuse does not make the target an error: it is kept as written
    /// and [`Self::disabled`] says why. Every other check is the same, and
    /// still fails.
    pub fn from_spec_for_load(
        spec: &TargetSpec,
        class: Profile,
        source: Source,
        created_at: Option<DateTime<Utc>>,
    ) -> Result<Self, String> {
        Self::build(spec, class, source, created_at, true)
    }

    fn build(
        spec: &TargetSpec,
        class: Profile,
        source: Source,
        created_at: Option<DateTime<Utc>>,
        loading: bool,
    ) -> Result<Self, String> {
        if !valid_name(&spec.name) {
            return Err("a target name is 1 to 64 letters, digits, '-', '_' or '.'".to_string());
        }
        let host = normalize_host(&spec.host)?;
        if spec.port == 0 {
            return Err("port must be from 1 to 65535".to_string());
        }
        check_user(&spec.user)?;
        check_key_item(&spec.key)?;
        if let Some(own) = spec.profile {
            if strictness(own) < strictness(class) {
                return Err(format!(
                    "profile {} is lower than the ssh crypto profile {}: a target may ask for the same or a stricter profile, never a lower one",
                    own.name(),
                    class.name()
                ));
            }
        }
        let profile = effective_profile(class, spec.profile);
        let pins = parse_pins(&spec.host_keys, profile)?;
        let mut disabled: Option<String> = None;
        let rules = if loading {
            let (rules, refused) = rules::compile_all_for_load(&spec.rules)?;
            disabled = refused;
            rules
        } else {
            rules::compile_all(&spec.rules)?
        };
        let protected = rules::parse_protected(&spec.protected_paths)?;
        check_write_paths(&spec.write_paths)?;
        let profiles = if loading {
            let (profiles, refused) =
                profiles::compile_all_for_load(&spec.name, &spec.profiles, &protected)?;
            if disabled.is_none() {
                disabled = refused;
            }
            profiles
        } else {
            profiles::compile_all(&spec.name, &spec.profiles, &protected)?
        };
        for (i, rule) in rules.iter().enumerate() {
            if let Some(name) = &rule.profile {
                if !profiles.contains_key(name) {
                    return Err(format!(
                        "rules[{i}]: profile {name} is not a profile of target {}: define it under profiles first",
                        spec.name
                    ));
                }
            }
            // A plan file under a protected path could never be named: any
            // request that did would be refused as naming one.
            if let Some(path) = rule.bind_file.as_ref().or(rule.makes_bind_file.as_ref()) {
                if rules::cwd_is_protected(&protected, path) {
                    let why = format!(
                        "rules[{i}]: its plan file is a protected path of the target, or is under one"
                    );
                    if !loading {
                        return Err(why);
                    }
                    if disabled.is_none() {
                        disabled = Some(why);
                    }
                }
            }
            // A read rule's run is checked against what it reads: its
            // `reads`, or else the working directory of its profile. (The
            // state of a Compose project is not read from paths, and what
            // a root read may show is the helper's to check.)
            if rule.kind == rules::Kind::Read
                && rule.compose.is_none()
                && rule.root_read.is_none()
                && rule.reads.is_none()
                && !rule
                    .profile
                    .as_ref()
                    .and_then(|name| profiles.get(name))
                    .is_some_and(|p| p.cwd().is_some())
            {
                return Err(format!(
                    "rules[{i}]: a read rule needs reads, or a profile with a cwd: it is what the run's reads check covers"
                ));
            }
        }
        let policy_bytes =
            policy_json_len(&rules, &spec.protected_paths, &profiles, &spec.write_paths);
        if policy_bytes > MAX_POLICY_BYTES {
            return Err(format!(
                "rules, protected_paths, profiles and write_paths take {policy_bytes} bytes as JSON, more than a target may ({MAX_POLICY_BYTES}): a change event records them before and after, and must fit one syslog datagram"
            ));
        }
        Ok(Self {
            name: spec.name.clone(),
            host,
            port: spec.port,
            user: spec.user.clone(),
            key: spec.key.clone(),
            pins,
            profile: spec.profile,
            rules: rules.into(),
            protected: protected.into(),
            profiles: Arc::new(profiles),
            write_paths: spec.write_paths.clone().into(),
            written: Arc::from([]),
            source,
            created_at,
            revision: 0,
            disabled,
        })
    }

    /// The profile this target connects with, under `class`.
    pub fn effective_profile(&self, class: Profile) -> Profile {
        effective_profile(class, self.profile)
    }

    /// The pins as one-line public keys, without comments.
    /// A fingerprint of everything the target is (`sha384:` and hex), for
    /// the API's `version`: a `PATCH` or `DELETE` that sends it back as
    /// `base` fails when the target changed in the meantime (its `revision`
    /// differs, even if the change was undone), or was deleted and made again
    /// under the same name (its `created_at` differs). Not a
    /// secret: a target holds none.
    pub fn version(&self) -> String {
        let mut canonical = serde_json::json!({
            "purpose": "ferrowarden.ssh-target.v1",
            "name": self.name,
            "host": self.host,
            "port": self.port,
            "user": self.user,
            "key": self.key,
            "host_keys": self.host_key_lines(),
            "profile": self.profile.map(Profile::name),
            "rules": self.rule_specs(),
            "protected_paths": self.protected_path_lines(),
            "profiles": self.profile_specs(),
            "source": self.source.name(),
            "created_at": self.created_at,
            "revision": self.revision,
        });
        // Only when there are some, so that a target without `write_paths`
        // keeps the version it had before they existed.
        if !self.write_paths.is_empty() {
            canonical["write_paths"] = serde_json::json!(self.write_paths);
        }
        crate::digest::Tagged::new(canonical.to_string().as_bytes()).to_string()
    }

    /// The rules as specs (the kind written out), for the API, the file and
    /// the version.
    pub fn rule_specs(&self) -> Vec<RuleSpec> {
        self.rules.iter().map(Rule::to_spec).collect()
    }

    /// The profiles as they were written, by name.
    pub fn profile_specs(&self) -> BTreeMap<String, ProfileSpec> {
        self.profiles
            .iter()
            .map(|(name, p)| (name.clone(), p.to_spec()))
            .collect()
    }

    /// The protected path patterns as they were written.
    pub fn protected_path_lines(&self) -> Vec<String> {
        self.protected
            .iter()
            .map(|p| p.as_str().to_string())
            .collect()
    }

    /// This target with `paths` (the paths write-file has put secrets in on
    /// its host) as protected paths besides the operator's, as literal
    /// patterns: a path is read as exactly itself, and protects what is under
    /// it. A path that is not one (it holds a `*`) is an error, and the caller
    /// refuses the request: a path left unprotected would hand a secret back.
    pub fn with_written(mut self, paths: &[String]) -> Result<Self, String> {
        let patterns = paths
            .iter()
            .map(|p| PathPattern::parse(p))
            .collect::<Result<Vec<_>, _>>()?;
        self.written = patterns.into();
        Ok(self)
    }

    /// The protected paths a request to the host carries
    /// (`ferrowarden-exec` checks that the run user cannot open any of them):
    /// the operator's patterns, then the written paths, **except `except`**
    /// when it is given. A write-file request leaves out the path it is
    /// writing: an old file there that the run user can read would otherwise
    /// stop the very write that replaces it.
    pub fn frame_protected_lines(&self, except: Option<&str>) -> Vec<String> {
        self.protected
            .iter()
            .map(|p| p.as_str().to_string())
            .chain(
                self.written
                    .iter()
                    .map(|p| p.as_str().to_string())
                    .filter(|p| Some(p.as_str()) != except),
            )
            .collect()
    }

    /// The `write_paths` entry that lets a request write `path`: the longest
    /// directory strictly above it, by whole components.
    pub fn write_entry_for(&self, path: &str) -> Option<&WritePath> {
        self.write_paths
            .iter()
            .filter(|w| covers(&w.path, path))
            .max_by_key(|w| w.path.len())
    }

    pub fn host_key_lines(&self) -> Vec<String> {
        self.pins
            .iter()
            // A key that was parsed can be written; the fallback is never
            // reached and shows nothing of the key if it were.
            .map(|k| k.to_openssh().unwrap_or_default())
            .collect()
    }

    /// The pins' SHA-256 fingerprints (`SHA256:…`), what an operator compares
    /// with `ssh-keygen -lf`. These are what events carry.
    pub fn fingerprints(&self) -> Vec<String> {
        self.pins
            .iter()
            .map(|k| k.fingerprint(HashAlg::Sha256).to_string())
            .collect()
    }

    /// The names of the fields in which `other` differs from this target.
    pub fn changed_fields(&self, other: &Target) -> Vec<&'static str> {
        let mut changed = Vec::new();
        if self.host != other.host {
            changed.push("host");
        }
        if self.port != other.port {
            changed.push("port");
        }
        if self.user != other.user {
            changed.push("user");
        }
        if self.key != other.key {
            changed.push("key");
        }
        if self.pins != other.pins {
            changed.push("host_keys");
        }
        if self.profile != other.profile {
            changed.push("profile");
        }
        if self.rules != other.rules {
            changed.push("rules");
        }
        if self.protected != other.protected {
            changed.push("protected_paths");
        }
        if self.profiles != other.profiles {
            changed.push("profiles");
        }
        if self.write_paths != other.write_paths {
            changed.push("write_paths");
        }
        changed
    }

    /// This target as a spec, for a change to start from.
    pub fn to_spec(&self) -> TargetSpec {
        TargetSpec {
            name: self.name.clone(),
            host: self.host.clone(),
            port: self.port,
            user: self.user.clone(),
            key: self.key.clone(),
            host_keys: self.host_key_lines(),
            profile: self.profile,
            rules: self.rule_specs(),
            protected_paths: self.protected_path_lines(),
            profiles: self.profile_specs(),
            write_paths: self.write_paths.to_vec(),
        }
    }
}

/// The length of `{"rules":[...],"protected_paths":[...],"profiles":{...},"write_paths":[...]}`
/// as the API and the change events write them ([`Rule::to_spec`]: `kind`
/// always, `stdin` when true, `profile` when there is one; a profile's members
/// when not empty).
///
/// `profiles` is left out when there are none, so that a target without
/// profiles is measured exactly as before profiles existed: a policy that
/// was within the limit stays within it, and no start is refused for a
/// member the operator never wrote. The datagram the change event must fit
/// leaves far more room than the few bytes of an empty map.
fn policy_json_len(
    rules: &[Rule],
    protected_paths: &[String],
    profiles: &BTreeMap<String, ExecProfile>,
    write_paths: &[WritePath],
) -> usize {
    let specs: Vec<RuleSpec> = rules.iter().map(Rule::to_spec).collect();
    let mut policy = serde_json::json!({
        "rules": specs,
        "protected_paths": protected_paths,
    });
    if !profiles.is_empty() {
        let profiles: BTreeMap<&String, ProfileSpec> =
            profiles.iter().map(|(n, p)| (n, p.to_spec())).collect();
        policy["profiles"] = serde_json::json!(profiles);
    }
    // Left out when there are none, for the same reason.
    if !write_paths.is_empty() {
        policy["write_paths"] = serde_json::json!(write_paths);
    }
    serde_json::to_vec(&policy).map_or(usize::MAX, |v| v.len())
}

/// Is `name` a name a target may have? The rule of approver names: 1 to 64
/// ASCII letters, digits, `-`, `_` and `.`, safe in a URI path, an event and a
/// log line as it stands.
pub fn valid_name(name: &str) -> bool {
    crate::approvers::valid_name(name)
}

/// The name for an event: as given when it is a name a target can have,
/// `invalid` otherwise, so that whatever a caller typed never reaches an
/// event.
pub fn name_for_event(name: &str) -> &str {
    crate::approvers::name_for_event(name)
}

/// The host in its stored form, or why it is not a host. A host name (letters,
/// digits and hyphens in labels of at most 63, at most 253 in all) or an IP
/// address.
///
/// This is not the forward path's target policy ([`crate::net::TargetPolicy`]):
/// that keeps an agent's HTTP requests away from internal addresses, and an
/// SSH target is the operator's own choice, usually a machine on the lab
/// network, and a loopback address is how local tools are run (the design's
/// "SSH loopback"). What is refused is what is no host at all: empty text,
/// spaces or control characters, a name with a port or a path in it, the
/// unspecified, multicast and broadcast addresses, and a dotted name that
/// ends in digits only (it reads as an IPv4 address and is not one).
fn normalize_host(raw: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Err("host must not be empty".to_string());
    }
    if raw.len() > super::ticket::MAX_HOST {
        return Err(format!(
            "host is longer than {} characters",
            super::ticket::MAX_HOST
        ));
    }
    if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("host must not contain spaces or control characters".to_string());
    }
    let host = host_key(raw);
    if host.is_empty() {
        return Err("host must not be empty".to_string());
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        let broadcast = matches!(ip, IpAddr::V4(v4) if v4.is_broadcast());
        if ip.is_unspecified() || ip.is_multicast() || broadcast {
            return Err(
                "host must be an address of one machine, not an unspecified, multicast or broadcast address"
                    .to_string(),
            );
        }
        // The address as the parser prints it, so every spelling of one
        // address (`2001:db8::1`, `2001:0db8:0:0:0:0:0:1`) is one host to
        // the clash check.
        return Ok(ip.to_string());
    }
    let labels: Vec<&str> = host.split('.').collect();
    let label_ok = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    if !labels.iter().all(|l| label_ok(l)) {
        return Err(
            "host must be a host name (letters, digits and '-' in dot-separated labels) or an IP address, without a port, a path or a user"
                .to_string(),
        );
    }
    if labels.len() > 1
        && labels
            .last()
            .is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err("host looks like an IPv4 address but is not one".to_string());
    }
    Ok(host)
}

/// A login name: 1 to 32 characters, starting with a letter or `_`, then
/// letters, digits, `_`, `-` or `.` (the portable set, which is what the
/// `useradd` of every distribution takes). Never root.
fn check_user(user: &str) -> Result<(), String> {
    let mut chars = user.chars();
    let first_ok = chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
    if user.len() > 32
        || !first_ok
        || !user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(
            "user is 1 to 32 letters, digits, '_', '-' or '.', starting with a letter or '_'"
                .to_string(),
        );
    }
    // By name only: whether another name is uid 0 is the host's to say, and
    // `ferrowarden-exec` refuses to run as uid 0 there.
    if user.eq_ignore_ascii_case("root") {
        return Err(
            "a target never logs in as root: use a user without root's reach (docs/design/ssh-v0.5.0.md); work that needs root goes through the service's API"
                .to_string(),
        );
    }
    Ok(())
}

/// The vault item name of the key: visible text, as long as other names
/// Ferrowarden keeps. Whether such an item exists, and is an SSH key, is for
/// the vault to say when the target is used.
fn check_key_item(key: &str) -> Result<(), String> {
    check_item_name("key", key)
}

/// A vault item name a target or one of its profiles names (`what` is the
/// field, for the error): the rule of [`check_key_item`].
pub(super) fn check_item_name(what: &str, key: &str) -> Result<(), String> {
    if key.is_empty()
        || key.chars().count() > MAX_KEY_ITEM_LEN
        || key.trim() != key
        || key.chars().any(char::is_control)
    {
        return Err(format!(
            "{what} is the name of a vault item: 1 to {MAX_KEY_ITEM_LEN} characters, without control characters or spaces at either end"
        ));
    }
    Ok(())
}

/// Parse and check the pins against `profile` (the effective one).
fn parse_pins(lines: &[String], profile: Profile) -> Result<Vec<PublicKey>, String> {
    if lines.is_empty() {
        return Err("host_keys needs at least one pinned host key".to_string());
    }
    if lines.len() > MAX_PINS {
        return Err(format!("host_keys has more than {MAX_PINS} keys"));
    }
    let mut pins: Vec<PublicKey> = Vec::with_capacity(lines.len());
    for (i, line) in lines.iter().enumerate() {
        // The text is not repeated: it may be something that must not be
        // echoed (a private key pasted in the wrong place).
        let shape = || {
            format!(
                "host_keys[{i}] is not an OpenSSH public key line (`ssh-ed25519 AAAA…`, as ssh-keyscan prints it, without a host in front)"
            )
        };
        if line.is_empty() || line.len() > MAX_PIN_LEN || line.chars().any(char::is_control) {
            return Err(shape());
        }
        let parsed = PublicKey::from_openssh(line.trim()).map_err(|_| shape())?;
        // The comment is the operator's note, not part of the key.
        let key = PublicKey::new(parsed.key_data().clone(), "");
        if !super::algorithms::allows_key(profile, &key) {
            return Err(format!(
                "host key {} is not allowed by the {} profile",
                super::describe(&key),
                profile.name()
            ));
        }
        if pins.contains(&key) {
            return Err(format!(
                "host_keys[{i}] repeats host key {}",
                key.fingerprint(HashAlg::Sha256)
            ));
        }
        pins.push(key);
    }
    Ok(pins)
}

/// Why `new` cannot sit beside `existing`: the same name, or the same host and
/// user. `skip` is the name of the target that `new` replaces, if any.
pub fn clash(existing: &[Target], new: &Target, skip: Option<&str>) -> Option<String> {
    for other in existing {
        if skip == Some(other.name.as_str()) {
            continue;
        }
        if other.name.eq_ignore_ascii_case(&new.name) {
            return Some(format!("a target called {} exists already", other.name));
        }
        if other.host == new.host && other.user.eq_ignore_ascii_case(&new.user) {
            return Some(format!(
                "target {} already logs in to that host as that user: each run user belongs to one target",
                other.name
            ));
        }
    }
    None
}

// ── The file ──────────────────────────────────────────────────────────────────

/// One entry of the targets file: a spec with the port written out and the
/// time it was made.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredTarget {
    name: String,
    host: String,
    port: u16,
    user: String,
    key: String,
    host_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    profile: Option<Profile>,
    /// Absent in a file written before rules existed: none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    rules: Vec<RuleSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    protected_paths: Vec<String>,
    /// Absent in a file written before profiles existed: none.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    profiles: BTreeMap<String, ProfileSpec>,
    /// Absent in a file written before write-file existed: none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    write_paths: Vec<WritePath>,
    created_at: DateTime<Utc>,
    /// Absent in a file written before it existed: 0.
    #[serde(default)]
    revision: u64,
}

impl StoredTarget {
    fn spec(&self) -> TargetSpec {
        TargetSpec {
            rules: self.rules.clone(),
            protected_paths: self.protected_paths.clone(),
            profiles: self.profiles.clone(),
            write_paths: self.write_paths.clone(),
            ..self.spec_without_policy()
        }
    }

    /// [`Self::spec`] without the rules, protected paths and profiles, which
    /// are not copied: for a lookup of another target ([`TargetStore::get`]).
    fn spec_without_policy(&self) -> TargetSpec {
        TargetSpec {
            name: self.name.clone(),
            host: self.host.clone(),
            port: self.port,
            user: self.user.clone(),
            key: self.key.clone(),
            host_keys: self.host_keys.clone(),
            profile: self.profile,
            rules: Vec::new(),
            protected_paths: Vec::new(),
            profiles: BTreeMap::new(),
            write_paths: Vec::new(),
        }
    }

    fn of(target: &Target, now: DateTime<Utc>) -> Self {
        Self {
            name: target.name.clone(),
            host: target.host.clone(),
            port: target.port,
            user: target.user.clone(),
            key: target.key.clone(),
            host_keys: target.host_key_lines(),
            profile: target.profile,
            rules: target.rule_specs(),
            protected_paths: target.protected_path_lines(),
            profiles: target.profile_specs(),
            write_paths: target.write_paths.to_vec(),
            created_at: target.created_at.unwrap_or(now),
            revision: target.revision,
        }
    }
}

/// The targets of `all` that the API owns (those not from the configuration
/// file).
fn api_targets(all: Vec<Target>) -> Vec<Target> {
    all.into_iter()
        .filter(|t| t.source == Source::Api)
        .collect()
}

/// The file's content for `api`: every entry in its checked, normalised
/// form, so a file that was edited by hand is written back as the store
/// writes it. `now` is the date of a target that has none.
fn stored_of(api: &[Target], now: DateTime<Utc>) -> Vec<StoredTarget> {
    api.iter().map(|t| StoredTarget::of(t, now)).collect()
}

/// The default file name of the store, beside the key file.
pub const DEFAULT_FILE_NAME: &str = "ssh_targets.json";

/// The default name when the key file itself is called [`DEFAULT_FILE_NAME`]:
/// a deployment that upgraded with such a key file must still start, and the
/// targets file is the new one of the two, so it is the one that gives way.
pub const FALLBACK_FILE_NAME: &str = "ssh_targets_store.json";

/// The store's file: the setting if there is one, else `ssh_targets.json` in
/// the directory of the agent key store (`ssh_targets_store.json` if the key
/// file is itself called `ssh_targets.json`, which an earlier release let
/// it be), else none.
pub fn store_path(targets_file: Option<&Path>, keys_file: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = targets_file {
        return Some(p.to_path_buf());
    }
    let keys = keys_file?;
    let name = if keys.file_name().is_some_and(|n| n == DEFAULT_FILE_NAME) {
        FALLBACK_FILE_NAME
    } else {
        DEFAULT_FILE_NAME
    };
    Some(
        keys.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .join(name),
    )
}

/// Read the file. A file that is not there is an empty list; any other
/// failure, or a file that is not valid, is an error: the store is never
/// treated as empty because it could not be read.
fn load(path: &Path) -> io::Result<Vec<StoredTarget>> {
    let cannot = |e: io::Error| {
        let why = if e.kind() == io::ErrorKind::InvalidData {
            e.to_string()
        } else {
            e.kind().to_string()
        };
        io::Error::new(
            e.kind(),
            format!("targets file {}: cannot read: {why}", path.display()),
        )
    };
    // Opened without blocking and checked on the open handle: a FIFO at the
    // path must not hang the store while it holds its lock.
    let mut file = match crate::keys::open_regular(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(cannot(e)),
    };
    // Nothing secret is in it, but who may write it decides where agents can
    // log in: a file other users can write is refused.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = file.metadata()?.permissions().mode() & 0o777;
        if mode & 0o022 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "targets file {}: mode {mode:03o} lets other users change it, refusing to use it. Run: chmod 600 {}",
                    path.display(),
                    path.display()
                ),
            ));
        }
    }
    let mut raw = Vec::new();
    std::io::Read::read_to_end(&mut file, &mut raw).map_err(cannot)?;
    let list: Vec<StoredTarget> = crate::api::strict_json::parse_strict(&raw)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("targets file: {e}")))?;
    if list.len() > MAX_TARGETS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "targets file: more targets than the store allows",
        ));
    }
    Ok(list)
}

/// Write the file atomically, mode 0600.
fn save(path: &Path, list: &[StoredTarget]) -> io::Result<Durability> {
    let json = serde_json::to_string_pretty(list)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    // data-inventory: ssh-targets-file
    crate::keys::write_atomic(Store::SshTargets, path, json.as_bytes())
}

// ── The store ─────────────────────────────────────────────────────────────────

/// Why a store call did not do what was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    /// The target is not acceptable: a sentence for the operator.
    Invalid(String),
    /// No target has that name.
    NotFound,
    /// A target of that name, or of that host and user, exists already.
    Exists(String),
    /// The target comes from the configuration file and the API cannot change
    /// it.
    ReadOnly,
    /// The store holds as many targets as it can.
    Full,
    /// The call named the version of the target it was based on (`base`),
    /// and the target is no longer that version: changed, or deleted and made
    /// again. Nothing was changed.
    Changed,
    /// Too many calls are already waiting on the store (it is stalled or
    /// heavily used): this one was not started, and nothing was changed.
    Busy,
    /// The store could not be read or written, or holds something that fails
    /// the checks. The message is for the log, not for a client.
    Unavailable(String),
}

/// Changes to a target: a field that is `None` is left as it is.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TargetPatch {
    pub host: Option<String>,
    pub port: Option<u16>,
    pub user: Option<String>,
    pub key: Option<String>,
    pub host_keys: Option<Vec<String>>,
    /// `Some(None)` removes the target's own profile.
    pub profile: Option<Option<Profile>>,
    /// Replaces the whole list of rules.
    pub rules: Option<Vec<RuleSpec>>,
    /// Replaces the whole list of protected path patterns.
    pub protected_paths: Option<Vec<String>>,
    /// Replaces the whole map of profiles.
    pub profiles: Option<BTreeMap<String, ProfileSpec>>,
    /// Replaces the whole list of write paths.
    pub write_paths: Option<Vec<WritePath>>,
}

impl TargetPatch {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Whether the patch can only take access away: it empties both the
    /// rules and the write paths, and changes nothing else. The target that
    /// results can run no command and write no file, whatever it was before
    /// (a target disabled by a refused rule is enabled again by a patch that
    /// drops the rule, so emptying the rules alone could give back its write
    /// paths). A shorter list that is not empty is not counted either: rules
    /// match in order and a write path's group comes from its longest entry,
    /// so removing one entry can let a looser one apply.
    pub fn only_empties_access(&self) -> bool {
        let rest = TargetPatch {
            rules: None,
            write_paths: None,
            ..self.clone()
        };
        rest.is_empty()
            && self.rules.as_ref().is_some_and(Vec::is_empty)
            && self.write_paths.as_ref().is_some_and(Vec::is_empty)
    }

    fn apply(&self, mut spec: TargetSpec) -> TargetSpec {
        if let Some(host) = &self.host {
            spec.host = host.clone();
        }
        if let Some(port) = self.port {
            spec.port = port;
        }
        if let Some(user) = &self.user {
            spec.user = user.clone();
        }
        if let Some(key) = &self.key {
            spec.key = key.clone();
        }
        if let Some(keys) = &self.host_keys {
            spec.host_keys = keys.clone();
        }
        if let Some(profile) = self.profile {
            spec.profile = profile;
        }
        if let Some(rules) = &self.rules {
            spec.rules = rules.clone();
        }
        if let Some(paths) = &self.protected_paths {
            spec.protected_paths = paths.clone();
        }
        if let Some(profiles) = &self.profiles {
            spec.profiles = profiles.clone();
        }
        if let Some(write_paths) = &self.write_paths {
            spec.write_paths = write_paths.clone();
        }
        spec
    }
}

/// The targets: those of the configuration file (fixed for the life of the
/// process) and those in the targets file.
pub struct TargetStore {
    path: Option<PathBuf>,
    /// `[crypto] ssh`.
    class: Profile,
    /// The configuration file's targets, checked when the store was made.
    seeds: Vec<Target>,
    /// Why the configuration file's targets are not usable, if they are not:
    /// reported by [`check`](Self::check), and every call fails with it.
    seed_error: Option<String>,
    /// Serialises this process's use of the file (the file lock serialises
    /// processes; two threads of one process are not excluded by it).
    local: Mutex<()>,
    /// Held by an admin change from the moment it is made until its
    /// settlement is done ([`TargetStore::mutation_order`]), so that settlements
    /// happen in the order the changes were committed.
    mutation: Mutex<()>,
    /// How many times a change reached for [`mutation`](Self::mutation) (tests:
    /// the second of two overlapping changes signals that it is waiting).
    #[cfg(test)]
    mutation_attempts: std::sync::atomic::AtomicUsize,
    /// Signalled by every such attempt, with a stored permit, so that a test
    /// that is not yet waiting does not miss it.
    #[cfg(test)]
    mutation_attempted: tokio::sync::Notify,
    /// Used when there is no file: tests, and a deployment without a data
    /// volume.
    memory: Mutex<Vec<StoredTarget>>,
    /// How many calls may be in the store or waiting on it at once (see
    /// [`blocking`]).
    gate: std::sync::Arc<tokio::sync::Semaphore>,
    /// The same, for the admin API only. Agents reach the store before their
    /// key's policy has been checked, so they must not be able to use up the
    /// places the operator needs.
    admin_gate: std::sync::Arc<tokio::sync::Semaphore>,
    /// How long a call waits for a place before it is refused as busy.
    gate_wait: std::time::Duration,
}

/// Calls on the store at once, from the agents' API and from the admin API,
/// each with its own [`MAX_CALLS`]. Each is a blocking thread that may wait on the file lock of
/// another process, and the blocking threads are shared with other stores
/// (the approvers' among them): without a bound, a stalled file would let any
/// authenticated caller fill them.
const MAX_CALLS: usize = 8;

/// How long a call waits for a place among the [`MAX_CALLS`].
const CALL_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

impl std::fmt::Debug for TargetStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TargetStore")
            .field("path", &self.path)
            .field("class", &self.class)
            .finish_non_exhaustive()
    }
}

/// Check the targets of the configuration file against each other and the
/// `ssh` class: the errors name the entry. A rule or a profile that the fixed
/// lists of this build refuse is not an error: the target is loaded disabled
/// ([`Target::from_spec_for_load`]).
pub fn check_seeds(specs: &[TargetSpec], class: Profile) -> Result<Vec<Target>, String> {
    if specs.len() > MAX_TARGETS {
        return Err(format!("ssh.targets has more than {MAX_TARGETS} entries"));
    }
    let mut seeds: Vec<Target> = Vec::with_capacity(specs.len());
    for (i, spec) in specs.iter().enumerate() {
        let label = if valid_name(&spec.name) {
            format!("ssh.targets[{i}] ({})", spec.name)
        } else {
            format!("ssh.targets[{i}]")
        };
        let target = Target::from_spec_for_load(spec, class, Source::Config, None)
            .map_err(|e| format!("{label}: {e}"))?;
        if let Some(why) = clash(&seeds, &target, None) {
            return Err(format!("{label}: {why}"));
        }
        seeds.push(target);
    }
    Ok(seeds)
}

fn lock_of(c: &Mutex<()>) -> std::sync::MutexGuard<'_, ()> {
    c.lock().unwrap_or_else(|e| e.into_inner())
}

impl TargetStore {
    /// A store in `path` (in memory alone without one) for the configuration
    /// file's `seeds`, under the class profile `class`. Seeds that fail their
    /// checks do not stop this call: [`check`](Self::check) says why, and the
    /// store refuses every use until the configuration is fixed.
    pub fn new(path: Option<PathBuf>, class: Profile, specs: &[TargetSpec]) -> Self {
        let (seeds, seed_error) = match check_seeds(specs, class) {
            Ok(seeds) => (seeds, None),
            Err(e) => (Vec::new(), Some(e)),
        };
        Self {
            path,
            class,
            seeds,
            seed_error,
            local: Mutex::new(()),
            mutation: Mutex::new(()),
            #[cfg(test)]
            mutation_attempts: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            mutation_attempted: tokio::sync::Notify::new(),
            memory: Mutex::new(Vec::new()),
            gate: std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_CALLS)),
            admin_gate: std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_CALLS)),
            gate_wait: CALL_WAIT,
        }
    }

    /// Held by the admin API across one change **and** what follows it (the
    /// removal of the approvals of the version it retired). Two changes of a
    /// target would otherwise commit in one order and settle in the other, and
    /// the later settlement would un-retire a version the earlier one
    /// retired. Used by admin changes only: no read and no agent call waits on
    /// it, and nothing is awaited under it (the caller is a blocking task).
    pub fn mutation_order(&self) -> std::sync::MutexGuard<'_, ()> {
        #[cfg(test)]
        {
            // Said before the wait, so that a test can tell that a change is
            // at the lock without guessing how long that takes.
            self.mutation_attempts
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.mutation_attempted.notify_one();
        }
        lock_of(&self.mutation)
    }

    /// Wait until `n` changes have reached for the mutation-order lock, at
    /// most `limit`; `false` if they did not (a change that never takes the
    /// lock never says so).
    #[cfg(test)]
    pub(crate) async fn wait_for_mutation_attempts(
        &self,
        n: usize,
        limit: std::time::Duration,
    ) -> bool {
        tokio::time::timeout(limit, async {
            while self
                .mutation_attempts
                .load(std::sync::atomic::Ordering::SeqCst)
                < n
            {
                self.mutation_attempted.notified().await;
            }
        })
        .await
        .is_ok()
    }

    /// The same store with its own bound on calls, for the tests.
    #[cfg(test)]
    fn with_call_limit(mut self, calls: usize, wait: std::time::Duration) -> Self {
        self.gate = std::sync::Arc::new(tokio::sync::Semaphore::new(calls));
        self.admin_gate = std::sync::Arc::new(tokio::sync::Semaphore::new(calls));
        self.gate_wait = wait;
        self
    }

    /// Hold the store as a stalled file would: every call waits until the
    /// guard is dropped. For the tests of what happens meanwhile.
    #[cfg(test)]
    pub(crate) fn stall(&self) -> std::sync::MutexGuard<'_, ()> {
        lock_of(&self.local)
    }

    /// How many agent calls hold a place now (see
    /// [`admin_calls_in`](Self::admin_calls_in)).
    #[cfg(test)]
    pub(crate) fn agent_calls_in(&self) -> usize {
        MAX_CALLS - self.gate.available_permits()
    }

    /// How many admin calls hold a place now. A call that holds one has been
    /// handed to its blocking task: nothing awaits between taking the place
    /// and starting the task ([`run_blocking`]).
    #[cfg(test)]
    pub(crate) fn admin_calls_in(&self) -> usize {
        MAX_CALLS - self.admin_gate.available_permits()
    }

    /// `[crypto] ssh`: the profile no target goes below.
    pub fn class_profile(&self) -> Profile {
        self.class
    }

    /// The file this store uses, if any.
    // Read by the tests, and by the admin UI's SSH page (#19).
    #[allow(dead_code)]
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Run `f` on the list with the file locked against other processes and
    /// threads. The list is saved afterwards when `f` returns `Ok(true)`; the
    /// [`Durability`] is that save's (`Confirmed` when nothing was saved).
    ///
    /// While the file is not there, `f` first runs on an empty list with no
    /// lock. A call that would change nothing then (an unknown target, a
    /// refused change) makes nothing, as for a read; one that would change the
    /// list runs again under the lock, on whatever the file holds by then. So
    /// the directory and the lock file are made only by a change that saves.
    fn with_list<R>(
        &self,
        f: impl FnMut(&mut Vec<StoredTarget>) -> Result<(R, bool), R>,
    ) -> io::Result<(R, Durability)> {
        self.locked(true, f)
    }

    /// [`Self::with_list`] for a call that never changes the list. When the
    /// file is not there, the list is empty and nothing is made: not the
    /// directory, not the lock file. A deployment that has no targets does
    /// not need a place it can write for the store to start, or to be asked.
    fn with_list_read<R>(
        &self,
        f: impl FnMut(&mut Vec<StoredTarget>) -> Result<(R, bool), R>,
    ) -> io::Result<R> {
        // A read saves nothing, so there is no durability to report.
        self.locked(false, f).map(|(r, _)| r)
    }

    fn locked<R>(
        &self,
        writing: bool,
        mut f: impl FnMut(&mut Vec<StoredTarget>) -> Result<(R, bool), R>,
    ) -> io::Result<(R, Durability)> {
        let _local = lock_of(&self.local);
        let Some(path) = &self.path else {
            let mut mem = self.memory.lock().unwrap_or_else(|e| e.into_inner());
            return Ok((
                match f(&mut mem) {
                    Ok((r, _)) | Err(r) => r,
                },
                Durability::Confirmed,
            ));
        };
        // The sidecar lock file: the store is replaced by a rename, so it
        // cannot be the thing that is locked.
        crate::keys::refuse_aliases(path)?;
        if matches!(
            std::fs::symlink_metadata(path),
            Err(e) if e.kind() == io::ErrorKind::NotFound
        ) {
            // Nothing to lock against: a writer makes the file only under its
            // lock, and a call that came before that saw no targets.
            match f(&mut Vec::new()) {
                Ok((r, false)) | Err(r) => return Ok((r, Durability::Confirmed)),
                Ok((r, true)) if !writing => return Ok((r, Durability::Confirmed)),
                // A change to save: done again below, under the lock.
                Ok((_, true)) => {}
            }
        }
        let lock_path = crate::keys::lock_path(path)?;
        if let Some(dir) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            // data-inventory: ssh-targets-file
            std::fs::create_dir_all(dir)?;
        }
        // data-inventory: ssh-targets-lock
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let lock_file = opts.open(&lock_path)?;
        lock_file.lock()?;
        // Released when `lock_file` is dropped, on every path out.
        let mut list = load(path)?;
        match f(&mut list) {
            Ok((r, changed)) => {
                let durability = if changed {
                    save(path, &list)?
                } else {
                    Durability::Confirmed
                };
                Ok((r, durability))
            }
            Err(r) => Ok((r, Durability::Confirmed)),
        }
    }

    /// Every target there is, checked: the configuration file's and the
    /// list's, against `class`, and against each other. A failure here is the
    /// store being unusable, not the caller's fault.
    fn resolve(&self, list: &[StoredTarget]) -> Result<Vec<Target>, StoreError> {
        self.resolve_for(list, None)
    }

    /// [`Self::resolve`], compiling the rules and protected paths of the
    /// target named `only` alone when it is given: a lookup of one target
    /// (every `POST /v1/ssh/exec`) does not compile every other target's
    /// policy under the store's lock. The other targets are still checked
    /// in full otherwise (their host keys, names and clashes), so a broken
    /// file is still found; their policy was checked when it was saved, and
    /// is checked again by every listing and change. The targets returned
    /// for the others have no rules, so only the one named may be used.
    fn resolve_for(
        &self,
        list: &[StoredTarget],
        only: Option<&str>,
    ) -> Result<Vec<Target>, StoreError> {
        if let Some(e) = &self.seed_error {
            return Err(StoreError::Unavailable(e.clone()));
        }
        // Each source is held to the limit on its own when it is read; the two
        // together may not pass it either, or the store would list more
        // targets than it lets anyone create.
        if self.seeds.len() + list.len() > MAX_TARGETS {
            return Err(StoreError::Unavailable(format!(
                "targets file: {} targets with the configured ones, more than the store allows ({MAX_TARGETS})",
                self.seeds.len() + list.len()
            )));
        }
        let mut all = self.seeds.clone();
        for stored in list {
            let bad = |why: String| {
                StoreError::Unavailable(format!(
                    "targets file: target {}: {why}",
                    name_for_event(&stored.name)
                ))
            };
            let spec = if only.is_some_and(|name| name != stored.name) {
                stored.spec_without_policy()
            } else {
                stored.spec()
            };
            let mut target =
                Target::from_spec_for_load(&spec, self.class, Source::Api, Some(stored.created_at))
                    .map_err(bad)?;
            target.revision = stored.revision;
            // A name, or a host and user, that another target has: whoever
            // edited the file by hand (or a configuration file target added
            // after the API made this one) made an ambiguity, so the store
            // refuses to guess which one is meant.
            if let Some(why) = clash(&all, &target, None) {
                return Err(bad(why));
            }
            all.push(target);
        }
        Ok(all)
    }

    fn io_error(e: io::Error) -> StoreError {
        StoreError::Unavailable(e.to_string())
    }

    /// Is the store usable? Startup fails when the configuration file's
    /// targets, or the targets file, are not valid (or the file is not
    /// readable): a target a person put there would otherwise silently not
    /// exist.
    pub fn check(&self) -> Result<(), String> {
        if let Some(e) = &self.seed_error {
            return Err(e.clone());
        }
        match self.with_list_read(|list| Err(self.resolve(list).map(|_| ()))) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(StoreError::Unavailable(m))) => Err(m),
            Ok(Err(other)) => Err(format!("{other:?}")),
            Err(e) => Err(e.to_string()),
        }
    }

    /// Every target, by name.
    pub fn list(&self) -> Result<Vec<Target>, StoreError> {
        let mut all = self
            .with_list_read(|list| Err(self.resolve(list)))
            .map_err(Self::io_error)??;
        all.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(all)
    }

    /// The target called `name`.
    pub fn get(&self, name: &str) -> Result<Target, StoreError> {
        self.with_list_read(|list| Err(self.resolve_for(list, Some(name))))
            .map_err(Self::io_error)??
            .into_iter()
            .find(|t| t.name == name)
            .ok_or(StoreError::NotFound)
    }

    /// Add a target. (The three changing calls hand their result out of the
    /// locked section boxed: a target is large, and `with_list` returns the
    /// closure's result in both its arms.) The [`Durability`] is that of the
    /// save.
    pub fn create_saved(
        &self,
        spec: &TargetSpec,
        now: DateTime<Utc>,
    ) -> Result<(Target, Durability), StoreError> {
        self.with_list(|list| {
            let all = match self.resolve(list) {
                Ok(all) => all,
                Err(e) => return Err(Err(e)),
            };
            let target = match Target::from_spec(spec, self.class, Source::Api, Some(now)) {
                Ok(t) => t,
                Err(why) => return Err(Err(StoreError::Invalid(why))),
            };
            if let Some(why) = clash(&all, &target, None) {
                return Err(Err(StoreError::Exists(why)));
            }
            if all.len() >= MAX_TARGETS {
                return Err(Err(StoreError::Full));
            }
            let mut api = api_targets(all);
            api.push(target.clone());
            *list = stored_of(&api, now);
            Ok((Ok(Box::new(target)), true))
        })
        .map_err(Self::io_error)
        .and_then(|(made, durability)| made.map(|made| (*made, durability)))
    }

    /// [`Self::create_saved`], for the tests that do not look at the
    /// durability.
    #[cfg(test)]
    pub fn create(&self, spec: &TargetSpec, now: DateTime<Utc>) -> Result<Target, StoreError> {
        self.create_saved(spec, now).map(|(target, _)| target)
    }

    /// Change the target called `name`. Returns it as it was and as it is now.
    /// The tests' shorthand: no `base` check.
    #[cfg(test)]
    pub fn update(&self, name: &str, patch: &TargetPatch) -> Result<(Target, Target), StoreError> {
        self.update_if(name, patch, None).map(|(change, _)| change)
    }

    /// [`Self::update`], only if the target is still the version `base`
    /// ([`Target::version`]), checked under the lock. `None`: no check. With
    /// the [`Durability`] of the save.
    pub fn update_if(
        &self,
        name: &str,
        patch: &TargetPatch,
        base: Option<&str>,
    ) -> Result<((Target, Target), Durability), StoreError> {
        self.with_list(|list| {
            let all = match self.resolve(list) {
                Ok(all) => all,
                Err(e) => return Err(Err(e)),
            };
            let Some(before) = all.iter().find(|t| t.name == name).cloned() else {
                return Err(Err(StoreError::NotFound));
            };
            if before.source == Source::Config {
                return Err(Err(StoreError::ReadOnly));
            }
            if base.is_some_and(|b| b != before.version()) {
                return Err(Err(StoreError::Changed));
            }
            let spec = patch.apply(before.to_spec());
            let mut after =
                match Target::from_spec(&spec, self.class, Source::Api, before.created_at) {
                    Ok(t) => t,
                    Err(why) => return Err(Err(StoreError::Invalid(why))),
                };
            // A change that sets every field to what it was is not one: the
            // version stays, as a retry of it should find it.
            after.revision = if before.changed_fields(&after).is_empty() {
                before.revision
            } else {
                before.revision.saturating_add(1)
            };
            if let Some(why) = clash(&all, &after, Some(name)) {
                return Err(Err(StoreError::Exists(why)));
            }
            let mut api = api_targets(all);
            let Some(slot) = api.iter_mut().find(|t| t.name == name) else {
                return Err(Err(StoreError::NotFound));
            };
            *slot = after.clone();
            *list = stored_of(&api, Utc::now());
            Ok((Ok(Box::new((before, after))), true))
        })
        .map_err(Self::io_error)
        .and_then(|(made, durability)| made.map(|made| (*made, durability)))
    }

    /// Remove the target called `name`; returns it.
    /// The tests' shorthand: no `base` check.
    #[cfg(test)]
    pub fn delete(&self, name: &str) -> Result<Target, StoreError> {
        self.delete_if(name, None).map(|(target, _)| target)
    }

    /// [`Self::delete`], only if the target is still the version `base`,
    /// checked under the lock. `None`: no check. With the [`Durability`] of the
    /// save.
    pub fn delete_if(
        &self,
        name: &str,
        base: Option<&str>,
    ) -> Result<(Target, Durability), StoreError> {
        self.with_list(|list| {
            let all = match self.resolve(list) {
                Ok(all) => all,
                Err(e) => return Err(Err(e)),
            };
            let Some(target) = all.iter().find(|t| t.name == name).cloned() else {
                return Err(Err(StoreError::NotFound));
            };
            if target.source == Source::Config {
                return Err(Err(StoreError::ReadOnly));
            }
            if base.is_some_and(|b| b != target.version()) {
                return Err(Err(StoreError::Changed));
            }
            let mut api = api_targets(all);
            api.retain(|t| t.name != name);
            *list = stored_of(&api, Utc::now());
            Ok((Ok(Box::new(target)), true))
        })
        .map_err(Self::io_error)
        .and_then(|(made, durability)| made.map(|made| (*made, durability)))
    }
}

impl TargetStore {
    /// Remove every entry called `name` from the targets file, without
    /// checking the others: the repair for a file that holds a target the
    /// store now refuses (a pin or a key the class profile no longer allows,
    /// after `[crypto] ssh` was raised), which stops the server from starting
    /// and the admin API from changing anything. Only for `ferrowarden
    /// ssh-targets remove`, run while the server is stopped. Returns how many
    /// entries had the name (more than one only after a hand edit), and the
    /// [`Durability`] of the save.
    pub fn remove_offline(&self, name: &str) -> Result<(usize, Durability), StoreError> {
        self.with_list(|list| {
            let before = list.len();
            list.retain(|t| t.name != name);
            let removed = before - list.len();
            if removed > 0 {
                return Ok((Ok(removed), true));
            }
            if self.seeds.iter().any(|t| t.name == name) {
                return Err(Err(StoreError::ReadOnly));
            }
            Err(Err(StoreError::NotFound))
        })
        .map_err(Self::io_error)
        .and_then(|(removed, durability)| removed.map(|removed| (removed, durability)))
    }
}

/// `ferrowarden ssh-targets check | remove NAME`: check the targets under the
/// configuration as it is now, before a restart (after raising `[crypto] ssh`,
/// say), and remove a target the API made that no longer passes. Run inside
/// the container, with the server stopped for `remove`.
pub fn run_cli(args: &[String]) -> i32 {
    let config = match crate::config::Config::load_for_healthcheck() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ferrowarden ssh-targets: cannot load the configuration: {e}");
            return 1;
        }
    };
    // `install-key` prints the public key that signs write-file tickets: it
    // reads the key file and touches no store.
    if args.first().map(String::as_str) == Some("install-key") {
        return super::install_key::run_cli(
            &config,
            &args[1..],
            &mut std::io::stdout(),
            &mut std::io::stderr(),
        );
    }
    if let Err(e) = config.check_store_paths(Some(crate::config::Store::SshTargets)) {
        eprintln!("ferrowarden ssh-targets: {e}");
        return 1;
    }
    // As the start does: a store directory (or one above it) that cannot be
    // opened would stop it, so `check` reports it before an upgrade does. It
    // is reported after the targets are checked, not instead: the targets'
    // own check does not depend on another store's directory. Not for
    // `remove`: a repair of the targets file must not wait on another store's
    // directory, and its own save says whether it is confirmed.
    let dirs = if args.first().map(String::as_str) == Some("check") {
        config.check_store_dirs_syncable().err()
    } else {
        None
    };
    // `remove` changes the file behind a server's back unless none runs: a
    // running server holds the key file's lock until it exits, so taking it
    // here refuses while one does, and keeps one from starting meanwhile.
    let _server_lock = if args.first().map(String::as_str) == Some("remove") {
        match server_stopped(config.keys_file.as_deref()) {
            Ok(lock) => Some(lock),
            Err(e) => {
                eprintln!("ferrowarden ssh-targets: {e}");
                return 1;
            }
        }
    } else {
        None
    };
    let store = TargetStore::new(
        store_path(
            config.ssh.targets_file.as_deref(),
            config.keys_file.as_deref(),
        ),
        config.crypto.ssh(),
        &config.ssh.targets,
    );
    let code = run_cli_with(args, &store, &mut std::io::stderr());
    match dirs {
        Some(e) => {
            eprintln!("ferrowarden ssh-targets: the start would refuse a store directory: {e}");
            code.max(1)
        }
        None => code,
    }
}

/// The key file's lock, which a running server holds: proof that no server
/// using this key file (and so this targets file) runs while it is held.
/// Without a key file there is no such lock to check, and `remove` is refused.
pub fn server_stopped(keys_file: Option<&Path>) -> Result<crate::keys::KeyFileLock, String> {
    let Some(keys) = keys_file else {
        return Err(
            "remove needs keys_file: a running server holds the key file's lock, which is how this command knows none runs. Without keys_file, stop Ferrowarden and remove the entry from the targets file by hand"
                .to_string(),
        );
    };
    crate::keys::lock(keys).map_err(|e| e.to_string())
}

/// [`run_cli`] with the store and the output stream given.
pub fn run_cli_with(args: &[String], store: &TargetStore, err: &mut dyn io::Write) -> i32 {
    let usage = "usage: ferrowarden ssh-targets check | remove NAME | install-key";
    let rest: Vec<&str> = args.iter().map(String::as_str).collect();
    match rest.as_slice() {
        ["check"] => match store.check() {
            Ok(()) => {
                let n = store.list().map(|l| l.len()).unwrap_or(0);
                let _ = writeln!(
                    err,
                    "The SSH targets pass their checks under the {} profile: {n} target(s).",
                    store.class_profile().name()
                );
                0
            }
            Err(e) => {
                let _ = writeln!(err, "ferrowarden ssh-targets: {e}");
                1
            }
        },
        ["remove", name] => match store.remove_offline(name) {
            Ok((_, durability)) => {
                let _ = writeln!(
                    err,
                    "Removed {}. Run ferrowarden ssh-targets check before starting the server.",
                    name_for_event(name)
                );
                if durability.is_uncertain() {
                    let _ = writeln!(
                        err,
                        "ferrowarden ssh-targets: the file is written, but its directory could not be synced: after a power failure the target may come back. Check the disk, and check the target is still gone after the restart."
                    );
                }
                0
            }
            Err(StoreError::NotFound) => {
                let _ = writeln!(
                    err,
                    "ferrowarden ssh-targets: the targets file has no target {}",
                    name_for_event(name)
                );
                1
            }
            Err(StoreError::ReadOnly) => {
                let _ = writeln!(
                    err,
                    "ferrowarden ssh-targets: {} is in the configuration file ([[ssh.targets]]): change it there",
                    name_for_event(name)
                );
                1
            }
            Err(e) => {
                let _ = writeln!(
                    err,
                    "ferrowarden ssh-targets: cannot update the store: {e:?}"
                );
                1
            }
        },
        _ => {
            let _ = writeln!(err, "{usage}");
            2
        }
    }
}

/// Run `f` on the store on a blocking thread: it reads and writes a file under
/// a file lock, which must not stall an async worker. A lost task (a panic) is
/// the store being unavailable.
///
/// At most [`MAX_CALLS`] run or wait at once. A call that cannot get a place
/// within [`CALL_WAIT`] is refused as [`StoreError::Busy`] and never started,
/// so a stalled store cannot pile up blocking threads. The place is kept by the
/// blocking thread until it is done, not by the caller: a caller that gives up
/// does not free a place the thread still uses.
pub async fn blocking<T: Send + 'static>(
    store: &std::sync::Arc<TargetStore>,
    f: impl FnOnce(&TargetStore) -> Result<T, StoreError> + Send + 'static,
) -> Result<T, StoreError> {
    run_blocking(store, &store.gate, f).await
}

/// [`blocking`] for the admin API, with places of its own that the agents'
/// calls cannot use.
pub async fn blocking_admin<T: Send + 'static>(
    store: &std::sync::Arc<TargetStore>,
    f: impl FnOnce(&TargetStore) -> Result<T, StoreError> + Send + 'static,
) -> Result<T, StoreError> {
    run_blocking(store, &store.admin_gate, f).await
}

async fn run_blocking<T: Send + 'static>(
    store: &std::sync::Arc<TargetStore>,
    gate: &std::sync::Arc<tokio::sync::Semaphore>,
    f: impl FnOnce(&TargetStore) -> Result<T, StoreError> + Send + 'static,
) -> Result<T, StoreError> {
    let place = match tokio::time::timeout(store.gate_wait, gate.clone().acquire_owned()).await {
        Ok(Ok(place)) => place,
        _ => return Err(StoreError::Busy),
    };
    let store = store.clone();
    tokio::task::spawn_blocking(move || {
        let _place = place;
        f(&store)
    })
    .await
    .unwrap_or_else(|_| {
        Err(StoreError::Unavailable(
            "the store task was lost".to_string(),
        ))
    })
}

#[cfg(test)]
mod tests;
