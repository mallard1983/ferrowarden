//! What a rendered Compose project may contain (docs/design/ssh-v0.5.0.md,
//! "Runtime access is root on its host").
//!
//! [`check`] is a pure function over the JSON that `docker compose config
//! --format json` prints. It is the security boundary of the helper: the
//! project's files are written by people and programs that must not be able
//! to get a protected value out through root. So every level has an explicit
//! allow-list, and anything the list does not name (a service key, a nested
//! key, a type or a value) refuses the call. A new Compose feature is refused
//! until somebody has looked at it.
//!
//! A refusal is one fixed code from [`reason`]. Nothing of the project, its
//! files, its values or the host goes into one, because the codes reach
//! callers that must not learn what a protected file holds.
//!
//! The file system is not read here. What the host says about a bind source
//! comes through the [`Host`] trait, so the engine is tested against a fake.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use super::Refusal;

mod mounts;
mod service;
mod shape;
mod top;

#[cfg(test)]
mod tests;

/// Services in one project. Far above any real stack, and bounds the work.
const MAX_SERVICES: usize = 200;
/// Mounts in one project, over all services.
const MAX_MOUNTS: usize = 1000;
/// How deep a value may nest. Compose output is shallow; a deeper one is
/// refused instead of recursed into.
const MAX_DEPTH: usize = 32;

/// Declares the reason codes and, for the tests, the list of all of them.
macro_rules! reasons {
    ($($name:ident = $text:literal;)*) => {
        $(pub const $name: &str = $text;)*
        #[cfg(test)]
        pub(crate) const ALL: &[&str] = &[$($text),*];
    };
}

/// The reason codes of a refusal. Short, fixed, one per rule, so an operator
/// can tell what to change.
pub(crate) mod reason {
    reasons! {
        BAD_VALUE = "bad_value";
        BAD_TOP_LEVEL = "bad_top_level";
        TOP_KEY = "top_key";
        PROJECT_NAME = "project_name";
        NO_SERVICES = "no_services";
        TOO_MANY_SERVICES = "too_many_services";
        TOO_MANY_MOUNTS = "too_many_mounts";
        TOO_DEEP = "too_deep";
        SERVICE_NAME = "service_name";
        SERVICE_KEY = "service_key";
        IMAGE_NOT_PINNED = "image_not_pinned";
        BUILD_REFUSED = "build_refused";
        PROVIDER_REFUSED = "provider_refused";
        PRIVILEGED = "privileged";
        CAPABILITIES = "capabilities";
        DEVICE = "device";
        NAMESPACE_SHARED = "namespace_shared";
        VOLUMES_FROM = "volumes_from";
        HOOKS_REFUSED = "hooks_refused";
        RUNTIME_REFUSED = "runtime_refused";
        API_SOCKET = "api_socket";
        ENV_FILE_REFUSED = "env_file_refused";
        LABEL_FILE_REFUSED = "label_file_refused";
        EXTENDS_REFUSED = "extends_refused";
        DEVELOP_REFUSED = "develop_refused";
        GROUP_ADD = "group_add";
        LINKS_REFUSED = "links_refused";
        CREDENTIAL_SPEC = "credential_spec";
        MODELS_REFUSED = "models_refused";
        PULL_POLICY = "pull_policy";
        SECURITY_OPT = "security_opt";
        SYSCTL = "sysctl";
        LOGGING_DRIVER = "logging_driver";
        LOGGING_OPTION = "logging_option";
        DEPLOY_KEY = "deploy_key";
        CONTAINER_NAME = "container_name";
        MOUNT_TYPE = "mount_type";
        MOUNT_KEY = "mount_key";
        MOUNT_SOURCE = "mount_source";
        MOUNT_PROPAGATION = "mount_propagation";
        MOUNT_COVERS_INPUT = "mount_covers_input";
        MOUNT_WRITABLE_BY_SECRET_HOLDER = "mount_writable_by_secret_holder";
        MOUNT_READABLE_BY_RUN_USER = "mount_readable_by_run_user";
        USER_IS_RUN_USER = "user_is_run_user";
        VOLUME_UNDECLARED = "volume_undeclared";
        VOLUME_KEY = "volume_key";
        VOLUME_EXTERNAL = "volume_external";
        VOLUME_NAME = "volume_name";
        VOLUME_DRIVER = "volume_driver";
        NETWORK_UNDECLARED = "network_undeclared";
        NETWORK_KEY = "network_key";
        NETWORK_NAME = "network_name";
        NETWORK_DRIVER = "network_driver";
        NETWORK_IPAM = "network_ipam";
        SECRET_UNDECLARED = "secret_undeclared";
        CONFIG_UNDECLARED = "config_undeclared";
        SECRET_KEY = "secret_key";
        SECRET_EXTERNAL = "secret_external";
        SECRET_DRIVER = "secret_driver";
        ENV_SOURCED = "env_sourced";
        FILE_NOT_REGISTERED = "file_not_registered";
        SECRET_IN_NAME = "secret_in_name";
        SECRET_IN_TOP_LEVEL = "secret_in_top_level";
    }
}

/// What the host says about one bind source. Implemented over the real file
/// system elsewhere; a fake in the tests.
pub(crate) trait Host {
    /// The facts about `source` as a bind mount that is `read_only` or not,
    /// or the host's own refusal (a source outside the bind roots, one the
    /// walk cannot finish, and the like).
    fn bind(&self, source: &str, read_only: bool) -> Result<BindFacts, Refusal>;

    /// Whether a run user of the host is, or can act as, `uid`.
    fn is_run_user(&self, uid: u32) -> bool;
}

/// Two facts the rules need about a bind source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BindFacts {
    /// The source holds a registered input, or is one.
    pub covers_input: bool,
    /// Some run user can read it, or something in it.
    pub readable_by_run_user: bool,
}

/// What the caller knows of the project besides its rendered form.
pub(crate) struct Inputs<'a> {
    pub project: &'a str,
    /// Values of the protected env files, already parsed by Compose.
    pub secrets: &'a [Zeroizing<String>],
    /// Every service counts as holding a secret: a protected compose file, or
    /// a value too short to search for.
    pub all_hold: bool,
    /// Services that hold a secret for a reason the rendered form does not
    /// show: they name a protected env file as `env_file` (Compose resolves it
    /// into `environment`), or held one when they were last brought up (a new
    /// container of a service takes over its anonymous volumes).
    pub known_holders: &'a BTreeSet<String>,
    /// The logging driver Docker gives a service that names none.
    pub default_logging: &'a str,
    /// The real names of the project's volumes that a service holding a secret
    /// has had, at any time: what it wrote may still be there.
    pub held_volumes: &'a BTreeSet<String>,
    /// Sources a secret or config may come from (registered `file` inputs);
    /// the flag says whether the file is protected.
    pub files: &'a BTreeMap<String, bool>,
}

/// One bind mount of a service, kept for the check on containers that are
/// already running.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Bind {
    pub service: String,
    pub source: String,
    pub read_only: bool,
}

/// What an accepted project turned out to be.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Verdict {
    /// Service names, sorted.
    pub services: Vec<String>,
    /// Services that hold a secret, or share a volume with one that does.
    pub holders: BTreeSet<String>,
    /// Every bind mount, in service order.
    pub binds: Vec<Bind>,
    /// File sources that secrets and configs hand to services.
    pub handed: BTreeSet<String>,
    /// The real names of the project's volumes.
    pub volumes: Vec<String>,
    /// Those that a service holding a secret mounts.
    pub held_volumes: BTreeSet<String>,
}

type Obj = Map<String, Value>;

pub(crate) fn refuse(code: &'static str) -> Refusal {
    Refusal(code)
}

/// The secret values to look for. Empty ones are left out: they occur
/// everywhere, and a value too short to search for is the caller's
/// `all_hold`.
pub(super) struct Needles<'a>(Vec<&'a str>);

impl<'a> Needles<'a> {
    fn new(secrets: &'a [Zeroizing<String>]) -> Self {
        Needles(
            secrets
                .iter()
                .map(|s| s.as_str())
                .filter(|s| !s.is_empty())
                .collect(),
        )
    }

    /// Whether any secret occurs in `text`, as it is or with Compose's `$$`
    /// (its escape for one `$`) undone. Compose prints `$` as `$$`, so a
    /// value that holds a `$` only matches after that.
    pub(super) fn in_text(&self, text: &str) -> bool {
        if self.0.iter().any(|s| text.contains(*s)) {
            return true;
        }
        if text.contains("$$") {
            let plain = text.replace("$$", "$");
            return self.0.iter().any(|s| plain.contains(*s));
        }
        false
    }

    /// Whether any secret occurs in any string, object key or scalar of the
    /// value, taken as text. A list of scalars is also searched as the words
    /// joined by a space, because Compose splits a `command` written as one
    /// string into words, and a value with a space in it is then cut in two.
    pub(super) fn in_value(&self, v: &Value) -> Result<bool, Refusal> {
        self.in_value_at(v, 0)
    }

    fn in_value_at(&self, v: &Value, depth: usize) -> Result<bool, Refusal> {
        if depth > MAX_DEPTH {
            return Err(refuse(reason::TOO_DEEP));
        }
        match v {
            Value::Null => Ok(false),
            Value::Bool(b) => Ok(self.in_text(if *b { "true" } else { "false" })),
            Value::Number(n) => Ok(self.in_text(&n.to_string())),
            Value::String(s) => Ok(self.in_text(s)),
            Value::Array(items) => {
                for item in items {
                    if self.in_value_at(item, depth + 1)? {
                        return Ok(true);
                    }
                }
                if items.len() > 1 {
                    let words: Option<Vec<String>> = items.iter().map(scalar_text).collect();
                    if let Some(words) = words {
                        if self.in_text(&words.join(" ")) {
                            return Ok(true);
                        }
                    }
                }
                Ok(false)
            }
            Value::Object(map) => {
                for (key, item) in map {
                    if self.in_text(key) || self.in_value_at(item, depth + 1)? {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
        }
    }
}

/// A string, number or boolean as text.
fn scalar_text(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// The project-wide facts the checks of one service need.
pub(super) struct Ctx<'a> {
    pub inputs: &'a Inputs<'a>,
    pub needles: Needles<'a>,
}

/// The rules for one bind mount, shared by [`check`] and [`recheck`].
fn bind_rules(holds: bool, read_only: bool, facts: BindFacts) -> Result<(), Refusal> {
    if holds {
        if !read_only {
            return Err(refuse(reason::MOUNT_WRITABLE_BY_SECRET_HOLDER));
        }
        if facts.readable_by_run_user {
            return Err(refuse(reason::MOUNT_READABLE_BY_RUN_USER));
        }
    }
    if facts.covers_input && !read_only {
        return Err(refuse(reason::MOUNT_COVERS_INPUT));
    }
    Ok(())
}

/// A service that shares a volume with one that holds a secret can read what
/// that one wrote there, so it counts as holding a secret too, and so does one
/// that shares another volume with it, and so on.
fn share_by_volume(holders: &mut BTreeSet<String>, services: &[(&String, Vec<String>)]) {
    loop {
        let reached: BTreeSet<&String> = services
            .iter()
            .filter(|(name, _)| holders.contains(*name))
            .flat_map(|(_, volumes)| volumes)
            .collect();
        let before = holders.len();
        for (name, volumes) in services {
            if volumes.iter().any(|v| reached.contains(v)) {
                holders.insert((*name).clone());
            }
        }
        if holders.len() == before {
            return;
        }
    }
}

/// Whether a service says it runs as a run user of the host. Such a user could
/// read the environment and the files of its processes in the host's `/proc`.
/// A name, or no `user` at all, is for the image to say, so it is not seen
/// here.
fn runs_as_a_run_user(service: &Value, host: &dyn Host) -> Result<bool, Refusal> {
    let Some(user) = service.get("user").and_then(Value::as_str) else {
        return Ok(false);
    };
    let id = user.split(':').next().unwrap_or_default();
    // Docker takes a whole number for an id and anything else for a name.
    let digits = id.strip_prefix(['+', '-']).unwrap_or(id);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(false);
    }
    let uid: u32 = id.parse().map_err(|_| shape::bad("user"))?;
    Ok(host.is_run_user(uid))
}

/// Decides whether root may run the project. `rendered` is the JSON of
/// `docker compose config --format json` for it.
pub(crate) fn check(
    rendered: &Value,
    inputs: &Inputs,
    host: &dyn Host,
) -> Result<Verdict, Refusal> {
    let top_level = rendered
        .as_object()
        .ok_or_else(|| refuse(reason::BAD_TOP_LEVEL))?;
    if inputs.project.is_empty() {
        return Err(refuse(reason::PROJECT_NAME));
    }
    shape::bounded(rendered, 0)?;
    let ctx = Ctx {
        inputs,
        needles: Needles::new(inputs.secrets),
    };
    let declared = top::check(top_level, &ctx)?;

    let services = top_level
        .get("services")
        .and_then(Value::as_object)
        .ok_or_else(|| refuse(reason::NO_SERVICES))?;
    if services.is_empty() {
        return Err(refuse(reason::NO_SERVICES));
    }
    if services.len() > MAX_SERVICES {
        return Err(refuse(reason::TOO_MANY_SERVICES));
    }

    let mut verdict = Verdict {
        services: Vec::new(),
        holders: BTreeSet::new(),
        binds: Vec::new(),
        handed: declared.handed.clone(),
        volumes: declared.volume_names(),
        held_volumes: BTreeSet::new(),
    };
    let mut mounts = 0usize;
    let mut volumes: Vec<(&String, Vec<String>)> = Vec::new();
    // The map is ordered by name, so the verdict lists services sorted.
    for (name, value) in services {
        let found = service::check(name, value, &ctx, &declared)?;
        mounts += found.mounts;
        if mounts > MAX_MOUNTS {
            return Err(refuse(reason::TOO_MANY_MOUNTS));
        }
        verdict.services.push(name.clone());
        if found.holds {
            verdict.holders.insert(name.clone());
        }
        let mounted: Vec<String> = found
            .volumes
            .iter()
            .filter_map(|key| declared.volumes.get(key).cloned())
            .collect();
        if mounted.iter().any(|v| inputs.held_volumes.contains(v)) {
            verdict.holders.insert(name.clone());
        }
        volumes.push((name, mounted));
        for (source, read_only) in found.binds {
            verdict.binds.push(Bind {
                service: name.clone(),
                source,
                read_only,
            });
        }
    }
    share_by_volume(&mut verdict.holders, &volumes);
    for (name, mounted) in volumes {
        if !verdict.holders.contains(name) {
            continue;
        }
        verdict.held_volumes.extend(mounted);
        if runs_as_a_run_user(&services[name], host)? {
            return Err(refuse(reason::USER_IS_RUN_USER));
        }
    }
    // The host is asked last, so every shape rule has been applied before
    // anything touches the file system.
    for bind in &verdict.binds {
        let facts = host.bind(&bind.source, bind.read_only)?;
        bind_rules(
            verdict.holders.contains(&bind.service),
            bind.read_only,
            facts,
        )?;
    }
    Ok(verdict)
}

/// Runs the bind rules again for a project that was accepted earlier, whose
/// containers may be running: the file system can have changed since, in a
/// way no new render shows. Which services hold a secret does not change
/// here; a new protected list is applied by [`check`] on the stored render.
pub(crate) fn recheck(verdict: &Verdict, host: &dyn Host) -> Result<(), Refusal> {
    for bind in &verdict.binds {
        let facts = host.bind(&bind.source, bind.read_only)?;
        bind_rules(
            verdict.holders.contains(&bind.service),
            bind.read_only,
            facts,
        )?;
    }
    Ok(())
}
