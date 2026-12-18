//! One service of a rendered project. Every key that Compose can print is
//! either on the list below, with a check of its value, or refused.

use serde_json::Value;

use super::mounts::{self, Mounted};
use super::shape::{
    bad, boolean, integer, one_of, only_keys, present, scalar_map, text, text_list, text_or_number,
};
use super::top::Declared;
use super::{reason, refuse, Ctx, Obj};
use crate::compose::Refusal;

/// The keys a service may have. A key that holds a mount, a namespace, a
/// device, a capability, a build or a host program is not here on purpose.
pub(super) const ALLOWED: &[&str] = &[
    "image",
    "command",
    "entrypoint",
    "environment",
    "networks",
    "volumes",
    "secrets",
    "configs",
    "ports",
    "expose",
    "restart",
    "healthcheck",
    "depends_on",
    "labels",
    "container_name",
    "hostname",
    "domainname",
    "user",
    "working_dir",
    "logging",
    "mem_limit",
    "mem_reservation",
    "memswap_limit",
    "cpus",
    "cpu_shares",
    "cpuset",
    "pids_limit",
    "deploy",
    "stop_grace_period",
    "stop_signal",
    "init",
    "tty",
    "stdin_open",
    "read_only",
    "tmpfs",
    "shm_size",
    "ulimits",
    "sysctls",
    "cap_drop",
    "security_opt",
    "extra_hosts",
    "dns",
    "dns_search",
    "dns_opt",
    "attach",
    "platform",
    "pull_policy",
    "profiles",
    "scale",
    "oom_score_adj",
    "network_mode",
    "mac_address",
];

/// Names that would let a service pass for Ferrowarden or its vault, lower
/// case.
const RESERVED_NAMES: &[&str] = &["ferrowarden", "vaultwarden", "openbao", "bao", "vault"];

/// What the project needs to know of a service that passed.
pub(super) struct Found {
    pub holds: bool,
    /// Bind sources and whether each is read-only.
    pub binds: Vec<(String, bool)>,
    /// The project's volumes it mounts.
    pub volumes: Vec<String>,
    pub mounts: usize,
}

/// The reason for a key that is not on the list: a specific one for the keys
/// an operator is likely to meet, the general one for the rest.
fn refused_key(key: &str) -> &'static str {
    match key {
        "build" => reason::BUILD_REFUSED,
        "provider" => reason::PROVIDER_REFUSED,
        "privileged" => reason::PRIVILEGED,
        "cap_add" => reason::CAPABILITIES,
        "devices" | "gpus" | "device_cgroup_rules" => reason::DEVICE,
        "pid" | "ipc" | "uts" | "userns_mode" | "cgroup" | "cgroup_parent" => {
            reason::NAMESPACE_SHARED
        }
        "volumes_from" => reason::VOLUMES_FROM,
        "post_start" | "pre_stop" => reason::HOOKS_REFUSED,
        "runtime" => reason::RUNTIME_REFUSED,
        "use_api_socket" => reason::API_SOCKET,
        "env_file" => reason::ENV_FILE_REFUSED,
        "label_file" => reason::LABEL_FILE_REFUSED,
        "extends" => reason::EXTENDS_REFUSED,
        "develop" => reason::DEVELOP_REFUSED,
        "group_add" => reason::GROUP_ADD,
        "links" | "external_links" => reason::LINKS_REFUSED,
        "credential_spec" => reason::CREDENTIAL_SPEC,
        "models" => reason::MODELS_REFUSED,
        _ => reason::SERVICE_KEY,
    }
}

pub(super) fn check(
    name: &str,
    v: &Value,
    ctx: &Ctx,
    declared: &Declared,
) -> Result<Found, Refusal> {
    let service_name_ok = !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if !service_name_ok {
        return Err(refuse(reason::SERVICE_NAME));
    }
    if ctx.needles.in_text(name) {
        return Err(refuse(reason::SECRET_IN_NAME));
    }
    let m = v.as_object().ok_or_else(|| refuse(reason::BAD_VALUE))?;

    // First the keys, so a key that is refused is reported as that and not
    // as a problem with a value next to it. A null value, and `privileged:
    // false`, are what Compose prints for a key that is not set.
    let set = |key: &str, value: &Value| {
        !(value.is_null() || (key == "privileged" && *value == Value::Bool(false)))
    };
    for (key, value) in m {
        if set(key, value) && !ALLOWED.contains(&key.as_str()) {
            return Err(refuse(refused_key(key)));
        }
    }

    let mut found = Found {
        holds: ctx.inputs.all_hold || ctx.inputs.known_holders.contains(name),
        binds: Vec::new(),
        volumes: Vec::new(),
        mounts: 0,
    };
    for (key, value) in m {
        if !set(key, value) {
            continue;
        }
        value_ok(key, value, ctx, declared, &mut found)?;
    }
    if present(m, "image").is_none() {
        return Err(refuse(reason::IMAGE_NOT_PINNED));
    }
    if present(m, "logging").is_none() && !local_driver(ctx.inputs.default_logging) {
        return Err(refuse(reason::LOGGING_DRIVER));
    }
    // What a person reads off `docker ps` and the like.
    if let Some(ports) = present(m, "ports") {
        if ctx.needles.in_value(ports)? {
            return Err(refuse(reason::SECRET_IN_NAME));
        }
    }
    // The values are searched whole, because a secret handed over by value
    // can sit in any of them.
    if !found.holds {
        found.holds = ctx.needles.in_value(v)?;
    }
    Ok(found)
}

/// `name[:tag]@sha256:<64 lower-case hex>`, with nothing left to interpolate.
fn pinned(image: &str) -> bool {
    let Some((name, digest)) = image.split_once('@') else {
        return false;
    };
    let Some(hex) = digest.strip_prefix("sha256:") else {
        return false;
    };
    hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) && name_ok(name)
}

/// The part of an image reference before the digest. A registry may be an
/// IPv6 address in brackets.
fn name_ok(name: &str) -> bool {
    let (start_ok, rest) = match name.strip_prefix('[').and_then(|n| n.split_once(']')) {
        Some((address, rest)) => (
            address.parse::<std::net::Ipv6Addr>().is_ok()
                && rest.starts_with([':', '/'])
                && rest.contains('/'),
            rest,
        ),
        None => (name.starts_with(|c: char| c.is_ascii_alphanumeric()), name),
    };
    start_ok
        && !rest.ends_with([':', '/'])
        && rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b':'))
}

fn value_ok(
    key: &str,
    v: &Value,
    ctx: &Ctx,
    declared: &Declared,
    found: &mut Found,
) -> Result<(), Refusal> {
    match key {
        "image" => {
            let image = text(v, key)?;
            if !pinned(image) {
                return Err(refuse(reason::IMAGE_NOT_PINNED));
            }
            if ctx.needles.in_text(image) {
                return Err(refuse(reason::SECRET_IN_NAME));
            }
        }
        "command" | "entrypoint" => match v {
            Value::String(_) => {}
            _ => {
                text_list(v, key)?;
            }
        },
        "environment" => {
            scalar_map(v, key)?;
        }
        "labels" => labels(v, ctx)?,
        "networks" => networks(v, ctx, declared)?,
        "volumes" => {
            let items = v.as_array().ok_or_else(|| bad(key))?;
            found.mounts += items.len();
            if found.mounts > super::MAX_MOUNTS {
                return Err(refuse(reason::TOO_MANY_MOUNTS));
            }
            for item in items {
                match mounts::check(item, declared)? {
                    Mounted::Bind { source, read_only } => found.binds.push((source, read_only)),
                    Mounted::Volume(name) => found.volumes.push(name),
                    Mounted::Other => {}
                }
            }
        }
        "secrets" | "configs" => {
            let configs = key == "configs";
            let known = if configs {
                &declared.configs
            } else {
                &declared.secrets
            };
            let undeclared = if configs {
                reason::CONFIG_UNDECLARED
            } else {
                reason::SECRET_UNDECLARED
            };
            for item in v.as_array().ok_or_else(|| bad(key))? {
                let m = item.as_object().ok_or_else(|| bad(key))?;
                only_keys(m, &["source", "target", "uid", "gid", "mode"], bad(key).0)?;
                let source = present(m, "source").ok_or_else(|| bad(key))?;
                let protected = known
                    .get(text(source, key)?)
                    .ok_or_else(|| refuse(undeclared))?;
                if *protected {
                    found.holds = true;
                }
                if let Some(t) = present(m, "target") {
                    text(t, key)?;
                }
                for field in ["uid", "gid", "mode"] {
                    if let Some(x) = present(m, field) {
                        text_or_number(x, key)?;
                    }
                }
            }
        }
        "ports" => ports(v)?,
        "expose" => {
            for item in v.as_array().ok_or_else(|| bad(key))? {
                text_or_number(item, key)?;
            }
        }
        "restart" => {
            let r = text(v, key)?;
            let count_ok = r
                .strip_prefix("on-failure:")
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
            if !(matches!(r, "no" | "always" | "unless-stopped" | "on-failure") || count_ok) {
                return Err(bad(key));
            }
        }
        "healthcheck" => healthcheck(v)?,
        "depends_on" => depends_on(v)?,
        "container_name" => {
            let n = text(v, key)?;
            let valid = n.starts_with(|c: char| c.is_ascii_alphanumeric())
                && n.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
            if !valid {
                return Err(bad(key));
            }
            let lower = n.to_ascii_lowercase();
            if RESERVED_NAMES.iter().any(|r| lower.contains(r)) {
                return Err(refuse(reason::CONTAINER_NAME));
            }
            if ctx.needles.in_text(n) {
                return Err(refuse(reason::SECRET_IN_NAME));
            }
        }
        "hostname" | "domainname" => {
            if ctx.needles.in_text(text(v, key)?) {
                return Err(refuse(reason::SECRET_IN_NAME));
            }
        }
        "user" | "working_dir" | "cpuset" | "stop_grace_period" | "stop_signal" | "platform"
        | "mac_address" => {
            text(v, key)?;
        }
        "logging" => logging(v, ctx)?,
        "mem_limit" | "mem_reservation" | "memswap_limit" | "cpus" | "shm_size" => {
            text_or_number(v, key)?
        }
        "cpu_shares" | "pids_limit" | "scale" => {
            integer(v, key)?;
        }
        // A negative score makes the container less likely to be killed than
        // the host's own processes (Docker lets the daemon set it).
        "oom_score_adj" => {
            if !(0..=1000).contains(&integer(v, key)?) {
                return Err(bad(key));
            }
        }
        "deploy" => deploy(v, ctx)?,
        "init" | "tty" | "stdin_open" | "read_only" | "attach" => {
            boolean(v, key)?;
        }
        "tmpfs" => match v {
            Value::String(_) => {}
            _ => {
                text_list(v, key)?;
            }
        },
        "ulimits" => ulimits(v)?,
        "sysctls" => {
            let m = scalar_map(v, key)?;
            if !m.keys().all(|k| k.starts_with("net.")) {
                return Err(refuse(reason::SYSCTL));
            }
        }
        "cap_drop" | "extra_hosts" | "dns" | "dns_search" | "dns_opt" | "profiles" => {
            text_list(v, key)?;
        }
        "security_opt" => {
            let items = text_list(v, key)?;
            if !items
                .iter()
                .all(|o| matches!(*o, "no-new-privileges:true" | "no-new-privileges"))
            {
                return Err(refuse(reason::SECURITY_OPT));
            }
        }
        "pull_policy" => {
            let p = text(v, key)?;
            if !matches!(p, "always" | "missing" | "if_not_present" | "never") {
                return Err(refuse(reason::PULL_POLICY));
            }
        }
        "network_mode" => {
            let mode = text(v, key)?;
            match mode {
                "none" | "bridge" => {}
                "host" => return Err(refuse(reason::NAMESPACE_SHARED)),
                m if m.starts_with("service:") || m.starts_with("container:") => {
                    return Err(refuse(reason::NAMESPACE_SHARED))
                }
                _ => return Err(bad(key)),
            }
        }
        // Everything in ALLOWED has an arm above. A key that is added to the
        // list and not here is refused, not accepted unchecked.
        _ => return Err(refuse(reason::SERVICE_KEY)),
    }
    Ok(())
}

/// Label keys show up in `docker inspect` and the like, so a secret in one is
/// refused. A value is only searched, with the rest of the service.
fn labels(v: &Value, ctx: &Ctx) -> Result<(), Refusal> {
    let m = scalar_map(v, "labels")?;
    if m.keys().any(|k| ctx.needles.in_text(k)) {
        return Err(refuse(reason::SECRET_IN_NAME));
    }
    Ok(())
}

fn networks(v: &Value, ctx: &Ctx, declared: &Declared) -> Result<(), Refusal> {
    let key = "networks";
    for (name, body) in v.as_object().ok_or_else(|| bad(key))? {
        if !declared.networks.contains(name) {
            return Err(refuse(reason::NETWORK_UNDECLARED));
        }
        let Some(m) = body.as_object() else {
            if body.is_null() {
                continue;
            }
            return Err(bad(key));
        };
        only_keys(
            m,
            &[
                "aliases",
                "ipv4_address",
                "ipv6_address",
                "priority",
                "link_local_ips",
                "mac_address",
            ],
            reason::NETWORK_KEY,
        )?;
        if let Some(a) = present(m, "aliases") {
            // An alias is a name other containers resolve.
            if text_list(a, key)?.iter().any(|x| ctx.needles.in_text(x)) {
                return Err(refuse(reason::SECRET_IN_NAME));
            }
        }
        if let Some(a) = present(m, "link_local_ips") {
            text_list(a, key)?;
        }
        for field in ["ipv4_address", "ipv6_address", "mac_address"] {
            if let Some(x) = present(m, field) {
                text(x, key)?;
            }
        }
        if let Some(p) = present(m, "priority") {
            integer(p, key)?;
        }
    }
    Ok(())
}

fn ports(v: &Value) -> Result<(), Refusal> {
    let key = "ports";
    for item in v.as_array().ok_or_else(|| bad(key))? {
        let m = item.as_object().ok_or_else(|| bad(key))?;
        only_keys(
            m,
            &[
                "mode",
                "target",
                "published",
                "protocol",
                "host_ip",
                "name",
                "app_protocol",
            ],
            reason::BAD_VALUE,
        )?;
        let target = present(m, "target").ok_or_else(|| bad(key))?;
        if !integer(target, key).is_ok_and(|t| (1..=65535).contains(&t)) {
            return Err(bad(key));
        }
        if let Some(p) = present(m, "published") {
            // A number, or a range as `8000-8010`.
            let digits = match p {
                Value::String(s) => s.clone(),
                Value::Number(n) => n.to_string(),
                _ => return Err(bad(key)),
            };
            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit() || b == b'-') {
                return Err(bad(key));
            }
        }
        if let Some(p) = present(m, "protocol") {
            one_of(p, &["tcp", "udp", "sctp"], key)?;
        }
        if let Some(p) = present(m, "mode") {
            one_of(p, &["ingress", "host"], key)?;
        }
        if let Some(ip) = present(m, "host_ip") {
            let ip = text(ip, key)?;
            if ip.is_empty()
                || !ip
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() || matches!(b, b'.' | b':' | b'[' | b']'))
            {
                return Err(bad(key));
            }
        }
        for field in ["name", "app_protocol"] {
            if let Some(x) = present(m, field) {
                text(x, key)?;
            }
        }
    }
    Ok(())
}

fn healthcheck(v: &Value) -> Result<(), Refusal> {
    let key = "healthcheck";
    let m = v.as_object().ok_or_else(|| bad(key))?;
    only_keys(
        m,
        &[
            "test",
            "interval",
            "timeout",
            "retries",
            "start_period",
            "start_interval",
            "disable",
        ],
        reason::BAD_VALUE,
    )?;
    if let Some(t) = present(m, "test") {
        match t {
            Value::String(_) => {}
            _ => {
                text_list(t, key)?;
            }
        }
    }
    for field in ["interval", "timeout", "start_period", "start_interval"] {
        if let Some(x) = present(m, field) {
            text(x, key)?;
        }
    }
    if let Some(r) = present(m, "retries") {
        integer(r, key)?;
    }
    if let Some(d) = present(m, "disable") {
        boolean(d, key)?;
    }
    Ok(())
}

fn depends_on(v: &Value) -> Result<(), Refusal> {
    let key = "depends_on";
    for body in v.as_object().ok_or_else(|| bad(key))?.values() {
        let Some(m) = body.as_object() else {
            if body.is_null() {
                continue;
            }
            return Err(bad(key));
        };
        only_keys(m, &["condition", "restart", "required"], reason::BAD_VALUE)?;
        if let Some(c) = present(m, "condition") {
            one_of(
                c,
                &[
                    "service_started",
                    "service_healthy",
                    "service_completed_successfully",
                ],
                key,
            )?;
        }
        for field in ["restart", "required"] {
            if let Some(x) = present(m, field) {
                boolean(x, key)?;
            }
        }
    }
    Ok(())
}

/// The drivers that keep the output on the host, where only root reads it.
fn local_driver(name: &str) -> bool {
    matches!(name, "json-file" | "local" | "none")
}

fn logging(v: &Value, ctx: &Ctx) -> Result<(), Refusal> {
    let key = "logging";
    let m = v.as_object().ok_or_else(|| bad(key))?;
    only_keys(m, &["driver", "options"], reason::BAD_VALUE)?;
    match present(m, "driver") {
        None if local_driver(ctx.inputs.default_logging) => {}
        Some(Value::String(d)) if local_driver(d) => {}
        _ => return Err(refuse(reason::LOGGING_DRIVER)),
    }
    if let Some(options) = present(m, "options") {
        let o = scalar_map(options, key)?;
        let allowed = [
            "max-size",
            "max-file",
            "compress",
            "labels",
            "labels-regex",
            "env",
            "env-regex",
            "tag",
            "mode",
            "max-buffer-size",
        ];
        if !o.keys().all(|k| allowed.contains(&k.as_str())) {
            return Err(refuse(reason::LOGGING_OPTION));
        }
    }
    Ok(())
}

fn ulimits(v: &Value) -> Result<(), Refusal> {
    let key = "ulimits";
    for limit in v.as_object().ok_or_else(|| bad(key))?.values() {
        match limit {
            Value::Number(_) => {
                integer(limit, key)?;
            }
            Value::Object(m) => {
                only_keys(m, &["soft", "hard"], reason::BAD_VALUE)?;
                for field in ["soft", "hard"] {
                    if let Some(x) = present(m, field) {
                        integer(x, key)?;
                    }
                }
            }
            _ => return Err(bad(key)),
        }
    }
    Ok(())
}

fn deploy(v: &Value, ctx: &Ctx) -> Result<(), Refusal> {
    let key = "deploy";
    let m = v.as_object().ok_or_else(|| bad(key))?;
    for k in m.keys() {
        if !matches!(
            k.as_str(),
            "replicas"
                | "mode"
                | "resources"
                | "restart_policy"
                | "update_config"
                | "rollback_config"
                | "labels"
                | "placement"
        ) {
            return Err(refuse(reason::DEPLOY_KEY));
        }
    }
    if let Some(r) = present(m, "replicas") {
        integer(r, key)?;
    }
    if let Some(mode) = present(m, "mode") {
        one_of(
            mode,
            &["replicated", "global", "replicated-job", "global-job"],
            key,
        )?;
    }
    if let Some(l) = present(m, "labels") {
        labels(l, ctx)?;
    }
    // Compose prints an empty `placement`. A constraint or a preference
    // means nothing without Swarm, and is not allowed to.
    if let Some(p) = present(m, "placement") {
        if !p.as_object().is_some_and(|o| o.is_empty()) {
            return Err(refuse(reason::DEPLOY_KEY));
        }
    }
    if let Some(r) = present(m, "resources") {
        let res = r.as_object().ok_or_else(|| bad(key))?;
        for k in res.keys() {
            match k.as_str() {
                "limits" | "reservations" => {}
                "devices" | "generic_resources" => return Err(refuse(reason::DEVICE)),
                _ => return Err(refuse(reason::DEPLOY_KEY)),
            }
        }
        for which in ["limits", "reservations"] {
            if let Some(l) = present(res, which) {
                let lm = l.as_object().ok_or_else(|| bad(key))?;
                for k in lm.keys() {
                    match k.as_str() {
                        "cpus" | "memory" | "pids" => {}
                        "devices" | "generic_resources" => return Err(refuse(reason::DEVICE)),
                        _ => return Err(refuse(reason::DEPLOY_KEY)),
                    }
                }
                for field in ["cpus", "memory", "pids"] {
                    if let Some(x) = present(lm, field) {
                        text_or_number(x, key)?;
                    }
                }
            }
        }
    }
    if let Some(r) = present(m, "restart_policy") {
        let rm = obj_keys(
            r,
            &["condition", "delay", "max_attempts", "window"],
            reason::DEPLOY_KEY,
        )?;
        if let Some(c) = present(rm, "condition") {
            one_of(c, &["none", "on-failure", "any"], key)?;
        }
        for field in ["delay", "window"] {
            if let Some(x) = present(rm, field) {
                text(x, key)?;
            }
        }
        if let Some(x) = present(rm, "max_attempts") {
            integer(x, key)?;
        }
    }
    for which in ["update_config", "rollback_config"] {
        if let Some(u) = present(m, which) {
            let um = obj_keys(
                u,
                &[
                    "parallelism",
                    "delay",
                    "failure_action",
                    "monitor",
                    "max_failure_ratio",
                    "order",
                ],
                reason::DEPLOY_KEY,
            )?;
            if let Some(x) = present(um, "parallelism") {
                integer(x, key)?;
            }
            for field in ["delay", "failure_action", "monitor", "order"] {
                if let Some(x) = present(um, field) {
                    text(x, key)?;
                }
            }
            if let Some(x) = present(um, "max_failure_ratio") {
                text_or_number(x, key)?;
            }
        }
    }
    Ok(())
}

/// The value as an object whose keys are all in `allowed`.
fn obj_keys<'a>(v: &'a Value, allowed: &[&str], code: &'static str) -> Result<&'a Obj, Refusal> {
    let m = v.as_object().ok_or_else(|| refuse(reason::BAD_VALUE))?;
    only_keys(m, allowed, code)?;
    Ok(m)
}
