//! The small checks of the shape of a value, shared by the rest of the policy.
//! Each takes the key it is checking, so a wrong shape reports which key to
//! fix without saying anything of the value.

use serde_json::Value;

use super::{reason, refuse, Obj, MAX_DEPTH};
use crate::compose::Refusal;

/// The reason code for a value of the wrong shape under a service key.
/// A key that is not here gets the general code.
pub(super) const BAD: &[(&str, &str)] = &[
    ("image", "image_not_pinned"),
    ("command", "bad_command"),
    ("entrypoint", "bad_entrypoint"),
    ("environment", "bad_environment"),
    ("networks", "bad_networks"),
    ("volumes", "bad_volumes"),
    ("secrets", "bad_secrets"),
    ("configs", "bad_configs"),
    ("ports", "bad_ports"),
    ("expose", "bad_expose"),
    ("restart", "bad_restart"),
    ("healthcheck", "bad_healthcheck"),
    ("depends_on", "bad_depends_on"),
    ("labels", "bad_labels"),
    ("container_name", "bad_container_name"),
    ("hostname", "bad_hostname"),
    ("domainname", "bad_domainname"),
    ("user", "bad_user"),
    ("working_dir", "bad_working_dir"),
    ("logging", "bad_logging"),
    ("mem_limit", "bad_mem_limit"),
    ("mem_reservation", "bad_mem_reservation"),
    ("memswap_limit", "bad_memswap_limit"),
    ("cpus", "bad_cpus"),
    ("cpu_shares", "bad_cpu_shares"),
    ("cpuset", "bad_cpuset"),
    ("pids_limit", "bad_pids_limit"),
    ("deploy", "bad_deploy"),
    ("stop_grace_period", "bad_stop_grace_period"),
    ("stop_signal", "bad_stop_signal"),
    ("init", "bad_init"),
    ("tty", "bad_tty"),
    ("stdin_open", "bad_stdin_open"),
    ("read_only", "bad_read_only"),
    ("tmpfs", "bad_tmpfs"),
    ("shm_size", "bad_shm_size"),
    ("ulimits", "bad_ulimits"),
    ("sysctls", "bad_sysctls"),
    ("cap_drop", "bad_cap_drop"),
    ("security_opt", "security_opt"),
    ("extra_hosts", "bad_extra_hosts"),
    ("dns", "bad_dns"),
    ("dns_search", "bad_dns_search"),
    ("dns_opt", "bad_dns_opt"),
    ("attach", "bad_attach"),
    ("platform", "bad_platform"),
    ("pull_policy", "pull_policy"),
    ("profiles", "bad_profiles"),
    ("scale", "bad_scale"),
    ("oom_score_adj", "bad_oom_score_adj"),
    ("network_mode", "bad_network_mode"),
    ("mac_address", "bad_mac_address"),
];

pub(super) fn bad(key: &str) -> Refusal {
    for (k, code) in BAD {
        if *k == key {
            return Refusal(code);
        }
    }
    refuse(reason::BAD_VALUE)
}

/// The value as an object. Null counts as an empty one, which is how
/// Compose prints a declaration with nothing in it (`volumes: {v: null}`).
pub(super) fn object<'a>(v: &'a Value, key: &str) -> Result<Option<&'a Obj>, Refusal> {
    match v {
        Value::Null => Ok(None),
        Value::Object(m) => Ok(Some(m)),
        _ => Err(bad(key)),
    }
}

pub(super) fn text<'a>(v: &'a Value, key: &str) -> Result<&'a str, Refusal> {
    v.as_str().ok_or_else(|| bad(key))
}

/// A string, or a number (Compose prints sizes as strings and counts as
/// numbers, and the same key can be either).
pub(super) fn text_or_number(v: &Value, key: &str) -> Result<(), Refusal> {
    match v {
        Value::String(_) | Value::Number(_) => Ok(()),
        _ => Err(bad(key)),
    }
}

pub(super) fn boolean(v: &Value, key: &str) -> Result<bool, Refusal> {
    v.as_bool().ok_or_else(|| bad(key))
}

/// A whole number, not a float: `5` and not `5.5`.
pub(super) fn integer(v: &Value, key: &str) -> Result<i64, Refusal> {
    v.as_i64().ok_or_else(|| bad(key))
}

pub(super) fn text_list<'a>(v: &'a Value, key: &str) -> Result<Vec<&'a str>, Refusal> {
    let items = v.as_array().ok_or_else(|| bad(key))?;
    items.iter().map(|i| text(i, key)).collect()
}

/// An object of scalars: environment, labels, logging options, sysctls.
/// A null value is how Compose prints a variable with no value.
pub(super) fn scalar_map<'a>(v: &'a Value, key: &str) -> Result<&'a Obj, Refusal> {
    let m = v.as_object().ok_or_else(|| bad(key))?;
    for item in m.values() {
        match item {
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
            _ => return Err(bad(key)),
        }
    }
    Ok(m)
}

/// Every key of the object is in `allowed`; otherwise `code`.
pub(super) fn only_keys(m: &Obj, allowed: &[&str], code: &'static str) -> Result<(), Refusal> {
    if m.keys().all(|k| allowed.contains(&k.as_str())) {
        Ok(())
    } else {
        Err(refuse(code))
    }
}

/// A key whose value is null is as good as absent.
pub(super) fn present<'a>(m: &'a Obj, key: &str) -> Option<&'a Value> {
    m.get(key).filter(|v| !v.is_null())
}

/// `v` is one of the strings in `allowed`.
pub(super) fn one_of(v: &Value, allowed: &[&str], key: &str) -> Result<(), Refusal> {
    let s = text(v, key)?;
    if allowed.contains(&s) {
        Ok(())
    } else {
        Err(bad(key))
    }
}

/// How deep `v` nests, with an early stop: used to bound a value that is
/// only walked by the secret search.
pub(super) fn bounded(v: &Value, depth: usize) -> Result<(), Refusal> {
    if depth > MAX_DEPTH {
        return Err(refuse(reason::TOO_DEEP));
    }
    match v {
        Value::Array(items) => items.iter().try_for_each(|i| bounded(i, depth + 1)),
        Value::Object(m) => m.values().try_for_each(|i| bounded(i, depth + 1)),
        _ => Ok(()),
    }
}
