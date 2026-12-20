//! The top level of a rendered project: its name and the volumes, networks,
//! secrets and configs it declares. The services are checked against what is
//! declared here.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::shape::{boolean, object, only_keys, present, scalar_map, text};
use super::{reason, refuse, Ctx, Obj};
use crate::compose::Refusal;

/// What the project declares, as the services may use it.
pub(super) struct Declared {
    /// Volume key to the real name.
    pub volumes: BTreeMap<String, String>,
    pub networks: BTreeSet<String>,
    /// Secret key to whether using it makes a service hold a secret.
    pub secrets: BTreeMap<String, bool>,
    /// The same for configs.
    pub configs: BTreeMap<String, bool>,
    /// Every registered file that a secret or config hands over.
    pub handed: BTreeSet<String>,
}

impl Declared {
    pub(super) fn volume_names(&self) -> Vec<String> {
        let names: BTreeSet<&String> = self.volumes.values().collect();
        names.into_iter().cloned().collect()
    }
}

/// Checks everything outside `services` and returns what it declares.
pub(super) fn check(top: &Obj, ctx: &Ctx) -> Result<Declared, Refusal> {
    let mut declared = Declared {
        volumes: BTreeMap::new(),
        networks: BTreeSet::new(),
        secrets: BTreeMap::new(),
        configs: BTreeMap::new(),
        handed: BTreeSet::new(),
    };
    if top.get("name").and_then(Value::as_str) != Some(ctx.inputs.project) {
        return Err(refuse(reason::PROJECT_NAME));
    }
    for (key, value) in top {
        match key.as_str() {
            "name" | "services" => {}
            "volumes" => volumes(value, ctx, &mut declared)?,
            "networks" => networks(value, ctx, &mut declared)?,
            "secrets" => sources(value, false, ctx, &mut declared)?,
            "configs" => sources(value, true, ctx, &mut declared)?,
            // Compose allows these for the user's own use. They are not read,
            // but a secret in one is a secret in a file that other programs
            // may read, so it is refused.
            k if k.starts_with("x-") => {
                if ctx.needles.in_text(k) || ctx.needles.in_value(value)? {
                    return Err(refuse(reason::SECRET_IN_TOP_LEVEL));
                }
            }
            _ => return Err(refuse(reason::TOP_KEY)),
        }
    }
    Ok(declared)
}

/// A secret in the name of anything declared here shows up in `docker ps`,
/// `docker volume ls` and the like, which other programs read.
fn name_clean(ctx: &Ctx, key: &str) -> Result<(), Refusal> {
    if ctx.needles.in_text(key) {
        Err(refuse(reason::SECRET_IN_NAME))
    } else {
        Ok(())
    }
}

fn volumes(value: &Value, ctx: &Ctx, declared: &mut Declared) -> Result<(), Refusal> {
    let Some(map) = object(value, "volumes").map_err(|_| refuse(reason::BAD_TOP_LEVEL))? else {
        return Ok(());
    };
    for (key, v) in map {
        name_clean(ctx, key)?;
        let real = format!("{}_{}", ctx.inputs.project, key);
        let body = object(v, "volumes").map_err(|_| refuse(reason::VOLUME_KEY))?;
        if let Some(m) = body {
            only_keys(
                m,
                &["name", "driver", "driver_opts", "external", "labels"],
                reason::VOLUME_KEY,
            )?;
            // Without an explicit name Compose names a volume after its
            // project and key, and a project name cannot hold `_`, so no
            // project can name another project's volume. Any other name
            // could.
            if present(m, "name").and_then(Value::as_str) != Some(real.as_str()) {
                return Err(refuse(reason::VOLUME_NAME));
            }
            match present(m, "external") {
                None | Some(Value::Bool(false)) => {}
                Some(_) => return Err(refuse(reason::VOLUME_EXTERNAL)),
            }
            match present(m, "driver") {
                None => {}
                Some(Value::String(d)) if d == "local" => {}
                Some(_) => return Err(refuse(reason::VOLUME_DRIVER)),
            }
            // Driver options can bind a host path (`type: none`, `o: bind`).
            if present(m, "driver_opts").is_some() {
                return Err(refuse(reason::VOLUME_DRIVER));
            }
            if let Some(labels) = present(m, "labels") {
                scalar_map(labels, "labels").map_err(|_| refuse(reason::VOLUME_KEY))?;
            }
        }
        if ctx.needles.in_value(v)? {
            return Err(refuse(reason::SECRET_IN_TOP_LEVEL));
        }
        declared.volumes.insert(key.clone(), real);
    }
    Ok(())
}

fn networks(value: &Value, ctx: &Ctx, declared: &mut Declared) -> Result<(), Refusal> {
    let Some(map) = object(value, "networks").map_err(|_| refuse(reason::BAD_TOP_LEVEL))? else {
        return Ok(());
    };
    for (key, v) in map {
        name_clean(ctx, key)?;
        let body = object(v, "networks").map_err(|_| refuse(reason::NETWORK_KEY))?;
        if let Some(m) = body {
            only_keys(
                m,
                &[
                    "name",
                    "driver",
                    "external",
                    "internal",
                    "attachable",
                    "enable_ipv4",
                    "enable_ipv6",
                    "ipam",
                    "labels",
                    "driver_opts",
                ],
                reason::NETWORK_KEY,
            )?;
            if present(m, "driver_opts").is_some() {
                return Err(refuse(reason::NETWORK_DRIVER));
            }
            match present(m, "driver") {
                None => {}
                Some(Value::String(d)) if d == "bridge" => {}
                Some(_) => return Err(refuse(reason::NETWORK_DRIVER)),
            }
            if let Some(name) = present(m, "name") {
                let name = text(name, "networks").map_err(|_| refuse(reason::NETWORK_NAME))?;
                // Docker reads a network called `host` as the host's network
                // namespace, and `container:<id>` as another container's, for
                // any container that is attached to it: the same sharing the
                // service keys are refused for.
                // It finds a network by its id, or the start of one, as well as
                // by its name, and which network an id is cannot be seen here:
                // it can be the host's.
                let id = name.len() >= 12 && name.bytes().all(|b| b.is_ascii_hexdigit());
                if name.is_empty() || name == "host" || name.contains(':') || id {
                    return Err(refuse(reason::NETWORK_NAME));
                }
                name_clean(ctx, name)?;
            }
            for flag in [
                "external",
                "internal",
                "attachable",
                "enable_ipv4",
                "enable_ipv6",
            ] {
                if let Some(f) = present(m, flag) {
                    boolean(f, "networks").map_err(|_| refuse(reason::NETWORK_KEY))?;
                }
            }
            if let Some(labels) = present(m, "labels") {
                scalar_map(labels, "labels").map_err(|_| refuse(reason::NETWORK_KEY))?;
            }
            if let Some(ipam) = present(m, "ipam") {
                ipam_ok(ipam)?;
            }
        }
        if ctx.needles.in_value(v)? {
            return Err(refuse(reason::SECRET_IN_TOP_LEVEL));
        }
        declared.networks.insert(key.clone());
    }
    Ok(())
}

/// `ipam` as Compose prints it: `{}` when nothing is set.
fn ipam_ok(ipam: &Value) -> Result<(), Refusal> {
    let bad = || refuse(reason::NETWORK_IPAM);
    let m = ipam.as_object().ok_or_else(bad)?;
    only_keys(m, &["driver", "config"], reason::NETWORK_IPAM)?;
    match present(m, "driver") {
        None => {}
        Some(Value::String(d)) if d == "default" => {}
        Some(_) => return Err(bad()),
    }
    if let Some(config) = present(m, "config") {
        for entry in config.as_array().ok_or_else(bad)? {
            let e = entry.as_object().ok_or_else(bad)?;
            only_keys(
                e,
                &["subnet", "gateway", "ip_range", "aux_addresses"],
                reason::NETWORK_IPAM,
            )?;
            for field in ["subnet", "gateway", "ip_range"] {
                if let Some(v) = present(e, field) {
                    text(v, field).map_err(|_| bad())?;
                }
            }
            if let Some(aux) = present(e, "aux_addresses") {
                let a = aux.as_object().ok_or_else(bad)?;
                if !a.values().all(Value::is_string) {
                    return Err(bad());
                }
            }
        }
    }
    Ok(())
}

/// Top-level `secrets` (`configs` false) or `configs` (`configs` true).
fn sources(
    value: &Value,
    configs: bool,
    ctx: &Ctx,
    declared: &mut Declared,
) -> Result<(), Refusal> {
    let which = if configs { "configs" } else { "secrets" };
    let Some(map) = object(value, which).map_err(|_| refuse(reason::BAD_TOP_LEVEL))? else {
        return Ok(());
    };
    for (key, v) in map {
        name_clean(ctx, key)?;
        let m = v.as_object().ok_or_else(|| refuse(reason::SECRET_KEY))?;
        only_keys(
            m,
            &[
                "name",
                "file",
                "content",
                "environment",
                "external",
                "driver",
                "driver_opts",
                "template_driver",
            ],
            reason::SECRET_KEY,
        )?;
        // A secret or config that comes from an environment variable would
        // carry a value the helper cannot trace to a file.
        if present(m, "environment").is_some() {
            return Err(refuse(reason::ENV_SOURCED));
        }
        match present(m, "external") {
            None | Some(Value::Bool(false)) => {}
            Some(_) => return Err(refuse(reason::SECRET_EXTERNAL)),
        }
        for field in ["driver", "driver_opts", "template_driver"] {
            if present(m, field).is_some() {
                return Err(refuse(reason::SECRET_DRIVER));
            }
        }
        if let Some(name) = present(m, "name") {
            let name = text(name, which).map_err(|_| refuse(reason::SECRET_KEY))?;
            name_clean(ctx, name)?;
        }
        let file = present(m, "file");
        let content = present(m, "content");
        let protected = match (file, content) {
            (Some(f), None) => {
                let f = text(f, which).map_err(|_| refuse(reason::SECRET_KEY))?;
                let Some(is_protected) = ctx.inputs.files.get(f) else {
                    return Err(refuse(reason::FILE_NOT_REGISTERED));
                };
                declared.handed.insert(f.to_string());
                *is_protected
            }
            (None, Some(c)) if configs => {
                let c = text(c, which).map_err(|_| refuse(reason::SECRET_KEY))?;
                // A config's content is the one place a value may sit at the
                // top level: it is the file the service gets. That service
                // holds a secret then.
                ctx.needles.in_text(c)
            }
            _ => return Err(refuse(reason::SECRET_KEY)),
        };
        for (k, x) in m {
            if k != "content" && (ctx.needles.in_text(k) || ctx.needles.in_value(x)?) {
                return Err(refuse(reason::SECRET_IN_TOP_LEVEL));
            }
        }
        let target = if configs {
            &mut declared.configs
        } else {
            &mut declared.secrets
        };
        target.insert(key.clone(), protected);
    }
    Ok(())
}
