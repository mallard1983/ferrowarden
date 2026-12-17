//! The `volumes` of a service, in the long form Compose prints.

use serde_json::Value;

use super::shape::{bad, boolean, only_keys, present, text, text_or_number};
use super::top::Declared;
use super::{reason, refuse};
use crate::compose::Refusal;

/// What one mount turned out to be: a bind of a host path, whose source and
/// mode the caller keeps, one of the project's volumes, or something that is
/// the service's alone.
pub(super) enum Mounted {
    Bind {
        source: String,
        read_only: bool,
    },
    /// The key of a volume the project declares.
    Volume(String),
    Other,
}

/// A source the way Compose prints a bind: absolute, with no empty, `.` or
/// `..` part, no trailing slash and no NUL. Anything else could name a path
/// the check below looks at differently from the runtime.
fn normalised(path: &str) -> bool {
    if !path.starts_with('/') || path.contains('\0') {
        return false;
    }
    path == "/"
        || (!path.ends_with('/')
            && path[1..]
                .split('/')
                .all(|part| !part.is_empty() && part != "." && part != ".."))
}

pub(super) fn check(v: &Value, declared: &Declared) -> Result<Mounted, Refusal> {
    let key = "volumes";
    let m = v.as_object().ok_or_else(|| bad(key))?;
    only_keys(
        m,
        &[
            "type",
            "source",
            "target",
            "read_only",
            "bind",
            "volume",
            "tmpfs",
        ],
        reason::MOUNT_KEY,
    )?;
    let kind = present(m, "type")
        .and_then(Value::as_str)
        .ok_or_else(|| refuse(reason::MOUNT_TYPE))?;
    let target = present(m, "target").ok_or_else(|| bad(key))?;
    if text(target, key)?.is_empty() {
        return Err(bad(key));
    }
    let read_only = match present(m, "read_only") {
        None => false,
        Some(v) => boolean(v, key)?,
    };
    // The options of another type are refused instead of ignored.
    let only_options = |name: &str| -> Result<(), Refusal> {
        for other in ["bind", "volume", "tmpfs"] {
            if other != name && present(m, other).is_some() {
                return Err(refuse(reason::MOUNT_KEY));
            }
        }
        Ok(())
    };
    match kind {
        "bind" => {
            only_options("bind")?;
            let source = present(m, "source")
                .map(|s| text(s, key))
                .transpose()?
                .ok_or_else(|| refuse(reason::MOUNT_SOURCE))?;
            if !normalised(source) {
                return Err(refuse(reason::MOUNT_SOURCE));
            }
            if let Some(opts) = present(m, "bind") {
                let o = opts.as_object().ok_or_else(|| bad(key))?;
                if o.contains_key("propagation") {
                    return Err(refuse(reason::MOUNT_PROPAGATION));
                }
                only_keys(o, &["create_host_path", "selinux"], reason::MOUNT_KEY)?;
                if let Some(c) = present(o, "create_host_path") {
                    boolean(c, key)?;
                }
                if let Some(s) = present(o, "selinux") {
                    text(s, key)?;
                }
            }
            Ok(Mounted::Bind {
                source: source.to_string(),
                read_only,
            })
        }
        "volume" => {
            only_options("volume")?;
            // No source is an anonymous volume. A named one must be a key
            // the project declares, so its name has been checked.
            let mut mounted = Mounted::Other;
            if let Some(source) = present(m, "source") {
                let source = text(source, key)?;
                if !declared.volumes.contains_key(source) {
                    return Err(refuse(reason::VOLUME_UNDECLARED));
                }
                mounted = Mounted::Volume(source.to_string());
            }
            if let Some(opts) = present(m, "volume") {
                let o = opts.as_object().ok_or_else(|| bad(key))?;
                only_keys(o, &["nocopy", "subpath"], reason::MOUNT_KEY)?;
                if let Some(n) = present(o, "nocopy") {
                    boolean(n, key)?;
                }
                if let Some(s) = present(o, "subpath") {
                    text(s, key)?;
                }
            }
            Ok(mounted)
        }
        "tmpfs" => {
            only_options("tmpfs")?;
            if present(m, "source").is_some() {
                return Err(refuse(reason::MOUNT_KEY));
            }
            if let Some(opts) = present(m, "tmpfs") {
                let o = opts.as_object().ok_or_else(|| bad(key))?;
                only_keys(o, &["size", "mode"], reason::MOUNT_KEY)?;
                for field in ["size", "mode"] {
                    if let Some(x) = present(o, field) {
                        text_or_number(x, key)?;
                    }
                }
            }
            Ok(Mounted::Other)
        }
        _ => Err(refuse(reason::MOUNT_TYPE)),
    }
}
