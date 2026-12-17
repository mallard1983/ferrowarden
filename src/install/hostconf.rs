//! The installer's own configuration, `/etc/ferrowarden-exec/install.conf`:
//! which targets this host serves and where a file may be written.
//!
//! One directive per line. A comment is a line whose first non-blank
//! character is `#`; blank lines are ignored. A `#` anywhere else in a line
//! (a trailing comment, or inside a name or a path) is an error, not a
//! guess at what was meant, and so is anything else (the host is not
//! prepared):
//!
//! ```text
//! target <name>                 (1 or more)
//! allow <absolute dir> [group <name>]
//! runtime-via-docker <absolute socket path>     (0 or more, each path once)
//! ```
//!
//! A path may be written only strictly under an `allow` directory (the
//! directory itself is not a file to write), and with the group that entry
//! names: none, or the one group. The longest matching directory decides.
//!
//! `runtime-via-docker` is the operator's statement that this gRPC runtime
//! socket (containerd, CRI-O, BuildKit, cri-dockerd, k3s) runs only
//! containers a Docker-API runtime on this host already lists (Docker's own
//! containerd), so it need not be listed itself (see `mounts.rs`).

use crate::ticket::valid_path;

/// Where nothing may be allowed: system directories, and every directory
/// that holds one (so `/` itself). The list `ferrowarden-compose` uses for
/// the roots of a bind (docs/design/ssh-v0.5.0.md).
pub(crate) const FORBIDDEN_ROOTS: &[&str] = &[
    "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib32", "/lib64", "/libx32", "/opt",
    "/proc", "/root", "/run", "/sbin", "/sys", "/usr", "/var",
];

/// The most bytes of the file.
pub(crate) const MAX_CONF: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Allow {
    pub root: String,
    pub group: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HostConf {
    pub targets: Vec<String>,
    pub allows: Vec<Allow>,
    /// The `runtime-via-docker` sockets.
    pub via_docker: Vec<String>,
}

/// Whether `a` is `b`, lies under it, or has it under it.
pub(crate) fn related(a: &str, b: &str) -> bool {
    a == b
        || a.strip_prefix(b).is_some_and(|r| r.starts_with('/'))
        || b.strip_prefix(a).is_some_and(|r| r.starts_with('/'))
}

/// Whether nothing may be allowed at `root`.
pub(crate) fn forbidden_root(root: &str) -> bool {
    root == "/" || FORBIDDEN_ROOTS.iter().any(|f| related(root, f))
}

pub(crate) fn name_ok(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.chars().all(|c| !c.is_control() && c != ':')
}

/// Parses the file. `Err` carries nothing: any fault is the same refusal.
pub(crate) fn parse(text: &str) -> Result<HostConf, ()> {
    let mut targets = Vec::new();
    let mut allows: Vec<Allow> = Vec::new();
    let mut via_docker: Vec<String> = Vec::new();
    for raw in text.lines() {
        if raw.trim_start().starts_with('#') {
            continue;
        }
        // Not a comment line: a `#` here is not understood, so it is refused.
        if raw.contains('#') {
            return Err(());
        }
        let words: Vec<&str> = raw.split_whitespace().collect();
        match words.as_slice() {
            [] => {}
            ["target", name] => {
                if !name_ok(name, crate::ticket::MAX_TARGET) || targets.iter().any(|t| t == name) {
                    return Err(());
                }
                targets.push((*name).to_owned());
            }
            ["allow", root] => allows.push(allow(root, None)?),
            ["allow", root, "group", group] => allows.push(allow(root, Some(group))?),
            ["runtime-via-docker", path] => {
                if !valid_path(path) || via_docker.iter().any(|p| p == path) {
                    return Err(());
                }
                via_docker.push((*path).to_owned());
            }
            _ => return Err(()),
        }
    }
    if targets.is_empty() {
        return Err(());
    }
    for (i, a) in allows.iter().enumerate() {
        if allows[..i].iter().any(|b| b.root == a.root) {
            return Err(());
        }
    }
    Ok(HostConf {
        targets,
        allows,
        via_docker,
    })
}

fn allow(root: &str, group: Option<&str>) -> Result<Allow, ()> {
    if !valid_path(root) || forbidden_root(root) {
        return Err(());
    }
    if group.is_some_and(|g| !name_ok(g, crate::ticket::MAX_GROUP)) {
        return Err(());
    }
    Ok(Allow {
        root: root.to_owned(),
        group: group.map(str::to_owned),
    })
}

impl HostConf {
    pub(crate) fn serves(&self, target: &str) -> bool {
        self.targets.iter().any(|t| t == target)
    }

    /// The entry that covers `path`: the longest root that has it strictly
    /// under it.
    pub(crate) fn entry_for(&self, path: &str) -> Option<&Allow> {
        self.allows
            .iter()
            .filter(|a| {
                path.strip_prefix(a.root.as_str())
                    .is_some_and(|r| r.starts_with('/') && r.len() > 1)
            })
            .max_by_key(|a| a.root.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_targets_allows_comments_and_blank_lines() {
        let c = parse(
            "# a comment\n\ntarget host-a\ntarget host-b\n   # indented comment\n\t#\nallow /srv/app\n  allow /srv/shared group fwsvc\n",
        )
        .unwrap();
        assert_eq!(c.targets, ["host-a", "host-b"]);
        assert_eq!(
            c.allows,
            [
                Allow {
                    root: "/srv/app".into(),
                    group: None
                },
                Allow {
                    root: "/srv/shared".into(),
                    group: Some("fwsvc".into())
                }
            ]
        );
    }

    #[test]
    fn refuses_anything_else() {
        for bad in [
            "",
            "# only a comment\n",
            "allow /srv/app\n",
            "target\n",
            "target a b\n",
            "target a\ntarget a\n",
            "target a\nbogus line\n",
            "target a\nallow\n",
            "target a\nallow relative\n",
            "target a\nallow /srv/app/\n",
            "target a\nallow /srv/../x\n",
            "target a\nallow /srv/app group\n",
            "target a\nallow /srv/app grp x\n",
            "target a\nallow /srv/app group a b\n",
            "target a\nallow /srv/app group a:b\n",
            "target a\nallow /srv/app\nallow /srv/app group x\n",
            "target a\nTarget b\n",
            // A `#` that does not start a line is not a comment.
            "target a # trailing\n",
            "target a\nallow /srv/app # trailing\n",
            "target a\nallow /srv/app#x\n",
            "target a#b\n",
            "target a\nallow /srv/app group g#\n",
            "target a\nallow /srv/app\t#x\n",
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn runtime_via_docker_lines() {
        let c = parse(
            "target t\nruntime-via-docker /run/containerd/containerd.sock\nruntime-via-docker /run/crio/crio.sock\n",
        )
        .unwrap();
        assert_eq!(
            c.via_docker,
            ["/run/containerd/containerd.sock", "/run/crio/crio.sock"]
        );
        assert!(parse("target t\n").unwrap().via_docker.is_empty());
        for bad in [
            "target t\nruntime-via-docker\n",
            "target t\nruntime-via-docker relative.sock\n",
            "target t\nruntime-via-docker /a/b.sock extra\n",
            "target t\nruntime-via-docker /a/b.sock\nruntime-via-docker /a/b.sock\n",
            "target t\nruntime-via-docker /a/../b.sock\n",
            "target t\nruntime-via-docker /a/b.sock/\n",
            "target t\nruntime-via-docker /\n",
            "target t\nruntime-via-docker /a/b.sock # c\n",
            "target t\nRuntime-via-docker /a/b.sock\n",
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
        // A NUL cannot be in a path.
        assert!(parse("target t\nruntime-via-docker /a\0b\n").is_err());
    }

    #[test]
    fn forbidden_roots() {
        for bad in [
            "/",
            "/etc",
            "/etc/app",
            "/usr/local",
            "/var",
            "/var/lib/app",
            "/home/user",
            "/run/x",
            "/root",
            "/opt",
            "/bin",
            "/lib64",
            "/dev/shm",
            "/proc",
            "/sys/x",
            "/boot",
        ] {
            assert!(forbidden_root(bad), "{bad}");
            assert!(parse(&format!("target t\nallow {bad}\n")).is_err(), "{bad}");
        }
        for ok in [
            "/srv/app",
            "/srv",
            "/data",
            "/mnt/x",
            "/etcetera",
            "/varnish",
            "/optical",
        ] {
            assert!(!forbidden_root(ok), "{ok}");
            assert!(parse(&format!("target t\nallow {ok}\n")).is_ok(), "{ok}");
        }
    }

    #[test]
    fn matching_is_by_component_and_strictly_under() {
        let c = parse("target t\nallow /srv/app\nallow /srv/app/shared group g\n").unwrap();
        assert!(c.entry_for("/srv/app").is_none());
        assert!(c.entry_for("/srv/app/").is_none());
        assert!(c.entry_for("/srv/app2/x").is_none());
        assert!(c.entry_for("/srv/ap/x").is_none());
        assert!(c.entry_for("/srv").is_none());
        assert!(c.entry_for("/other/x").is_none());
        assert_eq!(c.entry_for("/srv/app/x").unwrap().root, "/srv/app");
        assert_eq!(c.entry_for("/srv/app/a/b/c").unwrap().group, None);
        // The longest root wins, and its group applies.
        let e = c.entry_for("/srv/app/shared/x").unwrap();
        assert_eq!(e.root, "/srv/app/shared");
        assert_eq!(e.group.as_deref(), Some("g"));
        // The inner root itself is not a file to write; the outer one covers it.
        assert_eq!(c.entry_for("/srv/app/shared").unwrap().root, "/srv/app");
    }

    #[test]
    fn serves_only_listed_targets() {
        let c = parse("target a\ntarget b\n").unwrap();
        assert!(c.serves("a") && c.serves("b"));
        assert!(!c.serves("c") && !c.serves("") && !c.serves("A"));
    }
}
