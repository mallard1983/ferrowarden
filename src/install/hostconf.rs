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
//! target <host> <port>          (1 or more, each pair once)
//! allow <absolute dir> [group <name>]
//! runtime-via-docker <absolute socket path>     (0 or more, each path once)
//! ```
//!
//! A `target` line names a host exactly as the SSH target in Ferrowarden
//! writes it (its `host`, byte for byte) and the target's SSH port, in
//! decimal (1 to 65535, no sign and no leading zero). The port is required:
//! two machines behind one host name on different ports are two hosts, and
//! a line without it would match either. A ticket is for this host only when
//! its host and its port are those of one line.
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

/// One `target` line: a host and its SSH port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Served {
    pub host: String,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HostConf {
    pub targets: Vec<Served>,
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

/// A port as a `target` line writes it: decimal, 1 to 65535, written as the
/// number is (no sign, no leading zero).
fn port(word: &str) -> Option<u16> {
    let port: u16 = word.parse().ok()?;
    (port != 0 && port.to_string() == word).then_some(port)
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
            ["target", host, number] => {
                let port = port(number).ok_or(())?;
                if !name_ok(host, crate::ticket::MAX_HOST)
                    || targets
                        .iter()
                        .any(|t: &Served| t.host == *host && t.port == port)
                {
                    return Err(());
                }
                targets.push(Served {
                    host: (*host).to_owned(),
                    port,
                });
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
    /// Whether a `target` line names this host and this port, exactly.
    pub(crate) fn serves(&self, host: &str, port: u16) -> bool {
        self.targets
            .iter()
            .any(|t| t.host == host && t.port == port)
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
            "# a comment\n\ntarget host-a 22\ntarget host-b 2222\n   # indented comment\n\t#\nallow /srv/app\n  allow /srv/shared group fwsvc\n",
        )
        .unwrap();
        let served = |host: &str, port| Served {
            host: host.into(),
            port,
        };
        assert_eq!(c.targets, [served("host-a", 22), served("host-b", 2222)]);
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
            // The port is required, and is a port.
            "target a\n",
            "target a b\n",
            "target a 0\n",
            "target a 65536\n",
            "target a 022\n",
            "target a +22\n",
            "target a -1\n",
            "target a 22 x\n",
            "target a:b 22\n",
            "target a 22\ntarget a 22\n",
            "target a 22\nbogus line\n",
            "target a 22\nallow\n",
            "target a 22\nallow relative\n",
            "target a 22\nallow /srv/app/\n",
            "target a 22\nallow /srv/../x\n",
            "target a 22\nallow /srv/app group\n",
            "target a 22\nallow /srv/app grp x\n",
            "target a 22\nallow /srv/app group a b\n",
            "target a 22\nallow /srv/app group a:b\n",
            "target a 22\nallow /srv/app\nallow /srv/app group x\n",
            "target a 22\nTarget b\n",
            // A `#` that does not start a line is not a comment.
            "target a # trailing\n",
            "target a 22\nallow /srv/app # trailing\n",
            "target a 22\nallow /srv/app#x\n",
            "target a#b\n",
            "target a 22\nallow /srv/app group g#\n",
            "target a 22\nallow /srv/app\t#x\n",
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_host_may_be_served_on_several_ports() {
        let c = parse("target a 22\ntarget a 2222\ntarget b 22\n").unwrap();
        assert!(c.serves("a", 22) && c.serves("a", 2222) && c.serves("b", 22));
        assert!(!c.serves("b", 2222) && !c.serves("a", 23));
        assert!(parse("target a 1\ntarget a 65535\n").is_ok());
    }

    #[test]
    fn runtime_via_docker_lines() {
        let c = parse(
            "target t 22\nruntime-via-docker /run/containerd/containerd.sock\nruntime-via-docker /run/crio/crio.sock\n",
        )
        .unwrap();
        assert_eq!(
            c.via_docker,
            ["/run/containerd/containerd.sock", "/run/crio/crio.sock"]
        );
        assert!(parse("target t 22\n").unwrap().via_docker.is_empty());
        for bad in [
            "target t 22\nruntime-via-docker\n",
            "target t 22\nruntime-via-docker relative.sock\n",
            "target t 22\nruntime-via-docker /a/b.sock extra\n",
            "target t 22\nruntime-via-docker /a/b.sock\nruntime-via-docker /a/b.sock\n",
            "target t 22\nruntime-via-docker /a/../b.sock\n",
            "target t 22\nruntime-via-docker /a/b.sock/\n",
            "target t 22\nruntime-via-docker /\n",
            "target t 22\nruntime-via-docker /a/b.sock # c\n",
            "target t 22\nRuntime-via-docker /a/b.sock\n",
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
        // A NUL cannot be in a path.
        assert!(parse("target t 22\nruntime-via-docker /a\0b\n").is_err());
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
            assert!(
                parse(&format!("target t 22\nallow {bad}\n")).is_err(),
                "{bad}"
            );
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
            assert!(parse(&format!("target t 22\nallow {ok}\n")).is_ok(), "{ok}");
        }
    }

    #[test]
    fn matching_is_by_component_and_strictly_under() {
        let c = parse("target t 22\nallow /srv/app\nallow /srv/app/shared group g\n").unwrap();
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
        let c = parse("target a 22\ntarget b 22\n").unwrap();
        assert!(c.serves("a", 22) && c.serves("b", 22));
        assert!(!c.serves("c", 22) && !c.serves("", 22) && !c.serves("A", 22));
    }
}
