//! Which files a directory really shows, whatever it is called
//! (`/proc/self/mountinfo`).
//!
//! A bind mount gives a directory a second name, so comparing names cannot
//! say whether a mount of `/srv/media` hands a container the protected files
//! of `/srv/app`. This module compares places instead: a place is a file
//! system (its device number) and a path inside that file system. Two names
//! of one directory have one place.
//!
//! What a directory shows is its own place and the place of every mount under
//! it, because Docker binds a directory with the mounts in it. Where one
//! mount hides another, the hidden one is counted too: that can only refuse
//! more.

/// The most bytes of `mountinfo` that are read.
pub(crate) const MAX_BYTES: usize = 16 * 1024 * 1024;

/// One line of `mountinfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Mount {
    /// `major:minor` of the file system.
    dev: String,
    /// The path inside the file system that is mounted.
    root: String,
    /// Where it is mounted.
    point: String,
}

/// A file system and a path inside it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Place {
    dev: String,
    path: String,
}

/// The mounts of the helper's mount namespace, in the kernel's order (a later
/// mount on the same point hides an earlier one).
#[derive(Debug, Clone)]
pub(crate) struct Mounts(Vec<Mount>);

/// Undoes the octal escapes of `mountinfo` (`\040` for a space).
fn unescape(field: &str) -> Option<String> {
    let mut out = Vec::with_capacity(field.len());
    let bytes = field.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'\\' {
            out.push(bytes[i]);
            i += 1;
            continue;
        }
        let digits = bytes.get(i + 1..i + 4)?;
        if !digits.iter().all(|d| (b'0'..=b'7').contains(d)) {
            return None;
        }
        let n = digits.iter().fold(0u32, |n, d| n * 8 + u32::from(d - b'0'));
        out.push(u8::try_from(n).ok()?);
        i += 4;
    }
    String::from_utf8(out).ok()
}

/// Whether `path` is `dir` or lies under it, by whole components.
pub(crate) fn at_or_under(path: &str, dir: &str) -> bool {
    dir == "/"
        || path == dir
        || path
            .strip_prefix(dir)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn join(root: &str, rest: &str) -> String {
    let rest = rest.trim_start_matches('/');
    if rest.is_empty() {
        root.to_owned()
    } else if root == "/" {
        format!("/{rest}")
    } else {
        format!("{root}/{rest}")
    }
}

impl Mounts {
    /// Reads `mountinfo`. A line that is not understood is an error: a mount
    /// that is left out could be the alias that matters.
    pub(crate) fn parse(data: &[u8]) -> Result<Self, ()> {
        let text = std::str::from_utf8(data).map_err(|_| ())?;
        let mut mounts = Vec::new();
        for line in text.lines() {
            let mut fields = line.split(' ');
            let (_id, _parent) = (fields.next().ok_or(())?, fields.next().ok_or(())?);
            let dev = fields.next().ok_or(())?;
            let root = unescape(fields.next().ok_or(())?).ok_or(())?;
            let point = unescape(fields.next().ok_or(())?).ok_or(())?;
            if !dev.contains(':') || !point.starts_with('/') {
                return Err(());
            }
            // The root of a namespace file system (`net:[4026531840]`) is not
            // a path, and no directory is under it.
            if !root.starts_with('/') {
                continue;
            }
            mounts.push(Mount {
                dev: dev.to_owned(),
                root,
                point,
            });
        }
        if mounts.is_empty() {
            return Err(());
        }
        Ok(Self(mounts))
    }

    /// The place `path` names: that of the mount it lies on. `None` when no
    /// mount covers it, which cannot be on a real host.
    pub(crate) fn place(&self, path: &str) -> Option<Place> {
        let mut best: Option<&Mount> = None;
        for m in &self.0 {
            // `>=`: of two mounts on one point, the later one is on top.
            if at_or_under(path, &m.point) && best.is_none_or(|b| m.point.len() >= b.point.len()) {
                best = Some(m);
            }
        }
        let m = best?;
        let rest = if m.point == "/" {
            path
        } else {
            &path[m.point.len()..]
        };
        Some(Place {
            dev: m.dev.clone(),
            path: join(&m.root, rest),
        })
    }

    /// Every place a bind of `dir` shows.
    fn shown(&self, dir: &str) -> Option<Vec<Place>> {
        let mut out = vec![self.place(dir)?];
        out.extend(
            self.0
                .iter()
                .filter(|m| m.point != dir && at_or_under(&m.point, dir))
                .map(|m| Place {
                    dev: m.dev.clone(),
                    path: m.root.clone(),
                }),
        );
        Some(out)
    }

    /// Whether a bind of `dir` shows `path`, or a part of it, or lies inside
    /// it, under whatever name. A question that cannot be answered is `true`.
    pub(crate) fn shows(&self, dir: &str, path: &str) -> bool {
        if at_or_under(path, dir) || at_or_under(dir, path) {
            return true;
        }
        let (Some(shown), Some(place)) = (self.shown(dir), self.place(path)) else {
            return true;
        };
        shown.iter().any(|s| {
            s.dev == place.dev
                && (at_or_under(&place.path, &s.path) || at_or_under(&s.path, &place.path))
        })
    }

    /// Every name on this host of what a bind of `dir` shows, or of a part of
    /// it: `dir` itself, and each place it shows under each mount that has
    /// that place or lies in it. A pattern is a statement about names, so it
    /// is matched against all of them. `None` when it cannot be answered.
    pub(crate) fn names(&self, dir: &str) -> Option<Vec<String>> {
        let mut out = vec![dir.to_owned()];
        for s in self.shown(dir)? {
            for m in self.0.iter().filter(|m| m.dev == s.dev) {
                if at_or_under(&s.path, &m.root) {
                    let rest = if m.root == "/" {
                        &s.path
                    } else {
                        &s.path[m.root.len()..]
                    };
                    out.push(join(&m.point, rest));
                } else if at_or_under(&m.root, &s.path) {
                    out.push(m.point.clone());
                }
            }
        }
        out.sort();
        out.dedup();
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mounts(lines: &[(&str, &str, &str)]) -> Mounts {
        let text: String = lines
            .iter()
            .map(|(dev, root, point)| {
                format!("36 35 {dev} {root} {point} rw,relatime shared:1 - ext4 /dev/x rw\n")
            })
            .collect();
        Mounts::parse(text.as_bytes()).unwrap()
    }

    #[test]
    fn a_plain_host_is_compared_by_name() {
        let m = mounts(&[("8:1", "/", "/")]);
        assert!(m.shows("/srv/app", "/srv/app/.env"));
        assert!(m.shows("/srv/app/data", "/srv/app"));
        assert!(!m.shows("/srv/app/data", "/srv/app/.env"));
        assert!(!m.shows("/srv/ap", "/srv/app"));
    }

    #[test]
    fn a_bind_alias_is_the_same_place() {
        let m = mounts(&[("8:1", "/", "/"), ("8:1", "/srv/app", "/mnt/alias")]);
        assert!(m.shows("/mnt/alias", "/srv/app/.env"));
        assert!(m.shows("/mnt/alias/sub", "/srv/app/sub/x"));
        assert!(!m.shows("/mnt/alias/data", "/srv/app/.env"));
        // A directory that only holds the alias shows it too.
        assert!(m.shows("/mnt", "/srv/app/.env"));
    }

    #[test]
    fn the_root_of_the_host_mounted_elsewhere_shows_everything() {
        let m = mounts(&[("8:1", "/", "/"), ("8:1", "/", "/srv/host")]);
        assert!(m.shows("/srv/host", "/etc"));
        assert!(m.shows("/srv", "/etc"));
        assert!(m.shows("/srv/host/etc", "/etc"));
        assert!(!m.shows("/srv/host/srv/x", "/etc"));
    }

    #[test]
    fn another_file_system_with_the_same_paths_is_another_place() {
        let m = mounts(&[("8:1", "/", "/"), ("8:2", "/", "/srv/media")]);
        assert!(!m.shows("/srv/media", "/etc"));
        assert!(!m.shows("/srv/media", "/srv/app/.env"));
    }

    #[test]
    fn a_subvolume_root_is_part_of_the_place() {
        let m = mounts(&[("0:30", "/@", "/"), ("0:30", "/@srv", "/srv")]);
        assert!(!m.shows("/srv/app", "/etc"));
        assert!(m.shows("/srv/app", "/srv/app/.env"));
        let m = mounts(&[
            ("0:30", "/@", "/"),
            ("0:30", "/@srv", "/srv"),
            ("0:30", "/@srv/app", "/data/x"),
        ]);
        assert!(m.shows("/data/x", "/srv/app/.env"));
    }

    #[test]
    fn the_later_of_two_mounts_on_a_point_is_the_one_that_counts() {
        let m = mounts(&[
            ("8:1", "/", "/"),
            ("8:2", "/", "/srv/x"),
            ("8:1", "/srv/app", "/srv/x"),
        ]);
        assert!(m.shows("/srv/x/sub", "/srv/app/sub/key"));
    }

    #[test]
    fn every_name_of_what_a_directory_shows_is_found() {
        let m = mounts(&[
            ("8:1", "/", "/"),
            ("8:1", "/srv/x/app", "/srv/media/pics/alias"),
            ("8:1", "/srv/y", "/mnt/y"),
            ("8:2", "/", "/srv/y/disk"),
            ("8:2", "/in", "/opt/in"),
        ]);
        let names = |dir: &str| m.names(dir).unwrap();
        // A mount inside it, by the name it has elsewhere.
        assert!(names("/srv/media/pics").contains(&"/srv/x/app".to_owned()));
        assert!(names("/srv/media/pics/alias/sub").contains(&"/srv/x/app/sub".to_owned()));
        // A directory of a file system that is mounted twice, and a part of
        // what another file system in it holds.
        assert_eq!(names("/mnt/y/a"), ["/mnt/y/a", "/srv/y/a"]);
        assert_eq!(
            names("/srv/y"),
            ["/mnt/y", "/opt/in", "/srv/y", "/srv/y/disk"]
        );
        assert_eq!(names("/opt/x"), ["/opt/x"]);
    }

    #[test]
    fn escapes_are_undone_and_odd_lines_refused() {
        let m = mounts(&[("8:1", "/", "/"), ("8:1", "/srv/a\\040b", "/mnt/c\\011d")]);
        assert!(m.shows("/mnt/c\td", "/srv/a b/key"));
        for bad in [
            "",
            "36 35 8:1 /\n",
            "36 35 8:1 / relative rw - ext4 x rw\n",
            "36 35 8:1 /a\\9zz /b rw - ext4 x rw\n",
            "36 35 nodev / / rw - ext4 x rw\n",
        ] {
            assert!(Mounts::parse(bad.as_bytes()).is_err(), "{bad:?}");
        }
        // A namespace file is skipped, not an error.
        let ok =
            "1 0 8:1 / / rw - ext4 x rw\n2 1 0:4 net:[4026531840] /run/netns/a rw - nsfs n rw\n";
        assert!(Mounts::parse(ok.as_bytes()).is_ok());
    }
}
