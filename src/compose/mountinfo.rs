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
    id: u32,
    /// The mount it is mounted on.
    parent: u32,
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

/// The mounts of the helper's mount namespace.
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
            let mut number = || fields.next().ok_or(())?.parse::<u32>().map_err(|_| ());
            let (id, parent) = (number()?, number()?);
            let dev = fields.next().ok_or(())?;
            let root = unescape(fields.next().ok_or(())?).ok_or(())?;
            let point = unescape(fields.next().ok_or(())?).ok_or(())?;
            if !dev.contains(':') || !point.starts_with('/') {
                return Err(());
            }
            // The root of a namespace file (`net:[4026531840]`) is not a path.
            // It is kept as it is: something may be mounted over it.
            mounts.push(Mount {
                id,
                parent,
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

    /// The mount on top at `point`, of those on the mount `on`: a mount can be
    /// mounted over another on the same point, and is then mounted on that.
    fn top(&self, on: &Mount, point: &str) -> Option<&Mount> {
        let over = |id: u32| {
            self.0
                .iter()
                .find(|m| m.parent == id && m.id != id && m.point == point)
        };
        let mut top = over(on.id)?;
        // Each step is another mount, so this ends.
        for _ in 0..self.0.len() {
            match over(top.id) {
                Some(m) => top = m,
                None => break,
            }
        }
        Some(top)
    }

    /// The place `path` names, found as the kernel walks to it: from the root,
    /// and at each directory on to what is mounted there. So a mount that lies
    /// hidden under another does not count. `None` when there is no one root,
    /// which cannot be on a real host.
    pub(crate) fn place(&self, path: &str) -> Option<Place> {
        let mut roots = self
            .0
            .iter()
            .filter(|m| m.point == "/" && !self.0.iter().any(|p| p.id == m.parent && p.id != m.id));
        let (Some(root), None) = (roots.next(), roots.next()) else {
            return None;
        };
        let mut m = self.top(root, "/").unwrap_or(root);
        let mut ends: Vec<usize> = path.match_indices('/').map(|(i, _)| i).skip(1).collect();
        ends.push(path.len());
        for end in ends {
            if let Some(on) = self.top(m, &path[..end]) {
                m = on;
            }
        }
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

    /// The mounts of these, each mounted by name after the ones before it.
    fn mounts(lines: &[(&str, &str, &str)]) -> Mounts {
        let mut text = String::new();
        let mut so_far: Vec<(usize, &str)> = Vec::new();
        for (i, (dev, root, point)) in lines.iter().enumerate() {
            let on = so_far
                .iter()
                .filter(|(_, p)| at_or_under(point, p))
                .max_by_key(|(i, p)| (p.len(), *i))
                .map_or(0, |(i, _)| i + 1);
            let id = i + 1;
            text.push_str(&format!(
                "{id} {on} {dev} {root} {point} rw,relatime shared:1 - ext4 /dev/x rw\n"
            ));
            so_far.push((i, point));
        }
        Mounts::parse(text.as_bytes()).unwrap()
    }

    #[test]
    fn a_mount_hidden_under_another_does_not_count() {
        // `/srv/media` was mounted, then something over all of `/srv`: the
        // path is on that, and so is its other name.
        let m = mounts(&[
            ("8:1", "/", "/"),
            ("8:2", "/", "/srv/media"),
            ("8:3", "/", "/srv"),
            ("8:3", "/media", "/mnt/alias"),
        ]);
        assert!(m.shows("/mnt/alias", "/srv/media/key"));
        assert!(m
            .names("/srv/media/a")
            .unwrap()
            .contains(&"/mnt/alias/a".to_owned()));
        // One mounted after it, inside it, does.
        let m = mounts(&[
            ("8:1", "/", "/"),
            ("8:3", "/", "/srv"),
            ("8:2", "/", "/srv/media"),
            ("8:3", "/media", "/mnt/alias"),
        ]);
        assert!(!m.shows("/mnt/alias/a", "/srv/media/a/key"));
    }

    #[test]
    fn a_file_mounted_over_a_namespace_file_is_found() {
        let m = mounts(&[
            ("8:1", "/", "/"),
            ("0:4", "net:[4026531840]", "/srv/app/alias"),
            ("8:1", "/srv/app/.env", "/srv/app/alias"),
        ]);
        assert!(m.shows("/srv/app/alias", "/srv/app/.env"));
        assert!(m
            .names("/srv/app/alias")
            .unwrap()
            .contains(&"/srv/app/.env".to_owned()));
        assert!(!m.shows("/srv/app/other", "/srv/app/.env"));
    }

    #[test]
    fn without_one_root_everything_is_shown() {
        for text in [
            "1 0 8:1 / /srv rw - ext4 x rw\n",
            "1 0 8:1 / / rw - ext4 x rw\n2 0 8:2 / / rw - ext4 x rw\n",
        ] {
            let m = Mounts::parse(text.as_bytes()).unwrap();
            assert!(m.shows("/a", "/b"));
            assert!(m.names("/a").is_none());
        }
        // The root may say it is its own parent.
        let m = Mounts::parse(b"1 1 8:1 / / rw - ext4 x rw\n").unwrap();
        assert!(!m.shows("/a", "/b"));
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
            "x 35 8:1 / / rw - ext4 x rw\n",
            "36 35 8:1 /a\\9zz /b rw - ext4 x rw\n",
            "36 35 nodev / / rw - ext4 x rw\n",
        ] {
            assert!(Mounts::parse(bad.as_bytes()).is_err(), "{bad:?}");
        }
        // A namespace file is not an error.
        let ok =
            "1 0 8:1 / / rw - ext4 x rw\n2 1 0:4 net:[4026531840] /run/netns/a rw - nsfs n rw\n";
        assert!(Mounts::parse(ok.as_bytes()).is_ok());
    }
}
