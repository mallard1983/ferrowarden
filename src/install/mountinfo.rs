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
//!
//! It also says whether a directory and every mount under it are `nosuid`
//! under every name the host has for them ([`Mounts::nosuid`]): a container
//! that can write to a bind of one that is not can leave a set-user-ID or
//! file-capability program on the host.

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
    /// The mount's own options say `nosuid`: the kernel honours no
    /// set-user-ID or set-group-ID bit, and no file capability, of a program
    /// run from it.
    nosuid: bool,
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
            // The options of the mount itself (not those of its file system,
            // after the `-`): `nosuid` is a flag of the mount.
            let options = fields.next().ok_or(())?;
            if !dev.contains(':') || !point.starts_with('/') || options.is_empty() {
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
                nosuid: options.split(',').any(|o| o == "nosuid"),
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
        let m = self.on(path)?;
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

    /// The mount `path` is on, found as [`Self::place`] finds it.
    fn on(&self, path: &str) -> Option<&Mount> {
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
        Some(m)
    }

    /// Whether something is mounted at `path` itself.
    pub(crate) fn is_point(&self, path: &str) -> bool {
        self.on(path).is_some_and(|m| m.point == path)
    }

    /// Whether what a bind of `dir` shows can hold no set-user-ID or
    /// file-capability program that would work, under any name of this host:
    /// the mount `dir` is on is `nosuid`, so is every mount under it that a
    /// walk to its point reaches (Docker binds a directory with the mounts in
    /// it), and so is the mount a walk reaches at every other name of the
    /// same files ([`Self::names`]). A `nosuid` bind of `/mnt/disk/data` at
    /// `/srv/app/data` does not help while `/mnt/disk` is mounted without it:
    /// a program a container leaves in `/srv/app/data` runs set-user-ID from
    /// `/mnt/disk/data`. A mount hidden under another, stacked on the same
    /// point or on a mount that another covers, is not counted: no walk
    /// reaches it, and on a host with shared propagation a mount made under a
    /// self-bind has such a copy, which a later remount does not change.
    /// `None` when there is no one root, which cannot be on a real host.
    pub(crate) fn nosuid(&self, dir: &str) -> Option<bool> {
        let on = self.on(dir)?;
        if !on.nosuid
            || self
                .0
                .iter()
                .filter(|m| m.point != dir && at_or_under(&m.point, dir))
                .filter(|m| self.on(&m.point).is_some_and(|top| top.id == m.id))
                .any(|m| !m.nosuid)
        {
            return Some(false);
        }
        for name in self.names(dir)? {
            if !self.on(&name)?.nosuid {
                return Some(false);
            }
        }
        Some(true)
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

    /// Whether a bind of `dir` shows `path` itself, under whatever name. `None`
    /// when it cannot be answered.
    pub(crate) fn holds(&self, dir: &str, path: &str) -> Option<bool> {
        let place = self.place(path)?;
        let shown = self.shown(dir)?;
        Some(
            at_or_under(path, dir)
                || shown
                    .iter()
                    .any(|s| s.dev == place.dev && at_or_under(&place.path, &s.path)),
        )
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

    /// Every name on this host of `path` itself, without what is mounted under
    /// it. `None` when it cannot be answered. A name that another mount covers
    /// now is one of them, on purpose: whoever protected the file by that name
    /// did not mean to give it up by mounting something over it.
    pub(crate) fn aliases(&self, path: &str) -> Option<Vec<String>> {
        let place = self.place(path)?;
        let mut out = vec![path.to_owned()];
        for m in self.0.iter().filter(|m| m.dev == place.dev) {
            if at_or_under(&place.path, &m.root) {
                let rest = if m.root == "/" {
                    &place.path
                } else {
                    &place.path[m.root.len()..]
                };
                out.push(join(&m.point, rest));
            }
        }
        out.sort();
        out.dedup();
        Some(out)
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
            assert!(m.names("/a").is_none() && m.holds("/a", "/b").is_none());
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
        // A part of a directory does not hold the directory.
        let holds = |dir: &str, path: &str| m.holds(dir, path).unwrap();
        assert!(holds("/mnt", "/srv/app/.env") && holds("/mnt/alias", "/srv/app"));
        assert!(holds("/srv/app", "/srv/app") && holds("/srv", "/mnt/alias/x"));
        assert!(!holds("/mnt/alias/sub", "/srv/app"));
        assert!(m.shows("/mnt/alias/sub", "/srv/app"));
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
        assert!(m.is_point("/srv/media") && m.is_point("/"));
        assert!(!m.is_point("/srv") && !m.is_point("/srv/media/x"));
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

    /// Like [`mounts`], each with its own options.
    fn mounts_with(lines: &[(&str, &str, &str, &str)]) -> Mounts {
        let mut text = String::new();
        let mut so_far: Vec<(usize, &str)> = Vec::new();
        for (i, (dev, root, point, options)) in lines.iter().enumerate() {
            let on = so_far
                .iter()
                .filter(|(_, p)| at_or_under(point, p))
                .max_by_key(|(i, p)| (p.len(), *i))
                .map_or(0, |(i, _)| i + 1);
            let id = i + 1;
            text.push_str(&format!(
                "{id} {on} {dev} {root} {point} {options} shared:1 - ext4 /dev/x rw\n"
            ));
            so_far.push((i, point));
        }
        Mounts::parse(text.as_bytes()).unwrap()
    }

    #[test]
    fn nosuid_is_of_the_mount_a_directory_is_on_and_every_one_under_it() {
        let m = mounts_with(&[
            ("8:1", "/", "/", "rw,relatime"),
            ("8:2", "/", "/srv", "rw,nosuid,nodev,relatime"),
            ("8:3", "/", "/srv/app/disk", "rw,relatime"),
            ("8:2", "/x", "/srv/app/alias", "rw,nosuid"),
        ]);
        assert_eq!(m.nosuid("/srv"), Some(false), "a mount under it is not");
        assert_eq!(m.nosuid("/srv/app"), Some(false));
        assert_eq!(m.nosuid("/srv/app/disk"), Some(false));
        assert_eq!(m.nosuid("/srv/app/disk/sub"), Some(false));
        assert_eq!(m.nosuid("/srv/app/data"), Some(true));
        assert_eq!(m.nosuid("/srv/app/alias"), Some(true));
        assert_eq!(m.nosuid("/srv/app/alias/a"), Some(true));
        // A name that only starts like the mount point is not under it.
        assert_eq!(m.nosuid("/srv/app/diskette"), Some(true));
        assert_eq!(m.nosuid("/data"), Some(false));
        assert_eq!(m.nosuid("/"), Some(false));
        // The word must be an option of its own, of the mount.
        for options in ["rw,nosuidx", "rw,xnosuid", "rw", "ro,relatime"] {
            let m = mounts_with(&[("8:1", "/", "/", "rw"), ("8:2", "/", "/srv", options)]);
            assert_eq!(m.nosuid("/srv/a"), Some(false), "{options}");
        }
        let m = Mounts::parse(b"1 0 8:1 / / rw,relatime - ext4 x rw,nosuid\n").unwrap();
        assert_eq!(
            m.nosuid("/srv"),
            Some(false),
            "a file system option is not the mount's"
        );
        // A mount on top of another at the same point is the one that counts.
        let m = mounts_with(&[
            ("8:1", "/", "/", "rw"),
            ("8:2", "/", "/srv", "rw"),
            ("8:2", "/", "/srv", "rw,nosuid"),
        ]);
        assert_eq!(m.nosuid("/srv/a"), Some(true));
        let m = mounts_with(&[
            ("8:1", "/", "/", "rw"),
            ("8:2", "/", "/srv", "rw,nosuid"),
            ("8:2", "/", "/srv", "rw"),
        ]);
        assert_eq!(m.nosuid("/srv/a"), Some(false));
        // Without one root it cannot be said.
        let m = Mounts::parse(b"1 0 8:1 / /srv rw,nosuid - ext4 x rw\n").unwrap();
        assert_eq!(m.nosuid("/srv/a"), None);
    }

    #[test]
    fn a_mount_no_walk_reaches_does_not_count_for_nosuid() {
        // `/srv` bound onto itself `nosuid` on a shared root: the disk made
        // under it has a copy on the root's `/srv` (2), which the bind (3)
        // covers, and a remount changed only the one that shows. At `/srv/x`
        // a `nosuid` mount (7) is stacked on one without (6).
        let text = "1 0 8:1 / / rw shared:1 - ext4 /dev/x rw
3 1 8:1 /srv /srv rw,nosuid shared:1 - ext4 /dev/x rw
4 3 0:9 / /srv/app/disk rw,nosuid shared:2 - tmpfs t rw
5 1 0:9 / /srv/app/disk rw shared:2 - tmpfs t rw
6 3 0:10 / /srv/x rw - tmpfs t rw
7 6 0:11 / /srv/x rw,nosuid - tmpfs t rw
";
        let m = Mounts::parse(text.as_bytes()).unwrap();
        assert_eq!(m.nosuid("/srv/app"), Some(true));
        assert_eq!(m.nosuid("/srv"), Some(true));
        // The one that shows still counts.
        let m = Mounts::parse(
            text.replace(
                "4 3 0:9 / /srv/app/disk rw,nosuid",
                "4 3 0:9 / /srv/app/disk rw",
            )
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(m.nosuid("/srv/app"), Some(false));
    }

    #[test]
    fn every_other_name_of_the_files_must_be_nosuid_too() {
        // A disk at `/mnt/disk` without `nosuid`, and its `data` bound at
        // `/srv/app/data` with it: what a container writes there runs
        // set-user-ID from `/mnt/disk/data`.
        let m = mounts_with(&[
            ("8:1", "/", "/", "rw"),
            ("8:2", "/", "/mnt/disk", "rw,relatime"),
            ("8:2", "/data", "/srv/app/data", "rw,nosuid"),
        ]);
        assert_eq!(m.nosuid("/srv/app/data"), Some(false));
        assert_eq!(m.nosuid("/srv/app/data/sub"), Some(false));
        // Only a part of it under another name is enough.
        let m = mounts_with(&[
            ("8:1", "/", "/", "rw"),
            ("8:2", "/", "/srv", "rw,nosuid"),
            ("8:2", "/app/data/cache", "/var/cache/app", "rw"),
        ]);
        assert_eq!(m.nosuid("/srv/app/data"), Some(false));
        assert_eq!(m.nosuid("/srv/app/other"), Some(true));
        // So is a mount under the source that has another name.
        let m = mounts_with(&[
            ("8:1", "/", "/", "rw"),
            ("8:2", "/", "/srv", "rw,nosuid"),
            ("8:3", "/", "/mnt/c", "rw"),
            ("8:3", "/", "/srv/app/data/c", "rw,nosuid"),
        ]);
        assert_eq!(m.nosuid("/srv/app/data"), Some(false));
        // Every name `nosuid`: accepted.
        let m = mounts_with(&[
            ("8:1", "/", "/", "rw"),
            ("8:2", "/", "/mnt/disk", "rw,nosuid"),
            ("8:2", "/data", "/srv/app/data", "rw,nosuid"),
        ]);
        assert_eq!(m.nosuid("/srv/app/data"), Some(true));
        // A directory of the root bound onto itself `nosuid`: the root's own
        // name of it is the bind, which covers it.
        let m = mounts_with(&[
            ("8:1", "/", "/", "rw"),
            ("8:1", "/srv/app-data", "/srv/app-data", "rw,nosuid,nodev"),
        ]);
        assert_eq!(m.nosuid("/srv/app-data"), Some(true));
        assert_eq!(m.nosuid("/srv/app"), Some(false));
        // The other name covered by a `nosuid` mount: no walk reaches the
        // files through the mount without it.
        let m = mounts_with(&[
            ("8:1", "/", "/", "rw"),
            ("8:2", "/", "/mnt/disk", "rw"),
            ("8:2", "/data", "/mnt/disk/data", "rw,nosuid"),
            ("8:2", "/data", "/srv/app/data", "rw,nosuid"),
        ]);
        assert_eq!(m.nosuid("/srv/app/data"), Some(true));
        // Names with escapes are compared undone.
        let m = mounts_with(&[
            ("8:1", "/", "/", "rw"),
            ("8:2", "/", "/mnt/a\\040disk", "rw"),
            ("8:2", "/my\\040data", "/srv/app\\040data", "rw,nosuid"),
        ]);
        assert_eq!(m.nosuid("/srv/app data"), Some(false));
    }

    #[test]
    fn escapes_are_undone_and_odd_lines_refused() {
        let m = mounts(&[("8:1", "/", "/"), ("8:1", "/srv/a\\040b", "/mnt/c\\011d")]);
        assert!(m.shows("/mnt/c\td", "/srv/a b/key"));
        for bad in [
            "",
            "36 35 8:1 /\n",
            "36 35 8:1 / /\n",
            "36 35 8:1 / / \n",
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
