//! Who may own an installed file: the groups of the host's accounts.
//!
//! A *run user* is an account whose login shell is `ferrowarden-exec`: the
//! user Ferrowarden's agents run as. A file the installer makes
//! `root:<group>` 0640 is readable by everyone in `<group>`, so a group any
//! run user is in (as its primary group, as a member in `/etc/group`, or by
//! a range in `/etc/subgid`, which gives a rootless container's processes
//! those gids) is refused, and so is group 0. So is a group a *live process*
//! of a run user holds: a process whose real, effective, saved or file-system
//! uid is a run user's, or lies in a run user's `/etc/subuid` range (a
//! rootless container's process), and that has the gid among its four gids
//! or its supplementary groups, keeps the group whatever the files say now.
//! Credentials belong to a thread, not to a process (a thread can change its
//! own), so every task of every process is looked at, through
//! `/proc/<pid>/task/<tid>/status`. What this reads is the files and `/proc`; a group a directory service
//! adds is not seen.

use std::path::Path;

use super::fsx::{numbered, Fs, WalkError};

/// The most bytes of one of the files read.
pub(crate) const MAX_FILE: usize = 4 * 1024 * 1024;

#[derive(Debug)]
struct RunUser {
    name: String,
    uid: u32,
    gid: u32,
}

#[derive(Debug)]
struct Group {
    name: String,
    gid: u32,
    members: Vec<String>,
}

#[derive(Debug)]
struct SubRange {
    id: String,
    start: u64,
    count: u64,
}

#[derive(Debug)]
pub(crate) struct Accounts {
    run_users: Vec<RunUser>,
    groups: Vec<Group>,
    subgid: Vec<SubRange>,
    subuid: Vec<SubRange>,
}

/// The ids of a process, from its `/proc/<pid>/status`.
#[derive(Debug, PartialEq, Eq)]
struct Status {
    /// Real, effective, saved, file-system.
    uids: [u32; 4],
    gids: [u32; 4],
    groups: Vec<u32>,
}

fn lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .map(str::trim_end)
        .filter(|l| !l.trim_start().is_empty() && !l.trim_start().starts_with('#'))
}

fn ranges(text: &str) -> Result<Vec<SubRange>, ()> {
    let mut out = Vec::new();
    for line in lines(text) {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() != 3 {
            return Err(());
        }
        out.push(SubRange {
            id: f[0].to_owned(),
            start: f[1].parse().map_err(|_| ())?,
            count: f[2].parse().map_err(|_| ())?,
        });
    }
    Ok(out)
}

/// Whether `id` lies in a range of `list` that belongs to `user` (by name or
/// by uid).
fn in_ranges(list: &[SubRange], user: &RunUser, id: u32) -> bool {
    let uid = user.uid.to_string();
    list.iter().any(|r| {
        (r.id == user.name || r.id == uid)
            && u64::from(id) >= r.start
            && u64::from(id) - r.start < r.count
    })
}

/// Reads the numbers of a `Uid:` or `Gid:` line: exactly four.
fn four(line: &str) -> Option<[u32; 4]> {
    let v: Vec<u32> = line
        .split_whitespace()
        .map(str::parse)
        .collect::<Result<_, _>>()
        .ok()?;
    v.try_into().ok()
}

/// A task's `status` file, as bytes: the `Name:` line (and any other) may
/// hold anything, so only the `Uid:`, `Gid:` and `Groups:` lines are decoded.
/// All three must be there and parse: a status that cannot be read is not
/// "no groups".
fn parse_status(bytes: &[u8]) -> Option<Status> {
    let (mut uids, mut gids, mut groups) = (None, None, None);
    for line in bytes.split(|b| *b == b'\n') {
        if let Some(v) = line.strip_prefix(b"Uid:") {
            uids = Some(four(std::str::from_utf8(v).ok()?)?);
        } else if let Some(v) = line.strip_prefix(b"Gid:") {
            gids = Some(four(std::str::from_utf8(v).ok()?)?);
        } else if let Some(v) = line.strip_prefix(b"Groups:") {
            groups = Some(
                std::str::from_utf8(v)
                    .ok()?
                    .split_whitespace()
                    .map(str::parse)
                    .collect::<Result<Vec<u32>, _>>()
                    .ok()?,
            );
        }
    }
    Some(Status {
        uids: uids?,
        gids: gids?,
        groups: groups?,
    })
}

/// The ids one run user can act as: its own, its groups', and those of its
/// `/etc/subuid` and `/etc/subgid` ranges (`(start, count)`).
// For `ferrowarden-compose`, which shares this file with the installer.
#[allow(dead_code)]
#[derive(Debug, Clone)]
pub(crate) struct RunIds {
    pub name: String,
    pub uid: u32,
    pub gids: Vec<u32>,
    pub subuid: Vec<(u64, u64)>,
    pub subgid: Vec<(u64, u64)>,
}

// For `ferrowarden-compose`, which shares this file with the installer.
#[allow(dead_code)]
impl RunIds {
    /// Whether the user, or a container it runs, acts as `uid`.
    pub(crate) fn owns(&self, uid: u32) -> bool {
        self.uid == uid || within(&self.subuid, uid)
    }

    /// Whether the user, or a container it runs, has the group `gid`.
    pub(crate) fn in_group(&self, gid: u32) -> bool {
        self.gids.contains(&gid) || within(&self.subgid, gid)
    }
}

// For `ferrowarden-compose`, which shares this file with the installer.
#[allow(dead_code)]
fn within(ranges: &[(u64, u64)], id: u32) -> bool {
    let id = u64::from(id);
    ranges
        .iter()
        .any(|(start, n)| id >= *start && id - start < *n)
}

impl Accounts {
    /// Parses the five files' text. A line that does not parse is an error:
    /// a run user must not hide behind one.
    pub(crate) fn parse(
        passwd: &str,
        group: &str,
        subgid: &str,
        subuid: &str,
        shell: &str,
    ) -> Result<Self, ()> {
        let mut run_users = Vec::new();
        for line in lines(passwd) {
            let f: Vec<&str> = line.split(':').collect();
            if f.len() != 7 {
                return Err(());
            }
            if f[6] == shell {
                run_users.push(RunUser {
                    name: f[0].to_owned(),
                    uid: f[2].parse().map_err(|_| ())?,
                    gid: f[3].parse().map_err(|_| ())?,
                });
            }
        }
        let mut groups = Vec::new();
        for line in lines(group) {
            let f: Vec<&str> = line.split(':').collect();
            if f.len() != 4 {
                return Err(());
            }
            groups.push(Group {
                name: f[0].to_owned(),
                gid: f[2].parse().map_err(|_| ())?,
                members: f[3]
                    .split(',')
                    .filter(|m| !m.is_empty())
                    .map(str::to_owned)
                    .collect(),
            });
        }
        Ok(Self {
            run_users,
            groups,
            subgid: ranges(subgid)?,
            subuid: ranges(subuid)?,
        })
    }

    /// The gid of `name` if a file may be made readable by it. `Err` is a
    /// group that does not exist, is root's, or that a run user is in. The
    /// name decides the number; then **every** row with that number is
    /// looked at, whatever its name, because a second row for the same gid
    /// gives it members as much as the first.
    pub(crate) fn group_gid(&self, name: &str) -> Result<u32, ()> {
        let gid = self.groups.iter().find(|g| g.name == name).ok_or(())?.gid;
        if gid == 0 {
            return Err(());
        }
        for user in &self.run_users {
            if user.gid == gid
                || self
                    .groups
                    .iter()
                    .any(|g| g.gid == gid && g.members.contains(&user.name))
                || in_ranges(&self.subgid, user, gid)
            {
                return Err(());
            }
        }
        Ok(gid)
    }

    /// Every run user with all the ids it can act as, by the account files.
    // For `ferrowarden-compose`, which shares this file with the installer.
    #[allow(dead_code)]
    pub(crate) fn run_ids(&self) -> Vec<RunIds> {
        let ranges = |list: &[SubRange], user: &RunUser| {
            let uid = user.uid.to_string();
            list.iter()
                .filter(|r| r.id == user.name || r.id == uid)
                .map(|r| (r.start, r.count))
                .collect()
        };
        self.run_users
            .iter()
            .map(|u| RunIds {
                name: u.name.clone(),
                uid: u.uid,
                gids: std::iter::once(u.gid)
                    .chain(
                        self.groups
                            .iter()
                            .filter(|g| g.members.contains(&u.name))
                            .map(|g| g.gid),
                    )
                    .collect(),
                subuid: ranges(&self.subuid, u),
                subgid: ranges(&self.subgid, u),
            })
            .collect()
    }

    /// Whether `uid` is a run user's, or in a run user's `/etc/subuid` range.
    fn is_run_uid(&self, uid: u32) -> bool {
        self.run_users
            .iter()
            .any(|u| u.uid == uid || in_ranges(&self.subuid, u, uid))
    }

    /// Whether a live task of a run user (see the module comment) holds
    /// `gid`. `proc_root` is `/proc` (under `fs`'s root). A process or task
    /// that is gone while it is looked at is skipped; anything else that
    /// cannot be read, listed or parsed, or more than `max_entries` processes
    /// (or as many tasks in all), is `Err`: the group cannot be said to be
    /// free.
    pub(crate) fn process_holds(
        &self,
        fs: &Fs,
        proc_root: &Path,
        gid: u32,
        max_entries: usize,
    ) -> Result<bool, ()> {
        self.any_task(fs, proc_root, max_entries, &mut |status| {
            status.gids.contains(&gid) || status.groups.contains(&gid)
        })
    }

    /// Adds to each of `users` (from [`Self::run_ids`]) the groups that its
    /// live tasks hold, whatever the account files say now. `Err` as for
    /// [`Self::process_holds`].
    // For `ferrowarden-compose`, which shares this file with the installer.
    #[allow(dead_code)]
    pub(crate) fn add_live_groups(
        &self,
        fs: &Fs,
        proc_root: &Path,
        max_entries: usize,
        users: &mut [RunIds],
    ) -> Result<(), ()> {
        self.any_task(fs, proc_root, max_entries, &mut |status| {
            for user in users.iter_mut() {
                if status.uids.iter().any(|u| user.owns(*u)) {
                    for gid in status.gids.iter().chain(&status.groups) {
                        if !user.gids.contains(gid) {
                            user.gids.push(*gid);
                        }
                    }
                }
            }
            false
        })
        .map(|_| ())
    }

    /// Whether `is` holds for a live task of a run user. It is asked about
    /// each in turn, until it does.
    fn any_task(
        &self,
        fs: &Fs,
        proc_root: &Path,
        max_entries: usize,
        is: &mut dyn FnMut(&Status) -> bool,
    ) -> Result<bool, ()> {
        let names = fs.list_plain(proc_root, max_entries).map_err(|_| ())?;
        let mut tasks_left = max_entries;
        for name in names {
            // Only the numbered entries are processes.
            let Some(pid) = numbered(&name) else { continue };
            let task_dir = proc_root.join(pid).join("task");
            let tids = match fs.list_plain(&task_dir, tasks_left) {
                Ok(t) => t,
                // Ended since the listing.
                Err(WalkError::Missing) => continue,
                Err(_) => return Err(()),
            };
            tasks_left -= tids.len();
            for tid in tids {
                let Some(tid) = numbered(&tid) else { continue };
                let path = task_dir.join(tid).join("status");
                let bytes = match fs.read_plain(&path, MAX_FILE) {
                    Ok(Some(b)) => b,
                    // The thread ended since the listing.
                    Ok(None) => continue,
                    Err(_) => return Err(()),
                };
                let status = parse_status(&bytes).ok_or(())?;
                if status.uids.iter().any(|u| self.is_run_uid(*u)) && is(&status) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHELL: &str = "/usr/local/bin/ferrowarden-exec";

    fn passwd() -> String {
        format!(
            "root:x:0:0:root:/root:/bin/bash\n\
             # a comment\n\
             fwread:x:2001:2001::/home/fwread:{SHELL}\n\
             fwwrite:x:2002:2003::/home/fwwrite:{SHELL}\n\
             alice:x:1000:1000::/home/alice:/bin/bash\n"
        )
    }

    const GROUPS: &str = "root:x:0:\n\
        fwread:x:2001:\n\
        fwshared:x:2003:\n\
        fwsvc:x:3000:alice\n\
        fwtool:x:3001:alice,fwwrite\n\
        fwsub:x:4000:\n\
        fwsub2:x:5000:\n\
        alicegrp:x:1000:\n";

    const SUBGID: &str = "fwread:100000:65536\n2002:200000:100\nalice:300000:65536\n";

    fn accounts() -> Accounts {
        Accounts::parse(&passwd(), GROUPS, SUBGID, "", SHELL).unwrap()
    }

    #[test]
    fn an_unrelated_group_is_fine() {
        assert_eq!(accounts().group_gid("fwsvc"), Ok(3000));
        // A normal user's group is no business of the run users.
        assert_eq!(accounts().group_gid("alicegrp"), Ok(1000));
    }

    #[test]
    fn refuses_missing_and_root() {
        assert_eq!(accounts().group_gid("nope"), Err(()));
        assert_eq!(accounts().group_gid(""), Err(()));
        assert_eq!(accounts().group_gid("root"), Err(()));
    }

    #[test]
    fn refuses_a_primary_group_of_a_run_user() {
        assert_eq!(accounts().group_gid("fwread"), Err(()));
        assert_eq!(accounts().group_gid("fwshared"), Err(()));
    }

    #[test]
    fn refuses_a_supplementary_group_of_a_run_user() {
        assert_eq!(accounts().group_gid("fwtool"), Err(()));
    }

    #[test]
    fn refuses_a_subgid_range_of_a_run_user_by_name_or_uid() {
        // fwread's range, 100000..165536; and fwwrite's by uid, 200000..200100.
        let text = "fwr:x:100000:\nfwr2:x:165535:\nfwr3:x:165536:\nfwr4:x:99999:\n\
                    fww:x:200000:\nfww2:x:200099:\nfww3:x:200100:\n\
                    alice:x:300500:\n";
        let a = Accounts::parse(&passwd(), text, SUBGID, "", SHELL).unwrap();
        assert_eq!(a.group_gid("fwr"), Err(()));
        assert_eq!(a.group_gid("fwr2"), Err(()));
        assert_eq!(a.group_gid("fwr3"), Ok(165536));
        assert_eq!(a.group_gid("fwr4"), Ok(99999));
        assert_eq!(a.group_gid("fww"), Err(()));
        assert_eq!(a.group_gid("fww2"), Err(()));
        assert_eq!(a.group_gid("fww3"), Ok(200100));
        // alice is not a run user, so her range is hers.
        assert_eq!(a.group_gid("alice"), Ok(300500));
    }

    #[test]
    fn no_run_user_means_no_run_user_check() {
        let a = Accounts::parse("root:x:0:0::/root:/bin/sh\n", GROUPS, SUBGID, "", SHELL).unwrap();
        assert_eq!(a.group_gid("fwread"), Ok(2001));
    }

    #[test]
    fn a_line_that_does_not_parse_is_an_error() {
        assert!(Accounts::parse("short:x:1\n", GROUPS, "", "", SHELL).is_err());
        assert!(Accounts::parse(&passwd(), "g:x:notanumber:\n", "", "", SHELL).is_err());
        assert!(Accounts::parse(&passwd(), GROUPS, "a:1\n", "", SHELL).is_err());
        assert!(Accounts::parse(&passwd(), GROUPS, "a:b:c\n", "", SHELL).is_err());
        assert!(Accounts::parse(&passwd(), "g:x:1\n", "", "", SHELL).is_err());
    }

    #[test]
    fn an_empty_subgid_is_fine() {
        assert!(Accounts::parse(&passwd(), GROUPS, "", "", SHELL).is_ok());
    }

    #[test]
    fn a_subuid_line_that_does_not_parse_is_an_error() {
        for bad in ["a:1\n", "a:b:c\n", "a:1:2:3\n"] {
            assert!(
                Accounts::parse(&passwd(), GROUPS, "", bad, SHELL).is_err(),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn every_row_of_a_gid_counts_whatever_its_name() {
        // Two rows share gid 6000: the first names nobody, the second has a
        // run user. Asking for the first by name must still refuse.
        let text = "first:x:6000:\nsecond:x:6000:fwwrite\nthird:x:6001:\n";
        let a = Accounts::parse(&passwd(), text, "", "", SHELL).unwrap();
        assert_eq!(a.group_gid("first"), Err(()));
        assert_eq!(a.group_gid("second"), Err(()));
        assert_eq!(a.group_gid("third"), Ok(6001));
        // The other way round, and with a user who is not a run user.
        let text = "first:x:6000:alice\nsecond:x:6000:\n";
        let a = Accounts::parse(&passwd(), text, "", "", SHELL).unwrap();
        assert_eq!(a.group_gid("second"), Ok(6000));
        let text = "first:x:6000:\nsecond:x:6000:fwread\n";
        let a = Accounts::parse(&passwd(), text, "", "", SHELL).unwrap();
        assert_eq!(a.group_gid("first"), Err(()));
    }

    #[test]
    fn a_status_is_read_whole_or_not_at_all() {
        let parse = |t: &str| parse_status(t.as_bytes());
        let good = "Name:\tx\nUid:\t1\t2\t3\t4\nGid:\t5\t6\t7\t8\nGroups:\t9 10 \n";
        assert_eq!(
            parse(good),
            Some(Status {
                uids: [1, 2, 3, 4],
                gids: [5, 6, 7, 8],
                groups: vec![9, 10]
            })
        );
        // No groups at all is an empty `Groups:`.
        let none = "Uid:\t1\t1\t1\t1\nGid:\t1\t1\t1\t1\nGroups:\t\n";
        assert_eq!(parse(none).unwrap().groups, Vec::<u32>::new());
        for bad in [
            "",
            "Uid:\t1\t1\t1\t1\nGid:\t1\t1\t1\t1\n",
            "Uid:\t1\t1\t1\nGid:\t1\t1\t1\t1\nGroups:\t\n",
            "Uid:\t1\t1\t1\t1\t1\nGid:\t1\t1\t1\t1\nGroups:\t\n",
            "Uid:\t1\t1\t1\tx\nGid:\t1\t1\t1\t1\nGroups:\t\n",
            "Uid:\t1\t1\t1\t1\nGid:\t1\t1\t1\t1\nGroups:\t1 y\n",
            "Gid:\t1\t1\t1\t1\nGroups:\t\n",
        ] {
            assert_eq!(parse(bad), None, "{bad:?}");
        }
    }

    fn proc_tree(procs: &[(&str, Option<&str>)]) -> (tempfile::TempDir, Fs) {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::create_dir_all(root.join("proc")).unwrap();
        // One task per process, the leader (its tid is its pid).
        for (pid, status) in procs {
            let task = root.join("proc").join(pid).join("task").join(pid);
            std::fs::create_dir_all(&task).unwrap();
            if let Some(text) = status {
                std::fs::write(task.join("status"), text).unwrap();
            }
        }
        (dir, Fs::new(root, 0))
    }

    /// Another task of an existing process of [`proc_tree`].
    fn add_task(dir: &tempfile::TempDir, pid: &str, tid: &str, status: &[u8]) {
        let task = dir.path().join("proc").join(pid).join("task").join(tid);
        std::fs::create_dir_all(&task).unwrap();
        std::fs::write(task.join("status"), status).unwrap();
    }

    fn status(uids: [u32; 4], gids: [u32; 4], groups: &[u32]) -> String {
        let join = |v: &[u32]| v.iter().map(u32::to_string).collect::<Vec<_>>().join("\t");
        format!(
            "Name:\tx\nUid:\t{}\nGid:\t{}\nGroups:\t{}\n",
            join(&uids),
            join(&gids),
            groups
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(" ")
        )
    }

    fn accounts_with_subuid() -> Accounts {
        // fwread is uid 2001 (subuid by name below), fwwrite is uid 2002.
        Accounts::parse(
            &passwd(),
            GROUPS,
            SUBGID,
            "fwread:700000:100\n2002:800000:10\n",
            SHELL,
        )
        .unwrap()
    }

    fn holds(procs: &[(&str, Option<&str>)], gid: u32) -> Result<bool, ()> {
        let (_d, fs) = proc_tree(procs);
        accounts_with_subuid().process_holds(&fs, Path::new("/proc"), gid, 1000)
    }

    #[test]
    fn a_live_process_of_a_run_user_that_holds_the_group_is_found() {
        let g = 7777;
        // Each of the four uids, and each of the four gids and the groups.
        for slot in 0..4 {
            let mut ids = [5000; 4];
            ids[slot] = 2001;
            let text = status(ids, [1, 1, 1, 1], &[g]);
            assert_eq!(holds(&[("10", Some(&text))], g), Ok(true), "slot {slot}");
        }
        for gi in 0..4 {
            let mut gids = [1; 4];
            gids[gi] = g;
            let text = status([2002; 4], gids, &[]);
            assert_eq!(holds(&[("10", Some(&text))], g), Ok(true), "gid {gi}");
        }
        // A subuid range, by name and by uid, and its edges.
        for (case, (id, want)) in [
            (700_000, true),
            (700_099, true),
            (700_100, false),
            (699_999, false),
            (800_009, true),
            (800_010, false),
        ]
        .into_iter()
        .enumerate()
        {
            let text = status([id; 4], [1; 4], &[g]);
            assert_eq!(holds(&[("10", Some(&text))], g), Ok(want), "case {case}");
        }
    }

    #[test]
    fn the_groups_of_live_tasks_are_added_to_their_user_only() {
        let a = accounts_with_subuid();
        let mut users = a.run_ids();
        let has = |users: &[RunIds], uid: u32, gid: u32| {
            users.iter().any(|u| u.uid == uid && u.in_group(gid))
        };
        let of_run_user = status([2002; 4], [1; 4], &[7777]);
        let of_other = status([1000; 4], [1; 4], &[8888]);
        let (_d, fs) = proc_tree(&[("10", Some(&of_run_user)), ("11", Some(&of_other))]);
        assert!(!has(&users, 2002, 7777));
        a.add_live_groups(&fs, Path::new("/proc"), 1000, &mut users)
            .unwrap();
        assert!(has(&users, 2002, 7777));
        assert!(!has(&users, 2001, 7777));
        assert!(users.iter().all(|u| !u.in_group(8888)));
        let (_d, fs) = proc_tree(&[("10", Some("garbage\n"))]);
        assert!(a
            .add_live_groups(&fs, Path::new("/proc"), 1000, &mut users)
            .is_err());
    }

    #[test]
    fn a_process_of_someone_else_or_without_the_group_is_not_a_holder() {
        let g = 7777;
        let other = status([1000; 4], [g; 4], &[g]);
        let without = status([2002; 4], [1; 4], &[1, 2, 3]);
        assert_eq!(
            holds(&[("1", Some(&other)), ("2", Some(&without))], g),
            Ok(false)
        );
        // Entries that are not processes are not looked at.
        let (d, fs) = proc_tree(&[]);
        std::fs::write(d.path().join("proc/cpuinfo"), "x").unwrap();
        std::fs::create_dir_all(d.path().join("proc/self")).unwrap();
        assert_eq!(
            accounts_with_subuid().process_holds(&fs, Path::new("/proc"), g, 1000),
            Ok(false)
        );
    }

    #[test]
    fn a_process_that_ended_is_skipped_and_a_status_that_is_bad_is_not() {
        let g = 7777;
        let held = status([2002; 4], [1; 4], &[g]);
        // No status file in its directory: it ended while being looked at.
        assert_eq!(holds(&[("5", None)], g), Ok(false));
        assert_eq!(holds(&[("5", None), ("6", Some(&held))], g), Ok(true));
        // Unreadable text refuses, even next to a clean process.
        assert_eq!(holds(&[("5", Some("garbage\n"))], g), Err(()));
        assert_eq!(
            holds(
                &[
                    ("5", Some("Uid:\t1\nGid:\t1\nGroups:\t\n")),
                    ("6", Some(&held))
                ],
                9
            ),
            Err(())
        );
    }

    #[test]
    fn a_thread_that_is_not_the_leader_counts() {
        let g = 7777;
        // The leader (tid 10) holds nothing and belongs to nobody; thread 11
        // is a run user's and holds the group.
        let clean = status([1000; 4], [1; 4], &[]);
        let held = status([2002; 4], [1; 4], &[g]);
        let (d, fs) = proc_tree(&[("10", Some(&clean))]);
        let a = accounts_with_subuid();
        assert_eq!(a.process_holds(&fs, Path::new("/proc"), g, 1000), Ok(false));
        add_task(&d, "10", "11", held.as_bytes());
        assert_eq!(a.process_holds(&fs, Path::new("/proc"), g, 1000), Ok(true));
        // Thread credentials differ in each of the ways: only the uid, only a
        // gid, only the groups.
        let (d, fs) = proc_tree(&[("20", Some(&clean))]);
        add_task(
            &d,
            "20",
            "21",
            status([1000, 1000, 1000, 2001], [1; 4], &[g]).as_bytes(),
        );
        assert_eq!(a.process_holds(&fs, Path::new("/proc"), g, 1000), Ok(true));
        let (d, fs) = proc_tree(&[("30", Some(&clean))]);
        add_task(
            &d,
            "30",
            "31",
            status([2002; 4], [1, 1, g, 1], &[]).as_bytes(),
        );
        assert_eq!(a.process_holds(&fs, Path::new("/proc"), g, 1000), Ok(true));
        // A bad status in a later thread refuses.
        let (d, fs) = proc_tree(&[("40", Some(&clean))]);
        add_task(&d, "40", "41", b"garbage\n");
        assert_eq!(a.process_holds(&fs, Path::new("/proc"), g, 1000), Err(()));
    }

    #[test]
    fn a_task_that_ended_is_skipped_and_an_unlistable_task_directory_is_not() {
        use std::os::unix::fs::PermissionsExt;
        let g = 7777;
        let held = status([2002; 4], [1; 4], &[g]);
        let a = accounts_with_subuid();
        // A process with no `task` directory at all ended: skipped. So is a
        // task directory without a status.
        let (d, fs) = proc_tree(&[("5", Some(&held))]);
        std::fs::create_dir_all(d.path().join("proc/6")).unwrap();
        std::fs::create_dir_all(d.path().join("proc/7/task/7")).unwrap();
        std::fs::remove_dir_all(d.path().join("proc/5")).unwrap();
        assert_eq!(a.process_holds(&fs, Path::new("/proc"), g, 1000), Ok(false));
        // A `task` that is there but cannot be listed cannot be called free.
        // (Running as root, a mode does not stop the listing: skip then.)
        let (d, fs) = proc_tree(&[("8", Some(&held))]);
        let task = d.path().join("proc/8/task");
        std::fs::set_permissions(&task, std::fs::Permissions::from_mode(0o000)).unwrap();
        let unreadable = std::fs::read_dir(&task).is_err();
        let got = a.process_holds(&fs, Path::new("/proc"), 1, 1000);
        std::fs::set_permissions(&task, std::fs::Permissions::from_mode(0o755)).unwrap();
        if unreadable {
            assert_eq!(got, Err(()));
        }
        // A `task` that is a file, not a directory, is not a listing either.
        let (d, fs) = proc_tree(&[("9", Some(&held))]);
        std::fs::remove_dir_all(d.path().join("proc/9/task")).unwrap();
        std::fs::write(d.path().join("proc/9/task"), b"x").unwrap();
        assert_eq!(a.process_holds(&fs, Path::new("/proc"), 1, 1000), Err(()));
    }

    #[test]
    fn a_status_that_is_not_utf8_is_read_by_its_credential_lines() {
        let g = 7777;
        // A non-UTF-8 `Name:` (a process name can be any bytes).
        let mut text = b"Name:\tbad\xff\xfe\n".to_vec();
        text.extend_from_slice(status([2002; 4], [1; 4], &[g]).as_bytes());
        let (d, fs) = proc_tree(&[("10", None)]);
        add_task(&d, "10", "10", &text);
        let a = accounts_with_subuid();
        assert_eq!(a.process_holds(&fs, Path::new("/proc"), g, 1000), Ok(true));
        assert_eq!(a.process_holds(&fs, Path::new("/proc"), 5, 1000), Ok(false));
        assert!(parse_status(&text).is_some());
        // Non-UTF-8 in a credential line, and missing credential lines, refuse.
        let bad = b"Uid:\t1\t1\t1\t\xff\nGid:\t1\t1\t1\t1\nGroups:\t\n";
        assert_eq!(parse_status(bad), None);
        assert_eq!(parse_status(b"Name:\tbad\xff\n"), None);
        let no_groups = b"Name:\tbad\xff\nUid:\t1\t1\t1\t1\nGid:\t1\t1\t1\t1\n";
        assert_eq!(parse_status(no_groups), None);
    }

    #[test]
    fn no_proc_and_too_many_processes_cannot_say() {
        let (_d, fs) = proc_tree(&[]);
        let a = accounts_with_subuid();
        assert_eq!(a.process_holds(&fs, Path::new("/nowhere"), 1, 10), Err(()));
        let clean = status([1000; 4], [1; 4], &[]);
        let (_d, fs) = proc_tree(&[
            ("1", Some(&clean)),
            ("2", Some(&clean)),
            ("3", Some(&clean)),
        ]);
        assert_eq!(a.process_holds(&fs, Path::new("/proc"), 9, 3), Ok(false));
        assert_eq!(a.process_holds(&fs, Path::new("/proc"), 9, 2), Err(()));
        // The tasks of all the processes together are bounded too.
        let (d, fs) = proc_tree(&[("1", Some(&clean))]);
        add_task(&d, "1", "2", clean.as_bytes());
        add_task(&d, "1", "3", clean.as_bytes());
        assert_eq!(a.process_holds(&fs, Path::new("/proc"), 9, 3), Ok(false));
        assert_eq!(a.process_holds(&fs, Path::new("/proc"), 9, 2), Err(()));
    }
}
