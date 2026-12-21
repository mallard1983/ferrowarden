//! The host checks on a made-up tree that the test's own user owns, with
//! run users that are given as ids and need not exist.

use std::os::unix::fs::{symlink, PermissionsExt};

use super::*;
use crate::compose::conf;

const RUN_UID: u32 = 3_000_001;
const RUN_GID: u32 = 3_000_002;
const SUB_UID: u64 = 3_100_000;

struct Tree {
    _d: tempfile::TempDir,
    root: std::path::PathBuf,
    reg: Registration,
    users: Vec<RunIds>,
    lists: Vec<ProtectedList>,
    written: Vec<String>,
    mounts: Mounts,
    trusted_uid: u32,
    write_uid: Option<u32>,
    running: bool,
}

fn uid() -> u32 {
    // SAFETY: no arguments, cannot fail.
    unsafe { libc::geteuid() }
}

fn mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

const REG: &str = "target a\ndirectory /srv/app\ncompose /srv/app/compose.yml\n\
                   env /srv/app/.env\nroot /srv/app\ndata /srv/media\n";

impl Tree {
    fn new() -> Self {
        let d = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(d.path()).unwrap();
        let t = Self {
            root,
            _d: d,
            reg: conf::Registration::parse("app", REG).unwrap(),
            users: vec![RunIds {
                name: "fwrun".into(),
                uid: RUN_UID,
                gids: vec![RUN_GID],
                subuid: vec![(SUB_UID, 65536)],
                subgid: vec![],
            }],
            lists: Vec::new(),
            written: vec!["/srv/app/.env".into()],
            // `nosuid`, as a host whose projects may write anywhere must be.
            mounts: Mounts::parse(b"1 0 8:1 / / rw,nosuid - ext4 x rw\n").unwrap(),
            trusted_uid: uid(),
            write_uid: None,
            running: false,
        };
        mode(&t.root, 0o755);
        for dir in ["/srv/app/data", "/srv/app/conf/sub", "/srv/media"] {
            t.dir(dir);
        }
        t.file("/srv/app/compose.yml", 0o644);
        t.file("/srv/app/.env", 0o600);
        t.file("/srv/app/conf/a.conf", 0o644);
        t
    }

    fn at(&self, path: &str) -> std::path::PathBuf {
        self.root.join(path.trim_start_matches('/'))
    }

    fn dir(&self, path: &str) {
        let mut at = self.root.clone();
        for name in path.trim_start_matches('/').split('/') {
            at.push(name);
            if !at.exists() {
                std::fs::create_dir(&at).unwrap();
                mode(&at, 0o755);
            }
        }
    }

    fn file(&self, path: &str, m: u32) {
        std::fs::write(self.at(path), b"x").unwrap();
        mode(&self.at(path), m);
    }

    fn fs(&self) -> HostFs<'_> {
        HostFs {
            fs_root: &self.root,
            trusted_uid: self.trusted_uid,
            reg: &self.reg,
            write_uid: self.write_uid,
            users: &self.users,
            lists: &self.lists,
            written: &self.written,
            own_dirs: &["/var/lib/ferrowarden-compose"],
            mounts: &self.mounts,
            deadline: Instant::now() + CHECK_TIME,
            entries: std::cell::Cell::new(0),
            running: self.running,
        }
    }

    fn bind(&self, source: &str, read_only: bool) -> Result<BindFacts, &'static str> {
        self.fs().bind(source, read_only).map_err(|r| r.0)
    }

    fn refused(&self, source: &str, why: &str) {
        assert_eq!(self.bind(source, true).err(), Some(why), "{source}");
    }
}

#[test]
fn a_directory_of_the_project_passes() {
    let t = Tree::new();
    let f = t.bind("/srv/app/data", false).unwrap();
    assert!(!f.covers_input);
    // Mode 0755 all the way down: a run user can read it.
    assert!(f.readable_by_run_user);
    mode(&t.at("/srv/app/data"), 0o700);
    assert!(!t.bind("/srv/app/data", false).unwrap().readable_by_run_user);
    // Behind a closed directory it does not matter what its own mode is.
    mode(&t.at("/srv/app/data"), 0o755);
    mode(&t.at("/srv/app"), 0o700);
    assert!(!t.bind("/srv/app/data", false).unwrap().readable_by_run_user);
}

#[test]
fn what_is_kept_is_kept_where_a_link_leads_too() {
    let mut t = Tree::new();
    t.dir("/srv/app/homes/ann");
    t.dir("/srv/app/keys/deep");
    let sources = ["/srv/app/homes", "/srv/app/homes/ann"];
    let keys = ["/srv/app/keys", "/srv/app/keys/deep"];
    for source in sources.iter().chain(&keys) {
        assert!(t.bind(source, true).is_ok(), "{source}");
    }
    // A system directory that is a link, as `/home` is on some hosts.
    symlink(t.at("/srv/app/homes"), t.at("/home")).unwrap();
    // A protected path through one, and one that nobody has made yet.
    symlink(t.at("/srv/app/keys"), t.at("/keys")).unwrap();
    for running in [false, true] {
        t.running = running;
        for source in sources {
            t.refused(source, reason::MOUNT_SYSTEM);
        }
        for path in ["/keys", "/keys/deep/later"] {
            let text = format!(r#"{{"protected":["{path}"]}}"#);
            t.lists = vec![ProtectedList::parse(text.as_bytes()).unwrap()];
            for source in keys {
                t.refused(source, reason::MOUNT_PROTECTED);
            }
        }
        t.lists.clear();
        t.written.push("/keys/deep/file".into());
        t.refused(keys[1], reason::MOUNT_PROTECTED);
        t.written.pop();
        assert!(t.bind(keys[1], true).is_ok());
        assert!(t.bind("/srv/app/data", true).is_ok());
    }
}

#[test]
fn a_writable_bind_must_be_nosuid_and_so_must_every_mount_under_it() {
    let mut t = Tree::new();
    t.dir("/srv/app/data/disk");
    for (mountinfo, writable_ok) in [
        // The root itself is not `nosuid`.
        ("1 0 8:1 / / rw,relatime - ext4 x rw\n", false),
        // A mount of its own that is.
        (
            "1 0 8:1 / / rw - ext4 x rw\n2 1 8:2 / /srv/app/data rw,nosuid,nodev - ext4 y rw\n",
            true,
        ),
        // A mount under it that is not.
        (
            "1 0 8:1 / / rw,nosuid - ext4 x rw\n2 1 8:2 / /srv/app/data/disk rw - ext4 y rw\n",
            false,
        ),
        // `nosuid` of the file system is not the mount's.
        ("1 0 8:1 / / rw - ext4 x rw,nosuid\n", false),
        // A `nosuid` bind of a disk that is also mounted without it: what a
        // container leaves there runs set-user-ID from `/mnt/disk/data`.
        (
            "1 0 8:1 / / rw,nosuid - ext4 x rw\n2 1 8:2 / /mnt/disk rw - ext4 y rw\n\
             3 1 8:2 /data /srv/app/data rw,nosuid - ext4 y rw\n",
            false,
        ),
        (
            "1 0 8:1 / / rw,nosuid - ext4 x rw\n2 1 8:2 / /mnt/disk rw,nosuid - ext4 y rw\n\
             3 1 8:2 /data /srv/app/data rw,nosuid - ext4 y rw\n",
            true,
        ),
    ] {
        t.mounts = Mounts::parse(mountinfo.as_bytes()).unwrap();
        let writable = t.bind("/srv/app/data", false).err();
        if writable_ok {
            assert_eq!(writable, None, "{mountinfo}");
        } else {
            assert_eq!(writable, Some(reason::BIND_NOT_NOSUID), "{mountinfo}");
        }
        // Read-only, it does not matter.
        assert!(t.bind("/srv/app/data", true).is_ok(), "{mountinfo}");
        // A recheck of a running project asks too.
        t.running = true;
        assert_eq!(
            t.bind("/srv/app/data", false).err(),
            writable,
            "{mountinfo}"
        );
        t.running = false;
    }
    // A file is no different from a directory.
    t.file("/srv/app/data/f", 0o644);
    t.mounts = Mounts::parse(b"1 0 8:1 / / rw - ext4 x rw\n").unwrap();
    assert_eq!(
        t.bind("/srv/app/data/f", false).err(),
        Some(reason::BIND_NOT_NOSUID)
    );
    assert!(t.bind("/srv/app/data/f", true).is_ok());
}

#[test]
fn the_source_lies_under_a_root() {
    let t = Tree::new();
    t.dir("/srv/other");
    t.refused("/srv/other", reason::MOUNT_OUTSIDE_ROOTS);
    t.refused("/srv", reason::MOUNT_OUTSIDE_ROOTS);
    t.refused("/etc", reason::MOUNT_OUTSIDE_ROOTS);
    t.refused("/srv/app/../other", reason::MOUNT_SOURCE_UNSAFE);
    assert!(t.bind("/srv/media", false).is_ok());
}

#[test]
fn a_mount_never_shows_a_protected_file() {
    let mut t = Tree::new();
    t.refused("/srv/app", reason::MOUNT_PROTECTED);
    t.refused("/srv/app/.env", reason::MOUNT_PROTECTED);
    // One the operator lists, in the directory or around it.
    t.lists = vec![ProtectedList::parse(br#"{"protected":["/srv/app/**/key"]}"#).unwrap()];
    t.refused("/srv/app/data", reason::MOUNT_PROTECTED);
    t.lists = vec![ProtectedList::parse(br#"{"protected":["/srv/app/conf"]}"#).unwrap()];
    t.refused("/srv/app/conf/sub", reason::MOUNT_PROTECTED);
    assert!(t.bind("/srv/app/data", true).is_ok());
    // Under another name.
    t.mounts = Mounts::parse(
        b"1 0 8:1 / / rw - ext4 x rw\n2 1 8:1 /srv/app/conf /srv/app/data rw - ext4 x rw\n",
    )
    .unwrap();
    t.refused("/srv/app/data", reason::MOUNT_PROTECTED);
}

#[test]
fn a_mount_never_shows_the_system_under_another_name() {
    let mut t = Tree::new();
    for inside in ["/etc", "/var/lib/ferrowarden-compose/x", "/run"] {
        t.mounts = Mounts::parse(
            format!("1 0 8:1 / / rw - ext4 x rw\n2 1 8:1 {inside} /srv/app/data rw - ext4 x rw\n")
                .as_bytes(),
        )
        .unwrap();
        t.refused("/srv/app/data", reason::MOUNT_SYSTEM);
    }
}

#[test]
fn what_a_run_user_can_change_is_not_mounted() {
    let t = Tree::new();
    mode(&t.at("/srv/app/conf/a.conf"), 0o666);
    t.refused("/srv/app/conf", reason::MOUNT_CHANGEABLE);
    mode(&t.at("/srv/app/conf/a.conf"), 0o644);
    assert!(t.bind("/srv/app/conf", true).is_ok());
    mode(&t.at("/srv/app/conf/sub"), 0o777);
    t.refused("/srv/app/conf", reason::MOUNT_CHANGEABLE);
    // The tree of a data directory is not walked; its own mode counts.
    t.file("/srv/media/film", 0o666);
    assert!(t.bind("/srv/media", true).is_ok());
    mode(&t.at("/srv/media"), 0o777);
    t.refused("/srv/media", reason::MOUNT_CHANGEABLE);
}

#[test]
fn owners_and_groups_of_run_users_count_and_the_write_user_does_not() {
    let user = |uid, gids: Vec<u32>| RunIds {
        name: "u".into(),
        uid,
        gids,
        subuid: vec![],
        subgid: vec![],
    };
    let mut t = Tree::new();
    // The tree belongs to the test's user; as a run user it can change it.
    t.users = vec![user(uid(), vec![])];
    t.refused("/srv/app/conf", reason::MOUNT_CHANGEABLE);
    t.write_uid = Some(uid());
    assert!(t.bind("/srv/app/conf", true).is_ok());
    // By group.
    // SAFETY: no arguments, cannot fail.
    let gid = unsafe { libc::getegid() };
    t.write_uid = None;
    t.users = vec![user(RUN_UID, vec![gid])];
    assert!(t.bind("/srv/app/conf", true).is_ok());
    mode(&t.at("/srv/app/conf/a.conf"), 0o664);
    t.refused("/srv/app/conf", reason::MOUNT_CHANGEABLE);
}

#[test]
fn links_devices_and_open_parents_are_refused() {
    let t = Tree::new();
    symlink(t.at("/srv/media"), t.at("/srv/app/link")).unwrap();
    t.refused("/srv/app/link", reason::MOUNT_SOURCE_UNSAFE);
    t.refused("/srv/app/link/x", reason::MOUNT_SOURCE_UNSAFE);
    t.refused("/srv/app/none", reason::MOUNT_SOURCE_MISSING);
    let fifo = cstring(t.at("/srv/app/conf/fifo").as_os_str()).unwrap();
    // SAFETY: a NUL-terminated path that outlives the call.
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    t.refused("/srv/app/conf", reason::MOUNT_SPECIAL_FILE);
    t.refused("/srv/app/conf/fifo", reason::MOUNT_SPECIAL_FILE);
    mode(&t.at("/srv/app"), 0o777);
    t.refused("/srv/app/data", reason::MOUNT_PARENT_NOT_ROOT);
}

#[test]
fn only_root_may_own_what_is_above_a_bind_source() {
    let mut t = Tree::new();
    // The whole tree belongs to the write user now, and root is someone else.
    t.trusted_uid = RUN_UID;
    t.write_uid = Some(uid());
    for running in [false, true] {
        t.running = running;
        t.refused("/srv/app/conf", reason::MOUNT_PARENT_NOT_ROOT);
        t.refused("/srv/app/conf/a.conf", reason::MOUNT_PARENT_NOT_ROOT);
    }
    // It may still own an input, and the directories above one.
    assert!(t.fs().read_input("/srv/app/compose.yml").is_ok());
}

#[test]
fn a_recheck_walks_to_the_source_again() {
    let mut t = Tree::new();
    t.dir("/srv/app/conf/html");
    let html = "/srv/app/conf/html";
    for running in [false, true] {
        t.running = running;
        assert!(t.bind(html, true).is_ok());
        // Replaced by a link, or a directory above it was.
        std::fs::rename(t.at(html), t.at("/srv/app/conf/was")).unwrap();
        symlink("/", t.at(html)).unwrap();
        t.refused(html, reason::MOUNT_SOURCE_UNSAFE);
        std::fs::remove_file(t.at(html)).unwrap();
        std::fs::rename(t.at("/srv/app/conf/was"), t.at(html)).unwrap();
        std::fs::rename(t.at("/srv/app/conf"), t.at("/srv/app/was")).unwrap();
        symlink("was", t.at("/srv/app/conf")).unwrap();
        t.refused(html, reason::MOUNT_SOURCE_UNSAFE);
        std::fs::remove_file(t.at("/srv/app/conf")).unwrap();
        std::fs::rename(t.at("/srv/app/was"), t.at("/srv/app/conf")).unwrap();
        // Someone else can change a directory above it.
        mode(&t.at("/srv/app/conf"), 0o775);
        t.refused(html, reason::MOUNT_PARENT_NOT_ROOT);
        mode(&t.at("/srv/app/conf"), 0o755);
    }
}

#[test]
fn a_mount_that_holds_an_input_says_so() {
    let mut t = Tree::new();
    t.written.clear();
    assert!(t.bind("/srv/app", true).unwrap().covers_input);
    assert!(!t.bind("/srv/app/conf", true).unwrap().covers_input);
}

#[test]
fn a_writable_mount_holds_nothing_the_system_runs() {
    let t = Tree::new();
    t.dir("/etc/systemd/system");
    let unit = t.at("/etc/systemd/system/x.service");
    let says = |text: &str| std::fs::write(&unit, text).unwrap();
    says("[Service]\nExecStart=/srv/app/data2/run\n");
    assert!(t.bind("/srv/app/data", false).is_ok());
    says("[Service]\nExecStart=/srv/app/data/run --x\n");
    assert_eq!(
        t.bind("/srv/app/data", false).err(),
        Some(reason::MOUNT_RUN_BY_SYSTEM)
    );
    assert!(t.bind("/srv/app/data", true).is_ok());
    // A unit that leads to a file of the kernel's is not read.
    std::fs::remove_file(&unit).unwrap();
    symlink("/proc/version", &unit).unwrap();
    assert_eq!(
        t.bind("/srv/app/data", false).err(),
        Some(reason::HOST_UNREADABLE)
    );
    // A masked one says nothing.
    std::fs::remove_file(&unit).unwrap();
    symlink("/dev/null", &unit).unwrap();
    assert!(t.bind("/srv/app/data", false).is_ok());
}

#[test]
fn a_recheck_looks_at_what_is_shown_only() {
    let mut t = Tree::new();
    t.running = true;
    mode(&t.at("/srv/app/data"), 0o777);
    assert!(t.bind("/srv/app/data", false).is_ok());
    assert!(t.bind("/srv/app/gone", false).is_ok());
    t.refused("/srv/app", reason::MOUNT_PROTECTED);
}

#[test]
fn inputs_are_closed_files_with_one_name() {
    let t = Tree::new();
    let read = |t: &Tree| t.fs().read_input("/srv/app/compose.yml").map_err(|r| r.0);
    assert_eq!(&read(&t).ok().unwrap().content[..], b"x");
    mode(&t.at("/srv/app/compose.yml"), 0o664);
    assert_eq!(read(&t).err(), Some(reason::INPUT_UNSAFE));
    mode(&t.at("/srv/app/compose.yml"), 0o644);
    std::fs::hard_link(t.at("/srv/app/compose.yml"), t.at("/srv/media/second")).unwrap();
    assert_eq!(read(&t).err(), Some(reason::INPUT_UNSAFE));
    std::fs::remove_file(t.at("/srv/media/second")).unwrap();
    mode(&t.at("/srv"), 0o775);
    assert_eq!(read(&t).err(), Some(reason::INPUT_UNSAFE));
    mode(&t.at("/srv"), 0o755);
    std::fs::write(t.at("/srv/app/compose.yml"), vec![b'x'; MAX_INPUT + 1]).unwrap();
    assert_eq!(read(&t).err(), Some(reason::INPUT_UNUSABLE));
    std::fs::remove_file(t.at("/srv/app/compose.yml")).unwrap();
    assert_eq!(read(&t).err(), Some(reason::INPUT_UNUSABLE));
}

#[test]
fn a_changed_input_is_not_the_same() {
    let t = Tree::new();
    let path = "/srv/app/compose.yml";
    let read = || t.fs().read_input(path).ok().unwrap();
    let first = read();
    assert!(first.same(&read()));
    std::fs::write(t.at(path), b"y").unwrap();
    assert!(!first.same(&read()));
}

#[test]
fn a_written_file_with_a_second_name_is_refused() {
    let mut t = Tree::new();
    t.written.push("/srv/app/not-there".into());
    assert!(t.fs().written_have_one_name().is_ok());
    std::fs::hard_link(t.at("/srv/app/.env"), t.at("/srv/media/copy")).unwrap();
    assert_eq!(
        t.fs().written_have_one_name().err().map(|r| r.0),
        Some(reason::PROTECTED_FILE_LINKED)
    );
}

#[test]
fn a_wildcard_matches_a_file_under_another_name() {
    let mut t = Tree::new();
    t.dir("/srv/media/pics/alias");
    t.mounts = Mounts::parse(
        b"1 0 8:1 / / rw - ext4 x rw\n2 1 8:1 /srv/x/app /srv/media/pics/alias rw - ext4 x rw\n",
    )
    .unwrap();
    let list = |p: &str| vec![ProtectedList::from_texts(vec![p.into()]).unwrap()];
    t.lists = list("/srv/*/app/.env");
    // The mount itself, and a directory above it.
    t.refused("/srv/media/pics/alias", reason::MOUNT_PROTECTED);
    t.refused("/srv/media/pics", reason::MOUNT_PROTECTED);
    t.lists = list("/srv/*/other/.env");
    assert!(t.bind("/srv/media/pics", true).is_ok());
}

/// An input is protected under every name the mount table gives it, and where
/// a link in a protected path leads: a list or a record that names the file
/// by another name still covers it.
#[test]
fn an_input_is_protected_under_any_name() {
    let mut t = Tree::new();
    t.written.clear();
    t.dir("/srv/app/keys");
    let input = "/srv/app/keys/db.env";
    t.file(input, 0o600);
    let protected = |t: &Tree| t.fs().protected(input).map_err(|r| r.0);
    assert_eq!(protected(&t), Ok(false));
    // The same files at /srv/vault/keys: listed or written there.
    t.mounts = Mounts::parse(
        b"1 0 8:1 / / rw - ext4 x rw\n2 1 8:1 /srv/vault/keys /srv/app/keys rw - ext4 x rw\n",
    )
    .unwrap();
    assert_eq!(protected(&t), Ok(false));
    t.lists = vec![ProtectedList::from_texts(vec!["/srv/vault/keys/*".into()]).unwrap()];
    assert_eq!(protected(&t), Ok(true));
    t.lists.clear();
    t.written.push("/srv/vault/keys/db.env".into());
    assert_eq!(protected(&t), Ok(true));
    t.written.clear();
    t.mounts = Mounts::parse(b"1 0 8:1 / / rw - ext4 x rw\n").unwrap();
    // A protected path through a link that leads to it.
    symlink(t.at("/srv/app/keys"), t.at("/keys")).unwrap();
    t.lists = vec![ProtectedList::from_texts(vec!["/keys/db.env".into()]).unwrap()];
    assert_eq!(protected(&t), Ok(true));
    t.lists.clear();
    t.written.push("/keys/db.env".into());
    assert_eq!(protected(&t), Ok(true));
    t.written.clear();
    assert_eq!(protected(&t), Ok(false));
}
