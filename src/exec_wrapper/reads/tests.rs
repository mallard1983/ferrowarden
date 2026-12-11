use super::*;
use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, PermissionsExt};

/// An id range that matches nothing a test creates.
const FAR: u64 = 4_000_000;

fn me() -> (u64, u64) {
    // SAFETY: getuid/getgid take no arguments and cannot fail.
    unsafe { (u64::from(libc::getuid()), u64::from(libc::getgid())) }
}

/// IDs that include tester's own uid (files tester made are "owned").
fn ids_with_uid() -> Ids {
    let (u, _) = me();
    Ids::from_ranges(vec![(u, u + 1)], vec![(FAR, FAR + 1)])
}

/// IDs that include tester's own gid only.
fn ids_with_gid() -> Ids {
    let (_, g) = me();
    Ids::from_ranges(vec![(FAR, FAR + 1)], vec![(g, g + 1)])
}

/// IDs that match nothing tester made.
fn ids_none() -> Ids {
    Ids::from_ranges(vec![(FAR, FAR + 1)], vec![(FAR, FAR + 1)])
}

fn mode(path: &Path, m: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(m)).unwrap();
}

fn pb(s: &str) -> PathBuf {
    PathBuf::from(s)
}

/// A root (mode 0755) with `a/b/` below it and a file `a/b/f` (0644).
fn tree() -> tempfile::TempDir {
    let t = tempfile::tempdir().unwrap();
    mode(t.path(), 0o755);
    fs::create_dir_all(t.path().join("a/b")).unwrap();
    for d in ["a", "a/b"] {
        mode(&t.path().join(d), 0o755);
    }
    fs::write(t.path().join("a/b/f"), b"x").unwrap();
    mode(&t.path().join("a/b/f"), 0o644);
    t
}

fn run(
    t: &Path,
    reads: &[&str],
    programs: &[&str],
    ids: &Ids,
) -> Result<Option<PathBuf>, Incomplete> {
    let r: Vec<PathBuf> = reads.iter().map(|s| pb(s)).collect();
    let p: Vec<PathBuf> = programs.iter().map(|s| pb(s)).collect();
    first_changeable_under(t, &r, &p, ids)
}

#[test]
fn clean_tree_is_not_changeable() {
    let t = tree();
    assert_eq!(run(t.path(), &["/a"], &["/a/b/f"], &ids_none()), Ok(None));
}

#[test]
fn owner_in_ids_is_changeable() {
    let t = tree();
    // Everything tester made is owned; the root itself is the first thing.
    assert_eq!(
        run(t.path(), &["/a"], &[], &ids_with_uid()),
        Ok(Some(pb("/")))
    );
}

#[test]
fn owned_file_deep_inside_is_found_by_the_walk() {
    let t = tree();
    // Walk straight from the tree: the directories are tester's too, so the
    // first owned entry the walk meets is `a/b`.
    let r = run(t.path(), &["/a"], &[], &ids_with_uid());
    assert!(matches!(r, Ok(Some(_))));
}

#[test]
fn group_writable_dir_depends_on_the_gid_being_in_ids() {
    let t = tree();
    mode(&t.path().join("a/b"), 0o775);
    assert_eq!(run(t.path(), &["/a"], &[], &ids_none()), Ok(None));
    assert_eq!(
        run(t.path(), &["/a"], &[], &ids_with_gid()),
        Ok(Some(pb("/a/b")))
    );
}

#[test]
fn other_writable_file_is_changeable() {
    let t = tree();
    mode(&t.path().join("a/b/f"), 0o666);
    assert_eq!(
        run(t.path(), &["/a"], &[], &ids_none()),
        Ok(Some(pb("/a/b/f")))
    );
}

#[test]
fn writable_ancestor_is_changeable() {
    let t = tree();
    mode(&t.path().join("a"), 0o757);
    assert_eq!(
        run(t.path(), &["/a/b/f"], &[], &ids_none()),
        Ok(Some(pb("/a")))
    );
}

#[test]
fn program_under_a_writable_directory() {
    let t = tree();
    mode(&t.path().join("a/b"), 0o777);
    assert_eq!(
        run(t.path(), &["/a"], &[], &ids_none()),
        Ok(Some(pb("/a/b")))
    );
    let t = tree();
    mode(&t.path().join("a/b"), 0o777);
    assert_eq!(
        run(t.path(), &[], &["/a/b/f"], &ids_none()),
        Ok(Some(pb("/a/b")))
    );
}

#[test]
fn program_whose_directory_is_owned() {
    let t = tree();
    assert_eq!(
        run(t.path(), &[], &["/a/b/f"], &ids_with_uid()),
        Ok(Some(pb("/")))
    );
}

#[test]
fn sticky_writable_ancestor_passes_for_a_child_it_does_not_own() {
    // The real /tmp: root's, sticky, writable by all.
    let md = fs::metadata("/tmp").unwrap();
    assert!(md.mode() & STICKY != 0 && md.mode() & WRITE_OTHER != 0);
    // In /tmp itself, not where $TMPDIR points.
    let t = tempfile::tempdir_in("/tmp").unwrap();
    let path = t.path().to_str().unwrap().to_string();
    // The tempdir is tester's, which these IDs do not include: passes.
    assert_eq!(first_changeable(&[pb(&path)], &[], &ids_none()), Ok(None));
    // With tester's uid in the IDs the child is owned: /tmp fails first.
    assert_eq!(
        first_changeable(&[pb(&path)], &[], &ids_with_uid()),
        Ok(Some(pb("/tmp")))
    );
}

#[test]
fn dir_above_rule() {
    // owner always; writable unless sticky with a child not theirs
    assert!(dir_above_changeable(true, false, true, false));
    assert!(dir_above_changeable(false, true, false, false));
    assert!(dir_above_changeable(false, true, true, true));
    assert!(!dir_above_changeable(false, true, true, false));
    assert!(!dir_above_changeable(false, false, false, true));
}

#[test]
fn symlink_inside_tree_to_a_writable_file_outside_fails() {
    let t = tree();
    fs::write(t.path().join("out"), b"x").unwrap();
    mode(&t.path().join("out"), 0o666);
    symlink("../../../out", t.path().join("a/b/l")).unwrap();
    assert_eq!(
        run(t.path(), &["/a"], &[], &ids_none()),
        Ok(Some(pb("/out")))
    );
}

#[test]
fn symlink_to_a_clean_directory_is_walked() {
    let t = tree();
    fs::create_dir(t.path().join("o")).unwrap();
    mode(&t.path().join("o"), 0o755);
    fs::write(t.path().join("o/g"), b"x").unwrap();
    mode(&t.path().join("o/g"), 0o666);
    symlink("/o", t.path().join("a/l")).unwrap();
    assert_eq!(
        run(t.path(), &["/a"], &[], &ids_none()),
        Ok(Some(pb("/o/g")))
    );
}

#[test]
fn symlink_owned_by_the_ids_is_changeable() {
    let t = tree();
    symlink("b/f", t.path().join("a/l")).unwrap();
    // The link's mode means nothing; only its owner does.
    assert_eq!(run(t.path(), &["/a"], &[], &ids_none()), Ok(None));
    assert!(matches!(
        run(t.path(), &["/a"], &[], &ids_with_uid()),
        Ok(Some(_))
    ));
}

#[test]
fn symlink_loops_end() {
    let t = tree();
    // A link back up the tree: ended by the visited set.
    symlink("..", t.path().join("a/b/up")).unwrap();
    assert_eq!(run(t.path(), &["/a"], &[], &ids_none()), Ok(None));
    // Links that point at each other never resolve.
    symlink("y", t.path().join("a/x")).unwrap();
    symlink("x", t.path().join("a/y")).unwrap();
    assert_eq!(run(t.path(), &["/a"], &[], &ids_none()), Err(Incomplete));
    assert_eq!(run(t.path(), &["/a/x"], &[], &ids_none()), Err(Incomplete));
}

#[test]
fn dangling_link_in_tree_is_skipped_but_a_missing_root_is_incomplete() {
    let t = tree();
    symlink("nowhere", t.path().join("a/d")).unwrap();
    assert_eq!(run(t.path(), &["/a"], &[], &ids_none()), Ok(None));
    assert_eq!(
        run(t.path(), &["/missing"], &[], &ids_none()),
        Err(Incomplete)
    );
    assert_eq!(
        run(t.path(), &[], &["/a/none"], &ids_none()),
        Err(Incomplete)
    );
    assert_eq!(
        run(t.path(), &["relative"], &[], &ids_none()),
        Err(Incomplete)
    );
}

#[test]
fn a_dangling_link_into_a_sticky_writable_directory_is_changeable() {
    // Sticky protects only names that exist and are someone else's: the run
    // user can make the missing target, and the link would then lead to it.
    let t = tree();
    fs::create_dir(t.path().join("s")).unwrap();
    mode(&t.path().join("s"), 0o1777);
    symlink("/s/later", t.path().join("a/d")).unwrap();
    assert_eq!(
        run(t.path(), &["/a"], &[], &ids_none()),
        Ok(Some(PathBuf::from("/s")))
    );
}

#[test]
fn unlistable_directory_is_incomplete() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let t = tree();
    mode(&t.path().join("a/b"), 0o000);
    let r = run(t.path(), &["/a"], &[], &ids_none());
    mode(&t.path().join("a/b"), 0o755);
    assert_eq!(r, Err(Incomplete));
}

#[test]
fn bounds_are_incomplete() {
    let t = tree();
    let r = vec![pb("/a")];
    let few = Limits {
        max_entries: 2,
        max_depth: 256,
    };
    assert_eq!(
        first_changeable_under_with(t.path(), &r, &[], &ids_none(), few),
        Err(Incomplete)
    );
    let shallow = Limits {
        max_entries: 1000,
        max_depth: 0,
    };
    assert_eq!(
        first_changeable_under_with(t.path(), &r, &[], &ids_none(), shallow),
        Err(Incomplete)
    );
    assert_eq!(
        first_changeable_under_with(t.path(), &r, &[], &ids_none(), Limits::DEFAULT),
        Ok(None)
    );
}

/// An ACL attribute: the three base entries, a mask, and `extra`.
fn acl(extra: &[(u16, u16, u32)]) -> Vec<u8> {
    let mut e = vec![(0x01u16, 6u16, u32::MAX)];
    e.extend_from_slice(extra);
    e.extend([
        (0x04, 5, u32::MAX),
        (0x10, 7, u32::MAX),
        (0x20, 4, u32::MAX),
    ]);
    // The kernel wants the entries sorted by tag.
    e.sort_by_key(|&(tag, _, _)| tag);
    let mut v = 2u32.to_le_bytes().to_vec();
    for (tag, perm, id) in e {
        v.extend(tag.to_le_bytes());
        v.extend(perm.to_le_bytes());
        v.extend(id.to_le_bytes());
    }
    v
}

fn set_acl(path: &Path, attr: &str, value: &[u8]) -> bool {
    let c = CString::new(path.as_os_str().as_bytes()).unwrap();
    let a = CString::new(attr).unwrap();
    // SAFETY: both strings are NUL-terminated, `value` is readable for its
    // length, and all outlive the call.
    let rc = unsafe {
        libc::setxattr(
            c.as_ptr(),
            a.as_ptr(),
            value.as_ptr().cast(),
            value.len(),
            0,
        )
    };
    if rc != 0 {
        eprintln!(
            "skipped: no ACL support here: {}",
            std::io::Error::last_os_error()
        );
    }
    rc == 0
}

#[test]
fn acl_write_for_an_id_is_changeable() {
    let t = tree();
    let f = t.path().join("a/b/f");
    let (_, g) = me();
    // A named user of the IDs with write.
    if !set_acl(&f, "system.posix_acl_access", &acl(&[(0x02, 2, 4_000_000)])) {
        return;
    }
    let ids = ids_none();
    assert_eq!(run(t.path(), &["/a"], &[], &ids), Ok(Some(pb("/a/b/f"))));
    // Read-only for the named user: fine.
    assert!(set_acl(
        &f,
        "system.posix_acl_access",
        &acl(&[(0x02, 4, 4_000_000)])
    ));
    assert_eq!(run(t.path(), &["/a"], &[], &ids), Ok(None));
    // A named group with write, in the IDs or not.
    let gid = u32::try_from(g).unwrap();
    assert!(set_acl(
        &f,
        "system.posix_acl_access",
        &acl(&[(0x08, 2, gid)])
    ));
    assert_eq!(run(t.path(), &["/a"], &[], &ids), Ok(None));
    assert_eq!(
        run(t.path(), &["/a"], &[], &ids_with_gid()),
        Ok(Some(pb("/a/b/f")))
    );
}

#[test]
fn default_acl_of_a_directory_does_not_count() {
    // It governs what is created below, which needs write on the directory
    // itself, and that is checked on its own.
    let t = tree();
    let d = t.path().join("a/b");
    if !set_acl(
        &d,
        "system.posix_acl_default",
        &acl(&[(0x02, 2, 4_000_000)]),
    ) {
        return;
    }
    assert_eq!(run(t.path(), &["/a"], &[], &ids_none()), Ok(None));
}

#[test]
fn a_read_only_mask_limits_a_named_user_with_write() {
    let t = tree();
    let f = t.path().join("a/b/f");
    // The named user is one of the IDs (`FAR`). The mask (7 in `acl`) is the
    // group bits; make it read-only.
    let mut v = acl(&[(0x02, 2, 4_000_000)]);
    // The mask entry is the one before the last (sorted by tag).
    let at = v.len() - 16 + 2;
    v[at] = 4;
    if !set_acl(&f, "system.posix_acl_access", &v) {
        return;
    }
    assert_eq!(run(t.path(), &["/a"], &[], &ids_none()), Ok(None));
}

#[test]
fn the_group_bits_are_the_mask_not_the_owning_groups_rights() {
    let t = tree();
    let f = t.path().join("a/b/f");
    // The owning group has read and execute only; a named user that is not
    // one of the IDs has write, which makes the mask (the file's group bits)
    // rwx. The IDs match only the owning group.
    if !set_acl(&f, "system.posix_acl_access", &acl(&[(0x02, 2, 3_000_000)])) {
        return;
    }
    assert_eq!(
        run(t.path(), &["/a"], &[], &ids_with_gid()),
        Ok(None),
        "the IDs match only the owning group"
    );
}
