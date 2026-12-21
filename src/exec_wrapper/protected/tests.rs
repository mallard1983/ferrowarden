use super::pattern::Comp;
use super::*;
use crate::exec_wrapper::sys;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};

/// The paths an expansion found.
fn expand(patterns: &[Pattern], root: &Path) -> Result<Vec<PathBuf>, Incomplete> {
    expansion(patterns, root).map(|e| e.paths)
}

fn expand_with(
    patterns: &[Pattern],
    root: &Path,
    limits: Limits,
) -> Result<Vec<PathBuf>, Incomplete> {
    expansion_with(patterns, root, limits).map(|e| e.paths)
}

fn pats(list: &[&str]) -> Vec<Pattern> {
    list.iter()
        .map(|p| parse(p.as_bytes()).unwrap_or_else(|| panic!("pattern {p} must parse")))
        .collect()
}

fn comps(p: &str) -> Vec<Comp> {
    parse(p.as_bytes()).expect("valid").comps().to_vec()
}

fn lit(s: &str) -> Comp {
    Comp::Lit(s.to_string())
}

/// The found paths below `root`, sorted, as `/`-led strings.
fn rel(root: &Path, found: Vec<PathBuf>) -> Vec<String> {
    let mut v: Vec<String> = found
        .iter()
        .map(|p| format!("/{}", p.strip_prefix(root).expect("under root").display()))
        .collect();
    v.sort();
    v
}

fn put(root: &Path, path: &str) {
    let full = root.join(path);
    fs::create_dir_all(full.parent().unwrap()).unwrap();
    fs::write(full, b"x").unwrap();
}

fn mode(path: &Path, m: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(m)).unwrap();
}

fn is_root() -> bool {
    sys::geteuid() == 0
}

/// The tree most expand tests use.
fn tree() -> tempfile::TempDir {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    put(r, "opt/stacks/a/.env");
    put(r, "opt/stacks/a/f");
    put(r, "opt/stacks/b/.env");
    fs::create_dir_all(r.join("opt/stacks/c")).unwrap();
    put(r, "srv/secrets");
    put(r, "srv/x/secrets/k");
    put(r, "srv/y/z/secrets/k");
    t
}

// ---- the pattern grammar ----

#[test]
fn pattern_valid() {
    assert_eq!(
        comps("/opt/stacks/*/.env"),
        vec![lit("opt"), lit("stacks"), Comp::One, lit(".env")]
    );
    assert_eq!(
        comps("/srv/**/secrets"),
        vec![lit("srv"), Comp::Any, lit("secrets")]
    );
    // Empty components are dropped, as paths.rs does.
    assert_eq!(comps("//opt//x/"), vec![lit("opt"), lit("x")]);
    // Trailing `**` components are dropped.
    assert_eq!(comps("/a/**"), vec![lit("a")]);
    assert_eq!(comps("/a/**/**"), vec![lit("a")]);
    assert_eq!(comps("/**/a/**"), vec![Comp::Any, lit("a")]);
    assert_eq!(comps("/*"), vec![Comp::One]);
    // Dots inside a name are fine.
    assert_eq!(
        comps("/.env/..x/y.."),
        vec![lit(".env"), lit("..x"), lit("y..")]
    );
}

#[test]
fn pattern_invalid() {
    for bad in [
        "",
        "x",
        "a/b",
        "*",
        "/",
        "//",
        "/**",
        "/**/**",
        "/a/./b",
        "/a/../b",
        "/a/.",
        "/a/..",
        "/a/b*",
        "/a/*b",
        "/a/a*b",
        "/a/***",
        "/a/**b",
        "/a/b**",
        "/a\0b",
        "/a\nb",
        "/a\tb",
        "/a\x7fb",
        "/a\u{85}b",
    ] {
        assert!(parse(bad.as_bytes()).is_none(), "{bad:?} must be refused");
    }
    // Not UTF-8: paths.rs reads its patterns as text.
    assert!(parse(b"/a/\xff").is_none());
}

#[test]
fn pattern_length_limit() {
    let ok = format!("/{}", "a".repeat(4095));
    assert_eq!(ok.len(), 4096);
    assert!(parse(ok.as_bytes()).is_some());
    let long = format!("/{}", "a".repeat(4096));
    assert!(parse(long.as_bytes()).is_none());
}

// ---- expand ----

#[test]
fn expand_literal() {
    let t = tree();
    let got = expand(&pats(&["/opt/stacks/a/.env"]), t.path()).unwrap();
    assert_eq!(rel(t.path(), got), ["/opt/stacks/a/.env"]);
    let none = expand(
        &pats(&["/opt/stacks/a/missing", "/nope/x", "/opt/stacks/a/f/x"]),
        t.path(),
    )
    .unwrap();
    assert!(none.is_empty());
}

#[test]
fn expand_names_a_directory() {
    let t = tree();
    let got = expand(&pats(&["/srv/x"]), t.path()).unwrap();
    assert_eq!(rel(t.path(), got), ["/srv/x"]);
}

#[test]
fn expand_star_includes_dotfiles() {
    let t = tree();
    let got = expand(&pats(&["/opt/stacks/a/*"]), t.path()).unwrap();
    assert_eq!(
        rel(t.path(), got),
        ["/opt/stacks/a/.env", "/opt/stacks/a/f"]
    );
    let got = expand(&pats(&["/opt/stacks/*/.env"]), t.path()).unwrap();
    assert_eq!(
        rel(t.path(), got),
        ["/opt/stacks/a/.env", "/opt/stacks/b/.env"]
    );
}

#[test]
fn expand_star_over_a_file_matches_nothing() {
    let t = tree();
    let got = expand(&pats(&["/opt/stacks/a/f/*"]), t.path()).unwrap();
    assert!(got.is_empty());
}

#[test]
fn expand_double_star_in_the_middle() {
    let t = tree();
    let got = expand(&pats(&["/srv/**/secrets"]), t.path()).unwrap();
    assert_eq!(
        rel(t.path(), got),
        ["/srv/secrets", "/srv/x/secrets", "/srv/y/z/secrets"]
    );
}

#[test]
fn expand_double_star_at_the_start() {
    let t = tree();
    let got = expand(&pats(&["/**/.env"]), t.path()).unwrap();
    assert_eq!(
        rel(t.path(), got),
        ["/opt/stacks/a/.env", "/opt/stacks/b/.env"]
    );
}

#[test]
fn expand_trailing_double_star_names_the_directory() {
    let t = tree();
    let got = expand(&pats(&["/srv/x/**"]), t.path()).unwrap();
    assert_eq!(rel(t.path(), got), ["/srv/x"]);
}

#[test]
fn expand_follows_a_symlinked_directory() {
    let t = tree();
    symlink(t.path().join("opt/stacks"), t.path().join("link")).unwrap();
    let got = expand(&pats(&["/link/a/.env"]), t.path()).unwrap();
    assert_eq!(rel(t.path(), got), ["/link/a/.env"]);
    let got = expand(&pats(&["/link/*/.env"]), t.path()).unwrap();
    assert_eq!(rel(t.path(), got), ["/link/a/.env", "/link/b/.env"]);
}

#[test]
fn expand_double_star_follows_a_link_to_a_directory() {
    let t = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    put(other.path(), "deep/.env");
    symlink(other.path(), t.path().join("via")).unwrap();
    let got = expand(&pats(&["/**/.env"]), t.path()).unwrap();
    assert_eq!(rel(t.path(), got), ["/via/deep/.env"]);
}

#[test]
fn expand_ends_on_a_symlink_loop() {
    let t = tree();
    // opt/stacks/a/up -> opt/stacks, and a link to the root itself.
    symlink(
        t.path().join("opt/stacks"),
        t.path().join("opt/stacks/a/up"),
    )
    .unwrap();
    symlink(t.path(), t.path().join("srv/again")).unwrap();
    let got = expand(&pats(&["/**/.env"]), t.path()).unwrap();
    let got = rel(t.path(), got);
    assert!(got.contains(&"/opt/stacks/a/.env".to_string()), "{got:?}");
    // A link that never ends is not an error and not a result.
    symlink(t.path().join("self"), t.path().join("self")).unwrap();
    assert!(expand(&pats(&["/**/.env"]), t.path()).is_ok());
    assert!(expand(&pats(&["/self"]), t.path()).unwrap().is_empty());
}

#[test]
fn expand_dangling_link_is_not_a_result() {
    let t = tree();
    symlink(
        t.path().join("gone"),
        t.path().join("opt/stacks/a/dangling"),
    )
    .unwrap();
    let got = expand(&pats(&["/opt/stacks/a/*"]), t.path()).unwrap();
    assert_eq!(
        rel(t.path(), got),
        ["/opt/stacks/a/.env", "/opt/stacks/a/f"]
    );
}

#[test]
fn expand_searchable_but_unlistable_directory_is_incomplete() {
    if is_root() {
        return;
    }
    let t = tree();
    let d = t.path().join("locked");
    fs::create_dir_all(d.join("inner")).unwrap();
    mode(&d, 0o311);
    let star = expand(&pats(&["/locked/*"]), t.path());
    let any = expand(&pats(&["/locked/**/x"]), t.path());
    // A literal name through it can still be opened, and is found.
    let lit_found = expand(&pats(&["/locked/inner"]), t.path());
    mode(&d, 0o700);
    assert_eq!(star, Err(Incomplete));
    assert_eq!(any, Err(Incomplete));
    assert_eq!(rel(t.path(), lit_found.unwrap()), ["/locked/inner"]);
}

#[test]
fn expand_unsearchable_directory_hides_what_is_below() {
    if is_root() {
        return;
    }
    let t = tree();
    let d = t.path().join("sealed");
    put(t.path(), "sealed/x");
    mode(&d, 0o000);
    let lit_ = expand(&pats(&["/sealed/x"]), t.path());
    let star = expand(&pats(&["/sealed/*"]), t.path());
    let any = expand(&pats(&["/sealed/**/x"]), t.path());
    let top = expand(&pats(&["/*/x"]), t.path());
    let named = expand(&pats(&["/sealed"]), t.path());
    mode(&d, 0o700);
    assert!(lit_.unwrap().is_empty());
    assert!(star.unwrap().is_empty());
    assert!(any.unwrap().is_empty());
    // Only `srv/x` matches; nothing comes from under `sealed`.
    assert_eq!(rel(t.path(), top.unwrap()), ["/srv/x"]);
    // The directory itself is reachable by path; first_open judges it.
    assert_eq!(rel(t.path(), named.unwrap()), ["/sealed"]);
}

#[test]
fn expand_entry_bound_is_incomplete() {
    let t = tempfile::tempdir().unwrap();
    for i in 0..50 {
        put(t.path(), &format!("d/f{i}"));
    }
    let small = Limits {
        max_entries: 10,
        ..Limits::DEFAULT
    };
    assert_eq!(
        expand_with(&pats(&["/d/*"]), t.path(), small),
        Err(Incomplete)
    );
    let big = Limits {
        max_entries: 1000,
        ..Limits::DEFAULT
    };
    assert_eq!(
        expand_with(&pats(&["/d/*"]), t.path(), big).unwrap().len(),
        50
    );
}

#[test]
fn expand_entry_bound_counts_all_patterns() {
    let t = tempfile::tempdir().unwrap();
    for i in 0..8 {
        put(t.path(), &format!("d/f{i}"));
    }
    let limits = Limits {
        max_entries: 30,
        ..Limits::DEFAULT
    };
    let one = pats(&["/d/*"]);
    assert!(expand_with(&one, t.path(), limits).is_ok());
    let many = pats(&["/d/*", "/d/*", "/d/*", "/d/*"]);
    assert_eq!(expand_with(&many, t.path(), limits), Err(Incomplete));
}

#[test]
fn expand_depth_bound_is_incomplete() {
    let t = tempfile::tempdir().unwrap();
    put(t.path(), "a/b/c/d/e/f/g/h/x");
    let shallow = Limits {
        max_depth: 3,
        ..Limits::DEFAULT
    };
    assert_eq!(
        expand_with(&pats(&["/**/x"]), t.path(), shallow),
        Err(Incomplete)
    );
    assert_eq!(
        expand_with(&pats(&["/a/b/c/d/e/f/g/h/x"]), t.path(), shallow),
        Err(Incomplete)
    );
    let found = expand(&pats(&["/**/x"]), t.path()).unwrap();
    assert_eq!(rel(t.path(), found), ["/a/b/c/d/e/f/g/h/x"]);
}

#[test]
fn expand_timeout_is_incomplete() {
    let t = tree();
    let zero = Limits {
        timeout: Duration::ZERO,
        ..Limits::DEFAULT
    };
    std::thread::sleep(Duration::from_millis(5));
    assert_eq!(
        expand_with(&pats(&["/**/.env"]), t.path(), zero),
        Err(Incomplete)
    );
}

#[test]
fn expand_deduplicates_across_patterns() {
    let t = tree();
    let got = expand(
        &pats(&["/opt/stacks/a/.env", "/opt/stacks/*/.env", "/**/.env"]),
        t.path(),
    )
    .unwrap();
    assert_eq!(
        rel(t.path(), got),
        ["/opt/stacks/a/.env", "/opt/stacks/b/.env"]
    );
}

// ---- first_open ----

#[test]
fn first_open_files() {
    if is_root() {
        return;
    }
    let t = tempfile::tempdir().unwrap();
    let open = t.path().join("open");
    let shut = t.path().join("shut");
    fs::write(&open, b"x").unwrap();
    fs::write(&shut, b"x").unwrap();
    mode(&open, 0o600);
    mode(&shut, 0o000);
    // As the modes are now. That this user could change them is for
    // `first_owned_by`.
    assert_eq!(first_open(std::slice::from_ref(&shut)), Ok(None));
    assert_eq!(first_open(&[shut.clone(), open.clone()]), Ok(Some(1)));
    assert_eq!(first_open(&[open, shut]), Ok(Some(0)));
    assert_eq!(first_open(&[]), Ok(None));
}

#[test]
fn first_open_directories() {
    if is_root() {
        return;
    }
    let t = tempfile::tempdir().unwrap();
    let rw = t.path().join("rw");
    let search = t.path().join("search");
    let list = t.path().join("list");
    let shut = t.path().join("shut");
    for d in [&rw, &search, &list, &shut] {
        fs::create_dir(d).unwrap();
    }
    mode(&rw, 0o700);
    // Searchable but not readable: names under it can still be opened.
    mode(&search, 0o311);
    // Readable but not searchable.
    mode(&list, 0o477);
    mode(&shut, 0o000);
    let r = |p: &PathBuf| first_open(std::slice::from_ref(p));
    let (a, b, c, d) = (r(&rw), r(&search), r(&list), r(&shut));
    for p in [&rw, &search, &list, &shut] {
        mode(p, 0o700);
    }
    assert_eq!(a, Ok(Some(0)));
    assert_eq!(b, Ok(Some(0)));
    assert_eq!(c, Ok(Some(0)));
    assert_eq!(d, Ok(None));
}

#[test]
fn what_the_run_user_owns_is_found_whatever_its_mode() {
    if is_root() {
        return;
    }
    let me = sys::getuid();
    let t = tempfile::tempdir().unwrap();
    put(t.path(), "shut");
    put(t.path(), "sealed/deep/.env");
    let shut = t.path().join("shut");
    let sealed = t.path().join("sealed");
    let gone = t.path().join("gone");
    mode(&shut, 0o000);
    mode(&sealed, 0o000);
    // Root's, and one that is not there.
    let other = PathBuf::from("/etc/shadow");
    let owned = |paths: &[PathBuf]| first_owned_by(paths, me);
    let file = owned(&[other.clone(), gone.clone(), shut]);
    // The walk stops at the directory, and that is what is owned.
    let walk = expansion(&pats(&["/sealed/deep/.env"]), t.path()).unwrap();
    let blocked = owned(&walk.blocked);
    let behind = owned(&[sealed.join("deep")]);
    mode(&sealed, 0o700);
    assert_eq!(file, Ok(Some(2)));
    assert!(walk.paths.is_empty());
    assert_eq!(blocked, Ok(Some(0)));
    // What is behind it can't be looked at, so there is no answer.
    assert_eq!(behind, Err(Incomplete));
    assert_eq!(owned(&[other, gone]), Ok(None));
    assert_eq!(owned(&[]), Ok(None));
}

#[test]
fn first_open_vanished_and_unreachable_are_not_open() {
    if is_root() {
        return;
    }
    let t = tempfile::tempdir().unwrap();
    let sealed = t.path().join("sealed");
    put(t.path(), "sealed/f");
    let missing = t.path().join("missing");
    let under_file = t.path().join("sealed/f/x");
    let inside = sealed.join("f");
    mode(&sealed, 0o000);
    let got = first_open(&[missing, under_file, inside]);
    mode(&sealed, 0o700);
    assert_eq!(got, Ok(None));
}

#[test]
fn first_open_does_not_open_a_fifo() {
    // A FIFO with nobody on the other end would block `open`.
    let t = tempfile::tempdir().unwrap();
    let f = t.path().join("fifo");
    let c = CString::new(f.as_os_str().as_bytes()).unwrap();
    // SAFETY: `c` is a NUL-terminated path that outlives the call.
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    assert_eq!(first_open(&[f]), Ok(Some(0)));
}

// ---- ids ----

fn write(dir: &Path, name: &str, text: &str) -> PathBuf {
    let p = dir.join(name);
    fs::write(&p, text).unwrap();
    p
}

#[test]
fn ids_by_name_and_by_uid() {
    let t = tempfile::tempdir().unwrap();
    let su = write(
        t.path(),
        "subuid",
        "other:300000:1000\nalice:100000:65536\n\n1000:200000:10\nalice:500000:5\n",
    );
    let sg = write(t.path(), "subgid", "alice:700000:100\n");
    let got = ids(1000, b"alice", &[1000, 27], &su, &sg).unwrap();
    assert_eq!(
        got,
        Ids::from_ranges(
            vec![
                (1000, 1001),
                (100000, 165536),
                (200000, 200010),
                (500000, 500005)
            ],
            vec![(1000, 1001), (27, 28), (700000, 700100)],
        )
    );
    assert!(got.has_uid(1000) && got.has_uid(100000) && got.has_uid(165535));
    assert!(!got.has_uid(165536) && !got.has_uid(99999) && !got.has_uid(300000));
    assert!(got.has_gid(27) && got.has_gid(700099) && !got.has_gid(700100));
}

#[test]
fn ids_other_user_only() {
    let t = tempfile::tempdir().unwrap();
    let su = write(t.path(), "subuid", "bob:100000:65536\n");
    let sg = write(t.path(), "subgid", "bob:100000:65536\n");
    let got = ids(1000, b"alice", &[1000], &su, &sg).unwrap();
    assert!(!got.has_uid(100000));
    assert!(!got.has_gid(100000));
}

#[test]
fn ids_missing_files_have_no_ranges() {
    let t = tempfile::tempdir().unwrap();
    let got = ids(
        1000,
        b"alice",
        &[5],
        &t.path().join("no-subuid"),
        &t.path().join("no-subgid"),
    )
    .unwrap();
    assert_eq!(got, Ids::from_ranges(vec![(1000, 1001)], vec![(5, 6)]));
}

#[test]
fn ids_malformed_is_incomplete() {
    let t = tempfile::tempdir().unwrap();
    let ok = write(t.path(), "ok", "alice:1:2\n");
    for (i, bad) in [
        "alice:1\n",
        "alice:1:2:3\n",
        "alice:x:2\n",
        "alice:1:-2\n",
        "alice:1:\n",
        "alice::2\n",
        "alice:1:2\nbob:zz:1\n",
        "alice:18446744073709551615:2\n",
        "alice:99999999999999999999:1\n",
        "# comment\n",
    ]
    .iter()
    .enumerate()
    {
        let p = write(t.path(), &format!("bad{i}"), bad);
        assert_eq!(ids(1, b"alice", &[], &p, &ok), Err(Incomplete), "{bad:?}");
        assert_eq!(ids(1, b"alice", &[], &ok, &p), Err(Incomplete), "{bad:?}");
    }
}

#[test]
fn ids_unreadable_or_huge_file_is_incomplete() {
    let t = tempfile::tempdir().unwrap();
    let ok = write(t.path(), "ok", "alice:1:2\n");
    // A directory where the file should be.
    let dir = t.path().join("dir");
    fs::create_dir(&dir).unwrap();
    assert_eq!(ids(1, b"alice", &[], &dir, &ok), Err(Incomplete));
    let big = write(t.path(), "big", &"x".repeat(MAX_SUBID_BYTES as usize + 1));
    assert_eq!(ids(1, b"alice", &[], &big, &ok), Err(Incomplete));
}

#[test]
fn groups_of_the_current_user() {
    // SAFETY: getgid has no preconditions and cannot fail.
    let gid = unsafe { libc::getgid() };
    let name = sys::account(sys::getuid())
        .expect("the test user has an account")
        .name;
    let got = groups_of(&name, gid).unwrap();
    assert!(got.contains(&gid), "{got:?}");
    assert_eq!(groups_of(b"bad\0name", gid), Err(Incomplete));
}

// ---- first_reachable_by ----

/// Ids that name none of the ids of the files a test creates.
fn nobody() -> Ids {
    Ids::from_ranges(
        vec![(4_000_000_000, 4_000_000_001)],
        vec![(4_000_000_000, 4_000_000_001)],
    )
}

fn file(dir: &Path, name: &str, m: u32) -> PathBuf {
    let p = dir.join(name);
    fs::write(&p, b"x").unwrap();
    mode(&p, m);
    p
}

#[test]
fn reachable_by_the_owner() {
    let t = tempfile::tempdir().unwrap();
    let f = file(t.path(), "f", 0o600);
    let me = u64::from(sys::getuid());
    let ids = Ids::from_ranges(vec![(me, me + 1)], vec![]);
    assert_eq!(first_reachable_by(&[f], &ids), Ok(Some(0)));
}

#[test]
fn reachable_by_mode_bits() {
    if is_root() {
        return;
    }
    let t = tempfile::tempdir().unwrap();
    let private = file(t.path(), "private", 0o600);
    let other = file(t.path(), "other", 0o604);
    let group = file(t.path(), "group", 0o640);
    let gid = u64::from(fs::metadata(&group).unwrap().gid());
    let in_group = Ids::from_ranges(vec![(4_000_000_000, 4_000_000_001)], vec![(gid, gid + 1)]);
    assert_eq!(
        first_reachable_by(std::slice::from_ref(&private), &nobody()),
        Ok(None)
    );
    assert_eq!(
        first_reachable_by(std::slice::from_ref(&other), &nobody()),
        Ok(Some(0))
    );
    assert_eq!(
        first_reachable_by(std::slice::from_ref(&group), &nobody()),
        Ok(None)
    );
    assert_eq!(first_reachable_by(&[group], &in_group), Ok(Some(0)));
    // The group is in the set, but the file gives its group nothing.
    assert_eq!(
        first_reachable_by(std::slice::from_ref(&private), &in_group),
        Ok(None)
    );
    // The index is that of the first reachable path.
    let list = [private.clone(), private, other];
    assert_eq!(first_reachable_by(&list, &nobody()), Ok(Some(2)));
}

#[test]
fn reachable_by_the_owner_of_a_directory_above() {
    if is_root() {
        return;
    }
    let t = tempfile::tempdir().unwrap();
    let f = file(t.path(), "f", 0o600);
    let me = u64::from(sys::getuid());
    let mine = Ids::from_ranges(vec![(me, me + 1)], vec![]);
    // The file's own owner is me, so use a subdirectory of someone else's:
    // `/` is owned by root, which is what this set names.
    let root_only = Ids::from_ranges(vec![(0, 1)], vec![]);
    assert_eq!(
        first_reachable_by(std::slice::from_ref(&f), &root_only),
        Ok(Some(0))
    );
    assert_eq!(
        first_reachable_by(std::slice::from_ref(&f), &mine),
        Ok(Some(0))
    );
    assert_eq!(first_reachable_by(&[f], &nobody()), Ok(None));
}

#[test]
fn reachable_resolves_links() {
    if is_root() {
        return;
    }
    let t = tempfile::tempdir().unwrap();
    let f = file(t.path(), "f", 0o604);
    let l = t.path().join("l");
    symlink(&f, &l).unwrap();
    // A link's own mode is 0777; the target's is what counts.
    let private = file(t.path(), "p", 0o600);
    let lp = t.path().join("lp");
    symlink(&private, &lp).unwrap();
    assert_eq!(first_reachable_by(&[l], &nobody()), Ok(Some(0)));
    assert_eq!(first_reachable_by(&[lp], &nobody()), Ok(None));
}

#[test]
fn reachable_skips_what_vanished_and_fails_on_the_unreadable() {
    if is_root() {
        return;
    }
    let t = tempfile::tempdir().unwrap();
    let gone = t.path().join("gone");
    let f = file(t.path(), "f", 0o604);
    assert_eq!(first_reachable_by(&[gone, f], &nobody()), Ok(Some(1)));
    let sealed = t.path().join("sealed");
    fs::create_dir(&sealed).unwrap();
    let inner = file(&sealed, "x", 0o600);
    mode(&sealed, 0o000);
    let got = first_reachable_by(&[inner], &nobody());
    mode(&sealed, 0o700);
    assert_eq!(got, Err(Incomplete));
}

#[test]
fn reachable_directory_mode_and_default_acl_query() {
    if is_root() {
        return;
    }
    let t = tempfile::tempdir().unwrap();
    let d = t.path().join("d");
    fs::create_dir(&d).unwrap();
    mode(&d, 0o705);
    assert_eq!(
        first_reachable_by(std::slice::from_ref(&d), &nobody()),
        Ok(Some(0))
    );
    mode(&d, 0o700);
    // The attribute may or may not be supported where the test runs; either
    // way the answer is the same: nothing is granted.
    assert_eq!(first_reachable_by(&[d], &nobody()), Ok(None));
}

// ---- ACL attributes ----

fn acl(entries: &[(u16, u16, u32)]) -> Vec<u8> {
    let mut b = 2u32.to_le_bytes().to_vec();
    for &(tag, perm, id) in entries {
        b.extend(tag.to_le_bytes());
        b.extend(perm.to_le_bytes());
        b.extend(id.to_le_bytes());
    }
    b
}

fn ids_1000_and_group_50() -> Ids {
    Ids::from_ranges(vec![(1000, 1001), (100000, 100010)], vec![(50, 51)])
}

const NONE: u32 = 0xffff_ffff;

#[test]
fn acl_user_entry() {
    let i = ids_1000_and_group_50();
    let base = [
        (0x01, 6, NONE),
        (0x04, 0, NONE),
        (0x10, 7, NONE),
        (0x20, 0, NONE),
    ];
    let mut e = base.to_vec();
    assert_eq!(acl_reaches(&acl(&e), &i), Ok(false));
    e.push((0x02, 4, 1000));
    assert_eq!(acl_reaches(&acl(&e), &i), Ok(true));
    let mut e = base.to_vec();
    e.push((0x02, 4, 100005));
    assert_eq!(acl_reaches(&acl(&e), &i), Ok(true));
    let mut e = base.to_vec();
    e.push((0x02, 4, 1001));
    assert_eq!(acl_reaches(&acl(&e), &i), Ok(false));
    let mut e = base.to_vec();
    e.push((0x02, 0, 1000));
    assert_eq!(acl_reaches(&acl(&e), &i), Ok(false));
}

#[test]
fn acl_group_entry() {
    let i = ids_1000_and_group_50();
    assert_eq!(acl_reaches(&acl(&[(0x08, 1, 50)]), &i), Ok(true));
    assert_eq!(acl_reaches(&acl(&[(0x08, 1, 51)]), &i), Ok(false));
    assert_eq!(acl_reaches(&acl(&[(0x08, 0, 50)]), &i), Ok(false));
    // A user entry for an id that is only a group id grants nothing.
    assert_eq!(acl_reaches(&acl(&[(0x02, 7, 50)]), &i), Ok(false));
    assert_eq!(acl_reaches(&acl(&[(0x08, 7, 1000)]), &i), Ok(false));
    // A later matching entry is found.
    assert_eq!(
        acl_reaches(&acl(&[(0x08, 7, 1), (0x02, 7, 2), (0x08, 4, 50)]), &i),
        Ok(true)
    );
}

#[test]
fn acl_malformed_is_incomplete() {
    let i = ids_1000_and_group_50();
    assert_eq!(acl_reaches(&[], &i), Err(Incomplete));
    assert_eq!(acl_reaches(&[2, 0, 0], &i), Err(Incomplete));
    // Wrong version.
    let mut v = acl(&[(0x02, 4, 1000)]);
    v[0] = 1;
    assert_eq!(acl_reaches(&v, &i), Err(Incomplete));
    // A cut-off entry.
    let mut v = acl(&[(0x02, 4, 1000)]);
    v.pop();
    assert_eq!(acl_reaches(&v, &i), Err(Incomplete));
    // An unknown tag.
    assert_eq!(acl_reaches(&acl(&[(0x40, 4, 1000)]), &i), Err(Incomplete));
    // Header only: no entries, nothing granted.
    assert_eq!(acl_reaches(&acl(&[]), &i), Ok(false));
}

#[test]
fn xattr_of_a_plain_file_is_none_or_a_valid_acl() {
    let t = tempfile::tempdir().unwrap();
    let f = file(t.path(), "f", 0o600);
    // Depending on the file system: no attribute, or a minimal ACL.
    match xattr(&f, "system.posix_acl_access").unwrap() {
        None => {}
        Some(b) => assert!(acl_reaches(&b, &nobody()).is_ok()),
    }
    assert_eq!(
        xattr(&f, "system.posix_acl_default").unwrap().map(|_| ()),
        None
    );
}

#[test]
fn a_directory_the_run_user_cannot_search_is_reported_for_the_subid_check() {
    if is_root() {
        return;
    }
    // `app` is the run user's own but mode 0: the run user cannot search
    // it, yet its subordinate IDs (or `podman unshare`) may own what is in
    // it. The walk must name it, so the subid check can look at it.
    let t = tempfile::tempdir().unwrap();
    let app = t.path().join("app");
    fs::create_dir(&app).unwrap();
    fs::write(app.join(".env"), b"x").unwrap();
    mode(&app, 0o000);
    for p in ["/app/.env", "/**/.env", "/*/.env"] {
        let got = expansion(&pats(&[p]), t.path()).unwrap();
        assert!(got.paths.is_empty(), "{p}");
        assert_eq!(got.blocked, vec![app.clone()], "{p}");
    }
    let me = u64::from(sys::getuid());
    let mine = Ids::from_ranges(vec![(me, me + 1)], vec![]);
    assert_eq!(
        first_reachable_by(std::slice::from_ref(&app), &mine),
        Ok(Some(0))
    );
    assert_eq!(
        first_reachable_by(std::slice::from_ref(&app), &nobody()),
        Ok(None)
    );
    // A pattern that does not lead into it does not report it.
    let got = expansion(&pats(&["/other/.env"]), t.path()).unwrap();
    assert!(got.blocked.is_empty());
    mode(&app, 0o700);
}

/// A directory that can be listed but not searched is where the walk stops:
/// it is reported, not the entries below it, whose owner cannot be looked at.
#[test]
fn a_directory_that_can_be_listed_but_not_searched_is_reported_itself() {
    if is_root() {
        return;
    }
    let t = tempfile::tempdir().unwrap();
    put(t.path(), "secrets/team/token");
    let secrets = t.path().join("secrets");
    mode(&secrets, 0o444);
    let got = expansion(&pats(&["/secrets/*/token", "/secrets/**/token"]), t.path());
    let me = sys::getuid();
    let owned = got
        .as_ref()
        .map(|g| {
            (
                first_owned_by(&g.blocked, me),
                first_owned_by(&g.blocked, me + 1),
            )
        })
        .map_err(|_| ());
    mode(&secrets, 0o700);
    let got = got.unwrap();
    assert!(got.paths.is_empty());
    assert_eq!(got.blocked, vec![secrets]);
    assert_eq!(owned, Ok((Ok(Some(0)), Ok(None))));
}

// ---- the effective write of an access ACL ----

/// An access ACL: owner rw, owning group `group`, `extra`, a mask of `mask`
/// and "other" `other`.
fn access_acl(group: u16, mask: u16, other: u16, extra: &[(u16, u16, u32)]) -> Vec<u8> {
    let mut e = vec![(0x01, 6, NONE), (0x04, group, NONE)];
    e.extend_from_slice(extra);
    e.extend([(0x10, mask, NONE), (0x20, other, NONE)]);
    acl(&e)
}

#[test]
fn acl_named_user_with_write_is_limited_by_a_read_only_mask() {
    let i = ids_1000_and_group_50();
    let user = [(0x02, 2, 1000)];
    assert_eq!(
        acl_write_reaches(&access_acl(4, 4, 0, &user), &i, 7),
        Ok(false)
    );
    assert_eq!(
        acl_write_reaches(&access_acl(4, 6, 0, &user), &i, 7),
        Ok(true)
    );
}

#[test]
fn acl_owning_group_is_its_entry_not_the_mask() {
    let i = ids_1000_and_group_50();
    // The mask is rw because a named user (not one of the IDs) has write;
    // the IDs match only the owning group, which is read-only.
    let other_user = [(0x02, 6, 2000)];
    assert_eq!(
        acl_write_reaches(&access_acl(4, 6, 0, &other_user), &i, 50),
        Ok(false)
    );
    // The same group entry with write, within the mask.
    assert_eq!(
        acl_write_reaches(&access_acl(2, 6, 0, &other_user), &i, 50),
        Ok(true)
    );
    // Not their group: the entry does not apply.
    assert_eq!(
        acl_write_reaches(&access_acl(6, 6, 0, &other_user), &i, 51),
        Ok(false)
    );
}

#[test]
fn acl_named_group_with_write_and_mask_write_reaches() {
    let i = ids_1000_and_group_50();
    assert_eq!(
        acl_write_reaches(&access_acl(4, 6, 0, &[(0x08, 2, 50)]), &i, 7),
        Ok(true)
    );
    assert_eq!(
        acl_write_reaches(&access_acl(4, 4, 0, &[(0x08, 2, 50)]), &i, 7),
        Ok(false)
    );
    assert_eq!(
        acl_write_reaches(&access_acl(4, 6, 0, &[(0x08, 2, 51)]), &i, 7),
        Ok(false)
    );
}

#[test]
fn acl_other_write_reaches_whatever_the_mask() {
    let i = ids_1000_and_group_50();
    assert_eq!(
        acl_write_reaches(&access_acl(4, 4, 2, &[]), &i, 7),
        Ok(true)
    );
    assert_eq!(
        acl_write_reaches(&access_acl(4, 4, 4, &[]), &i, 7),
        Ok(false)
    );
}

#[test]
fn acl_without_a_mask_limits_nothing() {
    let i = ids_1000_and_group_50();
    let no_mask = acl(&[
        (0x01, 6, NONE),
        (0x02, 2, 1000),
        (0x04, 4, NONE),
        (0x20, 0, NONE),
    ]);
    assert_eq!(acl_write_reaches(&no_mask, &i, 7), Ok(true));
}

#[test]
fn acl_write_malformed_or_unknown_tag_is_incomplete() {
    let i = ids_1000_and_group_50();
    assert_eq!(acl_write_reaches(&[], &i, 7), Err(Incomplete));
    assert_eq!(acl_write_reaches(&[2, 0, 0, 0, 1], &i, 7), Err(Incomplete));
    assert_eq!(acl_write_reaches(&[3, 0, 0, 0], &i, 7), Err(Incomplete));
    assert_eq!(
        acl_write_reaches(&access_acl(4, 6, 0, &[(0x40, 2, 1)]), &i, 7),
        Err(Incomplete)
    );
}

// ---- the directories above a protected path ----

#[test]
fn leading_dirs_are_the_names_before_the_first_wildcard() {
    let root = Path::new("/");
    let of = |p: &str| leading_dirs(&pats(&[p])[0], root);
    let paths = |list: &[&str]| list.iter().map(PathBuf::from).collect::<Vec<_>>();
    assert_eq!(of("/srv/app/.env"), paths(&["/", "/srv", "/srv/app"]));
    assert_eq!(of("/srv/app/**/.env"), paths(&["/", "/srv", "/srv/app"]));
    assert_eq!(of("/home/*/.ssh/**"), paths(&["/", "/home"]));
    assert_eq!(of("/a"), paths(&["/"]));
    assert_eq!(of("/**/x"), paths(&["/"]));
    let t = tempfile::tempdir().unwrap();
    assert_eq!(
        leading_dirs(&pats(&["/a/b"])[0], t.path()),
        vec![t.path().to_path_buf(), t.path().join("a")]
    );
}

#[test]
fn a_directory_above_that_the_run_user_owns_lets_it_move_the_path() {
    if is_root() {
        return;
    }
    let me = sys::getuid();
    let t = tempfile::tempdir().unwrap();
    put(t.path(), "a/secret");
    let secret = t.path().join("a/secret");
    // The directories above are this user's.
    assert_eq!(movable_by(std::slice::from_ref(&secret), &[], me), Ok(true));
    // A pattern that matches nothing now: its leading directories count.
    let gone = leading_dirs(&pats(&["/gone/**/.env"])[0], t.path());
    assert_eq!(movable_by(&[], &gone, me), Ok(true));
    // Root's all the way up.
    assert_eq!(
        movable_by(&[PathBuf::from("/etc/shadow")], &[], me),
        Ok(false)
    );
    let roots = leading_dirs(&pats(&["/etc/ferrowarden-none/**/.env"])[0], Path::new("/"));
    assert_eq!(movable_by(&[], &roots, me), Ok(false));
    assert_eq!(movable_by(&[], &[], me), Ok(false));
}

#[test]
fn a_directory_above_that_the_run_user_can_write_lets_it_move_the_path_unless_sticky() {
    if is_root() {
        return;
    }
    // Another uid, so only the modes decide (this process is the one that
    // writes).
    let other = sys::getuid().wrapping_add(1);
    let t = tempfile::tempdir().unwrap();
    put(t.path(), "a/secret");
    put(t.path(), "s/f");
    let secret = t.path().join("a/secret");
    let in_sticky = t.path().join("s/f");
    let a = t.path().join("a");
    let s = t.path().join("s");
    // `t` writable: the entry `a` can be renamed.
    let writable = movable_by(std::slice::from_ref(&secret), &[], other);
    mode(t.path(), 0o555);
    mode(&a, 0o555);
    let shut = movable_by(std::slice::from_ref(&secret), &[], other);
    mode(&a, 0o755);
    let open_a = movable_by(std::slice::from_ref(&secret), &[], other);
    mode(&s, 0o1777);
    let sticky = movable_by(std::slice::from_ref(&in_sticky), &[], other);
    mode(&s, 0o777);
    let not_sticky = movable_by(&[in_sticky], &[], other);
    mode(t.path(), 0o755);
    assert_eq!(writable, Ok(true));
    assert_eq!(shut, Ok(false));
    assert_eq!(open_a, Ok(true));
    assert_eq!(sticky, Ok(false));
    assert_eq!(not_sticky, Ok(true));
}

#[test]
fn a_link_on_the_way_counts_by_its_name_and_where_it_leads() {
    if is_root() {
        return;
    }
    let other = sys::getuid().wrapping_add(1);
    let t = tempfile::tempdir().unwrap();
    let names = t.path().join("names");
    let real = t.path().join("real");
    fs::create_dir_all(real.join("d")).unwrap();
    fs::create_dir(&names).unwrap();
    fs::write(real.join("d/f"), b"x").unwrap();
    symlink(real.join("d"), names.join("l")).unwrap();
    let path = names.join("l/f");
    // `names/l` leads to `real/d`, and neither it nor `names` can be
    // written; `real`, above where it leads, can.
    mode(&real.join("d"), 0o555);
    mode(&names, 0o555);
    mode(t.path(), 0o555);
    let through = movable_by(std::slice::from_ref(&path), &[], other);
    mode(&real, 0o555);
    let neither = movable_by(std::slice::from_ref(&path), &[], other);
    // The link's own directory, by name.
    mode(&names, 0o755);
    let by_name = movable_by(&[path], &[], other);
    for d in [t.path().to_path_buf(), names, real.clone(), real.join("d")] {
        mode(&d, 0o755);
    }
    assert_eq!(through, Ok(true));
    assert_eq!(neither, Ok(false));
    assert_eq!(by_name, Ok(true));
}

#[test]
fn a_link_loop_above_a_pattern_is_not_a_way_there_but_its_names_still_count() {
    if is_root() {
        return;
    }
    let other = sys::getuid().wrapping_add(1);
    let t = tempfile::tempdir().unwrap();
    let lp = t.path().join("loop");
    symlink(&lp, &lp).unwrap();
    // `loop/.env` is protected: `loop` is a link to itself.
    let leading = leading_dirs(&pats(&["/loop/.env"])[0], t.path());
    assert_eq!(leading, vec![t.path().to_path_buf(), lp.clone()]);
    // `t` can be written: the link can be renamed, by its name.
    let writable = movable_by(&[], &leading, other);
    mode(t.path(), 0o555);
    // Nothing on the way can be changed, and the loop leads nowhere.
    let shut = movable_by(&[], &leading, other);
    mode(t.path(), 0o755);
    assert_eq!(writable, Ok(true));
    assert_eq!(shut, Ok(false));
}

#[test]
fn a_link_of_the_run_users_own_in_a_sticky_directory_lets_it_move_the_path() {
    if is_root() {
        return;
    }
    let me = sys::getuid();
    // `/tmp` is root's and sticky: an entry there is only its owner's to
    // rename. A link of this user's there is its own, though it leads to a
    // directory of root's.
    let tmp = fs::metadata("/tmp").unwrap();
    if tmp.uid() != 0 || tmp.mode() & 0o1777 != 0o1777 {
        eprintln!("/tmp is not root's and sticky here; not tried");
        return;
    }
    // A name of its own in `/tmp`, made free again for the link.
    let link = tempfile::Builder::new()
        .prefix("ferrowarden-test-")
        .tempfile_in("/tmp")
        .unwrap()
        .into_temp_path()
        .to_path_buf();
    let _ = fs::remove_file(&link);
    symlink("/etc", &link).unwrap();
    let through = movable_by(&[link.join("passwd")], &[], me);
    let leading = movable_by(&[], std::slice::from_ref(&link), me);
    // Another user's link, as far as the check knows: not this one's to move.
    let others = movable_by(&[link.join("passwd")], &[], me.wrapping_add(1));
    fs::remove_file(&link).unwrap();
    assert_eq!(through, Ok(true));
    assert_eq!(leading, Ok(true));
    assert_eq!(others, Ok(false));
}

#[test]
fn a_link_in_the_middle_of_a_chain_counts() {
    if is_root() {
        return;
    }
    let other = sys::getuid().wrapping_add(1);
    let t = tempfile::tempdir().unwrap();
    let a = t.path().join("a");
    let b = t.path().join("b");
    let c = t.path().join("c");
    for d in [&a, &b, &c] {
        fs::create_dir(d).unwrap();
    }
    fs::write(c.join("f"), b"x").unwrap();
    // `a/alias` leads to `b/bridge`, which leads to `c`. Only `b`, which the
    // protected name never shows, can be written.
    symlink(b.join("bridge"), a.join("alias")).unwrap();
    symlink("../c", b.join("bridge")).unwrap();
    let path = a.join("alias/f");
    for d in [&a, &c, &t.path().to_path_buf()] {
        mode(d, 0o555);
    }
    let bridge = movable_by(std::slice::from_ref(&path), &[], other);
    let leading = movable_by(&[], &[a.join("alias")], other);
    mode(&b, 0o555);
    // No link on the way can be changed.
    let shut = movable_by(std::slice::from_ref(&path), &[], other);
    let shut_leading = movable_by(&[], &[a.join("alias")], other);
    for d in [&a, &b, &c, &t.path().to_path_buf()] {
        mode(d, 0o755);
    }
    assert_eq!(bridge, Ok(true));
    assert_eq!(leading, Ok(true));
    assert_eq!(shut, Ok(false));
    assert_eq!(shut_leading, Ok(false));
}

#[test]
fn a_sticky_leading_directory_with_an_entry_of_the_run_users_own_counts() {
    if is_root() {
        return;
    }
    let me = sys::getuid();
    let tmp = fs::metadata("/tmp").unwrap();
    if tmp.uid() != 0 || tmp.mode() & 0o1777 != 0o1777 {
        eprintln!("/tmp is not root's and sticky here; not tried");
        return;
    }
    // A name this user moved its protected directory to, in root's sticky
    // `/tmp`, which a pattern names before its first wildcard.
    let moved = tempfile::Builder::new()
        .prefix("ferrowarden-test-")
        .tempdir_in("/tmp")
        .unwrap();
    let owned = movable_by(&[], &[PathBuf::from("/tmp")], me);
    // A sticky directory with entries, none of them the user's.
    let other = me.wrapping_add(1);
    let t = tempfile::tempdir().unwrap();
    let s = t.path().join("s");
    put(t.path(), "s/f");
    mode(&s, 0o1777);
    mode(t.path(), 0o555);
    let none = movable_by(&[], std::slice::from_ref(&s), other);
    mode(t.path(), 0o755);
    drop(moved);
    assert_eq!(owned, Ok(true));
    assert_eq!(none, Ok(false));
}

#[test]
fn a_literal_pattern_that_is_a_link_to_a_name_not_there_counts_where_it_leads() {
    if is_root() {
        return;
    }
    let other = sys::getuid().wrapping_add(1);
    let t = tempfile::tempdir().unwrap();
    let a = t.path().join("a");
    let b = t.path().join("b");
    fs::create_dir(&a).unwrap();
    fs::create_dir(&b).unwrap();
    // `/a/.env` leads to `b/.env`, which is not there: the pattern matches
    // nothing. `b` can be written, so the name could be made there.
    symlink(b.join(".env"), a.join(".env")).unwrap();
    let dangling = pats(&["/a/.env"]);
    // An ordinary name that is not there, beside it.
    let absent = pats(&["/a/none"]);
    let check = |p: &[Pattern]| {
        let found = expansion(p, t.path()).unwrap();
        assert!(found.paths.is_empty(), "the pattern must match nothing");
        patterns_movable_by(p, &found.paths, &found.blocked, t.path(), other)
    };
    mode(&a, 0o555);
    mode(t.path(), 0o555);
    let open_b = check(&dangling);
    let none = check(&absent);
    mode(&b, 0o555);
    let shut_b = check(&dangling);
    for d in [&a, &b, &t.path().to_path_buf()] {
        mode(d, 0o755);
    }
    assert_eq!(open_b, Ok(true));
    assert_eq!(none, Ok(false));
    assert_eq!(shut_b, Ok(false));
}
