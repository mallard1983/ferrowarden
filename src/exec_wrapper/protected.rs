//! Protected paths on the host (#98, part 2a): before every run the wrapper,
//! running as the run user, checks that it cannot open any file or directory
//! the target lists as protected, and that the user's rootless containers
//! (which act as the IDs of its `/etc/subuid` and `/etc/subgid` ranges)
//! cannot reach them either.
//!
//! Everything here is a plain function over paths passed in, so a test can
//! point it at a made-up tree. It fails closed: whatever cannot be finished
//! (an errno that is not one of the few named as "not there" or "not
//! reachable", unparseable data, a bound hit) is [`Incomplete`], which the
//! caller treats as a refusal. Nothing from the host goes into an error
//! value: the caller picks a fixed refusal text.

use std::collections::HashSet;
use std::ffi::{CString, OsString};
use std::fs::Metadata;
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[path = "pattern.rs"]
mod pattern;

pub(super) use pattern::Pattern;
use pattern::{parse as parse_pattern, Comp};

/// The check could not be completed. The caller refuses the run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Incomplete;

/// Directory entries (and named paths) looked at, across all patterns of one
/// [`expansion`]. A tree bigger than this is not walked to its end: the run is
/// refused rather than left half checked.
pub(super) const MAX_ENTRIES: usize = 200_000;
/// How deep a walk goes, in components, so a deep tree (or a loop that the
/// visited set misses) ends in a refusal and not in a stack overflow.
pub(super) const MAX_DEPTH: usize = 64;
/// The time one [`expansion`] may take, in all.
pub(super) const EXPAND_TIMEOUT: Duration = Duration::from_secs(30);
/// The largest `subuid` or `subgid` file that is read. A larger one is not
/// understood.
pub(super) const MAX_SUBID_BYTES: u64 = 1 << 20;
/// The largest ACL attribute that is read: far more than any file system
/// stores.
pub(super) const MAX_ACL_BYTES: usize = 1 << 16;
/// The most groups the run user may have.
pub(super) const MAX_GROUPS: usize = 1 << 16;

/// Read `pattern` as a protected-path pattern, or `None` when it is not one.
/// The grammar is `paths.rs`'s (see `pattern.rs`).
pub(super) fn parse(pattern: &[u8]) -> Option<Pattern> {
    parse_pattern(pattern)
}

/// The limits of one walk. Tests pass small ones.
#[derive(Debug, Clone, Copy)]
pub(super) struct Limits {
    pub max_entries: usize,
    pub max_depth: usize,
    pub timeout: Duration,
}

impl Limits {
    pub(super) const DEFAULT: Limits = Limits {
        max_entries: MAX_ENTRIES,
        max_depth: MAX_DEPTH,
        timeout: EXPAND_TIMEOUT,
    };
}

fn errno(e: &io::Error) -> i32 {
    e.raw_os_error().unwrap_or(0)
}

fn cstring(path: &Path) -> Result<CString, Incomplete> {
    CString::new(path.as_os_str().as_bytes()).map_err(|_| Incomplete)
}

/// `faccessat(AT_FDCWD, path, mode, 0)`: whether this process may do `mode`
/// to `path`. Never opens it (opening a FIFO blocks and opening a device has
/// effects). "No" is `EACCES`, `EPERM`, the path not being there (`ENOENT`,
/// `ENOTDIR`, or `ELOOP` for a link that never ends: nothing can open those
/// either), or, for a write, a read-only file system (`EROFS`); any other
/// errno is [`Incomplete`].
fn may(path: &Path, mode: libc::c_int) -> Result<bool, Incomplete> {
    let c = cstring(path)?;
    // SAFETY: `c` is a NUL-terminated string that outlives the call, and
    // AT_FDCWD with flags 0 asks for the ordinary access check.
    let rc = unsafe { libc::faccessat(libc::AT_FDCWD, c.as_ptr(), mode, 0) };
    if rc == 0 {
        return Ok(true);
    }
    match errno(&io::Error::last_os_error()) {
        libc::EACCES | libc::EPERM | libc::ENOENT | libc::ENOTDIR | libc::ELOOP | libc::EROFS => {
            Ok(false)
        }
        _ => Err(Incomplete),
    }
}

/// What `stat` (following links) says about a path.
enum Probe {
    /// Not there.
    Gone,
    /// A directory on the way cannot be searched by this user.
    Denied,
    Found(Metadata),
}

/// `stat` as the walk needs it: `ENOENT` and `ENOTDIR` mean no such path,
/// `ELOOP` a link that never ends, `EACCES` that a directory on the way
/// cannot be searched; none of those can be opened by this user. Anything
/// else is [`Incomplete`].
fn probe(path: &Path) -> Result<Probe, Incomplete> {
    match std::fs::metadata(path) {
        Ok(md) => Ok(Probe::Found(md)),
        Err(e) => match errno(&e) {
            libc::ENOENT | libc::ENOTDIR | libc::ELOOP => Ok(Probe::Gone),
            libc::EACCES => Ok(Probe::Denied),
            _ => Err(Incomplete),
        },
    }
}

/// What a walk found: the paths the patterns match that the run user can
/// reach, and the directories it stopped at because the run user cannot
/// search them. Behind such a directory there may be more matches, which the
/// run user cannot open, unless the directory is its own and it changes the
/// mode ([`first_owned_by`]). Its rootless containers act as other IDs, so
/// [`first_reachable_by`] looks at these directories too.
pub(super) struct Expansion {
    pub paths: Vec<PathBuf>,
    pub blocked: Vec<PathBuf>,
}

/// One walk of the patterns.
struct Walk {
    limits: Limits,
    started: Instant,
    entries: usize,
    /// Directories a `**` has entered, by device, inode and the place in the
    /// pattern, so a link back up the tree ends the walk there. Cleared for
    /// each pattern.
    seen: HashSet<(u64, u64, usize)>,
    found: Vec<PathBuf>,
    found_set: HashSet<PathBuf>,
    blocked: Vec<PathBuf>,
    blocked_set: HashSet<PathBuf>,
}

impl Walk {
    /// `probe`, noting the directory the run user could not search (the
    /// parent: every directory above it was searched on the way here).
    fn probe(&mut self, path: &Path) -> Result<Probe, Incomplete> {
        let p = probe(path)?;
        if let Probe::Denied = p {
            if let Some(parent) = path.parent() {
                self.block(parent);
            }
        }
        Ok(p)
    }

    fn block(&mut self, dir: &Path) {
        if self.blocked_set.insert(dir.to_path_buf()) {
            self.blocked.push(dir.to_path_buf());
        }
    }

    /// Count one more thing looked at, and stop when a bound is passed.
    fn tick(&mut self) -> Result<(), Incomplete> {
        self.entries += 1;
        if self.entries > self.limits.max_entries || self.started.elapsed() > self.limits.timeout {
            return Err(Incomplete);
        }
        Ok(())
    }

    /// The names in `dir`, or `None` when nothing in it is reachable.
    ///
    /// A directory that cannot be listed but can be searched (`--x`) still
    /// lets the run user open an entry whose name it guesses. The names
    /// cannot be had, so the walk cannot be finished: [`Incomplete`]. One
    /// that cannot be searched either holds nothing the run user can reach.
    fn list(&mut self, dir: &Path) -> Result<Option<Vec<OsString>>, Incomplete> {
        let rd = match std::fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(e) => {
                return match errno(&e) {
                    libc::ENOENT | libc::ENOTDIR | libc::ELOOP => Ok(None),
                    libc::EACCES => {
                        if may(dir, libc::X_OK)? {
                            Err(Incomplete)
                        } else {
                            self.block(dir);
                            Ok(None)
                        }
                    }
                    _ => Err(Incomplete),
                };
            }
        };
        // One that can be listed but not searched (`r--`) gives names that
        // lead nowhere: it is where the walk stops, as for one that cannot be
        // listed either, and not the entries below it, which cannot be looked
        // at.
        if !may(dir, libc::X_OK)? {
            self.block(dir);
            return Ok(None);
        }
        let mut names = Vec::new();
        for entry in rd {
            self.tick()?;
            names.push(entry.map_err(|_| Incomplete)?.file_name());
        }
        Ok(Some(names))
    }

    /// `path` has matched the first `idx` components of `comps`: match the
    /// rest below it.
    fn step(
        &mut self,
        path: &Path,
        comps: &[Comp],
        idx: usize,
        depth: usize,
    ) -> Result<(), Incomplete> {
        if depth > self.limits.max_depth {
            return Err(Incomplete);
        }
        self.tick()?;
        if idx == comps.len() {
            // The whole pattern matched: what it names is protected, with
            // everything under it (`first_open` looks at a directory as a
            // whole).
            if let Probe::Found(_) = self.probe(path)? {
                if self.found_set.insert(path.to_path_buf()) {
                    self.found.push(path.to_path_buf());
                }
            }
            return Ok(());
        }
        match &comps[idx] {
            Comp::Lit(name) => {
                let child = path.join(name);
                if let Probe::Found(_) = self.probe(&child)? {
                    self.step(&child, comps, idx + 1, depth + 1)?;
                }
            }
            Comp::One => {
                if let Some(names) = self.list(path)? {
                    for name in names {
                        self.step(&path.join(name), comps, idx + 1, depth + 1)?;
                    }
                }
            }
            Comp::Any => {
                if let Probe::Found(md) = self.probe(path)? {
                    if md.is_dir() {
                        self.any(path, &md, comps, idx, depth)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// `**` at `comps[idx]`, standing in a directory: it matches nothing
    /// (the rest of the pattern continues here) or any directory below,
    /// links to directories followed. A trailing `**` is dropped by the
    /// parser, so there is always a rest.
    fn any(
        &mut self,
        dir: &Path,
        md: &Metadata,
        comps: &[Comp],
        idx: usize,
        depth: usize,
    ) -> Result<(), Incomplete> {
        if depth > self.limits.max_depth {
            return Err(Incomplete);
        }
        if !self.seen.insert((md.dev(), md.ino(), idx)) {
            return Ok(());
        }
        self.step(dir, comps, idx + 1, depth + 1)?;
        let Some(names) = self.list(dir)? else {
            return Ok(());
        };
        for name in names {
            let child = dir.join(name);
            if let Probe::Found(child_md) = self.probe(&child)? {
                if child_md.is_dir() {
                    self.any(&child, &child_md, comps, idx, depth + 1)?;
                }
            }
        }
        Ok(())
    }
}

/// The existing paths that any of `patterns` names, which the run user (this
/// process) can reach by path, that is, it can search every directory on the
/// way, and the directories it could not enter. `root` is `/` in the binary;
/// tests pass a made-up tree.
pub(super) fn expansion(patterns: &[Pattern], root: &Path) -> Result<Expansion, Incomplete> {
    expansion_with(patterns, root, Limits::DEFAULT)
}

/// [`expansion`] with its limits given.
pub(super) fn expansion_with(
    patterns: &[Pattern],
    root: &Path,
    limits: Limits,
) -> Result<Expansion, Incomplete> {
    let mut walk = Walk {
        limits,
        started: Instant::now(),
        entries: 0,
        seen: HashSet::new(),
        found: Vec::new(),
        found_set: HashSet::new(),
        blocked: Vec::new(),
        blocked_set: HashSet::new(),
    };
    for pattern in patterns {
        walk.seen.clear();
        walk.step(root, pattern.comps(), 0, 0)?;
    }
    Ok(Expansion {
        paths: walk.found,
        blocked: walk.blocked,
    })
}

/// The index of the first of `paths` that the run user (this process) can
/// open: it can read it, or it is a directory it can read or search (a
/// searchable directory opens everything under it by name). `None` when it
/// can open none. A path that has vanished since it was found cannot be
/// opened. This is about the modes as they are: [`first_owned_by`] asks
/// whether the run user could change them.
pub(super) fn first_open(paths: &[PathBuf]) -> Result<Option<usize>, Incomplete> {
    for (i, path) in paths.iter().enumerate() {
        if may(path, libc::R_OK)? {
            return Ok(Some(i));
        }
        let is_dir = match probe(path)? {
            Probe::Found(md) => md.is_dir(),
            // Gone, or out of reach since it was found: it cannot be opened.
            Probe::Gone | Probe::Denied => false,
        };
        if is_dir && may(path, libc::X_OK)? {
            return Ok(Some(i));
        }
    }
    Ok(None)
}

/// The index of the first of `paths` that `uid`, the run user, owns. An owner
/// can always change the mode, so a file of mode 0000, or a directory the walk
/// was stopped at ([`Expansion::blocked`]), is as good as open to it. `None`
/// when it owns none. One whose owner can't be looked up any more is
/// [`Incomplete`]; one that has gone has no owner.
pub(super) fn first_owned_by(paths: &[PathBuf], uid: u32) -> Result<Option<usize>, Incomplete> {
    for (i, path) in paths.iter().enumerate() {
        match probe(path)? {
            Probe::Found(md) if md.uid() == uid => return Ok(Some(i)),
            Probe::Found(_) | Probe::Gone => {}
            Probe::Denied => return Err(Incomplete),
        }
    }
    Ok(None)
}

/// The directories a pattern names before its first wildcard, from `root`
/// down: `/srv/app/.env` gives `/`, `/srv` and `/srv/app`, and
/// `/home/*/.ssh/**` gives `/` and `/home`. They are above whatever the
/// pattern matches, also when it matches nothing now because what it named
/// was moved away. The last name of a pattern with no wildcard is the path
/// itself, not a directory above it.
pub(super) fn leading_dirs(pattern: &Pattern, root: &Path) -> Vec<PathBuf> {
    let comps = pattern.comps();
    let fixed = comps
        .iter()
        .take_while(|c| matches!(c, Comp::Lit(_)))
        .count();
    let above = if fixed == comps.len() {
        fixed.saturating_sub(1)
    } else {
        fixed
    };
    let mut dir = root.to_path_buf();
    let mut out = vec![dir.clone()];
    for c in &comps[..above] {
        if let Comp::Lit(name) = c {
            dir.push(name);
            out.push(dir.clone());
        }
    }
    out
}

/// The path a pattern with no wildcard names, when its last name is a link:
/// the link may lead to a name that is not there, so the pattern matches
/// nothing, and the directories that name would be in are not above
/// anything the expansion found. The run user could make the name there,
/// and a later root read of the protected path would show what it wrote.
/// [`movable_by`] walks such a path like one that was found. A name that is
/// not there, or not a link, gives `None`; a lookup that fails otherwise is
/// [`Incomplete`].
pub(super) fn literal_link(pattern: &Pattern, root: &Path) -> Result<Option<PathBuf>, Incomplete> {
    let mut path = root.to_path_buf();
    for c in pattern.comps() {
        match c {
            Comp::Lit(name) => path.push(name),
            Comp::One | Comp::Any => return Ok(None),
        }
    }
    match std::fs::symlink_metadata(&path) {
        Ok(md) if md.file_type().is_symlink() => Ok(Some(path)),
        Ok(_) => Ok(None),
        Err(e)
            if matches!(
                errno(&e),
                libc::ENOENT | libc::ENOTDIR | libc::EACCES | libc::ELOOP
            ) =>
        {
            Ok(None)
        }
        Err(_) => Err(Incomplete),
    }
}

/// [`movable_by`] for `patterns` expanded from `root`: the ways to the
/// paths found (`paths`) and to the directories the walk could not enter
/// (`blocked`), to a literal pattern that is a link ([`literal_link`]), and
/// to the directories each pattern names before its first wildcard
/// ([`leading_dirs`]).
pub(super) fn patterns_movable_by(
    patterns: &[Pattern],
    paths: &[PathBuf],
    blocked: &[PathBuf],
    root: &Path,
    uid: u32,
) -> Result<bool, Incomplete> {
    let mut ways: Vec<PathBuf> = paths.iter().chain(blocked).cloned().collect();
    for p in patterns {
        if let Some(link) = literal_link(p, root)? {
            ways.push(link);
        }
    }
    // Each directory once: many patterns share a leading directory (`/tmp`),
    // and a sticky one is listed entry by entry.
    ways.sort();
    ways.dedup();
    let leading: Vec<PathBuf> = patterns
        .iter()
        .flat_map(|p| leading_dirs(p, root))
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    movable_by(&ways, &leading, uid)
}

/// The most links a lookup follows, as the kernel does (`MAXSYMLINKS`).
/// More, and the path leads nowhere (`ELOOP`).
const MAX_LINKS: usize = 40;

/// How `uid`, the run user (this process), stands to the directory `dir`:
/// `None` when it cannot rename or remove an entry of it (`dir` is not a
/// directory, not there or out of reach, or it may not write to and search
/// it), `Some(true)` when it can rename any entry (it owns `dir`, and an
/// owner can change the mode, or `dir` is not sticky), `Some(false)` when
/// `dir` is sticky and only the entries it owns are its to rename.
fn rename_rights(dir: &Path, uid: u32) -> Result<Option<bool>, Incomplete> {
    let md = match probe(dir)? {
        Probe::Found(md) => md,
        Probe::Gone | Probe::Denied => return Ok(None),
    };
    if !md.is_dir() {
        return Ok(None);
    }
    if md.uid() == uid {
        return Ok(Some(true));
    }
    if !may(dir, libc::W_OK | libc::X_OK)? {
        return Ok(None);
    }
    Ok(Some(md.mode() & 0o1000 == 0))
}

/// Whether `uid` could rename or remove the entry `name` of the directory
/// `dir`, or put one there. In a sticky directory that is so when the entry
/// is its own, judged by the entry itself (`lstat`: a link of its own to a
/// directory of root's is still its own to rename), or when there is no
/// such entry (it could make one).
fn entry_changeable(dir: &Path, name: &Path, uid: u32) -> Result<bool, Incomplete> {
    match rename_rights(dir, uid)? {
        None => Ok(false),
        Some(true) => Ok(true),
        Some(false) => match std::fs::symlink_metadata(dir.join(name)) {
            Ok(md) => Ok(md.uid() == uid),
            Err(e) if errno(&e) == libc::ENOENT => Ok(true),
            Err(_) => Err(Incomplete),
        },
    }
}

/// Whether `uid` could change what `path` names, looking it up as the
/// kernel does: one name at a time from `/`, each link read and its target
/// looked up in turn (at most [`MAX_LINKS`]; more is a loop, which leads
/// nowhere), the last name's link followed too. Every directory a name is
/// looked up in counts, those reached through a link in the middle of a
/// chain included: the run user could rename or remove that name, or put
/// one there ([`entry_changeable`]). With `inside`, `path` is a directory
/// and renaming any entry of it counts too (sticky: one the run user owns,
/// [`owns_an_entry`]). A name that is not there, or out of the run
/// user's reach, ends the walk: there is nothing beyond it to move.
fn changeable_on_the_way(path: &Path, uid: u32, inside: bool) -> Result<bool, Incomplete> {
    use std::collections::VecDeque;
    use std::path::Component;
    if !path.is_absolute() {
        return Err(Incomplete);
    }
    let mut todo: VecDeque<OsString> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(n) => Some(n.to_os_string()),
            Component::ParentDir => Some(OsString::from("..")),
            _ => None,
        })
        .collect();
    let mut dir = PathBuf::from("/");
    let mut links = 0;
    while let Some(name) = todo.pop_front() {
        if name == ".." {
            dir.pop();
            continue;
        }
        if entry_changeable(&dir, Path::new(&name), uid)? {
            return Ok(true);
        }
        let entry = dir.join(&name);
        let md = match std::fs::symlink_metadata(&entry) {
            Ok(md) => md,
            Err(e) if matches!(errno(&e), libc::ENOENT | libc::ENOTDIR | libc::EACCES) => {
                return Ok(false)
            }
            Err(_) => return Err(Incomplete),
        };
        if md.file_type().is_symlink() {
            links += 1;
            if links > MAX_LINKS {
                return Ok(false);
            }
            let target = match std::fs::read_link(&entry) {
                Ok(t) => t,
                Err(e) if errno(&e) == libc::ENOENT => return Ok(false),
                Err(_) => return Err(Incomplete),
            };
            if target.is_absolute() {
                dir = PathBuf::from("/");
            }
            let mut ahead: Vec<OsString> = target
                .components()
                .filter_map(|c| match c {
                    Component::Normal(n) => Some(n.to_os_string()),
                    Component::ParentDir => Some(OsString::from("..")),
                    _ => None,
                })
                .collect();
            while let Some(n) = ahead.pop() {
                todo.push_front(n);
            }
            continue;
        }
        if !md.is_dir() {
            // A file: nothing is looked up in it.
            return Ok(false);
        }
        dir = entry;
    }
    if !inside {
        return Ok(false);
    }
    match rename_rights(&dir, uid)? {
        None => Ok(false),
        Some(true) => Ok(true),
        Some(false) => owns_an_entry(&dir, uid),
    }
}

/// Whether `uid` owns an entry of the sticky directory `dir`, by the entry
/// itself (`lstat`): such an entry is its own to rename, and it may be a
/// protected name moved away already. At most [`MAX_ENTRIES`] are looked
/// at; a directory with more, or one that cannot be listed to its end, is
/// [`Incomplete`].
fn owns_an_entry(dir: &Path, uid: u32) -> Result<bool, Incomplete> {
    let rd = std::fs::read_dir(dir).map_err(|_| Incomplete)?;
    for (n, entry) in rd.enumerate() {
        if n >= MAX_ENTRIES {
            return Err(Incomplete);
        }
        let entry = entry.map_err(|_| Incomplete)?;
        match std::fs::symlink_metadata(entry.path()) {
            Ok(md) if md.uid() == uid => return Ok(true),
            Ok(_) => {}
            // Gone since it was listed.
            Err(e) if errno(&e) == libc::ENOENT => {}
            Err(_) => return Err(Incomplete),
        }
    }
    Ok(false)
}

/// Whether `uid` could move a protected path out of its name: it could
/// rename or remove an entry on the way to one of `paths` (the paths the
/// patterns match, and the directories the walk could not enter) or to one
/// of `dirs` (the directories a pattern names before its first wildcard,
/// [`leading_dirs`]), or any entry of one of `dirs`. A later root read
/// would then show the file under its new name. The way is the kernel's
/// lookup, links followed wherever they are ([`changeable_on_the_way`]).
pub(super) fn movable_by(
    paths: &[PathBuf],
    dirs: &[PathBuf],
    uid: u32,
) -> Result<bool, Incomplete> {
    for path in paths {
        if changeable_on_the_way(path, uid, false)? {
            return Ok(true);
        }
    }
    for dir in dirs {
        if changeable_on_the_way(dir, uid, true)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The IDs a rootless container of the run user acts as: its own uid and its
/// subordinate ranges, its groups and its subordinate group ranges. Each
/// range is `[start, end)`, in `u64` so that `start + count` cannot wrap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Ids {
    uids: Vec<(u64, u64)>,
    gids: Vec<(u64, u64)>,
}

impl Ids {
    /// Ids from ranges `[start, end)`, for tests.
    #[cfg(test)]
    pub(super) fn from_ranges(uids: Vec<(u64, u64)>, gids: Vec<(u64, u64)>) -> Self {
        Self { uids, gids }
    }

    pub(super) fn has_uid(&self, id: u32) -> bool {
        let id = u64::from(id);
        self.uids.iter().any(|&(a, b)| a <= id && id < b)
    }

    pub(super) fn has_gid(&self, id: u32) -> bool {
        let id = u64::from(id);
        self.gids.iter().any(|&(a, b)| a <= id && id < b)
    }
}

/// The ranges of `owner:start:count` lines in `file` whose owner is `name` or
/// the decimal `uid`. A file that is not there has none. A line that is not
/// three fields with decimal numbers (blank lines are skipped) is
/// [`Incomplete`], whoever's it is: a file this does not understand is not
/// vouched for.
fn subid_ranges(file: &Path, name: &[u8], uid: u32) -> Result<Vec<(u64, u64)>, Incomplete> {
    let f = match std::fs::File::open(file) {
        Ok(f) => f,
        Err(e) if errno(&e) == libc::ENOENT => return Ok(Vec::new()),
        Err(_) => return Err(Incomplete),
    };
    let mut data = Vec::new();
    f.take(MAX_SUBID_BYTES + 1)
        .read_to_end(&mut data)
        .map_err(|_| Incomplete)?;
    if data.len() as u64 > MAX_SUBID_BYTES {
        return Err(Incomplete);
    }
    let uid_text = uid.to_string();
    let mut out = Vec::new();
    for line in data.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let fields: Vec<&[u8]> = line.split(|&b| b == b':').collect();
        let [owner, start, count] = fields[..] else {
            return Err(Incomplete);
        };
        let start = decimal(start)?;
        let count = decimal(count)?;
        if owner == name || owner == uid_text.as_bytes() {
            out.push((start, start.checked_add(count).ok_or(Incomplete)?));
        }
    }
    Ok(out)
}

/// A decimal `u64`, digits only.
fn decimal(text: &[u8]) -> Result<u64, Incomplete> {
    if text.is_empty() || !text.iter().all(u8::is_ascii_digit) {
        return Err(Incomplete);
    }
    std::str::from_utf8(text)
        .ok()
        .and_then(|t| t.parse().ok())
        .ok_or(Incomplete)
}

/// The IDs the run user's containers act as: `uid` and the ranges of
/// `subuid` for `name` or `uid`; `groups` and the ranges of `subgid`.
pub(super) fn ids(
    uid: u32,
    name: &[u8],
    groups: &[u32],
    subuid: &Path,
    subgid: &Path,
) -> Result<Ids, Incomplete> {
    let mut uids = vec![(u64::from(uid), u64::from(uid) + 1)];
    uids.extend(subid_ranges(subuid, name, uid)?);
    let mut gids: Vec<(u64, u64)> = groups
        .iter()
        .map(|&g| (u64::from(g), u64::from(g) + 1))
        .collect();
    gids.extend(subid_ranges(subgid, name, uid)?);
    Ok(Ids { uids, gids })
}

/// The groups of the account `name`, with `gid` (`getgrouplist`).
pub(super) fn groups_of(name: &[u8], gid: u32) -> Result<Vec<u32>, Incomplete> {
    let cname = CString::new(name).map_err(|_| Incomplete)?;
    let mut buf: Vec<libc::gid_t> = vec![0; 64];
    loop {
        let mut n = libc::c_int::try_from(buf.len()).map_err(|_| Incomplete)?;
        // SAFETY: `cname` is NUL-terminated, `buf` holds `n` group ids and
        // `n` says so; on return `n` is the number of groups (written, or
        // needed when the buffer was too small).
        let rc = unsafe { libc::getgrouplist(cname.as_ptr(), gid, buf.as_mut_ptr(), &mut n) };
        let n = usize::try_from(n).map_err(|_| Incomplete)?;
        if rc >= 0 {
            buf.truncate(n.min(buf.len()));
            return Ok(buf);
        }
        // Too small: `n` is the size needed. Grow to it, within a bound.
        if n <= buf.len() || n > MAX_GROUPS {
            return Err(Incomplete);
        }
        buf.resize(n, 0);
    }
}

const ACL_USER: u16 = 0x02;
const ACL_GROUP_OBJ: u16 = 0x04;
const ACL_GROUP: u16 = 0x08;
const ACL_MASK: u16 = 0x10;
const ACL_OTHER: u16 = 0x20;
const ACL_WRITE_BIT: u16 = 0x02;
/// The tags an ACL attribute may hold: `ACL_USER_OBJ`, `ACL_USER`,
/// `ACL_GROUP_OBJ`, `ACL_GROUP`, `ACL_MASK`, `ACL_OTHER`.
const ACL_TAGS: [u16; 6] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20];

/// Whether the ACL attribute `buf` (the kernel's `system.posix_acl_*` form:
/// a `u32` version 2, then 8-byte entries of `u16` tag, `u16` permission,
/// `u32` id, little-endian) grants anything to one of `ids`. The mask entry
/// is ignored, which can only say "reachable" more often. Malformed is
/// [`Incomplete`]. Only the tests ask for "any permission" directly.
#[cfg(test)]
fn acl_reaches(buf: &[u8], ids: &Ids) -> Result<bool, Incomplete> {
    acl_matches(buf, ids, u16::MAX)
}

/// [`acl_reaches`] for the permission bits in `mask` only: whether an
/// `ACL_USER` or `ACL_GROUP` entry of one of `ids` has `perm & mask != 0`
/// (`mask` 2 asks for write).
fn acl_matches(buf: &[u8], ids: &Ids, mask: u16) -> Result<bool, Incomplete> {
    let Some((head, entries)) = buf.split_first_chunk::<4>() else {
        return Err(Incomplete);
    };
    if u32::from_le_bytes(*head) != 2 || entries.len() % 8 != 0 {
        return Err(Incomplete);
    }
    let mut reaches = false;
    for e in entries.as_chunks::<8>().0 {
        let tag = u16::from_le_bytes([e[0], e[1]]);
        let perm = u16::from_le_bytes([e[2], e[3]]);
        let id = u32::from_le_bytes([e[4], e[5], e[6], e[7]]);
        if !ACL_TAGS.contains(&tag) {
            return Err(Incomplete);
        }
        if perm & mask != 0
            && ((tag == ACL_USER && ids.has_uid(id)) || (tag == ACL_GROUP && ids.has_gid(id)))
        {
            reaches = true;
        }
    }
    Ok(reaches)
}

/// The extended attribute `attr` of `path`, or `None` when the file has none
/// (`ENODATA`) or its file system has no such attributes (`ENOTSUP`, which
/// is `EOPNOTSUPP` on Linux).
fn xattr(path: &Path, attr: &str) -> Result<Option<Vec<u8>>, Incomplete> {
    let c = cstring(path)?;
    let a = CString::new(attr).map_err(|_| Incomplete)?;
    let none = |e: &io::Error| matches!(errno(e), libc::ENODATA | libc::ENOTSUP);
    // SAFETY: both strings are NUL-terminated and outlive the call; a null
    // buffer with size 0 asks only for the size.
    let size = unsafe { libc::getxattr(c.as_ptr(), a.as_ptr(), std::ptr::null_mut(), 0) };
    if size < 0 {
        let e = io::Error::last_os_error();
        return if none(&e) { Ok(None) } else { Err(Incomplete) };
    }
    let size = usize::try_from(size).map_err(|_| Incomplete)?;
    if size > MAX_ACL_BYTES {
        return Err(Incomplete);
    }
    let mut buf = vec![0u8; size];
    // SAFETY: as above, and `buf` is writable for `size` bytes. If the
    // attribute grew since the size call the kernel fails with ERANGE, which
    // is Incomplete below.
    let got = unsafe { libc::getxattr(c.as_ptr(), a.as_ptr(), buf.as_mut_ptr().cast(), size) };
    if got < 0 {
        let e = io::Error::last_os_error();
        return if none(&e) { Ok(None) } else { Err(Incomplete) };
    }
    buf.truncate(usize::try_from(got).map_err(|_| Incomplete)?);
    Ok(Some(buf))
}

/// Whether the ACL attribute `attr` of `path` grants anything to `ids`.
fn acl_of(path: &Path, attr: &str, ids: &Ids) -> Result<bool, Incomplete> {
    match xattr(path, attr)? {
        Some(buf) => acl_matches(&buf, ids, u16::MAX),
        None => Ok(false),
    }
}

/// Whether the access ACL `buf` of a file whose owning group is `file_gid`
/// gives write to one of `ids`. With an access ACL the group bits of the
/// mode are the mask, not the owning group's permissions, so each entry that
/// the mask limits (`ACL_USER`, `ACL_GROUP_OBJ`, `ACL_GROUP`) is taken with
/// `perm & mask`; `ACL_OTHER` is not limited by it. A missing mask entry
/// limits nothing. The owner (`ACL_USER_OBJ`) is not looked at: owning the
/// file is decided by the caller. Malformed is [`Incomplete`].
fn acl_write_reaches(buf: &[u8], ids: &Ids, file_gid: u32) -> Result<bool, Incomplete> {
    let Some((head, entries)) = buf.split_first_chunk::<4>() else {
        return Err(Incomplete);
    };
    if u32::from_le_bytes(*head) != 2 || entries.len() % 8 != 0 {
        return Err(Incomplete);
    }
    let mut mask = 0o7u16;
    let mut limited = false;
    let mut other = false;
    for e in entries.as_chunks::<8>().0 {
        let tag = u16::from_le_bytes([e[0], e[1]]);
        let perm = u16::from_le_bytes([e[2], e[3]]);
        let id = u32::from_le_bytes([e[4], e[5], e[6], e[7]]);
        if !ACL_TAGS.contains(&tag) {
            return Err(Incomplete);
        }
        let write = perm & ACL_WRITE_BIT != 0;
        match tag {
            ACL_MASK => mask = perm,
            ACL_OTHER => other |= write,
            ACL_USER if ids.has_uid(id) => limited |= write,
            ACL_GROUP if ids.has_gid(id) => limited |= write,
            ACL_GROUP_OBJ if ids.has_gid(file_gid) => limited |= write,
            _ => {}
        }
    }
    Ok(other || (limited && mask & ACL_WRITE_BIT != 0))
}

/// Whether the access ACL of `path` (owned by group `file_gid`) gives write
/// to one of `ids`: `None` when the file has no access ACL, so its mode bits
/// are the whole answer. A default ACL is not asked: it only governs what is
/// created below a directory, which needs write on the directory itself.
pub(super) fn acl_effective_write(
    path: &Path,
    ids: &Ids,
    file_gid: u32,
) -> Result<Option<bool>, Incomplete> {
    match xattr(path, "system.posix_acl_access")? {
        Some(buf) => acl_write_reaches(&buf, ids, file_gid).map(Some),
        None => Ok(None),
    }
}

/// Whether `ids` could reach `path`: any of them owns it, has its group with
/// a group bit, is granted it by an ACL, "other" has any bit (the design
/// holds protected files to 0600 or 0640), or owns a directory above it (and
/// so can rename or replace what is below). The index of the first path that
/// can be reached.
pub(super) fn first_reachable_by(
    paths: &[PathBuf],
    ids: &Ids,
) -> Result<Option<usize>, Incomplete> {
    for (i, path) in paths.iter().enumerate() {
        let resolved = match std::fs::canonicalize(path) {
            Ok(p) => p,
            // Gone since it was found: nothing to reach.
            Err(e) if errno(&e) == libc::ENOENT => continue,
            // It was reachable a moment ago, so this is not "not there".
            Err(_) => return Err(Incomplete),
        };
        let md = std::fs::metadata(&resolved).map_err(|_| Incomplete)?;
        let mode = md.mode();
        if ids.has_uid(md.uid())
            || mode & 0o007 != 0
            || (ids.has_gid(md.gid()) && mode & 0o070 != 0)
            || acl_of(&resolved, "system.posix_acl_access", ids)?
            || (md.is_dir() && acl_of(&resolved, "system.posix_acl_default", ids)?)
        {
            return Ok(Some(i));
        }
        for dir in resolved.ancestors().skip(1) {
            let dmd = std::fs::metadata(dir).map_err(|_| Incomplete)?;
            if ids.has_uid(dmd.uid()) {
                return Ok(Some(i));
            }
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests;
