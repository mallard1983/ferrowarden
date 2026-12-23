//! The operator's protected paths of one target, as a compose ticket brings
//! them, and the store the helper keeps them in.
//!
//! Nothing on a host held the operator's protected paths where root could
//! trust them: a run request carries them, and the run user can write one. So
//! a compose ticket is bound to a list by its SHA-384, and the list follows
//! it on stdin (`compose_ticket.rs`; a read ticket does the same). The helper
//! keeps the newest list of each target ([`adopt`]) and works from all of
//! them together ([`load_all`]).
//!
//! # The list
//!
//! JSON, `{"protected":["/srv/app/.env","/srv/**/secret"]}`: at most
//! [`MAX_PATTERNS`] patterns, each in the grammar of `crate::pattern` (the
//! grammar Ferrowarden checks a target's patterns with). Any other field,
//! a repeated one, or a pattern that does not parse, is an error that carries
//! nothing of the input. A pattern covers the path it names and everything
//! under it.
//!
//! # The store
//!
//! A root-only directory, `<state>/lists/`, with one file per target named
//! for the first 64 hex characters of the SHA-384 of the target's name,
//! holding `{"target":…,"rev":…,"protected":[…]}`. Revisions only grow:
//! [`adopt`] replaces a stored list only by one with a higher revision.
//! Every write is a temporary file, synced, renamed, and the directory synced.
//! Reading is strict, as for the installer's own records
//! ([`crate::install::written`]): a file that is unreadable, garbled, open to
//! others or not named for its target is an error, never "no list", because
//! a missing list would let a protected path go unprotected.

use std::ffi::{OsStr, OsString};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};

use crate::install::fsx::{self, effective_uid, hex, unlinkat};
use crate::install::spent;
use crate::pattern::{parse, Comp, Pattern};
use crate::ticket::MAX_LIST;
use crate::ticket::MAX_TARGET;

/// The most patterns of a list.
pub(crate) const MAX_PATTERNS: usize = 1024;
/// The most lists the store holds, one per target. A directory with more is
/// refused, not read in part.
pub(crate) const MAX_LISTS: usize = 100_000;
/// The most bytes of a stored list: the list itself, and the target and
/// revision around it.
const MAX_STORED: usize = MAX_LIST as usize + 4096;
/// The first part of the name of a file that is being written. A leftover
/// one (a crash between its creation and the rename) is removed by
/// [`load_all`].
const TEMP_PREFIX: &str = ".fwlist-tmp-";
/// The length of a stored list's name, in hex characters.
const NAME_LEN: usize = 64;

/// Reads a JSON object. (Serde would also fill a struct from an array, by
/// position.)
fn object<T: serde::de::DeserializeOwned>(json: &[u8]) -> Result<T, ()> {
    if json.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err(());
    }
    serde_json::from_slice(json).map_err(|_| ())
}

/// The list as JSON has it.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawList {
    protected: Vec<String>,
}

/// A target's protected patterns, parsed, with the text each was written as,
/// so the list can be written back as it came.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProtectedList {
    texts: Vec<String>,
    patterns: Vec<Pattern>,
}

impl ProtectedList {
    /// Reads the JSON of a list. `Err` carries nothing: any fault is the same
    /// refusal.
    pub(crate) fn parse(json: &[u8]) -> Result<ProtectedList, ()> {
        if json.len() as u64 > MAX_LIST {
            return Err(());
        }
        let raw: RawList = object(json)?;
        Self::from_texts(raw.protected)
    }

    /// A list of these patterns, each checked.
    pub(crate) fn from_texts(texts: Vec<String>) -> Result<ProtectedList, ()> {
        if texts.len() > MAX_PATTERNS {
            return Err(());
        }
        let patterns = texts
            .iter()
            .map(|t| parse(t.as_bytes()).ok_or(()))
            .collect::<Result<Vec<_>, ()>>()?;
        Ok(ProtectedList { texts, patterns })
    }

    /// The list as the JSON it was read from (the patterns as written, in
    /// their order).
    #[cfg(test)]
    pub(crate) fn to_json(&self) -> Vec<u8> {
        let raw = RawList {
            protected: self.texts.clone(),
        };
        // A list of strings always serialises.
        serde_json::to_vec(&raw).unwrap_or_default()
    }

    /// The patterns as written.
    #[cfg(test)]
    pub(crate) fn texts(&self) -> &[String] {
        &self.texts
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.texts.len()
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.texts.is_empty()
    }

    /// The patterns that name one path, without a wildcard, as that path.
    pub(crate) fn literal_paths(&self) -> impl Iterator<Item = String> + '_ {
        self.patterns.iter().filter_map(|p| {
            p.comps().iter().try_fold(String::new(), |path, c| match c {
                Comp::Lit(name) => Some(format!("{path}/{name}")),
                Comp::One | Comp::Any => None,
            })
        })
    }

    /// Whether `path`, or a directory above it, matches a pattern: a pattern
    /// covers what is under it. Judged by names alone. A path that is not
    /// absolute, or that has a `.` or `..` component, is not one a name can
    /// be matched against, so it counts as covered (when the list has any
    /// pattern at all): the caller is meant to pass a normalised path, and
    /// one that is not is not trusted.
    pub(crate) fn covers(&self, path: &str) -> bool {
        if self.patterns.is_empty() {
            return false;
        }
        let Some(names) = names_of(path) else {
            return true;
        };
        self.patterns.iter().any(|p| pattern_covers(p, &names))
    }

    /// Whether some path at or under `dir` could match a pattern, or `dir`
    /// itself is covered. It is how a bind mount of a directory is refused
    /// when it holds a protected path. Judged by names alone, so it is
    /// conservative: a `**` may match nothing or anything, and a literal name
    /// can always be the name of something under `dir`, so whenever a pattern
    /// is not ruled out by the names of `dir` itself the answer is yes. The
    /// same for a `dir` that is not a normalised absolute path.
    pub(crate) fn reaches_under(&self, dir: &str) -> bool {
        if self.patterns.is_empty() {
            return false;
        }
        let Some(names) = names_of(dir) else {
            return true;
        };
        self.patterns.iter().any(|p| pattern_reaches(p, &names))
    }
}

/// The names of an absolute, normalised path (empty components, a trailing
/// `/` among them, are dropped as the pattern grammar drops them), or `None`
/// for any other path.
fn names_of(path: &str) -> Option<Vec<&str>> {
    if !path.starts_with('/') || path.contains('\0') {
        return None;
    }
    let names: Vec<&str> = path.split('/').filter(|n| !n.is_empty()).collect();
    if names.iter().any(|n| *n == "." || *n == "..") {
        return None;
    }
    Some(names)
}

/// Lets every `**` that is reached match nothing, too.
fn spread(comps: &[Comp], states: &mut [bool]) {
    for (i, c) in comps.iter().enumerate() {
        if states[i] && *c == Comp::Any {
            states[i + 1] = true;
        }
    }
}

/// The pattern as a machine over the names of a path: `states[i]` is "the
/// first `i` components of the pattern have matched". The start state is
/// where only what is above the pattern's first component has been seen.
fn start(comps: &[Comp]) -> Vec<bool> {
    let mut states = vec![false; comps.len() + 1];
    states[0] = true;
    spread(comps, &mut states);
    states
}

/// The states after one more name.
fn step(comps: &[Comp], states: &[bool], name: &str) -> Vec<bool> {
    let mut next = vec![false; comps.len() + 1];
    for (i, c) in comps.iter().enumerate() {
        if !states[i] {
            continue;
        }
        match c {
            Comp::Lit(lit) => {
                if lit == name {
                    next[i + 1] = true;
                }
            }
            Comp::One => next[i + 1] = true,
            // `**` takes this name and goes on taking.
            Comp::Any => next[i] = true,
        }
    }
    spread(comps, &mut next);
    next
}

fn pattern_covers(pattern: &Pattern, names: &[&str]) -> bool {
    let comps = pattern.comps();
    let m = comps.len();
    let mut states = start(comps);
    for name in names {
        states = step(comps, &states, name);
        // Every component matched: this name is the pattern's, or under it.
        if states[m] {
            return true;
        }
    }
    false
}

fn pattern_reaches(pattern: &Pattern, names: &[&str]) -> bool {
    let comps = pattern.comps();
    let m = comps.len();
    let mut states = start(comps);
    for name in names {
        states = step(comps, &states, name);
        if states[m] {
            return true;
        }
        if !states.iter().any(|s| *s) {
            return false;
        }
    }
    // Some state is alive: the rest of the pattern can be matched by names
    // under `dir`, whatever they are (a literal is a name, `*` any name, and
    // `**` none).
    states.iter().any(|s| *s)
}

// ---- the store ----

/// A stored list: what [`load_all`] gives back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Stored {
    pub target: String,
    pub rev: u64,
    pub list: ProtectedList,
}

/// What [`adopt`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Adopted {
    /// There was none, or an older one: the stored list is now this one.
    Stored,
    /// The same revision and the same content as the one stored.
    Same,
    /// The stored list has a higher revision and is kept, and it is another
    /// list than the one sent: the sender's list was not taken.
    Older,
    /// The stored list has a higher revision and is kept, and it has the
    /// content of the one sent: nothing the sender holds is missing.
    OlderSame,
}

/// The stored list as it is in the file.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStored {
    target: String,
    rev: u64,
    protected: Vec<String>,
}

/// The name of the file of `target`.
pub(crate) fn name_of(target: &str) -> OsString {
    let mut name = hex(&Sha384::digest(target.as_bytes()));
    name.truncate(NAME_LEN);
    OsString::from(name)
}

fn is_name(name: &OsStr) -> bool {
    let b = name.as_bytes();
    b.len() == NAME_LEN && b.iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// A name a writer in progress may have left: [`TEMP_PREFIX`] and 16 hex.
fn is_temp_name(name: &OsStr) -> bool {
    name.as_bytes()
        .strip_prefix(TEMP_PREFIX.as_bytes())
        .is_some_and(|r| r.len() == 16 && r.iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')))
}

fn target_ok(target: &str) -> bool {
    !target.is_empty() && target.len() <= MAX_TARGET && target.chars().all(|c| !c.is_control())
}

fn parse_stored(bytes: &[u8], name: &OsStr) -> Result<Stored, ()> {
    let raw: RawStored = object(bytes)?;
    if !target_ok(&raw.target) || name_of(&raw.target) != name {
        return Err(());
    }
    Ok(Stored {
        list: ProtectedList::from_texts(raw.protected)?,
        target: raw.target,
        rev: raw.rev,
    })
}

/// Stores `list` as revision `rev` of `target`'s, if that is newer than what
/// is stored: a higher `rev` replaces it, the same `rev` with the same
/// content is [`Adopted::Same`], and a lower one leaves the stored list
/// ([`Adopted::Older`] when the content differs, so the caller can tell the
/// sender its list was not taken, [`Adopted::OlderSame`] when it does not).
/// The same `rev` with other content is an error: a
/// revision names one list, so two lists under it mean something is wrong
/// and nothing is kept on a guess. Written atomically and durably. `dir` is
/// the store's directory, opened for reading and syncing; call it under the
/// helper's exclusive protected-file lock, so no reader sees it half done.
pub(crate) fn adopt(
    dir: &OwnedFd,
    target: &str,
    rev: u64,
    list: &ProtectedList,
) -> Result<Adopted, ()> {
    if !target_ok(target) {
        return Err(());
    }
    let name = name_of(target);
    if let Some(bytes) = fsx::read_record(dir, &name, effective_uid(), MAX_STORED)? {
        let stored = parse_stored(&bytes, &name)?;
        if stored.target != target {
            return Err(());
        }
        if rev == stored.rev && stored.list.texts != list.texts {
            return Err(());
        }
        if rev <= stored.rev {
            // Written again as it is: a call that failed after the rename may
            // have left it without it being on disk for good.
            // data-inventory: compose-helper-list, read-helper-list
            fsx::write_atomic(dir, &name, TEMP_PREFIX, &bytes)?;
            return Ok(if rev == stored.rev {
                Adopted::Same
            } else if stored.list.texts == list.texts {
                Adopted::OlderSame
            } else {
                Adopted::Older
            });
        }
    } else {
        // One more than `load_all` reads would stop every later call. Its own
        // descriptor, since a listing moves the one it is made from.
        let again = fsx::Fs::reopen_dir(dir).map_err(|_| ())?;
        let names = spent::list_whole(&again, spent::LIST_MAX).map_err(|_| ())?;
        if names.iter().filter(|n| is_name(n)).count() >= MAX_LISTS {
            return Err(());
        }
    }
    let raw = RawStored {
        target: target.to_owned(),
        rev,
        protected: list.texts.clone(),
    };
    let bytes = serde_json::to_vec(&raw).map_err(|_| ())?;
    // data-inventory: compose-helper-list, read-helper-list
    fsx::write_atomic(dir, &name, TEMP_PREFIX, &bytes)?;
    Ok(Adopted::Stored)
}

/// The stored list of `target`, or `None` when there is none. Strict, as
/// [`load_all`] is.
#[cfg(test)]
pub(crate) fn load(dir: &OwnedFd, target: &str) -> Result<Option<Stored>, ()> {
    if !target_ok(target) {
        return Err(());
    }
    let name = name_of(target);
    let Some(bytes) = fsx::read_record(dir, &name, effective_uid(), MAX_STORED)? else {
        return Ok(None);
    };
    let stored = parse_stored(&bytes, &name)?;
    if stored.target != target {
        return Err(());
    }
    Ok(Some(stored))
}

/// Every stored list, at most [`MAX_LISTS`]. Strict: a file that is
/// unreadable, garbled, open to others, named for another target, or not a
/// stored list at all is an error. A leftover temporary file of [`adopt`]'s
/// own naming (a crash before its rename) is ignored and removed. Call it
/// under the helper's protected-file lock, so no write of [`adopt`] is in
/// progress.
pub(crate) fn load_all(dir: &OwnedFd) -> Result<Vec<Stored>, ()> {
    let names = spent::list_whole(dir, spent::LIST_MAX).map_err(|_| ())?;
    let mut out = Vec::new();
    for name in &names {
        if is_temp_name(name) {
            // data-inventory: compose-helper-list, read-helper-list
            unlinkat(dir.as_raw_fd(), name);
            continue;
        }
        if !is_name(name) || out.len() >= MAX_LISTS {
            return Err(());
        }
        let bytes = fsx::read_record(dir, name, effective_uid(), MAX_STORED)?.ok_or(())?;
        out.push(parse_stored(&bytes, name)?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    use crate::install::fsx::Fs;

    use super::*;

    fn list(patterns: &[&str]) -> ProtectedList {
        ProtectedList::from_texts(patterns.iter().map(|p| (*p).to_owned()).collect()).unwrap()
    }

    #[test]
    fn parses_and_writes_back_the_same_json() {
        let text = br#"{"protected":["/srv/app/.env","/srv/**/secret"]}"#;
        let l = ProtectedList::parse(text).unwrap();
        assert_eq!(l.len(), 2);
        assert_eq!(l.texts(), ["/srv/app/.env", "/srv/**/secret"]);
        assert_eq!(l.to_json(), text);
        assert_eq!(ProtectedList::parse(&l.to_json()).unwrap(), l);
        // Written as it came, not as the grammar would normalise it.
        let odd = br#"{"protected":["//srv//app/","/srv/**/**"]}"#;
        assert_eq!(ProtectedList::parse(odd).unwrap().to_json(), odd);
    }

    #[test]
    fn a_stored_list_is_an_object() {
        let name = name_of("t");
        assert!(parse_stored(br#"{"target":"t","rev":1,"protected":[]}"#, &name).is_ok());
        assert!(parse_stored(br#"["t",1,[]]"#, &name).is_err());
    }

    #[test]
    fn a_list_that_is_kept_is_written_again() {
        // So one whose directory was not synced the first time is, before
        // anything relies on it.
        let d = tempfile::tempdir().unwrap();
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let fs = Fs::new(d.path().to_path_buf(), effective_uid());
        let dir = fs.open_private_dir(Path::new("/lists"), true).unwrap();
        let file = d.path().join("lists").join(name_of("t"));
        let inode = || {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(&file).unwrap().ino()
        };
        let two = list(&["/srv/b"]);
        assert_eq!(adopt(&dir, "t", 2, &two), Ok(Adopted::Stored));
        for (rev, sent, want) in [
            (2, &two, Adopted::Same),
            (1, &list(&["/srv/a"]), Adopted::Older),
            (1, &two, Adopted::OlderSame),
        ] {
            let (before, text) = (inode(), std::fs::read(&file).unwrap());
            assert_eq!(adopt(&dir, "t", rev, sent), Ok(want));
            assert_ne!(inode(), before);
            assert_eq!(std::fs::read(&file).unwrap(), text);
        }
    }

    #[test]
    fn an_empty_list_is_a_list() {
        let l = ProtectedList::parse(br#"{"protected":[]}"#).unwrap();
        assert!(l.is_empty());
        assert!(!l.covers("/srv/app/.env"));
        assert!(!l.reaches_under("/"));
    }

    #[test]
    fn anything_else_is_refused() {
        for bad in [
            &b""[..],
            b"{}",
            b"[]",
            b"[[]]",
            b" [[\"/srv/a\"]]",
            b"null",
            b"\"/srv\"",
            br#"{"protected":null}"#,
            br#"{"protected":"/srv/a"}"#,
            br#"{"protected":[1]}"#,
            br#"{"protected":["/srv/a"],"extra":[]}"#,
            br#"{"protected":["/srv/a"],"protected":[]}"#,
            br#"{"Protected":["/srv/a"]}"#,
            br#"{"protected":["/srv/a"]} x"#,
            br#"{"protected":["/srv/a"]"#,
            // Patterns the grammar refuses.
            br#"{"protected":[""]}"#,
            br#"{"protected":["relative/x"]}"#,
            br#"{"protected":["/"]}"#,
            br#"{"protected":["/**"]}"#,
            br#"{"protected":["/srv/../x"]}"#,
            br#"{"protected":["/srv/./x"]}"#,
            br#"{"protected":["/srv/a*"]}"#,
            br#"{"protected":["/srv/*a"]}"#,
            br#"{"protected":["/srv/a\nb"]}"#,
            br#"{"protected":["/srv/a\u0000b"]}"#,
            // One bad pattern among good ones.
            br#"{"protected":["/srv/a","bad"]}"#,
        ] {
            assert_eq!(
                ProtectedList::parse(bad),
                Err(()),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
        // Not UTF-8.
        assert_eq!(
            ProtectedList::parse(b"{\"protected\":[\"/srv/\xff\"]}"),
            Err(())
        );
    }

    #[test]
    fn the_number_of_patterns_is_bounded() {
        let many = |n: usize| -> Vec<String> { (0..n).map(|i| format!("/srv/p{i}")).collect() };
        assert!(ProtectedList::from_texts(many(MAX_PATTERNS)).is_ok());
        assert!(ProtectedList::from_texts(many(MAX_PATTERNS + 1)).is_err());
        let json = |n: usize| serde_json::to_vec(&RawList { protected: many(n) }).unwrap();
        assert!(ProtectedList::parse(&json(MAX_PATTERNS)).is_ok());
        assert!(ProtectedList::parse(&json(MAX_PATTERNS + 1)).is_err());
        // And the size of the document.
        let mut huge = br#"{"protected":[]}"#.to_vec();
        huge.extend(std::iter::repeat_n(b' ', MAX_LIST as usize));
        assert!(ProtectedList::parse(&huge).is_err());
    }

    #[test]
    fn a_pattern_longer_than_the_grammar_allows_is_refused() {
        let ok = format!("/{}", "a".repeat(crate::pattern::MAX_PATTERN_BYTES - 1));
        let bad = format!("/{}", "a".repeat(crate::pattern::MAX_PATTERN_BYTES));
        assert!(ProtectedList::from_texts(vec![ok]).is_ok());
        assert!(ProtectedList::from_texts(vec![bad]).is_err());
    }

    #[test]
    fn covers_a_literal_pattern_and_what_is_under_it() {
        let l = list(&["/srv/app/.env"]);
        assert!(l.covers("/srv/app/.env"));
        assert!(l.covers("/srv/app/.env/x"));
        assert!(l.covers("/srv/app/.env/x/y/z"));
        // Above it, beside it, and near misses.
        assert!(!l.covers("/srv/app"));
        assert!(!l.covers("/srv"));
        assert!(!l.covers("/"));
        assert!(!l.covers("/srv/app/.env2"));
        assert!(!l.covers("/srv/app/.en"));
        assert!(!l.covers("/srv/app/other"));
        assert!(!l.covers("/srv/apps/.env"));
        assert!(!l.covers("/srv/app/x/.env"));
        assert!(!l.covers("/x/srv/app/.env"));
    }

    #[test]
    fn a_directory_pattern_is_not_a_prefix_of_its_neighbours() {
        let l = list(&["/srv"]);
        assert!(l.covers("/srv"));
        assert!(l.covers("/srv/a"));
        assert!(l.covers("/srv/a/b"));
        assert!(!l.covers("/srvx"));
        assert!(!l.covers("/srvx/a"));
        assert!(!l.covers("/sr"));
        assert!(!l.covers("/"));
        assert!(!l.covers("/x/srv"));
        // And the other way round: a pattern longer than the path.
        let l = list(&["/srvx"]);
        assert!(!l.covers("/srv"));
        assert!(l.covers("/srvx"));
    }

    #[test]
    fn a_trailing_slash_or_double_slash_changes_nothing() {
        let l = list(&["/srv/app/"]);
        assert!(l.covers("/srv/app"));
        assert!(l.covers("/srv/app/"));
        assert!(l.covers("//srv//app//x"));
        assert!(!l.covers("/srv//apps"));
        assert!(!l.covers("/srv/"));
    }

    #[test]
    fn star_is_exactly_one_component_any_name() {
        let l = list(&["/srv/*/.env"]);
        assert!(l.covers("/srv/a/.env"));
        assert!(l.covers("/srv/.hidden/.env"));
        assert!(l.covers("/srv/a/.env/x"));
        assert!(!l.covers("/srv/.env"));
        assert!(!l.covers("/srv/a/b/.env"));
        assert!(!l.covers("/srv/a"));
        assert!(!l.covers("/srv"));
        assert!(!l.covers("/x/a/.env"));
        // A star at the end covers the children, and what is under them.
        let l = list(&["/srv/*"]);
        assert!(!l.covers("/srv"));
        assert!(l.covers("/srv/a"));
        assert!(l.covers("/srv/a/b"));
        assert!(!l.covers("/srvx/a"));
        // Two stars in a row are two components.
        let l = list(&["/a/*/*/z"]);
        assert!(l.covers("/a/1/2/z"));
        assert!(!l.covers("/a/1/z"));
        assert!(!l.covers("/a/1/2/3/z"));
    }

    #[test]
    fn double_star_in_the_middle_is_zero_or_more_components() {
        let l = list(&["/srv/**/secret"]);
        assert!(l.covers("/srv/secret"));
        assert!(l.covers("/srv/a/secret"));
        assert!(l.covers("/srv/a/b/c/secret"));
        assert!(l.covers("/srv/a/secret/x"));
        assert!(l.covers("/srv/secret/secret"));
        assert!(l.covers("/srv/a/secret/b/secret"));
        assert!(!l.covers("/srv"));
        assert!(!l.covers("/srv/a"));
        assert!(!l.covers("/srv/secrets"));
        assert!(!l.covers("/srv/a/secrets/b"));
        assert!(!l.covers("/srvx/secret"));
        assert!(!l.covers("/x/srv/secret"));
        assert!(!l.covers("/secret"));
        // `**` first.
        let l = list(&["/**/.env"]);
        assert!(l.covers("/.env"));
        assert!(l.covers("/a/b/.env"));
        assert!(l.covers("/a/b/.env/c"));
        assert!(!l.covers("/a/b/env"));
        assert!(!l.covers("/"));
        // Several, and next to a star.
        let l = list(&["/a/**/b/**/c"]);
        assert!(l.covers("/a/b/c"));
        assert!(l.covers("/a/x/b/y/c"));
        assert!(l.covers("/a/b/b/c"));
        assert!(!l.covers("/a/b"));
        assert!(!l.covers("/a/c/b"));
        let l = list(&["/a/**/*/c"]);
        assert!(l.covers("/a/x/c"));
        assert!(l.covers("/a/x/y/c"));
        assert!(!l.covers("/a/c"));
        let l = list(&["/a/**/**/c"]);
        assert!(l.covers("/a/c"));
        assert!(l.covers("/a/x/y/c"));
    }

    #[test]
    fn a_trailing_double_star_is_dropped() {
        let l = list(&["/srv/app/**"]);
        assert!(l.covers("/srv/app"));
        assert!(l.covers("/srv/app/x"));
        assert!(!l.covers("/srv"));
        assert!(!l.covers("/srvx"));
    }

    #[test]
    fn any_pattern_of_the_list_covers() {
        let l = list(&["/a/x", "/b/*/y", "/c/**/z"]);
        assert!(l.covers("/a/x/q"));
        assert!(l.covers("/b/1/y"));
        assert!(l.covers("/c/1/2/z"));
        assert!(!l.covers("/a/y"));
        assert!(!l.covers("/b/y"));
        assert!(!l.covers("/c/z2"));
    }

    #[test]
    fn a_path_that_is_not_normalised_counts_as_covered() {
        // Not a path a name can be matched against: not trusted.
        let l = list(&["/srv/app/.env"]);
        for odd in [
            "",
            "srv/x",
            "./x",
            "/srv/../etc",
            "/srv/./x",
            "/a/..",
            "/a/.",
            "/a\0b",
        ] {
            assert!(l.covers(odd), "{odd:?}");
            assert!(l.reaches_under(odd), "{odd:?}");
        }
        // Even with nothing in the list there is nothing to be wrong about.
        let empty = list(&[]);
        assert!(!empty.covers("/srv/../x"));
        assert!(!empty.reaches_under("/srv/../x"));
    }

    #[test]
    fn reaches_under_a_literal_pattern() {
        let l = list(&["/srv/app/.env"]);
        // Above the pattern: something under it can match.
        assert!(l.reaches_under("/"));
        assert!(l.reaches_under("/srv"));
        assert!(l.reaches_under("/srv/"));
        assert!(l.reaches_under("/srv/app"));
        // The path itself, and under it.
        assert!(l.reaches_under("/srv/app/.env"));
        assert!(l.reaches_under("/srv/app/.env/x"));
        // Elsewhere.
        assert!(!l.reaches_under("/srvx"));
        assert!(!l.reaches_under("/srv/apps"));
        assert!(!l.reaches_under("/srv/app/data"));
        assert!(!l.reaches_under("/srv/app/data/x"));
        assert!(!l.reaches_under("/srv/other"));
        assert!(!l.reaches_under("/x"));
        assert!(!l.reaches_under("/srv/app/.en"));
        assert!(!l.reaches_under("/srv/app/.env2"));
    }

    #[test]
    fn reaches_under_a_directory_pattern_boundaries() {
        let l = list(&["/srv"]);
        assert!(l.reaches_under("/"));
        assert!(l.reaches_under("/srv"));
        assert!(l.reaches_under("/srv/a"));
        assert!(!l.reaches_under("/srvx"));
        assert!(!l.reaches_under("/sr"));
        assert!(!l.reaches_under("/x"));
        let l = list(&["/srv/a/b"]);
        assert!(l.reaches_under("/srv/a"));
        assert!(l.reaches_under("/srv/a/b"));
        assert!(l.reaches_under("/srv/a/b/c"));
        assert!(!l.reaches_under("/srv/a/c"));
        assert!(!l.reaches_under("/srv/ab"));
    }

    #[test]
    fn reaches_under_with_stars() {
        let l = list(&["/srv/*/.env"]);
        assert!(l.reaches_under("/"));
        assert!(l.reaches_under("/srv"));
        // Any name can be the star.
        assert!(l.reaches_under("/srv/a"));
        assert!(l.reaches_under("/srv/anything"));
        assert!(l.reaches_under("/srv/a/.env"));
        assert!(l.reaches_under("/srv/a/.env/x"));
        // Past the star the next name must be `.env`.
        assert!(!l.reaches_under("/srv/a/b"));
        assert!(!l.reaches_under("/srv/a/data"));
        assert!(!l.reaches_under("/srvx"));
        assert!(!l.reaches_under("/x"));
    }

    #[test]
    fn reaches_under_with_double_stars() {
        let l = list(&["/srv/**/secret"]);
        assert!(l.reaches_under("/"));
        assert!(l.reaches_under("/srv"));
        // `**` can be anything, so anything under /srv can lead to a `secret`.
        assert!(l.reaches_under("/srv/a"));
        assert!(l.reaches_under("/srv/a/b/c/d"));
        assert!(l.reaches_under("/srv/secret"));
        assert!(l.reaches_under("/srv/a/secret"));
        assert!(l.reaches_under("/srv/a/secret/x"));
        assert!(!l.reaches_under("/srvx"));
        assert!(!l.reaches_under("/x"));
        assert!(!l.reaches_under("/x/srv"));
        // `**` first matches anywhere.
        let l = list(&["/**/.env"]);
        assert!(l.reaches_under("/"));
        assert!(l.reaches_under("/anything/at/all"));
        // Fixed names after the `**` are matched at the end, anywhere.
        let l = list(&["/a/**/b/c"]);
        assert!(l.reaches_under("/a/x/y"));
        assert!(l.reaches_under("/a/x/b"));
        assert!(!l.reaches_under("/b"));
        assert!(!l.reaches_under("/ax"));
    }

    #[test]
    fn reaches_under_a_pattern_ending_in_a_star() {
        let l = list(&["/srv/app/*"]);
        assert!(l.reaches_under("/srv/app"));
        // The star is covered: every child is a protected path.
        assert!(l.reaches_under("/srv/app/x"));
        assert!(l.reaches_under("/srv/app/x/y"));
        assert!(!l.reaches_under("/srv/apps"));
        assert!(!l.reaches_under("/srv/other"));
    }

    #[test]
    fn reaches_under_with_several_patterns() {
        let l = list(&["/a/x", "/b/*/y"]);
        assert!(l.reaches_under("/a"));
        assert!(l.reaches_under("/b/q"));
        assert!(l.reaches_under("/"));
        assert!(!l.reaches_under("/c"));
        assert!(!l.reaches_under("/a/z"));
        assert!(!l.reaches_under("/b/q/z"));
    }

    #[test]
    fn covers_implies_reaches_under() {
        let l = list(&["/srv/**/secret", "/opt/*/.env", "/data/x"]);
        for p in [
            "/srv/secret",
            "/srv/a/secret/b",
            "/opt/z/.env",
            "/data/x/y",
            "/data/x",
        ] {
            assert!(l.covers(p), "{p}");
            assert!(l.reaches_under(p), "{p}");
        }
    }

    // ---- the store ----

    struct Store {
        d: tempfile::TempDir,
        fd: OwnedFd,
    }

    fn store() -> Store {
        let d = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(d.path()).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
        let fs = Fs::new(root, effective_uid());
        let fd = fs.open_private_dir(Path::new("/lists"), true).unwrap();
        Store { d, fd }
    }

    impl Store {
        fn path(&self, target: &str) -> std::path::PathBuf {
            self.d.path().join("lists").join(name_of(target))
        }
        fn names(&self) -> usize {
            std::fs::read_dir(self.d.path().join("lists"))
                .unwrap()
                .count()
        }
    }

    #[test]
    fn a_first_list_is_stored_privately() {
        let s = store();
        let l = list(&["/srv/app/.env"]);
        assert_eq!(adopt(&s.fd, "host-a", 5, &l), Ok(Adopted::Stored));
        let stored = load(&s.fd, "host-a").unwrap().unwrap();
        assert_eq!(
            stored,
            Stored {
                target: "host-a".into(),
                rev: 5,
                list: l
            }
        );
        assert_eq!(
            std::fs::metadata(s.path("host-a"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o600
        );
        assert_eq!(
            std::fs::read_to_string(s.path("host-a")).unwrap(),
            r#"{"target":"host-a","rev":5,"protected":["/srv/app/.env"]}"#
        );
        assert_eq!(load(&s.fd, "host-b").unwrap(), None);
        assert_eq!(s.names(), 1);
    }

    #[test]
    fn a_higher_revision_replaces_and_a_lower_one_does_not() {
        let s = store();
        let a = list(&["/a"]);
        let b = list(&["/b"]);
        let c = list(&["/c"]);
        assert_eq!(adopt(&s.fd, "t", 5, &a), Ok(Adopted::Stored));
        assert_eq!(adopt(&s.fd, "t", 6, &b), Ok(Adopted::Stored));
        assert_eq!(load(&s.fd, "t").unwrap().unwrap().list, b);
        // Lower: kept as it is, whatever the content; with other content
        // the answer says the list sent was not taken.
        assert_eq!(adopt(&s.fd, "t", 5, &a), Ok(Adopted::Older));
        assert_eq!(adopt(&s.fd, "t", 0, &c), Ok(Adopted::Older));
        assert_eq!(adopt(&s.fd, "t", 5, &b), Ok(Adopted::OlderSame));
        assert_eq!(adopt(&s.fd, "t", 0, &b), Ok(Adopted::OlderSame));
        let kept = load(&s.fd, "t").unwrap().unwrap();
        assert_eq!((kept.rev, kept.list), (6, b));
        assert_eq!(s.names(), 1);
    }

    #[test]
    fn the_same_revision_is_fine_with_the_same_content_only() {
        let s = store();
        let a = list(&["/a", "/b/*"]);
        adopt(&s.fd, "t", 9, &a).unwrap();
        assert_eq!(adopt(&s.fd, "t", 9, &a), Ok(Adopted::Same));
        assert_eq!(adopt(&s.fd, "t", 9, &list(&["/a"])), Err(()));
        // Order is content.
        assert_eq!(adopt(&s.fd, "t", 9, &list(&["/b/*", "/a"])), Err(()));
        // And nothing changed.
        assert_eq!(load(&s.fd, "t").unwrap().unwrap().list, a);
    }

    #[test]
    fn revision_zero_and_the_largest_work() {
        let s = store();
        assert_eq!(adopt(&s.fd, "t", 0, &list(&["/a"])), Ok(Adopted::Stored));
        assert_eq!(
            adopt(&s.fd, "t", u64::MAX, &list(&["/b"])),
            Ok(Adopted::Stored)
        );
        assert_eq!(
            adopt(&s.fd, "t", u64::MAX - 1, &list(&["/c"])),
            Ok(Adopted::Older)
        );
        assert_eq!(load(&s.fd, "t").unwrap().unwrap().rev, u64::MAX);
    }

    #[test]
    fn targets_are_stored_apart() {
        let s = store();
        adopt(&s.fd, "t1", 1, &list(&["/a"])).unwrap();
        adopt(&s.fd, "t2", 1, &list(&["/b"])).unwrap();
        let mut all = load_all(&s.fd).unwrap();
        all.sort_by(|x, y| x.target.cmp(&y.target));
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].target, "t1");
        assert_eq!(all[0].list.texts(), ["/a"]);
        assert_eq!(all[1].target, "t2");
        assert_eq!(all[1].list.texts(), ["/b"]);
    }

    #[test]
    fn an_empty_store_has_no_lists() {
        let s = store();
        assert_eq!(load_all(&s.fd), Ok(Vec::new()));
    }

    #[test]
    fn a_bad_target_is_refused() {
        let s = store();
        let l = list(&["/a"]);
        for bad in ["", "a\nb", &"t".repeat(MAX_TARGET + 1)] {
            assert_eq!(adopt(&s.fd, bad, 1, &l), Err(()));
            assert_eq!(load(&s.fd, bad), Err(()));
        }
        assert_eq!(s.names(), 0);
    }

    fn put(s: &Store, name: &OsStr, content: &str, mode: u32) {
        let p = s.d.path().join("lists").join(name);
        std::fs::write(&p, content).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn a_damaged_store_is_an_error_not_an_empty_one() {
        let good = r#"{"target":"t","rev":1,"protected":["/a"]}"#;
        let cases: Vec<(&str, String, u32)> = vec![
            ("garbled", "not json".into(), 0o600),
            ("empty", String::new(), 0o600),
            ("trailing", format!("{good} x"), 0o600),
            (
                "extra field",
                r#"{"target":"t","rev":1,"protected":[],"x":1}"#.into(),
                0o600,
            ),
            (
                "missing rev",
                r#"{"target":"t","protected":[]}"#.into(),
                0o600,
            ),
            (
                "negative rev",
                r#"{"target":"t","rev":-1,"protected":[]}"#.into(),
                0o600,
            ),
            (
                "bad pattern",
                r#"{"target":"t","rev":1,"protected":["bad"]}"#.into(),
                0o600,
            ),
            (
                "bad target",
                r#"{"target":"","rev":1,"protected":[]}"#.into(),
                0o600,
            ),
            (
                "another target",
                r#"{"target":"u","rev":1,"protected":[]}"#.into(),
                0o600,
            ),
            ("open to the group", good.into(), 0o640),
            ("open to everyone", good.into(), 0o644),
        ];
        for (what, content, mode) in cases {
            let s = store();
            put(&s, &name_of("t"), &content, mode);
            assert!(load(&s.fd, "t").is_err(), "{what}");
            assert!(load_all(&s.fd).is_err(), "{what}");
            // Nothing is adopted over a file that cannot be read.
            assert_eq!(adopt(&s.fd, "t", 99, &list(&["/z"])), Err(()), "{what}");
        }
    }

    #[test]
    fn a_stranger_in_the_directory_is_an_error() {
        for name in [
            "README",
            "ab",
            &"A".repeat(NAME_LEN),
            &"a".repeat(NAME_LEN + 1),
            &format!("{TEMP_PREFIX}zz"),
            &format!("{TEMP_PREFIX}0123456789abcdef0"),
        ] {
            let s = store();
            put(&s, OsStr::new(name), "{}", 0o600);
            assert!(load_all(&s.fd).is_err(), "{name}");
        }
    }

    #[test]
    fn a_symlink_or_a_directory_is_an_error() {
        let s = store();
        let p = s.path("t");
        std::os::unix::fs::symlink("/etc/hostname", &p).unwrap();
        assert!(load(&s.fd, "t").is_err());
        assert!(load_all(&s.fd).is_err());
        std::fs::remove_file(&p).unwrap();
        std::fs::create_dir(&p).unwrap();
        assert!(load(&s.fd, "t").is_err());
        assert!(adopt(&s.fd, "t", 1, &list(&["/a"])).is_err());
    }

    #[test]
    fn a_leftover_temporary_file_is_ignored_and_removed() {
        let s = store();
        adopt(&s.fd, "t", 1, &list(&["/a"])).unwrap();
        let leftover = format!("{TEMP_PREFIX}0123456789abcdef");
        put(&s, OsStr::new(&leftover), "half a li", 0o600);
        assert_eq!(s.names(), 2);
        let all = load_all(&s.fd).unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(s.names(), 1);
        assert!(!s.d.path().join("lists").join(&leftover).exists());
    }

    #[test]
    fn adopting_leaves_no_temporary_file() {
        let s = store();
        for rev in 1..4 {
            adopt(&s.fd, "t", rev, &list(&["/a"])).unwrap();
        }
        assert_eq!(s.names(), 1);
    }

    #[test]
    fn the_largest_list_survives_a_round_trip() {
        let s = store();
        let texts: Vec<String> = (0..MAX_PATTERNS)
            .map(|i| format!("/{}/{i}", "d".repeat(3000)))
            .collect();
        let l = ProtectedList::from_texts(texts).unwrap();
        // About three megabytes: within what the ticket may carry.
        assert!((l.to_json().len() as u64) <= MAX_LIST);
        adopt(&s.fd, "t", 1, &l).unwrap();
        assert_eq!(load(&s.fd, "t").unwrap().unwrap().list, l);
        assert_eq!(load_all(&s.fd).unwrap().len(), 1);
    }
}
