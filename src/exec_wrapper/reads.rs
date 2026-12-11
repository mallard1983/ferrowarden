//! The `reads` check (#98, part 2b): a read rule's run must not run or read
//! anything the run user could have changed. "The run user" is every ID in
//! [`Ids`]: its uid, its subordinate uids, its groups and its subordinate
//! gids (its rootless containers act as those).
//!
//! A path is changeable when the entry itself is owned by one of the IDs or
//! writable by them, or when a directory above it is owned by them or
//! writable by them (so they could rename or replace what is below). A
//! sticky directory is the exception for a child they do not own: they
//! cannot rename or remove it. Symlinks are followed and their targets are
//! checked the same way, from `/`.
//!
//! Everything is a plain function over paths passed in, with a root prefix so
//! a test can use a made-up tree. It fails closed: whatever cannot be
//! finished (an unexpected errno, a bound hit, a root or program that is not
//! there) is [`Incomplete`], which the caller treats as a refusal. Nothing
//! from the host goes into an error value.

// The call is wired in mod.rs by a later step; until then only tests use it.

use std::collections::{HashSet, VecDeque};
use std::ffi::OsString;
use std::fs::Metadata;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use super::protected::{self, Ids};

/// The check could not be completed. The caller refuses the run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Incomplete;

/// Entries walked in all (listed directory entries and path components
/// looked at), across every root and program of one check. A bigger tree is
/// refused, not left half checked.
pub(super) const MAX_READS_ENTRIES: usize = 200_000;
/// How deep a tree walk goes, in directories, so a deep tree (or a loop the
/// visited set misses) ends in a refusal and not in a stack overflow.
pub(super) const MAX_DEPTH: usize = 256;
/// Symlinks followed in one path resolution, as the kernel's own limit: a
/// longer chain is a loop or something no program could open.
pub(super) const MAX_SYMLINKS: usize = 40;

const WRITE_OTHER: u32 = 0o002;
const WRITE_GROUP: u32 = 0o020;
const STICKY: u32 = 0o1000;

/// The limits of one check. Tests pass small ones.
#[derive(Debug, Clone, Copy)]
pub(super) struct Limits {
    pub max_entries: usize,
    pub max_depth: usize,
}

impl Limits {
    pub(super) const DEFAULT: Limits = Limits {
        max_entries: MAX_READS_ENTRIES,
        max_depth: MAX_DEPTH,
    };
}

/// Why a step stopped: it found something changeable (the path), or it could
/// not finish.
enum Stop {
    Found(PathBuf),
    Incomplete,
}

impl From<protected::Incomplete> for Stop {
    fn from(_: protected::Incomplete) -> Self {
        Stop::Incomplete
    }
}

/// Whether the write bits of a file with this `mode` and group reach `ids`
/// ("other", or the group when its gid is one of theirs).
fn mode_write_reaches(mode: u32, gid: u32, ids: &Ids) -> bool {
    mode & WRITE_OTHER != 0 || (mode & WRITE_GROUP != 0 && ids.has_gid(gid))
}

/// Whether a directory above a path lets `ids` rename or replace what is
/// below it. An owner always can. Write permission can too, unless the
/// directory is sticky and the next component is not theirs.
fn dir_above_changeable(
    owner_in_ids: bool,
    writable: bool,
    sticky: bool,
    child_owned: bool,
) -> bool {
    owner_in_ids || (writable && !(sticky && !child_owned))
}

/// What `lstat` says: `None` when the path is not there. Anything else that
/// fails is [`Incomplete`].
fn lstat(path: &Path) -> Result<Option<Metadata>, Stop> {
    match std::fs::symlink_metadata(path) {
        Ok(md) => Ok(Some(md)),
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(None),
        Err(_) => Err(Stop::Incomplete),
    }
}

struct Check<'a> {
    root: &'a Path,
    ids: &'a Ids,
    limits: Limits,
    entries: usize,
    /// Directories already walked, by device and inode, so a link back up
    /// the tree ends the walk there.
    seen: HashSet<(u64, u64)>,
}

impl Check<'_> {
    /// The place in the file system a logical path (`/` at the root prefix)
    /// stands for.
    fn real(&self, logical: &Path) -> PathBuf {
        match logical.strip_prefix("/") {
            Ok(rest) => self.root.join(rest),
            Err(_) => self.root.join(logical),
        }
    }

    fn lstat(&self, logical: &Path) -> Result<Option<Metadata>, Stop> {
        lstat(&self.real(logical))
    }

    fn tick(&mut self) -> Result<(), Stop> {
        self.entries += 1;
        if self.entries > self.limits.max_entries {
            return Err(Stop::Incomplete);
        }
        Ok(())
    }

    /// Whether any write permission of the (not symlink) entry reaches the
    /// IDs. With an access ACL its group bits are the mask, so the ACL is
    /// worked out entry by entry (and "other" counts as in the mode);
    /// without one the mode bits decide. A default ACL is not asked: it
    /// governs what is created below a directory, which needs write on the
    /// directory itself, and that is this check.
    fn writable(&self, logical: &Path, md: &Metadata) -> Result<bool, Stop> {
        if md.mode() & WRITE_OTHER != 0 {
            return Ok(true);
        }
        let real = self.real(logical);
        match protected::acl_effective_write(&real, self.ids, md.gid())? {
            Some(reaches) => Ok(reaches),
            None => Ok(mode_write_reaches(md.mode(), md.gid(), self.ids)),
        }
    }

    /// The entry itself: its owner can change it (and chmod it back); a
    /// symlink's mode means nothing, so only its owner counts there.
    fn check_entry(&self, logical: &Path, md: &Metadata) -> Result<(), Stop> {
        if self.ids.has_uid(md.uid())
            || (!md.file_type().is_symlink() && self.writable(logical, md)?)
        {
            return Err(Stop::Found(logical.to_path_buf()));
        }
        Ok(())
    }

    /// A directory on the way down, with the owner of the next component.
    fn check_dir_above(
        &self,
        logical: &Path,
        md: &Metadata,
        child_owned: bool,
    ) -> Result<(), Stop> {
        let owner = self.ids.has_uid(md.uid());
        // The ACL lookup is skipped when the owner already decides it.
        let writable = !owner && self.writable(logical, md)?;
        if dir_above_changeable(owner, writable, md.mode() & STICKY != 0, child_owned) {
            return Err(Stop::Found(logical.to_path_buf()));
        }
        Ok(())
    }

    /// Resolve the absolute logical `path` from `/`, checking every
    /// directory above it, every symlink on the way, and the end itself.
    /// `None` when something on the way is not there (the directory above it
    /// was checked).
    fn resolve(&mut self, path: &Path) -> Result<Option<(PathBuf, Metadata)>, Stop> {
        if !path.is_absolute() {
            return Err(Stop::Incomplete);
        }
        let mut pending: VecDeque<OsString> = components(path);
        let root = PathBuf::from("/");
        let root_md = self.lstat(&root)?.ok_or(Stop::Incomplete)?;
        let mut stack: Vec<(PathBuf, Metadata)> = vec![(root, root_md)];
        let mut hops = 0usize;
        while let Some(name) = pending.pop_front() {
            self.tick()?;
            if name == ".." {
                if stack.len() > 1 {
                    stack.pop();
                }
                continue;
            }
            let (cur, cur_md) = stack.last().ok_or(Stop::Incomplete)?;
            let next = cur.join(&name);
            let Some(md) = self.lstat(&next)? else {
                // Nothing there, so nothing to read; what could put
                // something there is the directory above. A sticky
                // directory protects only names that exist and are someone
                // else's: anyone who can write to it can make a missing one,
                // so the name counts as the run user's to make.
                self.check_dir_above(cur, cur_md, true)?;
                return Ok(None);
            };
            self.check_dir_above(cur, cur_md, self.ids.has_uid(md.uid()))?;
            if md.file_type().is_symlink() {
                self.check_entry(&next, &md)?;
                hops += 1;
                if hops > MAX_SYMLINKS {
                    return Err(Stop::Incomplete);
                }
                let target = std::fs::read_link(self.real(&next)).map_err(|_| Stop::Incomplete)?;
                if target.is_absolute() {
                    stack.truncate(1);
                }
                for part in components(&target).into_iter().rev() {
                    pending.push_front(part);
                }
            } else {
                stack.push((next, md));
            }
        }
        let (path, md) = stack.pop().ok_or(Stop::Incomplete)?;
        self.check_entry(&path, &md)?;
        Ok(Some((path, md)))
    }

    /// Walk the directory `logical` (already checked as an entry): every
    /// entry below it is checked, symlinks are followed, directories are
    /// walked.
    fn walk_dir(&mut self, logical: &Path, md: &Metadata, depth: usize) -> Result<(), Stop> {
        if depth > self.limits.max_depth {
            return Err(Stop::Incomplete);
        }
        if !self.seen.insert((md.dev(), md.ino())) {
            return Ok(());
        }
        let rd = match std::fs::read_dir(self.real(logical)) {
            Ok(rd) => rd,
            // Gone since it was found: nothing can be read from it now.
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => return Ok(()),
            Err(_) => return Err(Stop::Incomplete),
        };
        for entry in rd {
            self.tick()?;
            let name = entry.map_err(|_| Stop::Incomplete)?.file_name();
            let child = logical.join(name);
            let Some(cmd) = self.lstat(&child)? else {
                continue;
            };
            self.check_entry(&child, &cmd)?;
            let ft = cmd.file_type();
            if ft.is_symlink() {
                let target = match std::fs::read_link(self.real(&child)) {
                    Ok(t) => t,
                    Err(e) if e.raw_os_error() == Some(libc::ENOENT) => continue,
                    Err(_) => return Err(Stop::Incomplete),
                };
                // Relative to the link's directory, which is a resolved path.
                if let Some((p, tmd)) = self.resolve(&logical.join(target))? {
                    if tmd.is_dir() {
                        self.walk_dir(&p, &tmd, depth + 1)?;
                    }
                }
            } else if ft.is_dir() {
                self.walk_dir(&child, &cmd, depth + 1)?;
            }
        }
        Ok(())
    }
}

/// The parts of a path that name or move (`.` and the root are dropped).
fn components(path: &Path) -> VecDeque<OsString> {
    path.components()
        .filter_map(|c| match c {
            Component::Normal(n) => Some(n.to_os_string()),
            Component::ParentDir => Some(OsString::from("..")),
            _ => None,
        })
        .collect()
}

/// The first path the run user (any of `ids`) could have changed, among the
/// `reads` trees and the `programs` (each with the directories above it), or
/// `None` when none could. `root` is `/` in the binary; tests pass a made-up
/// tree, and the paths returned are logical (below that root).
pub(super) fn first_changeable_under(
    root: &Path,
    reads: &[PathBuf],
    programs: &[PathBuf],
    ids: &Ids,
) -> Result<Option<PathBuf>, Incomplete> {
    first_changeable_under_with(root, reads, programs, ids, Limits::DEFAULT)
}

/// [`first_changeable_under`] with its limits given.
pub(super) fn first_changeable_under_with(
    root: &Path,
    reads: &[PathBuf],
    programs: &[PathBuf],
    ids: &Ids,
    limits: Limits,
) -> Result<Option<PathBuf>, Incomplete> {
    let mut check = Check {
        root,
        ids,
        limits,
        entries: 0,
        seen: HashSet::new(),
    };
    let run = |check: &mut Check<'_>| -> Result<(), Stop> {
        for read in reads {
            // A read rule naming a path that is not there cannot be vouched
            // for.
            let (p, md) = check.resolve(read)?.ok_or(Stop::Incomplete)?;
            if md.is_dir() {
                check.walk_dir(&p, &md, 0)?;
            }
        }
        for program in programs {
            check.resolve(program)?.ok_or(Stop::Incomplete)?;
        }
        Ok(())
    };
    match run(&mut check) {
        Ok(()) => Ok(None),
        Err(Stop::Found(p)) => Ok(Some(p)),
        Err(Stop::Incomplete) => Err(Incomplete),
    }
}

/// [`first_changeable_under`] on the real file system.
pub(super) fn first_changeable(
    reads: &[PathBuf],
    programs: &[PathBuf],
    ids: &Ids,
) -> Result<Option<PathBuf>, Incomplete> {
    first_changeable_under(Path::new("/"), reads, programs, ids)
}

#[cfg(test)]
mod tests;
