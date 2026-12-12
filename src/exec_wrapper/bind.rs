//! Bind files (#98, part 2d): a file whose content an approval covered, and
//! one a run makes for an approval to cover.
//!
//! * `bind_file`: the file is copied into the run's private directory, and
//!   hashed from the very descriptor it is copied from, so the bytes that were
//!   hashed are the bytes the main command gets. A hash that differs from the
//!   approved one refuses the run before anything runs. The main command is
//!   given the copy's path in place of the original's.
//! * `makes_bind_file`: the main command writes into the private directory,
//!   not to the destination. After it has ended and the run has been swept,
//!   the wrapper hashes the file while copying it over the destination.
//!   The wrapper, not the confined program, writes the destination: a read run
//!   is confined to its private directory, and copying after the final sweep
//!   means no process of the run user is alive to change the file between the
//!   hash and the rename.
//!
//! No error says anything about the file: the caller's refusal is a fixed
//! sentence.

use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha384};
use zeroize::Zeroizing;

use super::state::make_private_dir;
use crate::frame::SHA384_LEN;

/// The largest bind file, in bytes: a plan, not a data set. A larger file is
/// refused (a bind file), or not delivered (a file a run makes), rather than
/// copied.
pub const MAX_BIND_FILE: u64 = 256 * 1024 * 1024;
/// Where the copy of a `bind_file` goes, below the run's private directory.
const BIND_DIR: &str = "bind";
/// Where the main command writes a `makes_bind_file`, below the same.
const OUT_DIR: &str = "out";
/// The temporary file a delivery is written to, next to its destination,
/// is `.<name>` plus this.
const NEW_SUFFIX: &str = ".ferrowarden-new";
/// The mode of a delivered file: the write target's user reads it through the
/// group of the directory it is in.
const DELIVERED_MODE: u32 = 0o640;

/// Why a bind file could not be handled. Carries nothing: what failed is not
/// said to the caller.
#[derive(Debug)]
pub struct Failed;

/// Opens `path` to read it and checks what it opened: a regular file of at most
/// [`MAX_BIND_FILE`] bytes. The last component is never followed if it is a
/// link, and a FIFO opens at once instead of waiting for a writer (it is then
/// refused as not regular). Gives the file and its size at that moment.
fn open_regular(path: &Path) -> Result<(File, u64), Failed> {
    // data-inventory: exec-bind-copy, exec-bind-out
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| Failed)?;
    // `fstat` of what was opened, not a look at the path again.
    let meta = file.metadata().map_err(|_| Failed)?;
    if !meta.is_file() || meta.len() > MAX_BIND_FILE {
        return Err(Failed);
    }
    Ok((file, meta.len()))
}

/// Copies `src` to `dst`, hashing what it copies. `len` is the size `fstat`
/// gave: a file that has grown or shrunk since is not the file that was
/// looked at, and fails (so one that keeps growing cannot be copied for ever
/// either).
fn copy_hashed(src: &mut File, len: u64, dst: &mut File) -> Result<[u8; SHA384_LEN], Failed> {
    let mut hasher = Sha384::new();
    // The content may be sensitive (a plan can hold values): the buffer is wiped.
    let mut buf = Zeroizing::new(vec![0u8; 64 * 1024]);
    let mut total = 0u64;
    loop {
        let n = match src.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(Failed),
        };
        total += n as u64;
        if total > len {
            return Err(Failed);
        }
        hasher.update(&buf[..n]);
        dst.write_all(&buf[..n]).map_err(|_| Failed)?;
    }
    if total != len {
        return Err(Failed);
    }
    Ok(hasher.finalize().into())
}

/// A new regular file at `path`, made exclusively (never an existing file,
/// never through a link), with `mode`. The mode is set again after, because
/// the process's umask can only have taken bits away.
fn create_new(path: &Path, mode: u32) -> Result<File, Failed> {
    // data-inventory: exec-bind-copy, exec-bind-out
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| Failed)?;
    // data-inventory: exec-bind-copy, exec-bind-out
    if file
        .set_permissions(fs::Permissions::from_mode(mode))
        .is_err()
    {
        // It was made here, so it is ours to remove.
        // data-inventory: exec-bind-copy, exec-bind-out
        let _ = fs::remove_file(path);
        return Err(Failed);
    }
    Ok(file)
}

/// The last component of a request's path.
fn file_name(path: &[u8]) -> Result<&OsStr, Failed> {
    Path::new(OsStr::from_bytes(path)).file_name().ok_or(Failed)
}

/// Copies the approved file `source` into the private directory, and gives the
/// copy's path. Fails if the file is not a regular file of a size that is
/// allowed, could not be read whole, or hashes to anything but `approved`.
pub fn copy_approved(
    run_dir: &Path,
    source: &[u8],
    approved: &[u8; SHA384_LEN],
) -> Result<PathBuf, Failed> {
    let name = file_name(source)?;
    let (mut src, len) = open_regular(Path::new(OsStr::from_bytes(source)))?;
    let dir = run_dir.join(BIND_DIR);
    make_private_dir(&dir).map_err(|_| Failed)?;
    let copy = dir.join(name);
    let mut dst = create_new(&copy, 0o600)?;
    let got = copy_hashed(&mut src, len, &mut dst)?;
    if got != *approved {
        return Err(Failed);
    }
    Ok(copy)
}

/// Hashes the copy at `copy` again and checks it is still `approved`: after
/// the `prepare` commands, which run as the run user in the same private
/// directory and so could have changed it. Nothing of the run user is alive
/// between this and the main command's start (each command is swept), so
/// what is checked here is what the main command reads.
pub fn verify_copy(copy: &Path, approved: &[u8; SHA384_LEN]) -> Result<(), Failed> {
    let (mut file, len) = open_regular(copy)?;
    let mut hasher = Sha384::new();
    let mut buf = Zeroizing::new(vec![0u8; 64 * 1024]);
    let mut total = 0u64;
    loop {
        let n = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(Failed),
        };
        total += n as u64;
        if total > len {
            return Err(Failed);
        }
        hasher.update(&buf[..n]);
    }
    let got: [u8; SHA384_LEN] = hasher.finalize().into();
    if total != len || got != *approved {
        return Err(Failed);
    }
    Ok(())
}

/// Makes the directory a `makes_bind_file` is written in, and gives the path
/// the main command is to write: `out/<the destination's file name>`.
pub fn make_out(run_dir: &Path, destination: &[u8]) -> Result<PathBuf, Failed> {
    let name = file_name(destination)?;
    let dir = run_dir.join(OUT_DIR);
    make_private_dir(&dir).map_err(|_| Failed)?;
    Ok(dir.join(name))
}

/// The main command's arguments with `path` replaced by `with`: every element
/// equal to it, and every element whose part after its first `=` is equal to
/// it (`-out=PATH`), keeping what comes before. `None` when no argument
/// matches (the command does not use the file, so the request is not one the
/// wrapper can honour), or when the program itself (`argv[0]`) is the path: a
/// bind file is checked by its hash, and a program is not what it is for.
pub fn substitute(argv: &[Vec<u8>], path: &[u8], with: &[u8]) -> Option<Vec<Vec<u8>>> {
    let swap = |arg: &[u8]| -> Option<Vec<u8>> {
        if arg == path {
            return Some(with.to_vec());
        }
        let eq = arg.iter().position(|b| *b == b'=')?;
        (arg[eq + 1..] == *path).then(|| [&arg[..=eq], with].concat())
    };
    if swap(argv.first()?).is_some() {
        return None;
    }
    let mut found = false;
    let out = argv
        .iter()
        .enumerate()
        .map(|(i, arg)| match i {
            0 => arg.clone(),
            _ => swap(arg).map_or_else(
                || arg.clone(),
                |new| {
                    found = true;
                    new
                },
            ),
        })
        .collect();
    found.then_some(out)
}

/// A file the main command made, copied next to its destination and hashed,
/// not yet in place: [`Staged::commit`] renames it over the destination, and
/// dropping it removes it. The run's private directory is removed between
/// the two, so that a run that does not end cleanly replaces nothing.
pub struct Staged {
    tmp: PathBuf,
    destination: PathBuf,
    hash: [u8; SHA384_LEN],
    done: bool,
}

/// How many names are tried for the temporary file before giving up.
const STAGE_TRIES: u32 = 16;

/// Copies `produced` into a new temporary file in `destination`'s directory,
/// hashing it. The directory must be set-group-ID, so the file gets the
/// directory's group (the write target's user reads it through that group)
/// rather than the run user's own; one that is not gives no file. The
/// temporary file has a name of its own (`.<name>.<pid>.<n>.ferrowarden-new`,
/// made exclusively), so nothing that is already in the directory is touched.
pub fn stage(produced: &Path, destination: &[u8]) -> Result<Staged, Failed> {
    let name = file_name(destination)?;
    let destination = Path::new(OsStr::from_bytes(destination));
    let dir = destination.parent().ok_or(Failed)?;
    let dir_meta = fs::metadata(dir).map_err(|_| Failed)?;
    if !dir_meta.is_dir() || dir_meta.mode() & libc::S_ISGID == 0 {
        return Err(Failed);
    }
    let (mut src, len) = open_regular(produced)?;

    let mut made = None;
    for n in 0..STAGE_TRIES {
        let mut tmp_name = OsString::from(".");
        tmp_name.push(name);
        tmp_name.push(format!(".{}.{n}{NEW_SUFFIX}", std::process::id()));
        let tmp = dir.join(tmp_name);
        match create_new(&tmp, DELIVERED_MODE) {
            Ok(file) => {
                made = Some((tmp, file));
                break;
            }
            // Taken (or not makeable): the next name.
            Err(Failed) => continue,
        }
    }
    let (tmp, mut dst) = made.ok_or(Failed)?;
    let mut staged = Staged {
        tmp,
        destination: destination.to_path_buf(),
        hash: [0; SHA384_LEN],
        done: false,
    };
    // From here on, dropping `staged` removes the temporary file.
    let meta = dst.metadata().map_err(|_| Failed)?;
    if meta.gid() != dir_meta.gid() {
        return Err(Failed);
    }
    staged.hash = copy_hashed(&mut src, len, &mut dst)?;
    dst.sync_all().map_err(|_| Failed)?;
    Ok(staged)
}

impl Staged {
    /// Renames the staged file over the destination (a link there is
    /// replaced, not followed, and a reader sees the old file or the new one,
    /// never half of one), syncs the directory, and gives the hash. A failure
    /// to sync the directory after the rename leaves the new file in place
    /// with no hash given: nothing then vouches for it, and the destination
    /// is no longer the old file either.
    pub fn commit(mut self) -> Result<[u8; SHA384_LEN], Failed> {
        // data-inventory: exec-bind-out
        fs::rename(&self.tmp, &self.destination).map_err(|_| Failed)?;
        self.done = true;
        let dir = self.destination.parent().ok_or(Failed)?;
        File::open(dir)
            .and_then(|d| d.sync_all())
            .map_err(|_| Failed)?;
        Ok(self.hash)
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        if !self.done {
            // Ours: made exclusively above.
            // data-inventory: exec-bind-out
            let _ = fs::remove_file(&self.tmp);
        }
    }
}
