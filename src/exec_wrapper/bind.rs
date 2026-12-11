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
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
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
    file.set_permissions(fs::Permissions::from_mode(mode))
        .map_err(|_| Failed)?;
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

/// Copies the file the main command made, `produced`, over `destination`, and
/// gives its SHA-384. The copy is written to a temporary file in the
/// destination's directory and renamed over it: a link at the destination is
/// replaced, not followed, and a reader sees the old file or the new one,
/// never half of one. On any failure the temporary file is removed and the
/// destination is as it was, except that a failure to sync the directory
/// after the rename leaves the new file in place with no hash given: nothing
/// then vouches for it.
pub fn deliver(produced: &Path, destination: &[u8]) -> Result<[u8; SHA384_LEN], Failed> {
    let name = file_name(destination)?;
    let destination = Path::new(OsStr::from_bytes(destination));
    let dir = destination.parent().ok_or(Failed)?;
    let (mut src, len) = open_regular(produced)?;

    let mut tmp_name = OsString::from(".");
    tmp_name.push(name);
    tmp_name.push(NEW_SUFFIX);
    let tmp = dir.join(tmp_name);
    // A leftover of a run that died here. `unlink` does not follow a link, and
    // what is not there is fine; anything else that is in the way makes the
    // exclusive create below fail.
    // data-inventory: exec-bind-out
    let _ = fs::remove_file(&tmp);

    let mut dst = create_new(&tmp, DELIVERED_MODE)?;
    let written = copy_hashed(&mut src, len, &mut dst).and_then(|hash| {
        dst.sync_all().map_err(|_| Failed)?;
        Ok(hash)
    });
    drop(dst);
    let hash = match written {
        Ok(hash) => hash,
        Err(failed) => {
            // data-inventory: exec-bind-out
            let _ = fs::remove_file(&tmp);
            return Err(failed);
        }
    };
    // data-inventory: exec-bind-out
    if fs::rename(&tmp, destination).is_err() {
        // data-inventory: exec-bind-out
        let _ = fs::remove_file(&tmp);
        return Err(Failed);
    }
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|_| Failed)?;
    Ok(hash)
}
