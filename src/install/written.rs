//! The installer's record of what it wrote: one file per installed path in
//! `/var/lib/ferrowarden-install/written/`, root `0700`, so only root reads
//! or changes it (#98; docs/design/ssh-v0.5.0.md, "Runtime access is root on
//! its host").
//!
//! `ferrowarden-compose` has to tell a file that `write-file` wrote, whose
//! values Ferrowarden knows and scrubs, from a file the operator listed as
//! protected or anyone else made. "Written on this host" therefore means: the
//! record exists, names the host and the port the compose ticket names (the
//! `target` and `port` of the install ticket that wrote it, compared exactly),
//! and holds the SHA-384 of the file as it is now.
//!
//! A record is the file `<64 hex>`, the first 64 characters of the lower-case
//! hex SHA-384 of the path, holding the JSON
//! `{"path":…,"target":…,"port":…,"sha384":"<96 hex>"}` (the port a number,
//! 1 to 65535), where the hash is of the
//! content the installer is about to put at that path. It is written durably
//! (temporary file, sync, rename, sync of the directory) **before** the file
//! is installed. A crash or a failed write in between leaves a record whose
//! hash is not the file's, which a reader treats as "not written by
//! Ferrowarden": the record can be ahead of the file, never behind it, so
//! there is no moment at which a file the installer made has no record.
//!
//! The installer creates the directory when it is missing, so a host that was
//! installed before this record existed keeps working; a directory that is
//! there but not root-only, or not owned by the trusted user, is not trusted:
//! the host is not prepared. Readers are strict: a record that is garbled,
//! has a field it does not know, or names a path other than the one its file
//! name says, is an error, not "absent".
// The installer writes records and the compose helper reads them: each
// binary that includes this file uses a different part of it.
#![allow(dead_code)]

use std::ffi::{OsStr, OsString};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};

use super::fsx::{self, effective_uid, hex};
use super::spent;
use crate::ticket::{valid_path, MAX_HOST};

/// The most records a reader looks at. A directory with more is refused, not
/// read in part.
pub(crate) const MAX_RECORDS: usize = 100_000;
/// The most bytes of one record: a 4096-byte path with every byte escaped,
/// a target and the hash fit with room to spare.
const MAX_RECORD_BYTES: usize = 64 * 1024;
/// The first part of the name of a record that is being written. A leftover
/// one (a crash between its creation and the rename) is ignored by readers.
const TEMP_PREFIX: &str = ".fwwritten-tmp-";
/// The length of a record's name, in hex characters.
const NAME_LEN: usize = 64;

/// A record: the installer put (or was about to put) a file with this hash at
/// `path` for `target` on `port`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Written {
    pub path: String,
    pub target: String,
    pub port: u16,
    pub sha384: [u8; 48],
}

/// The record as it is in the file: the hash as text.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    path: String,
    target: String,
    port: u16,
    sha384: String,
}

/// The name of the record of `path`.
pub(crate) fn name_of(path: &str) -> OsString {
    let mut name = hex(&Sha384::digest(path.as_bytes()));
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
    !target.is_empty() && target.len() <= MAX_HOST && target.chars().all(|c| !c.is_control())
}

/// The 48 bytes of 96 lower-case hex characters, or `None`.
fn unhex(text: &str) -> Option<[u8; 48]> {
    let b = text.as_bytes();
    if b.len() != 96 {
        return None;
    }
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; 48];
    for (i, pair) in b.chunks(2).enumerate() {
        out[i] = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    Some(out)
}

/// Writes the record of `path`, durably, replacing any older one. `dir` is
/// from [`open_dir`]. `Err` means the record is not known to be on disk, and
/// the caller must not install the file.
pub(crate) fn record(
    dir: &OwnedFd,
    path: &str,
    target: &str,
    port: u16,
    sha384: &[u8; 48],
) -> Result<(), ()> {
    if !valid_path(path) || !target_ok(target) || port == 0 {
        return Err(());
    }
    let raw = Raw {
        path: path.to_owned(),
        target: target.to_owned(),
        port,
        sha384: hex(sha384),
    };
    let bytes = serde_json::to_vec(&raw).map_err(|_| ())?;
    // data-inventory: install-written
    fsx::write_atomic(dir, &name_of(path), TEMP_PREFIX, &bytes)
}

/// Reads one record's bytes as the record of the file called `name`.
fn parse(bytes: &[u8], name: &OsStr) -> Result<Written, ()> {
    let raw: Raw = serde_json::from_slice(bytes).map_err(|_| ())?;
    if !valid_path(&raw.path)
        || !target_ok(&raw.target)
        || raw.port == 0
        || name_of(&raw.path) != name
    {
        return Err(());
    }
    Ok(Written {
        sha384: unhex(&raw.sha384).ok_or(())?,
        path: raw.path,
        target: raw.target,
        port: raw.port,
    })
}

/// The record of `path`, or `None` when there is none. A record that is
/// garbled, or whose `path` is not the one asked for, is `Err`: the reader
/// must not treat it as "absent" and so as "not written". The helpers read
/// every record at once ([`all`]); the installer looks one up, to keep a
/// file it wrote from its sweep of leftover temporary files.
pub(crate) fn lookup(dir: &OwnedFd, path: &str) -> Result<Option<Written>, ()> {
    if !valid_path(path) {
        return Err(());
    }
    let name = name_of(path);
    let Some(bytes) = fsx::read_record(dir, &name, effective_uid(), MAX_RECORD_BYTES)? else {
        return Ok(None);
    };
    let record = parse(&bytes, &name)?;
    if record.path != path {
        return Err(());
    }
    Ok(Some(record))
}

/// Every record, at most [`MAX_RECORDS`]. Strict: a record that is garbled,
/// or anything in the directory that is not a record (except a leftover
/// temporary file of a writer that did not finish), is `Err`. So is a
/// directory with more names than one listing takes ([`spent::list_whole`]):
/// leftover files could push real records past the cut, and a record left
/// out would be a file taken as not written.
pub(crate) fn all(dir: &OwnedFd) -> Result<Vec<Written>, ()> {
    all_within(dir, spent::LIST_MAX)
}

/// [`all`], with a listing of at most `max` names.
fn all_within(dir: &OwnedFd, max: usize) -> Result<Vec<Written>, ()> {
    let names = spent::list_whole(dir, max).map_err(|_| ())?;
    let mut out = Vec::new();
    for name in &names {
        if is_temp_name(name) {
            continue;
        }
        if !is_name(name) {
            return Err(());
        }
        if out.len() >= MAX_RECORDS {
            return Err(());
        }
        let bytes = fsx::read_record(dir, name, effective_uid(), MAX_RECORD_BYTES)?.ok_or(())?;
        out.push(parse(&bytes, name)?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    use super::fsx::{DirError, Fs};
    use super::*;

    fn uid() -> u32 {
        effective_uid()
    }

    struct Dir {
        d: tempfile::TempDir,
        fd: OwnedFd,
    }

    fn dir() -> Dir {
        let d = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(d.path()).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
        let fs = Fs::new(root, uid());
        let fd = fs.open_private_dir(Path::new("/written"), true).unwrap();
        Dir { d, fd }
    }

    fn random_hash() -> [u8; 48] {
        let mut h = [0u8; 48];
        fsx::fill_random(&mut h).unwrap();
        h
    }

    #[test]
    fn names_are_64_hex_of_the_path_hash() {
        let n = name_of("/srv/app/.env");
        assert!(is_name(&n));
        let full = hex(&Sha384::digest(b"/srv/app/.env"));
        assert_eq!(n.to_str().unwrap(), &full[..64]);
        assert_ne!(name_of("/srv/app/.env"), name_of("/srv/app/.env2"));
    }

    #[test]
    fn a_record_is_written_and_found() {
        let t = dir();
        let h = random_hash();
        record(&t.fd, "/srv/app/.env", "host-a", 2222, &h).unwrap();
        let found = lookup(&t.fd, "/srv/app/.env").unwrap().unwrap();
        assert_eq!(
            found,
            Written {
                path: "/srv/app/.env".into(),
                target: "host-a".into(),
                port: 2222,
                sha384: h
            }
        );
        assert_eq!(lookup(&t.fd, "/srv/app/other").unwrap(), None);
        let file = t.d.path().join("written").join(name_of("/srv/app/.env"));
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o7777,
            0o600
        );
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(text.starts_with(
            "{\"path\":\"/srv/app/.env\",\"target\":\"host-a\",\"port\":2222,\"sha384\":\""
        ));
    }

    #[test]
    fn a_new_record_replaces_the_old_one() {
        let t = dir();
        record(&t.fd, "/srv/a", "host-a", 22, &random_hash()).unwrap();
        let h2 = random_hash();
        record(&t.fd, "/srv/a", "host-b", 22, &h2).unwrap();
        let found = lookup(&t.fd, "/srv/a").unwrap().unwrap();
        assert_eq!((found.target.as_str(), found.sha384), ("host-b", h2));
        assert_eq!(all(&t.fd).unwrap().len(), 1);
    }

    #[test]
    fn a_record_is_refused_for_a_bad_path_or_target() {
        let t = dir();
        let h = random_hash();
        assert!(record(&t.fd, "relative", "t", 22, &h).is_err());
        assert!(record(&t.fd, "/a/../b", "t", 22, &h).is_err());
        assert!(record(&t.fd, "/a", "", 22, &h).is_err());
        assert!(record(&t.fd, "/a", "t\n", 22, &h).is_err());
        assert!(record(&t.fd, "/a", &"t".repeat(MAX_HOST + 1), 22, &h).is_err());
        assert!(record(&t.fd, "/a", "t", 0, &h).is_err());
        // The longest host a target can have is recorded and found again.
        let longest = "t".repeat(MAX_HOST);
        record(&t.fd, "/b", &longest, 22, &h).unwrap();
        assert_eq!(lookup(&t.fd, "/b").unwrap().unwrap().target, longest);
        assert_eq!(all(&t.fd).unwrap().len(), 1);
        std::fs::remove_file(t.d.path().join("written").join(name_of("/b"))).unwrap();
        assert_eq!(all(&t.fd).unwrap().len(), 0);
        assert!(lookup(&t.fd, "relative").is_err());
    }

    #[test]
    fn all_lists_every_record() {
        let t = dir();
        let mut hashes = Vec::new();
        for i in 0..5 {
            let h = random_hash();
            record(&t.fd, &format!("/srv/f{i}"), "host-a", 22, &h).unwrap();
            hashes.push(h);
        }
        let mut got = all(&t.fd).unwrap();
        got.sort_by(|a, b| a.path.cmp(&b.path));
        assert_eq!(got.len(), 5);
        for (i, w) in got.iter().enumerate() {
            assert_eq!(w.path, format!("/srv/f{i}"));
            assert_eq!(w.sha384, hashes[i]);
        }
    }

    #[test]
    fn an_empty_directory_has_no_records() {
        let t = dir();
        assert_eq!(all(&t.fd).unwrap(), Vec::new());
    }

    fn put(t: &Dir, name: &OsStr, content: &str) {
        let p = t.d.path().join("written").join(name);
        std::fs::write(&p, content).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn json(path: &str, target: &str, sha: &str) -> String {
        format!("{{\"path\":\"{path}\",\"target\":\"{target}\",\"port\":22,\"sha384\":\"{sha}\"}}")
    }

    #[test]
    fn a_garbled_record_is_an_error_not_absent() {
        let sha = "ab".repeat(48);
        let path = "/srv/x";
        let name = name_of(path);
        for bad in [
            String::new(),
            "not json".to_owned(),
            json(path, "t", &sha) + "\n{}",
            json(path, "t", &"AB".repeat(48)),
            json(path, "t", &"ab".repeat(47)),
            json(path, "t", &"zz".repeat(48)),
            json(path, "", &sha),
            json("/srv/../x", "t", &sha),
            // A field it does not know.
            format!("{{\"path\":\"{path}\",\"target\":\"t\",\"port\":22,\"sha384\":\"{sha}\",\"extra\":1}}"),
            // A field missing, and one twice.
            format!("{{\"path\":\"{path}\",\"target\":\"t\"}}"),
            format!("{{\"path\":\"{path}\",\"target\":\"t\",\"sha384\":\"{sha}\"}}"),
            // A port that is none.
            format!("{{\"path\":\"{path}\",\"target\":\"t\",\"port\":0,\"sha384\":\"{sha}\"}}"),
            format!("{{\"path\":\"{path}\",\"target\":\"t\",\"port\":65536,\"sha384\":\"{sha}\"}}"),
            format!("{{\"path\":\"{path}\",\"target\":\"t\",\"port\":\"22\",\"sha384\":\"{sha}\"}}"),
            format!(
                "{{\"path\":\"{path}\",\"path\":\"{path}\",\"target\":\"t\",\"sha384\":\"{sha}\"}}"
            ),
        ] {
            let t = dir();
            put(&t, &name, &bad);
            assert!(lookup(&t.fd, path).is_err(), "{bad:?}");
            assert!(all(&t.fd).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_record_that_names_another_path_is_an_error() {
        let t = dir();
        let sha = "cd".repeat(48);
        // The record of /srv/y under the name of /srv/x.
        put(&t, &name_of("/srv/x"), &json("/srv/y", "t", &sha));
        assert!(lookup(&t.fd, "/srv/x").is_err());
        assert!(all(&t.fd).is_err());
        // And the right one, found under its own name only.
        let t = dir();
        put(&t, &name_of("/srv/x"), &json("/srv/x", "t", &sha));
        assert!(lookup(&t.fd, "/srv/x").unwrap().is_some());
        assert_eq!(lookup(&t.fd, "/srv/y").unwrap(), None);
    }

    #[test]
    fn a_record_that_is_not_closed_to_others_is_an_error() {
        let t = dir();
        record(&t.fd, "/srv/x", "t", 22, &random_hash()).unwrap();
        let p = t.d.path().join("written").join(name_of("/srv/x"));
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(lookup(&t.fd, "/srv/x").is_err());
        assert!(all(&t.fd).is_err());
    }

    #[test]
    fn a_symlink_or_a_directory_in_a_record_s_place_is_an_error() {
        let t = dir();
        let p = t.d.path().join("written").join(name_of("/srv/x"));
        std::os::unix::fs::symlink("/etc/hostname", &p).unwrap();
        assert!(lookup(&t.fd, "/srv/x").is_err());
        std::fs::remove_file(&p).unwrap();
        std::fs::create_dir(&p).unwrap();
        assert!(lookup(&t.fd, "/srv/x").is_err());
        assert!(all(&t.fd).is_err());
    }

    #[test]
    fn a_record_that_is_too_long_is_an_error() {
        let t = dir();
        let sha = "ab".repeat(48);
        let mut text = json("/srv/x", "t", &sha);
        text.push_str(&" ".repeat(MAX_RECORD_BYTES));
        put(&t, &name_of("/srv/x"), &text);
        assert!(lookup(&t.fd, "/srv/x").is_err());
    }

    #[test]
    fn strangers_in_the_directory_are_an_error_but_a_leftover_temp_file_is_not() {
        let t = dir();
        record(&t.fd, "/srv/x", "t", 22, &random_hash()).unwrap();
        let leftover = format!("{TEMP_PREFIX}0123456789abcdef");
        put(&t, OsStr::new(&leftover), "half a rec");
        assert_eq!(all(&t.fd).unwrap().len(), 1);
        for stranger in [
            "README",
            "ab",
            // Right length, wrong characters.
            &"A".repeat(NAME_LEN),
            &format!("{TEMP_PREFIX}zz"),
            &format!("{TEMP_PREFIX}0123456789abcdef0"),
        ] {
            let t = dir();
            put(&t, OsStr::new(stranger), "{}");
            assert!(all(&t.fd).is_err(), "{stranger}");
        }
    }

    /// Leftover files of writers that did not finish fill a listing up to its
    /// cut. The records behind them are not dropped: the list is an error.
    #[test]
    fn a_listing_that_is_cut_short_is_an_error() {
        let t = dir();
        for n in 0..3 {
            record(&t.fd, &format!("/srv/x{n}"), "t", 22, &random_hash()).unwrap();
        }
        for n in 0..5 {
            let leftover = format!("{TEMP_PREFIX}{n:016x}");
            put(&t, OsStr::new(&leftover), "half a rec");
        }
        // A listing moves the descriptor it is made from: each has its own.
        let fd = || Fs::reopen_dir(&t.fd).unwrap();
        assert_eq!(all_within(&fd(), 8).unwrap().len(), 3);
        for max in [0, 1, 4, 7] {
            assert!(all_within(&fd(), max).is_err(), "{max}");
        }
    }

    #[test]
    fn the_directory_is_made_closed_and_reopened() {
        let d = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(d.path()).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
        let fs = Fs::new(root, uid());
        assert_eq!(
            fs.open_private_dir(Path::new("/written"), false).err(),
            Some(DirError::Missing)
        );
        fs.open_private_dir(Path::new("/written"), true).unwrap();
        let mode = std::fs::metadata(d.path().join("written"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o7777, 0o700);
        // Found again without asking for it to be made.
        fs.open_private_dir(Path::new("/written"), false).unwrap();
        fs.open_private_dir(Path::new("/written"), true).unwrap();
    }

    #[test]
    fn a_directory_open_to_others_is_unsafe() {
        for mode in [0o755, 0o750, 0o770, 0o701, 0o777] {
            let d = tempfile::tempdir().unwrap();
            let root = std::fs::canonicalize(d.path()).unwrap();
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::create_dir(root.join("written")).unwrap();
            std::fs::set_permissions(root.join("written"), std::fs::Permissions::from_mode(mode))
                .unwrap();
            let fs = Fs::new(root, uid());
            for create in [false, true] {
                assert_eq!(
                    fs.open_private_dir(Path::new("/written"), create).err(),
                    Some(DirError::Unsafe),
                    "{mode:o}"
                );
            }
        }
    }

    #[test]
    fn a_symlink_or_a_file_for_the_directory_is_unsafe() {
        let d = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(d.path()).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::create_dir(root.join("elsewhere")).unwrap();
        std::fs::set_permissions(
            root.join("elsewhere"),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        std::os::unix::fs::symlink(root.join("elsewhere"), root.join("written")).unwrap();
        let fs = Fs::new(root.clone(), uid());
        assert_eq!(
            fs.open_private_dir(Path::new("/written"), true).err(),
            Some(DirError::Unsafe)
        );
        std::fs::remove_file(root.join("written")).unwrap();
        std::fs::write(root.join("written"), b"").unwrap();
        assert_eq!(
            fs.open_private_dir(Path::new("/written"), true).err(),
            Some(DirError::Unsafe)
        );
    }
}
