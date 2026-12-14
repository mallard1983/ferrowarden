//! The key Ferrowarden signs install tickets with (#18, part b;
//! docs/ferrowarden-exec.md, "The installer: `ferrowarden-install`").
//!
//! An ML-DSA-87 key pair. Ferrowarden holds the private half, in a file of
//! its own; a host holds only the public half (`install.pub`), so a run user
//! who reads everything on the host, or a host that is taken over, cannot make
//! a ticket for itself or for another host ([`super::ticket`]).
//!
//! # Where it lives
//!
//! `ssh.install_key_file` (`FERROWARDEN_SSH__INSTALL_KEY_FILE`); by default
//! `install_key.pk8` in the directory of `keys_file`; with neither, there is
//! no key and `POST /v1/ssh/write-file` answers `ssh_write_unavailable`. The
//! file is PKCS#8 DER (the seed form `to_pkcs8v1` writes, and the form
//! OpenSSL and Node write for ML-DSA).
//!
//! # What the start does
//!
//! * The file is there: it is loaded. A file that is not a regular file, is
//!   too long, is not a valid ML-DSA-87 key, or that other users can change,
//!   stops the start: signing with a key someone else may have swapped would
//!   defeat the point of a signature. A file Ferrowarden made (the default
//!   place, in its own data directory) must not be readable by group or
//!   others either. A file the operator named is a secret the operator
//!   mounted (a Docker file secret keeps its host owner and mode, as every
//!   other `_FILE` secret of Ferrowarden does), so it may be readable by
//!   others, but never writable.
//! * The file is not there: a key is generated and written (mode 0600, synced,
//!   with no chance of replacing a file made meanwhile), and loaded. If it
//!   cannot be written (a read-only data volume, say) the server starts without
//!   a key, and says so: a deployment that never writes files must still start.
//!
//! The private key is never logged, printed, put in an event or an error. The
//! public half is what the admin endpoint and `ferrowarden ssh-targets
//! install-key` give out.

use std::io::{self, Read};
use std::path::{Path, PathBuf};

use aws_lc_rs::signature::{PqdsaKeyPair, ML_DSA_87_SIGNING};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use zeroize::Zeroizing;

use super::ticket::{self, PUBLIC_KEY_LEN};

/// The key's file name in the directory of `keys_file`.
pub const DEFAULT_FILE_NAME: &str = "install_key.pk8";

/// The most bytes of the key file read. A PKCS#8 ML-DSA-87 key is under 100
/// bytes in the seed form and under 5 KiB expanded.
const MAX_FILE_BYTES: u64 = 16 * 1024;

/// The key's file: the setting if there is one, else `install_key.pk8` in
/// the directory of the agent key store, else none.
pub fn store_path(configured: Option<&Path>, keys_file: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = configured {
        return Some(p.to_path_buf());
    }
    let keys = keys_file?;
    Some(
        keys.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .join(DEFAULT_FILE_NAME),
    )
}

/// The signing key and its public half.
pub struct InstallKey {
    pair: PqdsaKeyPair,
    /// The raw public key: [`PUBLIC_KEY_LEN`] bytes.
    public: Vec<u8>,
}

// Never the key: it has no debug output of its own, and what is shown here is
// only that there is one.
impl std::fmt::Debug for InstallKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("InstallKey(ML-DSA-87)")
    }
}

impl InstallKey {
    /// Reads a PKCS#8 DER key. The error says what is wrong with the file, never
    /// anything of it.
    pub fn from_pkcs8(der: &[u8]) -> Result<Self, String> {
        let pair = PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, der)
            .map_err(|_| "it is not a PKCS#8 ML-DSA-87 private key".to_string())?;
        Ok(Self::of(pair))
    }

    fn of(pair: PqdsaKeyPair) -> Self {
        let public = ticket::public_key_raw(&pair);
        debug_assert_eq!(public.len(), PUBLIC_KEY_LEN);
        Self { pair, public }
    }

    /// A new key and its PKCS#8 DER, which is wiped when dropped.
    pub fn generate() -> Result<(Self, Zeroizing<Vec<u8>>), String> {
        let pair = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING)
            .map_err(|_| "the key could not be generated".to_string())?;
        let der = pair
            .to_pkcs8v1()
            .map_err(|_| "the key could not be encoded".to_string())?;
        Ok((Self::of(pair), Zeroizing::new(der.as_ref().to_vec())))
    }

    /// The key to sign tickets with.
    pub fn pair(&self) -> &PqdsaKeyPair {
        &self.pair
    }

    /// The raw public key, as a host stores it in `install.pub`.
    #[cfg(test)]
    pub fn public_raw(&self) -> &[u8] {
        &self.public
    }

    /// The public key in base64 (one line), what the endpoint and the command
    /// print.
    pub fn public_base64(&self) -> String {
        STANDARD.encode(&self.public)
    }

    /// The SHA-256 of the raw public key, lower-case hex: what an operator
    /// compares with the file on a host (`sha256sum install.pub`).
    pub fn public_sha256_hex(&self) -> String {
        use sha2::{Digest, Sha256};
        crate::digest::hex(Sha256::digest(&self.public).as_slice())
    }
}

/// Whose file it is, which decides what is refused of its mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// The default file in Ferrowarden's data directory: made by Ferrowarden,
    /// so group and others must have no access to it.
    Own,
    /// A file the operator named: mounted by them, so only a mode that lets
    /// others change it is refused.
    Named,
}

/// What a start found.
#[derive(Debug)]
pub enum Opened {
    /// A key, loaded from the file or made at its place just now.
    Key(Box<InstallKey>),
    /// The file is not there and could not be made: the server runs without a
    /// key. The text says why, for the log.
    Unavailable(String),
}

/// Loads the key at `path`, making it first when the file is not there.
///
/// An error is a file that is there and must not be used (see the module
/// comment): the start stops. A key that cannot be made is not an error.
pub fn open(path: &Path, origin: Origin) -> Result<Opened, String> {
    match load(path, origin) {
        // A key Ferrowarden made may be one whose directory sync failed at an
        // earlier start (the file was linked in, the sync was not): it is
        // synced again before it is used, so a key hosts already hold is not
        // lost to a power failure. One the operator mounted is theirs to keep.
        Ok(key) => Ok(confirmed(path, key)),
        // Nothing there, or a file where a directory should be: a key is made
        // if it can be, and that failing is `Unavailable`, not a failed start.
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(create(path))
        }
        Err(e) => Err(format!(
            "SSH install key {}: {}",
            path.display(),
            describe(&e)
        )),
    }
}

/// The key at `path`, once its place on disk is confirmed. Ferrowarden may
/// have made the file at an earlier start (at the default place or at a
/// configured one) and failed to sync its directory then, or another start
/// may have made it a moment ago: the directories are synced again before
/// the key is used, so a key hosts already hold is not lost to a power
/// failure. When that sync fails, the key is used only if Ferrowarden cannot
/// have made the file (another user owns it: a secret the operator mounted,
/// which is theirs to keep).
fn confirmed(path: &Path, key: InstallKey) -> Opened {
    match sync_parent(path) {
        Ok(()) => Opened::Key(Box::new(key)),
        Err(_) if !made_by_us(path) => Opened::Key(Box::new(key)),
        Err(e) => Opened::Unavailable(format!(
            "SSH install key {}: its directory cannot be synced ({}): POST /v1/ssh/write-file is unavailable",
            path.display(),
            e.kind()
        )),
    }
}

/// Whether Ferrowarden may have made the file: it is owned by the user
/// Ferrowarden runs as, in a directory that user can write (where `create`
/// makes keys). A key mounted for it (a secret, in a directory it cannot
/// write) is not, whoever owns the file.
fn made_by_us(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid has no preconditions.
        let me = unsafe { libc::geteuid() };
        let owned = std::fs::metadata(path).map_or(true, |m| m.uid() == me);
        let dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let writable = std::ffi::CString::new(dir.as_os_str().as_bytes()).map_or(true, |c| {
            // SAFETY: a valid NUL-terminated path; access reads nothing else.
            unsafe { libc::access(c.as_ptr(), libc::W_OK) == 0 }
        });
        owned && writable
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        true
    }
}

/// Syncs the directories from the key file's up to `/`.
fn sync_parent(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        let dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        crate::keys::sync_dir_chain(dir).map_err(|(_, e)| e)?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Loads the key at `path` and never makes one: for the command that prints
/// the public key.
pub fn open_existing(path: &Path, origin: Origin) -> Result<InstallKey, String> {
    load(path, origin).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            format!(
                "SSH install key {}: there is no key yet: it is made when Ferrowarden starts",
                path.display()
            )
        } else {
            format!("SSH install key {}: {}", path.display(), describe(&e))
        }
    })
}

/// The reason of an error without any text of the file: a kind, or the
/// sentence this module wrote for it.
fn describe(e: &io::Error) -> String {
    match e.kind() {
        io::ErrorKind::InvalidData | io::ErrorKind::PermissionDenied => e.to_string(),
        kind => format!("cannot be read ({kind})"),
    }
}

fn load(path: &Path, origin: Origin) -> io::Result<InstallKey> {
    // Opened without blocking and checked on the open handle: a FIFO at the
    // path must not hang the start.
    let file = crate::keys::open_regular(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = file.metadata()?.permissions().mode() & 0o777;
        let refused = match origin {
            Origin::Own => 0o077,
            Origin::Named => 0o022,
        };
        if mode & refused != 0 {
            let who = if origin == Origin::Own {
                "other users have access to"
            } else {
                "other users can change"
            };
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "mode {mode:03o}: {who} the key that signs install tickets, refusing to use it (chmod 600 it)"
                ),
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = origin;
    let mut der = Zeroizing::new(Vec::new());
    file.take(MAX_FILE_BYTES + 1).read_to_end(&mut der)?;
    if der.len() as u64 > MAX_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the file is longer than any ML-DSA-87 key",
        ));
    }
    InstallKey::from_pkcs8(&der).map_err(|why| io::Error::new(io::ErrorKind::InvalidData, why))
}

/// Makes a key and writes it at `path` unless a file is there by then.
fn create(path: &Path) -> Opened {
    let unavailable = |why: String| {
        Opened::Unavailable(format!(
            "SSH install key {}: there is none and none could be made ({why}): POST /v1/ssh/write-file is unavailable",
            path.display()
        ))
    };
    let (key, der) = match InstallKey::generate() {
        Ok(made) => made,
        Err(why) => return unavailable(why),
    };
    match write_new(path, &der) {
        Ok(()) => Opened::Key(Box::new(key)),
        // Another start made it first: that one is the key.
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => match load(path, Origin::Own) {
            Ok(key) => confirmed(path, key),
            Err(e) => unavailable(describe(&e)),
        },
        Err(e) => unavailable(e.kind().to_string()),
    }
}

/// Writes `data` at `path`, which must not exist: to a temporary file in the
/// same directory (mode 0600, synced), which is then linked to the name, so a
/// file made meanwhile is never replaced, and the directory is synced.
fn write_new(path: &Path, data: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    // data-inventory: ssh-install-key
    std::fs::create_dir_all(dir)?;
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "file has no name"))?;
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(name);
    tmp_name.push(format!(".{}.tmp", uuid::Uuid::new_v4().simple()));
    let tmp = dir.join(tmp_name);
    // data-inventory: ssh-install-key
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let written = (|| {
        let mut file = opts.open(&tmp)?;
        file.write_all(data)?;
        file.sync_all()?;
        // A link fails if the name is taken; a rename would replace it.
        // data-inventory: ssh-install-key
        std::fs::hard_link(&tmp, path)
    })();
    // data-inventory: ssh-install-key
    let _ = std::fs::remove_file(&tmp);
    written?;
    #[cfg(unix)]
    {
        // The key is only as good as its place on disk: a key that vanishes
        // in a power failure would leave hosts holding a public key nobody
        // signs for.
        crate::keys::sync_dir_chain(dir).map_err(|(_, e)| e)?;
    }
    Ok(())
}

/// What the start does about the key: the key to sign with, or none. An
/// error is a file that must not be used (the start stops).
pub fn start(config: &crate::config::Config) -> Result<Option<std::sync::Arc<InstallKey>>, String> {
    let Some(path) = store_path(
        config.ssh.install_key_file.as_deref(),
        config.keys_file.as_deref(),
    ) else {
        tracing::info!(
            "No SSH install key: set keys_file or ssh.install_key_file for POST /v1/ssh/write-file"
        );
        return Ok(None);
    };
    match open(&path, origin_of(config))? {
        Opened::Key(key) => Ok(Some(std::sync::Arc::new(*key))),
        Opened::Unavailable(why) => {
            tracing::warn!("{why}");
            Ok(None)
        }
    }
}

fn origin_of(config: &crate::config::Config) -> Origin {
    if config.ssh.install_key_file.is_some() {
        Origin::Named
    } else {
        Origin::Own
    }
}

/// `ferrowarden ssh-targets install-key`: the public key on `out` as one
/// line of base64, for `... | base64 -d > /etc/ferrowarden-exec/install.pub`
/// on a host. Reads the configured key file; makes none (the server does, at
/// its start). Nothing of the private key is printed.
pub fn run_cli(
    config: &crate::config::Config,
    args: &[String],
    out: &mut dyn std::io::Write,
    err: &mut dyn std::io::Write,
) -> i32 {
    if !args.is_empty() {
        let _ = writeln!(err, "usage: ferrowarden ssh-targets install-key");
        return 2;
    }
    let Some(path) = store_path(
        config.ssh.install_key_file.as_deref(),
        config.keys_file.as_deref(),
    ) else {
        let _ = writeln!(
            err,
            "ferrowarden ssh-targets: no install key: set keys_file or ssh.install_key_file"
        );
        return 1;
    };
    match open_existing(&path, origin_of(config)) {
        Ok(key) => {
            let _ = writeln!(out, "{}", key.public_base64());
            0
        }
        Err(e) => {
            let _ = writeln!(err, "ferrowarden ssh-targets: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests;
