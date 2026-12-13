//! Finding a container runtime's socket by what the kernel lists
//! (`/proc/net/unix`). A runtime can be put anywhere (a custom `--host`), so
//! the fixed list of well-known paths is not enough on its own.
//!
//! `ferrowarden-exec` ([`super::runtime`]) and `ferrowarden-install` both
//! include this file, so there is one list of names and one parser. It also
//! holds the parsing of what a Docker or Podman daemon is told to listen on
//! (`-H`/`--host` and `--config-file` of `dockerd`, the `hosts` of
//! `daemon.json`, the arguments of `podman system service`), which both
//! binaries read: the wrapper judges whether every endpoint is local, the
//! installer asks every unix socket they name. Depends on `std`,
//! `serde_json` and [`super::unix_http`] only.
// Each binary that includes this file uses a different part of it.
#![allow(dead_code)]

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use super::unix_http::Incomplete;

/// File names that mark a listening unix socket found in `/proc/net/unix`
/// as a container runtime's. A runtime can be put anywhere (a custom
/// `--host`), so the fixed list above is not enough on its own.
pub(crate) const RUNTIME_SOCKET_NAMES: &[&str] = &[
    "docker.sock",
    "podman.sock",
    "containerd.sock",
    "crio.sock",
    "buildkitd.sock",
    "cri-dockerd.sock",
];

/// The `/proc/net/unix` flag of a socket that is listening.
const SO_ACCEPTCON: u32 = 0x0001_0000;
/// The `/proc/net/unix` type of a stream socket.
const SOCK_STREAM_TYPE: u32 = 1;

/// Most lines of `/proc/net/unix` read. Over it the list is not trusted.
pub(crate) const NET_UNIX_MAX_LINES: usize = 100_000;
/// Most bytes of `/proc/net/unix` read.
pub(crate) const NET_UNIX_MAX_BYTES: usize = 32 * 1024 * 1024;

/// Splits one `/proc/net/unix` line into its seven fixed fields and the rest
/// (the path, which may hold spaces).
fn split_net_unix_line(line: &[u8]) -> Option<([&[u8]; 7], &[u8])> {
    let mut fields: [&[u8]; 7] = [&[]; 7];
    let mut rest = line;
    for field in &mut fields {
        let start = rest.iter().position(|b| *b != b' ')?;
        rest = &rest[start..];
        let end = rest.iter().position(|b| *b == b' ').unwrap_or(rest.len());
        *field = &rest[..end];
        rest = &rest[end..];
    }
    let start = rest.iter().position(|b| *b != b' ').unwrap_or(rest.len());
    Some((fields, &rest[start..]))
}

fn parse_hex(field: &[u8]) -> Option<u32> {
    u32::from_str_radix(std::str::from_utf8(field).ok()?, 16).ok()
}

/// The paths of the listening, filesystem-bound stream sockets in
/// `/proc/net/unix` text whose file name marks them as a container
/// runtime's. Anything that does not parse is `Incomplete`.
pub(crate) fn parse_net_unix(data: &[u8], max_lines: usize) -> Result<Vec<PathBuf>, Incomplete> {
    Ok(parse_net_unix_where(data, max_lines, &|_, path| {
        path.file_name()
            .and_then(OsStr::to_str)
            .is_some_and(|name| RUNTIME_SOCKET_NAMES.contains(&name))
    })?
    .into_iter()
    .map(|(_, path)| path)
    .collect())
}

/// The inode and path of every listening, filesystem-bound stream socket in
/// `/proc/net/unix` text for which `keep(inode, path)` says yes. A kept socket
/// whose path is not absolute, and anything that does not parse, is
/// `Incomplete`.
pub(crate) fn parse_net_unix_where(
    data: &[u8],
    max_lines: usize,
    keep: &dyn Fn(u64, &Path) -> bool,
) -> Result<Vec<(u64, PathBuf)>, Incomplete> {
    let mut lines = data.split(|b| *b == b'\n');
    // The header. A file that does not start with it is not what we think.
    match lines.next() {
        Some(h) if h.starts_with(b"Num") => {}
        _ => return Err(Incomplete),
    }
    let mut found = Vec::new();
    let mut count = 0usize;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        count += 1;
        if count > max_lines {
            return Err(Incomplete);
        }
        let (fields, path) = split_net_unix_line(line).ok_or(Incomplete)?;
        let flags = parse_hex(fields[3]).ok_or(Incomplete)?;
        let kind = parse_hex(fields[4]).ok_or(Incomplete)?;
        if flags & SO_ACCEPTCON == 0 || kind != SOCK_STREAM_TYPE {
            continue;
        }
        // No path: not bound to a name. Leading '@': abstract, not a file.
        if path.is_empty() || path[0] == b'@' {
            continue;
        }
        // A real inode is a decimal number; one that is not matches nothing.
        let inode: u64 = std::str::from_utf8(fields[6])
            .ok()
            .and_then(|i| i.parse().ok())
            .unwrap_or(0);
        let path = Path::new(OsStr::from_bytes(path));
        if !keep(inode, path) {
            continue;
        }
        // A relative path would be looked up from our own directory, which
        // is not where the listener bound it. We cannot tell where, so the
        // list is not complete.
        if !path.is_absolute() {
            return Err(Incomplete);
        }
        found.push((inode, path.to_path_buf()));
    }
    Ok(found)
}

// ---------------------------------------------------------------------------
// What a daemon is told to listen on
// ---------------------------------------------------------------------------

/// The `hosts` of a `daemon.json`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum JsonHosts {
    /// No `hosts` key: the daemon's default.
    Absent,
    /// `hosts` is there but is not an array.
    NotAList,
    /// The array; `None` is an element that is not a string.
    List(Vec<Option<String>>),
}

/// Reads `daemon.json` text. It must be a JSON object; anything else is
/// `Incomplete`.
pub(crate) fn daemon_json_hosts(data: &[u8]) -> Result<JsonHosts, Incomplete> {
    let value: serde_json::Value = serde_json::from_slice(data).map_err(|_| Incomplete)?;
    let Some(obj) = value.as_object() else {
        return Err(Incomplete);
    };
    let Some(hosts) = obj.get("hosts") else {
        return Ok(JsonHosts::Absent);
    };
    let Some(hosts) = hosts.as_array() else {
        return Ok(JsonHosts::NotAList);
    };
    Ok(JsonHosts::List(
        hosts
            .iter()
            .map(|h| h.as_str().map(str::to_owned))
            .collect(),
    ))
}

/// One thing in a `dockerd` command line that decides where it listens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DockerdArg<'a> {
    /// A `-H`, `-H=`, `-Hx`, `--host` or `--host=` value.
    Host(&'a [u8]),
    /// A `--config-file` value, which the daemon reads in place of its
    /// default `daemon.json`.
    ConfigFile(&'a [u8]),
}

/// Walks a `dockerd` command line (its arguments, the program name not
/// included), calling `visit` for every host and configuration file it names,
/// in order. `visit` says whether to go on: `Ok(false)` ends the walk with
/// `Ok(false)` at once, an `Err` with that error; `Ok(true)` all the way
/// through. A host or configuration flag with no value is `Incomplete`: the
/// daemon would not start, so the line is not one we understand.
pub(crate) fn scan_dockerd_args(
    args: &[&[u8]],
    visit: &mut dyn FnMut(DockerdArg<'_>) -> Result<bool, Incomplete>,
) -> Result<bool, Incomplete> {
    let mut i = 0;
    while i < args.len() {
        let arg = args[i];
        i += 1;
        let config = if arg == b"--config-file" {
            let next = args.get(i).ok_or(Incomplete)?;
            i += 1;
            Some(*next)
        } else {
            arg.strip_prefix(b"--config-file=")
        };
        if let Some(config) = config {
            if !visit(DockerdArg::ConfigFile(config))? {
                return Ok(false);
            }
            continue;
        }
        let host: &[u8] = if arg == b"-H" || arg == b"--host" {
            let next = args.get(i).ok_or(Incomplete)?;
            i += 1;
            next
        } else if let Some(h) = arg.strip_prefix(b"--host=") {
            h
        } else if let Some(h) = arg.strip_prefix(b"-H") {
            h.strip_prefix(b"=").unwrap_or(h)
        } else {
            continue;
        };
        if !visit(DockerdArg::Host(host))? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Whether the arguments of a `podman` process are `podman system service`
/// (the API service).
pub(crate) fn podman_service(args: &[&[u8]]) -> bool {
    let Some(system) = args.iter().position(|a| *a == b"system") else {
        return false;
    };
    args[system + 1..].contains(&b"service".as_slice())
}

/// Where a daemon is told to listen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Endpoint {
    /// `unix://<absolute path>`.
    Unix(PathBuf),
    /// `fd://...`: sockets systemd (or another parent) hands over.
    Fd,
    /// Anything else: `tcp://`, `npipe://`, a `unix://` that is not an
    /// absolute path, or not a host at all.
    Other,
}

/// What a host string (`-H` value, `hosts` element, podman argument) says.
pub(crate) fn endpoint(host: &[u8]) -> Endpoint {
    if host.starts_with(b"fd://") {
        return Endpoint::Fd;
    }
    match host.strip_prefix(b"unix://") {
        Some(path) if path.first() == Some(&b'/') && !path.contains(&0) => {
            Endpoint::Unix(PathBuf::from(OsStr::from_bytes(path)))
        }
        _ => Endpoint::Other,
    }
}
