//! Which container runtimes the run user can reach, and what they run
//! (#98, part 2a; docs/design/ssh-v0.5.0.md, "The hard gate").
//!
//! Anyone who can reach a container runtime's API controls every container
//! on the host, so before every run the wrapper looks for each runtime
//! socket the run user can connect to ([`reachable`]), asks the Docker-style
//! ones what they hold ([`holds_protected`]), and checks that the host's
//! Docker and Podman daemons serve only local unix sockets
//! ([`daemons_local_only`]). What to do with the answers is `mod.rs`'s
//! decision, not this module's.
//!
//! Fail closed: anything this module cannot finish (an errno it was not told
//! to expect, data it cannot parse, a bound hit, a deadline) is
//! [`Incomplete`], never "fine". Nothing from the host goes into an error
//! value, and `Incomplete` has no `Display`: refusal texts are fixed and
//! chosen by `mod.rs`.
//!
//! Every path read from the host comes in as a parameter so tests can point
//! at made-up trees.

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::Deserialize;

/// The module could not finish a check. The caller must treat the host as
/// not safe. Carries nothing: the reason is never shown to the peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Incomplete;

/// Who serves a socket the run user could connect to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Owner {
    /// The server's `SO_PEERCRED` uid is the run user's own.
    Own,
    /// Anyone else (root, usually).
    Other,
}

/// What can be asked over a reachable socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Api {
    /// The Docker Engine API (Docker, and Podman's compatible API).
    Docker,
    /// A runtime socket whose contents this module cannot list (containerd,
    /// CRI-O, BuildKit, cri-dockerd speak gRPC). Reaching one is enough for
    /// `mod.rs` to decide; [`holds_protected`] refuses to guess.
    Unlistable,
}

/// One runtime socket the run user can connect to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Runtime {
    pub path: PathBuf,
    pub owner: Owner,
    pub api: Api,
    /// The uid `SO_PEERCRED` gave for the listener: every later connection
    /// to `path` must show the same, so what is listed is what was judged.
    pub peer: u32,
}

/// Well-known socket paths. `{uid}` is the run user's uid; [`candidates`]
/// fills it in.
pub(super) const SOCKET_CANDIDATES: &[&str] = &[
    "/run/docker.sock",
    "/var/run/docker.sock",
    "/run/podman/podman.sock",
    "/run/containerd/containerd.sock",
    "/run/k3s/containerd/containerd.sock",
    "/run/crio/crio.sock",
    "/run/buildkit/buildkitd.sock",
    "/run/cri-dockerd.sock",
    "/run/user/{uid}/docker.sock",
    "/run/user/{uid}/podman/podman.sock",
    "/run/user/{uid}/buildkit/buildkitd.sock",
    "/run/user/{uid}/containerd/containerd.sock",
];

/// [`SOCKET_CANDIDATES`] for one run user.
pub(super) fn candidates(uid: u32) -> Vec<PathBuf> {
    let uid = uid.to_string();
    SOCKET_CANDIDATES
        .iter()
        .map(|c| PathBuf::from(c.replace("{uid}", &uid)))
        .collect()
}

/// File names that mark a listening unix socket found in `/proc/net/unix`
/// as a container runtime's. A runtime can be put anywhere (a custom
/// `--host`), so the fixed list above is not enough on its own.
const RUNTIME_SOCKET_NAMES: &[&str] = &[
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
pub(super) const NET_UNIX_MAX_LINES: usize = 100_000;
/// Most bytes of `/proc/net/unix` read.
pub(super) const NET_UNIX_MAX_BYTES: usize = 32 * 1024 * 1024;
/// Most bytes of an API response read (headers and body). A host with so
/// many containers that the list is larger is not one we can judge.
pub(super) const RESPONSE_CAP: usize = 16 * 1024 * 1024;
/// Longest line of a chunked body that holds a chunk size (and extensions).
const CHUNK_LINE_MAX: usize = 64;
/// Most bytes of `daemon.json` read.
pub(super) const DAEMON_JSON_MAX: usize = 1024 * 1024;
/// Most entries of the process directory looked at.
pub(super) const PROC_MAX_ENTRIES: usize = 100_000;
/// Most bytes of one `cmdline` read.
pub(super) const CMDLINE_MAX: usize = 1024 * 1024;
/// Most bytes of one `comm` read (the kernel keeps 16).
const COMM_MAX: usize = 4096;

/// Image repositories of the secrets stores whose containers must never sit
/// on a host the run user can reach a runtime on, as registry-less,
/// tag-less paths (see [`normalise_image`]). A `*/` entry matches that last
/// path component in any namespace (so a fork or a private registry's copy of
/// Ferrowarden counts).
pub(super) const PROTECTED_IMAGES: &[&str] = &[
    "vaultwarden/server",
    "openbao/openbao",
    "hashicorp/vault",
    "library/vault",
    "*/ferrowarden",
];

/// Label that marks a container or volume as protected by its owner.
const LABEL_PROTECTED: &str = "ferrowarden.protected";

// ---------------------------------------------------------------------------
// Sockets
// ---------------------------------------------------------------------------

/// Time left until `deadline`, or `Incomplete` when it has passed.
fn remaining(deadline: Instant) -> Result<Duration, Incomplete> {
    match deadline.checked_duration_since(Instant::now()) {
        Some(d) if !d.is_zero() => Ok(d),
        _ => Err(Incomplete),
    }
}

/// Sets `SO_SNDTIMEO` or `SO_RCVTIMEO`. A zero timeval means "wait forever",
/// so the value is never allowed below a millisecond.
fn set_timeout(fd: &OwnedFd, opt: libc::c_int, d: Duration) -> Result<(), Incomplete> {
    let d = d.max(Duration::from_millis(1));
    let tv = libc::timeval {
        tv_sec: d.as_secs() as libc::time_t,
        tv_usec: d.subsec_micros() as libc::suseconds_t,
    };
    // SAFETY: `tv` is a valid timeval and the length passed is its size.
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            opt,
            std::ptr::from_ref(&tv).cast(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(Incomplete)
    }
}

/// Connects a unix stream socket to `path`, with send and receive timeouts
/// of `timeout` (a connect to a full backlog waits for the send timeout).
///
/// `Ok(None)`: nothing there to talk to (`ENOENT`, `ENOTDIR`,
/// `ECONNREFUSED`, `EACCES`, `EPERM`, `ENOTSOCK`, `EPROTOTYPE`). Any other
/// errno, and a path that does not fit `sun_path`, is `Incomplete`.
fn connect_unix(path: &Path, timeout: Duration) -> Result<Option<OwnedFd>, Incomplete> {
    let bytes = path.as_os_str().as_bytes();
    let mut addr = libc::sockaddr_un {
        sun_family: libc::AF_UNIX as libc::sa_family_t,
        sun_path: [0; 108],
    };
    // One byte stays free for the NUL; a path with a NUL in it would be cut
    // short by the kernel and connect somewhere else.
    if bytes.is_empty() || bytes.contains(&0) || bytes.len() >= addr.sun_path.len() {
        return Err(Incomplete);
    }
    for (dst, src) in addr.sun_path.iter_mut().zip(bytes) {
        *dst = *src as libc::c_char;
    }
    let len =
        (std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1) as libc::socklen_t;

    // SAFETY: socket takes three integers and returns a descriptor or -1.
    let raw = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(Incomplete);
    }
    // SAFETY: the call succeeded, so `raw` is a new descriptor that we own.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    set_timeout(&fd, libc::SO_SNDTIMEO, timeout)?;
    set_timeout(&fd, libc::SO_RCVTIMEO, timeout)?;

    // SAFETY: `addr` is a valid sockaddr_un and `len` does not exceed its
    // size.
    let rc = unsafe { libc::connect(fd.as_raw_fd(), std::ptr::from_ref(&addr).cast(), len) };
    if rc == 0 {
        return Ok(Some(fd));
    }
    match io::Error::last_os_error().raw_os_error() {
        Some(
            libc::ENOENT
            | libc::ENOTDIR
            | libc::ECONNREFUSED
            | libc::EACCES
            | libc::EPERM
            | libc::ENOTSOCK
            | libc::EPROTOTYPE,
        ) => Ok(None),
        _ => Err(Incomplete),
    }
}

/// The uid of the process that listens on a connected socket.
fn peer_uid(fd: &OwnedFd) -> Result<u32, Incomplete> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `cred` and `len` are valid for writes and `len` is the size of
    // `cred`.
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            std::ptr::from_mut(&mut cred).cast(),
            &mut len,
        )
    };
    if rc == 0 && len as usize == std::mem::size_of::<libc::ucred>() {
        Ok(cred.uid)
    } else {
        Err(Incomplete)
    }
}

/// Reads a file whole, failing if it is longer than `max`. A too-long file
/// is an `InvalidData` error with no OS errno, so callers can tell it from
/// a missing file.
fn read_capped(path: &Path, max: usize) -> io::Result<Vec<u8>> {
    // Non-blocking, so a FIFO put where a file is expected cannot hold the
    // wrapper (and the run user's lock) in `open`; then only a regular file
    // is read. (`/proc` files are regular files.)
    let file = super::sys::open_read_nonblocking(path)?;
    if !file.metadata()?.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let mut data = Vec::new();
    file.take(max as u64 + 1).read_to_end(&mut data)?;
    if data.len() > max {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "too long"));
    }
    Ok(data)
}

// ---------------------------------------------------------------------------
// reachable
// ---------------------------------------------------------------------------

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
fn parse_net_unix(data: &[u8], max_lines: usize) -> Result<Vec<PathBuf>, Incomplete> {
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
        let path = Path::new(OsStr::from_bytes(path));
        let Some(name) = path.file_name().and_then(OsStr::to_str) else {
            continue;
        };
        if !RUNTIME_SOCKET_NAMES.contains(&name) {
            continue;
        }
        // A relative path would be looked up from our own directory, which
        // is not where the listener bound it. We cannot tell where, so the
        // list is not complete.
        if !path.is_absolute() {
            return Err(Incomplete);
        }
        found.push(path.to_path_buf());
    }
    Ok(found)
}

fn api_of(path: &Path) -> Api {
    match path.file_name().and_then(OsStr::to_str) {
        Some("docker.sock" | "podman.sock") => Api::Docker,
        _ => Api::Unlistable,
    }
}

/// Every container-runtime socket the user `uid` can connect to: the
/// `candidates` plus the listening runtime-named sockets in `net_unix` (the
/// text of `/proc/net/unix`). `timeout` bounds the whole call: connections
/// get what is left of it, and past it the answer is `Incomplete`.
pub(super) fn reachable(
    uid: u32,
    candidates: &[PathBuf],
    net_unix: &Path,
    timeout: Duration,
) -> Result<Vec<Runtime>, Incomplete> {
    let deadline = Instant::now() + timeout;
    let data = read_capped(net_unix, NET_UNIX_MAX_BYTES).map_err(|_| Incomplete)?;
    let listed = parse_net_unix(&data, NET_UNIX_MAX_LINES)?;

    let mut seen = HashSet::new();
    let mut paths = Vec::new();
    for p in candidates.iter().cloned().chain(listed) {
        if seen.insert(p.clone()) {
            paths.push(p);
        }
    }

    let mut out = Vec::new();
    for path in paths {
        let Some(fd) = connect_unix(&path, remaining(deadline)?)? else {
            continue;
        };
        let peer = peer_uid(&fd)?;
        let owner = if peer == uid {
            Owner::Own
        } else {
            Owner::Other
        };
        // `fd` closes here: `holds_protected` opens its own connections, and
        // checks that each one is served by the same uid.
        let api = api_of(&path);
        out.push(Runtime {
            path,
            owner,
            api,
            peer,
        });
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// holds_protected
// ---------------------------------------------------------------------------

/// A parsed HTTP response.
struct Response {
    status: u16,
    body: Vec<u8>,
}

/// One `GET` over the runtime's unix socket, HTTP/1.0, one request per
/// connection, read to EOF. `deadline` bounds connect, write and every read;
/// `cap` bounds the bytes read. A listener served by another uid than the
/// one [`reachable`] judged (the socket was replaced since) is `Incomplete`.
fn http_get(
    rt: &Runtime,
    target: &str,
    deadline: Instant,
    cap: usize,
) -> Result<Response, Incomplete> {
    let fd = connect_unix(&rt.path, remaining(deadline)?)?.ok_or(Incomplete)?;
    if peer_uid(&fd)? != rt.peer {
        return Err(Incomplete);
    }
    let mut stream = UnixStream::from(fd);
    stream
        .set_write_timeout(Some(remaining(deadline)?))
        .map_err(|_| Incomplete)?;
    let request = format!("GET {target} HTTP/1.0\r\nHost: docker\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .map_err(|_| Incomplete)?;

    let mut raw = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        // Each read waits at most what is left, so a server that drips
        // bytes cannot hold us past the deadline.
        stream
            .set_read_timeout(Some(remaining(deadline)?))
            .map_err(|_| Incomplete)?;
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if raw.len() + n > cap {
                    return Err(Incomplete);
                }
                raw.extend_from_slice(&buf[..n]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            // Includes the receive timeout (`WouldBlock`) and resets.
            Err(_) => return Err(Incomplete),
        }
    }
    parse_response(&raw, cap)
}

fn find_crlf(data: &[u8]) -> Option<usize> {
    data.windows(2).position(|w| w == b"\r\n")
}

/// Splits a raw response into status and body. The body is cut to its
/// `Content-Length` (which must be exactly what arrived: a short body is a
/// connection that died), or un-chunked. A response with neither runs to
/// EOF, as HTTP/1.0 says.
fn parse_response(raw: &[u8], cap: usize) -> Result<Response, Incomplete> {
    let head_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(Incomplete)?;
    let head = std::str::from_utf8(&raw[..head_end]).map_err(|_| Incomplete)?;
    let body = &raw[head_end + 4..];

    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or(Incomplete)?;
    let mut parts = status_line.splitn(3, ' ');
    match parts.next() {
        Some("HTTP/1.0" | "HTTP/1.1") => {}
        _ => return Err(Incomplete),
    }
    let code = parts.next().ok_or(Incomplete)?;
    if code.len() != 3 {
        return Err(Incomplete);
    }
    let status: u16 = code.parse().map_err(|_| Incomplete)?;

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        let (name, value) = line.split_once(':').ok_or(Incomplete)?;
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(Incomplete);
            }
            content_length = Some(value.parse().map_err(|_| Incomplete)?);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if !value.eq_ignore_ascii_case("chunked") {
                return Err(Incomplete);
            }
            chunked = true;
        }
    }

    let body = if chunked {
        if content_length.is_some() {
            return Err(Incomplete);
        }
        decode_chunked(body, cap)?
    } else if let Some(len) = content_length {
        if body.len() != len {
            return Err(Incomplete);
        }
        body.to_vec()
    } else {
        body.to_vec()
    };
    Ok(Response { status, body })
}

/// Decodes a chunked body. The final zero-size chunk and the blank line
/// after it must be there: a body that stops short is `Incomplete`.
fn decode_chunked(data: &[u8], cap: usize) -> Result<Vec<u8>, Incomplete> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let window = &data[pos..data.len().min(pos + CHUNK_LINE_MAX)];
        let line_end = find_crlf(window).ok_or(Incomplete)?;
        let line = &window[..line_end];
        // Chunk extensions (after ';') carry nothing we use.
        let size_hex = line.split(|b| *b == b';').next().ok_or(Incomplete)?;
        if size_hex.is_empty() || size_hex.len() > 16 || !size_hex.iter().all(u8::is_ascii_hexdigit)
        {
            return Err(Incomplete);
        }
        let size_text = std::str::from_utf8(size_hex).map_err(|_| Incomplete)?;
        let size = usize::from_str_radix(size_text, 16).map_err(|_| Incomplete)?;
        pos += line_end + 2;
        if size == 0 {
            // Trailers (if any) and the closing blank line.
            let rest = &data[pos..];
            if rest.starts_with(b"\r\n") || rest.windows(4).any(|w| w == b"\r\n\r\n") {
                return Ok(out);
            }
            return Err(Incomplete);
        }
        let end = pos.checked_add(size).ok_or(Incomplete)?;
        if end.checked_add(2).ok_or(Incomplete)? > data.len() || &data[end..end + 2] != b"\r\n" {
            return Err(Incomplete);
        }
        if out.len() + size > cap {
            return Err(Incomplete);
        }
        out.extend_from_slice(&data[pos..end]);
        pos = end + 2;
    }
}

/// `GET target`, which must answer 200 with JSON of type `T`.
fn get_json<T: serde::de::DeserializeOwned>(
    rt: &Runtime,
    target: &str,
    deadline: Instant,
    cap: usize,
) -> Result<T, Incomplete> {
    let resp = http_get(rt, target, deadline, cap)?;
    if resp.status != 200 {
        return Err(Incomplete);
    }
    serde_json::from_slice(&resp.body).map_err(|_| Incomplete)
}

type Labels = Option<HashMap<String, String>>;

#[derive(Deserialize, Default)]
#[serde(default)]
struct ContainerEntry {
    #[serde(rename = "Image")]
    image: Option<String>,
    #[serde(rename = "ImageID")]
    image_id: Option<String>,
    #[serde(rename = "Labels")]
    labels: Labels,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ImageInspect {
    #[serde(rename = "RepoTags")]
    repo_tags: Option<Vec<String>>,
    #[serde(rename = "RepoDigests")]
    repo_digests: Option<Vec<String>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct VolumeList {
    #[serde(rename = "Volumes")]
    volumes: Option<Vec<VolumeEntry>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct VolumeEntry {
    #[serde(rename = "Name")]
    name: Option<String>,
    #[serde(rename = "Labels")]
    labels: Labels,
}

/// An image reference reduced to its repository path: no `@digest`, no
/// `:tag`, no registry, and `library/` in front of a single component.
/// Lower-cased (Docker's own names are, so a differently-cased reference is
/// no reason to look away).
pub(super) fn normalise_image(reference: &str) -> String {
    let lower = reference.to_ascii_lowercase();
    let mut s = lower.split('@').next().unwrap_or("");
    // A ':' after the last '/' is a tag; one before it is a registry port.
    let last_slash = s.rfind('/').map_or(0, |i| i + 1);
    if let Some(colon) = s[last_slash..].find(':') {
        s = &s[..last_slash + colon];
    }
    let mut parts: Vec<&str> = s.split('/').collect();
    if parts.len() > 1 {
        let first = parts[0];
        if first.contains('.') || first.contains(':') || first == "localhost" {
            parts.remove(0);
        }
    }
    if parts.len() == 1 {
        parts.insert(0, "library");
    }
    parts.join("/")
}

/// Whether an image reference names a protected image.
pub(super) fn is_protected_image(reference: &str) -> bool {
    let repo = normalise_image(reference);
    let last = repo.rsplit('/').next().unwrap_or("");
    PROTECTED_IMAGES.iter().any(|p| match p.strip_prefix("*/") {
        Some(component) => last == component,
        None => repo == *p,
    })
}

/// Whether a name is an image id (`sha256:<hex>` or bare 12 to 64 hex
/// digits) rather than a name.
fn is_image_id(s: &str) -> bool {
    let hex = s.strip_prefix("sha256:").unwrap_or(s);
    (12..=64).contains(&hex.len()) && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

fn label_protected(labels: &Labels) -> bool {
    labels
        .as_ref()
        .and_then(|l| l.get(LABEL_PROTECTED))
        .is_some_and(|v| v == "true")
}

/// The fixed volume-name patterns of secrets stores.
pub(super) fn volume_name_protected(name: &str) -> bool {
    name.starts_with("ferrowarden")
        || name.starts_with("vaultwarden")
        || name.starts_with("openbao")
        || name == "vault"
        || name.starts_with("vault-")
        || name.ends_with("-vault")
        || name.ends_with("_vault")
}

/// The image names behind a container whose `Image` is an id: the tags and
/// digests of that image. An image the daemon no longer knows (404) has no
/// names, so only labels decide for its containers.
fn image_names(
    rt: &Runtime,
    id: &str,
    deadline: Instant,
    cap: usize,
) -> Result<Vec<String>, Incomplete> {
    let resp = http_get(rt, &format!("/images/{id}/json"), deadline, cap)?;
    match resp.status {
        404 => Ok(Vec::new()),
        200 => {
            let inspect: ImageInspect =
                serde_json::from_slice(&resp.body).map_err(|_| Incomplete)?;
            Ok(inspect
                .repo_tags
                .unwrap_or_default()
                .into_iter()
                .chain(inspect.repo_digests.unwrap_or_default())
                .collect())
        }
        _ => Err(Incomplete),
    }
}

/// Whether the runtime runs or holds anything protected: a container of a
/// protected image or label, or a volume of a protected label or name. Only
/// for [`Api::Docker`]; any other runtime is `Incomplete` (we cannot list
/// it). `timeout` bounds the whole call.
///
/// The compose-project rule (a container or volume in the compose project of
/// a protected container is protected) needs no code of its own: such a
/// project exists only if a container is already protected, which already
/// answers `true`, so the function returns at the first protected container.
pub(super) fn holds_protected(rt: &Runtime, timeout: Duration) -> Result<bool, Incomplete> {
    holds_protected_with(rt, Instant::now() + timeout, RESPONSE_CAP)
}

fn holds_protected_with(rt: &Runtime, deadline: Instant, cap: usize) -> Result<bool, Incomplete> {
    if rt.api != Api::Docker {
        return Err(Incomplete);
    }
    let containers: Option<Vec<ContainerEntry>> =
        get_json(rt, "/containers/json?all=1", deadline, cap)?;
    // Whether each image id is protected, worked out once for all the
    // containers that use it.
    let mut image_cache: HashMap<String, bool> = HashMap::new();
    for c in containers.unwrap_or_default() {
        remaining(deadline)?;
        if label_protected(&c.labels) {
            return Ok(true);
        }
        let image = c.image.as_deref().unwrap_or("");
        if !is_image_id(image) {
            if is_protected_image(image) {
                return Ok(true);
            }
            continue;
        }
        // The daemon gave an id, not a name: ask which names the image has.
        // The id goes into a request path, so only an id-shaped value is
        // allowed there.
        let id = match c.image_id.as_deref() {
            Some(i) if is_image_id(i) => i,
            _ => image,
        };
        let protected = match image_cache.get(id) {
            Some(p) => *p,
            None => {
                let names = image_names(rt, id, deadline, cap)?;
                let p = names.iter().any(|n| is_protected_image(n));
                image_cache.insert(id.to_owned(), p);
                p
            }
        };
        if protected {
            return Ok(true);
        }
    }

    // `Volumes` is `null` for none; a body without the member at all is not
    // an answer to this question.
    let volumes: serde_json::Value = get_json(rt, "/volumes", deadline, cap)?;
    let member = volumes
        .as_object()
        .and_then(|o| o.get("Volumes"))
        .ok_or(Incomplete)?;
    let volumes: VolumeList =
        serde_json::from_value(serde_json::json!({ "Volumes": member })).map_err(|_| Incomplete)?;
    for v in volumes.volumes.unwrap_or_default() {
        if label_protected(&v.labels) || volume_name_protected(v.name.as_deref().unwrap_or("")) {
            return Ok(true);
        }
    }
    Ok(false)
}

// ---------------------------------------------------------------------------
// daemons_local_only
// ---------------------------------------------------------------------------

/// A host the daemon listens on that stays on this machine.
///
/// `fd://` is a socket systemd handed over, which may as well be TCP: a host
/// that uses one sets `uses_fd`, and the socket unit is checked after.
fn local_host(h: &str, uses_fd: &mut bool) -> bool {
    if h.starts_with("fd://") {
        *uses_fd = true;
    }
    h.starts_with("unix://") || h.starts_with("fd://")
}

/// Whether the daemon's `hosts` in `daemon.json` are all local. A missing
/// file says nothing; one that is there must be an object whose `hosts`
/// (if present) is an array of local host strings.
///
/// `missing_ok`: the default file may be absent (the daemon then has no
/// configuration file); a `--config-file` a running daemon names may not,
/// since the daemon read its hosts from it and they cannot be seen now.
fn daemon_json_local(
    path: &Path,
    missing_ok: bool,
    uses_fd: &mut bool,
) -> Result<bool, Incomplete> {
    let data = match read_capped(path, DAEMON_JSON_MAX) {
        Ok(d) => d,
        Err(e) if missing_ok && e.raw_os_error() == Some(libc::ENOENT) => return Ok(true),
        Err(_) => return Err(Incomplete),
    };
    let value: serde_json::Value = serde_json::from_slice(&data).map_err(|_| Incomplete)?;
    let Some(obj) = value.as_object() else {
        return Err(Incomplete);
    };
    let Some(hosts) = obj.get("hosts") else {
        return Ok(true);
    };
    let Some(hosts) = hosts.as_array() else {
        return Ok(false);
    };
    Ok(hosts
        .iter()
        .all(|h| h.as_str().is_some_and(|h| local_host(h, uses_fd))))
}

/// Whether `dockerd`'s command line gives only local `-H`/`--host` values.
fn dockerd_args_local(args: &[&[u8]], uses_fd: &mut bool) -> Result<bool, Incomplete> {
    let mut i = 0;
    while i < args.len() {
        let arg = args[i];
        i += 1;
        // Another configuration file than the default one: its `hosts` count
        // as much as the command line's.
        let config = if arg == b"--config-file" {
            let next = args.get(i).ok_or(Incomplete)?;
            i += 1;
            Some(*next)
        } else {
            arg.strip_prefix(b"--config-file=")
        };
        if let Some(config) = config {
            // Relative to the daemon's working directory, which is not ours
            // to know.
            if config.first() != Some(&b'/') {
                return Err(Incomplete);
            }
            if !daemon_json_local(
                Path::new(std::ffi::OsStr::from_bytes(config)),
                false,
                uses_fd,
            )? {
                return Ok(false);
            }
            continue;
        }
        let host: &[u8] = if arg == b"-H" || arg == b"--host" {
            // A flag with nothing after it: the daemon would refuse to
            // start, so the line is not one we understand.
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
        if host.starts_with(b"fd://") {
            *uses_fd = true;
        }
        if !(host.starts_with(b"unix://") || host.starts_with(b"fd://")) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Whether a `podman system service` command line is free of a TCP listener.
fn podman_args_local(args: &[&[u8]]) -> bool {
    let Some(system) = args.iter().position(|a| *a == b"system") else {
        return true;
    };
    if !args[system + 1..].contains(&b"service".as_slice()) {
        return true;
    }
    !args.iter().any(|a| a.starts_with(b"tcp:"))
}

/// Whether every API endpoint the host's Docker and Podman daemons serve is
/// a local unix socket: no `tcp://` in `daemon_json`, in the `-H`/`--host`
/// of a running `dockerd`, or in the arguments of a running
/// `podman system service` (found by scanning `proc_root`, normally
/// `/proc`). A TCP endpoint is a runtime the socket checks cannot see.
///
/// A process that exits during the scan is skipped. A `/proc` mounted with
/// `hidepid=invisible` (2) hides every other user's process, a root `dockerd`
/// included, so a scan of it would find nothing and pass: such a `/proc` is
/// recognised by pid 1 being absent, and the check is `Incomplete`. With
/// `hidepid=noaccess` (1) the entries show but cannot be read, which is
/// `Incomplete` below.
pub(super) fn daemons_local_only(
    proc_root: &Path,
    daemon_json: &Path,
    unit_dirs: &[PathBuf],
) -> Result<bool, Incomplete> {
    let mut uses_fd = false;
    if !daemon_json_local(daemon_json, true, &mut uses_fd)? {
        return Ok(false);
    }
    match std::fs::symlink_metadata(proc_root.join("1")) {
        Ok(_) => {}
        Err(_) => return Err(Incomplete),
    }
    let entries = std::fs::read_dir(proc_root).map_err(|_| Incomplete)?;
    let vanished = |e: &io::Error| matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ESRCH));
    for (n, entry) in entries.enumerate() {
        if n >= PROC_MAX_ENTRIES {
            return Err(Incomplete);
        }
        let entry = entry.map_err(|_| Incomplete)?;
        let name = entry.file_name();
        let bytes = name.as_bytes();
        if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
            continue;
        }
        let dir = entry.path();
        let comm = match read_capped(&dir.join("comm"), COMM_MAX) {
            Ok(c) => c,
            Err(e) if vanished(&e) => continue,
            Err(_) => return Err(Incomplete),
        };
        let comm = comm.strip_suffix(b"\n").unwrap_or(&comm);
        if comm != b"dockerd" && comm != b"podman" {
            continue;
        }
        let cmdline = match read_capped(&dir.join("cmdline"), CMDLINE_MAX) {
            Ok(c) => c,
            Err(e) if vanished(&e) => continue,
            Err(_) => return Err(Incomplete),
        };
        let mut args: Vec<&[u8]> = cmdline.split(|b| *b == 0).collect();
        // The line ends with a NUL, which leaves one empty piece.
        if args.last().is_some_and(|a| a.is_empty()) {
            args.pop();
        }
        let local = if comm == b"dockerd" {
            dockerd_args_local(&args, &mut uses_fd)?
        } else {
            podman_args_local(&args)
        };
        if !local {
            return Ok(false);
        }
    }
    // The sockets systemd opens for the runtimes. Whether or not the daemon
    // runs now: systemd listens itself and starts the daemon on the first
    // connection, so a TCP `ListenStream=` is an API whatever the daemon's
    // own `hosts` say.
    socket_units_local(unit_dirs, uses_fd)
}
/// Where systemd looks for system units, most important first: the control
/// and transient directories, the generators', the administrator's, the
/// runtime's and the vendor's (`systemd.unit(5)`). Every one is read: a unit
/// in any of them, or a drop-in for it, may add a listener.
pub(super) const SYSTEMD_UNIT_DIRS: &[&str] = &[
    "/etc/systemd/system.control",
    "/run/systemd/system.control",
    "/run/systemd/transient",
    "/run/systemd/generator.early",
    "/etc/systemd/system",
    "/etc/systemd/system.attached",
    "/run/systemd/system",
    "/run/systemd/system.attached",
    "/run/systemd/generator",
    "/usr/local/lib/systemd/system",
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
    "/run/systemd/generator.late",
];

/// Most unit files (units and drop-ins) read in one check.
pub(super) const MAX_UNIT_FILES: usize = 4096;

/// The services of the runtimes themselves.
const RUNTIME_SERVICES: &[&str] = &["docker.service", "podman.service"];

/// The programs that serve a runtime's API.
const RUNTIME_PROGRAMS: &[&[u8]] = &[b"dockerd", b"podman"];

/// Reads unit files within one budget of [`MAX_UNIT_FILES`].
struct Units<'a> {
    dirs: &'a [PathBuf],
    files: usize,
}

impl Units<'_> {
    fn count(&mut self) -> Result<(), Incomplete> {
        self.files += 1;
        if self.files > MAX_UNIT_FILES {
            return Err(Incomplete);
        }
        Ok(())
    }

    /// The entries of one directory, none if it is not there.
    fn entries(&mut self, dir: &Path) -> Result<Vec<PathBuf>, Incomplete> {
        let list = match std::fs::read_dir(dir) {
            Ok(l) => l,
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR)) => {
                return Ok(Vec::new())
            }
            Err(_) => return Err(Incomplete),
        };
        let mut out = Vec::new();
        for entry in list {
            self.count()?;
            out.push(entry.map_err(|_| Incomplete)?.path());
        }
        Ok(out)
    }

    /// The names of every socket unit in any of the directories.
    fn socket_names(&mut self) -> Result<std::collections::BTreeSet<String>, Incomplete> {
        let mut names = std::collections::BTreeSet::new();
        for dir in self.dirs {
            for path in self.entries(dir)? {
                if let Some(name) = path.file_name().and_then(OsStr::to_str) {
                    if name.ends_with(".socket") {
                        names.insert(name.to_owned());
                    }
                }
            }
        }
        Ok(names)
    }

    /// The `key=value` settings of unit `name`: of its file in every
    /// directory that has one, and of every drop-in that applies to it
    /// (`<name>.d/`, the prefix ones of a name with dashes, `<type>.d/`).
    /// systemd uses the first file found and lets drop-ins replace values,
    /// but taking them all can only find more, never less. A masked file (a
    /// link to `/dev/null`) and a dangling link hold nothing.
    fn settings(&mut self, name: &str) -> Result<Vec<(String, String)>, Incomplete> {
        let mut files = Vec::new();
        for dir in self.dirs {
            files.push(dir.join(name));
        }
        for d in drop_in_dirs(name) {
            for dir in self.dirs {
                for path in self.entries(&dir.join(&d))? {
                    if path.extension().is_some_and(|e| e == "conf") {
                        files.push(path);
                    }
                }
            }
        }
        let mut out = Vec::new();
        for file in files {
            match std::fs::metadata(&file) {
                Ok(md) if md.is_file() => {}
                Ok(md) if md.file_type().is_char_device() => continue,
                Ok(_) => return Err(Incomplete),
                Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR)) => {
                    continue
                }
                Err(_) => return Err(Incomplete),
            }
            self.count()?;
            let data = read_capped(&file, DAEMON_JSON_MAX).map_err(|_| Incomplete)?;
            let text = std::str::from_utf8(&data).map_err(|_| Incomplete)?;
            for line in text.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with(['#', ';', '[']) {
                    continue;
                }
                // A value continued on the next line is not read here.
                if line.ends_with('\\') {
                    return Err(Incomplete);
                }
                if let Some((k, v)) = line.split_once('=') {
                    out.push((k.trim().to_owned(), v.trim().to_owned()));
                }
            }
        }
        Ok(out)
    }

    /// Whether service `name` is a runtime's: one of [`RUNTIME_SERVICES`],
    /// or one whose `ExecStart=` runs one of [`RUNTIME_PROGRAMS`].
    fn runtime_service(&mut self, name: &str) -> Result<bool, Incomplete> {
        if RUNTIME_SERVICES.contains(&name) {
            return Ok(true);
        }
        Ok(self.settings(name)?.iter().any(|(k, v)| {
            k == "ExecStart" && {
                let program = v
                    .trim_start_matches(['@', '-', ':', '+', '!', '|'])
                    .split_whitespace()
                    .next()
                    .unwrap_or("");
                let base = program.rsplit('/').next().unwrap_or("");
                RUNTIME_PROGRAMS.contains(&base.as_bytes())
            }
        }))
    }
}

/// The drop-in directories that apply to unit `name`, most specific first:
/// `a-b-c.socket.d`, then `a-b-.socket.d`, `a-.socket.d`, then `socket.d`.
fn drop_in_dirs(name: &str) -> Vec<String> {
    let mut out = vec![format!("{name}.d")];
    if let Some((stem, kind)) = name.rsplit_once('.') {
        for (i, _) in stem
            .match_indices('-')
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
        {
            out.push(format!("{}.{kind}.d", &stem[..=i]));
        }
        out.push(format!("{kind}.d"));
    }
    out
}

/// Whether a `Listen*=` value is a local socket: a path (`/…`, or `%t/` or
/// `%T/` for systemd's runtime directory) or an abstract socket (`@…`).
/// Anything else (a port, an address, `vsock:`, a netlink family) is not.
fn local_listener(value: &str) -> bool {
    value.starts_with('/')
        || value.starts_with('@')
        || value.starts_with("%t/")
        || value.starts_with("%T/")
}

/// Whether every socket unit that serves a runtime listens only locally.
/// Every `*.socket` unit in `dirs` is read with its drop-ins; it serves a
/// runtime when one of its services (each `Service=`, and the default
/// `<name>.service` and `<name>@.service`) is a runtime's. Socket units of
/// other services (an `ssh.socket` on port 22) are not judged. A daemon told
/// `fd://` must have a runtime socket unit to be found, or its listeners came
/// from somewhere this cannot see.
fn socket_units_local(dirs: &[PathBuf], uses_fd: bool) -> Result<bool, Incomplete> {
    let mut units = Units { dirs, files: 0 };
    let mut found = false;
    for name in units.socket_names()? {
        let settings = units.settings(&name)?;
        if settings.is_empty() {
            continue;
        }
        let stem = name.strip_suffix(".socket").unwrap_or(&name);
        let mut services = vec![format!("{stem}.service"), format!("{stem}@.service")];
        services.extend(
            settings
                .iter()
                .filter(|(k, _)| k == "Service")
                .map(|(_, v)| v.clone()),
        );
        let mut runtime = false;
        for service in &services {
            if units.runtime_service(service)? {
                runtime = true;
                break;
            }
        }
        if !runtime {
            continue;
        }
        found = true;
        let remote = settings
            .iter()
            .filter(|(k, v)| k.starts_with("Listen") && !v.is_empty())
            .any(|(_, v)| !local_listener(v));
        if remote {
            return Ok(false);
        }
    }
    if uses_fd && !found {
        return Err(Incomplete);
    }
    Ok(true)
}

#[cfg(test)]
mod tests;
