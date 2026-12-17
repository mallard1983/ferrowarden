//! HTTP over a unix socket, the little a container runtime's API needs
//! (#98 part 2a; #18 for the installer). `ferrowarden-exec` asks the
//! runtimes what they hold ([`super::runtime`]) and `ferrowarden-install`
//! asks what they mount; both include this file, so there is one parser.
//!
//! Fail closed: anything this module cannot finish (an errno it was not told
//! to expect, a malformed answer, a bound hit, a deadline) is [`Incomplete`],
//! never "fine". It carries nothing: the reason is not shown to anyone.
//!
//! Depends on `std` and `libc` only.
// Each binary that includes this file uses a different part of it.
#![allow(dead_code)]

use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

/// The module could not finish a check. The caller must treat the host as
/// not safe. Carries nothing: the reason is never shown to the peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Incomplete;

/// Longest line of a chunked body that holds a chunk size (and extensions).
const CHUNK_LINE_MAX: usize = 64;

/// Time left until `deadline`, or `Incomplete` when it has passed.
pub(crate) fn remaining(deadline: Instant) -> Result<Duration, Incomplete> {
    match deadline.checked_duration_since(Instant::now()) {
        Some(d) if !d.is_zero() => Ok(d),
        _ => Err(Incomplete),
    }
}

/// Sets `SO_SNDTIMEO` or `SO_RCVTIMEO`. A zero timeval means "wait forever",
/// so the value is never allowed below a millisecond.
pub(crate) fn set_timeout(fd: &OwnedFd, opt: libc::c_int, d: Duration) -> Result<(), Incomplete> {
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
pub(crate) fn connect_unix(path: &Path, timeout: Duration) -> Result<Option<OwnedFd>, Incomplete> {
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
pub(crate) fn peer_uid(fd: &OwnedFd) -> Result<u32, Incomplete> {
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

/// A parsed HTTP response.
#[derive(Debug)]
pub(crate) struct Response {
    pub status: u16,
    pub body: Vec<u8>,
}

/// One `GET` over a runtime's unix socket, HTTP/1.0, one request per
/// connection, read to EOF. `deadline` bounds connect, write and every read;
/// `cap` bounds the bytes read. A listener served by another uid than
/// `expected_peer` (the one the caller judged, or root for the installer) is
/// `Incomplete`.
pub(crate) fn http_get(
    path: &Path,
    expected_peer: u32,
    target: &str,
    deadline: Instant,
    cap: usize,
) -> Result<Response, Incomplete> {
    http(path, expected_peer, "GET", target, deadline, cap)
}

/// [`http_get`] with another method, and no body. `method` and `target` go
/// into the request as they are: the caller makes them of fixed text and
/// checked ids.
pub(crate) fn http(
    path: &Path,
    expected_peer: u32,
    method: &str,
    target: &str,
    deadline: Instant,
    cap: usize,
) -> Result<Response, Incomplete> {
    let fd = connect_unix(path, remaining(deadline)?)?.ok_or(Incomplete)?;
    if peer_uid(&fd)? != expected_peer {
        return Err(Incomplete);
    }
    let mut stream = UnixStream::from(fd);
    stream
        .set_write_timeout(Some(remaining(deadline)?))
        .map_err(|_| Incomplete)?;
    let request = format!("{method} {target} HTTP/1.0\r\nHost: docker\r\n\r\n");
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

pub(crate) fn find_crlf(data: &[u8]) -> Option<usize> {
    data.windows(2).position(|w| w == b"\r\n")
}

/// Splits a raw response into status and body. The body is cut to its
/// `Content-Length` (which must be exactly what arrived: a short body is a
/// connection that died), or un-chunked. A response with neither runs to
/// EOF, as HTTP/1.0 says.
pub(crate) fn parse_response(raw: &[u8], cap: usize) -> Result<Response, Incomplete> {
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

/// The most bytes of trailer lines read after the zero-size chunk.
const TRAILER_MAX: usize = 16 * 1024;

/// What follows the zero-size chunk of a chunked body: either exactly the
/// blank line, or trailer lines, each ending `\r\n`, and then the blank line.
/// The blank line is the end of the input: a byte after it, a trailer line
/// that is not finished, or no blank line at all is `Incomplete`.
fn end_of_chunked(mut rest: &[u8]) -> Result<(), Incomplete> {
    let mut trailers = 0usize;
    loop {
        let end = find_crlf(rest).ok_or(Incomplete)?;
        if end == 0 {
            return if rest.len() == 2 {
                Ok(())
            } else {
                Err(Incomplete)
            };
        }
        trailers += end + 2;
        if trailers > TRAILER_MAX {
            return Err(Incomplete);
        }
        rest = &rest[end + 2..];
    }
}

/// Decodes a chunked body. The final zero-size chunk and the blank line
/// after it (with any trailer lines before that line) must be there, and
/// nothing may follow: a body that stops short or runs on is `Incomplete`.
pub(crate) fn decode_chunked(data: &[u8], cap: usize) -> Result<Vec<u8>, Incomplete> {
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
            return end_of_chunked(&data[pos..]).map(|()| out);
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
