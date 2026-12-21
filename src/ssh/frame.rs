//! The framed protocol between Ferrowarden and `ferrowarden-exec`, the
//! forced-command wrapper on every SSH target (docs/design/ssh-v0.5.0.md,
//! "Getting secrets to the far side" and "Output"; the wrapper itself is #98).
//!
//! Ferrowarden opens an exec channel, writes ONE request message to the
//! channel's stdin, and reads response frames from the channel's stdout.
//!
//! This file depends on `std`, `zeroize` and `thiserror` only, and on nothing
//! else in this crate, so the wrapper binary can `#[path]`-include the very
//! same module and the two ends can never drift apart. The blocking functions
//! ([`read_request`], [`ResponseWriter`]) are for the wrapper;
//! [`ResponseDecoder`] is a push parser that async code feeds with whatever
//! bytes arrive, with no runtime dependency. The tests of both ends also have
//! `write_request`, `Request::decode` and `ResponseReader`, which are built
//! for tests only.
//!
//! # Wire format (version 1)
//!
//! All integers are big-endian. Each direction starts with a 6-byte header:
//!
//! ```text
//! magic   4 bytes   "FWXQ" for the request (Ferrowarden -> wrapper)
//!                   "FWXR" for the response (wrapper -> Ferrowarden)
//! version u16       1
//! ```
//!
//! A different magic (including a request read as a response) or any other
//! version is refused; there is no negotiation. A new version means a new
//! number.
//!
//! **Request**: the header, then `body_len: u32`, then `body_len` bytes of
//! *fields*. Nothing follows the body. A field is
//! `tag: u8, len: u32, value: len bytes`. Fields:
//!
//! | tag  | name  | times  | value |
//! |------|-------|--------|-------|
//! | 0x01 | argv  | 1 or more, in order | one argument, no NUL bytes; the first is the program and is not empty |
//! | 0x02 | cwd   | 0 or 1 | a non-empty path, no NUL bytes |
//! | 0x03 | env   | any    | `name_len: u32, name, value`: the name is non-empty with no `=` or NUL; the value has no NUL |
//! | 0x04 | stdin | 0 or 1 | the bytes for the program's stdin (empty when absent) |
//! | 0x05 | timeout_ms | exactly 1; **required** | `u64`, 8 bytes: the run's wall-clock limit in milliseconds, 1 to [`MAX_TIMEOUT_MS`] (an hour). The wrapper waits at most this long for the run user's lock, and ends the run at the limit |
//! | 0x06 | kind  | exactly 1; **required** | `u8`: 0 for a read target, 1 for a write target ([`TargetKind`]). The wrapper holds a read target's user to more (no container runtime it can reach at all) |
//! | 0x07 | protected | 0 to [`MAX_PROTECTED`] | one of the target's protected path patterns, as the target stores it: absolute, at most [`MAX_PROTECTED_LEN`] bytes, no NUL. The wrapper checks on the host that the run user cannot open any path a pattern matches |
//! | 0x08 | reads | 0 to [`MAX_READS`]; 1 or more for a read target, none for a write target | one path the run reads: absolute, 1 to [`MAX_PROTECTED_LEN`] bytes, no NUL, no empty, `.` or `..` component, and not `/` itself. For a read target the wrapper checks that its run user cannot change anything under a path, any directory above it, or the program it runs |
//! | 0x09 | prepare | 0 to [`MAX_PREPARE`], in order | a command to run before the main command, in the same run: `flags: u8` (bit 0 is `may_connect`, the only bit defined; any other is refused), `count: u32`, then `count` times (`len: u32`, bytes). `count` is 1 or more and at most the request's argv limit; the first argument is not empty and none holds a NUL |
//! | 0x0a | bind_file | 0 or 1 | `path_len: u32`, the path (checked like a `reads` path), then 48 bytes: the SHA-384 of the file Ferrowarden's approval covered. The wrapper copies the file into the run's private directory, hashing it as it copies, refuses the run if the hash differs, and gives the main command the copy's path in place of the path. Not together with `makes_bind_file` |
//! | 0x0b | makes_bind_file | 0 or 1 | a path (checked like a `reads` path) the main command writes. The wrapper has the command write to a path in the private directory instead and, when it exits with code 0, hashes the file while copying it to the path, and returns the hash as the end frame's `bind_file_sha384` |
//! | 0x0c | git_key | 0 or 1 | an OpenSSH private key as text, 1 to [`MAX_GIT_KEY`] bytes, no NUL. A secret. The wrapper loads it into a private `ssh-agent` for the main command only |
//! | 0x0d | install | 0 or 1 | `ticket_len: u32`, the ticket (1 to [`MAX_INSTALL_TICKET`] bytes), then the file content, which is the rest of the value (1 to [`MAX_INSTALL_CONTENT`] bytes). The content is a secret. A request with `install` writes a file instead of running a program: it has no argv, cwd, env, stdin, prepare, reads, bind_file, makes_bind_file or git_key, and its kind is write. The wrapper hands the ticket and the content to the host's installer, which checks the ticket |
//! | 0x0e | compose | 0 or 1 | one call of the host's `ferrowarden-compose`: `action_len: u32`, the action (one of [`COMPOSE_ACTIONS`]), `project_len: u32`, the project's name (1 to [`MAX_COMPOSE_PROJECT`] lower-case letters, digits and `-`, not at either end; none for `recheck`), `ticket_len: u32`, the ticket (1 to [`MAX_COMPOSE_TICKET`] bytes), then the list of protected paths the ticket names, which is the rest of the value (1 to [`MAX_COMPOSE_LIST`] bytes). `status` has them too (its ticket changes nothing and nobody approves it). A request with `compose` carries nothing else that an `install` request may not, and its kind is write, except that `status` may have either. The wrapper hands all of it to the helper, which checks the ticket, and returns the helper's answer as stdout with exit code 0 (`ok`) or 1 (`refused`) |
//! | 0x0f | root_read | 0 or 1 | one call of the host's `ferrowarden-read`, the root helper that runs the reads root has named: `ticket_len: u32`, the ticket (1 to [`MAX_READ_TICKET`] bytes), then the list of protected paths the ticket names, which is the rest of the value (1 to [`MAX_READ_LIST`] bytes). The ticket says which read and which choices. A request with `root_read` carries nothing else that an `install` request may not, and its kind is either. The wrapper hands both to the helper, which checks the ticket, and relays the output of the command the helper runs |
//!
//! **Response**: the header, then frames until exactly one *final* frame.
//! A frame is `type: u8, len: u32, payload: len bytes`:
//!
//! | type | name   | payload |
//! |------|--------|---------|
//! | 0x01 | stdout | 1 to [`MAX_CHUNK`] bytes of output |
//! | 0x02 | stderr | the same, for stderr |
//! | 0x03 | end    | *fields*; FINAL. The run happened |
//! | 0x04 | refused| *fields*; FINAL. The wrapper ran nothing |
//!
//! End fields: `0x01 exit` (`kind: u8` where 0 is an exit code and 1 a signal
//! number, then `value: u8`; a signal is never 0), `0x02 timed_out` (u8, 0 or
//! 1), `0x03 ended_cleanly` (u8, 0 or 1), and `0x04 bind_file_sha384` (48
//! bytes, only when the request asked for a bind file), `0x05
//! definition_sha384` (48 bytes, only for a `root_read`: the hash the helper
//! gave of the definition it ran), and the optional
//! `0x85 failed_prepare` (`u8`: the index of the `prepare` command that
//! failed; the main command did not run). The first three are required. Refused fields: `0x01 reason` (UTF-8, 1 to 1024 bytes) and
//! `0x02 message` (UTF-8, at most 4096 bytes); both are required.
//!
//! Nothing may follow a final frame; the stream must end (EOF) there.
//!
//! # How the protocol grows
//!
//! Every tag and frame type carries its own answer to "what if the reader does
//! not know this?": **the top bit (0x80) set means optional**. A reader skips
//! an unknown optional field or frame (its length still has to be valid) and
//! refuses an unknown required one. So a new thing the wrapper must honour (a
//! ticket for helpers, a bind-file path and its expected SHA-384, a git key)
//! gets a required tag, and an older wrapper refuses the whole request rather
//! than run it without the check. Something that is only advice gets an
//! optional tag. Tag 0x10 in a request is reserved for such a later field;
//! until it is defined here it is an unknown required tag and is refused. Anything that changes what a known tag means needs a new version.
//!
//! # Limits
//!
//! Every length is checked against its limit before a byte of payload is read
//! or allocated, so a hostile peer cannot make either side reserve memory by
//! declaring a huge length. Stdout and stderr together are counted against a
//! ceiling the caller sets ([`DEFAULT_OUTPUT_CEILING`], the design's 16 MiB);
//! passing it ends decoding with [`FrameError::OutputOverCeiling`], so the
//! caller withholds the output whole instead of cutting it somewhere a secret
//! could straddle.

// Each end of the protocol uses half of this file: Ferrowarden writes
// requests and decodes responses, the wrapper (#98) reads requests and writes
// responses. Whichever half a binary does not use is dead code in that
// binary, so the lint is off for the file rather than for each item.
#![allow(dead_code)]

#[cfg(test)]
use std::collections::VecDeque;
use std::fmt;
use std::io::{self, Read, Write};

use zeroize::Zeroizing;

/// First four bytes of a request.
pub const REQUEST_MAGIC: [u8; 4] = *b"FWXQ";
/// First four bytes of a response.
pub const RESPONSE_MAGIC: [u8; 4] = *b"FWXR";
/// The only protocol version this code speaks.
pub const VERSION: u16 = 1;
/// Magic plus version.
pub const HEADER_LEN: usize = 6;

/// Largest stdout or stderr frame payload.
pub const MAX_CHUNK: usize = 1024 * 1024;
/// Largest request body unless the caller sets another.
pub const DEFAULT_MAX_REQUEST: usize = 8 * 1024 * 1024;
/// Most argv elements.
pub const DEFAULT_MAX_ARGV: usize = 1024;
/// Most environment entries.
pub const DEFAULT_MAX_ENV: usize = 1024;
/// Longest run a request may ask for, in milliseconds: an hour (the same
/// bound as `ssh::exec::MAX_TIMEOUT_SECS`).
pub const MAX_TIMEOUT_MS: u64 = 3_600_000;
/// Stdout plus stderr a run may produce: the design's hard ceiling.
pub const DEFAULT_OUTPUT_CEILING: u64 = 16 * 1024 * 1024;
/// Most protected path patterns in a request.
pub const MAX_PROTECTED: usize = 1024;
/// Longest protected path pattern, in bytes: the longest path Linux takes
/// (`PATH_MAX`), as for the patterns a target stores.
pub const MAX_PROTECTED_LEN: usize = 4096;
/// Most paths a request may list under `reads`. A rule lists the files and
/// directories one run reads; the wrapper checks each, so the count is bounded.
pub const MAX_READS: usize = 256;
/// Most `prepare` commands in a request: a few setup steps (a `terraform
/// init`), not a script. Each costs a run and a sweep.
pub const MAX_PREPARE: usize = 8;
/// Longest `reason` of a refusal.
pub const MAX_REASON: usize = 1024;
/// Longest `message` of a refusal.
pub const MAX_MESSAGE: usize = 4096;
/// Largest payload of an end frame (it holds a few small fields).
const MAX_END_PAYLOAD: usize = 256;
/// Largest payload of a refusal frame.
const MAX_REFUSED_PAYLOAD: usize = MAX_REASON + MAX_MESSAGE + 16;
/// Length of a SHA-384 digest.
pub const SHA384_LEN: usize = 48;
/// Longest git key (an OpenSSH private key as text), in bytes.
pub const MAX_GIT_KEY: usize = 16 * 1024;
/// Longest install ticket, in bytes. The installer takes the same limit.
pub const MAX_INSTALL_TICKET: usize = 16 * 1024;
/// Largest file an install request may carry, in bytes.
pub const MAX_INSTALL_CONTENT: usize = 1024 * 1024;
/// Longest compose ticket, in bytes. The helper takes the same limit.
pub const MAX_COMPOSE_TICKET: usize = 16 * 1024;
/// Longest list of protected paths a compose call carries, in bytes. The
/// helper takes the same limit.
pub const MAX_COMPOSE_LIST: usize = 4 * 1024 * 1024;
/// Longest answer of the helper the wrapper relays, in bytes: as much as a
/// list may be. A recheck names what it removed of every project of the
/// host, and their number has no limit of its own.
pub const MAX_COMPOSE_ANSWER: usize = 4 * 1024 * 1024;
/// Longest read ticket, in bytes. The helper takes the same limit.
pub const MAX_READ_TICKET: usize = 16 * 1024;
/// Longest list of protected paths a root read carries, in bytes. The helper
/// takes the same limit.
pub const MAX_READ_LIST: usize = 4 * 1024 * 1024;
/// Longest name of a compose project, in bytes.
pub const MAX_COMPOSE_PROJECT: usize = 63;
/// The calls of `ferrowarden-compose`.
pub const COMPOSE_ACTIONS: [&str; 8] = [
    "up",
    "down",
    "pull",
    "start",
    "stop",
    "restart",
    COMPOSE_STATUS,
    COMPOSE_RECHECK,
];
/// The call that changes nothing: its ticket needs no approval and is not
/// spent.
pub const COMPOSE_STATUS: &str = "status";
/// The call that names no project.
pub const COMPOSE_RECHECK: &str = "recheck";

/// Field tags: request fields, then end fields, then refusal fields. The
/// numbering restarts for each message kind.
mod tag {
    pub const ARGV: u8 = 0x01;
    pub const CWD: u8 = 0x02;
    pub const ENV: u8 = 0x03;
    pub const STDIN: u8 = 0x04;
    pub const TIMEOUT_MS: u8 = 0x05;
    pub const KIND: u8 = 0x06;
    pub const PROTECTED: u8 = 0x07;
    pub const READS: u8 = 0x08;
    pub const PREPARE: u8 = 0x09;
    pub const BIND_FILE: u8 = 0x0a;
    pub const MAKES_BIND_FILE: u8 = 0x0b;
    pub const GIT_KEY: u8 = 0x0c;
    pub const INSTALL: u8 = 0x0d;
    pub const COMPOSE: u8 = 0x0e;
    pub const ROOT_READ: u8 = 0x0f;
    pub const EXIT: u8 = 0x01;
    pub const TIMED_OUT: u8 = 0x02;
    pub const ENDED_CLEANLY: u8 = 0x03;
    pub const BIND_SHA384: u8 = 0x04;
    pub const DEFINITION_SHA384: u8 = 0x05;
    /// Optional (top bit set): an old reader skips it.
    pub const FAILED_PREPARE: u8 = 0x85;
    pub const REASON: u8 = 0x01;
    pub const MESSAGE: u8 = 0x02;
}

/// Response frame types.
mod ftype {
    pub const STDOUT: u8 = 0x01;
    pub const STDERR: u8 = 0x02;
    pub const END: u8 = 0x03;
    pub const REFUSED: u8 = 0x04;
}

/// A tag or frame type with the top bit set may be skipped when unknown.
fn is_optional(tag: u8) -> bool {
    tag & 0x80 != 0
}

/// Why a message was refused or could not be read or written. A message never
/// holds a secret: only lengths, tags and field names.
#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    // The bytes found are not shown: in a response they are whatever the
    // target wrote, and an error must hold no output of a remote command.
    #[error("bad magic: this is not a Ferrowarden exec message")]
    BadMagic,
    #[error("unsupported protocol version {found}; this build speaks {VERSION}")]
    UnsupportedVersion { found: u16 },
    #[error("the stream ended early: {what} is missing {missing} more bytes")]
    Truncated { what: &'static str, missing: usize },
    #[error("{what} is {len} bytes, over the limit of {max}")]
    TooLarge {
        what: &'static str,
        len: u64,
        max: u64,
    },
    #[error("unknown required request field tag {tag:#04x}")]
    UnknownRequiredTag { tag: u8 },
    #[error("unknown required frame type {kind:#04x}")]
    UnknownFrameType { kind: u8 },
    #[error("field {tag:#04x} appears more than once")]
    DuplicateField { tag: u8 },
    #[error("required {what} is missing")]
    MissingField { what: &'static str },
    #[error("a request needs at least one argv element, the program")]
    EmptyArgv,
    #[error("too many {what}: {count}, at most {max}")]
    TooMany {
        what: &'static str,
        count: usize,
        max: usize,
    },
    #[error("{what} holds a NUL byte, which a program cannot receive")]
    Nul { what: &'static str },
    #[error("environment entry {index} has a name that is empty or holds '=' or NUL")]
    BadEnvName { index: usize },
    #[error("malformed {what}")]
    Malformed { what: &'static str },
    #[error("the timeout of {ms} ms is outside 1 to {MAX_TIMEOUT_MS}")]
    BadTimeout { ms: u64 },
    #[error("{what} is not valid UTF-8")]
    NotUtf8 { what: &'static str },
    #[error("an empty output frame")]
    EmptyOutputFrame,
    #[error("data after the final frame")]
    DataAfterFinal,
    #[error("the stream ended without a final frame")]
    MissingFinal,
    #[error("a frame was sent after the final frame")]
    SecondFinal,
    #[error("stdout and stderr passed the ceiling of {ceiling} bytes")]
    OutputOverCeiling { ceiling: u64 },
    #[error("the decoder already failed; its stream cannot be used")]
    DecoderFailed,
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

impl FrameError {
    /// True when the run produced more output than the ceiling allows, which
    /// the caller reports as withheld output, not as a broken protocol.
    pub fn is_over_ceiling(&self) -> bool {
        matches!(self, FrameError::OutputOverCeiling { .. })
    }
}

// ----------------------------------------------------------------------
// Small readers and writers shared by both directions
// ----------------------------------------------------------------------

fn put_u32(out: &mut Vec<u8>, n: usize) -> Result<(), FrameError> {
    let n32 = u32::try_from(n).map_err(|_| FrameError::TooLarge {
        what: "a length",
        len: n as u64,
        max: u64::from(u32::MAX),
    })?;
    out.extend_from_slice(&n32.to_be_bytes());
    Ok(())
}

/// The tag and the length of a field whose value the caller writes itself.
fn put_u8_tag_and_len(out: &mut Vec<u8>, tag: u8, len: usize) -> Result<(), FrameError> {
    out.push(tag);
    put_u32(out, len)
}

/// The length of a `prepare` field's value: flags, count, and each argument
/// with its own length.
fn prepare_value_len(prep: &Prepare) -> Result<usize, FrameError> {
    let too_big = || FrameError::TooLarge {
        what: "a prepare command",
        len: u64::MAX,
        max: u64::from(u32::MAX),
    };
    let mut total = 5usize;
    for a in &prep.argv {
        total = total
            .checked_add(4)
            .and_then(|t| t.checked_add(a.len()))
            .ok_or_else(too_big)?;
    }
    Ok(total)
}

/// Parses the value of a `prepare` field. Every length is checked against the
/// bytes left before anything is allocated.
fn bind_file_value_len(b: &BindFile) -> usize {
    4 + b.path.len() + SHA384_LEN
}

fn parse_prepare(value: &[u8], max_argv: usize) -> Result<Prepare, FrameError> {
    let bad = || FrameError::Malformed {
        what: "prepare command",
    };
    if value.len() < 5 {
        return Err(bad());
    }
    let flags = value[0];
    if flags & !PREPARE_MAY_CONNECT != 0 {
        return Err(FrameError::Malformed {
            what: "prepare command: an unknown flag",
        });
    }
    let count = u32::from_be_bytes([value[1], value[2], value[3], value[4]]) as usize;
    if count == 0 {
        return Err(FrameError::EmptyArgv);
    }
    if count > max_argv {
        return Err(FrameError::TooMany {
            what: "prepare argv elements",
            count,
            max: max_argv,
        });
    }
    let mut rest = &value[5..];
    // Each argument takes at least its 4-byte length, so a count the bytes
    // cannot hold is refused before the vector is made.
    if count > rest.len() / 4 {
        return Err(bad());
    }
    let mut argv = Vec::with_capacity(count);
    for _ in 0..count {
        if rest.len() < 4 {
            return Err(bad());
        }
        let len = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
        let body = &rest[4..];
        if len > body.len() {
            return Err(bad());
        }
        let (arg, tail) = body.split_at(len);
        argv.push(arg.to_vec());
        rest = tail;
    }
    if !rest.is_empty() {
        return Err(bad());
    }
    Ok(Prepare {
        argv,
        may_connect: flags & PREPARE_MAY_CONNECT != 0,
    })
}

fn put_field(out: &mut Vec<u8>, tag: u8, value: &[u8]) -> Result<(), FrameError> {
    out.push(tag);
    put_u32(out, value.len())?;
    out.extend_from_slice(value);
    Ok(())
}

/// Reads exactly `buf.len()` bytes, or says how many were missing at EOF.
fn read_full<R: Read>(r: &mut R, buf: &mut [u8], what: &'static str) -> Result<(), FrameError> {
    let mut got = 0;
    while got < buf.len() {
        match r.read(&mut buf[got..]) {
            Ok(0) => {
                return Err(FrameError::Truncated {
                    what,
                    missing: buf.len() - got,
                });
            }
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

fn check_header(bytes: &[u8], magic: [u8; 4]) -> Result<(), FrameError> {
    if bytes[..4] != magic {
        return Err(FrameError::BadMagic);
    }
    let version = u16::from_be_bytes([bytes[4], bytes[5]]);
    if version != VERSION {
        return Err(FrameError::UnsupportedVersion { found: version });
    }
    Ok(())
}

fn header(magic: [u8; 4]) -> [u8; HEADER_LEN] {
    let v = VERSION.to_be_bytes();
    [magic[0], magic[1], magic[2], magic[3], v[0], v[1]]
}

/// Walks `tag, len, value` fields in a body whose total length is already
/// known and bounded. A field that runs past the body is malformed.
struct Fields<'a> {
    rest: &'a [u8],
    what: &'static str,
}

impl<'a> Fields<'a> {
    fn next_field(&mut self) -> Result<Option<(u8, &'a [u8])>, FrameError> {
        if self.rest.is_empty() {
            return Ok(None);
        }
        if self.rest.len() < 5 {
            return Err(FrameError::Malformed { what: self.what });
        }
        let tag = self.rest[0];
        let len =
            u32::from_be_bytes([self.rest[1], self.rest[2], self.rest[3], self.rest[4]]) as usize;
        let body = &self.rest[5..];
        if len > body.len() {
            return Err(FrameError::Malformed { what: self.what });
        }
        let (value, rest) = body.split_at(len);
        self.rest = rest;
        Ok(Some((tag, value)))
    }
}

// ----------------------------------------------------------------------
// Request
// ----------------------------------------------------------------------

/// What the receiver of a request will accept. The defaults suit both ends;
/// the wrapper may choose tighter ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestLimits {
    pub max_body: usize,
    pub max_argv: usize,
    pub max_env: usize,
}

impl Default for RequestLimits {
    fn default() -> Self {
        Self {
            max_body: DEFAULT_MAX_REQUEST,
            max_argv: DEFAULT_MAX_ARGV,
            max_env: DEFAULT_MAX_ENV,
        }
    }
}

/// One environment variable. The value may be a secret, so it is wiped when
/// dropped and never printed.
#[derive(Clone, PartialEq, Eq)]
pub struct EnvVar {
    pub name: Vec<u8>,
    pub value: Zeroizing<Vec<u8>>,
}

impl EnvVar {
    pub fn new(name: impl Into<Vec<u8>>, value: impl Into<Vec<u8>>) -> Self {
        Self {
            name: name.into(),
            value: Zeroizing::new(value.into()),
        }
    }
}

impl fmt::Debug for EnvVar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}=<{} bytes redacted>",
            String::from_utf8_lossy(&self.name),
            self.value.len()
        )
    }
}

/// Which side of the read/write split a target is on (docs/design/ssh-v0.5.0.md,
/// "Targets"): the class of its SSH key item. A read target's user is held to
/// more on the host than a write target's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetKind {
    Read,
    Write,
}

impl TargetKind {
    fn to_byte(self) -> u8 {
        match self {
            TargetKind::Read => 0,
            TargetKind::Write => 1,
        }
    }

    fn from_byte(b: u8) -> Option<Self> {
        match b {
            0 => Some(TargetKind::Read),
            1 => Some(TargetKind::Write),
            _ => None,
        }
    }
}

/// A command to run before the main one, in the same run, with the same
/// environment, working directory and confinement and no stdin.
#[derive(Clone, PartialEq, Eq)]
pub struct Prepare {
    /// The program and its arguments; never holds a secret, as for the main argv.
    pub argv: Vec<Vec<u8>>,
    /// True when this command may open outgoing TCP connections. Every other
    /// command of a read target runs without them.
    pub may_connect: bool,
}

impl fmt::Debug for Prepare {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let argv: Vec<_> = self
            .argv
            .iter()
            .map(|a| String::from_utf8_lossy(a))
            .collect();
        f.debug_struct("Prepare")
            .field("argv", &argv)
            .field("may_connect", &self.may_connect)
            .finish()
    }
}

/// A file whose content Ferrowarden's approval covered: the path the main
/// command is given and the SHA-384 the wrapper must find in it.
#[derive(Clone, PartialEq, Eq)]
pub struct BindFile {
    pub path: Vec<u8>,
    pub sha384: [u8; SHA384_LEN],
}

impl fmt::Debug for BindFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hex: String = self.sha384.iter().map(|b| format!("{b:02x}")).collect();
        f.debug_struct("BindFile")
            .field("path", &String::from_utf8_lossy(&self.path))
            .field("sha384", &hex)
            .finish()
    }
}

/// Parses the value of a `bind_file` field: a length, the path, the hash.
fn parse_bind_file(value: &[u8]) -> Result<BindFile, FrameError> {
    let bad = || FrameError::Malformed { what: "bind_file" };
    if value.len() < 4 {
        return Err(bad());
    }
    let path_len = u32::from_be_bytes([value[0], value[1], value[2], value[3]]) as usize;
    let rest = &value[4..];
    if path_len.checked_add(SHA384_LEN) != Some(rest.len()) {
        return Err(bad());
    }
    let (path, hash) = rest.split_at(path_len);
    let sha384: [u8; SHA384_LEN] = hash.try_into().map_err(|_| bad())?;
    Ok(BindFile {
        path: path.to_vec(),
        sha384,
    })
}

/// A file to install on the host: the signed ticket that authorises it and
/// the content it covers. The wrapper runs nothing of the run user's for it;
/// it hands both to the host's installer.
#[derive(Clone, PartialEq, Eq)]
pub struct Install {
    /// The ticket, as the installer reads it. Not a secret, but not shown.
    pub ticket: Vec<u8>,
    /// The file's content. A secret.
    pub content: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for Install {
    /// Only lengths: the content may be a secret.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Install")
            .field("ticket_len", &self.ticket.len())
            .field("content_len", &self.content.len())
            .finish()
    }
}

fn install_value_len(i: &Install) -> usize {
    4 + i.ticket.len() + i.content.len()
}

/// Parses the value of an `install` field. The lengths are checked before
/// anything is copied.
fn parse_install(value: &[u8]) -> Result<Install, FrameError> {
    let bad = || FrameError::Malformed { what: "install" };
    if value.len() < 4 {
        return Err(bad());
    }
    let ticket_len = u32::from_be_bytes([value[0], value[1], value[2], value[3]]) as usize;
    let rest = &value[4..];
    if ticket_len > MAX_INSTALL_TICKET {
        return Err(FrameError::TooLarge {
            what: "the install ticket",
            len: ticket_len as u64,
            max: MAX_INSTALL_TICKET as u64,
        });
    }
    if ticket_len > rest.len() {
        return Err(bad());
    }
    let (ticket, content) = rest.split_at(ticket_len);
    if content.len() > MAX_INSTALL_CONTENT {
        return Err(FrameError::TooLarge {
            what: "the install content",
            len: content.len() as u64,
            max: MAX_INSTALL_CONTENT as u64,
        });
    }
    Ok(Install {
        ticket: ticket.to_vec(),
        content: Zeroizing::new(content.to_vec()),
    })
}

/// One call of the host's `ferrowarden-compose`, the root helper that runs
/// registered Compose projects. The wrapper runs nothing of the run user's
/// for it; it hands all of it to the helper.
#[derive(Clone, PartialEq, Eq)]
pub struct Compose {
    /// One of [`COMPOSE_ACTIONS`].
    pub action: String,
    /// The project: `None` for a recheck and for nothing else.
    pub project: Option<String>,
    /// The ticket, as the helper reads it. Not a secret, but not shown.
    pub ticket: Vec<u8>,
    /// The protected paths the ticket names. Policy.
    pub list: Vec<u8>,
}

impl fmt::Debug for Compose {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Compose")
            .field("action", &self.action)
            .field("project", &self.project)
            .field("ticket_len", &self.ticket.len())
            .field("list_len", &self.list.len())
            .finish()
    }
}

impl Compose {
    fn value_len(&self) -> usize {
        12 + self.action.len()
            + self.project.as_ref().map_or(0, String::len)
            + self.ticket.len()
            + self.list.len()
    }

    /// Parses the value of a `compose` field. [`Self::validate`] judges what
    /// it says; here only the lengths are, before anything is copied.
    fn parse(value: &[u8]) -> Result<Compose, FrameError> {
        fn part<'a>(rest: &mut &'a [u8], max: usize) -> Result<&'a [u8], FrameError> {
            let bad = FrameError::Malformed { what: "compose" };
            let Some((len, after)) = rest.split_first_chunk::<4>() else {
                return Err(bad);
            };
            let len = u32::from_be_bytes(*len) as usize;
            if len > max || len > after.len() {
                return Err(bad);
            }
            let (part, after) = after.split_at(len);
            *rest = after;
            Ok(part)
        }
        let text = |bytes: &[u8]| {
            std::str::from_utf8(bytes)
                .map(str::to_owned)
                .map_err(|_| FrameError::NotUtf8 { what: "compose" })
        };
        let mut rest = value;
        let action = text(part(&mut rest, MAX_COMPOSE_PROJECT)?)?;
        let project = text(part(&mut rest, MAX_COMPOSE_PROJECT)?)?;
        let ticket = part(&mut rest, MAX_COMPOSE_TICKET)?;
        if rest.len() > MAX_COMPOSE_LIST {
            return Err(FrameError::TooLarge {
                what: "the compose list",
                len: rest.len() as u64,
                max: MAX_COMPOSE_LIST as u64,
            });
        }
        Ok(Compose {
            action,
            project: (!project.is_empty()).then_some(project),
            ticket: ticket.to_vec(),
            list: rest.to_vec(),
        })
    }

    /// The call itself: a known action, a project exactly when the action has
    /// one, spelled as a project's name is, and a ticket with its list. The
    /// name becomes an argument of a command that root runs, so nothing but a
    /// name passes. Only `status` may be sent for a read target.
    fn validate(&self, kind: TargetKind) -> Result<(), FrameError> {
        let bad = |what| Err(FrameError::Malformed { what });
        if !COMPOSE_ACTIONS.contains(&self.action.as_str()) {
            return bad("compose: an unknown action");
        }
        match &self.project {
            None if self.action != COMPOSE_RECHECK => {
                return bad("compose: no project");
            }
            Some(_) if self.action == COMPOSE_RECHECK => {
                return bad("compose: a recheck with a project");
            }
            Some(name) if !valid_compose_project(name) => {
                return bad("compose: not the name of a project");
            }
            _ => {}
        }
        if self.action != COMPOSE_STATUS && kind != TargetKind::Write {
            return bad("compose: a change for a read target");
        }
        if self.ticket.is_empty() || self.ticket.len() > MAX_COMPOSE_TICKET {
            return bad("compose: the ticket is empty, or longer than the limit");
        }
        if self.list.is_empty() || self.list.len() > MAX_COMPOSE_LIST {
            return bad("compose: the list is empty, or longer than the limit");
        }
        Ok(())
    }
}

/// One call of the host's `ferrowarden-read`, the root helper that runs the
/// reads root has named on the host. The wrapper runs nothing of the run
/// user's for it; it hands both parts to the helper.
#[derive(Clone, PartialEq, Eq)]
pub struct RootRead {
    /// The ticket, as the helper reads it: it names the read and its choices.
    /// Not a secret, but not shown.
    pub ticket: Vec<u8>,
    /// The protected paths the ticket names. Policy.
    pub list: Vec<u8>,
}

impl fmt::Debug for RootRead {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RootRead")
            .field("ticket_len", &self.ticket.len())
            .field("list_len", &self.list.len())
            .finish()
    }
}

impl RootRead {
    fn value_len(&self) -> usize {
        4 + self.ticket.len() + self.list.len()
    }

    /// Parses the value of a `root_read` field. The lengths are judged before
    /// anything is copied.
    fn parse(value: &[u8]) -> Result<RootRead, FrameError> {
        let bad = FrameError::Malformed { what: "root_read" };
        let Some((len, rest)) = value.split_first_chunk::<4>() else {
            return Err(bad);
        };
        let len = u32::from_be_bytes(*len) as usize;
        if len > MAX_READ_TICKET || len > rest.len() {
            return Err(bad);
        }
        let (ticket, list) = rest.split_at(len);
        if list.len() > MAX_READ_LIST {
            return Err(FrameError::TooLarge {
                what: "the root_read list",
                len: list.len() as u64,
                max: MAX_READ_LIST as u64,
            });
        }
        Ok(RootRead {
            ticket: ticket.to_vec(),
            list: list.to_vec(),
        })
    }

    fn validate(&self) -> Result<(), FrameError> {
        let bad = |what| Err(FrameError::Malformed { what });
        if self.ticket.is_empty() || self.ticket.len() > MAX_READ_TICKET {
            return bad("root_read: the ticket is empty, or longer than the limit");
        }
        if self.list.is_empty() || self.list.len() > MAX_READ_LIST {
            return bad("root_read: the list is empty, or longer than the limit");
        }
        Ok(())
    }
}

/// Whether `name` is spelled as the name of a compose project is: the same
/// rule as `compose_ticket::valid_project` (this file includes no other, and
/// a test keeps the two together).
pub fn valid_compose_project(name: &str) -> bool {
    let b = name.as_bytes();
    let plain = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    b.len() <= MAX_COMPOSE_PROJECT
        && b.first().is_some_and(plain)
        && b.last().is_some_and(plain)
        && b.iter().all(|c| plain(c) || *c == b'-')
}

/// Bit 0 of a `prepare` field's flags.
const PREPARE_MAY_CONNECT: u8 = 0x01;

/// The one message Ferrowarden sends: what to run and what to give it.
#[derive(Clone, PartialEq, Eq)]
pub struct Request {
    /// The program and its arguments; never holds a secret (the design keeps
    /// them out of argv because `ps` and audit logs show it).
    pub argv: Vec<Vec<u8>>,
    pub cwd: Option<Vec<u8>>,
    pub env: Vec<EnvVar>,
    pub stdin: Zeroizing<Vec<u8>>,
    /// The run's wall-clock limit in milliseconds, 1 to [`MAX_TIMEOUT_MS`].
    /// The wrapper takes it as the longest it waits for the run user's lock
    /// and as the longest the program runs.
    pub timeout_ms: u64,
    /// The target's side of the read/write split.
    pub kind: TargetKind,
    /// The target's protected path patterns, as it stores them. Policy, not
    /// secrets: they are recorded in the target's change events.
    pub protected: Vec<Vec<u8>>,
    /// The paths a read target's run reads, in order: 1 or more for a read
    /// target, none for a write target. Policy, not secrets.
    pub reads: Vec<Vec<u8>>,
    /// Commands to run, in order, before the main one.
    pub prepare: Vec<Prepare>,
    /// A file the approval covered, which the wrapper checks and hands the
    /// main command a copy of. Not together with `makes_bind_file`.
    pub bind_file: Option<BindFile>,
    /// A path the main command writes; the wrapper hashes it on success.
    pub makes_bind_file: Option<Vec<u8>>,
    /// An OpenSSH private key for the main command's `ssh-agent`. A secret.
    pub git_key: Option<Zeroizing<Vec<u8>>>,
    /// A file to install, instead of a program to run: with this set the
    /// request has no argv, cwd, env, stdin, prepare, reads, bind file or git
    /// key, and its kind is write.
    pub install: Option<Install>,
    /// A call of the host's `ferrowarden-compose`, instead of a program to
    /// run: as for `install`, nothing else goes with it.
    pub compose: Option<Compose>,
    /// A call of the host's `ferrowarden-read`, instead of a program to run:
    /// as for `install`, nothing else goes with it.
    pub root_read: Option<RootRead>,
}

impl fmt::Debug for Request {
    /// Env values, stdin and the git key may be secrets: only their lengths
    /// are shown.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let argv: Vec<_> = self
            .argv
            .iter()
            .map(|a| String::from_utf8_lossy(a))
            .collect();
        f.debug_struct("Request")
            .field("argv", &argv)
            .field(
                "cwd",
                &self.cwd.as_ref().map(|c| String::from_utf8_lossy(c)),
            )
            .field("env", &self.env)
            .field("stdin_len", &self.stdin.len())
            .field("timeout_ms", &self.timeout_ms)
            .field("kind", &self.kind)
            .field("protected_len", &self.protected.len())
            .field("reads_len", &self.reads.len())
            .field("prepare_len", &self.prepare.len())
            .field("prepare", &self.prepare)
            .field("bind_file", &self.bind_file)
            .field(
                "makes_bind_file",
                &self
                    .makes_bind_file
                    .as_ref()
                    .map(|p| String::from_utf8_lossy(p)),
            )
            .field("git_key_len", &self.git_key.as_ref().map(|k| k.len()))
            .field("install", &self.install)
            .field("compose", &self.compose)
            .field("root_read", &self.root_read)
            .finish()
    }
}

/// The checks on the argv of one command that hold for the main command and
/// for a `prepare` command alike, apart from the count limit.
fn validate_argv_content(argv: &[Vec<u8>]) -> Result<(), FrameError> {
    if argv.is_empty() {
        return Err(FrameError::EmptyArgv);
    }
    if argv[0].is_empty() {
        return Err(FrameError::Malformed {
            what: "argv[0], the program, is empty",
        });
    }
    if argv.iter().any(|a| a.contains(&0)) {
        return Err(FrameError::Nul {
            what: "an argv element",
        });
    }
    Ok(())
}

/// One path of `reads`: absolute, no NUL, no empty, `.` or `..` component (so
/// no trailing slash either), not `/` itself, and within the longest path.
pub fn validate_read_path(p: &[u8]) -> Result<(), FrameError> {
    if p.contains(&0) {
        return Err(FrameError::Nul {
            what: "a reads path",
        });
    }
    if p.first() != Some(&b'/') || p.len() > MAX_PROTECTED_LEN {
        return Err(FrameError::Malformed {
            what: "reads path: not absolute, or longer than a path",
        });
    }
    if p.len() == 1 {
        return Err(FrameError::Malformed {
            what: "reads path: the root",
        });
    }
    if p[1..]
        .split(|b| *b == b'/')
        .any(|c| c.is_empty() || c == b"." || c == b"..")
    {
        return Err(FrameError::Malformed {
            what: "reads path: an empty, . or .. component",
        });
    }
    Ok(())
}

fn validate_env_name(name: &[u8], index: usize) -> Result<(), FrameError> {
    if name.is_empty() || name.contains(&b'=') || name.contains(&0) {
        return Err(FrameError::BadEnvName { index });
    }
    Ok(())
}

impl Request {
    /// Checks everything the wire format requires. Encoding and decoding both
    /// run it, so a request that exists in memory and passes is one the other
    /// end accepts (limits aside).
    pub fn validate(&self, limits: &RequestLimits) -> Result<(), FrameError> {
        let calls = [
            self.install.is_some(),
            self.compose.is_some(),
            self.root_read.is_some(),
        ];
        if calls.iter().filter(|there| **there).count() > 1 {
            return Err(FrameError::Malformed {
                what: "a request with more than one of install, compose and root_read",
            });
        }
        if let Some(install) = &self.install {
            self.validate_install(install)?;
        } else if let Some(compose) = &self.compose {
            self.runs_no_program()?;
            compose.validate(self.kind)?;
        } else if let Some(read) = &self.root_read {
            self.runs_no_program()?;
            read.validate()?;
        } else if self.argv.is_empty() {
            return Err(FrameError::EmptyArgv);
        }
        if self.argv.len() > limits.max_argv {
            return Err(FrameError::TooMany {
                what: "argv elements",
                count: self.argv.len(),
                max: limits.max_argv,
            });
        }
        // A call of a root helper has no program (seen to above).
        if !calls.contains(&true) {
            validate_argv_content(&self.argv)?;
        }
        if let Some(cwd) = &self.cwd {
            if cwd.is_empty() {
                return Err(FrameError::Malformed {
                    what: "cwd is empty",
                });
            }
            if cwd.contains(&0) {
                return Err(FrameError::Nul { what: "cwd" });
            }
        }
        if self.env.len() > limits.max_env {
            return Err(FrameError::TooMany {
                what: "environment entries",
                count: self.env.len(),
                max: limits.max_env,
            });
        }
        for (i, var) in self.env.iter().enumerate() {
            validate_env_name(&var.name, i)?;
            if var.value.contains(&0) {
                return Err(FrameError::Nul {
                    what: "an environment value",
                });
            }
        }
        if self.timeout_ms == 0 || self.timeout_ms > MAX_TIMEOUT_MS {
            return Err(FrameError::BadTimeout {
                ms: self.timeout_ms,
            });
        }
        if self.protected.len() > MAX_PROTECTED {
            return Err(FrameError::TooMany {
                what: "protected path patterns",
                count: self.protected.len(),
                max: MAX_PROTECTED,
            });
        }
        for p in &self.protected {
            if p.contains(&0) {
                return Err(FrameError::Nul {
                    what: "a protected path pattern",
                });
            }
            if p.first() != Some(&b'/') || p.len() > MAX_PROTECTED_LEN {
                return Err(FrameError::Malformed {
                    what: "protected path pattern: not absolute, or longer than a path",
                });
            }
        }
        if self.reads.len() > MAX_READS {
            return Err(FrameError::TooMany {
                what: "reads paths",
                count: self.reads.len(),
                max: MAX_READS,
            });
        }
        for p in &self.reads {
            validate_read_path(p)?;
        }
        // A read target's run is checked against what it reads, so a request
        // that names nothing would be checked against nothing; a write target
        // is held for approval and has no such check.
        match self.kind {
            // (A compose project's state is not read from paths, and what a
            // root read may show is the helper's to check.)
            TargetKind::Read if self.reads.is_empty() && !calls.contains(&true) => {
                return Err(FrameError::Malformed {
                    what: "a read target's request lists no reads paths",
                });
            }
            TargetKind::Write if !self.reads.is_empty() => {
                return Err(FrameError::Malformed {
                    what: "a write target's request lists reads paths",
                });
            }
            _ => {}
        }
        if self.prepare.len() > MAX_PREPARE {
            return Err(FrameError::TooMany {
                what: "prepare commands",
                count: self.prepare.len(),
                max: MAX_PREPARE,
            });
        }
        for prep in &self.prepare {
            if prep.argv.len() > limits.max_argv {
                return Err(FrameError::TooMany {
                    what: "prepare argv elements",
                    count: prep.argv.len(),
                    max: limits.max_argv,
                });
            }
            validate_argv_content(&prep.argv)?;
        }
        if self.bind_file.is_some() && self.makes_bind_file.is_some() {
            return Err(FrameError::Malformed {
                what: "a request with both bind_file and makes_bind_file",
            });
        }
        if let Some(b) = &self.bind_file {
            validate_read_path(&b.path)?;
        }
        if let Some(p) = &self.makes_bind_file {
            validate_read_path(p)?;
        }
        if let Some(k) = &self.git_key {
            if k.is_empty() || k.len() > MAX_GIT_KEY {
                return Err(FrameError::Malformed {
                    what: "git_key: empty, or longer than the limit",
                });
            }
            if k.contains(&0) {
                return Err(FrameError::Nul {
                    what: "the git key",
                });
            }
        }
        Ok(())
    }

    /// What a request that a root helper of the host answers may not carry:
    /// anything that names a program or something for it to run with. (The
    /// fields that are not about a program, the timeout and the protected
    /// patterns, are checked as for any request.)
    fn runs_no_program(&self) -> Result<(), FrameError> {
        let extra = |what| Err(FrameError::Malformed { what });
        if !self.argv.is_empty() {
            return extra("an install, compose or root_read request with argv");
        }
        if self.cwd.is_some() {
            return extra("an install, compose or root_read request with cwd");
        }
        if !self.env.is_empty() {
            return extra("an install, compose or root_read request with environment entries");
        }
        if !self.stdin.is_empty() {
            return extra("an install, compose or root_read request with stdin");
        }
        if !self.prepare.is_empty() {
            return extra("an install, compose or root_read request with prepare commands");
        }
        if !self.reads.is_empty() {
            return extra("an install, compose or root_read request with reads paths");
        }
        if self.bind_file.is_some() || self.makes_bind_file.is_some() {
            return extra("an install, compose or root_read request with a bind file");
        }
        if self.git_key.is_some() {
            return extra("an install, compose or root_read request with a git key");
        }
        Ok(())
    }

    /// An install request: no program, the write kind, a ticket and content.
    fn validate_install(&self, install: &Install) -> Result<(), FrameError> {
        let extra = |what| Err(FrameError::Malformed { what });
        self.runs_no_program()?;
        if self.kind != TargetKind::Write {
            return extra("an install request for a read target");
        }
        if install.ticket.is_empty() || install.ticket.len() > MAX_INSTALL_TICKET {
            return extra("install: the ticket is empty, or longer than the limit");
        }
        if install.content.is_empty() || install.content.len() > MAX_INSTALL_CONTENT {
            return extra("install: the content is empty, or longer than the limit");
        }
        Ok(())
    }

    /// The whole message, header and body, with the default limits.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, FrameError> {
        self.encode_with(&RequestLimits::default())
    }

    /// The whole message, in a buffer that is wiped when dropped.
    pub fn encode_with(&self, limits: &RequestLimits) -> Result<Zeroizing<Vec<u8>>, FrameError> {
        self.validate(limits)?;
        // The size the body will have, worked out before any of it is copied:
        // a request over the limit is refused without a second copy of its
        // stdin, which placeholder replacement can have made large.
        let size = self.body_len().unwrap_or(usize::MAX);
        if size > limits.max_body {
            return Err(FrameError::TooLarge {
                what: "the request body",
                len: size as u64,
                max: limits.max_body as u64,
            });
        }
        // One buffer, wiped on drop: the header, the body length (known from
        // the size above) and then the fields are written straight into it,
        // so no body-sized second copy of the stdin is ever made.
        let mut out = Zeroizing::new(Vec::with_capacity(HEADER_LEN + 4 + size));
        out.extend_from_slice(&header(REQUEST_MAGIC));
        put_u32(&mut out, size)?;
        for a in &self.argv {
            put_field(&mut out, tag::ARGV, a)?;
        }
        if let Some(cwd) = &self.cwd {
            put_field(&mut out, tag::CWD, cwd)?;
        }
        for var in &self.env {
            out.push(tag::ENV);
            put_u32(&mut out, 4 + var.name.len() + var.value.len())?;
            put_u32(&mut out, var.name.len())?;
            out.extend_from_slice(&var.name);
            out.extend_from_slice(&var.value);
        }
        // Stdin is always sent, even empty, so the receiver never has to guess.
        put_field(&mut out, tag::STDIN, &self.stdin)?;
        put_field(&mut out, tag::TIMEOUT_MS, &self.timeout_ms.to_be_bytes())?;
        put_field(&mut out, tag::KIND, &[self.kind.to_byte()])?;
        for p in &self.protected {
            put_field(&mut out, tag::PROTECTED, p)?;
        }
        for p in &self.reads {
            put_field(&mut out, tag::READS, p)?;
        }
        for prep in &self.prepare {
            put_u8_tag_and_len(&mut out, tag::PREPARE, prepare_value_len(prep)?)?;
            out.push(if prep.may_connect {
                PREPARE_MAY_CONNECT
            } else {
                0
            });
            put_u32(&mut out, prep.argv.len())?;
            for a in &prep.argv {
                put_u32(&mut out, a.len())?;
                out.extend_from_slice(a);
            }
        }
        if let Some(b) = &self.bind_file {
            put_u8_tag_and_len(&mut out, tag::BIND_FILE, bind_file_value_len(b))?;
            put_u32(&mut out, b.path.len())?;
            out.extend_from_slice(&b.path);
            out.extend_from_slice(&b.sha384);
        }
        if let Some(p) = &self.makes_bind_file {
            put_field(&mut out, tag::MAKES_BIND_FILE, p)?;
        }
        if let Some(k) = &self.git_key {
            put_field(&mut out, tag::GIT_KEY, k)?;
        }
        if let Some(i) = &self.install {
            put_u8_tag_and_len(&mut out, tag::INSTALL, install_value_len(i))?;
            put_u32(&mut out, i.ticket.len())?;
            out.extend_from_slice(&i.ticket);
            out.extend_from_slice(&i.content);
        }
        if let Some(c) = &self.compose {
            put_u8_tag_and_len(&mut out, tag::COMPOSE, c.value_len())?;
            let project = c.project.as_deref().unwrap_or("");
            for part in [c.action.as_bytes(), project.as_bytes(), &c.ticket] {
                put_u32(&mut out, part.len())?;
                out.extend_from_slice(part);
            }
            out.extend_from_slice(&c.list);
        }
        if let Some(r) = &self.root_read {
            put_u8_tag_and_len(&mut out, tag::ROOT_READ, r.value_len())?;
            put_u32(&mut out, r.ticket.len())?;
            out.extend_from_slice(&r.ticket);
            out.extend_from_slice(&r.list);
        }
        // What was written is what the length said; a difference would be a
        // mistake in `body_len`, and a message that lies about its length is
        // not sent.
        if out.len() != HEADER_LEN + 4 + size {
            return Err(FrameError::Malformed {
                what: "the request body is not the length worked out for it",
            });
        }
        Ok(out)
    }

    /// The length of the encoded body: each field is a tag byte, a four-byte
    /// length and its value (an environment entry's value holds the name's
    /// length and the name as well). `None` if it does not fit a `usize`.
    fn body_len(&self) -> Option<usize> {
        let field = |value: usize| value.checked_add(5);
        let mut total = 0usize;
        for a in &self.argv {
            total = total.checked_add(field(a.len())?)?;
        }
        if let Some(cwd) = &self.cwd {
            total = total.checked_add(field(cwd.len())?)?;
        }
        for var in &self.env {
            let value = var
                .name
                .len()
                .checked_add(var.value.len())?
                .checked_add(4)?;
            total = total.checked_add(field(value)?)?;
        }
        total = total.checked_add(field(self.stdin.len())?)?;
        total = total.checked_add(field(8)?)?;
        total = total.checked_add(field(1)?)?;
        for p in &self.protected {
            total = total.checked_add(field(p.len())?)?;
        }
        for p in &self.reads {
            total = total.checked_add(field(p.len())?)?;
        }
        for prep in &self.prepare {
            total = total.checked_add(field(prepare_value_len(prep).ok()?)?)?;
        }
        if let Some(b) = &self.bind_file {
            total = total.checked_add(field(bind_file_value_len(b))?)?;
        }
        if let Some(p) = &self.makes_bind_file {
            total = total.checked_add(field(p.len())?)?;
        }
        if let Some(k) = &self.git_key {
            total = total.checked_add(field(k.len())?)?;
        }
        if let Some(i) = &self.install {
            total = total.checked_add(field(install_value_len(i))?)?;
        }
        if let Some(c) = &self.compose {
            total = total.checked_add(field(c.value_len())?)?;
        }
        if let Some(r) = &self.root_read {
            total = total.checked_add(field(r.value_len())?)?;
        }
        Some(total)
    }

    /// Parses a whole message held in memory. Bytes after it are an error.
    #[cfg(test)]
    pub fn decode(bytes: &[u8], limits: &RequestLimits) -> Result<Request, FrameError> {
        let mut cursor = bytes;
        let req = read_request(&mut cursor, limits)?;
        if !cursor.is_empty() {
            return Err(FrameError::Malformed {
                what: "request: bytes after the body",
            });
        }
        Ok(req)
    }

    fn from_body(body: &[u8], limits: &RequestLimits) -> Result<Request, FrameError> {
        let mut argv: Vec<Vec<u8>> = Vec::new();
        let mut cwd = None;
        let mut env: Vec<EnvVar> = Vec::new();
        let mut stdin = None;
        let mut timeout_ms = None;
        let mut kind = None;
        let mut protected: Vec<Vec<u8>> = Vec::new();
        let mut reads: Vec<Vec<u8>> = Vec::new();
        let mut prepare: Vec<Prepare> = Vec::new();
        let mut bind_file = None;
        let mut makes_bind_file = None;
        let mut git_key = None;
        let mut install = None;
        let mut compose = None;
        let mut root_read = None;
        let mut fields = Fields {
            rest: body,
            what: "request field",
        };
        while let Some((t, value)) = fields.next_field()? {
            match t {
                tag::ARGV => {
                    // Checked while reading, so a flood of tiny elements is
                    // stopped at the limit, not after the copy.
                    if argv.len() >= limits.max_argv {
                        return Err(FrameError::TooMany {
                            what: "argv elements",
                            count: argv.len() + 1,
                            max: limits.max_argv,
                        });
                    }
                    argv.push(value.to_vec());
                }
                tag::CWD => {
                    if cwd.replace(value.to_vec()).is_some() {
                        return Err(FrameError::DuplicateField { tag: t });
                    }
                }
                tag::ENV => {
                    if env.len() >= limits.max_env {
                        return Err(FrameError::TooMany {
                            what: "environment entries",
                            count: env.len() + 1,
                            max: limits.max_env,
                        });
                    }
                    if value.len() < 4 {
                        return Err(FrameError::Malformed {
                            what: "environment entry",
                        });
                    }
                    let name_len =
                        u32::from_be_bytes([value[0], value[1], value[2], value[3]]) as usize;
                    let rest = &value[4..];
                    if name_len > rest.len() {
                        return Err(FrameError::Malformed {
                            what: "environment entry",
                        });
                    }
                    let (name, val) = rest.split_at(name_len);
                    env.push(EnvVar::new(name, val));
                }
                tag::STDIN => {
                    if stdin.replace(Zeroizing::new(value.to_vec())).is_some() {
                        return Err(FrameError::DuplicateField { tag: t });
                    }
                }
                tag::TIMEOUT_MS => {
                    let bytes: [u8; 8] = value
                        .try_into()
                        .map_err(|_| FrameError::Malformed { what: "timeout_ms" })?;
                    if timeout_ms.replace(u64::from_be_bytes(bytes)).is_some() {
                        return Err(FrameError::DuplicateField { tag: t });
                    }
                }
                tag::KIND => {
                    let k = match value {
                        [b] => TargetKind::from_byte(*b),
                        _ => None,
                    }
                    .ok_or(FrameError::Malformed { what: "kind" })?;
                    if kind.replace(k).is_some() {
                        return Err(FrameError::DuplicateField { tag: t });
                    }
                }
                tag::PROTECTED => {
                    if protected.len() >= MAX_PROTECTED {
                        return Err(FrameError::TooMany {
                            what: "protected path patterns",
                            count: protected.len() + 1,
                            max: MAX_PROTECTED,
                        });
                    }
                    protected.push(value.to_vec());
                }
                tag::READS => {
                    if reads.len() >= MAX_READS {
                        return Err(FrameError::TooMany {
                            what: "reads paths",
                            count: reads.len() + 1,
                            max: MAX_READS,
                        });
                    }
                    reads.push(value.to_vec());
                }
                tag::PREPARE => {
                    if prepare.len() >= MAX_PREPARE {
                        return Err(FrameError::TooMany {
                            what: "prepare commands",
                            count: prepare.len() + 1,
                            max: MAX_PREPARE,
                        });
                    }
                    prepare.push(parse_prepare(value, limits.max_argv)?);
                }
                tag::BIND_FILE => {
                    if bind_file.replace(parse_bind_file(value)?).is_some() {
                        return Err(FrameError::DuplicateField { tag: t });
                    }
                }
                tag::MAKES_BIND_FILE => {
                    if makes_bind_file.replace(value.to_vec()).is_some() {
                        return Err(FrameError::DuplicateField { tag: t });
                    }
                }
                tag::GIT_KEY => {
                    // Checked before the copy, so an oversized key is never held.
                    if value.len() > MAX_GIT_KEY {
                        return Err(FrameError::TooLarge {
                            what: "the git key",
                            len: value.len() as u64,
                            max: MAX_GIT_KEY as u64,
                        });
                    }
                    if git_key.replace(Zeroizing::new(value.to_vec())).is_some() {
                        return Err(FrameError::DuplicateField { tag: t });
                    }
                }
                tag::INSTALL => {
                    if install.replace(parse_install(value)?).is_some() {
                        return Err(FrameError::DuplicateField { tag: t });
                    }
                }
                tag::COMPOSE => {
                    if compose.replace(Compose::parse(value)?).is_some() {
                        return Err(FrameError::DuplicateField { tag: t });
                    }
                }
                tag::ROOT_READ => {
                    if root_read.replace(RootRead::parse(value)?).is_some() {
                        return Err(FrameError::DuplicateField { tag: t });
                    }
                }
                t if is_optional(t) => {} // A newer sender's advice: safe to ignore.
                t => return Err(FrameError::UnknownRequiredTag { tag: t }),
            }
        }
        let req = Request {
            argv,
            cwd,
            env,
            stdin: stdin.unwrap_or_default(),
            // A stand-in when absent, so the content of the rest is judged
            // first; the absence is refused right after.
            timeout_ms: timeout_ms.unwrap_or(1),
            // The same for the kind: the one that fits the reads given
            // stands in, so an absent kind is reported as absent and not as
            // a mismatch with the reads.
            kind: kind.unwrap_or(if reads.is_empty() {
                TargetKind::Write
            } else {
                TargetKind::Read
            }),
            protected,
            reads,
            prepare,
            bind_file,
            makes_bind_file,
            git_key,
            install,
            compose,
            root_read,
        };
        req.validate(limits)?;
        if timeout_ms.is_none() {
            return Err(FrameError::MissingField {
                what: "request timeout_ms",
            });
        }
        if kind.is_none() {
            return Err(FrameError::MissingField {
                what: "request kind",
            });
        }
        Ok(req)
    }
}

/// Reads one request from a blocking stream (the wrapper's stdin). It reads
/// exactly the message and nothing after it. The body length is checked
/// before the body is allocated.
pub fn read_request<R: Read>(r: &mut R, limits: &RequestLimits) -> Result<Request, FrameError> {
    let mut head = [0u8; HEADER_LEN + 4];
    read_full(r, &mut head, "the request header")?;
    check_header(&head, REQUEST_MAGIC)?;
    let len = u32::from_be_bytes([head[6], head[7], head[8], head[9]]) as usize;
    if len > limits.max_body {
        return Err(FrameError::TooLarge {
            what: "the request body",
            len: len as u64,
            max: limits.max_body as u64,
        });
    }
    let mut body = Zeroizing::new(vec![0u8; len]);
    read_full(r, &mut body, "the request body")?;
    Request::from_body(&body, limits)
}

/// Writes one request to a blocking stream.
#[cfg(test)]
pub fn write_request<W: Write>(w: &mut W, req: &Request) -> Result<(), FrameError> {
    let bytes = req.encode()?;
    w.write_all(&bytes)?;
    Ok(())
}

// ----------------------------------------------------------------------
// Response
// ----------------------------------------------------------------------

/// How the program ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitStatus {
    Code(u8),
    /// Killed by this signal number (never 0).
    Signal(u8),
}

/// Why the wrapper ran nothing. The fixed set is what Ferrowarden acts on;
/// anything else a newer wrapper says arrives as `Other`, free text of at most
/// [`MAX_REASON`] bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReasonCode {
    /// The run user's state is not settled (a leftover from an earlier run).
    Unsettled,
    /// Another run of this user is in progress.
    TargetBusy,
    /// The command would enter a protected container.
    ProtectedContainer,
    /// The run user is uid 0.
    Uid0,
    /// The request was malformed or over a wrapper limit, or set an
    /// environment name the wrapper owns or refuses.
    BadRequest,
    /// The host is not set up the way `ferrowarden-exec` needs (its state
    /// directory is missing or has the wrong owner or mode).
    HostNotPrepared,
    /// The program was not found on the wrapper's fixed `PATH` (or at the
    /// absolute path given). Nothing ran.
    ProgramNotFound,
    /// The program was found but could not be executed. Nothing ran.
    ExecFailed,
    /// The `cwd` of the request is not a directory the run user can enter.
    CwdUnavailable,
    /// The wrapper was built for an operating system it does not support.
    UnsupportedOs,
    /// The kernel lacks the Landlock rights the run needs. Nothing ran.
    ConfinementUnavailable,
    /// The run user could change what a read rule reads or runs (or the check
    /// could not be completed). Nothing ran.
    ReadsChangeable,
    /// The bind file is not the approved one, or could not be read as a
    /// regular file within the limit. Nothing ran.
    BindFileChanged,
    /// The git key's agent could not be started or the key loaded. Nothing
    /// ran if no `prepare` command had run; otherwise the run ends with 127.
    GitKeyUnusable,
    /// The host's installer refused the file. The message is the installer's
    /// own reason code (`bad_signature`, `path_not_allowed`, and so on).
    /// Nothing was written, except for the reason `write_unsynced`: the file
    /// is in place, but the directory could not be synced, so it is not known
    /// to be on disk.
    InstallRefused,
    /// The wrapper could not get an answer from the host's installer: it is
    /// not installed, sudo does not allow the run user it, it did not answer
    /// in time, or it said something it should not. Whether anything was
    /// written is not known.
    InstallUnavailable,
    /// The wrapper could not get an answer from the host's
    /// `ferrowarden-compose`: it is not installed, sudo does not allow the run
    /// user it, it did not answer in time, or it said something it should
    /// not. What it did is not known.
    ComposeUnavailable,
    /// The host's `ferrowarden-read` refused the read. The message is the
    /// helper's own reason code (`not_defined`, `file_protected`, and so on).
    /// No command ran.
    ReadRefused,
    /// The wrapper could not get an answer from the host's
    /// `ferrowarden-read`: it is not installed, sudo does not allow the run
    /// user it, it did not answer in time, or it said something it should
    /// not. Nothing it said was passed on.
    ReadUnavailable,
    Other(String),
}

impl ReasonCode {
    pub fn as_str(&self) -> &str {
        match self {
            ReasonCode::Unsettled => "unsettled",
            ReasonCode::TargetBusy => "target_busy",
            ReasonCode::ProtectedContainer => "protected_container",
            ReasonCode::Uid0 => "uid0",
            ReasonCode::BadRequest => "bad_request",
            ReasonCode::HostNotPrepared => "host_not_prepared",
            ReasonCode::ProgramNotFound => "program_not_found",
            ReasonCode::ExecFailed => "exec_failed",
            ReasonCode::CwdUnavailable => "cwd_unavailable",
            ReasonCode::UnsupportedOs => "unsupported_os",
            ReasonCode::ConfinementUnavailable => "confinement_unavailable",
            ReasonCode::ReadsChangeable => "reads_changeable",
            ReasonCode::BindFileChanged => "bind_file_changed",
            ReasonCode::GitKeyUnusable => "git_key_unusable",
            ReasonCode::InstallRefused => "install_refused",
            ReasonCode::InstallUnavailable => "install_unavailable",
            ReasonCode::ComposeUnavailable => "compose_unavailable",
            ReasonCode::ReadRefused => "read_refused",
            ReasonCode::ReadUnavailable => "read_unavailable",
            ReasonCode::Other(s) => s,
        }
    }

    fn from_wire(s: &str) -> ReasonCode {
        match s {
            "unsettled" => ReasonCode::Unsettled,
            "target_busy" => ReasonCode::TargetBusy,
            "protected_container" => ReasonCode::ProtectedContainer,
            "uid0" => ReasonCode::Uid0,
            "bad_request" => ReasonCode::BadRequest,
            "host_not_prepared" => ReasonCode::HostNotPrepared,
            "program_not_found" => ReasonCode::ProgramNotFound,
            "exec_failed" => ReasonCode::ExecFailed,
            "cwd_unavailable" => ReasonCode::CwdUnavailable,
            "unsupported_os" => ReasonCode::UnsupportedOs,
            "confinement_unavailable" => ReasonCode::ConfinementUnavailable,
            "reads_changeable" => ReasonCode::ReadsChangeable,
            "bind_file_changed" => ReasonCode::BindFileChanged,
            "git_key_unusable" => ReasonCode::GitKeyUnusable,
            "install_refused" => ReasonCode::InstallRefused,
            "install_unavailable" => ReasonCode::InstallUnavailable,
            "compose_unavailable" => ReasonCode::ComposeUnavailable,
            "read_refused" => ReasonCode::ReadRefused,
            "read_unavailable" => ReasonCode::ReadUnavailable,
            other => ReasonCode::Other(other.to_string()),
        }
    }
}

/// One frame of the response.
#[derive(Clone, PartialEq, Eq)]
pub enum ResponseFrame {
    Stdout(Zeroizing<Vec<u8>>),
    Stderr(Zeroizing<Vec<u8>>),
    /// FINAL: the run is over.
    End {
        exit: ExitStatus,
        timed_out: bool,
        /// Every process the run started is gone, and nothing was left to sweep.
        ended_cleanly: bool,
        /// The SHA-384 of the bind file the wrapper checked, when one was asked for.
        bind_file_sha384: Option<[u8; SHA384_LEN]>,
        /// For a `root_read`: the SHA-384 the helper gave of the definition
        /// of the read, as it was when the command ran.
        definition_sha384: Option<[u8; SHA384_LEN]>,
        /// The index of the `prepare` command that failed; the main command
        /// did not run. `None` when every prepare command succeeded or there
        /// were none.
        failed_prepare: Option<u8>,
    },
    /// FINAL: the wrapper ran nothing.
    Refused {
        reason: ReasonCode,
        message: String,
    },
}

impl ResponseFrame {
    /// A convenience for building output frames.
    pub fn stdout(bytes: &[u8]) -> Self {
        ResponseFrame::Stdout(Zeroizing::new(bytes.to_vec()))
    }

    pub fn stderr(bytes: &[u8]) -> Self {
        ResponseFrame::Stderr(Zeroizing::new(bytes.to_vec()))
    }

    /// True for the two frames nothing may follow.
    pub fn is_final(&self) -> bool {
        matches!(
            self,
            ResponseFrame::End { .. } | ResponseFrame::Refused { .. }
        )
    }
}

impl fmt::Debug for ResponseFrame {
    /// Output may hold secrets the run printed: only its length is shown.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ResponseFrame::Stdout(b) => write!(f, "Stdout(<{} bytes redacted>)", b.len()),
            ResponseFrame::Stderr(b) => write!(f, "Stderr(<{} bytes redacted>)", b.len()),
            ResponseFrame::End {
                exit,
                timed_out,
                ended_cleanly,
                bind_file_sha384,
                definition_sha384,
                failed_prepare,
            } => f
                .debug_struct("End")
                .field("exit", exit)
                .field("timed_out", timed_out)
                .field("ended_cleanly", ended_cleanly)
                .field("bind_file_sha384", bind_file_sha384)
                .field("definition_sha384", definition_sha384)
                .field("failed_prepare", failed_prepare)
                .finish(),
            ResponseFrame::Refused { reason, message } => f
                .debug_struct("Refused")
                .field("reason", reason)
                .field("message", message)
                .finish(),
        }
    }
}

fn put_frame(out: &mut Vec<u8>, kind: u8, payload: &[u8]) -> Result<(), FrameError> {
    out.push(kind);
    put_u32(out, payload.len())?;
    out.extend_from_slice(payload);
    Ok(())
}

/// Appends one frame (no stream header) to `out`.
pub fn encode_frame(frame: &ResponseFrame, out: &mut Vec<u8>) -> Result<(), FrameError> {
    match frame {
        ResponseFrame::Stdout(b) | ResponseFrame::Stderr(b) => {
            if b.is_empty() {
                return Err(FrameError::EmptyOutputFrame);
            }
            if b.len() > MAX_CHUNK {
                return Err(FrameError::TooLarge {
                    what: "an output frame",
                    len: b.len() as u64,
                    max: MAX_CHUNK as u64,
                });
            }
            let kind = if matches!(frame, ResponseFrame::Stdout(_)) {
                ftype::STDOUT
            } else {
                ftype::STDERR
            };
            put_frame(out, kind, b)
        }
        ResponseFrame::End {
            exit,
            timed_out,
            ended_cleanly,
            bind_file_sha384,
            definition_sha384,
            failed_prepare,
        } => {
            let (kind, value) = match exit {
                ExitStatus::Code(c) => (0u8, *c),
                ExitStatus::Signal(0) => {
                    return Err(FrameError::Malformed {
                        what: "exit: signal 0",
                    });
                }
                ExitStatus::Signal(s) => (1u8, *s),
            };
            let mut p = Vec::new();
            put_field(&mut p, tag::EXIT, &[kind, value])?;
            put_field(&mut p, tag::TIMED_OUT, &[u8::from(*timed_out)])?;
            put_field(&mut p, tag::ENDED_CLEANLY, &[u8::from(*ended_cleanly)])?;
            if let Some(h) = bind_file_sha384 {
                put_field(&mut p, tag::BIND_SHA384, h)?;
            }
            if let Some(h) = definition_sha384 {
                put_field(&mut p, tag::DEFINITION_SHA384, h)?;
            }
            if let Some(i) = failed_prepare {
                put_field(&mut p, tag::FAILED_PREPARE, &[*i])?;
            }
            put_frame(out, ftype::END, &p)
        }
        ResponseFrame::Refused { reason, message } => {
            let r = reason.as_str();
            if r.is_empty() || r.len() > MAX_REASON {
                return Err(FrameError::TooLarge {
                    what: "a refusal reason",
                    len: r.len() as u64,
                    max: MAX_REASON as u64,
                });
            }
            if message.len() > MAX_MESSAGE {
                return Err(FrameError::TooLarge {
                    what: "a refusal message",
                    len: message.len() as u64,
                    max: MAX_MESSAGE as u64,
                });
            }
            let mut p = Vec::new();
            put_field(&mut p, tag::REASON, r.as_bytes())?;
            put_field(&mut p, tag::MESSAGE, message.as_bytes())?;
            put_frame(out, ftype::REFUSED, &p)
        }
    }
}

fn parse_bool(v: &[u8]) -> Result<bool, FrameError> {
    match v {
        [0] => Ok(false),
        [1] => Ok(true),
        _ => Err(FrameError::Malformed {
            what: "end frame flag",
        }),
    }
}

fn once<T>(slot: &mut Option<T>, value: T, tag: u8) -> Result<(), FrameError> {
    if slot.replace(value).is_some() {
        return Err(FrameError::DuplicateField { tag });
    }
    Ok(())
}

fn parse_end(payload: &[u8]) -> Result<ResponseFrame, FrameError> {
    let mut exit = None;
    let mut timed_out = None;
    let mut ended_cleanly = None;
    let mut sha = None;
    let mut definition = None;
    let mut failed_prepare = None;
    let mut fields = Fields {
        rest: payload,
        what: "end frame",
    };
    while let Some((t, v)) = fields.next_field()? {
        match t {
            tag::EXIT => {
                let status = match v {
                    [0, c] => ExitStatus::Code(*c),
                    [1, s] if *s != 0 => ExitStatus::Signal(*s),
                    _ => {
                        return Err(FrameError::Malformed {
                            what: "end frame exit",
                        });
                    }
                };
                once(&mut exit, status, t)?;
            }
            tag::TIMED_OUT => once(&mut timed_out, parse_bool(v)?, t)?,
            tag::ENDED_CLEANLY => once(&mut ended_cleanly, parse_bool(v)?, t)?,
            tag::BIND_SHA384 => {
                let h: [u8; SHA384_LEN] = v.try_into().map_err(|_| FrameError::Malformed {
                    what: "end frame bind file hash",
                })?;
                once(&mut sha, h, t)?;
            }
            tag::DEFINITION_SHA384 => {
                let h: [u8; SHA384_LEN] = v.try_into().map_err(|_| FrameError::Malformed {
                    what: "end frame definition hash",
                })?;
                once(&mut definition, h, t)?;
            }
            tag::FAILED_PREPARE => match v {
                [i] => once(&mut failed_prepare, *i, t)?,
                _ => {
                    return Err(FrameError::Malformed {
                        what: "end frame failed_prepare",
                    });
                }
            },
            t if is_optional(t) => {}
            t => return Err(FrameError::UnknownRequiredTag { tag: t }),
        }
    }
    Ok(ResponseFrame::End {
        exit: exit.ok_or(FrameError::MissingField {
            what: "end frame exit",
        })?,
        timed_out: timed_out.ok_or(FrameError::MissingField {
            what: "end frame timed_out",
        })?,
        ended_cleanly: ended_cleanly.ok_or(FrameError::MissingField {
            what: "end frame ended_cleanly",
        })?,
        bind_file_sha384: sha,
        definition_sha384: definition,
        failed_prepare,
    })
}

fn parse_refused(payload: &[u8]) -> Result<ResponseFrame, FrameError> {
    let mut reason = None;
    let mut message = None;
    let mut fields = Fields {
        rest: payload,
        what: "refusal frame",
    };
    while let Some((t, v)) = fields.next_field()? {
        match t {
            tag::REASON => {
                if v.is_empty() || v.len() > MAX_REASON {
                    return Err(FrameError::TooLarge {
                        what: "a refusal reason",
                        len: v.len() as u64,
                        max: MAX_REASON as u64,
                    });
                }
                let s = std::str::from_utf8(v).map_err(|_| FrameError::NotUtf8 {
                    what: "the refusal reason",
                })?;
                once(&mut reason, ReasonCode::from_wire(s), t)?;
            }
            tag::MESSAGE => {
                if v.len() > MAX_MESSAGE {
                    return Err(FrameError::TooLarge {
                        what: "a refusal message",
                        len: v.len() as u64,
                        max: MAX_MESSAGE as u64,
                    });
                }
                let s = std::str::from_utf8(v).map_err(|_| FrameError::NotUtf8 {
                    what: "the refusal message",
                })?;
                once(&mut message, s.to_string(), t)?;
            }
            t if is_optional(t) => {}
            t => return Err(FrameError::UnknownRequiredTag { tag: t }),
        }
    }
    Ok(ResponseFrame::Refused {
        reason: reason.ok_or(FrameError::MissingField {
            what: "refusal reason",
        })?,
        message: message.ok_or(FrameError::MissingField {
            what: "refusal message",
        })?,
    })
}

/// A push parser for the response stream. Feed it whatever bytes arrive, in
/// any piece sizes; it returns the frames that became complete. It holds at
/// most one incomplete frame (and at most what the caller pushed in one call).
///
/// After any error it is finished: every later call says so, so a caller that
/// ignores one error cannot go on to trust the rest of the stream.
pub struct ResponseDecoder {
    buf: Zeroizing<Vec<u8>>,
    header_seen: bool,
    done: bool,
    failed: bool,
    output_total: u64,
    ceiling: u64,
}

impl ResponseDecoder {
    pub fn new(output_ceiling: u64) -> Self {
        Self {
            buf: Zeroizing::new(Vec::new()),
            header_seen: false,
            done: false,
            failed: false,
            output_total: 0,
            ceiling: output_ceiling,
        }
    }

    /// Stdout and stderr bytes accepted so far.
    pub fn output_total(&self) -> u64 {
        self.output_total
    }

    /// True once the final frame has been returned.
    #[cfg(test)]
    pub fn is_done(&self) -> bool {
        self.done
    }

    /// Adds received bytes and returns the frames they completed.
    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<ResponseFrame>, FrameError> {
        if self.failed {
            return Err(FrameError::DecoderFailed);
        }
        let result = self.push_inner(bytes);
        if result.is_err() {
            self.failed = true;
            // Nothing in the buffer is wanted any more.
            self.buf = Zeroizing::new(Vec::new());
        }
        result
    }

    fn push_inner(&mut self, bytes: &[u8]) -> Result<Vec<ResponseFrame>, FrameError> {
        if self.done {
            return if bytes.is_empty() {
                Ok(Vec::new())
            } else {
                Err(FrameError::DataAfterFinal)
            };
        }
        self.buf.extend_from_slice(bytes);
        let mut frames = Vec::new();
        let mut pos = 0usize;
        if !self.header_seen {
            if self.buf.len() < HEADER_LEN {
                return Ok(frames);
            }
            check_header(&self.buf[..HEADER_LEN], RESPONSE_MAGIC)?;
            self.header_seen = true;
            pos = HEADER_LEN;
        }
        loop {
            let avail = &self.buf[pos..];
            if avail.len() < 5 {
                break;
            }
            let kind = avail[0];
            let len = u32::from_be_bytes([avail[1], avail[2], avail[3], avail[4]]) as usize;
            // Everything about the frame that can be refused from its header
            // is refused here, before its payload is waited for or kept.
            let max = match kind {
                ftype::STDOUT | ftype::STDERR => {
                    if len == 0 {
                        return Err(FrameError::EmptyOutputFrame);
                    }
                    let total = self.output_total.saturating_add(len as u64);
                    if len <= MAX_CHUNK && total > self.ceiling {
                        return Err(FrameError::OutputOverCeiling {
                            ceiling: self.ceiling,
                        });
                    }
                    MAX_CHUNK
                }
                ftype::END => MAX_END_PAYLOAD,
                ftype::REFUSED => MAX_REFUSED_PAYLOAD,
                k if is_optional(k) => MAX_CHUNK,
                k => return Err(FrameError::UnknownFrameType { kind: k }),
            };
            if len > max {
                return Err(FrameError::TooLarge {
                    what: "a frame payload",
                    len: len as u64,
                    max: max as u64,
                });
            }
            if avail.len() < 5 + len {
                break;
            }
            let payload = &avail[5..5 + len];
            let frame = match kind {
                ftype::STDOUT => {
                    self.output_total += len as u64;
                    Some(ResponseFrame::Stdout(Zeroizing::new(payload.to_vec())))
                }
                ftype::STDERR => {
                    self.output_total += len as u64;
                    Some(ResponseFrame::Stderr(Zeroizing::new(payload.to_vec())))
                }
                ftype::END => Some(parse_end(payload)?),
                ftype::REFUSED => Some(parse_refused(payload)?),
                _ => None, // An unknown optional frame: skipped.
            };
            pos += 5 + len;
            if let Some(frame) = frame {
                let last = frame.is_final();
                frames.push(frame);
                if last {
                    if pos != self.buf.len() {
                        return Err(FrameError::DataAfterFinal);
                    }
                    self.done = true;
                    break;
                }
            }
        }
        self.buf.drain(..pos);
        Ok(frames)
    }

    /// Call when the stream has ended. Succeeds only if the final frame came.
    /// A failure is final, as one of [`push`](Self::push) is: the decoder
    /// takes nothing more afterwards, so an end-of-stream that was refused
    /// cannot be followed by a final frame that makes the stream pass.
    pub fn finish(&mut self) -> Result<(), FrameError> {
        let result = self.finish_inner();
        if result.is_err() && !self.failed {
            self.failed = true;
            self.buf = Zeroizing::new(Vec::new());
        }
        result
    }

    fn finish_inner(&self) -> Result<(), FrameError> {
        if self.failed {
            return Err(FrameError::DecoderFailed);
        }
        if self.done {
            return Ok(());
        }
        if !self.header_seen {
            return Err(FrameError::Truncated {
                what: "the response header",
                missing: HEADER_LEN - self.buf.len(),
            });
        }
        let b = &self.buf[..];
        if b.is_empty() {
            return Err(FrameError::MissingFinal);
        }
        let missing = if b.len() < 5 {
            5 - b.len()
        } else {
            let len = u32::from_be_bytes([b[1], b[2], b[3], b[4]]) as usize;
            (5 + len).saturating_sub(b.len())
        };
        Err(FrameError::Truncated {
            what: "a response frame",
            missing,
        })
    }
}

/// Reads response frames from a blocking stream: the client side in tests.
/// It is [`ResponseDecoder`] driven by reads, so the two cannot disagree.
#[cfg(test)]
pub struct ResponseReader<R: Read> {
    inner: R,
    decoder: ResponseDecoder,
    ready: VecDeque<ResponseFrame>,
    ended: bool,
}

#[cfg(test)]
impl<R: Read> ResponseReader<R> {
    pub fn new(inner: R, output_ceiling: u64) -> Self {
        Self {
            inner,
            decoder: ResponseDecoder::new(output_ceiling),
            ready: VecDeque::new(),
            ended: false,
        }
    }

    /// The next frame, or `None` after the final frame once the stream has
    /// ended cleanly. A stream that ends before the final frame, or carries
    /// data after it, is an error.
    pub fn next_frame(&mut self) -> Result<Option<ResponseFrame>, FrameError> {
        loop {
            if let Some(f) = self.ready.pop_front() {
                return Ok(Some(f));
            }
            if self.ended {
                return Ok(None);
            }
            let mut chunk = Zeroizing::new([0u8; 8192]);
            let n = match self.inner.read(&mut chunk[..]) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            };
            if n == 0 {
                self.decoder.finish()?;
                self.ended = true;
                continue;
            }
            self.ready.extend(self.decoder.push(&chunk[..n])?);
        }
    }
}

/// Writes the response stream from the wrapper's side, and refuses what the
/// protocol forbids: a frame after the final one, or an oversized chunk.
pub struct ResponseWriter<W: Write> {
    inner: W,
    started: bool,
    finished: bool,
}

impl<W: Write> ResponseWriter<W> {
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            started: false,
            finished: false,
        }
    }

    /// Sends one frame, writing the stream header first if needed.
    pub fn send(&mut self, frame: &ResponseFrame) -> Result<(), FrameError> {
        if self.finished {
            return Err(FrameError::SecondFinal);
        }
        let mut out = Zeroizing::new(Vec::new());
        if !self.started {
            out.extend_from_slice(&header(RESPONSE_MAGIC));
        }
        encode_frame(frame, &mut out)?;
        self.inner.write_all(&out)?;
        self.started = true;
        self.finished = frame.is_final();
        Ok(())
    }

    /// Sends output of any size as frames of at most [`MAX_CHUNK`]. Empty
    /// output sends nothing.
    pub fn send_output(&mut self, stderr: bool, bytes: &[u8]) -> Result<(), FrameError> {
        for chunk in bytes.chunks(MAX_CHUNK) {
            let frame = if stderr {
                ResponseFrame::stderr(chunk)
            } else {
                ResponseFrame::stdout(chunk)
            };
            self.send(&frame)?;
        }
        Ok(())
    }

    pub fn flush(&mut self) -> Result<(), FrameError> {
        self.inner.flush()?;
        Ok(())
    }
}

// An explicit path: the wrapper binary includes this file with `#[path]`, and
// a module found that way would otherwise look for `tests.rs` beside it.
#[cfg(test)]
#[path = "frame/tests.rs"]
mod tests;
