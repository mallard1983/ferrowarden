//! The install ticket: what Ferrowarden signs to let `ferrowarden-install`
//! put one file on a host (#18; docs/design/ssh-v0.5.0.md, "Protected
//! paths"). Ferrowarden holds the ML-DSA-87 private key; the host holds only
//! the public key, so a run user who reads everything on the host cannot
//! make a ticket.
//!
//! This file depends on `std`, `thiserror` and `aws-lc-rs` only, and on
//! nothing else in this crate, so `ferrowarden-install` can `#[path]`-include
//! the very same module and the two ends can never drift apart. The compose
//! and read tickets (`compose_ticket.rs`, `read_ticket.rs`) are framed and
//! signed the same way and take their shared parts from here: the field
//! reader, the frame, the signature and the time window.
//!
//! # Wire format (version 1)
//!
//! All integers are big-endian.
//!
//! ```text
//! magic "FWIT" | version u16 = 1 | body_len u32 | body | sig_len u32 | signature
//! ```
//!
//! The body is *fields*, each `tag: u8, len: u32, value: len bytes`, in any
//! order, each tag once. A tag not in the table, or repeated, refuses the
//! ticket. Every tag is required but `group`, which is optional.
//!
//! | tag  | name        | value |
//! |------|-------------|-------|
//! | 0x01 | target      | the target's host (what `ferrowarden-install` matches, with `port`, against its `target` lines), UTF-8, 1 to [`MAX_HOST`] bytes, no control characters |
//! | 0x02 | path        | the file to write: absolute, at most [`MAX_PATH`] bytes, no NUL, no empty, `.` or `..` component, not `/`, no trailing `/` |
//! | 0x03 | group       | 0 or 1 times: a group name, UTF-8, 1 to [`MAX_GROUP`] bytes, no `:` or control character. Absent: the file is `root:root` 0600. Present: `root:<group>` 0640 |
//! | 0x04 | sha384      | 48 bytes: the SHA-384 of the content |
//! | 0x05 | size        | `u64`: the content's length, 1 to [`MAX_CONTENT`] |
//! | 0x06 | ticket_id   | 16 random bytes; a ticket is good for one use, by this id |
//! | 0x07 | not_before  | `u64`, unix seconds |
//! | 0x08 | expires     | `u64`, unix seconds, after `not_before` by at most [`MAX_LIFETIME`] seconds |
//! | 0x09 | approval_id | UTF-8, 1 to [`MAX_APPROVAL_ID`] bytes: the host's log can name the approval; nothing reads it |
//! | 0x0a | port        | `u16`, 1 to 65535: the target's SSH port. The installer matches the host and the port together against its `target` lines, so two machines behind one host name on different ports cannot take each other's tickets |
//!
//! The signature is ML-DSA-87 over [`SIGN_CONTEXT`] followed by everything
//! before `sig_len` (the magic, the version, `body_len` and the body), and is
//! exactly [`SIGNATURE_LEN`] bytes. Nothing follows it.
//!
//! [`Ticket::verify`] checks the sizes first, then the structure, then the
//! signature, and the time window last, so a refusal says which of them
//! failed ([`TicketError`]).
// Each binary that includes this file uses a different part of it.
#![allow(dead_code)]

use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_87};

/// The first four bytes of a ticket.
pub const MAGIC: &[u8; 4] = b"FWIT";
/// The only version there is.
pub const VERSION: u16 = 1;
/// Put in front of what is signed, so a signature made for another purpose
/// with the same key never verifies as a ticket.
pub const SIGN_CONTEXT: &[u8] = b"ferrowarden-install ticket v1\0";
/// The length of an ML-DSA-87 signature.
pub const SIGNATURE_LEN: usize = 4627;
/// The length of an ML-DSA-87 public key.
pub const PUBLIC_KEY_LEN: usize = 2592;
/// The most bytes of a whole ticket. Anything longer is refused unread.
pub const MAX_TICKET: usize = 16 * 1024;
/// The most bytes of a ticket's body.
pub const MAX_BODY: usize = 8 * 1024;
/// The most bytes of a protected list, as a compose or a read ticket binds it.
pub const MAX_LIST: u64 = 4 * 1024 * 1024;
/// The most bytes of a file's content.
pub const MAX_CONTENT: u64 = 1024 * 1024;
/// The longest a ticket may be good for, in seconds.
pub const MAX_LIFETIME: u64 = 900;
/// How far a host's clock may be behind the server's, in seconds. It applies
/// to `not_before` only: a ticket never lives longer than it says.
pub const CLOCK_SKEW: u64 = 120;
/// The longest path, in bytes.
pub const MAX_PATH: usize = 4096;
/// The longest target name, in bytes.
pub const MAX_TARGET: usize = 128;
/// The longest host, in bytes: a DNS name's maximum, and what SSH target
/// validation accepts. Every check of a host (the install ticket's `target`,
/// the compose ticket's `host`, the installer's `target` lines and its
/// record of what it wrote) uses this one limit, so a host that can be a
/// target can be named in every ticket.
pub const MAX_HOST: usize = 253;
/// The longest group name, in bytes.
pub const MAX_GROUP: usize = 32;
/// The longest approval id, in bytes.
pub const MAX_APPROVAL_ID: usize = 128;

const TAG_TARGET: u8 = 0x01;
const TAG_PATH: u8 = 0x02;
const TAG_GROUP: u8 = 0x03;
const TAG_SHA384: u8 = 0x04;
const TAG_SIZE: u8 = 0x05;
const TAG_TICKET_ID: u8 = 0x06;
const TAG_NOT_BEFORE: u8 = 0x07;
const TAG_EXPIRES: u8 = 0x08;
const TAG_APPROVAL_ID: u8 = 0x09;
const TAG_PORT: u8 = 0x0a;

/// Why a ticket of any kind was not accepted. Each maps to the reason code
/// the helper prints ([`TicketError::reason`]); none carries any of the
/// ticket's content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TicketError {
    /// Too long or too short, wrong magic or version, a field that is
    /// missing, repeated, unknown or out of bounds, or bytes left over.
    #[error("the ticket is malformed")]
    Malformed,
    /// The signature is not the public key's.
    #[error("the ticket's signature is not valid")]
    BadSignature,
    /// The ticket's time is up.
    #[error("the ticket has expired")]
    Expired,
    /// The ticket is not valid yet.
    #[error("the ticket is not valid yet")]
    NotYetValid,
}

impl TicketError {
    /// The reason code the helper prints.
    pub fn reason(self) -> &'static str {
        match self {
            Self::Malformed => "bad_ticket",
            Self::BadSignature => "bad_signature",
            Self::Expired => "ticket_expired",
            Self::NotYetValid => "ticket_not_yet_valid",
        }
    }
}

/// What a ticket says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ticket {
    pub target: String,
    /// The target's SSH port, 1 to 65535.
    pub port: u16,
    pub path: String,
    /// `None`: `root:root` 0600. `Some`: `root:<group>` 0640.
    pub group: Option<String>,
    pub sha384: [u8; 48],
    pub size: u64,
    pub ticket_id: [u8; 16],
    pub not_before: u64,
    pub expires: u64,
    pub approval_id: String,
}

/// Whether `path` is one a ticket may name (the rules in the module doc).
pub fn valid_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.len() < 2 || bytes.len() > MAX_PATH || bytes[0] != b'/' || bytes.contains(&0) {
        return false;
    }
    // Not `/` itself, and no trailing `/`: both are an empty last component.
    path[1..]
        .split('/')
        .all(|c| !c.is_empty() && c != "." && c != "..")
}

/// A name that goes into a lookup by exact match: no control characters,
/// and not `:` (the separator of `/etc/group`) unless `allow_colon`.
pub(crate) fn plain_name(s: &str, max: usize, allow_colon: bool) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.chars()
            .all(|c| !c.is_control() && (allow_colon || c != ':'))
}

/// Appends one field: `tag u8 | len u32 | value`.
pub(crate) fn put(out: &mut Vec<u8>, tag: u8, value: &[u8]) {
    out.push(tag);
    out.extend_from_slice(&(value.len() as u32).to_be_bytes());
    out.extend_from_slice(value);
}

impl Ticket {
    /// The body's fields, in tag order.
    fn encode_body(&self) -> Vec<u8> {
        let mut body = Vec::new();
        put(&mut body, TAG_TARGET, self.target.as_bytes());
        put(&mut body, TAG_PATH, self.path.as_bytes());
        if let Some(group) = &self.group {
            put(&mut body, TAG_GROUP, group.as_bytes());
        }
        put(&mut body, TAG_SHA384, &self.sha384);
        put(&mut body, TAG_SIZE, &self.size.to_be_bytes());
        put(&mut body, TAG_TICKET_ID, &self.ticket_id);
        put(&mut body, TAG_NOT_BEFORE, &self.not_before.to_be_bytes());
        put(&mut body, TAG_EXPIRES, &self.expires.to_be_bytes());
        put(&mut body, TAG_APPROVAL_ID, self.approval_id.as_bytes());
        put(&mut body, TAG_PORT, &self.port.to_be_bytes());
        body
    }

    /// The ticket as bytes, signed with `key` (ML-DSA-87). It does not check
    /// the fields: [`Ticket::verify`] does, and a ticket Ferrowarden should
    /// not have made is refused there.
    pub fn encode_signed(&self, key: &PqdsaKeyPair) -> Vec<u8> {
        sign_body(&self.encode_body(), key)
    }

    /// Reads and checks a ticket: sizes, structure, the signature against
    /// `public_key_raw` (the raw ML-DSA-87 public key) and last the time
    /// window against `now_unix`. `not_before` may be up to [`CLOCK_SKEW`]
    /// seconds ahead of the clock; `expires` is exact.
    pub fn verify(
        bytes: &[u8],
        public_key_raw: &[u8],
        now_unix: u64,
    ) -> Result<Ticket, TicketError> {
        let framed = Framed::of(bytes, MAGIC)?;
        let ticket = parse_body(framed.body)?;
        framed.check_signature(SIGN_CONTEXT, public_key_raw)?;
        check_window(now_unix, ticket.not_before, ticket.expires)?;
        Ok(ticket)
    }
}

/// Wraps a body: header, body, then the signature over [`SIGN_CONTEXT`] and
/// all of it. Tests use it to sign bodies the encoder would not make.
pub fn sign_body(body: &[u8], key: &PqdsaKeyPair) -> Vec<u8> {
    sign_framed(MAGIC, SIGN_CONTEXT, body, key)
}

/// Frames a ticket of the kind `magic`: header, body, then the signature over
/// `context` and all of it.
pub(crate) fn sign_framed(
    magic: &[u8; 4],
    context: &[u8],
    body: &[u8],
    key: &PqdsaKeyPair,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(10 + body.len() + 4 + SIGNATURE_LEN);
    out.extend_from_slice(magic);
    out.extend_from_slice(&VERSION.to_be_bytes());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    let mut message = Vec::with_capacity(context.len() + out.len());
    message.extend_from_slice(context);
    message.extend_from_slice(&out);
    let mut signature = vec![0u8; SIGNATURE_LEN];
    // A failure to sign with a loaded key is a bug in the library, not a
    // state this code can recover from.
    let n = key
        .sign(&message, &mut signature)
        .expect("ML-DSA-87 signing failed");
    signature.truncate(n);
    out.extend_from_slice(&(signature.len() as u32).to_be_bytes());
    out.extend_from_slice(&signature);
    out
}

/// A ticket's frame, taken apart and not yet checked: its body, what the
/// signature covers, and the signature.
pub(crate) struct Framed<'a> {
    pub body: &'a [u8],
    signed: &'a [u8],
    signature: &'a [u8],
}

impl<'a> Framed<'a> {
    /// The sizes and the frame of a ticket of the kind `magic`: at most
    /// [`MAX_TICKET`] bytes, version 1, a body of at most [`MAX_BODY`] bytes,
    /// a signature of [`SIGNATURE_LEN`] bytes and nothing after it.
    pub(crate) fn of(bytes: &'a [u8], magic: &[u8; 4]) -> Result<Self, TicketError> {
        if bytes.len() > MAX_TICKET {
            return Err(TicketError::Malformed);
        }
        let mut cur = Cursor::new(bytes);
        if cur.take(4)? != magic {
            return Err(TicketError::Malformed);
        }
        if cur.u16()? != VERSION {
            return Err(TicketError::Malformed);
        }
        let body_len = cur.u32()? as usize;
        if body_len > MAX_BODY {
            return Err(TicketError::Malformed);
        }
        let body = cur.take(body_len)?;
        let signed = &bytes[..bytes.len() - cur.data.len()];
        if cur.u32()? as usize != SIGNATURE_LEN {
            return Err(TicketError::Malformed);
        }
        let signature = cur.take(SIGNATURE_LEN)?;
        if !cur.data.is_empty() {
            return Err(TicketError::Malformed);
        }
        Ok(Self {
            body,
            signed,
            signature,
        })
    }

    /// The signature, against `public_key_raw` (the raw ML-DSA-87 public
    /// key), over `context` and the signed part.
    pub(crate) fn check_signature(
        &self,
        context: &[u8],
        public_key_raw: &[u8],
    ) -> Result<(), TicketError> {
        let mut message = Vec::with_capacity(context.len() + self.signed.len());
        message.extend_from_slice(context);
        message.extend_from_slice(self.signed);
        if public_key_raw.len() != PUBLIC_KEY_LEN
            || UnparsedPublicKey::new(&ML_DSA_87, public_key_raw)
                .verify(&message, self.signature)
                .is_err()
        {
            return Err(TicketError::BadSignature);
        }
        Ok(())
    }
}

/// The time window: `not_before` may be up to [`CLOCK_SKEW`] seconds ahead
/// of the clock; `expires` is exact.
pub(crate) fn check_window(
    now_unix: u64,
    not_before: u64,
    expires: u64,
) -> Result<(), TicketError> {
    if now_unix.saturating_add(CLOCK_SKEW) < not_before {
        return Err(TicketError::NotYetValid);
    }
    if now_unix >= expires {
        return Err(TicketError::Expired);
    }
    Ok(())
}

/// The raw public key of `key`, as the host stores it.
pub fn public_key_raw(key: &PqdsaKeyPair) -> Vec<u8> {
    key.public_key().as_ref().to_vec()
}

/// Reads a ticket's bytes from the front.
pub(crate) struct Cursor<'a> {
    pub data: &'a [u8],
}

impl<'a> Cursor<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], TicketError> {
        if self.data.len() < n {
            return Err(TicketError::Malformed);
        }
        let (head, rest) = self.data.split_at(n);
        self.data = rest;
        Ok(head)
    }

    pub(crate) fn u16(&mut self) -> Result<u16, TicketError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    pub(crate) fn u32(&mut self) -> Result<u32, TicketError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
}

/// A field's value as UTF-8.
pub(crate) fn text(value: &[u8]) -> Result<&str, TicketError> {
    std::str::from_utf8(value).map_err(|_| TicketError::Malformed)
}

/// A field's value as a `u64`: eight bytes.
pub(crate) fn u64_of(value: &[u8]) -> Result<u64, TicketError> {
    let b: [u8; 8] = value.try_into().map_err(|_| TicketError::Malformed)?;
    Ok(u64::from_be_bytes(b))
}

/// A port: two bytes, not 0.
pub(crate) fn port_of(value: &[u8]) -> Result<u16, TicketError> {
    let b: [u8; 2] = value.try_into().map_err(|_| TicketError::Malformed)?;
    match u16::from_be_bytes(b) {
        0 => Err(TicketError::Malformed),
        port => Ok(port),
    }
}

/// Parses the body's fields and checks every bound.
fn parse_body(body: &[u8]) -> Result<Ticket, TicketError> {
    let mut target = None;
    let mut path = None;
    let mut group = None;
    let mut sha384 = None;
    let mut size = None;
    let mut ticket_id = None;
    let mut not_before = None;
    let mut expires = None;
    let mut approval_id = None;
    let mut port = None;

    let mut cur = Cursor::new(body);
    while !cur.data.is_empty() {
        let tag = cur.take(1)?[0];
        let len = cur.u32()? as usize;
        let value = cur.take(len)?;
        let seen = match tag {
            TAG_TARGET => target.replace(text(value)?).is_some(),
            TAG_PATH => path.replace(text(value)?).is_some(),
            TAG_GROUP => group.replace(text(value)?).is_some(),
            TAG_SHA384 => sha384
                .replace(<[u8; 48]>::try_from(value).map_err(|_| TicketError::Malformed)?)
                .is_some(),
            TAG_SIZE => size.replace(u64_of(value)?).is_some(),
            TAG_TICKET_ID => ticket_id
                .replace(<[u8; 16]>::try_from(value).map_err(|_| TicketError::Malformed)?)
                .is_some(),
            TAG_NOT_BEFORE => not_before.replace(u64_of(value)?).is_some(),
            TAG_EXPIRES => expires.replace(u64_of(value)?).is_some(),
            TAG_APPROVAL_ID => approval_id.replace(text(value)?).is_some(),
            TAG_PORT => port.replace(port_of(value)?).is_some(),
            _ => return Err(TicketError::Malformed),
        };
        if seen {
            return Err(TicketError::Malformed);
        }
    }

    let bad = || TicketError::Malformed;
    let target = target.ok_or_else(bad)?;
    let path = path.ok_or_else(bad)?;
    let approval_id = approval_id.ok_or_else(bad)?;
    let size = size.ok_or_else(bad)?;
    let not_before = not_before.ok_or_else(bad)?;
    let expires = expires.ok_or_else(bad)?;
    if !plain_name(target, MAX_HOST, true)
        || !valid_path(path)
        || !plain_name(approval_id, MAX_APPROVAL_ID, true)
        || group.is_some_and(|g| !plain_name(g, MAX_GROUP, false))
        || size == 0
        || size > MAX_CONTENT
        || expires <= not_before
        || expires - not_before > MAX_LIFETIME
    {
        return Err(bad());
    }
    Ok(Ticket {
        target: target.to_owned(),
        port: port.ok_or_else(bad)?,
        path: path.to_owned(),
        group: group.map(str::to_owned),
        sha384: sha384.ok_or_else(bad)?,
        size,
        ticket_id: ticket_id.ok_or_else(bad)?,
        not_before,
        expires,
        approval_id: approval_id.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::signature::ML_DSA_87_SIGNING;

    const NOW: u64 = 1_800_000_000;

    fn key() -> PqdsaKeyPair {
        PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).unwrap()
    }

    fn ticket() -> Ticket {
        let mut ticket_id = [0u8; 16];
        aws_lc_rs::rand::fill(&mut ticket_id).unwrap();
        Ticket {
            target: "app-host".into(),
            port: 2222,
            path: "/srv/app/config.toml".into(),
            group: None,
            sha384: [7; 48],
            size: 100,
            ticket_id,
            not_before: NOW - 10,
            expires: NOW + 600,
            approval_id: "approval-1".into(),
        }
    }

    fn verify(bytes: &[u8], key: &PqdsaKeyPair) -> Result<Ticket, TicketError> {
        Ticket::verify(bytes, &public_key_raw(key), NOW)
    }

    /// A body made from a ticket, for tests that sign something odd.
    fn fields(t: &Ticket) -> Vec<(u8, Vec<u8>)> {
        let body = t.encode_body();
        let mut out = Vec::new();
        let mut cur = Cursor { data: &body };
        while !cur.data.is_empty() {
            let tag = cur.take(1).unwrap()[0];
            let len = cur.u32().unwrap() as usize;
            out.push((tag, cur.take(len).unwrap().to_vec()));
        }
        out
    }

    fn body_of(fields: &[(u8, Vec<u8>)]) -> Vec<u8> {
        let mut body = Vec::new();
        for (tag, value) in fields {
            put(&mut body, *tag, value);
        }
        body
    }

    /// Signs the ticket with one field's value replaced.
    fn with_field(t: &Ticket, tag: u8, value: Vec<u8>, key: &PqdsaKeyPair) -> Vec<u8> {
        let mut f = fields(t);
        match f.iter_mut().find(|(t, _)| *t == tag) {
            Some(slot) => slot.1 = value,
            None => f.push((tag, value)),
        }
        sign_body(&body_of(&f), key)
    }

    fn without_field(t: &Ticket, tag: u8, key: &PqdsaKeyPair) -> Vec<u8> {
        let mut f = fields(t);
        f.retain(|(t, _)| *t != tag);
        sign_body(&body_of(&f), key)
    }

    #[test]
    fn constants_match_the_library() {
        let k = key();
        assert_eq!(ML_DSA_87_SIGNING.signature_len(), SIGNATURE_LEN);
        assert_eq!(public_key_raw(&k).len(), PUBLIC_KEY_LEN);
    }

    #[test]
    fn round_trip_with_and_without_group() {
        let k = key();
        let mut t = ticket();
        assert_eq!(verify(&t.encode_signed(&k), &k), Ok(t.clone()));
        t.group = Some("fwsvc".into());
        assert_eq!(verify(&t.encode_signed(&k), &k), Ok(t));
    }

    #[test]
    fn target_bounds() {
        let k = key();
        let t = ticket();
        for ok in ["a".to_string(), "t".repeat(MAX_HOST)] {
            let b = with_field(&t, TAG_TARGET, ok.clone().into_bytes(), &k);
            assert_eq!(verify(&b, &k).unwrap().target, ok);
        }
        for bad in [
            Vec::new(),
            vec![b't'; MAX_HOST + 1],
            vec![0xff, 0xfe],
            b"a\0b".to_vec(),
        ] {
            let b = with_field(&t, TAG_TARGET, bad, &k);
            assert_eq!(verify(&b, &k), Err(TicketError::Malformed));
        }
    }

    #[test]
    fn path_bounds() {
        let k = key();
        let t = ticket();
        let long_ok = format!("/{}", "a".repeat(MAX_PATH - 1));
        let long_bad = format!("/{}", "a".repeat(MAX_PATH));
        assert!(valid_path(&long_ok));
        assert!(!valid_path(&long_bad));
        for ok in ["/a", "/srv/app/x", "/a/b.c/.d", "/a/..b"] {
            assert!(valid_path(ok), "{ok}");
        }
        for bad in [
            "",
            "/",
            "relative/x",
            "./x",
            "/a/",
            "/a//b",
            "/a/./b",
            "/a/../b",
            "/a/..",
            "/a/.",
            "//a",
            "/a\0b",
        ] {
            assert!(!valid_path(bad), "{bad:?}");
            let b = with_field(&t, TAG_PATH, bad.as_bytes().to_vec(), &k);
            assert_eq!(verify(&b, &k), Err(TicketError::Malformed), "{bad:?}");
        }
        let b = with_field(&t, TAG_PATH, long_ok.into_bytes(), &k);
        assert!(verify(&b, &k).is_ok());
    }

    #[test]
    fn group_bounds_and_optional() {
        let k = key();
        let t = ticket();
        assert!(verify(&without_field(&t, TAG_GROUP, &k), &k).is_ok());
        for ok in ["g".to_string(), "g".repeat(MAX_GROUP)] {
            let b = with_field(&t, TAG_GROUP, ok.into_bytes(), &k);
            assert!(verify(&b, &k).unwrap().group.is_some());
        }
        for bad in [
            Vec::new(),
            vec![b'g'; MAX_GROUP + 1],
            b"a:b".to_vec(),
            b"a\nb".to_vec(),
            vec![0xc3],
        ] {
            let b = with_field(&t, TAG_GROUP, bad, &k);
            assert_eq!(verify(&b, &k), Err(TicketError::Malformed));
        }
    }

    #[test]
    fn sha384_must_be_48_bytes() {
        let k = key();
        let t = ticket();
        for len in [0, 47, 49, 64] {
            let b = with_field(&t, TAG_SHA384, vec![1; len], &k);
            assert_eq!(verify(&b, &k), Err(TicketError::Malformed), "{len}");
        }
    }

    #[test]
    fn size_bounds() {
        let k = key();
        let t = ticket();
        for ok in [1u64, MAX_CONTENT] {
            let b = with_field(&t, TAG_SIZE, ok.to_be_bytes().to_vec(), &k);
            assert_eq!(verify(&b, &k).unwrap().size, ok);
        }
        for bad in [0u64, MAX_CONTENT + 1, u64::MAX] {
            let b = with_field(&t, TAG_SIZE, bad.to_be_bytes().to_vec(), &k);
            assert_eq!(verify(&b, &k), Err(TicketError::Malformed), "{bad}");
        }
        let b = with_field(&t, TAG_SIZE, vec![0, 0, 0, 1], &k);
        assert_eq!(verify(&b, &k), Err(TicketError::Malformed));
    }

    #[test]
    fn ticket_id_must_be_16_bytes() {
        let k = key();
        let t = ticket();
        for len in [0, 15, 17] {
            let b = with_field(&t, TAG_TICKET_ID, vec![1; len], &k);
            assert_eq!(verify(&b, &k), Err(TicketError::Malformed), "{len}");
        }
    }

    #[test]
    fn time_fields_must_be_8_bytes() {
        let k = key();
        let t = ticket();
        for tag in [TAG_NOT_BEFORE, TAG_EXPIRES] {
            let b = with_field(&t, tag, vec![0; 4], &k);
            assert_eq!(verify(&b, &k), Err(TicketError::Malformed));
        }
    }

    #[test]
    fn approval_id_bounds() {
        let k = key();
        let t = ticket();
        for ok in ["a".to_string(), "a".repeat(MAX_APPROVAL_ID)] {
            let b = with_field(&t, TAG_APPROVAL_ID, ok.into_bytes(), &k);
            assert!(verify(&b, &k).is_ok());
        }
        for bad in [Vec::new(), vec![b'a'; MAX_APPROVAL_ID + 1], vec![0xff]] {
            let b = with_field(&t, TAG_APPROVAL_ID, bad, &k);
            assert_eq!(verify(&b, &k), Err(TicketError::Malformed));
        }
    }

    #[test]
    fn port_bounds_and_signed() {
        let k = key();
        let t = ticket();
        for ok in [1u16, 22, 65535] {
            let b = with_field(&t, TAG_PORT, ok.to_be_bytes().to_vec(), &k);
            assert_eq!(verify(&b, &k).unwrap().port, ok);
        }
        for bad in [
            vec![0, 0],
            Vec::new(),
            vec![22],
            vec![0, 0, 22],
            vec![0, 22, 0],
        ] {
            let b = with_field(&t, TAG_PORT, bad, &k);
            assert_eq!(verify(&b, &k), Err(TicketError::Malformed));
        }
        // The port is in what is signed: a ticket for one port changed to
        // another is not the key's. It is the body's last field.
        let mut b = t.encode_signed(&k);
        let body_len = u32::from_be_bytes(b[6..10].try_into().unwrap()) as usize;
        assert_eq!(b[8 + body_len..10 + body_len], 2222u16.to_be_bytes());
        b[9 + body_len] ^= 1;
        assert_eq!(verify(&b, &k), Err(TicketError::BadSignature));
    }

    #[test]
    fn every_required_field_is_required() {
        let k = key();
        let t = ticket();
        for tag in [
            TAG_TARGET,
            TAG_PORT,
            TAG_PATH,
            TAG_SHA384,
            TAG_SIZE,
            TAG_TICKET_ID,
            TAG_NOT_BEFORE,
            TAG_EXPIRES,
            TAG_APPROVAL_ID,
        ] {
            let b = without_field(&t, tag, &k);
            assert_eq!(verify(&b, &k), Err(TicketError::Malformed), "{tag}");
        }
    }

    #[test]
    fn unknown_and_duplicate_tags_are_refused() {
        let k = key();
        let t = ticket();
        for tag in [0x00, 0x0b, 0x7f, 0xff] {
            let mut f = fields(&t);
            f.push((tag, vec![1]));
            let b = sign_body(&body_of(&f), &k);
            assert_eq!(verify(&b, &k), Err(TicketError::Malformed), "{tag}");
        }
        for tag in [
            TAG_TARGET,
            TAG_PATH,
            TAG_SIZE,
            TAG_EXPIRES,
            TAG_APPROVAL_ID,
            TAG_PORT,
        ] {
            let mut f = fields(&t);
            let again = f.iter().find(|(t, _)| *t == tag).unwrap().clone();
            f.push(again);
            let b = sign_body(&body_of(&f), &k);
            assert_eq!(verify(&b, &k), Err(TicketError::Malformed), "{tag}");
        }
        let mut with_group = ticket();
        with_group.group = Some("g".into());
        let mut f = fields(&with_group);
        f.push((TAG_GROUP, b"h".to_vec()));
        let b = sign_body(&body_of(&f), &k);
        assert_eq!(verify(&b, &k), Err(TicketError::Malformed));
    }

    #[test]
    fn a_field_longer_than_the_body_is_refused() {
        let k = key();
        let mut body = ticket().encode_body();
        body.extend_from_slice(&[TAG_TARGET, 0, 0, 0, 200, b'x']);
        assert_eq!(
            verify(&sign_body(&body, &k), &k),
            Err(TicketError::Malformed)
        );
        // Half a field header.
        let mut body = ticket().encode_body();
        body.extend_from_slice(&[TAG_TARGET, 0]);
        assert_eq!(
            verify(&sign_body(&body, &k), &k),
            Err(TicketError::Malformed)
        );
    }

    #[test]
    fn wrong_magic_or_version() {
        let k = key();
        let good = ticket().encode_signed(&k);
        for (at, value) in [(0usize, b'X'), (3, b'X'), (5, 2), (4, 1)] {
            let mut b = good.clone();
            b[at] = value;
            assert_eq!(verify(&b, &k), Err(TicketError::Malformed), "{at}");
        }
    }

    #[test]
    fn flipped_bits_are_refused() {
        let k = key();
        let good = ticket().encode_signed(&k);
        let body_len = u32::from_be_bytes(good[6..10].try_into().unwrap()) as usize;
        // Every byte of the body: a flip either breaks the structure or the
        // signature, and never gets through.
        for at in 10..10 + body_len {
            let mut b = good.clone();
            b[at] ^= 0x01;
            assert!(verify(&b, &k).is_err(), "body byte {at}");
        }
        // A sample of the signature, ends included.
        let sig_at = 10 + body_len + 4;
        for at in [sig_at, sig_at + 1, sig_at + 1000, good.len() - 1] {
            let mut b = good.clone();
            b[at] ^= 0x80;
            assert_eq!(verify(&b, &k), Err(TicketError::BadSignature), "{at}");
        }
    }

    #[test]
    fn a_signature_without_the_context_is_refused() {
        let k = key();
        let t = ticket();
        let good = t.encode_signed(&k);
        let signed_len = good.len() - SIGNATURE_LEN - 4;
        let mut sig = vec![0u8; SIGNATURE_LEN];
        k.sign(&good[..signed_len], &mut sig).unwrap();
        let mut b = good[..signed_len].to_vec();
        b.extend_from_slice(&(SIGNATURE_LEN as u32).to_be_bytes());
        b.extend_from_slice(&sig);
        assert_eq!(verify(&b, &k), Err(TicketError::BadSignature));
    }

    #[test]
    fn wrong_key() {
        let k = key();
        let other = key();
        let b = ticket().encode_signed(&k);
        assert_eq!(verify(&b, &other), Err(TicketError::BadSignature));
        // A public key of the wrong size is no key.
        assert_eq!(
            Ticket::verify(&b, &[0u8; 32], NOW),
            Err(TicketError::BadSignature)
        );
        assert_eq!(Ticket::verify(&b, &[], NOW), Err(TicketError::BadSignature));
    }

    #[test]
    fn time_window() {
        let k = key();
        let t = ticket();
        let b = t.encode_signed(&k);
        let at = |now| Ticket::verify(&b, &public_key_raw(&k), now);
        assert!(at(t.not_before).is_ok());
        assert!(at(t.expires - 1).is_ok());
        assert_eq!(at(t.expires), Err(TicketError::Expired));
        assert_eq!(at(t.expires + 1000), Err(TicketError::Expired));
        // Skew applies to not_before only.
        assert!(at(t.not_before - CLOCK_SKEW).is_ok());
        assert_eq!(
            at(t.not_before - CLOCK_SKEW - 1),
            Err(TicketError::NotYetValid)
        );
    }

    #[test]
    fn lifetime_bounds() {
        let k = key();
        let mut t = ticket();
        t.not_before = NOW;
        t.expires = NOW + MAX_LIFETIME;
        assert!(verify(&t.encode_signed(&k), &k).is_ok());
        t.expires = NOW + MAX_LIFETIME + 1;
        assert_eq!(
            verify(&t.encode_signed(&k), &k),
            Err(TicketError::Malformed)
        );
        t.expires = NOW;
        assert_eq!(
            verify(&t.encode_signed(&k), &k),
            Err(TicketError::Malformed)
        );
        t.expires = NOW - 1;
        assert_eq!(
            verify(&t.encode_signed(&k), &k),
            Err(TicketError::Malformed)
        );
    }

    #[test]
    fn truncated_and_extended_input() {
        let k = key();
        let good = ticket().encode_signed(&k);
        for len in [0, 1, 4, 5, 6, 9, 10, 20, good.len() - 1] {
            assert_eq!(
                verify(&good[..len], &k),
                Err(TicketError::Malformed),
                "{len}"
            );
        }
        let mut longer = good.clone();
        longer.push(0);
        assert_eq!(verify(&longer, &k), Err(TicketError::Malformed));
        let too_long = vec![0u8; MAX_TICKET + 1];
        assert_eq!(verify(&too_long, &k), Err(TicketError::Malformed));
    }

    #[test]
    fn a_huge_body_length_is_refused_before_it_is_read() {
        let k = key();
        let mut b = ticket().encode_signed(&k);
        b[6..10].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(verify(&b, &k), Err(TicketError::Malformed));
    }

    #[test]
    fn a_wrong_signature_length_is_refused() {
        let k = key();
        let good = ticket().encode_signed(&k);
        let body_len = u32::from_be_bytes(good[6..10].try_into().unwrap()) as usize;
        let at = 10 + body_len;
        let mut b = good.clone();
        b[at..at + 4].copy_from_slice(&((SIGNATURE_LEN - 1) as u32).to_be_bytes());
        assert_eq!(verify(&b, &k), Err(TicketError::Malformed));
    }

    #[test]
    fn reasons() {
        assert_eq!(TicketError::Malformed.reason(), "bad_ticket");
        assert_eq!(TicketError::BadSignature.reason(), "bad_signature");
        assert_eq!(TicketError::Expired.reason(), "ticket_expired");
        assert_eq!(TicketError::NotYetValid.reason(), "ticket_not_yet_valid");
    }
}
