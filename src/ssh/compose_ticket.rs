//! The compose ticket: what Ferrowarden signs to let `ferrowarden-compose`
//! change one project on a host, or to bring it the operator's protected
//! list (#98; docs/design/ssh-v0.5.0.md, "Runtime access is root on its
//! host"). It is made like the install ticket (`ticket.rs`) and signed with
//! the same ML-DSA-87 key, so the host keeps one public key. The two kinds
//! can never stand in for each other: they differ in magic and in the context
//! that goes in front of what is signed.
//!
//! The ticket names the target (by name), its host and its SSH port (the
//! values an install ticket's `target` and `port` hold, which is what the
//! installer records a written file under, and which the helper finds among
//! the installer's own `target` lines), the action and the project, and binds
//! the protected list that follows it on stdin by its SHA-384, its size and
//! its revision. The helper keeps the newest list of each target, so a changed
//! list reaches a host with the next ticket, and `recheck` (which nobody
//! approves, and which names no project) is how it reaches one that has no
//! change to make. `status` (which nobody approves either, and which changes
//! nothing) has a ticket too, so that a run of one target cannot read a
//! project registered for another; the helper checks its list against the
//! ticket but does not take it, and does not spend the ticket.
//!
//! This file depends on `std`, `thiserror` and `aws-lc-rs` only, and on
//! nothing else in this crate (not even the install ticket), so the server
//! and `ferrowarden-compose` can each `#[path]`-include the very same module
//! and the two ends can never drift apart.
//!
//! # Wire format (version 1)
//!
//! All integers are big-endian.
//!
//! ```text
//! magic "FWCT" | version u16 = 1 | body_len u32 | body | sig_len u32 | signature
//! ```
//!
//! The body is *fields*, each `tag: u8, len: u32, value: len bytes`, in any
//! order, each tag once. A tag not in the table, or repeated, refuses the
//! ticket: version 1 has no optional tags beyond the two the table names.
//!
//! | tag  | name        | value |
//! |------|-------------|-------|
//! | 0x01 | target      | the target's name, UTF-8, 1 to [`MAX_TARGET`] bytes, no control characters |
//! | 0x02 | action      | one of the words of [`Action`]: `up`, `down`, `pull`, `start`, `stop`, `restart`, `recheck`, `status` |
//! | 0x03 | project     | the project's name ([`valid_project`]). Present for every action but `recheck`, and absent for `recheck` |
//! | 0x04 | list_sha384 | 48 bytes: the SHA-384 of the protected list that follows the ticket |
//! | 0x05 | list_size   | `u64`: the list's length, 1 to [`MAX_LIST`] |
//! | 0x06 | list_rev    | `u64`: the list's revision, which only grows; a host keeps the highest it has seen |
//! | 0x07 | ticket_id   | 16 random bytes; a ticket is good for one use, by this id (a `status` ticket is not spent: it changes nothing, so using it again within its life shows only what it already lets one see) |
//! | 0x08 | not_before  | `u64`, unix seconds |
//! | 0x09 | expires     | `u64`, unix seconds, after `not_before` by at most [`MAX_LIFETIME`] seconds |
//! | 0x0a | approval_id | UTF-8, 1 to [`MAX_APPROVAL_ID`] bytes: the host's log can name the approval; nothing reads it. Present for every action but `recheck` and `status`, which nobody approves, and absent for those two |
//! | 0x0b | host        | the target's host, exactly as the install ticket carries it (`ssh_write_file` puts the same value in an install ticket's `target`): UTF-8, 1 to [`MAX_HOST`] bytes (the same limit as target validation and the install ticket), no control characters. A file the installer wrote on this host is recorded under it and `port` |
//! | 0x0c | port        | `u16`, 1 to 65535: the target's SSH port, as the install ticket carries it. The helper requires `host` and `port` together to be one of the installer's `target` lines |
//!
//! The signature is ML-DSA-87 over [`SIGN_CONTEXT`] followed by everything
//! before `sig_len` (the magic, the version, `body_len` and the body), and is
//! exactly [`SIGNATURE_LEN`] bytes. Nothing follows it.
//!
//! [`ComposeTicket::verify`] checks the sizes first, then the structure, then
//! the signature, and the time window last, so a refusal says which of them
//! failed ([`TicketError`]).
// Each binary that includes this file uses a different part of it.
#![allow(dead_code)]

use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_87};

/// The first four bytes of a ticket.
pub const MAGIC: &[u8; 4] = b"FWCT";
/// The only version there is.
pub const VERSION: u16 = 1;
/// Put in front of what is signed, so a signature made for another purpose
/// with the same key (an install ticket's, say) never verifies as a compose
/// ticket.
pub const SIGN_CONTEXT: &[u8] = b"ferrowarden-compose ticket v1\0";
/// The length of an ML-DSA-87 signature.
pub const SIGNATURE_LEN: usize = 4627;
/// The length of an ML-DSA-87 public key.
pub const PUBLIC_KEY_LEN: usize = 2592;
/// The most bytes of a whole ticket. Anything longer is refused unread.
pub const MAX_TICKET: usize = 16 * 1024;
/// The most bytes of a ticket's body.
pub const MAX_BODY: usize = 8 * 1024;
/// The most bytes of a protected list.
pub const MAX_LIST: u64 = 4 * 1024 * 1024;
/// The longest a ticket may be good for, in seconds.
pub const MAX_LIFETIME: u64 = 900;
/// How far a host's clock may be behind the server's, in seconds. It applies
/// to `not_before` only: a ticket never lives longer than it says.
pub const CLOCK_SKEW: u64 = 120;
/// The longest target name, in bytes.
pub const MAX_TARGET: usize = 128;
/// The longest host, in bytes: the one limit of every host check.
pub use super::ticket::MAX_HOST;
/// The longest project name, in bytes.
pub const MAX_PROJECT: usize = 63;
/// The longest approval id, in bytes.
pub const MAX_APPROVAL_ID: usize = 128;

const TAG_TARGET: u8 = 0x01;
const TAG_ACTION: u8 = 0x02;
const TAG_PROJECT: u8 = 0x03;
const TAG_LIST_SHA384: u8 = 0x04;
const TAG_LIST_SIZE: u8 = 0x05;
const TAG_LIST_REV: u8 = 0x06;
const TAG_TICKET_ID: u8 = 0x07;
const TAG_NOT_BEFORE: u8 = 0x08;
const TAG_EXPIRES: u8 = 0x09;
const TAG_APPROVAL_ID: u8 = 0x0a;
const TAG_HOST: u8 = 0x0b;
const TAG_PORT: u8 = 0x0c;

/// Why a ticket was not accepted. Each maps to the reason code
/// `ferrowarden-compose` prints ([`TicketError::reason`]); none carries any
/// of the ticket's content.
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
    /// The reason code `ferrowarden-compose` prints.
    pub fn reason(self) -> &'static str {
        match self {
            Self::Malformed => "bad_ticket",
            Self::BadSignature => "bad_signature",
            Self::Expired => "ticket_expired",
            Self::NotYetValid => "ticket_not_yet_valid",
        }
    }
}

/// What a ticket lets the helper do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Up,
    Down,
    Pull,
    Start,
    Stop,
    Restart,
    /// Check every generation of every project against the current list and
    /// remove what no longer passes. It changes nothing a person would want
    /// to approve, so it names no project and carries no approval.
    Recheck,
    /// Say what the project's containers are doing. It changes nothing, so
    /// it carries no approval, and the helper does not spend it.
    Status,
}

impl Action {
    /// The lower-case word the ticket carries.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Up => "up",
            Self::Down => "down",
            Self::Pull => "pull",
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Restart => "restart",
            Self::Recheck => "recheck",
            Self::Status => "status",
        }
    }

    /// The action a word names, or `None` for any other text (upper case
    /// included).
    pub fn parse(word: &str) -> Option<Action> {
        Some(match word {
            "up" => Self::Up,
            "down" => Self::Down,
            "pull" => Self::Pull,
            "start" => Self::Start,
            "stop" => Self::Stop,
            "restart" => Self::Restart,
            "recheck" => Self::Recheck,
            "status" => Self::Status,
            _ => return None,
        })
    }
}

/// What a ticket says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComposeTicket {
    pub target: String,
    /// The target's host, as an install ticket's `target` carries it. A
    /// protected input counts as written here only if the installer recorded
    /// it under this exact value and [`Self::port`].
    pub host: String,
    /// The target's SSH port, 1 to 65535.
    pub port: u16,
    pub action: Action,
    /// `Some` for every action but `recheck`; `None` for `recheck`.
    pub project: Option<String>,
    pub list_sha384: [u8; 48],
    pub list_size: u64,
    pub list_rev: u64,
    pub ticket_id: [u8; 16],
    pub not_before: u64,
    pub expires: u64,
    /// `Some` for every action but `recheck` and `status`; `None` for those.
    pub approval_id: Option<String>,
}

/// Whether `name` is a project name: 1 to [`MAX_PROJECT`] bytes, a lower-case
/// letter or digit first, then lower-case letters, digits and `-`, and not
/// ending in `-`. It has no `_`, so no project can name a volume of another
/// (Compose names a volume `<project>_<name>`), and it is a safe label and
/// file name as it stands.
pub fn valid_project(name: &str) -> bool {
    let b = name.as_bytes();
    let first_ok = b
        .first()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    first_ok
        && b.len() <= MAX_PROJECT
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        && b.last() != Some(&b'-')
}

/// A name that goes into a lookup by exact match: no control characters.
fn plain_name(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.chars().all(|c| !c.is_control())
}

fn put(out: &mut Vec<u8>, tag: u8, value: &[u8]) {
    out.push(tag);
    out.extend_from_slice(&(value.len() as u32).to_be_bytes());
    out.extend_from_slice(value);
}

impl ComposeTicket {
    /// The body's fields, in tag order.
    fn encode_body(&self) -> Vec<u8> {
        let mut body = Vec::new();
        put(&mut body, TAG_TARGET, self.target.as_bytes());
        put(&mut body, TAG_ACTION, self.action.as_str().as_bytes());
        if let Some(project) = &self.project {
            put(&mut body, TAG_PROJECT, project.as_bytes());
        }
        put(&mut body, TAG_LIST_SHA384, &self.list_sha384);
        put(&mut body, TAG_LIST_SIZE, &self.list_size.to_be_bytes());
        put(&mut body, TAG_LIST_REV, &self.list_rev.to_be_bytes());
        put(&mut body, TAG_TICKET_ID, &self.ticket_id);
        put(&mut body, TAG_NOT_BEFORE, &self.not_before.to_be_bytes());
        put(&mut body, TAG_EXPIRES, &self.expires.to_be_bytes());
        if let Some(approval_id) = &self.approval_id {
            put(&mut body, TAG_APPROVAL_ID, approval_id.as_bytes());
        }
        put(&mut body, TAG_HOST, self.host.as_bytes());
        put(&mut body, TAG_PORT, &self.port.to_be_bytes());
        body
    }

    /// The ticket as bytes, signed with `key` (ML-DSA-87). It does not check
    /// the fields: [`ComposeTicket::verify`] does, and a ticket Ferrowarden
    /// should not have made is refused there.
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
    ) -> Result<ComposeTicket, TicketError> {
        if bytes.len() > MAX_TICKET {
            return Err(TicketError::Malformed);
        }
        let mut cur = Cursor { data: bytes };
        if cur.take(4)? != MAGIC {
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
        let signed_len = bytes.len() - cur.data.len();
        if cur.u32()? as usize != SIGNATURE_LEN {
            return Err(TicketError::Malformed);
        }
        let signature = cur.take(SIGNATURE_LEN)?;
        if !cur.data.is_empty() {
            return Err(TicketError::Malformed);
        }
        let ticket = parse_body(body)?;

        let mut message = Vec::with_capacity(SIGN_CONTEXT.len() + signed_len);
        message.extend_from_slice(SIGN_CONTEXT);
        message.extend_from_slice(&bytes[..signed_len]);
        if public_key_raw.len() != PUBLIC_KEY_LEN
            || UnparsedPublicKey::new(&ML_DSA_87, public_key_raw)
                .verify(&message, signature)
                .is_err()
        {
            return Err(TicketError::BadSignature);
        }

        if now_unix.saturating_add(CLOCK_SKEW) < ticket.not_before {
            return Err(TicketError::NotYetValid);
        }
        if now_unix >= ticket.expires {
            return Err(TicketError::Expired);
        }
        Ok(ticket)
    }
}

/// Wraps a body: header, body, then the signature over [`SIGN_CONTEXT`] and
/// all of it. Tests use it to sign bodies the encoder would not make.
pub fn sign_body(body: &[u8], key: &PqdsaKeyPair) -> Vec<u8> {
    let mut out = Vec::with_capacity(10 + body.len() + 4 + SIGNATURE_LEN);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&VERSION.to_be_bytes());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    let mut message = Vec::with_capacity(SIGN_CONTEXT.len() + out.len());
    message.extend_from_slice(SIGN_CONTEXT);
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

/// The raw public key of `key`, as the host stores it.
pub fn public_key_raw(key: &PqdsaKeyPair) -> Vec<u8> {
    key.public_key().as_ref().to_vec()
}

struct Cursor<'a> {
    data: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], TicketError> {
        if self.data.len() < n {
            return Err(TicketError::Malformed);
        }
        let (head, rest) = self.data.split_at(n);
        self.data = rest;
        Ok(head)
    }

    fn u16(&mut self) -> Result<u16, TicketError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32, TicketError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
}

fn text(value: &[u8]) -> Result<&str, TicketError> {
    std::str::from_utf8(value).map_err(|_| TicketError::Malformed)
}

fn u64_of(value: &[u8]) -> Result<u64, TicketError> {
    let b: [u8; 8] = value.try_into().map_err(|_| TicketError::Malformed)?;
    Ok(u64::from_be_bytes(b))
}

/// A port: two bytes, not 0.
fn port_of(value: &[u8]) -> Result<u16, TicketError> {
    let b: [u8; 2] = value.try_into().map_err(|_| TicketError::Malformed)?;
    match u16::from_be_bytes(b) {
        0 => Err(TicketError::Malformed),
        port => Ok(port),
    }
}

/// Parses the body's fields and checks every bound.
fn parse_body(body: &[u8]) -> Result<ComposeTicket, TicketError> {
    let mut target = None;
    let mut action = None;
    let mut project = None;
    let mut list_sha384 = None;
    let mut list_size = None;
    let mut list_rev = None;
    let mut ticket_id = None;
    let mut not_before = None;
    let mut expires = None;
    let mut approval_id = None;
    let mut host = None;
    let mut port = None;

    let mut cur = Cursor { data: body };
    while !cur.data.is_empty() {
        let tag = cur.take(1)?[0];
        let len = cur.u32()? as usize;
        let value = cur.take(len)?;
        let seen = match tag {
            TAG_TARGET => target.replace(text(value)?).is_some(),
            TAG_ACTION => action.replace(text(value)?).is_some(),
            TAG_PROJECT => project.replace(text(value)?).is_some(),
            TAG_LIST_SHA384 => list_sha384
                .replace(<[u8; 48]>::try_from(value).map_err(|_| TicketError::Malformed)?)
                .is_some(),
            TAG_LIST_SIZE => list_size.replace(u64_of(value)?).is_some(),
            TAG_LIST_REV => list_rev.replace(u64_of(value)?).is_some(),
            TAG_TICKET_ID => ticket_id
                .replace(<[u8; 16]>::try_from(value).map_err(|_| TicketError::Malformed)?)
                .is_some(),
            TAG_NOT_BEFORE => not_before.replace(u64_of(value)?).is_some(),
            TAG_EXPIRES => expires.replace(u64_of(value)?).is_some(),
            TAG_APPROVAL_ID => approval_id.replace(text(value)?).is_some(),
            TAG_HOST => host.replace(text(value)?).is_some(),
            TAG_PORT => port.replace(port_of(value)?).is_some(),
            _ => return Err(TicketError::Malformed),
        };
        if seen {
            return Err(TicketError::Malformed);
        }
    }

    let bad = || TicketError::Malformed;
    let target = target.ok_or_else(bad)?;
    let host = host.ok_or_else(bad)?;
    let action = Action::parse(action.ok_or_else(bad)?).ok_or_else(bad)?;
    let list_size = list_size.ok_or_else(bad)?;
    let not_before = not_before.ok_or_else(bad)?;
    let expires = expires.ok_or_else(bad)?;
    if !plain_name(target, MAX_TARGET)
        || !plain_name(host, MAX_HOST)
        || list_size == 0
        || list_size > MAX_LIST
        || expires <= not_before
        || expires - not_before > MAX_LIFETIME
    {
        return Err(bad());
    }
    // `recheck` is the one action that has no project and no approval;
    // `status` has a project and no approval; every other action has both.
    // Nothing in between.
    match (action, project, approval_id) {
        (Action::Recheck, None, None) => {}
        (Action::Recheck, _, _) => return Err(bad()),
        (Action::Status, Some(p), None) if valid_project(p) => {}
        (Action::Status, _, _) => return Err(bad()),
        (_, Some(p), Some(a)) if valid_project(p) && plain_name(a, MAX_APPROVAL_ID) => {}
        _ => return Err(bad()),
    }
    Ok(ComposeTicket {
        target: target.to_owned(),
        host: host.to_owned(),
        port: port.ok_or_else(bad)?,
        action,
        project: project.map(str::to_owned),
        list_sha384: list_sha384.ok_or_else(bad)?,
        list_size,
        list_rev: list_rev.ok_or_else(bad)?,
        ticket_id: ticket_id.ok_or_else(bad)?,
        not_before,
        expires,
        approval_id: approval_id.map(str::to_owned),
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

    fn ticket() -> ComposeTicket {
        let mut ticket_id = [0u8; 16];
        aws_lc_rs::rand::fill(&mut ticket_id).unwrap();
        let mut list_sha384 = [0u8; 48];
        aws_lc_rs::rand::fill(&mut list_sha384).unwrap();
        ComposeTicket {
            target: "app-host".into(),
            host: "app.example.net".into(),
            port: 2222,
            action: Action::Up,
            project: Some("app".into()),
            list_sha384,
            list_size: 100,
            list_rev: 7,
            ticket_id,
            not_before: NOW - 10,
            expires: NOW + 600,
            approval_id: Some("approval-1".into()),
        }
    }

    fn recheck() -> ComposeTicket {
        ComposeTicket {
            action: Action::Recheck,
            project: None,
            approval_id: None,
            ..ticket()
        }
    }

    fn status() -> ComposeTicket {
        ComposeTicket {
            action: Action::Status,
            approval_id: None,
            ..ticket()
        }
    }

    fn verify(bytes: &[u8], key: &PqdsaKeyPair) -> Result<ComposeTicket, TicketError> {
        ComposeTicket::verify(bytes, &public_key_raw(key), NOW)
    }

    /// A body made from a ticket, for tests that sign something odd.
    fn fields(t: &ComposeTicket) -> Vec<(u8, Vec<u8>)> {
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

    /// Signs the ticket with one field's value replaced (or added).
    fn with_field(t: &ComposeTicket, tag: u8, value: Vec<u8>, key: &PqdsaKeyPair) -> Vec<u8> {
        let mut f = fields(t);
        match f.iter_mut().find(|(t, _)| *t == tag) {
            Some(slot) => slot.1 = value,
            None => f.push((tag, value)),
        }
        sign_body(&body_of(&f), key)
    }

    fn without_field(t: &ComposeTicket, tag: u8, key: &PqdsaKeyPair) -> Vec<u8> {
        let mut f = fields(t);
        f.retain(|(t, _)| *t != tag);
        sign_body(&body_of(&f), key)
    }

    /// The same framing as [`sign_body`], with a magic and a context of the
    /// caller's choosing, for tickets of another kind.
    fn sign_as(magic: &[u8; 4], context: &[u8], body: &[u8], key: &PqdsaKeyPair) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(magic);
        out.extend_from_slice(&VERSION.to_be_bytes());
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(body);
        let mut message = context.to_vec();
        message.extend_from_slice(&out);
        let mut signature = vec![0u8; SIGNATURE_LEN];
        let n = key.sign(&message, &mut signature).unwrap();
        signature.truncate(n);
        out.extend_from_slice(&(signature.len() as u32).to_be_bytes());
        out.extend_from_slice(&signature);
        out
    }

    #[test]
    fn constants_match_the_library() {
        let k = key();
        assert_eq!(ML_DSA_87_SIGNING.signature_len(), SIGNATURE_LEN);
        assert_eq!(public_key_raw(&k).len(), PUBLIC_KEY_LEN);
    }

    #[test]
    fn round_trip_for_every_action() {
        let k = key();
        for word in ["up", "down", "pull", "start", "stop", "restart"] {
            let mut t = ticket();
            t.action = Action::parse(word).unwrap();
            assert_eq!(t.action.as_str(), word);
            assert_eq!(verify(&t.encode_signed(&k), &k), Ok(t));
        }
        let t = recheck();
        assert_eq!(verify(&t.encode_signed(&k), &k), Ok(t));
        let t = status();
        assert_eq!(verify(&t.encode_signed(&k), &k), Ok(t));
    }

    #[test]
    fn action_words() {
        for a in [
            Action::Up,
            Action::Down,
            Action::Pull,
            Action::Start,
            Action::Stop,
            Action::Restart,
            Action::Recheck,
            Action::Status,
        ] {
            assert_eq!(Action::parse(a.as_str()), Some(a));
        }
        for bad in [
            "", "UP", "Up", "up ", " up", "Status", "logs", "exec", "upp", "u\0p",
        ] {
            assert_eq!(Action::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn project_names() {
        let longest = "a".repeat(MAX_PROJECT);
        for ok in ["a", "0", "app", "my-app", "a-b-c", "9lives", &longest] {
            assert!(valid_project(ok), "{ok}");
        }
        let too_long = "a".repeat(MAX_PROJECT + 1);
        for bad in [
            "", "-a", "a-", "A", "aB", "a_b", "a.b", "a b", "a/b", "..", "é", "a\0b", "a\n",
            &too_long,
        ] {
            assert!(!valid_project(bad), "{bad:?}");
        }
    }

    #[test]
    fn target_bounds() {
        let k = key();
        let t = ticket();
        for ok in ["a".to_string(), "t".repeat(MAX_TARGET)] {
            let b = with_field(&t, TAG_TARGET, ok.into_bytes(), &k);
            assert!(verify(&b, &k).is_ok());
        }
        for bad in [
            Vec::new(),
            vec![b't'; MAX_TARGET + 1],
            vec![0xff, 0xfe],
            b"a\0b".to_vec(),
            b"a\nb".to_vec(),
        ] {
            let b = with_field(&t, TAG_TARGET, bad, &k);
            assert_eq!(verify(&b, &k), Err(TicketError::Malformed));
        }
    }

    #[test]
    fn host_bounds() {
        let k = key();
        let t = ticket();
        for ok in ["a".to_string(), "h".repeat(MAX_HOST)] {
            let b = with_field(&t, TAG_HOST, ok.clone().into_bytes(), &k);
            assert_eq!(verify(&b, &k).unwrap().host, ok);
        }
        for bad in [
            Vec::new(),
            vec![b'h'; MAX_HOST + 1],
            vec![0xff, 0xfe],
            b"a\0b".to_vec(),
            b"a\nb".to_vec(),
        ] {
            let b = with_field(&t, TAG_HOST, bad, &k);
            assert_eq!(verify(&b, &k), Err(TicketError::Malformed));
        }
    }

    #[test]
    fn the_host_round_trips_and_is_signed() {
        let k = key();
        for t in [ticket(), recheck(), status()] {
            assert_eq!(verify(&t.encode_signed(&k), &k).unwrap().host, t.host);
            let b = with_field(&t, TAG_HOST, b"other.example.net".to_vec(), &k);
            assert_ne!(verify(&b, &k).unwrap().host, t.host);
        }
    }

    #[test]
    fn port_bounds_and_signed() {
        let k = key();
        for t in [ticket(), recheck(), status()] {
            for ok in [1u16, 22, 65535] {
                let b = with_field(&t, TAG_PORT, ok.to_be_bytes().to_vec(), &k);
                assert_eq!(verify(&b, &k).unwrap().port, ok);
            }
            for bad in [vec![0, 0], Vec::new(), vec![22], vec![0, 0, 22]] {
                let b = with_field(&t, TAG_PORT, bad, &k);
                assert_eq!(verify(&b, &k), Err(TicketError::Malformed));
            }
            // The body's last field, and signed.
            let mut b = t.encode_signed(&k);
            let body_len = u32::from_be_bytes(b[6..10].try_into().unwrap()) as usize;
            assert_eq!(b[8 + body_len..10 + body_len], 2222u16.to_be_bytes());
            b[9 + body_len] ^= 1;
            assert_eq!(verify(&b, &k), Err(TicketError::BadSignature));
        }
    }

    #[test]
    fn status_has_a_project_and_no_approval() {
        let k = key();
        let t = status();
        assert_eq!(
            verify(&without_field(&t, TAG_PROJECT, &k), &k),
            Err(TicketError::Malformed)
        );
        let b = with_field(&t, TAG_APPROVAL_ID, b"approval-1".to_vec(), &k);
        assert_eq!(verify(&b, &k), Err(TicketError::Malformed));
        let b = with_field(&t, TAG_PROJECT, b"-bad".to_vec(), &k);
        assert_eq!(verify(&b, &k), Err(TicketError::Malformed));
        // And no change carries none.
        let b = with_field(&t, TAG_ACTION, b"up".to_vec(), &k);
        assert_eq!(verify(&b, &k), Err(TicketError::Malformed));
    }

    #[test]
    fn an_unknown_action_is_refused() {
        let k = key();
        let t = ticket();
        for bad in [
            Vec::new(),
            b"UP".to_vec(),
            b"logs".to_vec(),
            b"up\0".to_vec(),
            vec![0xff],
        ] {
            let b = with_field(&t, TAG_ACTION, bad, &k);
            assert_eq!(verify(&b, &k), Err(TicketError::Malformed));
        }
    }

    #[test]
    fn project_is_required_except_for_recheck() {
        let k = key();
        for action in [
            Action::Up,
            Action::Down,
            Action::Pull,
            Action::Start,
            Action::Stop,
            Action::Restart,
        ] {
            let t = ComposeTicket { action, ..ticket() };
            assert_eq!(
                verify(&without_field(&t, TAG_PROJECT, &k), &k),
                Err(TicketError::Malformed),
                "{action:?}"
            );
        }
        // And forbidden for `recheck`, even a valid one.
        let b = with_field(&recheck(), TAG_PROJECT, b"app".to_vec(), &k);
        assert_eq!(verify(&b, &k), Err(TicketError::Malformed));
        let b = with_field(&recheck(), TAG_PROJECT, Vec::new(), &k);
        assert_eq!(verify(&b, &k), Err(TicketError::Malformed));
    }

    #[test]
    fn project_bounds() {
        let k = key();
        let t = ticket();
        for ok in ["a".to_string(), "p".repeat(MAX_PROJECT)] {
            let b = with_field(&t, TAG_PROJECT, ok.into_bytes(), &k);
            assert!(verify(&b, &k).is_ok());
        }
        for bad in [
            Vec::new(),
            vec![b'p'; MAX_PROJECT + 1],
            b"-a".to_vec(),
            b"a-".to_vec(),
            b"A".to_vec(),
            b"a_b".to_vec(),
            b"a/b".to_vec(),
            b"..".to_vec(),
            vec![0xc3],
        ] {
            let b = with_field(&t, TAG_PROJECT, bad, &k);
            assert_eq!(verify(&b, &k), Err(TicketError::Malformed));
        }
    }

    #[test]
    fn approval_id_is_required_except_for_recheck() {
        let k = key();
        let t = ticket();
        assert_eq!(
            verify(&without_field(&t, TAG_APPROVAL_ID, &k), &k),
            Err(TicketError::Malformed)
        );
        let b = with_field(&recheck(), TAG_APPROVAL_ID, b"approval-1".to_vec(), &k);
        assert_eq!(verify(&b, &k), Err(TicketError::Malformed));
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
    fn list_sha384_must_be_48_bytes() {
        let k = key();
        let t = ticket();
        for len in [0, 47, 49, 64] {
            let b = with_field(&t, TAG_LIST_SHA384, vec![1; len], &k);
            assert_eq!(verify(&b, &k), Err(TicketError::Malformed), "{len}");
        }
    }

    #[test]
    fn list_size_bounds() {
        let k = key();
        let t = ticket();
        for ok in [1u64, MAX_LIST] {
            let b = with_field(&t, TAG_LIST_SIZE, ok.to_be_bytes().to_vec(), &k);
            assert_eq!(verify(&b, &k).unwrap().list_size, ok);
        }
        for bad in [0u64, MAX_LIST + 1, u64::MAX] {
            let b = with_field(&t, TAG_LIST_SIZE, bad.to_be_bytes().to_vec(), &k);
            assert_eq!(verify(&b, &k), Err(TicketError::Malformed), "{bad}");
        }
        let b = with_field(&t, TAG_LIST_SIZE, vec![0, 0, 0, 1], &k);
        assert_eq!(verify(&b, &k), Err(TicketError::Malformed));
    }

    #[test]
    fn list_rev_is_any_u64_of_8_bytes() {
        let k = key();
        let t = ticket();
        for ok in [0u64, 1, u64::MAX] {
            let b = with_field(&t, TAG_LIST_REV, ok.to_be_bytes().to_vec(), &k);
            assert_eq!(verify(&b, &k).unwrap().list_rev, ok);
        }
        for len in [0, 4, 7, 9] {
            let b = with_field(&t, TAG_LIST_REV, vec![0; len], &k);
            assert_eq!(verify(&b, &k), Err(TicketError::Malformed), "{len}");
        }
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
    fn every_required_field_is_required() {
        let k = key();
        for t in [ticket(), recheck(), status()] {
            for tag in [
                TAG_TARGET,
                TAG_HOST,
                TAG_PORT,
                TAG_ACTION,
                TAG_LIST_SHA384,
                TAG_LIST_SIZE,
                TAG_LIST_REV,
                TAG_TICKET_ID,
                TAG_NOT_BEFORE,
                TAG_EXPIRES,
            ] {
                let b = without_field(&t, tag, &k);
                assert_eq!(verify(&b, &k), Err(TicketError::Malformed), "{tag}");
            }
        }
    }

    #[test]
    fn unknown_and_duplicate_tags_are_refused() {
        let k = key();
        let t = ticket();
        for tag in [0x00, 0x0d, 0x7f, 0xff] {
            let mut f = fields(&t);
            f.push((tag, vec![1]));
            let b = sign_body(&body_of(&f), &k);
            assert_eq!(verify(&b, &k), Err(TicketError::Malformed), "{tag}");
        }
        for tag in [
            TAG_TARGET,
            TAG_ACTION,
            TAG_PROJECT,
            TAG_LIST_SHA384,
            TAG_LIST_SIZE,
            TAG_LIST_REV,
            TAG_TICKET_ID,
            TAG_NOT_BEFORE,
            TAG_EXPIRES,
            TAG_APPROVAL_ID,
            TAG_HOST,
            TAG_PORT,
        ] {
            let mut f = fields(&t);
            let again = f.iter().find(|(t, _)| *t == tag).unwrap().clone();
            f.push(again);
            let b = sign_body(&body_of(&f), &k);
            assert_eq!(verify(&b, &k), Err(TicketError::Malformed), "{tag}");
        }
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
    fn an_install_ticket_is_not_a_compose_ticket() {
        // The same fields, the same key and the install ticket's magic and
        // context: refused by the magic, before the signature is looked at.
        let k = key();
        let body = ticket().encode_body();
        let install = sign_as(b"FWIT", b"ferrowarden-install ticket v1\0", &body, &k);
        assert_eq!(verify(&install, &k), Err(TicketError::Malformed));
    }

    #[test]
    fn the_context_keeps_the_kinds_apart() {
        // Our magic but the install ticket's context: the signature is not
        // ours, so a signature made for an install ticket cannot be reused.
        let k = key();
        let body = ticket().encode_body();
        let other = sign_as(MAGIC, b"ferrowarden-install ticket v1\0", &body, &k);
        assert_eq!(verify(&other, &k), Err(TicketError::BadSignature));
        // And with our own context it is a ticket.
        let own = sign_as(MAGIC, SIGN_CONTEXT, &body, &k);
        assert!(verify(&own, &k).is_ok());
        // The two contexts and magics really are different.
        assert_ne!(SIGN_CONTEXT, b"ferrowarden-install ticket v1\0");
        assert_ne!(MAGIC, b"FWIT");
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
        let good = ticket().encode_signed(&k);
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
            ComposeTicket::verify(&b, &[0u8; 32], NOW),
            Err(TicketError::BadSignature)
        );
        assert_eq!(
            ComposeTicket::verify(&b, &[], NOW),
            Err(TicketError::BadSignature)
        );
    }

    #[test]
    fn time_window() {
        let k = key();
        let t = ticket();
        let b = t.encode_signed(&k);
        let at = |now| ComposeTicket::verify(&b, &public_key_raw(&k), now);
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
