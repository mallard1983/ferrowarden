//! The hash of Ferrowarden's own constructions, in one place.
//!
//! Everything Ferrowarden hashes for itself uses SHA-384 (CNSA 2.0 lists
//! SHA-384 and SHA-512): token and session digests, the approval link digest,
//! the notification form MAC, fingerprints, the KV secret ids and the internal
//! CA's publication record. Formats Ferrowarden does not own keep their own
//! hash (Bitwarden's `EncString` and key derivation, TOTP), and each such use
//! says so where it is made.
//!
//! A hash that is **stored** carries the name of its algorithm,
//! `<algorithm>:<lowercase hex>` ([`Tagged`]), so the algorithm can change
//! without making existing files unreadable.

use sha2::{Digest as _, Sha256, Sha384};
use std::fmt;

/// The length of a SHA-384 digest in bytes.
pub const LEN: usize = 48;

/// A SHA-384 digest.
pub type Digest = [u8; LEN];

/// SHA-384 of `bytes`.
pub fn sha384(bytes: &[u8]) -> Digest {
    Sha384::digest(bytes).into()
}

/// Lowercase hex, two digits per byte.
pub fn hex(bytes: &[u8]) -> String {
    use fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
}

/// Lowercase hex of the SHA-384 of `bytes`.
pub fn sha384_hex(bytes: &[u8]) -> String {
    hex(&sha384(bytes))
}

/// An algorithm a stored hash may name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Algorithm {
    /// Read only: what releases up to 0.3.x wrote. Never written.
    Sha256,
    Sha384,
}

impl Algorithm {
    /// The name used in the tag.
    pub fn name(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Sha384 => "sha384",
        }
    }

    /// Lowercase hex of the hash of `bytes` under this algorithm.
    pub fn hex_of(self, bytes: &[u8]) -> String {
        match self {
            Self::Sha256 => hex(&Sha256::digest(bytes)),
            Self::Sha384 => sha384_hex(bytes),
        }
    }

    fn hex_len(self) -> usize {
        match self {
            Self::Sha256 => 64,
            Self::Sha384 => 96,
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        match name {
            "sha256" => Some(Self::Sha256),
            "sha384" => Some(Self::Sha384),
            _ => None,
        }
    }
}

/// A stored hash: `<algorithm>:<lowercase hex>`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Tagged {
    algorithm: Algorithm,
    hex: String,
}

impl Tagged {
    /// The SHA-384 of `bytes`: what is written from now on.
    pub fn new(bytes: &[u8]) -> Self {
        Self::of(Algorithm::Sha384, bytes)
    }

    /// The hash of `bytes` under `algorithm`, to compare with a stored one.
    pub fn of(algorithm: Algorithm, bytes: &[u8]) -> Self {
        Self {
            algorithm,
            hex: algorithm.hex_of(bytes),
        }
    }

    /// Read a stored hash. `bare` is the algorithm of a value written before
    /// hashes were tagged (plain hex), or `None` where every value is tagged.
    /// The hex must be lowercase and of the algorithm's length; anything else
    /// is `None`, so a damaged or hand-edited value is refused, not guessed.
    pub fn parse(text: &str, bare: Option<Algorithm>) -> Option<Self> {
        let (algorithm, hex) = match text.split_once(':') {
            Some((name, hex)) => (Algorithm::from_name(name)?, hex),
            None => (bare?, text),
        };
        let ok = hex.len() == algorithm.hex_len()
            && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        ok.then(|| Self {
            algorithm,
            hex: hex.to_string(),
        })
    }

    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }
}

impl fmt::Display for Tagged {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.algorithm.name(), self.hex)
    }
}

#[cfg(test)]
mod tests;
