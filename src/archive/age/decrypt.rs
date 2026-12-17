//! Decrypting age files to `mlkem768x25519` identities, for the audit review
//! (`ferrowarden audit`). The server never decrypts: it holds recipients
//! only. This runs where the reviewer keeps the identity.
//!
//! The format checks follow age v1 (age-encryption.org/v1) and are checked
//! against the age test kit's hybrid vectors (`tests.rs`): a header that is
//! not canonical, a stanza for this identity that does not open, a wrong MAC
//! or a changed payload chunk is refused, never read around.

use std::fmt;

use aws_lc_rs::aead::{Aad, Nonce};
use aws_lc_rs::agreement::{self, PrivateKey, UnparsedPublicKey, X25519};
use base64::engine::general_purpose::STANDARD_NO_PAD;
use base64::Engine as _;
use ml_kem::{Decapsulate, DecapsulationKey768};
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use zeroize::Zeroizing;

use super::{
    aead, bech32, chunk_nonce, combine, header_mac, hkdf32, key_schedule, CHUNK, ENC_LEN,
    FILE_KEY_LEN, MLKEM_CT_LEN, PAYLOAD_NONCE_LEN, STANZA_TYPE,
};

/// The human-readable part of an identity, as bech32 decodes it.
const IDENTITY_HRP: &str = "age-secret-key-pq-";

/// The most header bytes read before the MAC line: a header for a few
/// recipients is a few kilobytes.
const MAX_HEADER: usize = 1024 * 1024;

/// An `AGE-SECRET-KEY-PQ-1…` identity: the 32-byte seed X-Wing expands into
/// the ML-KEM-768 decapsulation key and the X25519 private key.
pub struct Identity {
    mlkem: DecapsulationKey768,
    x25519: Zeroizing<[u8; 32]>,
    x25519_public: Vec<u8>,
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Identity([redacted])")
    }
}

/// Why an identity or an identity file was refused. Never holds key text.
#[derive(Debug, PartialEq, Eq)]
pub struct IdentityError(pub String);

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Identity {
    /// One identity line.
    pub fn parse(s: &str) -> Result<Self, IdentityError> {
        if s.starts_with("AGE-SECRET-KEY-1") {
            return Err(IdentityError(
                "an X25519 age identity: the archive is encrypted to post-quantum identities only (age-keygen -pq)".into(),
            ));
        }
        let (hrp, seed) = bech32::decode(s)
            .map_err(|_| IdentityError("not an age identity (bad encoding)".into()))?;
        let seed = Zeroizing::new(seed);
        if hrp != IDENTITY_HRP {
            return Err(IdentityError(
                "not an age post-quantum identity (AGE-SECRET-KEY-PQ-1...)".into(),
            ));
        }
        let seed: &[u8; 32] = seed
            .as_slice()
            .try_into()
            .map_err(|_| IdentityError("an identity's seed is 32 bytes".into()))?;
        Self::from_seed(seed)
    }

    /// The identities in an identity file as `age-keygen` writes it: one per
    /// line, `#` comments and blank lines skipped. At least one.
    pub fn parse_file(text: &str) -> Result<Vec<Self>, IdentityError> {
        let mut out = Vec::new();
        for (n, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            out.push(Self::parse(line).map_err(|e| IdentityError(format!("line {}: {e}", n + 1)))?);
        }
        if out.is_empty() {
            return Err(IdentityError("the identity file holds no identity".into()));
        }
        Ok(out)
    }

    pub(crate) fn from_seed(seed: &[u8; 32]) -> Result<Self, IdentityError> {
        let mut expanded = Zeroizing::new([0u8; 96]);
        let mut xof = Shake256::default();
        xof.update(seed);
        xof.finalize_xof().read(expanded.as_mut());
        let d_z = ml_kem::Seed::try_from(&expanded[..64])
            .map_err(|_| IdentityError("the ML-KEM seed is 64 bytes".into()))?;
        let mlkem = DecapsulationKey768::from_seed(d_z);
        let mut x25519 = Zeroizing::new([0u8; 32]);
        x25519.copy_from_slice(&expanded[64..]);
        let made = || IdentityError("the X25519 key could not be made".into());
        let x25519_public = PrivateKey::from_private_key(&X25519, x25519.as_ref())
            .map_err(|_| made())?
            .compute_public_key()
            .map_err(|_| made())?
            .as_ref()
            .to_vec();
        Ok(Self {
            mlkem,
            x25519,
            x25519_public,
        })
    }

    /// The recipient this identity decrypts for (`age-keygen -y`).
    #[cfg(test)]
    pub(crate) fn recipient(&self) -> super::Recipient {
        use ml_kem::KeyExport as _;
        let mut bytes = self.mlkem.encapsulation_key().to_bytes().to_vec();
        bytes.extend_from_slice(&self.x25519_public);
        super::Recipient::from_bytes(&bytes).expect("a key made from a seed is valid")
    }

    /// HPKE `OpenBase` of one stanza: `Ok(None)` when it is not of this
    /// type or does not open for this identity, `Err` when a stanza of this
    /// type breaks the format.
    fn unwrap(&self, args: &[&str], body: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>, Failure> {
        if args.first() != Some(&STANZA_TYPE) {
            return Ok(None);
        }
        if args.len() != 2 {
            return Err(Failure::Header);
        }
        let enc = STANDARD_NO_PAD
            .decode(args[1])
            .map_err(|_| Failure::Header)?;
        if enc.len() != ENC_LEN || body.len() != FILE_KEY_LEN + 16 {
            return Err(Failure::Header);
        }
        let (ct_m, ct_x) = enc.split_at(MLKEM_CT_LEN);
        let ct_m = ml_kem::ml_kem_768::Ciphertext::try_from(ct_m).map_err(|_| Failure::Header)?;
        let ss_m = self.mlkem.decapsulate(&ct_m);
        let private = PrivateKey::from_private_key(&X25519, self.x25519.as_ref())
            .map_err(|_| Failure::Header)?;
        // aws-lc refuses an all-zero X25519 result (a low-order share): a
        // header failure.
        let ss_x = agreement::agree(
            &private,
            UnparsedPublicKey::new(&X25519, ct_x),
            Failure::Header,
            |k| Ok(Zeroizing::new(k.to_vec())),
        )?;
        let ss = combine(ss_m.as_slice(), &ss_x, ct_x, &self.x25519_public);
        let (key, nonce) = key_schedule(&ss);
        let mut buf = Zeroizing::new(body.to_vec());
        let aead = aead(key.as_ref()).map_err(|_| Failure::Header)?;
        match aead.open_in_place(Nonce::assume_unique_for_key(nonce), Aad::empty(), &mut buf) {
            Ok(file_key) => Ok(Some(Zeroizing::new(file_key.to_vec()))),
            Err(_) => Ok(None),
        }
    }
}

/// Why a file did not decrypt.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Failure {
    /// The header is not a valid age v1 header, or its MAC does not match.
    Header,
    /// No stanza is for any of the identities.
    NoMatch,
    /// The payload was changed, cut off or extended.
    Payload,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Failure::Header => "the age header is not valid or was changed",
            Failure::NoMatch => "not encrypted to any of the identities",
            Failure::Payload => "the encrypted payload was changed, cut off or extended",
        })
    }
}

/// Decrypt a binary age file with any of `identities`: the plaintext.
pub fn decrypt(identities: &[Identity], file: &[u8]) -> Result<Vec<u8>, Failure> {
    decrypt_with_key(identities, file).map(|(_, plaintext)| plaintext)
}

/// [`decrypt`], also giving the file key (for the test kit's vectors).
pub(crate) fn decrypt_with_key(
    identities: &[Identity],
    file: &[u8],
) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), Failure> {
    // The header: lines up to and including the MAC line.
    let mut lines: Vec<(usize, &str)> = Vec::new();
    let mut at = 0;
    loop {
        if at >= MAX_HEADER.min(file.len()) {
            return Err(Failure::Header);
        }
        let end = file[at..]
            .iter()
            .position(|&b| b == b'\n')
            .ok_or(Failure::Header)?;
        let line = std::str::from_utf8(&file[at..at + end]).map_err(|_| Failure::Header)?;
        lines.push((at, line));
        at += end + 1;
        if line.starts_with("---") {
            break;
        }
    }
    if lines[0].1 != "age-encryption.org/v1" {
        return Err(Failure::Header);
    }
    let last = lines.len() - 1;
    let mut file_key: Option<Zeroizing<Vec<u8>>> = None;
    let mut i = 1;
    let mut stanzas = 0;
    while i < last && lines[i].1.starts_with("-> ") {
        let args: Vec<&str> = lines[i].1[3..].split(' ').collect();
        if args
            .iter()
            .any(|a| a.is_empty() || !a.bytes().all(|b| (33..=126).contains(&b)))
        {
            return Err(Failure::Header);
        }
        i += 1;
        // The body: full 64-column lines, then one shorter (maybe empty).
        let mut body = String::new();
        loop {
            if i >= last {
                return Err(Failure::Header);
            }
            let line = lines[i].1;
            if line.starts_with("-> ") || line.len() > 64 {
                return Err(Failure::Header);
            }
            body.push_str(line);
            i += 1;
            if line.len() < 64 {
                break;
            }
        }
        let body = STANDARD_NO_PAD.decode(&body).map_err(|_| Failure::Header)?;
        stanzas += 1;
        for identity in identities {
            if let Some(key) = identity.unwrap(&args, &body)? {
                if file_key.is_none() {
                    file_key = Some(key);
                }
                break;
            }
        }
    }
    if stanzas == 0 || i != last {
        return Err(Failure::Header);
    }
    let file_key = file_key.ok_or(Failure::NoMatch)?;
    if file_key.len() != FILE_KEY_LEN {
        return Err(Failure::Header);
    }
    let (mac_at, mac_line) = lines[last];
    let mac = mac_line
        .strip_prefix("--- ")
        .and_then(|m| STANDARD_NO_PAD.decode(m).ok())
        .ok_or(Failure::Header)?;
    if mac != header_mac(&file_key, &file[..mac_at + 3]) {
        return Err(Failure::Header);
    }

    let payload = &file[at..];
    if payload.len() < PAYLOAD_NONCE_LEN {
        return Err(Failure::Payload);
    }
    let (nonce, chunks) = payload.split_at(PAYLOAD_NONCE_LEN);
    let key =
        aead(hkdf32(Some(nonce), &file_key, b"payload").as_ref()).map_err(|_| Failure::Payload)?;
    let sealed: Vec<&[u8]> = chunks.chunks(CHUNK + 16).collect();
    if sealed.is_empty() {
        return Err(Failure::Payload);
    }
    let mut plaintext = Vec::with_capacity(chunks.len());
    for (n, chunk) in sealed.iter().enumerate() {
        let last_chunk = n == sealed.len() - 1;
        let mut buf = chunk.to_vec();
        let open = key
            .open_in_place(
                Nonce::assume_unique_for_key(chunk_nonce(n as u64, last_chunk)),
                Aad::empty(),
                &mut buf,
            )
            .map_err(|_| Failure::Payload)?;
        // Only a payload with nothing in it has an empty (final) chunk.
        if open.is_empty() && n != 0 {
            return Err(Failure::Payload);
        }
        plaintext.extend_from_slice(open);
    }
    Ok((file_key, plaintext))
}
