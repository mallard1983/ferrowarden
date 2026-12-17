//! age v1 encryption ([c2sp.org/age]) to `mlkem768x25519` recipients only:
//! the hybrid post-quantum recipient type of age 1.3, ML-KEM-768 with X25519
//! (X-Wing). Files written here decrypt with stock `age` 1.3 or later and an
//! `age-keygen -pq` identity. Ferrowarden only encrypts: it holds the public
//! keys, never an identity, so it cannot read what it has uploaded.
//!
//! Built from the specifications, on aws-lc-rs (ML-KEM-768, X25519, SHA3-256,
//! ChaCha20-Poly1305, the random numbers) and the RustCrypto HKDF and HMAC
//! already in use: the Rust `age` crate has no `mlkem768x25519` recipient.
//!
//! - The stanza: HPKE `SealBase` ([RFC 9180]) with the KEM MLKEM768-X25519
//!   ([draft-ietf-hpke-pq-03], KEM id `0x647a`), HKDF-SHA256 and
//!   ChaCha20Poly1305, `info = "age-encryption.org/mlkem768x25519"`.
//! - The KEM: ML-KEM-768 and X25519 shares combined with SHA3-256 over
//!   `ss_mlkem || ss_x25519 || ct_x25519 || pk_x25519 || "\.//^\"`.
//!
//! The tests decrypt the age test kit's hybrid vectors with a test-only
//! identity, so the key schedule is checked against files other
//! implementations made.
//!
//! [c2sp.org/age]: https://c2sp.org/age
//! [RFC 9180]: https://www.rfc-editor.org/rfc/rfc9180.html
//! [draft-ietf-hpke-pq-03]: https://datatracker.ietf.org/doc/html/draft-ietf-hpke-pq-03

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use aws_lc_rs::agreement::{self, PrivateKey, UnparsedPublicKey, X25519};
use aws_lc_rs::digest::{self, SHA3_256};
use aws_lc_rs::kem::{EncapsulationKey, ML_KEM_768};
use base64::engine::general_purpose::STANDARD_NO_PAD;
use base64::Engine as _;
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use super::bech32;

/// The Bech32 prefix of a recipient.
pub const RECIPIENT_HRP: &str = "age1pq";
/// The stanza's type, its first argument.
pub const STANZA_TYPE: &str = "mlkem768x25519";
/// The HPKE `info` of the stanza.
const INFO: &[u8] = b"age-encryption.org/mlkem768x25519";
/// ML-KEM-768's encapsulation key and ciphertext, X25519's key and share.
pub(crate) const MLKEM_PK_LEN: usize = 1184;
pub(crate) const MLKEM_CT_LEN: usize = 1088;
pub(crate) const X25519_LEN: usize = 32;
/// A recipient: the ML-KEM-768 key, then the X25519 key.
pub const RECIPIENT_LEN: usize = MLKEM_PK_LEN + X25519_LEN;
/// The encapsulated key, the stanza's second argument.
pub const ENC_LEN: usize = MLKEM_CT_LEN + X25519_LEN;

/// FIPS 203's modulus check of an ML-KEM encapsulation key: each 12-bit
/// coefficient of its vector (all but its last 32 bytes, the seed) is below
/// q = 3329.
fn mlkem_modulus_check(ek: &[u8]) -> bool {
    let vector = &ek[..ek.len() - 32];
    vector.as_chunks::<3>().0.iter().all(|b| {
        let (b0, b1, b2) = (u16::from(b[0]), u16::from(b[1]), u16::from(b[2]));
        let first = b0 | ((b1 & 0x0f) << 8);
        let second = (b1 >> 4) | (b2 << 4);
        first < 3329 && second < 3329
    })
}

/// The X-Wing combiner's label, `\.//^\`.
pub(crate) const XWING_LABEL: &[u8] = b"\\.//^\\";
/// HPKE's suite id: "HPKE", the KEM (0x647a), HKDF-SHA256 (1),
/// ChaCha20Poly1305 (3).
pub(crate) const SUITE_ID: &[u8] = b"HPKE\x64\x7a\x00\x01\x00\x03";
/// The payload is encrypted in chunks of this many bytes.
pub(crate) const CHUNK: usize = 64 * 1024;
const FILE_KEY_LEN: usize = 16;
const PAYLOAD_NONCE_LEN: usize = 16;

/// Why a recipient was refused, or encryption failed. Never carries key
/// material.
#[derive(Debug)]
pub struct Error(String);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

/// An `age1pq1…` recipient: a public key, safe to show.
#[derive(Clone, PartialEq, Eq)]
pub struct Recipient {
    mlkem: Vec<u8>,
    x25519: [u8; X25519_LEN],
}

impl std::fmt::Debug for Recipient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Recipient({})", self.short())
    }
}

impl Recipient {
    /// Parse an `age1pq1…` string (the output of `age-keygen -pq -y`).
    pub fn parse(s: &str) -> Result<Self, Error> {
        let (hrp, data) =
            bech32::decode(s.trim()).map_err(|e| Error(format!("not an age recipient: {e}")))?;
        if hrp != RECIPIENT_HRP {
            return Err(Error(format!(
                "not a post-quantum age recipient: it starts with `{hrp}1`, not `{RECIPIENT_HRP}1` (make one with `age-keygen -pq`)"
            )));
        }
        Self::from_bytes(&data)
    }

    pub(crate) fn from_bytes(data: &[u8]) -> Result<Self, Error> {
        if data.len() != RECIPIENT_LEN {
            return Err(Error(format!(
                "an age1pq recipient holds {RECIPIENT_LEN} bytes, this one {}",
                data.len()
            )));
        }
        let (mlkem, x25519) = data.split_at(MLKEM_PK_LEN);
        // ML-KEM's encapsulation-key check (FIPS 203, 7.2) is made here, so a
        // bad key is refused at start, not at the first upload: aws-lc takes
        // a key whose coefficients are out of range.
        if !mlkem_modulus_check(mlkem) || EncapsulationKey::new(&ML_KEM_768, mlkem).is_err() {
            return Err(Error(
                "the recipient's ML-KEM-768 key is not valid".to_string(),
            ));
        }
        Ok(Self {
            mlkem: mlkem.to_vec(),
            x25519: x25519.try_into().expect("split at the length"),
        })
    }

    /// The recipient as `age1pq1…`.
    pub fn encode(&self) -> String {
        let mut data = self.mlkem.clone();
        data.extend_from_slice(&self.x25519);
        bech32::encode(RECIPIENT_HRP, &data)
    }

    /// A short form for logs and the status: the start and the end.
    pub fn short(&self) -> String {
        let full = self.encode();
        format!("{}…{}", &full[..12], &full[full.len() - 8..])
    }

    /// HPKE `SealBase` of `file_key` to this recipient: the encapsulated key
    /// and the ciphertext.
    fn seal(&self, file_key: &[u8]) -> Result<(Vec<u8>, Vec<u8>), Error> {
        let fail = |what: &str| Error(format!("the {what} failed"));
        let ek = EncapsulationKey::new(&ML_KEM_768, &self.mlkem)
            .map_err(|_| fail("ML-KEM-768 key check"))?;
        let (ct_m, ss_m) = ek
            .encapsulate()
            .map_err(|_| fail("ML-KEM-768 encapsulation"))?;
        let eph = PrivateKey::generate(&X25519).map_err(|_| fail("X25519 key generation"))?;
        let ct_x = eph
            .compute_public_key()
            .map_err(|_| fail("X25519 public key"))?;
        // An all-zero X25519 result (a low-order key) is refused by aws-lc.
        let ss_x = agreement::agree(
            &eph,
            UnparsedPublicKey::new(&X25519, &self.x25519),
            (),
            |k| Ok(Zeroizing::new(k.to_vec())),
        )
        .map_err(|()| fail("X25519 agreement"))?;
        let ss = combine(ss_m.as_ref(), &ss_x, ct_x.as_ref(), &self.x25519);
        let (key, nonce) = key_schedule(&ss);
        let mut body = file_key.to_vec();
        aead(key.as_ref())?
            .seal_in_place_append_tag(
                Nonce::try_assume_unique_for_key(&nonce).map_err(|_| fail("nonce"))?,
                Aad::empty(),
                &mut body,
            )
            .map_err(|_| fail("stanza encryption"))?;
        let mut enc = ct_m.as_ref().to_vec();
        enc.extend_from_slice(ct_x.as_ref());
        if enc.len() != ENC_LEN {
            return Err(fail("encapsulation (wrong length)"));
        }
        Ok((enc, body))
    }
}

/// The X-Wing combiner: the KEM's shared secret.
pub(crate) fn combine(ss_m: &[u8], ss_x: &[u8], ct_x: &[u8], pk_x: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut ctx = digest::Context::new(&SHA3_256);
    for part in [ss_m, ss_x, ct_x, pk_x, XWING_LABEL] {
        ctx.update(part);
    }
    Zeroizing::new(ctx.finish().as_ref().to_vec())
}

/// `salt` `None` is HKDF's absent salt, which RFC 5869 defines as the same
/// as the empty salt the specifications write.
fn labeled_extract(salt: Option<&[u8]>, label: &[u8], ikm: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut labeled = b"HPKE-v1".to_vec();
    labeled.extend_from_slice(SUITE_ID);
    labeled.extend_from_slice(label);
    labeled.extend_from_slice(ikm);
    let (prk, _) = Hkdf::<Sha256>::extract(salt, &labeled);
    Zeroizing::new(prk.to_vec())
}

fn labeled_expand(prk: &[u8], label: &[u8], info: &[u8], out: &mut [u8]) {
    let mut labeled = u16::try_from(out.len())
        .expect("HPKE lengths fit two bytes")
        .to_be_bytes()
        .to_vec();
    labeled.extend_from_slice(b"HPKE-v1");
    labeled.extend_from_slice(SUITE_ID);
    labeled.extend_from_slice(label);
    labeled.extend_from_slice(info);
    Hkdf::<Sha256>::from_prk(prk)
        .expect("a SHA-256 PRK")
        .expand(&labeled, out)
        .expect("HPKE lengths are within HKDF's limit");
}

/// HPKE's key schedule in the base mode (no PSK): the AEAD key and its base
/// nonce, for `info`.
pub(crate) fn key_schedule(shared_secret: &[u8]) -> (Zeroizing<[u8; 32]>, [u8; 12]) {
    let psk_id_hash = labeled_extract(None, b"psk_id_hash", b"");
    let info_hash = labeled_extract(None, b"info_hash", INFO);
    let mut context = vec![0u8]; // mode_base
    context.extend_from_slice(&psk_id_hash);
    context.extend_from_slice(&info_hash);
    let secret = labeled_extract(Some(shared_secret), b"secret", b"");
    let mut key = Zeroizing::new([0u8; 32]);
    labeled_expand(&secret, b"key", &context, key.as_mut());
    let mut nonce = [0u8; 12];
    labeled_expand(&secret, b"base_nonce", &context, &mut nonce);
    (key, nonce)
}

pub(crate) fn aead(key: &[u8]) -> Result<LessSafeKey, Error> {
    UnboundKey::new(&CHACHA20_POLY1305, key)
        .map(LessSafeKey::new)
        .map_err(|_| Error("the ChaCha20-Poly1305 key was refused".to_string()))
}

/// HKDF-SHA-256 with a 32-byte output, as age uses it.
/// HKDF-SHA256 to 32 bytes; `salt` `None` is the empty salt (RFC 5869).
pub(crate) fn hkdf32(salt: Option<&[u8]>, ikm: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(salt, ikm)
        .expand(info, out.as_mut())
        .expect("32 bytes is within HKDF's limit");
    out
}

/// The header MAC over `header` (which ends with `---`).
pub(crate) fn header_mac(file_key: &[u8], header: &[u8]) -> [u8; 32] {
    let key = hkdf32(None, file_key, b"header");
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key.as_ref()).expect("HMAC takes any key length");
    mac.update(header);
    mac.finalize().into_bytes().into()
}

/// The 12-byte STREAM nonce of chunk `counter`.
pub(crate) fn chunk_nonce(counter: u64, last: bool) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[3..11].copy_from_slice(&counter.to_be_bytes());
    nonce[11] = u8::from(last);
    nonce
}

/// Encrypt `plaintext` into a binary age file that each of `recipients` can
/// open.
pub fn encrypt(recipients: &[Recipient], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
    if recipients.is_empty() {
        return Err(Error("no recipient to encrypt to".to_string()));
    }
    let mut file_key = Zeroizing::new([0u8; FILE_KEY_LEN]);
    aws_lc_rs::rand::fill(file_key.as_mut())
        .map_err(|_| Error("no random numbers for the file key".to_string()))?;

    let mut out = b"age-encryption.org/v1\n".to_vec();
    for recipient in recipients {
        let (enc, body) = recipient.seal(file_key.as_ref())?;
        out.extend_from_slice(b"-> ");
        out.extend_from_slice(STANZA_TYPE.as_bytes());
        out.push(b' ');
        out.extend_from_slice(STANDARD_NO_PAD.encode(&enc).as_bytes());
        out.push(b'\n');
        let body = STANDARD_NO_PAD.encode(&body);
        // The body wraps at 64 columns and ends with a shorter line, which
        // may be empty.
        let mut rest = body.as_bytes();
        loop {
            let (line, tail) = rest.split_at(rest.len().min(64));
            out.extend_from_slice(line);
            out.push(b'\n');
            rest = tail;
            if line.len() < 64 {
                break;
            }
        }
    }
    out.extend_from_slice(b"---");
    let mac = header_mac(file_key.as_ref(), &out);
    out.push(b' ');
    out.extend_from_slice(STANDARD_NO_PAD.encode(mac).as_bytes());
    out.push(b'\n');

    let nonce: [u8; PAYLOAD_NONCE_LEN] =
        aws_lc_rs::rand::generate(&aws_lc_rs::rand::SystemRandom::new())
            .map_err(|_| Error("no random numbers for the payload nonce".to_string()))?
            .expose();
    out.extend_from_slice(&nonce);
    let key = aead(hkdf32(Some(&nonce), file_key.as_ref(), b"payload").as_ref())?;
    // An empty payload is one empty final chunk.
    let chunks: Vec<&[u8]> = if plaintext.is_empty() {
        vec![&[]]
    } else {
        plaintext.chunks(CHUNK).collect()
    };
    let last = chunks.len() - 1;
    out.reserve(plaintext.len() + chunks.len() * 16);
    for (i, chunk) in chunks.into_iter().enumerate() {
        let mut sealed = chunk.to_vec();
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(chunk_nonce(i as u64, i == last)),
            Aad::empty(),
            &mut sealed,
        )
        .map_err(|_| Error("payload encryption failed".to_string()))?;
        out.extend_from_slice(&sealed);
    }
    Ok(out)
}

pub mod decrypt;

#[cfg(test)]
pub(crate) mod tests;
