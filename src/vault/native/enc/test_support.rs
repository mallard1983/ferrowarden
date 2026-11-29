//! Encryption for tests only: the production binary never encrypts.
use super::*;
use cbc::cipher::BlockModeEncrypt;

/// Type 2 encryption under `key`, with a fresh random IV, as the vault
/// writes it.
pub fn encrypt2(key: &SymKey, plain: &[u8]) -> String {
    let mut iv = [0u8; 16];
    getrandom::fill(&mut iv).expect("the OS random generator failed in a test");
    encrypt2_with_iv(key, iv, plain)
}

/// [`encrypt2`] with a given IV: for the known-answer tests only, whose IVs
/// come from the vector file.
pub fn encrypt2_with_iv(key: &SymKey, iv: [u8; 16], plain: &[u8]) -> String {
    let mut ct = plain.to_vec();
    ct.resize(plain.len() + AES_BLOCK, 0);
    let len = cbc::Encryptor::<Aes256>::new(&(*key.enc).into(), &iv.into())
        .encrypt_padded::<Pkcs7>(&mut ct, plain.len())
        .unwrap()
        .len();
    ct.truncate(len);
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&*key.mac).unwrap();
    mac.update(&iv);
    mac.update(&ct);
    let mac = mac.finalize().into_bytes();
    format!(
        "2.{}|{}|{}",
        STANDARD.encode(iv),
        STANDARD.encode(ct),
        STANDARD.encode(mac)
    )
}

/// A stand-in key per `seed`: the same seed gives the same key within one test
/// run, different seeds give different keys, and the bytes themselves are
/// random per run (no key is a literal in the source).
pub fn key(seed: u8) -> SymKey {
    static BASE: std::sync::OnceLock<[u8; 64]> = std::sync::OnceLock::new();
    let base = BASE.get_or_init(crate::test_values::random_bytes::<64>);
    let bytes: Vec<u8> = base.iter().map(|b| b.wrapping_add(seed)).collect();
    SymKey::from_slice(&bytes).unwrap()
}
