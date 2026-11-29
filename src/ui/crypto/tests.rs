use super::*;
use crate::test_values::random_secret;

// Known-answer vectors, kept in testdata/vectors.json (not in the source). The
// master keys are the Bitwarden SDK's own test vectors (bitwarden/sdk-internal,
// crates/bitwarden-crypto/src/keys/kdf.rs: `test_master_key_derive_pbkdf2` and
// `test_master_key_derive_argon2`; password "67t9b5g67$%Dh89n", email
// "test_key"). The same PBKDF2 value reproduces with Python:
//   hashlib.pbkdf2_hmac("sha256", password, b"test_key", 10000, 32)
// and the authentication hashes with
//   base64.b64encode(hashlib.pbkdf2_hmac("sha256", master_key, password, 1, 32))
use serde_json::Value;

fn vectors() -> Value {
    // Known-answer vectors: Bitwarden SDK test vectors plus Python-computed ones.
    serde_json::from_str(include_str!("testdata/vectors.json")).unwrap()
}

fn text(v: &Value, key: &str) -> String {
    v[key].as_str().unwrap().to_string()
}

fn key_bytes(v: &Value) -> [u8; 32] {
    let bytes: Vec<u8> = v["master_key"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| u8::try_from(b.as_u64().unwrap()).unwrap())
        .collect();
    bytes.try_into().unwrap()
}

fn pbkdf2() -> Kdf {
    Kdf::Pbkdf2 {
        iterations: u32::try_from(vectors()["pbkdf2"]["iterations"].as_u64().unwrap()).unwrap(),
    }
}

fn argon2() -> Kdf {
    let v = vectors();
    let n = |k: &str| u32::try_from(v["argon2id"][k].as_u64().unwrap()).unwrap();
    Kdf::Argon2id {
        memory_mib: n("memory_mib"),
        iterations: n("iterations"),
        parallelism: n("parallelism"),
    }
}

#[test]
fn pbkdf2_master_key_matches_the_bitwarden_sdk_vector() {
    let v = vectors();
    let key = master_key(
        text(&v, "password").as_bytes(),
        &text(&v, "email"),
        pbkdf2(),
    )
    .unwrap();
    assert_eq!(*key, key_bytes(&v["pbkdf2"]));
}

#[test]
fn argon2id_master_key_matches_the_bitwarden_sdk_vector() {
    let v = vectors();
    let key = master_key(
        text(&v, "password").as_bytes(),
        &text(&v, "email"),
        argon2(),
    )
    .unwrap();
    assert_eq!(*key, key_bytes(&v["argon2id"]));
}

#[test]
fn auth_hash_vectors() {
    let v = vectors();
    let (password, email) = (text(&v, "password"), text(&v, "email"));
    assert_eq!(
        auth_hash(&password, &email, pbkdf2()).unwrap().as_str(),
        text(&v["pbkdf2"], "auth_hash")
    );
    assert_eq!(
        auth_hash(&password, &email, argon2()).unwrap().as_str(),
        text(&v["argon2id"], "auth_hash")
    );
}

#[test]
fn email_is_trimmed_and_lowercased_before_it_is_the_salt() {
    // Python: pbkdf2_hmac("sha256", password, b"admin@example.test", 5000, 32)
    //   = ce28e87b...5c5214; hash = the value in testdata/vectors.json
    let v = &vectors()["trimmed_email"];
    let kdf = Kdf::Pbkdf2 {
        iterations: u32::try_from(v["iterations"].as_u64().unwrap()).unwrap(),
    };
    for email in v["emails"].as_array().unwrap() {
        assert_eq!(
            auth_hash(&text(v, "password"), email.as_str().unwrap(), kdf)
                .unwrap()
                .as_str(),
            text(v, "auth_hash")
        );
    }
}

#[test]
fn hash_is_44_chars_of_padded_standard_base64() {
    let h = auth_hash(
        &random_secret(),
        "a@b.test",
        Kdf::Pbkdf2 { iterations: 5000 },
    )
    .unwrap();
    assert_eq!(h.len(), 44);
    assert!(h.ends_with('='));
    assert_eq!(STANDARD.decode(h.as_bytes()).unwrap().len(), 32);
}

#[test]
fn kdf_bounds() {
    let p = |iterations| Kdf::Pbkdf2 { iterations };
    assert_eq!(p(4_999).validate(), Err(KdfError::OutOfBounds));
    assert_eq!(p(5_000).validate(), Ok(()));
    assert_eq!(p(2_000_000).validate(), Ok(()));
    assert_eq!(p(2_000_001).validate(), Err(KdfError::OutOfBounds));
    assert_eq!(p(0).validate(), Err(KdfError::OutOfBounds));
    assert_eq!(p(u32::MAX).validate(), Err(KdfError::OutOfBounds));

    let a = |memory_mib, iterations, parallelism| Kdf::Argon2id {
        memory_mib,
        iterations,
        parallelism,
    };
    assert_eq!(a(16, 2, 1).validate(), Ok(()));
    assert_eq!(a(1024, 10, 16).validate(), Ok(()));
    assert_eq!(a(15, 2, 1).validate(), Err(KdfError::OutOfBounds));
    assert_eq!(a(16, 1, 1).validate(), Err(KdfError::OutOfBounds));
    assert_eq!(a(16, 2, 0).validate(), Err(KdfError::OutOfBounds));
    assert_eq!(a(1025, 2, 1).validate(), Err(KdfError::OutOfBounds));
    assert_eq!(a(16, 11, 1).validate(), Err(KdfError::OutOfBounds));
    assert_eq!(a(16, 2, 17).validate(), Err(KdfError::OutOfBounds));
    assert_eq!(a(u32::MAX, 2, 1).validate(), Err(KdfError::OutOfBounds));
}

#[test]
fn out_of_bounds_parameters_do_no_work() {
    // Would take hours / gigabytes if it ran; it must be refused up front.
    let expensive = Kdf::Argon2id {
        memory_mib: u32::MAX,
        iterations: u32::MAX,
        parallelism: u32::MAX,
    };
    assert_eq!(
        auth_hash(&random_secret(), "a@b.test", expensive).err(),
        Some(KdfError::OutOfBounds)
    );
    let huge = Kdf::Pbkdf2 {
        iterations: u32::MAX,
    };
    assert_eq!(
        auth_hash(&random_secret(), "a@b.test", huge).err(),
        Some(KdfError::OutOfBounds)
    );
}
