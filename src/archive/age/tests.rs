//! The age encryption checked two ways: the review's decryption
//! (`decrypt.rs`) decrypts the age test kit's hybrid vectors (files other implementations made, from
//! c2sp.org/CCTV/age, in `testdata/`), and decrypts what [`encrypt`] makes.
//! Stock `age` 1.3 decrypting an uploaded segment is in the integration
//! suite.

pub(crate) use super::decrypt::{Failure, Identity};
use super::*;
use sha2::Digest as _;

/// The file key and the plaintext, with one identity: the shape the
/// test kit's vectors check.
pub(crate) fn decrypt(identity: &Identity, file: &[u8]) -> Result<(Vec<u8>, Vec<u8>), Failure> {
    super::decrypt::decrypt_with_key(std::slice::from_ref(identity), file)
        .map(|(key, plaintext)| (key.to_vec(), plaintext))
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// The test kit's hybrid vectors, by name. Two are left out: one needs an
/// X25519 identity (`hybrid_x25519_arg`) and one is zlib-compressed
/// (`hybrid_multiple_recipients`); neither is a case this code handles.
const VECTORS: &[(&str, &[u8])] = &[
    ("hybrid", include_bytes!("testdata/hybrid")),
    (
        "hybrid_and_x25519",
        include_bytes!("testdata/hybrid_and_x25519"),
    ),
    ("hybrid_bad_tag", include_bytes!("testdata/hybrid_bad_tag")),
    (
        "hybrid_currupted_enc_mlkem",
        include_bytes!("testdata/hybrid_currupted_enc_mlkem"),
    ),
    (
        "hybrid_currupted_enc_x25519",
        include_bytes!("testdata/hybrid_currupted_enc_x25519"),
    ),
    (
        "hybrid_extra_argument",
        include_bytes!("testdata/hybrid_extra_argument"),
    ),
    ("hybrid_grease", include_bytes!("testdata/hybrid_grease")),
    (
        "hybrid_identity",
        include_bytes!("testdata/hybrid_identity"),
    ),
    (
        "hybrid_long_file_key",
        include_bytes!("testdata/hybrid_long_file_key"),
    ),
    (
        "hybrid_long_share",
        include_bytes!("testdata/hybrid_long_share"),
    ),
    (
        "hybrid_low_order",
        include_bytes!("testdata/hybrid_low_order"),
    ),
    (
        "hybrid_no_match",
        include_bytes!("testdata/hybrid_no_match"),
    ),
    (
        "hybrid_not_canonical_body",
        include_bytes!("testdata/hybrid_not_canonical_body"),
    ),
    (
        "hybrid_not_canonical_enc",
        include_bytes!("testdata/hybrid_not_canonical_enc"),
    ),
    (
        "hybrid_short_share",
        include_bytes!("testdata/hybrid_short_share"),
    ),
    (
        "hybrid_uppercase",
        include_bytes!("testdata/hybrid_uppercase"),
    ),
];

#[test]
fn the_age_test_kit_hybrid_vectors_decrypt_as_expected() {
    let mut successes = 0;
    for (name, data) in VECTORS {
        let split = data
            .windows(2)
            .position(|w| w == b"\n\n")
            .expect("a blank line after the vector's header");
        let head = std::str::from_utf8(&data[..split]).unwrap();
        let file = &data[split + 2..];
        let field = |key: &str| {
            head.lines()
                .find_map(|l| l.strip_prefix(&format!("{key}: ")))
                .map(str::to_string)
        };
        let identity = Identity::parse(&field("identity").unwrap()).unwrap();
        let got = decrypt(&identity, file);
        match field("expect").unwrap().as_str() {
            "success" => {
                let (file_key, plaintext) = got.unwrap_or_else(|f| panic!("{name}: {f:?}"));
                assert_eq!(file_key, unhex(&field("file key").unwrap()), "{name}");
                assert_eq!(
                    sha2::Sha256::digest(&plaintext).to_vec(),
                    unhex(&field("payload").unwrap()),
                    "{name}"
                );
                successes += 1;
            }
            "no match" => assert_eq!(got.unwrap_err(), Failure::NoMatch, "{name}"),
            "header failure" => assert_eq!(got.unwrap_err(), Failure::Header, "{name}"),
            other => panic!("{name}: unexpected expectation {other}"),
        }
    }
    assert_eq!(successes, 3);
}

#[test]
fn the_test_kit_identity_gives_the_recipient_age_keygen_prints() {
    // The identity of the vectors and the recipient `age-keygen -y` derives
    // from it: the recipient encoding round-trips.
    let identity = Identity::parse(
        "AGE-SECRET-KEY-PQ-1HZLGZUPT4ETPKDEV8HSGFDCYZ4E522W0A7PU2LHT8EH9W6YLNC3SW78XKG",
    )
    .unwrap();
    let recipient = identity.recipient();
    let encoded = recipient.encode();
    assert!(encoded.starts_with("age1pq1"));
    assert_eq!(Recipient::parse(&encoded).unwrap(), recipient);
    assert_eq!(
        Recipient::parse(&encoded.to_ascii_uppercase()).unwrap(),
        recipient
    );
}

#[test]
fn what_encrypt_makes_decrypts_for_every_recipient() {
    let a = Identity::from_seed(&[1u8; 32]).unwrap();
    let b = Identity::from_seed(&[2u8; 32]).unwrap();
    let other = Identity::from_seed(&[3u8; 32]).unwrap();
    for len in [0usize, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK + 17] {
        let plaintext: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        let file = encrypt(&[a.recipient(), b.recipient()], &plaintext).unwrap();
        for identity in [&a, &b] {
            let (_, got) = decrypt(identity, &file).unwrap();
            assert_eq!(got, plaintext, "length {len}");
        }
        assert_eq!(decrypt(&other, &file).unwrap_err(), Failure::NoMatch);
    }
}

#[test]
fn a_changed_byte_anywhere_is_caught() {
    let id = Identity::from_seed(&[7u8; 32]).unwrap();
    let file = encrypt(&[id.recipient()], b"one journal segment\n").unwrap();
    let header_end = file.windows(4).position(|w| w == b"--- ").unwrap();
    for at in [5, 30, header_end + 10, file.len() - 3] {
        let mut bad = file.clone();
        bad[at] ^= 0x01;
        assert!(decrypt(&id, &bad).is_err(), "byte {at}");
    }
    // A cut-off file has no final chunk.
    assert!(decrypt(&id, &file[..file.len() - 1]).is_err());
}

#[test]
fn recipients_that_are_not_post_quantum_or_not_valid_are_refused() {
    let id = Identity::from_seed(&[9u8; 32]).unwrap();
    let good = id.recipient().encode();
    for bad in [
        // An X25519 recipient (the age spec's example).
        "age1zvkyg2lqzraa2lnjvqej32nkuu0ues2s82hzrye869xeexvn73equnujwj",
        "age1pq1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
        "not a key",
    ] {
        assert!(Recipient::parse(bad).is_err(), "{bad}");
    }
    // One character changed: the checksum.
    let mut chars: Vec<char> = good.chars().collect();
    let n = chars.len() - 10;
    chars[n] = if chars[n] == 'q' { 'p' } else { 'q' };
    assert!(Recipient::parse(&chars.into_iter().collect::<String>()).is_err());
    // An ML-KEM key whose coefficients are out of range.
    let mut bytes = vec![0xffu8; RECIPIENT_LEN];
    bytes[MLKEM_PK_LEN..].copy_from_slice(&[9u8; 32]);
    let err = Recipient::from_bytes(&bytes).unwrap_err().to_string();
    assert!(err.contains("ML-KEM-768"), "{err}");
}

#[test]
fn the_short_form_shows_the_ends_only() {
    let r = Identity::from_seed(&[4u8; 32]).unwrap().recipient();
    let short = r.short();
    assert!(short.starts_with("age1pq1"));
    assert!(short.chars().count() < 30);
    assert_eq!(format!("{r:?}"), format!("Recipient({short})"));
}

#[test]
fn an_identity_file_takes_comments_and_refuses_what_is_not_a_pq_identity() {
    let seed = crate::test_values::random_bytes::<32>();
    let line = bech32::encode("age-secret-key-pq-", &seed).to_ascii_uppercase();
    let file = format!("# created: now\n# public key: ...\n\n{line}\n");
    let ids = Identity::parse_file(&file).unwrap();
    assert_eq!(ids.len(), 1);
    assert_eq!(
        ids[0].recipient(),
        Identity::from_seed(&seed).unwrap().recipient()
    );
    // The secret never shows in a debug print.
    assert_eq!(format!("{:?}", ids[0]), "Identity([redacted])");

    assert!(Identity::parse_file("# nothing\n\n").is_err());
    // An X25519 identity (made here, as age-keygen without -pq would).
    let x25519 = bech32::encode("age-secret-key-", &crate::test_values::random_bytes::<32>())
        .to_ascii_uppercase();
    let err = Identity::parse_file(&format!("{x25519}\n"))
        .unwrap_err()
        .to_string();
    assert!(err.contains("post-quantum"), "{err}");
    let err = Identity::parse_file("\nnot a key\n")
        .unwrap_err()
        .to_string();
    assert!(err.starts_with("line 2:"), "{err}");
    // A recipient is not an identity.
    let r = ids[0].recipient().encode();
    assert!(Identity::parse(&r).is_err());
}

#[test]
fn any_of_several_identities_decrypts() {
    let a = Identity::from_seed(&crate::test_values::random_bytes::<32>()).unwrap();
    let b = Identity::from_seed(&crate::test_values::random_bytes::<32>()).unwrap();
    let file = encrypt(&[b.recipient()], b"segment").unwrap();
    assert_eq!(
        super::decrypt::decrypt(&[a, b], &file).unwrap(),
        b"segment".to_vec()
    );
}
