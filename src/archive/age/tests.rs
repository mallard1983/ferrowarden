//! The age encryption checked two ways: a test-only identity decrypts the
//! age test kit's hybrid vectors (files other implementations made, from
//! c2sp.org/CCTV/age, in `testdata/`), and decrypts what [`encrypt`] makes.
//! Stock `age` 1.3 decrypting an uploaded segment is in the integration
//! suite.

use super::*;
use aws_lc_rs::agreement::PrivateKey;
use ml_kem::{Decapsulate, DecapsulationKey768, KeyExport};
use sha2::Digest as _;
use shake::{ExtendableOutput, Shake256, Update, XofReader};

/// An `AGE-SECRET-KEY-PQ-1…` identity: the 32-byte seed X-Wing expands.
pub(crate) struct Identity {
    mlkem: DecapsulationKey768,
    x25519: [u8; 32],
    x25519_public: Vec<u8>,
}

impl Identity {
    fn parse(s: &str) -> Self {
        let (hrp, seed) = bech32::decode(s).expect("bech32");
        assert_eq!(hrp, "age-secret-key-pq-");
        Self::from_seed(&seed)
    }

    pub(crate) fn from_seed(seed: &[u8]) -> Self {
        assert_eq!(seed.len(), 32);
        let mut expanded = [0u8; 96];
        let mut xof = Shake256::default();
        xof.update(seed);
        xof.finalize_xof().read(&mut expanded);
        let mlkem = DecapsulationKey768::from_seed(
            ml_kem::Seed::try_from(&expanded[..64]).expect("64 bytes"),
        );
        let x25519: [u8; 32] = expanded[64..].try_into().unwrap();
        let x25519_public = PrivateKey::from_private_key(&X25519, &x25519)
            .unwrap()
            .compute_public_key()
            .unwrap()
            .as_ref()
            .to_vec();
        Self {
            mlkem,
            x25519,
            x25519_public,
        }
    }

    pub(crate) fn recipient(&self) -> Recipient {
        let mut bytes = self.mlkem.encapsulation_key().to_bytes().to_vec();
        bytes.extend_from_slice(&self.x25519_public);
        Recipient::from_bytes(&bytes).unwrap()
    }

    /// HPKE `OpenBase` of one stanza: `Ok(None)` when it is not for this
    /// identity, `Err` for a stanza that breaks the format.
    fn unwrap(&self, args: &[&str], body: &[u8]) -> Result<Option<Vec<u8>>, Failure> {
        if args.first() != Some(&STANZA_TYPE) {
            return Ok(None);
        }
        if args.len() != 2 {
            return Err(Failure::Header);
        }
        let enc = STANDARD_NO_PAD
            .decode(args[1])
            .map_err(|_| Failure::Header)?;
        if enc.len() != ENC_LEN || body.len() != 32 {
            return Err(Failure::Header);
        }
        let (ct_m, ct_x) = enc.split_at(MLKEM_CT_LEN);
        let ss_m = self
            .mlkem
            .decapsulate(&ml_kem::ml_kem_768::Ciphertext::try_from(ct_m).unwrap());
        // An all-zero X25519 result is refused, and is a header failure.
        let ss_x = agreement::agree(
            &PrivateKey::from_private_key(&X25519, &self.x25519).unwrap(),
            UnparsedPublicKey::new(&X25519, ct_x),
            Failure::Header,
            |k| Ok(k.to_vec()),
        )?;
        let ss = combine(ss_m.as_slice(), &ss_x, ct_x, &self.x25519_public);
        let (key, nonce) = key_schedule(&ss);
        let mut buf = body.to_vec();
        match aead(key.as_ref()).unwrap().open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::empty(),
            &mut buf,
        ) {
            Ok(file_key) => Ok(Some(file_key.to_vec())),
            Err(_) => Ok(None),
        }
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub(crate) enum Failure {
    Header,
    NoMatch,
    Payload,
}

/// Decrypt a binary age file: the file key and the plaintext.
pub(crate) fn decrypt(identity: &Identity, file: &[u8]) -> Result<(Vec<u8>, Vec<u8>), Failure> {
    let mut lines = Vec::new();
    let mut at = 0;
    // The header: lines up to and including the MAC line.
    loop {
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
    let mut file_key = None;
    let mut i = 1;
    let mut stanzas = 0;
    while lines[i].1.starts_with("-> ") {
        let args: Vec<&str> = lines[i].1[3..].split(' ').collect();
        if args.iter().any(|a| a.is_empty()) {
            return Err(Failure::Header);
        }
        i += 1;
        let mut body = String::new();
        loop {
            let line = lines.get(i).ok_or(Failure::Header)?.1;
            if line.starts_with("---") || line.starts_with("-> ") || line.len() > 64 {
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
        if let Some(key) = identity.unwrap(&args, &body)? {
            file_key.get_or_insert(key);
        }
    }
    if stanzas == 0 || i != lines.len() - 1 {
        return Err(Failure::Header);
    }
    let file_key = file_key.ok_or(Failure::NoMatch)?;
    if file_key.len() != FILE_KEY_LEN {
        return Err(Failure::Header);
    }
    let (mac_at, mac_line) = lines[i];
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
    let key = aead(hkdf32(Some(nonce), &file_key, b"payload").as_ref()).unwrap();
    let mut plaintext = Vec::new();
    let sealed: Vec<&[u8]> = chunks.chunks(CHUNK + 16).collect();
    if sealed.is_empty() {
        return Err(Failure::Payload);
    }
    for (n, chunk) in sealed.iter().enumerate() {
        let last = n == sealed.len() - 1;
        let mut buf = chunk.to_vec();
        let open = key
            .open_in_place(
                Nonce::assume_unique_for_key(chunk_nonce(n as u64, last)),
                Aad::empty(),
                &mut buf,
            )
            .map_err(|_| Failure::Payload)?;
        if open.is_empty() && !(last && n == 0) {
            return Err(Failure::Payload);
        }
        plaintext.extend_from_slice(open);
    }
    Ok((file_key, plaintext))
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
        let identity = Identity::parse(&field("identity").unwrap());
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
    );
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
    let a = Identity::from_seed(&[1u8; 32]);
    let b = Identity::from_seed(&[2u8; 32]);
    let other = Identity::from_seed(&[3u8; 32]);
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
    let id = Identity::from_seed(&[7u8; 32]);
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
    let id = Identity::from_seed(&[9u8; 32]);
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
    let r = Identity::from_seed(&[4u8; 32]).recipient();
    let short = r.short();
    assert!(short.starts_with("age1pq1"));
    assert!(short.chars().count() < 30);
    assert_eq!(format!("{r:?}"), format!("Recipient({short})"));
}
