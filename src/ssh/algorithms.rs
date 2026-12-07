//! What each crypto profile lets the SSH client offer, as the lists in
//! docs/design/ssh-v0.5.0.md ("Cryptography: algorithms and the crypto
//! profile"). The names are russh's own constants, so a name that russh does
//! not know cannot be written here.
//!
//! What is left out is as much a part of the lists as what is in them: no
//! `ssh-rsa` (SHA-1) signature, no SHA-1 or finite-field Diffie-Hellman key
//! exchange, no CBC or CTR cipher, no MAC. Only AEAD ciphers are offered, so
//! no MAC is negotiated.

use std::borrow::Cow;

use russh::keys::{Algorithm, EcdsaCurve, HashAlg, PublicKey};
use russh::{cipher, compression, kex, Preferred};

use crate::tls::Profile;

/// The algorithms of one profile, in the order they are offered.
pub(super) struct Algorithms {
    /// Key exchange, without the two markers every list ends with.
    pub kex: &'static [kex::Name],
    /// Host-key and user-key algorithms. An RSA key is listed by the
    /// signature hash it may be used with.
    pub keys: &'static [Algorithm],
    pub ciphers: &'static [cipher::Name],
}

const RSA_512: Algorithm = Algorithm::Rsa {
    hash: Some(HashAlg::Sha512),
};
const RSA_256: Algorithm = Algorithm::Rsa {
    hash: Some(HashAlg::Sha256),
};
const P384: Algorithm = Algorithm::Ecdsa {
    curve: EcdsaCurve::NistP384,
};
const P256: Algorithm = Algorithm::Ecdsa {
    curve: EcdsaCurve::NistP256,
};

static COMPATIBLE: Algorithms = Algorithms {
    kex: &[
        kex::MLKEM768X25519_SHA256,
        kex::SNTRUP761X25519_SHA512,
        kex::SNTRUP761X25519_SHA512_OPENSSH,
        kex::CURVE25519,
        kex::ECDH_SHA2_NISTP384,
        kex::ECDH_SHA2_NISTP256,
    ],
    keys: &[
        Algorithm::MlDsa87P384,
        Algorithm::MlDsa44Ed25519,
        Algorithm::Ed25519,
        P384,
        P256,
        RSA_512,
        RSA_256,
    ],
    ciphers: &[
        cipher::CHACHA20_POLY1305,
        cipher::AES_256_GCM,
        cipher::AES_128_GCM,
    ],
};

static CNSA1: Algorithms = Algorithms {
    kex: &[kex::ECDH_SHA2_NISTP384],
    keys: &[P384, RSA_512],
    ciphers: &[cipher::AES_256_GCM],
};

static CNSA2: Algorithms = Algorithms {
    kex: &[kex::MLKEM1024NISTP384_SHA384],
    keys: &[Algorithm::MlDsa87P384],
    ciphers: &[cipher::AES_256_GCM],
};

/// Every key exchange any profile offers, for the metric's fixed label set.
pub(super) static ALL_KEX: &[kex::Name] = &[
    kex::MLKEM768X25519_SHA256,
    kex::SNTRUP761X25519_SHA512,
    kex::SNTRUP761X25519_SHA512_OPENSSH,
    kex::MLKEM1024NISTP384_SHA384,
    kex::CURVE25519,
    kex::ECDH_SHA2_NISTP384,
    kex::ECDH_SHA2_NISTP256,
];

pub(super) fn of(profile: Profile) -> &'static Algorithms {
    match profile {
        Profile::Compatible => &COMPATIBLE,
        Profile::Cnsa1 => &CNSA1,
        Profile::Cnsa2 => &CNSA2,
    }
}

/// Whether a key exchange resists a quantum computer: every one that carries
/// ML-KEM or NTRU Prime. NTRU Prime isn't a NIST algorithm, but it is paired
/// with X25519, so the exchange is never weaker than X25519 alone.
pub(super) fn is_post_quantum(kex: &str) -> bool {
    kex.starts_with("mlkem") || kex.starts_with("sntrup")
}

/// The algorithms of a key, with every RSA signature hash taken as one: the
/// host-key retry tries a key type, not a hash.
pub(super) fn family(algorithm: &Algorithm) -> Algorithm {
    match algorithm {
        Algorithm::Rsa { .. } => Algorithm::Rsa { hash: None },
        other => other.clone(),
    }
}

/// Whether `profile` lets this public key be used, as a pinned host key or as
/// a user key: its type is in the profile's row, and under `cnsa1` an RSA key
/// has a 3072 or 4096 bit modulus (RFC 9212, section 7).
pub(super) fn allows_key(profile: Profile, key: &PublicKey) -> bool {
    let wanted = family(&key.algorithm());
    if !of(profile).keys.iter().any(|a| family(a) == wanted) {
        return false;
    }
    if profile == Profile::Cnsa1 {
        if let Some(rsa) = key.key_data().rsa() {
            return matches!(rsa.key_size(), 3072 | 4096);
        }
    }
    true
}

/// The host-key algorithms to offer for the pinned keys: those of the
/// profile's list that are some pinned key's type and not in `tried`, in the
/// profile's order. An RSA key is offered under each hash the profile lists.
pub(super) fn host_key_offer(
    profile: Profile,
    pins: &[PublicKey],
    tried: &[Algorithm],
) -> Vec<Algorithm> {
    let pinned: Vec<Algorithm> = pins.iter().map(|k| family(&k.algorithm())).collect();
    of(profile)
        .keys
        .iter()
        .filter(|a| {
            let f = family(a);
            pinned.contains(&f) && !tried.contains(&f)
        })
        .cloned()
        .collect()
}

/// The RSA signature hashes `profile` lets a user key sign with, in the order
/// to try them. `server_prefers_256` is that the server's `server-sig-algs`
/// (RFC 8308) listed `rsa-sha2-256` and not `rsa-sha2-512`. The list only
/// orders: the allowed hashes the server listed come first, 512 before 256,
/// then any allowed one the list left out (RFC 8308, section 3.1: the list may
/// be missing or incomplete). `None` (`ssh-rsa`) is never among them.
pub(super) fn rsa_user_hashes(profile: Profile, server_prefers_256: bool) -> Vec<HashAlg> {
    let order = if server_prefers_256 {
        [HashAlg::Sha256, HashAlg::Sha512]
    } else {
        [HashAlg::Sha512, HashAlg::Sha256]
    };
    order
        .into_iter()
        .filter(|h| {
            of(profile)
                .keys
                .contains(&Algorithm::Rsa { hash: Some(*h) })
        })
        .collect()
}

/// The lists the client sends. Each key-exchange list ends with `ext-info-c`
/// (so the server can send `server-sig-algs`) and `kex-strict-c-v00@openssh.com`
/// (strict key exchange, the Terrapin fix): russh asks for strict key
/// exchange only when its own list has the marker, so leaving it out would
/// turn it off without a word. `host_keys` are the algorithms to offer for
/// the host key (see [`host_key_offer`]).
pub(super) fn preferred(profile: Profile, host_keys: Vec<Algorithm>) -> Preferred {
    let a = of(profile);
    let mut kex_list = a.kex.to_vec();
    kex_list.push(kex::EXTENSION_SUPPORT_AS_CLIENT);
    kex_list.push(kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT);
    Preferred {
        kex: Cow::Owned(kex_list),
        key: Cow::Owned(host_keys),
        host_key_certificates: Cow::Borrowed(&[]),
        cipher: Cow::Borrowed(a.ciphers),
        mac: Cow::Borrowed(&[]),
        compression: Cow::Borrowed(&[compression::NONE]),
    }
}
