use super::*;

// FIPS 180-4 example: SHA-384("abc").
const ABC_SHA384: &str = "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7";
// FIPS 180-4 example: SHA-256("abc").
const ABC_SHA256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

#[test]
fn sha384_matches_the_fips_vector() {
    assert_eq!(sha384_hex(b"abc"), ABC_SHA384);
    assert_eq!(sha384(b"abc").len(), LEN);
}

#[test]
fn a_new_tagged_hash_is_sha384_and_names_it() {
    let t = Tagged::new(b"abc");
    assert_eq!(t.algorithm(), Algorithm::Sha384);
    assert_eq!(t.to_string(), format!("sha384:{ABC_SHA384}"));
}

#[test]
fn a_tagged_hash_reads_back_as_written() {
    for t in [Tagged::new(b"abc"), Tagged::of(Algorithm::Sha256, b"abc")] {
        assert_eq!(Tagged::parse(&t.to_string(), None), Some(t));
    }
}

#[test]
fn bare_hex_is_read_only_where_a_legacy_algorithm_is_given() {
    let legacy = Tagged::parse(ABC_SHA256, Some(Algorithm::Sha256)).unwrap();
    assert_eq!(legacy, Tagged::of(Algorithm::Sha256, b"abc"));
    assert_eq!(legacy.to_string(), format!("sha256:{ABC_SHA256}"));
    assert_eq!(Tagged::parse(ABC_SHA256, None), None);
}

#[test]
fn a_malformed_stored_hash_is_refused() {
    let upper = format!("sha384:{}", ABC_SHA384.to_uppercase());
    let short = format!("sha384:{}", &ABC_SHA384[..94]);
    let wrong_len = format!("sha256:{ABC_SHA384}");
    let unknown = format!("md5:{ABC_SHA256}");
    let bare_384_as_256 = ABC_SHA384.to_string();
    for bad in [
        "",
        "sha384:",
        upper.as_str(),
        short.as_str(),
        wrong_len.as_str(),
        unknown.as_str(),
        bare_384_as_256.as_str(),
    ] {
        assert_eq!(Tagged::parse(bad, Some(Algorithm::Sha256)), None, "{bad:?}");
    }
}
