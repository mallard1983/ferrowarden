//! Stand-in secret values for unit tests (test builds only).
//!
//! A test that needs a password or a token gets one here, made at run time
//! from the operating system's random generator. No part of it is a literal:
//! a fixed string in a test would read as a hard-coded credential, and a fixed
//! prefix copied into the value would too. Two calls never return the same
//! value, so tests that need distinct values just call this twice.

/// 32 lowercase hex characters (128 random bits).
pub fn random_secret() -> String {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("the OS random generator failed in a test");
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `N` random bytes, for a key, an IV or a salt that a test needs but whose
/// value does not matter.
pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).expect("the OS random generator failed in a test");
    bytes
}

/// `n` random decimal digits, drawn one byte at a time (uniform: a byte is
/// used only below 250, the largest multiple of 10 that fits).
pub fn random_digits(n: usize) -> String {
    let mut out = String::new();
    while out.len() < n {
        let mut byte = [0u8; 1];
        getrandom::fill(&mut byte).expect("the OS random generator failed in a test");
        if byte[0] < 250 {
            out.push(char::from(b'0' + byte[0] % 10));
        }
    }
    out
}

/// A stand-in card number of `len` digits that passes the Luhn check and that
/// `accept` accepts (for example "starts like a Visa number"), made at run
/// time. Every digit is random: `accept` only decides which random numbers
/// are kept, so no literal is ever part of the value (a fixed card number, or
/// a fixed prefix copied into one, would read as a hard-coded credential).
pub fn card_number_where(len: usize, accept: impl Fn(&str) -> bool) -> String {
    assert!(len >= 2, "a card number has at least two digits");
    for _ in 0..100_000 {
        let body = random_digits(len - 1);
        let candidate = (b'0'..=b'9')
            .map(|check| format!("{body}{}", char::from(check)))
            .find(|n| crate::proxy::scrub::cards::luhn_valid(n.as_bytes()))
            .expect("exactly one check digit completes a Luhn number");
        if accept(&candidate) {
            return candidate;
        }
    }
    panic!("no random card number was accepted: the condition is too narrow");
}

/// A stand-in Visa-style card number: 16 digits, starts with `4`, Luhn valid.
pub fn random_card_number() -> String {
    card_number_where(16, |n| n.starts_with('4'))
}

/// A stand-in card security code (4 digits).
pub fn random_card_code() -> String {
    random_digits(4)
}

#[cfg(test)]
mod tests;
