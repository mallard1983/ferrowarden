//! Bech32 ([BIP 173]) without its length limit, as age uses it for keys: the
//! checksum is over the lowercase string, and a string is all lowercase or
//! all uppercase.
//!
//! [BIP 173]: https://github.com/bitcoin/bips/blob/master/bip-0173.mediawiki

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const GENERATOR: [u32; 5] = [
    0x3b6a_57b2,
    0x2650_8e6d,
    0x1ea1_19fa,
    0x3d42_33dd,
    0x2a14_62b3,
];

fn polymod(values: impl Iterator<Item = u8>) -> u32 {
    let mut chk: u32 = 1;
    for v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(v);
        for (i, g) in GENERATOR.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

fn hrp_expand(hrp: &[u8]) -> impl Iterator<Item = u8> + '_ {
    hrp.iter()
        .map(|c| c >> 5)
        .chain(std::iter::once(0))
        .chain(hrp.iter().map(|c| c & 31))
}

/// Why a string is not the Bech32 of a key.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    MixedCase,
    NoSeparator,
    BadCharacter,
    BadChecksum,
    BadPadding,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Error::MixedCase => "it mixes upper and lower case",
            Error::NoSeparator => "it has no `1` separator",
            Error::BadCharacter => "it has a character Bech32 does not use",
            Error::BadChecksum => "its checksum does not match",
            Error::BadPadding => "its data does not end on a byte",
        })
    }
}

/// The human-readable part (lowercase) and the data of `s`.
pub fn decode(s: &str) -> Result<(String, Vec<u8>), Error> {
    let lower = s.to_ascii_lowercase();
    if s != lower && s != s.to_ascii_uppercase() {
        return Err(Error::MixedCase);
    }
    let sep = lower.rfind('1').ok_or(Error::NoSeparator)?;
    let (hrp, rest) = (&lower[..sep], &lower[sep + 1..]);
    if hrp.is_empty() || rest.len() < 6 || !hrp.bytes().all(|c| (33..=126).contains(&c)) {
        return Err(Error::NoSeparator);
    }
    let values = rest
        .bytes()
        .map(|c| {
            CHARSET
                .iter()
                .position(|&x| x == c)
                .map(|p| p as u8)
                .ok_or(Error::BadCharacter)
        })
        .collect::<Result<Vec<u8>, Error>>()?;
    if polymod(hrp_expand(hrp.as_bytes()).chain(values.iter().copied())) != 1 {
        return Err(Error::BadChecksum);
    }
    let data = &values[..values.len() - 6];
    Ok((hrp.to_string(), regroup(data, 5, 8, false)?))
}

/// `data` under `hrp` (lowercase).
pub fn encode(hrp: &str, data: &[u8]) -> String {
    let values = regroup(data, 8, 5, true).unwrap_or_default();
    let checksum = polymod(
        hrp_expand(hrp.as_bytes())
            .chain(values.iter().copied())
            .chain([0u8; 6]),
    ) ^ 1;
    let mut out = String::with_capacity(hrp.len() + 1 + values.len() + 6);
    out.push_str(hrp);
    out.push('1');
    for v in values
        .iter()
        .copied()
        .chain((0..6).map(|i| ((checksum >> (5 * (5 - i))) & 31) as u8))
    {
        out.push(CHARSET[usize::from(v)] as char);
    }
    out
}

/// Regroup bits from `from`-bit to `to`-bit values. Without `pad`, leftover
/// bits must be fewer than `from` and all zero.
fn regroup(data: &[u8], from: u32, to: u32, pad: bool) -> Result<Vec<u8>, Error> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let max = (1u32 << to) - 1;
    let mut out = Vec::with_capacity(data.len() * from as usize / to as usize + 1);
    for &v in data {
        acc = (acc << from) | u32::from(v);
        bits += from;
        while bits >= to {
            bits -= to;
            out.push(((acc >> bits) & max) as u8);
        }
    }
    if pad {
        if bits > 0 {
            out.push(((acc << (to - bits)) & max) as u8);
        }
    } else if bits >= from || (acc << (to - bits)) & max != 0 {
        return Err(Error::BadPadding);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bip173_valid_strings_decode_and_bad_ones_do_not() {
        for s in [
            "A12UEL5L",
            "a12uel5l",
            "abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw",
            "split1checkupstagehandshakeupstreamerranterredcaperred2y9e3w",
            "?1ezyfcl",
        ] {
            // Only the checksum is checked here: BIP 173's strings carry 5-bit
            // data that need not end on a byte.
            let lower = s.to_ascii_lowercase();
            let sep = lower.rfind('1').unwrap();
            let values: Vec<u8> = lower[sep + 1..]
                .bytes()
                .map(|c| CHARSET.iter().position(|&x| x == c).unwrap() as u8)
                .collect();
            assert_eq!(
                polymod(hrp_expand(&lower.as_bytes()[..sep]).chain(values)),
                1,
                "{s}"
            );
        }
        assert_eq!(decode("A12uEL5L"), Err(Error::MixedCase));
        assert_eq!(decode("a12uel5m").unwrap_err(), Error::BadChecksum);
        assert_eq!(decode("pzry9x0s0muk").unwrap_err(), Error::NoSeparator);
        assert_eq!(decode("a12ueb5l").unwrap_err(), Error::BadCharacter);
    }

    #[test]
    fn data_round_trips_at_any_length() {
        for len in [0usize, 1, 31, 32, 1216] {
            let data: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
            let s = encode("age1pq", &data);
            assert_eq!(decode(&s).unwrap(), ("age1pq".to_string(), data.clone()));
            assert_eq!(
                decode(&s.to_ascii_uppercase()).unwrap(),
                ("age1pq".to_string(), data)
            );
        }
    }
}
