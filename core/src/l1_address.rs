//! Tezos L1 contract addresses (`tz1`, `tz2`, `tz3`, `KT1`), parsed from
//! their base58check form.
//!
//! A small parser of its own, instead of a dependency on the Tezos rollup
//! encoding crates: their published releases pull `num-bigint` 0.3 with
//! `std`, which links float code that smart-rollup kernels may not contain.

use sha2::{Digest, Sha256};

const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Contract hashes are 20 bytes.
const HASH_BYTES: usize = 20;

/// A parsed L1 contract address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum L1Contract {
    /// `tz1`, `tz2` or `tz3`.
    Implicit,
    /// `KT1`.
    Originated,
}

/// Base58check prefixes, before the 20-byte hash.
const PREFIXES: [(&[u8], L1Contract); 4] = [
    (&[6, 161, 159], L1Contract::Implicit),  // tz1
    (&[6, 161, 161], L1Contract::Implicit),  // tz2
    (&[6, 161, 164], L1Contract::Implicit),  // tz3
    (&[2, 90, 121], L1Contract::Originated), // KT1
];

fn checksum(data: &[u8]) -> [u8; 4] {
    let h = Sha256::digest(Sha256::digest(data));
    [h[0], h[1], h[2], h[3]]
}

fn base58_decode(s: &str) -> Option<Vec<u8>> {
    // Big-endian base-256 digits, least significant last.
    let mut out: Vec<u8> = Vec::with_capacity(s.len());
    for c in s.bytes() {
        let mut carry = ALPHABET.iter().position(|&a| a == c)? as u32;
        for b in out.iter_mut().rev() {
            carry += u32::from(*b) * 58;
            *b = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            out.insert(0, (carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let zeros = s.bytes().take_while(|&c| c == b'1').count();
    let mut v = vec![0u8; zeros];
    v.extend(out);
    Some(v)
}

fn base58_encode(data: &[u8]) -> String {
    // Little-endian base-58 digits.
    let mut digits: Vec<u8> = Vec::with_capacity(data.len() * 2);
    for &byte in data {
        let mut carry = u32::from(byte);
        for d in digits.iter_mut() {
            carry += u32::from(*d) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let zeros = data.iter().take_while(|&&b| b == 0).count();
    let mut s = String::with_capacity(zeros + digits.len());
    s.extend(std::iter::repeat('1').take(zeros));
    s.extend(digits.iter().rev().map(|&d| ALPHABET[d as usize] as char));
    s
}

/// Parse a `tz1`, `tz2`, `tz3` or `KT1` address. Returns the kind and the
/// address re-encoded from its bytes, which equals `s` for any address in
/// canonical form.
pub fn parse_l1_contract(s: &str) -> Option<(L1Contract, String)> {
    // A 3-byte prefix, a 20-byte hash and a 4-byte checksum: 36 characters.
    if s.len() > 64 {
        return None;
    }
    let bytes = base58_decode(s)?;
    if bytes.len() < 4 {
        return None;
    }
    let (data, sum) = bytes.split_at(bytes.len() - 4);
    if checksum(data) != sum {
        return None;
    }
    let (_, kind) = PREFIXES
        .iter()
        .find(|(p, _)| data.len() == p.len() + HASH_BYTES && data.starts_with(p))?;
    Some((*kind, base58_encode(&bytes)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_each_kind() {
        for (s, kind) in [
            ("tz1KqTpEZ7Yob7QbPE4Hy4Wo8fHG8LhKxZSx", L1Contract::Implicit),
            ("tz29EDhZ4D3XueHxm5RGZsJLHRtj3qSA2MzH", L1Contract::Implicit),
            ("tz3bqAfFRnSA6dfPRG8XR6MBMmo6HZTTG44V", L1Contract::Implicit),
            (
                "KT1BEqzn5Wx8uJrZNvuS9DVHmLvG9td3fDLi",
                L1Contract::Originated,
            ),
        ] {
            let (k, canonical) = parse_l1_contract(s).expect(s);
            assert_eq!(k, kind, "{s}");
            assert_eq!(canonical, s);
        }
    }

    #[test]
    fn rejects_bad_addresses() {
        // tz4 (BLS) is not accepted, as before.
        assert!(parse_l1_contract("tz4T8ydHwYeoLHmLNcECYVq3WkMaeVhZ81h7").is_none());
        // Bad checksum (last character changed).
        assert!(parse_l1_contract("tz1KqTpEZ7Yob7QbPE4Hy4Wo8fHG8LhKxZSy").is_none());
        // Not base58.
        assert!(parse_l1_contract("tz1KqTpEZ7Yob7QbPE4Hy4Wo8fHG8LhKxZS0").is_none());
        assert!(parse_l1_contract("").is_none());
        // An edpk is base58check but not a contract.
        assert!(
            parse_l1_contract("edpkuBknW28nW72KG6RoHtYW7p12T6GKc7nAbwYX5m8Wd9sDVC9yav").is_none()
        );
    }
}
