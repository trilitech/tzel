//! Print the asset id (hex) the Tezos X zone derives for a token asset:
//!
//!   asset_id = H("tzel:asset:" ‖ token_ref ‖ ";k=" ‖ dec(k))
//!
//! (`specs/tezosx-detailed.md` §6), computed with `tzel_core::derive_asset_id`.
//!
//! Usage:
//!   cargo run --package tzel-services --bin derive_asset_id_cli -- <token_ref> <k>
//!
//! `token_ref` is `tezos:<KT1>#<token_id>` for an FA2 token or
//! `ethereum:0x<40 lowercase hex>` for an ERC-20, in the canonical form the
//! zone writes (the KT1 is checked with `validate_kt1_canonical`, the token
//! id must be canonical decimal); `k` is the asset's decimal shift, 0..=57.
//! Non-canonical input is rejected rather than hashed to an id the zone
//! would never compute. Prints 64 lowercase hex chars on stdout; errors go
//! to stderr with exit status 1.

use tzel_core::{derive_asset_id, validate_kt1_canonical};

const K_MAX: u8 = 57;

fn is_canonical_decimal(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s == "0" || !s.starts_with('0'))
}

fn canonical_token_ref(token_ref: &str) -> Result<String, String> {
    if let Some(rest) = token_ref.strip_prefix("tezos:") {
        let (contract, token_id) = rest
            .split_once('#')
            .ok_or("an FA2 token_ref is `tezos:<KT1>#<token_id>`")?;
        if validate_kt1_canonical(contract)? != contract {
            return Err(format!("FA2 contract is not canonical: {:?}", contract));
        }
        if !is_canonical_decimal(token_id) {
            return Err(format!(
                "FA2 token_id must be canonical decimal: {:?}",
                token_id
            ));
        }
        Ok(token_ref.to_string())
    } else if let Some(hex_part) = token_ref.strip_prefix("ethereum:0x") {
        if hex_part.len() != 40
            || !hex_part
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(format!(
                "an ERC-20 token_ref is `ethereum:0x<40 lowercase hex>`: {:?}",
                token_ref
            ));
        }
        Ok(token_ref.to_string())
    } else {
        Err(format!(
            "token_ref must start with `tezos:` or `ethereum:0x`: {:?}",
            token_ref
        ))
    }
}

fn asset_ref(token_ref: &str, k: &str) -> Result<String, String> {
    let token_ref = canonical_token_ref(token_ref)?;
    if !is_canonical_decimal(k) || k.parse::<u8>().map_or(true, |k| k > K_MAX) {
        return Err(format!(
            "k must be canonical decimal in 0..={}: {:?}",
            K_MAX, k
        ));
    }
    Ok(format!("{};k={}", token_ref, k))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 2 {
        eprintln!(
            "usage: derive_asset_id_cli <token_ref> <k>\n\
             prints H(\"tzel:asset:\" ‖ token_ref ‖ \";k=\" ‖ k), the zone's asset id;\n\
             token_ref is tezos:<KT1>#<token_id> (FA2) or ethereum:0x<40 lowercase hex> (ERC-20)"
        );
        std::process::exit(64);
    }
    match asset_ref(&args[0], &args[1]) {
        Ok(asset_ref) => println!("{}", hex::encode(derive_asset_id(&asset_ref))),
        Err(e) => {
            eprintln!("derive_asset_id_cli: {}", e);
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The ids the zone's token-flow fixtures carry.
    #[test]
    fn matches_the_zone_fixture_asset_ids() {
        let id = |t: &str, k: &str| hex::encode(derive_asset_id(&asset_ref(t, k).unwrap()));
        assert_eq!(
            id("tezos:KT1FAqibnoQb1rKyhsrEs9HYrmGBjY85HhXu#0", "2"),
            "9344d05f8c3f709dedcbf13c12ab9ea76514cad799b9980265b8451936c39f04"
        );
        assert_eq!(
            id("ethereum:0x663f3ad617193148711d28f5334ee4ed07016602", "12"),
            "d620bfd9e25db9d2232a78fc0177edda8e898326ce7316938cdd17b4ab6cbd03"
        );
    }

    #[test]
    fn rejects_non_canonical_input() {
        for (t, k) in [
            ("tezos:KT1FAqibnoQb1rKyhsrEs9HYrmGBjY85HhXu#01", "2"),
            ("tezos: KT1FAqibnoQb1rKyhsrEs9HYrmGBjY85HhXu#0", "2"),
            ("tezos:KT1FAqibnoQb1rKyhsrEs9HYrmGBjY85HhXu", "2"),
            ("ethereum:0x663F3ad617193148711d28f5334ee4ed07016602", "12"),
            ("ethereum:0x663f3ad617193148711d28f5334ee4ed07016602", "012"),
            ("ethereum:0x663f3ad617193148711d28f5334ee4ed07016602", "58"),
            ("KT1FAqibnoQb1rKyhsrEs9HYrmGBjY85HhXu#0", "2"),
        ] {
            assert!(asset_ref(t, k).is_err(), "{t} {k}");
        }
    }
}
