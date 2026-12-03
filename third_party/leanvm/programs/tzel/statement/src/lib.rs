//! What a TzEL `leanVM` proof states, for verifiers.
//!
//! A proof attests that the guest program `ELF` ran and committed an output
//! preimage `[1, 3 + k, program_hash, k, public_outputs...]` whose `PublicValues`
//! digest is the proof's output. This crate holds exactly what a verifier needs
//! to check that statement: the ELF, the program-hash tags, the preimage layout
//! and its digest.
//!
//! It deliberately does not depend on the guest crate (`tzel-guest`): the guest's
//! constant-flow code uses a RISC-V-only assembly barrier and is never executed
//! by a verifier, so verifiers (the rollup kernel among them, built for
//! `wasm32`) must not compile it. `tzel-host` tests check that the constants
//! below match the guest's.
#![no_std]

extern crate alloc;

use alloc::{string::String, vec::Vec};
use leanvm_guest::PublicValues;

/// A 256-bit value (or 251-bit TzEL felt) represented as four little-endian 64-bit words.
pub type Felt = [u64; 4];

/// Canonical leanVM program hash committed for TzEL `Shield`.
pub const PROGRAM_HASH_SHIELD: Felt = [
    0x545A_454C_5F53_4844,
    0x4C45_414E_564D_5F31,
    0x0000_0000_0000_0001,
    0x0300_0000_0000_0000,
];

/// Canonical leanVM program hash committed for TzEL `Transfer`.
pub const PROGRAM_HASH_TRANSFER: Felt = [
    0x545A_454C_5F58_4652,
    0x4C45_414E_564D_5F31,
    0x0000_0000_0000_0002,
    0x0300_0000_0000_0000,
];

/// Canonical leanVM program hash committed for TzEL `Unshield`.
pub const PROGRAM_HASH_UNSHIELD: Felt = [
    0x545A_454C_5F55_4E53,
    0x4C45_414E_564D_5F31,
    0x0000_0000_0000_0003,
    0x0300_0000_0000_0000,
];

/// Embedded RV64IM guest ELF (`../tzel.elf`), the program every TzEL proof is about.
pub const ELF: &[u8] = include_bytes!("../../tzel.elf");

/// Embed a `u64` into the low word of a `Felt`.
pub const fn u64_to_felt(v: u64) -> Felt {
    [v, 0, 0, 0]
}

/// Convert a `Felt` (`[u64; 4]` LE) to a 32-byte little-endian array (`tzel_core::F`).
pub fn felt_to_bytes_le(f: &Felt) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, w) in f.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&w.to_le_bytes());
    }
    out
}

/// Convert a 32-byte little-endian array (`tzel_core::F`) to a `Felt` (`[u64; 4]` LE).
pub fn felt_from_bytes_le(b: &[u8; 32]) -> Felt {
    core::array::from_fn(|i| {
        let mut w = [0u8; 8];
        w.copy_from_slice(&b[i * 8..(i + 1) * 8]);
        u64::from_le_bytes(w)
    })
}

/// Wrap raw circuit public outputs in the 4-element single-task bootloader header
/// expected by `tzel_core::parse_single_task_output_preimage` and `transition_public_outputs`.
pub fn wrap_bootloader_output_preimage(program_hash: Felt, public_outputs: &[Felt]) -> Vec<Felt> {
    let k = public_outputs.len();
    let mut out = Vec::with_capacity(4 + k);
    out.push(u64_to_felt(1));
    out.push(u64_to_felt((3 + k) as u64));
    out.push(program_hash);
    out.push(u64_to_felt(k as u64));
    out.extend_from_slice(public_outputs);
    out
}

/// Validate the 4-element bootloader header and compute the `leanVM` `PublicValues` digest
/// for a full `output_preimage` slice (`[1, 3 + k, program_hash, k, public_outputs...]`).
pub fn validate_and_digest_preimage(output_preimage: &[Felt]) -> Result<[u64; 4], String> {
    if output_preimage.len() < 5 {
        return Err("output_preimage too short".into());
    }
    let k = output_preimage.len() - 4;
    if output_preimage[0] != u64_to_felt(1) {
        return Err("invalid bootloader task count in output_preimage".into());
    }
    if output_preimage[1] != u64_to_felt((3 + k) as u64) {
        return Err("invalid bootloader task output size in output_preimage".into());
    }
    if output_preimage[3] != u64_to_felt(k as u64) {
        return Err("invalid public output array length in output_preimage".into());
    }
    let prog = output_preimage[2];
    let pub_outs = &output_preimage[4..];
    let is_u64_felt = |f: &Felt| f[1] == 0 && f[2] == 0 && f[3] == 0;
    let valid_prog = if prog == PROGRAM_HASH_SHIELD {
        k == 10 && is_u64_felt(&pub_outs[2]) && is_u64_felt(&pub_outs[3]) && is_u64_felt(&pub_outs[4])
    } else if prog == PROGRAM_HASH_TRANSFER {
        (12..=16).contains(&k) && is_u64_felt(&pub_outs[k - 9])
    } else if prog == PROGRAM_HASH_UNSHIELD {
        (13..=17).contains(&k)
            && is_u64_felt(&pub_outs[k - 10])
            && pub_outs[k - 10][0] > 0
            && is_u64_felt(&pub_outs[k - 8])
    } else {
        false
    };
    if !valid_prog {
        return Err("unknown or mismatched leanVM program hash in output_preimage".into());
    }
    let mut public = PublicValues::new();
    for felt in output_preimage {
        public.commit(felt);
    }
    Ok(public.digest())
}

/// Compute the `leanVM` `PublicValues` digest for an `output_preimage` slice of `Felt`s.
///
/// # Panics
///
/// Panics if `output_preimage` fails [`validate_and_digest_preimage`].
pub fn public_digest_for_preimage(output_preimage: &[Felt]) -> [u64; 4] {
    validate_and_digest_preimage(output_preimage).expect("valid output_preimage")
}
