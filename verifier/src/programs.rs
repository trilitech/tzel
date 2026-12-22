//! The fixed table of programs a TzEL proof may be of, and the statement an
//! output preimage names.
//!
//! The guest `circuit/guests/tzel.py` compiles to one program per statement
//! kind and input count (transfers and unshields of 1 to 5 inputs, the
//! shield): 11 programs, compiled at build time (`build.rs`), and embedded in leanVM's prepared form. A proof is
//! checked against the program its output preimage selects:
//!
//! - the kind is the one whose program hash the preimage holds, which the
//!   caller has checked against the circuit the request is for
//!   (`validate_stark_circuit`);
//! - the input count follows from the number of public outputs, which the
//!   ledger checks against the request's nullifiers.
//!
//! The proof's public input is the statement's sighash, rebuilt here from the
//! public outputs (circuit/HASHES.md): a proof of any other outputs, or of
//! another program, fails. A kind's program hash is
//! `H(iv_1 ‖ … ‖ iv_k ‖ T(kind))` over the Fiat-Shamir IVs of its programs in
//! input-count order, tag `tzelPRGM`.

use std::sync::OnceLock;

use tzel_core::statement_hashes::{self, kind};
use tzel_core::{felt_to_u64, parse_single_task_output_preimage, ProgramHashes, F};

include!(concat!(env!("OUT_DIR"), "/programs.rs"));

/// The tag of a kind's program hash.
pub const PROGRAM_HASH_TAG: &[u8; 8] = b"tzelPRGM";

/// The largest prepared program accepted (a shield's is about 1 MiB).
const MAX_PREPARED_BYTES: usize = 8 << 20;

/// A statement a proof is checked against.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Statement {
    pub kind: u8,
    pub n_inputs: usize,
    pub sighash: F,
}

fn index(kind: u8, n_inputs: usize) -> Result<usize, String> {
    PROGRAMS
        .iter()
        .position(|&(k, n, _, _)| (k, n) == (kind, n_inputs))
        .ok_or_else(|| format!("no TzEL program for kind {kind} with {n_inputs} inputs"))
}

/// The programs, (kind, input count), in the table's order: transfers of 1 to 5 inputs, unshields of 1 to 5, the
/// shield. A program's place in it is its slot in a batch's program table (`batch`).
pub fn program_table() -> impl Iterator<Item = (u8, usize)> {
    PROGRAMS.iter().map(|&(kind, n, _, _)| (kind, n))
}

/// The slot of program (`kind`, `n_inputs`): its place in [`program_table`].
pub fn slot(kind: u8, n_inputs: usize) -> Result<usize, String> {
    index(kind, n_inputs)
}

/// The number of programs.
pub const N_PROGRAMS: usize = PROGRAMS.len();

/// The Fiat-Shamir IV of program (`kind`, `n_inputs`).
pub fn fiat_shamir_iv(kind: u8, n_inputs: usize) -> Result<[u8; 32], String> {
    Ok(PROGRAMS[index(kind, n_inputs)?].2)
}

/// The bytecode of program (`kind`, `n_inputs`), decompressed and prepared
/// once per process.
pub fn bytecode(kind: u8, n_inputs: usize) -> Result<&'static lean_verifier::Bytecode, String> {
    bytecode_of_slot(index(kind, n_inputs)?)
}

/// The bytecode of the program in slot `i` of [`program_table`], decompressed and prepared once per process.
pub fn bytecode_of_slot(i: usize) -> Result<&'static lean_verifier::Bytecode, String> {
    static BYTECODES: [OnceLock<lean_verifier::Bytecode>; N_PROGRAMS] =
        [const { OnceLock::new() }; N_PROGRAMS];
    if i >= N_PROGRAMS {
        return Err(format!("no TzEL program in slot {i}"));
    }
    if let Some(b) = BYTECODES[i].get() {
        return Ok(b);
    }
    let (_, _, iv, compressed) = PROGRAMS[i];
    let prepared = zstd::bulk::decompress(compressed, MAX_PREPARED_BYTES)
        .map_err(|e| format!("decompress program: {e}"))?;
    // The prepared form was made from the compiled bytecode at build time, where the programs' hashes were checked
    // against the pinned ones (`build.rs`): it is read back without rehashing the bytecode.
    let bytecode = lean_verifier::Bytecode::from_prepared(&prepared)
        .map_err(|e| format!("program bytecode: {e:?}"))?;
    if bytecode.fiat_shamir_iv() != iv {
        return Err("program bytecode does not match its IV".into());
    }
    Ok(BYTECODES[i].get_or_init(|| bytecode))
}

/// The program hash of `kind`: over the IVs of its programs.
pub fn program_hash(kind: u8) -> F {
    let ivs: Vec<&[u8]> = PROGRAMS
        .iter()
        .filter(|p| p.0 == kind)
        .map(|p| p.2.as_slice())
        .collect();
    statement_hashes::hash(&ivs, PROGRAM_HASH_TAG, u64::from(kind))
}

/// The program hashes of the three kinds, from the compiled table.
pub fn compiled_program_hashes() -> ProgramHashes {
    ProgramHashes {
        shield: program_hash(kind::SHIELD),
        transfer: program_hash(kind::TRANSFER),
        unshield: program_hash(kind::UNSHIELD),
    }
}

/// Public outputs of a kind without its nullifiers.
fn fixed_outputs(kind: u8) -> usize {
    match kind {
        kind::TRANSFER => 11,
        kind::UNSHIELD => 12,
        _ => 10,
    }
}

fn amount(f: &F, name: &str) -> Result<u64, String> {
    felt_to_u64(f).map_err(|_| format!("{name} does not fit in u64"))
}

/// The statement a bootloader-framed output preimage
/// (`[1, 3 + k, program_hash, k, outputs…]`) names: the kind its program
/// hash is the canonical hash of, the input count its `k` gives, and the
/// sighash of its outputs.
pub fn statement_of_preimage(output_preimage: &[F]) -> Result<Statement, String> {
    let parsed = parse_single_task_output_preimage(output_preimage)?;
    let hashes = ProgramHashes::leanvm();
    let kind = if parsed.program_hash == &hashes.transfer {
        kind::TRANSFER
    } else if parsed.program_hash == &hashes.unshield {
        kind::UNSHIELD
    } else if parsed.program_hash == &hashes.shield {
        kind::SHIELD
    } else {
        return Err("output preimage names no TzEL program".into());
    };
    let (len, o) = parsed
        .public_outputs
        .split_first()
        .ok_or("public output array missing its length")?;
    if felt_to_u64(len).ok() != Some(o.len() as u64) {
        return Err("public output array length mismatch".into());
    }
    let n = o
        .len()
        .checked_sub(fixed_outputs(kind))
        .ok_or("too few public outputs")?;
    if kind == kind::SHIELD && n != 0 || kind != kind::SHIELD && !(1..=5).contains(&n) {
        return Err(format!("no TzEL program for kind {kind} with {n} inputs"));
    }
    let sighash = match kind {
        kind::TRANSFER => {
            let t = 3 + n;
            tzel_core::transfer_sighash(
                &o[0],
                &o[1],
                &o[2..2 + n],
                amount(&o[2 + n], "fee")?,
                &o[t],
                &o[t + 1],
                &o[t + 2],
                &o[t + 3],
                &o[t + 4],
                &o[t + 5],
                &o[t + 6],
                &o[t + 7],
            )
        }
        kind::UNSHIELD => {
            let t = 2 + n;
            tzel_core::unshield_sighash(
                &o[0],
                &o[1],
                &o[2..2 + n],
                amount(&o[t], "v_pub")?,
                &o[t + 1],
                amount(&o[t + 2], "fee")?,
                &o[t + 3],
                &o[t + 4],
                &o[t + 5],
                &o[t + 6],
                &o[t + 7],
                &o[t + 8],
                &o[t + 9],
            )
        }
        _ => tzel_core::shield_sighash(
            &o[0],
            &o[1],
            amount(&o[2], "v_note")?,
            amount(&o[3], "fee")?,
            amount(&o[4], "producer_fee")?,
            &o[5],
            &o[6],
            &o[7],
            &o[8],
            &o[9],
        ),
    };
    Ok(Statement {
        kind,
        n_inputs: n,
        sighash,
    })
}

/// The bootloader-framed output preimage of `kind`'s public outputs:
/// `[1, 3 + k, program_hash, k, outputs…]`.
pub fn output_preimage(kind: u8, public_outputs: &[F]) -> Vec<F> {
    let k = public_outputs.len() as u64;
    let hashes = ProgramHashes::leanvm();
    let program_hash = match kind {
        kind::TRANSFER => hashes.transfer,
        kind::UNSHIELD => hashes.unshield,
        _ => hashes.shield,
    };
    let mut pre = vec![
        tzel_core::u64_to_felt(1),
        tzel_core::u64_to_felt(3 + k),
        program_hash,
        tzel_core::u64_to_felt(k),
    ];
    pre.extend_from_slice(public_outputs);
    pre
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A shield's three amounts are public outputs: the guest range checks them, and the verifier also refuses any that
    /// does not fit in a u64 before it builds the sighash, so an operation can only name amounts the kernel can debit.
    #[test]
    fn a_shield_amount_beyond_u64_is_refused() {
        let mut outputs = vec![[0u8; 32]; fixed_outputs(kind::SHIELD)];
        for (i, v) in [(2, 5u64), (3, 1), (4, 1)] {
            outputs[i] = tzel_core::u64_to_felt(v);
        }
        let ok = statement_of_preimage(&output_preimage(kind::SHIELD, &outputs))
            .expect("in-range amounts");
        assert_eq!((ok.kind, ok.n_inputs), (kind::SHIELD, 0));
        for (i, name) in [(2, "v_note"), (3, "fee"), (4, "producer_fee")] {
            for byte in [8, 15, 16, 31] {
                let mut bad = outputs.clone();
                bad[i][byte] = 1;
                let err = statement_of_preimage(&output_preimage(kind::SHIELD, &bad)).unwrap_err();
                assert_eq!(err, format!("{name} does not fit in u64"), "byte {byte}");
            }
        }
    }
}
