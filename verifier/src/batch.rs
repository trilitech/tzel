//! Batch verification: one aggregate root proves that each member of a batch, in order, has a valid zk proof of its
//! program (`tzel_core::batch_wire`, leanVM's mixed aggregation trees, `aggregation::tree::mixed`).
//!
//! The root is a plain leanVM proof of the batch tree's leaf or node guest, on the statement
//!
//! ```text
//! leaf: H(T ‖ h_in ‖ h_out ‖ F)
//! node: H(T ‖ iv_L ‖ iv_I ‖ h_in ‖ h_out ‖ F ‖ L ‖ I)
//! ```
//!
//! with `H` Keccak-256 and:
//!
//! - `T = H(zkiv_0 ‖ … ‖ zkiv_15)` the program table's digest: slot `j < 11` holds the zk IV
//!   `zkiv_j = Keccak(ZK_TAG ‖ iv_j)` of the `j`-th program of `programs::program_table`, the other slots 32 zero
//!   bytes;
//! - `iv_L`, `iv_I` the mixed leaf's and node's IVs (pinned);
//! - `h_in = 0`, and `h_out` the chain `h_{i+1} = H(h_i ‖ zkiv_{s_i} ‖ pi_i)` over all the members in batch order,
//!   `s_i` the slot of the program member `i`'s preimage names and `pi_i` its sighash;
//! - `F` the root's deferred claim on the table polynomial `P(b, x) = Σ_j eq(b, j) B_j(x)` (`b` the slot's 4 bits,
//!   `x` a program bytecode's variables, `B_j` slot `j`'s stacked bytecode, zero for an unused slot), `L`, `I` its
//!   claims on the leaf's and the node's stacked bytecodes, each its words (24 bytes each) zero-padded to 16 bytes.
//!
//! Every hash input is as leanVM's `TreeProof::statement` and `ProgramTable` lay it out, and the tests check this
//! verifier against `TreeProof::verify_mixed`. A sighash is any 32 bytes: its two 16-byte halves are the two cells
//! of a public input, so no member can make a cell leanVM would refuse.
//!
//! The guests' checks give: every leaf verified each of its children, a zk proof of the program in the slot the
//! child's bits name, under that slot's IV, on the public input it chains with that IV; every node verified its
//! children, leaves or nodes of the same guests under the same table, chaining them end to end.
//!
//! The members' statements are never read from the batch message (which no longer carries them,
//! `batch_wire` version 3): the caller passes the output preimages it built itself from the operations it is about
//! to apply, and `h_out` is computed from those. A member's slot is taken from that preimage, never from the
//! aggregator, so the chain the root must match binds each applied operation, in order, to the program its
//! statement names and to its sighash: a root over any other operations, or the same in another order, does not
//! verify. What no guest checks is the value of a deferred claim, so this verifier evaluates
//! the root's claims; a root is accepted only with all of them evaluated (leanVM's `doc/zk-aggregation.md`, sections
//! 2 and 2.1, the invariant).
//!
//! The tree's shape is fixed (`batch_wire::BATCH_*`): the root must be a leaf iff the batch has at most
//! `BATCH_LEAF_ARITY` members, and must be proved at `BATCH_ROOT_LOG_INV_RATE`. Below the root the shape is not
//! visible to a verifier and soundness does not rest on it: every node of the guests checks its children whatever
//! their number (1 to 16 a leaf, 2 to 16 a node) and rate.

use std::sync::OnceLock;

use anyhow::{anyhow, ensure, Result};
use lean_verifier::{Bytecode, E};
use sha3::{Digest as _, Keccak256};
use tzel_core::batch_wire::{
    root_claims, BatchClaim, BatchRoot, BATCH_ROOT_LOG_INV_RATE, BATCH_TABLE_SLOTS,
    BATCH_TABLE_SLOT_BITS, MAX_BATCH_MEMBERS,
};
use tzel_core::F;

use crate::programs::{self, Statement, N_PROGRAMS, PROGRAMS};

// The table holds every program; the build checks their IVs are distinct (`build.rs`).
const _: () = assert!(N_PROGRAMS <= BATCH_TABLE_SLOTS);

/// A pair of batch guests: (kbc, leaf IV, node IV, zstd prepared leaf, zstd prepared node).
type Guest = (usize, [u8; 32], [u8; 32], &'static [u8], &'static [u8]);

include!(concat!(env!("OUT_DIR"), "/batch_guests.rs"));

/// The largest prepared guest accepted (they are about 5.7 MB).
const MAX_PREPARED_GUEST_BYTES: usize = 16 << 20;

/// The batch tree's leaf and node guests, decompressed once per process.
fn guests() -> Result<(&'static Bytecode, &'static Bytecode)> {
    static LOADED: [OnceLock<Bytecode>; 2] = [const { OnceLock::new() }; 2];
    let [(_, leaf_iv, node_iv, leaf, node)] = GUESTS;
    let load = |slot: &'static OnceLock<Bytecode>,
                iv: [u8; 32],
                compressed: &[u8]|
     -> Result<&'static Bytecode> {
        if let Some(b) = slot.get() {
            return Ok(b);
        }
        let prepared = zstd::bulk::decompress(compressed, MAX_PREPARED_GUEST_BYTES)
            .map_err(|e| anyhow!("decompress batch guest: {e}"))?;
        // Made at build time from the compiled guest, whose IV was checked against the pin and against the prepared
        // form's own (`build.rs`).
        let bytecode = Bytecode::from_prepared(&prepared)
            .map_err(|e| anyhow!("batch guest bytecode: {e:?}"))?;
        ensure!(
            bytecode.fiat_shamir_iv() == iv,
            "batch guest does not match its IV"
        );
        Ok(slot.get_or_init(|| bytecode))
    };
    Ok((
        load(&LOADED[0], leaf_iv, leaf)?,
        load(&LOADED[1], node_iv, node)?,
    ))
}

fn keccak(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Keccak256::new();
    for part in parts {
        h.update(part);
    }
    h.finalize().into()
}

/// The program table: each slot's zk IV (`Keccak(ZK_TAG ‖ iv)`), 32 zero bytes past the programs, and the table's
/// digest `T` (leanVM's `ProgramTable::digest`: a digest's two 128-bit cells are its 32 bytes, as cells hash).
struct Table {
    slots: [[u8; 32]; BATCH_TABLE_SLOTS],
    digest: [u8; 32],
}

fn table() -> &'static Table {
    static TABLE: OnceLock<Table> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut slots = [[0; 32]; BATCH_TABLE_SLOTS];
        for (slot, program) in slots.iter_mut().zip(&PROGRAMS) {
            *slot = lean_verifier::zk::zk_fiat_shamir_iv(&program.2);
        }
        let digest = keccak(&[slots.as_flattened()]);
        Table { slots, digest }
    })
}

/// The program table's digest `T`, which a root's statement carries. For tests.
pub fn table_digest() -> [u8; 32] {
    table().digest
}

/// The zk IV of slot `slot`: 32 zero bytes for an unused slot. For tests.
pub fn slot_zk_iv(slot: usize) -> Option<[u8; 32]> {
    table().slots.get(slot).copied()
}

/// The mixed chain over `members` from zero: `h_{i+1} = H(h_i ‖ zkiv_{s_i} ‖ pi_i)`, each member its program's slot
/// and its public input (leanVM's `ProgramTable::chain`). `None` if a member names a slot no program fills.
pub fn chain(members: &[(usize, &[u8; 32])]) -> Option<[u8; 32]> {
    let table = table();
    members.iter().try_fold([0; 32], |h, &(slot, pi)| {
        (slot < N_PROGRAMS).then(|| keccak(&[&h, &table.slots[slot], pi]))
    })
}

fn word(e: &E) -> [u64; 3] {
    [e.c0, e.c1, e.c2]
}

fn element(w: &[u64; 3]) -> E {
    E::new(w[0], w[1], w[2])
}

/// A claim's words as a statement hashes them: 24 bytes each, little-endian limbs, zero-padded to 16 bytes.
fn claim_bytes(claim: &BatchClaim) -> Vec<u8> {
    let mut bytes: Vec<u8> = claim
        .point
        .iter()
        .chain([&claim.value])
        .flatten()
        .flat_map(|limb| limb.to_le_bytes())
        .collect();
    bytes.resize(bytes.len().next_multiple_of(16), 0);
    bytes
}

/// The statement of a root: the 32 bytes its proof's public input is.
fn root_statement(
    guest_ivs: Option<(&[u8; 32], &[u8; 32])>,
    h_out: &[u8; 32],
    claims: &[BatchClaim],
) -> [u8; 32] {
    let mut preimage = table().digest.to_vec();
    if let Some((leaf, node)) = guest_ivs {
        preimage.extend_from_slice(leaf);
        preimage.extend_from_slice(node);
    }
    preimage.extend_from_slice(&[0; 32]);
    preimage.extend_from_slice(h_out);
    for claim in claims {
        preimage.extend(claim_bytes(claim));
    }
    keccak(&[&preimage])
}

/// Whether `claim` holds on `bytecode`: its point has the bytecode's variables and its value is the bytecode's
/// multilinear there.
fn claim_holds(bytecode: &Bytecode, claim: &BatchClaim) -> bool {
    let point: Vec<E> = claim.point.iter().map(element).collect();
    point.len() < 64
        && bytecode.len() == 1 << point.len()
        && bytecode
            .evaluate(&point)
            .is_ok_and(|value| word(&value) == claim.value)
}

/// Whether the foreign claim holds on the table polynomial `P(b, x) = Σ_j eq(b, j) B_j(x)`: its point is the slot's
/// `BATCH_TABLE_SLOT_BITS` bits `b`, then a program bytecode's variables `x`; its value is every program's bytecode
/// at `x` (`Bytecode::evaluate_many`), weighed by `eq(b, j) = Π_k (b_k if bit k of j is set, else 1 + b_k)`
/// (characteristic 2). An unused slot's bytecode is zero.
fn foreign_claim_holds(claim: &BatchClaim) -> Result<bool> {
    let bytecodes = (0..N_PROGRAMS)
        .map(programs::bytecode_of_slot)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| anyhow!(e))?;
    let x_vars = bytecodes[0].len().trailing_zeros() as usize;
    if claim.point.len() != BATCH_TABLE_SLOT_BITS + x_vars {
        return Ok(false);
    }
    let point: Vec<E> = claim.point.iter().map(element).collect();
    let (bits, x) = point.split_at(BATCH_TABLE_SLOT_BITS);
    let Ok(values) = Bytecode::evaluate_many(&bytecodes, x) else {
        return Ok(false);
    };
    let value = values
        .into_iter()
        .enumerate()
        .fold(E::ZERO, |sum, (j, at)| {
            let eq = (0..BATCH_TABLE_SLOT_BITS).fold(E::ONE, |eq, k| {
                eq * if j >> k & 1 == 1 {
                    bits[k]
                } else {
                    E::ONE + bits[k]
                }
            });
            sum + eq * at
        });
    Ok(word(&value) == claim.value)
}

/// Verify a batch's root over `members`, each its program's slot in `programs::program_table` and its public input
/// (its sighash), in batch order. Part of [`verify_aggregate_batch`], which takes each slot from the member's
/// preimage; public for tests.
#[doc(hidden)]
pub fn verify_root(members: &[(usize, &[u8; 32])], root: &BatchRoot) -> Result<()> {
    let n = members.len();
    ensure!(
        (1..=MAX_BATCH_MEMBERS).contains(&n),
        "a batch has 1 to {MAX_BATCH_MEMBERS} members, not {n}"
    );
    let h_out = chain(members).ok_or_else(|| anyhow!("a member of no TzEL program's slot"))?;
    let expected_claims = root_claims(n);
    let is_leaf = expected_claims == 1;
    ensure!(
        root.claims.len() == expected_claims,
        "a root over {n} members must be a {} ({expected_claims} claims), not {} claims",
        if is_leaf { "leaf" } else { "node" },
        root.claims.len()
    );
    // The root's rate, from its header, before the guests are loaded and the proof verified.
    crate::bundle::require_announced_rate(&root.proof, BATCH_ROOT_LOG_INV_RATE)
        .map_err(|e| anyhow!("batch root: {e}"))?;
    let (leaf, node) = guests()?;
    let (leaf_iv, node_iv) = (leaf.fiat_shamir_iv(), node.fiat_shamir_iv());
    let statement = root_statement(
        (!is_leaf).then_some((&leaf_iv, &node_iv)),
        &h_out,
        &root.claims,
    );
    let root_guest = if is_leaf { leaf } else { node };
    let summary = lean_verifier::verify_execution(root_guest, &statement, &root.proof)
        .map_err(|e| anyhow!("batch root does not verify: {e:?}"))?;
    // And from the verified summary.
    ensure!(
        summary.log_inv_rate == BATCH_ROOT_LOG_INV_RATE,
        "batch root at rate 2^-{}, not 2^-{BATCH_ROOT_LOG_INV_RATE}",
        summary.log_inv_rate
    );
    // Last, the deferred claims: the foreign one on the table polynomial (every program at one point), then the
    // leaf's and the node's on their bytecodes.
    ensure!(
        foreign_claim_holds(&root.claims[0])?,
        "a batch root's deferred claim on the program table does not hold"
    );
    for (claim, bytecode) in root.claims[1..].iter().zip([leaf, node]) {
        ensure!(
            claim_holds(bytecode, claim),
            "a batch root's deferred claim on a guest does not hold"
        );
    }
    Ok(())
}

/// Verify an aggregate batch's root against `expected`: the output preimages of the batch's members, in batch order,
/// as the caller built them from the operations it applies (never as an aggregator or a message gives them). Each
/// preimage must name a TzEL program and its sighash, and the root must prove that each member, in that order, has a
/// valid zk proof of that program on that sighash.
///
/// Returns each member's [`Statement`], in batch order: what the single-proof path reads out of a member's preimage
/// (`ProofBundle::statement`). The caller still checks each member's circuit against the operation it carries
/// ([`crate::DirectProofVerifier::validate_aggregate_batch`] does), then applies the members as it applies a proved
/// operation.
pub fn verify_aggregate_batch(expected: &[Vec<F>], root: &BatchRoot) -> Result<Vec<Statement>> {
    let n = expected.len();
    ensure!(
        (1..=MAX_BATCH_MEMBERS).contains(&n),
        "a batch has 1 to {MAX_BATCH_MEMBERS} members, not {n}"
    );
    let statements = (expected.iter())
        .map(|preimage| programs::statement_of_preimage(preimage))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| anyhow!("batch member: {e}"))?;
    // Each member's slot is the one of the program its preimage names, never one the aggregator gives.
    let members = (statements.iter())
        .map(|s| Ok((programs::slot(s.kind, s.n_inputs)?, &s.sighash)))
        .collect::<Result<Vec<_>, String>>()
        .map_err(|e| anyhow!("batch member: {e}"))?;
    verify_root(&members, root)?;
    Ok(statements)
}

/// Decode a batch message (`batch_wire`) and verify its root against `expected` ([`verify_aggregate_batch`]): the
/// message must be over exactly `expected.len()` members.
pub fn verify_aggregate_batch_bytes(expected: &[Vec<F>], bytes: &[u8]) -> Result<Vec<Statement>> {
    let (n, root) = tzel_core::batch_wire::decode_aggregate_batch(bytes).map_err(|e| anyhow!(e))?;
    ensure!(
        n == expected.len(),
        "a batch message over {n} members for {} expected members",
        expected.len()
    );
    verify_aggregate_batch(expected, &root)
}

/// The batch tree's guests' IVs: (leaf, node). For the aggregator and tests.
pub fn guest_ivs() -> ([u8; 32], [u8; 32]) {
    (GUESTS[0].1, GUESTS[0].2)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_holds_each_program_once_then_zeros() {
        let table = table();
        for j in 0..BATCH_TABLE_SLOTS {
            assert_eq!(table.slots[j] == [0; 32], j >= N_PROGRAMS, "slot {j}");
            assert!(!table.slots[..j].contains(&table.slots[j]) || j >= N_PROGRAMS);
        }
        assert_eq!(table.digest, keccak(&[table.slots.as_flattened()]));
    }

    /// Each slot's prepared bytecode is the program the circuit compiles for it: its IV recomputed from the
    /// compiled bytecode, and its evaluation at a point.
    #[test]
    fn each_slots_bytecode_is_its_program() {
        let point: Vec<E> = (0..BATCH_TABLE_SLOT_BITS as u64 + 19)
            .map(|i| E::new(i * 0x9e37_79b9 + 1, i ^ 0x1234_5678_9abc, 7 * i + 3))
            .collect();
        for (j, (kind, n)) in programs::program_table().enumerate() {
            let compiled = tzel_circuit::program(kind, n);
            let compiled = compiled.bytecode();
            let ours = programs::bytecode_of_slot(j).unwrap();
            assert_eq!(compiled.fiat_shamir_iv(), ours.fiat_shamir_iv());
            assert_eq!(
                lean_verifier::zk::zk_fiat_shamir_iv(&compiled.fiat_shamir_iv()),
                table().slots[j]
            );
            let x = &point[..compiled.len().trailing_zeros() as usize];
            assert_eq!(compiled.evaluate(x).unwrap(), ours.evaluate(x).unwrap());
        }
    }

    #[test]
    fn a_member_of_no_programs_slot_has_no_chain() {
        let pi = [7; 32];
        assert!(chain(&[(0, &pi), (N_PROGRAMS - 1, &pi)]).is_some());
        assert!(chain(&[(0, &pi), (N_PROGRAMS, &pi)]).is_none());
        assert!(chain(&[(BATCH_TABLE_SLOTS, &pi)]).is_none());
        assert_ne!(chain(&[(0, &pi)]), chain(&[(1, &pi)]));
    }

    #[test]
    fn a_claim_of_any_length_is_refused_without_panicking() {
        for vars in [0, 1, 3, 4, 18, 22, 24, 32, 63, 64, 200] {
            let claim = BatchClaim {
                point: vec![[1, 2, 3]; vars],
                value: [0; 3],
            };
            assert!(!foreign_claim_holds(&claim).unwrap(), "{vars}");
        }
    }
}
