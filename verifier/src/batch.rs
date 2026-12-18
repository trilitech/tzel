//! Batch verification: one aggregate root per TzEL program proves that each member of a batch, in order, has a
//! valid zk proof of its program (`tzel_core::batch_wire`, leanVM's `aggregation::tree` with zk leaves).
//!
//! The members of one program form a group, in batch order. A group's root is a plain leanVM proof of the batch
//! tree's leaf or node guest, on the statement
//!
//! ```text
//! leaf: H(iv_F ‖ h_in ‖ h_out ‖ F)
//! node: H(iv_F ‖ iv_L ‖ iv_I ‖ h_in ‖ h_out ‖ F ‖ L ‖ I)
//! ```
//!
//! with `H` Keccak-256, `iv_F = Keccak(ZK_TAG ‖ iv)` the zk IV of the group's program, `iv_L`, `iv_I` the leaf's and
//! the node's IVs (pinned), `h_in = 0`, `h_out` the chain `h_{i+1} = H(h_i ‖ pi_i)` over the group's members' public
//! inputs (their sighashes) in order, and `F`, `L`, `I` the root's deferred claims on the program's, the leaf's and
//! the node's stacked bytecodes, each its words (24 bytes each) zero-padded to 16 bytes. Every hash input is as
//! leanVM's `TreeProof::statement` lays it out, and the tests check this verifier against `TreeProof::verify_zk`.
//!
//! The guests' checks give: every leaf verified its children, zk proofs of the program named by `iv_F` on the public
//! inputs it chains, and every node verified its children, leaves or nodes of the same guests, chaining them end to
//! end. What no guest checks is the value of a deferred claim, so this verifier evaluates the root's claims on their
//! bytecodes; a root is accepted only with all of them evaluated (leanVM's `doc/zk-aggregation.md`, section 2, the
//! invariant).
//!
//! The tree's shape is fixed (`batch_wire::BATCH_*`): the root must be a leaf iff its group has at most
//! `BATCH_LEAF_ARITY` members, and must be proved at `BATCH_ROOT_LOG_INV_RATE`. Below the root the shape is not
//! visible to a verifier and soundness does not rest on it: every node of the guests checks its children whatever
//! their number (1 to 16 a leaf, 2 to 16 a node) and rate.

use std::sync::OnceLock;

use anyhow::{anyhow, bail, ensure, Result};
use lean_verifier::{Bytecode, E};
use sha3::{Digest as _, Keccak256};
use tzel_core::batch_wire::{
    root_is_leaf, AggregateBatch, BatchClaim, BatchRoot, BATCH_ROOT_LOG_INV_RATE, MAX_BATCH_MEMBERS,
};

use crate::programs::{self, Statement, PROGRAMS};

/// A pair of batch guests: (kbc, leaf IV, node IV, zstd prepared leaf, zstd prepared node).
type Guest = (usize, [u8; 32], [u8; 32], &'static [u8], &'static [u8]);

include!(concat!(env!("OUT_DIR"), "/batch_guests.rs"));

/// The largest prepared guest accepted (they are about 5.7 MB).
const MAX_PREPARED_GUEST_BYTES: usize = 16 << 20;

/// `log_2` of a program's instructions, from its stacked bytecode's entries.
fn kbc_of(bytecode: &Bytecode) -> usize {
    bytecode.len().trailing_zeros() as usize - lean_verifier::layout::BUS_BITS
}

/// The batch tree's leaf and node guests for programs of `2^kbc` instructions, decompressed once per process.
fn guests(kbc: usize) -> Result<(&'static Bytecode, &'static Bytecode)> {
    static LOADED: [[OnceLock<Bytecode>; 2]; GUESTS.len()] =
        [const { [const { OnceLock::new() }, const { OnceLock::new() }] }; GUESTS.len()];
    let i = GUESTS
        .iter()
        .position(|g| g.0 == kbc)
        .ok_or_else(|| anyhow!("no batch guest for programs of 2^{kbc} instructions"))?;
    let (_, leaf_iv, node_iv, leaf, node) = GUESTS[i];
    let load = |slot: &'static OnceLock<Bytecode>,
                iv: [u8; 32],
                compressed: &[u8]|
     -> Result<&'static Bytecode> {
        if let Some(b) = slot.get() {
            return Ok(b);
        }
        let prepared = zstd::bulk::decompress(compressed, MAX_PREPARED_GUEST_BYTES)
            .map_err(|e| anyhow!("decompress batch guest: {e}"))?;
        // Made at build time from the compiled guest, whose IV was checked against the pin (`build.rs`).
        let bytecode = Bytecode::from_prepared(&prepared)
            .map_err(|e| anyhow!("batch guest bytecode: {e:?}"))?;
        ensure!(
            bytecode.fiat_shamir_iv() == iv,
            "batch guest does not match its IV"
        );
        Ok(slot.get_or_init(|| bytecode))
    };
    Ok((
        load(&LOADED[i][0], leaf_iv, leaf)?,
        load(&LOADED[i][1], node_iv, node)?,
    ))
}

fn keccak(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Keccak256::new();
    for part in parts {
        h.update(part);
    }
    h.finalize().into()
}

/// The chain over public inputs from zero: `h_{i+1} = H(h_i ‖ pi_i)` (leanVM's `tree::chain`: a digest's two
/// 128-bit halves are its 32 bytes, as cells hash).
pub fn chain<'a>(public_inputs: impl IntoIterator<Item = &'a [u8; 32]>) -> [u8; 32] {
    public_inputs
        .into_iter()
        .fold([0; 32], |h, pi| keccak(&[&h, pi]))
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

/// The statement of a group's root: the 32 bytes its proof's public input is.
fn root_statement(
    program_iv: &[u8; 32],
    guest_ivs: Option<(&[u8; 32], &[u8; 32])>,
    h_out: &[u8; 32],
    claims: &[BatchClaim],
) -> [u8; 32] {
    let iv_f = lean_verifier::zk::zk_fiat_shamir_iv(program_iv);
    let mut preimage = iv_f.to_vec();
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

/// Verify one group's root: program (`kind`, `n_inputs`), the group's public inputs in order. Part of
/// [`verify_aggregate_batch`], public for tests.
#[doc(hidden)]
pub fn verify_group_root(
    kind: u8,
    n_inputs: usize,
    public_inputs: &[&[u8; 32]],
    root: &BatchRoot,
) -> Result<()> {
    let program = programs::bytecode(kind, n_inputs).map_err(|e| anyhow!(e))?;
    let program_iv = programs::fiat_shamir_iv(kind, n_inputs).map_err(|e| anyhow!(e))?;
    let (leaf, node) = guests(kbc_of(program))?;
    let is_leaf = root_is_leaf(public_inputs.len());
    let (expected_claims, root_guest) = if is_leaf { (1, leaf) } else { (3, node) };
    ensure!(
        root.claims.len() == expected_claims,
        "a root over {} members must be a {} ({expected_claims} claims), not {} claims",
        public_inputs.len(),
        if is_leaf { "leaf" } else { "node" },
        root.claims.len()
    );
    let (leaf_iv, node_iv) = (leaf.fiat_shamir_iv(), node.fiat_shamir_iv());
    let statement = root_statement(
        &program_iv,
        (!is_leaf).then_some((&leaf_iv, &node_iv)),
        &chain(public_inputs.iter().copied()),
        &root.claims,
    );
    let summary = lean_verifier::verify_execution(root_guest, &statement, &root.proof)
        .map_err(|e| anyhow!("batch root does not verify: {e:?}"))?;
    ensure!(
        summary.log_inv_rate == BATCH_ROOT_LOG_INV_RATE,
        "batch root at rate 2^-{}, not 2^-{BATCH_ROOT_LOG_INV_RATE}",
        summary.log_inv_rate
    );
    // Last, the deferred claims, each on its bytecode: the program's, then the leaf's and the node's.
    for (claim, bytecode) in root.claims.iter().zip([program, leaf, node]) {
        ensure!(
            claim_holds(bytecode, claim),
            "a batch root's deferred claim does not hold"
        );
    }
    Ok(())
}

/// The groups of a batch: for each program its members use, in the program table's order, the program and its
/// members' indices in batch order.
fn groups(statements: &[Statement]) -> Vec<((u8, usize), Vec<usize>)> {
    PROGRAMS
        .iter()
        .map(|&(kind, n, _, _)| {
            let members = (statements.iter().enumerate())
                .filter(|(_, s)| (s.kind, s.n_inputs) == (kind, n))
                .map(|(i, _)| i)
                .collect::<Vec<_>>();
            ((kind, n), members)
        })
        .filter(|(_, members)| !members.is_empty())
        .collect()
}

/// Verify an aggregate batch: each member's output preimage names a TzEL program and its sighash, and the batch's
/// roots prove, one per program in the program table's order, that each of its members, in batch order, has a valid
/// zk proof of that program on that sighash.
///
/// Returns each member's [`Statement`], in batch order: what the single-proof path reads out of a member's preimage
/// (`ProofBundle::statement`). The caller still checks each member's circuit against the operation it carries
/// ([`crate::DirectProofVerifier::validate_aggregate_batch`] does), then applies the members as it applies a proved
/// operation.
pub fn verify_aggregate_batch(batch: &AggregateBatch) -> Result<Vec<Statement>> {
    let n = batch.members.len();
    ensure!(
        (1..=MAX_BATCH_MEMBERS).contains(&n),
        "a batch has 1 to {MAX_BATCH_MEMBERS} members, not {n}"
    );
    let statements = (batch.members.iter())
        .map(|preimage| programs::statement_of_preimage(preimage))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| anyhow!("batch member: {e}"))?;
    let groups = groups(&statements);
    ensure!(
        batch.roots.len() == groups.len(),
        "the batch's members use {} programs but it carries {} roots",
        groups.len(),
        batch.roots.len()
    );
    for (((kind, n_inputs), members), root) in groups.iter().zip(&batch.roots) {
        if (root.kind, usize::from(root.n_inputs)) != (*kind, *n_inputs) {
            bail!(
                "batch root for program ({}, {}) where program ({kind}, {n_inputs}) is expected",
                root.kind,
                root.n_inputs
            );
        }
        let public_inputs: Vec<&[u8; 32]> =
            members.iter().map(|&i| &statements[i].sighash).collect();
        verify_group_root(*kind, *n_inputs, &public_inputs, root)?;
    }
    Ok(statements)
}

/// Decode a batch message (`batch_wire`) and verify it ([`verify_aggregate_batch`]).
pub fn verify_aggregate_batch_bytes(bytes: &[u8]) -> Result<(AggregateBatch, Vec<Statement>)> {
    let batch = tzel_core::batch_wire::decode_aggregate_batch(bytes).map_err(|e| anyhow!(e))?;
    let statements = verify_aggregate_batch(&batch)?;
    Ok((batch, statements))
}

/// The batch tree's guests' IVs for programs of `2^kbc` instructions: (leaf, node). For the aggregator and tests.
pub fn guest_ivs(kbc: usize) -> Option<([u8; 32], [u8; 32])> {
    GUESTS.iter().find(|g| g.0 == kbc).map(|g| (g.1, g.2))
}
