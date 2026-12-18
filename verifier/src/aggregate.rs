//! Proof aggregation: many TzEL proofs folded into one tree proof
//! (`specs/aggregation.md`).
//!
//! NOT MIGRATED. The tree prover and verifier were the RISC-V leanVM fork's
//! (`leanvm::aggregate`); upstream leanVM's recursion (`crates/aggregation`)
//! does not yet aggregate proofs of the zkDSL guest. Until it does, no leaf
//! shape is canonical, so the operator publishes every proof alone and the
//! kernel refuses every batch. The API is kept so callers compile; the
//! `aggregation` kernel feature stays off.
//!
//! When migrated, the tree is proved and verified in leanVM's PLAIN mode
//! (`verify_execution`), not zk mode: its witness is the transaction proofs,
//! which are public. Only transaction proofs are zero-knowledge
//! (`bundle::ZERO_KNOWLEDGE`).

use anyhow::{anyhow, Result};
use tzel_core::kernel_wire::KernelBatchShape;
use tzel_core::F as RawF;

/// Most leaves a batch's tree may have, padding included.
pub const MAX_BATCH_LEAVES: usize = 128;

/// The tree every batch would use: 2-to-1, then 4-to-1, at rate 2^-2.
pub const BATCH_ARITY_0: u8 = 2;
pub const BATCH_ARITY: u8 = 4;
pub const BATCH_TREE_RATE_LOG: u8 = 2;

fn not_migrated() -> anyhow::Error {
    anyhow!("batch aggregation is not migrated to the zkDSL TzEL guest")
}

/// The canonical leaf stubs: none until aggregation is migrated.
pub fn canonical_leaf_stubs() -> Vec<Vec<u8>> {
    Vec::new()
}

/// Whether `stub` is one of the canonical leaf shapes: never, for now.
pub fn is_canonical_leaf_stub(_stub: &[u8]) -> bool {
    false
}

/// A proof's leaf stub: empty, which is not canonical, until aggregation is
/// migrated, so every proof is published alone.
pub fn leaf_stub_of_proof_bytes(proof_bytes: &[u8]) -> Result<Vec<u8>> {
    crate::bundle::decompress_leanvm_proof(proof_bytes)?;
    Ok(Vec::new())
}

/// Refuses every batch shape for now.
pub fn check_batch_shape(_shape: &KernelBatchShape) -> Result<()> {
    Err(not_migrated())
}

/// The number of leaves of the smallest tree of these arities holding `n`.
pub fn tree_leaves_for(n: usize, arity_0: usize, arity: usize) -> Option<usize> {
    if n == 0 || arity_0 == 0 || arity < 2 {
        return None;
    }
    let mut leaves = arity_0;
    while leaves < n {
        leaves = leaves.checked_mul(arity)?;
    }
    Some(leaves)
}

/// Aggregate leaf proofs: unavailable until aggregation is migrated.
pub fn aggregate(
    _shape: &KernelBatchShape,
    _leaves: &[(&[u8], &[RawF])],
) -> Result<(Vec<u8>, u32)> {
    Err(not_migrated())
}

/// Verify a batch root: refuses every batch for now.
pub fn verify_batch(
    _shape: &KernelBatchShape,
    _root: &[u8],
    _preimages: &[&[RawF]],
    _padding: u32,
) -> Result<()> {
    Err(not_migrated())
}
