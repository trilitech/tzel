//! Proof aggregation: many TzEL leaf proofs folded into one leanVM tree proof.
//!
//! A batch's root states the digests of its leaves' outputs, in order. A
//! verifier recomputes each leaf's output from that transaction's output
//! preimage, as it does for a single proof, and checks the root once.
//!
//! The tree is a tree of outputs (`specs/aggregation.md`): a first level of
//! `arity_0`-to-1 nodes, then `arity`-to-1 nodes up to the root. A tree takes
//! `arity_0 * arity^d` leaves; a batch with fewer transactions repeats its
//! last leaf (`padding` times). The repeated output is recomputed by the
//! verifier, never sent, and the transaction is applied once.
//!
//! The leaf shape (table heights and rate) is announced by every leaf proof.
//! A verifier of the root holds no leaf proof, so the batch carries a stub: a
//! leaf proof's header and announcement (`leaf_stub`). A wrong stub only
//! makes the root fail.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use anyhow::{anyhow, Result};
use leanvm::aggregate::{Leaf, LeafShape, Tree, TreeProof, TreeShape};
use leanvm::{Output, Proof, Rate, N_TABLES};
use tzel_core::kernel_wire::KernelBatchShape;
use tzel_core::F as RawF;

use crate::bundle::{decompress_leanvm_proof, leanvm_program};

/// Largest `arity_0` and `arity` a batch may declare: they size the node
/// circuits a verifier builds.
pub const MAX_BATCH_ARITY: u8 = 8;

/// Most leaves a batch's tree may have, padding included.
pub const MAX_BATCH_LEAVES: usize = 128;

/// The leaf output a proof with this output preimage proves.
pub fn leaf_output(output_preimage: &[RawF]) -> Result<Output> {
    let felts: Vec<tzel_statement::Felt> = output_preimage
        .iter()
        .map(tzel_statement::felt_from_bytes_le)
        .collect();
    let digest = tzel_statement::validate_and_digest_preimage(&felts)
        .map_err(|e| anyhow!("invalid output preimage: {e}"))?;
    Ok(digest.into())
}

/// The leanVM proof inside a TzEL proof's bytes (zstd, `LVM1`).
pub fn decode_leaf_proof(proof_bytes: &[u8]) -> Result<Proof> {
    let raw = decompress_leanvm_proof(proof_bytes)?;
    Proof::from_bytes(&raw).map_err(|e| anyhow!("deserialize leanVM proof: {e}"))
}

/// Bytes of a leanVM proof's header: magic and version.
const PROOF_HEADER: usize = 6;
/// Bytes of one scalar in a proof transcript.
const SCALAR_BYTES: usize = 24;

/// A leaf proof cut after the scalars announcing its shape: a zero-knowledge
/// proof announces its table heights and rate in its first `N_TABLES + 1`
/// scalars, and leanVM reads a leaf shape only from a proof.
///
/// `raw` is the leanVM proof's bytes. The stub is checked to announce the
/// same shape as the proof.
pub fn leaf_stub(raw: &[u8]) -> Result<Vec<u8>> {
    let proof = Proof::from_bytes(raw).map_err(|e| anyhow!("deserialize leanVM proof: {e}"))?;
    let shape = LeafShape::of(&proof).map_err(|e| anyhow!("leaf shape: {e}"))?;
    if !shape.is_zero_knowledge() {
        return Err(anyhow!("leaf proof is not zero knowledge"));
    }
    let len = SCALAR_BYTES * (N_TABLES + 1);
    let narg_at = PROOF_HEADER + 8;
    if raw.len() < narg_at + len {
        return Err(anyhow!("leaf proof too short"));
    }
    let mut stub = raw[..PROOF_HEADER].to_vec();
    stub.extend_from_slice(&(len as u64).to_le_bytes());
    stub.extend_from_slice(&raw[narg_at..narg_at + len]);
    if leaf_shape_of_stub(&stub)? != shape {
        return Err(anyhow!("leaf stub does not announce the proof's shape"));
    }
    Ok(stub)
}

/// `leaf_stub` of a TzEL proof's bytes (zstd, `LVM1`).
pub fn leaf_stub_of_proof_bytes(proof_bytes: &[u8]) -> Result<Vec<u8>> {
    leaf_stub(&decompress_leanvm_proof(proof_bytes)?)
}

/// The zero-knowledge leaf shape a stub announces.
fn leaf_shape_of_stub(stub: &[u8]) -> Result<LeafShape> {
    let proof = Proof::from_bytes(stub).map_err(|e| anyhow!("batch leaf stub: {e}"))?;
    if !proof.is_zero_knowledge() {
        return Err(anyhow!("batch leaves must be zero-knowledge proofs"));
    }
    let shape = LeafShape::of(&proof).map_err(|e| anyhow!("batch leaf shape: {e}"))?;
    if !shape.is_zero_knowledge() {
        return Err(anyhow!("batch leaves must be zero-knowledge proofs"));
    }
    Ok(shape)
}

fn tree_shape(shape: &KernelBatchShape) -> Result<TreeShape> {
    if shape.arity_0 == 0 || shape.arity_0 > MAX_BATCH_ARITY {
        return Err(anyhow!("batch arity_0 {} out of range", shape.arity_0));
    }
    if shape.arity < 2 || shape.arity > MAX_BATCH_ARITY {
        return Err(anyhow!("batch arity {} out of range", shape.arity));
    }
    Ok(TreeShape {
        leaf: leaf_shape_of_stub(&shape.leaf_stub)?,
        arity_0: shape.arity_0 as usize,
        arity: shape.arity as usize,
        rate: Rate::new(shape.tree_rate_log).map_err(|e| anyhow!("tree rate: {e}"))?,
        claims: None,
    })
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

/// Trees are expensive to build (seconds natively), and deterministic in
/// their shape: build each once per process.
fn tree_for(shape: &KernelBatchShape) -> Result<Arc<Tree<'static>>> {
    static TREES: OnceLock<Mutex<HashMap<KernelBatchShape, Arc<Tree<'static>>>>> = OnceLock::new();
    let trees = TREES.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(tree) = trees
        .lock()
        .map_err(|_| anyhow!("tree cache poisoned"))?
        .get(shape)
    {
        return Ok(tree.clone());
    }
    let tree = Arc::new(
        Tree::new(leanvm_program(), tree_shape(shape)?).map_err(|e| anyhow!("build tree: {e}"))?,
    );
    trees
        .lock()
        .map_err(|_| anyhow!("tree cache poisoned"))?
        .insert(shape.clone(), tree.clone());
    Ok(tree)
}

/// The outputs a root over these leaves states: each leaf's, then the last
/// one `padding` more times.
fn padded_outputs(preimages: &[&[RawF]], padding: u32) -> Result<Vec<Output>> {
    let mut outputs = preimages
        .iter()
        .map(|p| leaf_output(p))
        .collect::<Result<Vec<_>>>()?;
    let last = *outputs.last().ok_or_else(|| anyhow!("empty batch"))?;
    if outputs.len() + padding as usize > MAX_BATCH_LEAVES {
        return Err(anyhow!("batch has more than {MAX_BATCH_LEAVES} leaves"));
    }
    outputs.extend(std::iter::repeat_n(last, padding as usize));
    Ok(outputs)
}

/// Aggregate leaf proofs (TzEL proof bytes and their output preimages) into
/// a root proof, padding to the tree's size. Returns the root's bytes and the
/// padding.
pub fn aggregate(shape: &KernelBatchShape, leaves: &[(&[u8], &[RawF])]) -> Result<(Vec<u8>, u32)> {
    let n = leaves.len();
    let size = tree_leaves_for(n, shape.arity_0 as usize, shape.arity as usize)
        .filter(|&s| s <= MAX_BATCH_LEAVES)
        .ok_or_else(|| anyhow!("no tree of this shape holds {n} leaves"))?;
    let padding = u32::try_from(size - n).expect("small");
    let proofs = leaves
        .iter()
        .map(|(bytes, _)| decode_leaf_proof(bytes))
        .collect::<Result<Vec<_>>>()?;
    let preimages: Vec<&[RawF]> = leaves.iter().map(|(_, p)| *p).collect();
    let outputs = padded_outputs(&preimages, padding)?;
    let tree = tree_for(shape)?;
    let last = proofs.last().expect("non-empty");
    let ls: Vec<Leaf<'_>> = outputs
        .iter()
        .enumerate()
        .map(|(i, o)| Leaf::new(proofs.get(i).unwrap_or(last), *o))
        .collect();
    let root = tree.prove(&ls).map_err(|e| anyhow!("prove tree: {e}"))?;
    Ok((root.to_bytes(), padding))
}

/// Verify a batch root against its members' output preimages.
pub fn verify_batch(
    shape: &KernelBatchShape,
    root: &[u8],
    preimages: &[&[RawF]],
    padding: u32,
) -> Result<()> {
    let outputs = padded_outputs(preimages, padding)?;
    let root = TreeProof::from_bytes(root).map_err(|e| anyhow!("deserialize root: {e}"))?;
    let tree = tree_for(shape)?;
    tree.verify(&root, &outputs)
        .map_err(|e| anyhow!("batch root verification FAILED: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ProofBundle;

    fn transfer_leaf(salt: u64) -> (Vec<u8>, Vec<RawF>) {
        let program = leanvm::Program::from_elf(tzel_host::ELF).expect("valid tzel.elf");
        let (hdr, inputs, run) = tzel_host::build_exact_transfer_salted(2, false, salt);
        let proven = leanvm::Prover::new(Rate::MIN)
            .zero_knowledge(leanvm::Randomness::Os)
            .prove(&program, &run.advice)
            .expect("leaf proves");
        let preimage = tzel_host::wrap_bootloader_output_preimage(
            tzel_host::PROGRAM_HASH_TRANSFER,
            &tzel_host::transfer_public_outputs(&hdr, &inputs),
        )
        .iter()
        .map(tzel_host::felt_to_bytes_le)
        .collect();
        let bytes = ProofBundle::encode_leanvm_proof_bytes(&proven.proof.to_bytes()).unwrap();
        (bytes, preimage)
    }

    #[test]
    fn tree_sizes() {
        assert_eq!(tree_leaves_for(1, 2, 4), Some(2));
        assert_eq!(tree_leaves_for(3, 2, 4), Some(8));
        assert_eq!(tree_leaves_for(8, 2, 4), Some(8));
        assert_eq!(tree_leaves_for(9, 2, 4), Some(32));
        assert_eq!(tree_leaves_for(0, 2, 4), None);
    }

    /// Three real transfer proofs, padded to a 2-to-1 then 4-to-1 tree of
    /// eight leaves: the root verifies against the members' preimages, and
    /// not against reordered, altered or truncated ones.
    #[test]
    #[cfg_attr(
        debug_assertions,
        ignore = "proves an aggregation tree: run with cargo test --release"
    )]
    fn a_batch_root_verifies_its_members_only() {
        let leaves: Vec<(Vec<u8>, Vec<RawF>)> = (1..=3).map(transfer_leaf).collect();
        let stub = leaf_stub_of_proof_bytes(&leaves[0].0).expect("stub");
        assert!(stub.len() < 1024, "stub is {} bytes", stub.len());
        assert_eq!(
            stub,
            leaf_stub_of_proof_bytes(&leaves[2].0).unwrap(),
            "one shape"
        );
        let shape = KernelBatchShape {
            leaf_stub: stub,
            arity_0: 2,
            arity: 4,
            tree_rate_log: 2,
        };
        let refs: Vec<(&[u8], &[RawF])> = leaves
            .iter()
            .map(|(b, p)| (b.as_slice(), p.as_slice()))
            .collect();
        let (root, padding) = aggregate(&shape, &refs).expect("aggregates");
        assert_eq!(padding, 5);
        let pre: Vec<&[RawF]> = leaves.iter().map(|(_, p)| p.as_slice()).collect();
        verify_batch(&shape, &root, &pre, padding).expect("root verifies");

        let swapped = vec![pre[1], pre[0], pre[2]];
        assert!(verify_batch(&shape, &root, &swapped, padding).is_err());
        assert!(verify_batch(&shape, &root, &pre[..2], padding + 1).is_err());
        assert!(verify_batch(&shape, &root, &pre, padding - 1).is_err());
        let mut altered = leaves[1].1.clone();
        altered[4][0] ^= 1;
        let altered_pre = vec![pre[0], altered.as_slice(), pre[2]];
        assert!(verify_batch(&shape, &root, &altered_pre, padding).is_err());
        let mut bad_root = root.clone();
        let mid = bad_root.len() / 2;
        bad_root[mid] ^= 1;
        assert!(verify_batch(&shape, &bad_root, &pre, padding).is_err());
    }
}
