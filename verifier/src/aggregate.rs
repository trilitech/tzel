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

/// Most a single proof's table may exceed the tallest canonical shape's, in
/// log rows: an honest proof is one of the canonical shapes, and this leaves
/// room for a guest whose runs grow by up to 4x.
const HEIGHT_MARGIN_LOG: u64 = 2;

/// The tallest height, in log rows, each table has in a canonical shape.
fn canonical_max_heights() -> &'static [u64; N_TABLES] {
    static MAX: OnceLock<[u64; N_TABLES]> = OnceLock::new();
    MAX.get_or_init(|| {
        let mut max = [0u64; N_TABLES];
        for stub in canonical_leaf_stubs() {
            let heights = announced_heights(&stub).expect("canonical stubs announce heights");
            for (m, h) in max.iter_mut().zip(heights) {
                *m = (*m).max(h);
            }
        }
        max
    })
}

/// The table heights, in log rows, a zero-knowledge leanVM proof announces in
/// its first scalars, read from the bytes alone.
fn announced_heights(raw: &[u8]) -> Result<[u64; N_TABLES]> {
    let at = PROOF_HEADER + 8;
    let scalars = raw
        .get(at..at + SCALAR_BYTES * N_TABLES)
        .ok_or_else(|| anyhow!("leaf proof too short"))?;
    let mut heights = [0u64; N_TABLES];
    for (h, scalar) in heights.iter_mut().zip(scalars.chunks_exact(SCALAR_BYTES)) {
        let (value, high) = scalar.split_at(8);
        if high.iter().any(|b| *b != 0) {
            return Err(anyhow!("announced table height out of range"));
        }
        *h = u64::from_le_bytes(value.try_into().expect("8 bytes"));
    }
    Ok(heights)
}

/// Refuse a proof announcing a table taller than any TzEL proof needs,
/// before leanVM reads its shape.
///
/// leanVM lays out the announced columns in `usize` before checking their
/// total size: on 32-bit targets, the kernel's, a height a few bits above
/// the honest ones made it panic or wrap, where 64-bit verifiers refused the
/// proof. A panic traps the kernel, so one forced operation could stall the
/// chain. Heights within the margin keep the layout far below 2^32 words.
pub(crate) fn check_announced_heights(raw: &[u8]) -> Result<()> {
    let heights = announced_heights(raw)?;
    for (table, (h, max)) in heights.iter().zip(canonical_max_heights()).enumerate() {
        if *h > max + HEIGHT_MARGIN_LOG {
            return Err(anyhow!(
                "table {table} announces 2^{h} rows, more than a TzEL proof needs"
            ));
        }
    }
    Ok(())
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
    check_batch_shape(shape)?;
    Ok(TreeShape {
        leaf: leaf_shape_of_stub(&shape.leaf_stub)?,
        arity_0: shape.arity_0 as usize,
        arity: shape.arity as usize,
        rate: Rate::new(shape.tree_rate_log).map_err(|e| anyhow!("tree rate: {e}"))?,
        claims: None,
    })
}

/// The tree every batch uses: 2-to-1, then 4-to-1, at rate 2^-2, the
/// benchmarked tree (`specs/aggregation.md`).
pub const BATCH_ARITY_0: u8 = 2;
pub const BATCH_ARITY: u8 = 4;
pub const BATCH_TREE_RATE_LOG: u8 = 2;

/// The leaf shapes a batch may have: the stubs of zero-knowledge TzEL proofs
/// at rate `MIN`, for every circuit and input count (heights rounded to
/// powers of two make several share one). A verifier builds a tree only for
/// these, so a batch cannot make it build a tree of the submitter's choosing.
/// A proof of another shape is published alone. Regenerate with
/// `print_canonical_leaf_stubs` when the guest or leanVM changes: single
/// proofs are also refused past these heights (`check_announced_heights`).
const CANONICAL_LEAF_STUBS: [&str; 6] = [
    "4c564d5a010020010000000000000e00000000000000000000000000000000000000000000000a00000000000000000000000000000000000000000000000800000000000000000000000000000000000000000000000c00000000000000000000000000000000000000000000000c00000000000000000000000000000000000000000000000d0000000000000000000000000000000000000000000000040000000000000000000000000000000000000000000000040000000000000000000000000000000000000000000000040000000000000000000000000000000000000000000000090000000000000000000000000000000000000000000000030000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000",
    "4c564d5a010020010000000000000e00000000000000000000000000000000000000000000000b00000000000000000000000000000000000000000000000800000000000000000000000000000000000000000000000c00000000000000000000000000000000000000000000000c00000000000000000000000000000000000000000000000d0000000000000000000000000000000000000000000000040000000000000000000000000000000000000000000000040000000000000000000000000000000000000000000000040000000000000000000000000000000000000000000000090000000000000000000000000000000000000000000000030000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000",
    "4c564d5a010020010000000000000f00000000000000000000000000000000000000000000000b00000000000000000000000000000000000000000000000900000000000000000000000000000000000000000000000d00000000000000000000000000000000000000000000000d00000000000000000000000000000000000000000000000e00000000000000000000000000000000000000000000000400000000000000000000000000000000000000000000000400000000000000000000000000000000000000000000000400000000000000000000000000000000000000000000000a0000000000000000000000000000000000000000000000030000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000",
    "4c564d5a010020010000000000000f00000000000000000000000000000000000000000000000b00000000000000000000000000000000000000000000000900000000000000000000000000000000000000000000000e00000000000000000000000000000000000000000000000e00000000000000000000000000000000000000000000000e00000000000000000000000000000000000000000000000400000000000000000000000000000000000000000000000400000000000000000000000000000000000000000000000400000000000000000000000000000000000000000000000b0000000000000000000000000000000000000000000000030000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000",
    "4c564d5a010020010000000000001000000000000000000000000000000000000000000000000c00000000000000000000000000000000000000000000000900000000000000000000000000000000000000000000000e00000000000000000000000000000000000000000000000e00000000000000000000000000000000000000000000000e00000000000000000000000000000000000000000000000400000000000000000000000000000000000000000000000400000000000000000000000000000000000000000000000400000000000000000000000000000000000000000000000b0000000000000000000000000000000000000000000000030000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000",
    "4c564d5a010020010000000000001000000000000000000000000000000000000000000000000c00000000000000000000000000000000000000000000000a00000000000000000000000000000000000000000000000e00000000000000000000000000000000000000000000000e00000000000000000000000000000000000000000000000f00000000000000000000000000000000000000000000000400000000000000000000000000000000000000000000000400000000000000000000000000000000000000000000000400000000000000000000000000000000000000000000000b0000000000000000000000000000000000000000000000030000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000",
];

/// The canonical leaf stubs.
pub fn canonical_leaf_stubs() -> Vec<Vec<u8>> {
    CANONICAL_LEAF_STUBS
        .iter()
        .map(|stub| hex::decode(stub).expect("canonical stubs are hex"))
        .collect()
}

/// Whether `stub` is one of the canonical leaf shapes.
pub fn is_canonical_leaf_stub(stub: &[u8]) -> bool {
    let stub = hex::encode(stub);
    CANONICAL_LEAF_STUBS.contains(&stub.as_str())
}

/// A batch's tree must be the pinned one, over a canonical leaf shape.
/// Checked before any tree is built.
pub fn check_batch_shape(shape: &KernelBatchShape) -> Result<()> {
    if (shape.arity_0, shape.arity, shape.tree_rate_log)
        != (BATCH_ARITY_0, BATCH_ARITY, BATCH_TREE_RATE_LOG)
    {
        return Err(anyhow!(
            "batch tree {}-to-1, {}-to-1 at rate 2^-{} is not the pinned tree",
            shape.arity_0,
            shape.arity,
            shape.tree_rate_log
        ));
    }
    if !is_canonical_leaf_stub(&shape.leaf_stub) {
        return Err(anyhow!(
            "batch leaf shape is not a canonical TzEL proof shape"
        ));
    }
    Ok(())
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
    // Only canonical shapes reach here (`tree_shape`), so the cache holds at
    // most one tree per canonical leaf shape. A panic elsewhere while the
    // lock was held leaves the map intact, so a poisoned lock is reused.
    check_batch_shape(shape)?;
    if let Some(tree) = trees
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(shape)
    {
        return Ok(tree.clone());
    }
    let tree = Arc::new(
        Tree::new(leanvm_program(), tree_shape(shape)?).map_err(|e| anyhow!("build tree: {e}"))?,
    );
    trees
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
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
    // The members and their padding fill the pinned tree exactly. In u64:
    // on wasm32 a usize sum with an attacker's padding would wrap.
    let size = tree_leaves_for(outputs.len(), BATCH_ARITY_0 as usize, BATCH_ARITY as usize)
        .filter(|&size| size <= MAX_BATCH_LEAVES)
        .ok_or_else(|| anyhow!("batch has more than {MAX_BATCH_LEAVES} leaves"))?;
    if outputs.len() as u64 + u64::from(padding) != size as u64 {
        return Err(anyhow!(
            "batch of {} members needs padding {}, not {}",
            outputs.len(),
            size - outputs.len(),
            padding
        ));
    }
    outputs.extend(std::iter::repeat_n(last, size - outputs.len()));
    Ok(outputs)
}

/// Aggregate leaf proofs (TzEL proof bytes and their output preimages) into
/// a root proof, padding to the tree's size. Returns the root's bytes and the
/// padding.
pub fn aggregate(shape: &KernelBatchShape, leaves: &[(&[u8], &[RawF])]) -> Result<(Vec<u8>, u32)> {
    check_batch_shape(shape)?;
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
    check_batch_shape(shape)?;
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

    /// The checked-in fixture transfer's proof bytes and preimage.
    fn fixture_transfer() -> (Vec<u8>, Vec<RawF>) {
        #[derive(serde::Deserialize)]
        struct Fixture {
            transfer: tzel_core::TransferReq,
        }
        let fixture: Fixture = serde_json::from_str(include_str!(
            "../../tezos/rollup-kernel/testdata/verified_bridge_flow.json"
        ))
        .unwrap();
        let tzel_core::Proof::Stark {
            proof_bytes,
            output_preimage,
        } = fixture.transfer.proof
        else {
            panic!("fixture proof must be a STARK");
        };
        (proof_bytes, output_preimage)
    }

    fn fixture_shape() -> KernelBatchShape {
        KernelBatchShape {
            leaf_stub: leaf_stub_of_proof_bytes(&fixture_transfer().0).unwrap(),
            arity_0: 2,
            arity: 4,
            tree_rate_log: 2,
        }
    }

    #[test]
    fn a_stub_is_small_and_announces_its_proofs_shape() {
        let (bytes, _) = fixture_transfer();
        let raw = decompress_leanvm_proof(&bytes).unwrap();
        let stub = leaf_stub(&raw).unwrap();
        assert_eq!(stub.len(), PROOF_HEADER + 8 + SCALAR_BYTES * (N_TABLES + 1));
        assert!(stub.len() < 1024);
        let proof = Proof::from_bytes(&raw).unwrap();
        assert_eq!(
            leaf_shape_of_stub(&stub).unwrap(),
            LeafShape::of(&proof).unwrap()
        );
    }

    /// Shapes a submitter controls are refused before a tree is built: any
    /// tree but the pinned one, and any leaf stub that is not canonical
    /// (cut short, extended, altered, or not a proof).
    #[test]
    fn only_the_pinned_tree_over_canonical_leaves_is_accepted() {
        let good = fixture_shape();
        assert!(check_batch_shape(&good).is_ok());
        assert!(tree_shape(&good).is_ok());
        for (arity_0, arity) in [
            (0, 4),
            (1, 4),
            (9, 4),
            (2, 0),
            (2, 1),
            (2, 2),
            (2, 9),
            (4, 4),
            (8, 8),
        ] {
            let shape = KernelBatchShape {
                arity_0,
                arity,
                ..good.clone()
            };
            assert!(
                check_batch_shape(&shape).is_err(),
                "arities {arity_0}, {arity}"
            );
            assert!(tree_shape(&shape).is_err(), "arities {arity_0}, {arity}");
        }
        for rate in [0u8, 1, 3, 64, 255] {
            let shape = KernelBatchShape {
                tree_rate_log: rate,
                ..good.clone()
            };
            assert!(check_batch_shape(&shape).is_err(), "rate 2^-{rate}");
        }
        let mut flipped = good.leaf_stub.clone();
        *flipped.last_mut().unwrap() ^= 1;
        let stubs: Vec<Vec<u8>> = vec![
            vec![],
            good.leaf_stub[..good.leaf_stub.len() - 1].to_vec(),
            good.leaf_stub[..PROOF_HEADER + 8].to_vec(),
            [good.leaf_stub.as_slice(), &[0]].concat(),
            vec![0; good.leaf_stub.len()],
            flipped,
        ];
        for (i, leaf_stub) in stubs.into_iter().enumerate() {
            let shape = KernelBatchShape {
                leaf_stub,
                ..good.clone()
            };
            assert!(check_batch_shape(&shape).is_err(), "stub {i}");
            assert!(tree_shape(&shape).is_err(), "stub {i}");
        }
    }

    /// The canonical stubs are distinct zero-knowledge leaf shapes, and the
    /// checked-in fixture's proof has one of them.
    #[test]
    fn canonical_stubs_are_distinct_zero_knowledge_shapes() {
        let mut shapes = Vec::new();
        for stub in CANONICAL_LEAF_STUBS {
            let shape = leaf_shape_of_stub(&hex::decode(stub).unwrap()).unwrap();
            assert!(shape.is_zero_knowledge());
            assert!(!shapes.contains(&shape), "duplicate canonical shape");
            shapes.push(shape);
        }
        assert!(is_canonical_leaf_stub(&fixture_shape().leaf_stub));
    }

    /// A proof announcing a table taller than any TzEL proof needs is
    /// refused before leanVM lays it out; on 32-bit targets that layout used
    /// to panic. Honest heights pass.
    #[test]
    fn oversized_announced_heights_are_refused_before_verifying() {
        let (bytes, preimage) = fixture_transfer();
        let raw = decompress_leanvm_proof(&bytes).unwrap();
        assert!(check_announced_heights(&raw).is_ok());
        let max = canonical_max_heights();
        for table in 0..N_TABLES {
            for (height, ok) in [
                (max[table] + HEIGHT_MARGIN_LOG, true),
                (max[table] + HEIGHT_MARGIN_LOG + 1, false),
                (32, false),
                (u64::MAX, false),
            ] {
                let mut altered = raw.clone();
                let at = PROOF_HEADER + 8 + SCALAR_BYTES * table;
                altered[at..at + 8].copy_from_slice(&height.to_le_bytes());
                assert_eq!(
                    check_announced_heights(&altered).is_ok(),
                    ok,
                    "table {table}, height {height}"
                );
                if !ok {
                    let bundle = crate::bundle::ProofBundle::from_proof_parts(
                        crate::bundle::ProofBundle::encode_leanvm_proof_bytes(&altered).unwrap(),
                        preimage.clone(),
                    );
                    let err = bundle.verify().unwrap_err().to_string();
                    assert!(
                        err.contains("more than a TzEL proof needs")
                            || err.contains("out of range"),
                        "{err}"
                    );
                }
            }
            // A scalar whose high bytes are set is not a height.
            let mut altered = raw.clone();
            let at = PROOF_HEADER + 8 + SCALAR_BYTES * table;
            altered[at + 8] = 1;
            assert!(check_announced_heights(&altered).is_err());
        }
        assert!(check_announced_heights(&raw[..PROOF_HEADER + 8]).is_err());
    }

    /// Padding and member counts are checked before any tree is built or
    /// root decoded.
    #[test]
    fn batch_sizes_are_checked_before_verifying() {
        let (_, preimage) = fixture_transfer();
        let shape = fixture_shape();
        let err = verify_batch(&shape, b"root", &[], 0).unwrap_err();
        assert!(err.to_string().contains("empty batch"), "{err}");
        // One member fills the 2-leaf tree with padding 1, and no other.
        for padding in [0, 2, 7, MAX_BATCH_LEAVES as u32, u32::MAX] {
            let err = verify_batch(&shape, b"root", &[&preimage], padding).unwrap_err();
            assert!(
                err.to_string().contains("needs padding 1"),
                "{padding}: {err}"
            );
        }
        // Three members fill the 8-leaf tree with padding 5.
        let three: [&[RawF]; 3] = [&preimage, &preimage, &preimage];
        let err = verify_batch(&shape, b"root", &three, 1).unwrap_err();
        assert!(err.to_string().contains("needs padding 5"), "{err}");
        assert!(padded_outputs(&three, 5).unwrap().len() == 8);
        // More members than the largest tree holds.
        let many: Vec<&[RawF]> = (0..MAX_BATCH_LEAVES + 1)
            .map(|_| preimage.as_slice())
            .collect();
        let err = verify_batch(&shape, b"root", &many, 0).unwrap_err();
        assert!(err.to_string().contains("leaves"), "{err}");
        // A preimage that is not a whole statement is refused.
        let err = verify_batch(&shape, b"root", &[&preimage[..1]], 1).unwrap_err();
        assert!(!err.to_string().is_empty());
        assert!(verify_batch(&shape, b"not a root", &[&preimage], 1).is_err());
    }

    /// The leaf stub of a fresh zero-knowledge proof of `run`.
    fn stub_of_run(run: &tzel_host::Run) -> Vec<u8> {
        let program = leanvm::Program::from_elf(tzel_host::ELF).expect("valid tzel.elf");
        let proven = leanvm::Prover::new(Rate::MIN)
            .zero_knowledge(leanvm::Randomness::Os)
            .prove(&program, &run.advice)
            .expect("proves");
        leaf_stub(&proven.proof.to_bytes()).unwrap()
    }

    /// Prints the canonical leaf stubs: `cargo test --release -p tzel-verifier
    /// print_canonical_leaf_stubs -- --ignored --nocapture`.
    #[test]
    #[ignore = "proves 56 transactions; run by hand to regenerate CANONICAL_LEAF_STUBS"]
    fn print_canonical_leaf_stubs() {
        let tez: [u64; 4] = [0; 4];
        let fa2: [u64; 4] = [9, 0, 0, 0];
        let print = |label: String, stub: Vec<u8>| println!("STUB {label}: {}", hex::encode(stub));
        for (label, asset) in [("tez", tez), ("fa2", fa2)] {
            let (_, run) = tzel_host::build_exact_shield(asset);
            print(format!("shield {label}"), stub_of_run(&run));
        }
        // Several witnesses per configuration: a shape that varied with the
        // witness would show up as an extra stub.
        for n in 1..=5 {
            // A mixed-asset spend needs a tez input and an FA2 input.
            let mixes: &[bool] = if n == 1 { &[false] } else { &[false, true] };
            for &mixed in mixes {
                for salt in [1, 3, 7] {
                    let (_, _, run) = tzel_host::build_exact_transfer_salted(n, mixed, salt);
                    print(
                        format!("transfer n={n} mixed={mixed} salt={salt}"),
                        stub_of_run(&run),
                    );
                    let (_, _, run) = tzel_host::build_exact_unshield_salted(n, mixed, salt);
                    print(
                        format!("unshield n={n} mixed={mixed} salt={salt}"),
                        stub_of_run(&run),
                    );
                }
            }
        }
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
