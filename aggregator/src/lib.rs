//! The TzEL aggregator: zk TzEL transaction proofs in, one batch out (`tzel_core::batch_wire`).
//!
//! Each transaction is checked as the zone would check it alone (`ProofBundle::verify`), then the transactions are
//! grouped by program, in batch order, and each group is proved as one leanVM aggregation tree of the batch's fixed
//! shape (`batch_wire::BATCH_*`): zk leaves over the transactions' proofs (`aggregation::tree::prove_leaf_zk`),
//! internal nodes over them (`prove_node_zk`), the root at the root's rate. The batch carries the members' output
//! preimages and the groups' roots; `tzel_verifier::batch::verify_aggregate_batch` checks it.
//!
//! Every hint the trees take is a function of the transactions' proofs, which are public, so the roots reveal nothing
//! the proofs do not. The members' proofs must be at `BATCH_USER_LOG_INV_RATE` (1/16), the only rate the leaf admits.

use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, ensure};
use isa::{Program, Prover as _};
use lean_aggregation::tree::{Claim, TreeProof, prove_leaf_zk, prove_node_zk};
use lean_aggregation::zk_child::ZkShapes;
use lean_primitives::field::F192;
use lean_vm_core::StableProver;
use tzel_core::F;
use tzel_core::batch_wire::{
    AggregateBatch, BATCH_LEAF_ARITY, BATCH_NODE_ARITY, BATCH_NODE_LOG_INV_RATE,
    BATCH_ROOT_LOG_INV_RATE, BatchClaim, BatchRoot, MAX_BATCH_MEMBERS, balanced_chunks,
    encode_aggregate_batch,
};
use tzel_verifier::{ProofBundle, Statement};

/// A transaction to aggregate: its output preimage (the statement) and its raw zk-mode leanVM proof.
#[derive(Clone, Debug)]
pub struct Transaction {
    pub output_preimage: Vec<F>,
    pub proof: Vec<u8>,
}

impl Transaction {
    /// The transaction of a proof bundle (the prover app's output), checked as the zone checks a single proof.
    pub fn from_bundle(bundle: &ProofBundle) -> Result<Self> {
        bundle
            .verify()
            .context("the transaction's proof does not verify")?;
        Ok(Self {
            output_preimage: bundle.output_preimage.clone(),
            proof: bundle.raw_leanvm_proof()?,
        })
    }

    fn statement(&self) -> Result<Statement> {
        tzel_verifier::statement_of_preimage(&self.output_preimage).map_err(|e| anyhow!(e))
    }
}

/// The public input of a proof on `sighash`: its two 16-byte halves as cells.
pub fn public_input(sighash: &F) -> [F192; 2] {
    let cell = |b: &[u8]| {
        let lane = |at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap());
        F192::new(lane(0), lane(8), 0)
    };
    [cell(&sighash[..16]), cell(&sighash[16..])]
}

fn claim(claim: &Claim) -> BatchClaim {
    BatchClaim {
        point: claim.point.iter().map(|w| w.to_limbs()).collect(),
        value: claim.value.to_limbs(),
    }
}

/// The program (`kind`, `n_inputs`), compiled, checked against the verifier's table.
pub fn program(kind: u8, n_inputs: usize) -> Result<Program> {
    let program = tzel_circuit::program(kind, n_inputs);
    let iv = tzel_verifier::programs::fiat_shamir_iv(kind, n_inputs).map_err(|e| anyhow!(e))?;
    ensure!(
        program.bytecode().fiat_shamir_iv() == iv,
        "program ({kind}, {n_inputs}) does not compile to the verifier's"
    );
    Ok(program)
}

/// One proof the aggregator made.
#[derive(Clone, Debug)]
pub struct Proved {
    /// The group's program, the proof's level (0 for a leaf) and its children.
    pub program: (u8, usize),
    pub level: usize,
    pub children: usize,
    pub cycles: usize,
    pub time: Duration,
    /// The proof and the claims beside it (`TreeProof::size`).
    pub bytes: usize,
}

/// What a batch cost.
#[derive(Clone, Debug, Default)]
pub struct Report {
    pub proofs: Vec<Proved>,
    pub total: Duration,
}

/// A tree's shape and rates. The batch format fixes them ([`Shape::CANONICAL`]); other shapes are for tests, which
/// build trees the verifier must refuse.
#[derive(Clone, Copy, Debug)]
pub struct Shape {
    pub leaf_arity: usize,
    pub node_arity: usize,
    pub node_rate: usize,
    pub root_rate: usize,
}

impl Shape {
    /// The batch's shape (`batch_wire::BATCH_*`), the only one the verifier accepts.
    pub const CANONICAL: Self = Self {
        leaf_arity: BATCH_LEAF_ARITY,
        node_arity: BATCH_NODE_ARITY,
        node_rate: BATCH_NODE_LOG_INV_RATE,
        root_rate: BATCH_ROOT_LOG_INV_RATE,
    };
}

/// One group's tree over `children` (public inputs and zk proofs of `program`, in order) under `shape`: its root.
pub fn prove_tree(
    program: &Program,
    label: (u8, usize),
    children: &[([F192; 2], Vec<u8>)],
    shape: Shape,
    report: &mut Report,
) -> Result<TreeProof> {
    let shapes = &ZkShapes::TZEL;
    let chunks = balanced_chunks(children.len(), shape.leaf_arity);
    ensure!(!chunks.is_empty(), "a tree over no transaction");
    // The last level's one proof is the root.
    let rate = |level_len: usize| {
        if level_len == 1 {
            shape.root_rate
        } else {
            shape.node_rate
        }
    };
    let mut record =
        |level: usize, children: usize, node: &TreeProof, cycles: usize, time: Duration| {
            report.proofs.push(Proved {
                program: label,
                level,
                children,
                cycles,
                time,
                bytes: node.size(),
            });
        };
    let mut level = Vec::with_capacity(chunks.len());
    let (mut h, mut at) = ([F192::ZERO; 2], 0);
    for &size in &chunks {
        let start = Instant::now();
        let (leaf, stats) = prove_leaf_zk::<StableProver>(
            program,
            h,
            &children[at..at + size],
            rate(chunks.len()),
            shapes,
        )
        .map_err(|e| anyhow!("proving a leaf of program {label:?}: {e:?}"))?;
        record(0, size, &leaf, stats.cycles, start.elapsed());
        h = leaf.h_out;
        at += size;
        level.push(leaf);
    }
    let mut depth = 0;
    while level.len() > 1 {
        depth += 1;
        let chunks = balanced_chunks(level.len(), shape.node_arity);
        let mut next = Vec::with_capacity(chunks.len());
        let mut at = 0;
        for &size in &chunks {
            let start = Instant::now();
            let (node, stats) = prove_node_zk::<StableProver>(
                program,
                &level[at..at + size],
                rate(chunks.len()),
                shapes,
            )
            .map_err(|e| anyhow!("proving a node of program {label:?}: {e:?}"))?;
            record(depth, size, &node, stats.cycles, start.elapsed());
            at += size;
            next.push(node);
        }
        level = next;
    }
    Ok(level.pop().expect("a root"))
}

/// A tree's root as the batch carries it.
pub fn batch_root(kind: u8, n_inputs: usize, root: &TreeProof) -> BatchRoot {
    let mut claims = vec![claim(&root.foreign)];
    if let Some([leaf, node]) = &root.bytecodes {
        claims.extend([claim(leaf), claim(node)]);
    }
    BatchRoot {
        kind,
        n_inputs: n_inputs as u8,
        claims,
        proof: root.proof.clone(),
    }
}

/// The batch of `transactions`, in order, under `shape`: one tree per program, in the verifier's program order.
pub fn aggregate_with_shape(
    transactions: &[Transaction],
    shape: Shape,
) -> Result<(AggregateBatch, Report)> {
    ensure!(
        (1..=MAX_BATCH_MEMBERS).contains(&transactions.len()),
        "a batch has 1 to {MAX_BATCH_MEMBERS} transactions, not {}",
        transactions.len()
    );
    StableProver::init();
    let start = Instant::now();
    let statements = transactions
        .iter()
        .map(Transaction::statement)
        .collect::<Result<Vec<_>>>()?;
    let mut report = Report::default();
    let mut roots = Vec::new();
    for (kind, n_inputs) in tzel_verifier::programs::program_table() {
        let children: Vec<([F192; 2], Vec<u8>)> = (statements.iter().zip(transactions))
            .filter(|(s, _)| (s.kind, s.n_inputs) == (kind, n_inputs))
            .map(|(s, tx)| (public_input(&s.sighash), tx.proof.clone()))
            .collect();
        if children.is_empty() {
            continue;
        }
        let program = program(kind, n_inputs)?;
        let root = prove_tree(&program, (kind, n_inputs), &children, shape, &mut report)?;
        roots.push(batch_root(kind, n_inputs, &root));
    }
    report.total = start.elapsed();
    let batch = AggregateBatch {
        members: transactions
            .iter()
            .map(|tx| tx.output_preimage.clone())
            .collect(),
        roots,
    };
    Ok((batch, report))
}

/// The batch of `transactions`, in order, under the canonical shape.
pub fn aggregate(transactions: &[Transaction]) -> Result<(AggregateBatch, Report)> {
    aggregate_with_shape(transactions, Shape::CANONICAL)
}

/// [`aggregate`], then the batch's wire message.
pub fn aggregate_to_wire(transactions: &[Transaction]) -> Result<(Vec<u8>, Report)> {
    let (batch, report) = aggregate(transactions)?;
    Ok((
        encode_aggregate_batch(&batch).map_err(|e| anyhow!(e))?,
        report,
    ))
}

// The prover app's rate is the one the leaf admits.
const _: () = assert!(tzel_circuit::LOG_INV_RATE == tzel_core::batch_wire::BATCH_USER_LOG_INV_RATE);

/// A zk proof of `witness` at the rate a batch admits (`BATCH_USER_LOG_INV_RATE`), as the prover app bundles it: the
/// `LVZ1` proof bytes and the bootloader-framed output preimage. For tests, benchmarks and the example.
pub fn prove_transaction(witness: &dyn tzel_circuit::notes::Statement) -> Result<ProofBundle> {
    use tzel_circuit::notes::Field;
    let public = witness.public_outputs();
    let program = program(public.kind, public.n_inputs)?;
    let (raw, _) = tzel_circuit::prove_zk(
        &program,
        &witness.streams(),
        public.public_input(),
        tzel_core::batch_wire::BATCH_USER_LOG_INV_RATE,
    )
    .map_err(|e| anyhow!("proving the transaction: {e}"))?;
    let outputs: Vec<F> = (public.fields.iter())
        .map(|f| match f {
            Field::Value(v) => *v,
            Field::U64(x) => tzel_core::u64_to_felt(*x),
        })
        .collect();
    Ok(ProofBundle::from_proof_parts(
        ProofBundle::encode_leanvm_proof_bytes(&raw)?,
        tzel_verifier::output_preimage(public.kind, &outputs),
    ))
}
