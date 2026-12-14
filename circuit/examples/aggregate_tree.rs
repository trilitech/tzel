//! A tree over TzEL transfer proofs, by leanVM's `aggregation::tree` (branch zk-agg): leaves of `ARITY` transfers
//! each, nodes of `ARITY` leaves, then a root over two such nodes, so `2 ARITY^2` transfers in three levels. User
//! proofs in zk mode (`ZK=1`, the default; the leaves verify them with `verify_sub_zk`, the nodes are plain) or plain
//! (`ZK=0`), at rate `1/2^RATE` (default 4, the only rate a zk leaf admits), every node at `1/2^NODE_RATE` (default 1).
//!
//! `DISTINCT` (default 2) transfers are proved and repeated along the chain: a node's cost does not depend on which
//! transfers it carries. The first level-1 node is checked as the root of a two-level tree, the root as one of three,
//! and both are refused on another order and with a changed claim.
//!
//! Prints each node's cycles, prove time and proof size, and the aggregator's seconds per transaction for a full tree
//! of arity `ARITY`: `t_leaf / A + t_node / A^2 (1 + 1/A + ...)`, a node over nodes priced as one over leaves.

use isa::Prover;
use lean_aggregation::tree::{TreeProof, prove_leaf, prove_leaf_zk, prove_node, prove_node_zk};
use lean_aggregation::zk_child::ZkShapes;
use lean_vm_core::StableProver;
use std::time::{Duration, Instant};
use tzel_circuit::notes::{GUEST, Statement};
use tzel_circuit::{compile, prove, prove_zk, sample};

fn env(var: &str, default: usize) -> usize {
    std::env::var(var).map_or(default, |v| v.parse().unwrap())
}

fn timed<T>(f: impl FnOnce() -> T) -> (T, Duration) {
    let start = Instant::now();
    let out = f();
    (out, start.elapsed())
}

fn main() {
    let (arity, rate, node_rate, distinct) = (env("ARITY", 2), env("RATE", 4), env("NODE_RATE", 1), env("DISTINCT", 2));
    let zk = env("ZK", 1) == 1;
    let shapes = &ZkShapes::TZEL;
    StableProver::init();
    let txs: Vec<_> = (0..distinct as u64)
        .map(|seed| sample::random_transfer(seed + 1, 2))
        .collect();
    let program = compile(GUEST, &txs[0].replacements());
    let kbc = program.prog.len().trailing_zeros() as usize;
    let guests = if zk {
        lean_aggregation::tree::zk_guests(kbc, shapes)
    } else {
        lean_aggregation::tree::guests(kbc)
    };
    println!(
        "transfer program: {} instructions; {} user proofs; tree bytecodes 2^{} (leaf code {}, node code {}); arity \
         {arity}, user rate 1/{}, node rate 1/{}",
        program.prog.len(),
        if zk { "zk" } else { "plain" },
        guests.log_size,
        guests.leaf.code_len(),
        guests.node.code_len(),
        1 << rate,
        1 << node_rate
    );
    let proofs: Vec<_> = txs
        .iter()
        .map(|tx| {
            assert_eq!(
                compile(GUEST, &tx.replacements()).bytecode().fiat_shamir_iv(),
                program.bytecode().fiat_shamir_iv(),
                "one program"
            );
            let pi = tx.public_outputs().public_input();
            let proof = if zk {
                prove_zk(&program, &tx.streams(), pi, rate).expect("zk proof").0
            } else {
                prove::<StableProver>(&program, &tx.streams(), pi, rate)
                    .expect("plain proof")
                    .0
            };
            (pi, proof)
        })
        .collect();
    let n_tx = 2 * arity * arity;
    let children: Vec<_> = (0..n_tx).map(|i| proofs[i % distinct].clone()).collect();
    let statements: Vec<_> = children.iter().map(|(pi, _)| *pi).collect();

    let leaf_of = |h, chunk: &[_]| {
        if zk {
            prove_leaf_zk::<StableProver>(&program, h, chunk, node_rate, shapes)
        } else {
            prove_leaf::<StableProver>(&program, h, chunk, node_rate)
        }
    };
    let node_of = |chunk: &[TreeProof]| {
        if zk {
            prove_node_zk::<StableProver>(&program, chunk, node_rate, shapes)
        } else {
            prove_node::<StableProver>(&program, chunk, node_rate)
        }
    };
    let verify = |node: &TreeProof, statements: &[_]| {
        if zk {
            node.verify_zk(&program, statements, shapes)
        } else {
            node.verify(&program, statements)
        }
    };
    let report = |what: &str, node: &TreeProof, cycles: usize, time: Duration| {
        println!("{what}: {cycles} cycles, prove {time:.2?}, proof {} B", node.size());
    };
    // The first node of a kind also compiles nothing (the guests are compiled above), but warms the prover: it is
    // reported and left out of the means.
    let (mut leaves, mut leaf_times) = (vec![], vec![]);
    let mut h = Default::default();
    for (i, chunk) in children.chunks(arity).enumerate() {
        let ((leaf, stats), time) = timed(|| leaf_of(h, chunk).expect("a leaf"));
        report(&format!("leaf {i} of {arity}"), &leaf, stats.cycles, time);
        h = leaf.h_out;
        leaves.push(leaf);
        leaf_times.push(time);
    }
    let (mut nodes, mut node_times) = (vec![], vec![]);
    for (i, chunk) in leaves.chunks(arity).enumerate() {
        let ((node, stats), time) = timed(|| node_of(chunk).expect("a node over leaves"));
        report(&format!("node {i} over {arity} leaves"), &node, stats.cycles, time);
        nodes.push(node);
        node_times.push(time);
    }
    let ((root, stats), root_time) = timed(|| node_of(&nodes).expect("a node over nodes"));
    report("root over 2 nodes", &root, stats.cycles, root_time);

    let (ok, verify_time) = timed(|| verify(&nodes[0], &statements[..arity * arity]));
    assert!(ok, "a two-level tree verifies");
    println!(
        "two-level tree of {} transfers verifies in {verify_time:.2?}",
        arity * arity
    );
    let (ok, verify_time) = timed(|| verify(&root, &statements));
    assert!(ok, "a three-level tree verifies");
    println!("three-level tree of {n_tx} transfers verifies in {verify_time:.2?}");
    let mut swapped = statements.clone();
    swapped.swap(0, n_tx - 1);
    if swapped != statements {
        assert!(!verify(&root, &swapped), "another order is refused");
        assert!(
            !verify(&nodes[0], &swapped[..arity * arity]),
            "another order is refused"
        );
    }
    let mut lie = root.clone();
    lie.foreign.value += lean_primitives::field::F128::ONE;
    assert!(!verify(&lie, &statements), "a changed claim is refused");

    let mean = |times: &[Duration]| {
        let rest = if times.len() > 1 { &times[1..] } else { times };
        rest.iter().sum::<Duration>().as_secs_f64() / rest.len() as f64
    };
    let (t_leaf, t_node) = (mean(&leaf_times), mean(&node_times));
    let a = arity as f64;
    let per_tx = t_leaf / a + t_node / (a * a) * a / (a - 1.0);
    println!(
        "arity {arity}, node rate 1/{}: leaf {t_leaf:.3} s, node {t_node:.3} s, {per_tx:.4} s per transaction",
        1 << node_rate
    );
}
