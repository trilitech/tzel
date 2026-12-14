//! leanVM's zk leaf on real zk-mode proofs of TzEL's programs at 1/16, the rate it admits:
//!
//! - the entry a proof names is the zk stack the native verifier lays out for it, and the program's own bytecode
//!   lays out the entry's column offsets (`aggregation::zk_child::check::entry_is_native`);
//! - the leaf's rows, read from its memory after it accepts, are the native guest-shaped model's and the record's,
//!   row for row (`aggregation::zk_child::check::rows_agree`);
//! - for each of the 11 programs (ignored by default, slow), a zk leaf proved over the proof verifies as a root, its
//!   deferred claim evaluated, and refuses another public input.
//!
//! Run it in release: `cargo test --release -p tzel-circuit --test zk_leaf_programs -- --include-ignored`.

use isa::Prover;
use lean_aggregation::tree::prove_leaf_zk;
use lean_aggregation::zk_child::ZkShapes;
use lean_aggregation::zk_child::check::{entry_is_native, rows_agree};
use lean_primitives::field::F128;
use lean_vm_core::StableProver;
use std::time::Instant;
use tzel_circuit::notes::{GUEST, Statement};
use tzel_circuit::sample::{self, Seeded};
use tzel_circuit::{compile, prove_zk};

/// The rate of every zk child the TzEL leaf admits.
const RATE: usize = 4;

/// The leaf's own rate, as the trees prove it.
const LEAF_RATE: usize = 1;

/// One program's zk proof checked against the native verifier, and, if `prove`, a leaf proved over it.
fn check(label: &str, tx: &dyn Statement, prove: bool) {
    StableProver::init();
    tx.check().expect("a valid statement");
    let program = compile(GUEST, &tx.replacements());
    let (streams, pi) = (tx.streams(), tx.public_outputs().public_input());
    let (proof, _) = prove_zk(&program, &streams, pi, RATE).expect("zk proof");
    let shapes = ZkShapes::TZEL;
    let start = Instant::now();
    entry_is_native(&program, &pi, &proof, &shapes).unwrap_or_else(|e| panic!("{label}: {e}"));
    let report = rows_agree::<StableProver>(&program, &pi, &proof, &shapes).unwrap_or_else(|e| panic!("{label}: {e}"));
    println!("{label}: {report:?}, checked in {:.1?}", start.elapsed());
    if prove {
        let start = Instant::now();
        let (leaf, stats) =
            prove_leaf_zk::<StableProver>(&program, [F128::ZERO; 2], &[(pi, proof)], LEAF_RATE, &shapes)
                .unwrap_or_else(|e| panic!("{label}: the leaf: {e:?}"));
        assert!(leaf.verify_zk(&program, &[pi], &shapes), "{label}: the leaf as a root");
        let mut other = pi;
        other[0] += F128::ONE;
        assert!(
            !leaf.verify_zk(&program, &[other], &shapes),
            "{label}: another public input"
        );
        println!(
            "{label}: leaf of 1, {} cycles, proved and verified in {:.1?}",
            stats.cycles,
            start.elapsed()
        );
    }
}

#[test]
fn a_two_input_transfers_zk_leaf_rows_are_the_records() {
    check("transfer 2", &sample::random_transfer(1, 2), false);
}

#[test]
#[ignore = "slow: 11 zk proofs and 11 leaf proofs"]
fn each_programs_zk_leaf_accepts_and_its_rows_are_the_records() {
    let mut rng = Seeded::new(1);
    let (domain, asset) = (rng.value(), rng.value());
    check(
        "shield",
        &sample::shield(&mut rng, domain, 400_000, asset, 100_000, 1),
        true,
    );
    for n in 1..6 {
        check(&format!("transfer {n}"), &sample::random_transfer(1, n), true);
    }
    for n in 1..6 {
        check(&format!("unshield {n}"), &sample::random_unshield(1, n), true);
    }
}
