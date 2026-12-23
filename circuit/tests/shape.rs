//! A zk proof announces its shape in the clear: the memory's log size and each opcode table's row count. TzEL's
//! programs are straight-line (every loop unrolled over a constant, every branch on a compile-time `const`), so the
//! shape is a function of the program alone, which is public, and a proof reveals nothing through it. These tests
//! catch a guest change that would let private data move the shape.
//!
//! The first runs every program on several random transactions without proving, and compares the executions'
//! cycle counts and touched memory. The second compares the shapes two zk proofs actually announce.
//!
//! Run it in release: `cargo test --release -p tzel-circuit --test shape`.

use lean_vm_core::cpu::execute;
use tzel_circuit::notes::{GUEST, Statement};
use tzel_circuit::sample::{self, Seeded};
use tzel_circuit::{LOG_INV_RATE, compile, prove_zk, verify_zk};

const SEEDS: [u64; 3] = [1, 77, 99_999];

/// What the run of `tx` costs: its cycles and the memory cells it touched.
fn run_shape(tx: &dyn Statement) -> (usize, usize) {
    tx.check().expect("a valid statement");
    let program = compile(GUEST, &tx.replacements());
    let pi = tx.public_outputs().public_input();
    let run = execute(&program, &tx.streams().0, pi).expect("the guest accepts");
    (run.cycles, run.mem_used)
}

fn shield(seed: u64) -> impl Statement {
    let mut rng = Seeded::new(seed);
    let (domain, asset) = (rng.value(), rng.value());
    let (v, fee, producer_fee) = (3 + rng.below(1 << 50), 1 + rng.below(1 << 20), 1 + rng.below(1 << 20));
    sample::shield(&mut rng, domain, v, asset, fee, producer_fee)
}

fn constant(label: &str, shapes: &[(usize, usize)]) {
    assert!(
        shapes.iter().all(|s| s == &shapes[0]),
        "{label}: the run's shape depends on private data: {shapes:?}"
    );
}

#[test]
fn each_programs_run_has_one_shape() {
    constant("shield", &SEEDS.map(|s| run_shape(&shield(s))));
    for n in 1..6 {
        constant(
            &format!("transfer {n}"),
            &SEEDS.map(|s| run_shape(&sample::random_transfer(s, n))),
        );
        constant(
            &format!("unshield {n}"),
            &SEEDS.map(|s| run_shape(&sample::random_unshield(s, n))),
        );
    }
}

#[test]
fn two_transfers_announce_the_same_shape() {
    let announced = |tx: &dyn Statement| {
        let program = compile(GUEST, &tx.replacements());
        let pi = tx.public_outputs().public_input();
        let (proof, _) = prove_zk(&program, &tx.streams(), pi, LOG_INV_RATE).expect("zk proof");
        let s = verify_zk(&program, &pi, &proof).expect("the proof verifies");
        (s.log_memory, s.table_rows)
    };
    let a = announced(&sample::random_transfer(1, 2));
    let b = announced(&sample::random_transfer(77, 2));
    assert_eq!(a, b, "two 2-input transfers announce different shapes");
}
